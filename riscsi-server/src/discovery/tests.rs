use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use riscsi_iscsi::{
    BHS_LENGTH, Digest, LoginParameters, LogoutRequest, Pdu, PduOpcode,
    REJECT_REASON_INVALID_PDU_FIELD, REJECT_REASON_PROTOCOL_ERROR, RESERVED_TTT, TextKeys,
    TextRequest, TextResponse, digest_trailer, encode_pdu,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::*;
use crate::pdu_io::{read_ffp_pdu, read_pdu, write_ffp_pdu, write_pdu};
use crate::portal::settings::PortalSettings;
use crate::runtime::{ControlState, GroupPortal, NetworkPortal, PortalGroups, PortalKey};
use crate::text_keys::ListedTarget;

fn names(values: &[&str]) -> Vec<String> {
    values.iter().map(|name| (*name).to_string()).collect()
}

fn unbound(address: IpAddr, port: u16) -> NetworkPortal {
    NetworkPortal {
        key: PortalKey::new(address, port),
        interface: None,
    }
}

fn bound(address: IpAddr, port: u16, interface: &str) -> NetworkPortal {
    NetworkPortal {
        key: PortalKey::new(address, port),
        interface: Some(InterfaceName::parse(interface).expect("interface name")),
    }
}

fn arrived_at(local_ip: IpAddr) -> Arrival {
    Arrival {
        local_ip,
        interface: None,
    }
}

/// The answer to `keys` on a Discovery Session that may list `target_names`,
/// each reached through `portals` in the one Portal Group of tag 1.
fn catalog(
    target_names: &[String],
    portals: &[NetworkPortal],
    arrival: &Arrival,
    keys: &TextKeys,
) -> Vec<u8> {
    let reach: Arc<[GroupPortal]> = PortalGroups::All.reach(portals).into();
    let targets: Vec<ListedTarget> = target_names
        .iter()
        .map(|name| ListedTarget {
            name: name.clone(),
            portals: Arc::clone(&reach),
        })
        .collect();
    text_keys::answer(
        keys,
        &Context {
            listing: Listing::Catalog(&targets),
            portals: &[],
            arrival: arrival.clone(),
            own_limit: 8192,
        },
    )
    .text
}

fn sendtargets(value: &str) -> TextKeys {
    let mut keys = TextKeys::new();
    keys.push("SendTargets", value);
    keys
}

#[test]
fn catalog_all_lists_every_target_and_portal() {
    let portals = vec![
        unbound("192.0.2.10".parse().unwrap(), 3260),
        unbound("192.0.2.11".parse().unwrap(), 3260),
    ];
    let payload = catalog(
        &names(&["iqn.a", "iqn.b"]),
        &portals,
        &arrived_at(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        &sendtargets("All"),
    );
    let parsed = TextKeys::parse(&payload).expect("parse");
    let pairs: Vec<_> = parsed
        .pairs()
        .iter()
        .map(|pair| (pair.key.as_str(), pair.value.as_str()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("TargetName", "iqn.a"),
            ("TargetAddress", "192.0.2.10:3260,1"),
            ("TargetAddress", "192.0.2.11:3260,1"),
            ("TargetName", "iqn.b"),
            ("TargetAddress", "192.0.2.10:3260,1"),
            ("TargetAddress", "192.0.2.11:3260,1"),
        ]
    );
}

#[test]
fn catalog_named_hit_and_miss() {
    let portals = vec![unbound("192.0.2.10".parse().unwrap(), 3260)];
    let hit = catalog(
        &names(&["iqn.a", "iqn.b"]),
        &portals,
        &arrived_at(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        &sendtargets("iqn.b"),
    );
    let parsed = TextKeys::parse(&hit).expect("parse");
    assert_eq!(parsed.lookup("TargetName"), Some("iqn.b"));
    assert_eq!(parsed.pairs().len(), 2);

    let miss = catalog(
        &names(&["iqn.a"]),
        &portals,
        &arrived_at(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        &sendtargets("iqn.missing"),
    );
    assert!(miss.is_empty());
}

#[test]
fn catalog_wildcard_uses_connection_local_ip() {
    let portals = vec![
        unbound("0.0.0.0".parse().unwrap(), 3260),
        unbound("::".parse().unwrap(), 3261),
    ];
    let payload = catalog(
        &names(&["iqn.a"]),
        &portals,
        &arrived_at(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        &sendtargets("All"),
    );
    let parsed = TextKeys::parse(&payload).expect("parse");
    let addresses: Vec<_> = parsed
        .pairs()
        .iter()
        .filter(|pair| pair.key == "TargetAddress")
        .map(|pair| pair.value.as_str())
        .collect();
    assert_eq!(addresses, vec!["192.0.2.1:3260,1", "192.0.2.1:3261,1"]);
}

/// A portal bound to an interface is listed only on a Connection that
/// arrived on that interface; an unbound portal is listed on every one
/// (ADR-0129).
#[test]
fn catalog_lists_a_bound_portal_only_on_its_interface() {
    let portals = vec![
        unbound("0.0.0.0".parse().unwrap(), 3260),
        bound("0.0.0.0".parse().unwrap(), 3261, "eth1"),
        bound("192.0.2.9".parse().unwrap(), 3262, "eth2"),
    ];
    let addresses = |arrival: &Arrival| -> Vec<String> {
        let payload = catalog(&names(&["iqn.a"]), &portals, arrival, &sendtargets("All"));
        TextKeys::parse(&payload)
            .expect("parse")
            .pairs()
            .iter()
            .filter(|pair| pair.key == "TargetAddress")
            .map(|pair| pair.value.clone())
            .collect()
    };
    let local_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let on = |interface: &str| Arrival {
        local_ip,
        interface: Some(InterfaceName::parse(interface).expect("interface name")),
    };

    assert_eq!(addresses(&arrived_at(local_ip)), vec!["192.0.2.1:3260,1"]);
    assert_eq!(
        addresses(&on("eth1")),
        vec!["192.0.2.1:3260,1", "192.0.2.1:3261,1"]
    );
    assert_eq!(
        addresses(&on("eth2")),
        vec!["192.0.2.1:3260,1", "192.0.2.9:3262,1"]
    );
    assert_eq!(addresses(&on("eth3")), vec!["192.0.2.1:3260,1"]);
}

/// A Target with no portal this Connection can reach gets no record, not a
/// bare name that points the initiator back at the Discovery address.
#[test]
fn catalog_leaves_out_a_target_with_no_reachable_portal() {
    let portals = vec![bound("0.0.0.0".parse().unwrap(), 3261, "eth1")];
    let local_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let payload = catalog(
        &names(&["iqn.a", "iqn.b"]),
        &portals,
        &arrived_at(local_ip),
        &sendtargets("All"),
    );
    assert!(
        payload.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&payload)
    );
    let none = catalog(
        &names(&["iqn.a"]),
        &[],
        &arrived_at(local_ip),
        &sendtargets("All"),
    );
    assert!(none.is_empty(), "{:?}", String::from_utf8_lossy(&none));
}

#[test]
fn catalog_ipv6_literal_and_wildcard_brackets() {
    let portals = vec![unbound("2001:db8::1".parse().unwrap(), 3260)];
    let payload = catalog(
        &names(&["iqn.a"]),
        &portals,
        &arrived_at(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        &sendtargets("All"),
    );
    let parsed = TextKeys::parse(&payload).expect("parse");
    assert_eq!(parsed.lookup("TargetAddress"), Some("[2001:db8::1]:3260,1"));
}

/// A Running portal on loopback, so that SendTargets has an address to give
/// for each Target.
async fn add_loopback_portal(control: &mut ControlState) {
    control
        .add_portal(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            None,
            PortalSettings::default(),
        )
        .await
        .expect("portal");
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let connect = tokio::spawn(async move {
        timeout(Duration::from_secs(2), TcpStream::connect(addr))
            .await
            .expect("connect timeout")
            .expect("connect")
    });
    let (server, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("accept timed out")
        .expect("accept");
    let client = connect.await.expect("connect join");
    (server, client)
}

fn discovery_params(mrdsl: u32) -> LoginParameters {
    LoginParameters {
        max_recv_data_segment_length: mrdsl,
        initiator_max_recv_data_segment_length: mrdsl,
        ..LoginParameters::default()
    }
}

/// A Session of `iqn.initiator` in `sessions`, at one fixed TargetAddress.
fn session_link(sessions: &DiscoverySessions) -> SessionLink {
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3260);
    sessions
        .open(
            DiscoveryKey::new("iqn.initiator", [0; 6], address),
            1,
            1,
            None,
        )
        .link
}

/// Where every test login comes from.
fn test_origin() -> LoginOrigin {
    LoginOrigin {
        peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40312),
        portal: PortalKey::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3260),
    }
}

fn spawn_discovery(
    stream: TcpStream,
    runtime: Arc<Mutex<ControlState>>,
    parameters: LoginParameters,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(discovery_session_task(
        DiscoveryHandoff {
            stream,
            initiator_name: "iqn.initiator".into(),
            isid: [0; 6],
            tsih: 1,
            cid: 1,
            stat_sn: 1,
            parameters,
            link: session_link(&DiscoverySessions::new()),
            origin: test_origin(),
        },
        runtime,
    ))
}

fn text_all(itt: u32) -> Pdu {
    let mut keys = TextKeys::new();
    keys.push("SendTargets", "All");
    Pdu::TextRequest(TextRequest {
        immediate: true,
        final_bit: true,
        continue_bit: false,
        lun: [0; 8],
        itt,
        ttt: RESERVED_TTT,
        cmd_sn: 1,
        exp_stat_sn: 1,
        data_segment: keys.serialize(),
    })
}

/// A SendTargets=All request that takes `cmd_sn`: it is not immediate.
fn text_all_with_cmd_sn(itt: u32, cmd_sn: u32) -> Pdu {
    let Pdu::TextRequest(request) = text_all(itt) else {
        unreachable!();
    };
    Pdu::TextRequest(TextRequest {
        immediate: false,
        cmd_sn,
        ..request
    })
}

fn logout(itt: u32) -> Pdu {
    Pdu::LogoutRequest(LogoutRequest {
        immediate: true,
        reason: 0,
        itt,
        cid: 1,
        cmd_sn: 1,
        exp_stat_sn: 1,
    })
}

async fn expect_pdu(client: &mut TcpStream) -> Pdu {
    expect_pdu_named(client, "pdu").await
}

async fn expect_pdu_named(client: &mut TcpStream, label: &str) -> Pdu {
    timeout(Duration::from_secs(2), read_pdu(client))
        .await
        .unwrap_or_else(|_| panic!("{label} timeout"))
        .unwrap_or_else(|error| panic!("{label} read: {error}"))
        .unwrap_or_else(|| panic!("{label} eof"))
}

#[tokio::test(flavor = "current_thread")]
async fn sendtargets_then_logout() {
    let mut control = ControlState::new();
    control
        .add_target("iqn.2026-01.com.example:disk")
        .expect("target");
    let port = control
        .add_portal(
            Ipv4Addr::LOCALHOST.into(),
            0,
            None,
            PortalSettings::default(),
        )
        .await
        .expect("portal");
    assert_ne!(port, 0);
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), LoginParameters::default());

    write_pdu(&mut client, &text_all(1)).await.expect("text");
    let Pdu::TextResponse(response) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert!(response.final_bit);
    let parsed = TextKeys::parse(&response.data_segment).expect("keys");
    assert_eq!(
        parsed.lookup("TargetName"),
        Some("iqn.2026-01.com.example:disk")
    );
    assert!(
        parsed
            .lookup("TargetAddress")
            .expect("addr")
            .contains(&format!("127.0.0.1:{port},1"))
    );

    write_pdu(&mut client, &logout(2)).await.expect("logout");
    let Pdu::LogoutResponse(done) = expect_pdu(&mut client).await else {
        panic!("expected logout response");
    };
    assert_eq!(done.response, 0);
    task.await.expect("join");
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

#[tokio::test(flavor = "current_thread")]
async fn continuation_frozen_across_target_add() {
    let mut control = ControlState::new();
    control
        .add_target("iqn.2026-01.com.example:first-target-name")
        .expect("target");
    let port = control
        .add_portal(
            Ipv4Addr::LOCALHOST.into(),
            0,
            None,
            PortalSettings::default(),
        )
        .await
        .expect("portal");
    assert_ne!(port, 0);
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), discovery_params(16));

    write_pdu(&mut client, &text_all(1)).await.expect("text");
    let Pdu::TextResponse(mut chunk) = expect_pdu_named(&mut client, "first chunk").await else {
        panic!("expected text response");
    };
    assert!(!chunk.final_bit);
    assert!(chunk.continue_bit);
    assert_ne!(chunk.ttt, RESERVED_TTT);

    let mut rest = Vec::new();
    rest.extend_from_slice(&chunk.data_segment);
    let mut added_second = false;
    while !chunk.final_bit {
        write_pdu(
            &mut client,
            &Pdu::TextRequest(TextRequest {
                immediate: true,
                final_bit: true,
                continue_bit: false,
                lun: [0; 8],
                itt: chunk.itt,
                ttt: chunk.ttt,
                cmd_sn: 1,
                exp_stat_sn: chunk.stat_sn.wrapping_add(1),
                data_segment: Vec::new(),
            }),
        )
        .await
        .expect("poll");
        if !added_second {
            runtime
                .lock()
                .await
                .add_target("iqn.2026-01.com.example:second-target-name")
                .expect("second target");
            added_second = true;
        }
        chunk = match expect_pdu_named(&mut client, "next chunk").await {
            Pdu::TextResponse(next) => next,
            other => panic!("expected text chunk, got {other:?}"),
        };
        rest.extend_from_slice(&chunk.data_segment);
    }
    assert_eq!(chunk.ttt, RESERVED_TTT);
    assert!(added_second);
    let parsed = TextKeys::parse(&rest).expect("keys");
    let listed: Vec<_> = parsed
        .pairs()
        .iter()
        .filter(|pair| pair.key == "TargetName")
        .map(|pair| pair.value.as_str())
        .collect();
    assert_eq!(listed, vec!["iqn.2026-01.com.example:first-target-name"]);
    assert!(!rest.windows(6).any(|window| window == b"second"));

    write_pdu(&mut client, &logout(3)).await.expect("logout");
    let _ = expect_pdu(&mut client).await;
    task.await.expect("join");
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

const CRC: PduDigests = PduDigests {
    header: Digest::Crc32c,
    data: Digest::Crc32c,
};

fn crc_params() -> LoginParameters {
    LoginParameters {
        header_digest: Digest::Crc32c,
        data_digest: Digest::Crc32c,
        ..LoginParameters::default()
    }
}

async fn read_crc_pdu(client: &mut TcpStream) -> FfpRead {
    timeout(Duration::from_secs(2), read_ffp_pdu(client, CRC))
        .await
        .expect("timeout")
        .expect("read")
        .expect("eof")
}

#[tokio::test(flavor = "current_thread")]
async fn sendtargets_and_logout_carry_digests() {
    let mut control = ControlState::new();
    control.add_target("iqn.example:disk").expect("target");
    add_loopback_portal(&mut control).await;
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), crc_params());

    write_ffp_pdu(&mut client, &text_all(1), CRC)
        .await
        .expect("text");
    let FfpRead::Pdu(Pdu::TextResponse(response)) = read_crc_pdu(&mut client).await else {
        panic!("expected text response");
    };
    let parsed = TextKeys::parse(&response.data_segment).expect("keys");
    assert_eq!(parsed.lookup("TargetName"), Some("iqn.example:disk"));

    write_ffp_pdu(&mut client, &logout(2), CRC)
        .await
        .expect("logout");
    let FfpRead::Pdu(Pdu::LogoutResponse(done)) = read_crc_pdu(&mut client).await else {
        panic!("expected logout response");
    };
    assert_eq!(done.response, 0);
    task.await.expect("join");
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

#[tokio::test(flavor = "current_thread")]
async fn bad_data_digest_is_rejected_and_the_session_stays() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), crc_params());

    let wire = encode_pdu(&text_all(1)).expect("encode");
    let mut bad = wire[..BHS_LENGTH].to_vec();
    bad.extend_from_slice(&digest_trailer(&wire[..BHS_LENGTH]));
    bad.extend_from_slice(&wire[BHS_LENGTH..]);
    bad.extend_from_slice(&[0xFF; 4]);
    tokio::io::AsyncWriteExt::write_all(&mut client, &bad)
        .await
        .expect("write");

    let mut header = [0u8; BHS_LENGTH + 4];
    let mut body = [0u8; BHS_LENGTH + 4];
    tokio::io::AsyncReadExt::read_exact(&mut client, &mut header)
        .await
        .expect("reject header");
    tokio::io::AsyncReadExt::read_exact(&mut client, &mut body)
        .await
        .expect("reject data");
    assert_eq!(header[0], 0x3F);
    assert_eq!(header[2], 0x02);
    assert_eq!(&header[24..28], &1_u32.to_be_bytes());
    assert_eq!(&body[..BHS_LENGTH], &wire[..BHS_LENGTH]);

    write_ffp_pdu(&mut client, &logout(2), CRC)
        .await
        .expect("logout");
    let FfpRead::Pdu(Pdu::LogoutResponse(done)) = read_crc_pdu(&mut client).await else {
        panic!("expected logout response");
    };
    assert_eq!(done.stat_sn, 2, "Reject advances StatSN");
    task.await.expect("join");
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

/// A Text Request that takes `cmd_sn` and holds `data_segment`.
fn text_with_cmd_sn(itt: u32, cmd_sn: u32, data_segment: &[u8]) -> Pdu {
    Pdu::TextRequest(TextRequest {
        immediate: false,
        final_bit: true,
        continue_bit: false,
        lun: [0; 8],
        itt,
        ttt: RESERVED_TTT,
        cmd_sn,
        exp_stat_sn: 1,
        data_segment: data_segment.to_vec(),
    })
}

/// Read a Reject and return its BHS and the header it carries.
async fn expect_reject(client: &mut TcpStream) -> ([u8; BHS_LENGTH], [u8; BHS_LENGTH]) {
    let mut header = [0u8; BHS_LENGTH];
    let mut body = [0u8; BHS_LENGTH];
    timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read_exact(client, &mut header),
    )
    .await
    .expect("reject header timeout")
    .expect("reject header");
    assert_eq!(header[0], 0x3F, "Reject");
    assert_eq!(&header[5..8], &[0, 0, BHS_LENGTH as u8], "one header");
    tokio::io::AsyncReadExt::read_exact(client, &mut body)
        .await
        .expect("reject data");
    (header, body)
}

/// RFC 7143 4.3 has a Discovery Session reject a Text Request without
/// SendTargets, and 7.3 leaves its CmdSN to be sent again.
#[tokio::test(flavor = "current_thread")]
async fn a_text_request_without_send_targets_is_rejected_and_leaves_its_cmd_sn() {
    let mut control = ControlState::new();
    control
        .add_target("iqn.2026-01.com.example:disk")
        .expect("target");
    add_loopback_portal(&mut control).await;
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), LoginParameters::default());
    take_text_warnings();

    for (itt, data) in [(1, &b"IFMarker=No\0"[..]), (2, b"Bogus=1\0"), (3, b"")] {
        let request = text_with_cmd_sn(itt, 1, data);
        write_pdu(&mut client, &request).await.expect("text");
        let (header, body) = expect_reject(&mut client).await;
        assert_eq!(header[2], 0x04, "Protocol Error");
        // The Session's StatSN starts at 1, and each Reject takes one.
        assert_eq!(&header[24..28], &itt.to_be_bytes(), "StatSN");
        assert_eq!(&header[28..32], &1_u32.to_be_bytes(), "ExpCmdSN stays");
        let wire = encode_pdu(&request).expect("encode");
        assert_eq!(&body[..], &wire[..BHS_LENGTH], "the request's header");
        assert_eq!(
            take_text_warnings(),
            [format!(
                "text request rejected: ITT 0x{itt:x} without SendTargets"
            )]
        );
    }

    write_pdu(&mut client, &text_all_with_cmd_sn(4, 1))
        .await
        .expect("text");
    let Pdu::TextResponse(response) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert_eq!(response.exp_cmd_sn, 2, "CmdSN 1 is taken now");
    let parsed = TextKeys::parse(&response.data_segment).expect("keys");
    assert_eq!(
        parsed.lookup("TargetName"),
        Some("iqn.2026-01.com.example:disk")
    );

    write_pdu(&mut client, &logout(5)).await.expect("logout");
    let Pdu::LogoutResponse(done) = expect_pdu(&mut client).await else {
        panic!("expected logout response");
    };
    assert_eq!(done.response, 0);
    task.await.expect("join");
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

/// A MaxRecvDataSegmentLength sent beside SendTargets is taken, as on a
/// Normal Session, and cuts the Text Responses that follow.
#[tokio::test(flavor = "current_thread")]
async fn a_declared_limit_cuts_the_text_responses_that_follow() {
    let mut control = ControlState::new();
    for index in 0..10 {
        control
            .add_target(format!("iqn.2026-01.com.example:disk-{index}"))
            .expect("target");
    }
    control
        .add_portal(
            Ipv4Addr::LOCALHOST.into(),
            0,
            None,
            PortalSettings::default(),
        )
        .await
        .expect("portal");
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), discovery_params(8192));

    write_pdu(
        &mut client,
        &text_with_cmd_sn(1, 1, b"SendTargets=All\0MaxRecvDataSegmentLength=512\0"),
    )
    .await
    .expect("text");
    let Pdu::TextResponse(declared) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert_eq!(
        declared.data_segment,
        b"SendTargets=Reject\0MaxRecvDataSegmentLength=8192\0"
    );

    write_pdu(&mut client, &text_all_with_cmd_sn(2, 2))
        .await
        .expect("text");
    let Pdu::TextResponse(first) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert_eq!(first.data_segment.len(), 512);
    assert!(first.continue_bit);

    drop(client);
    task.await.expect("join");
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

/// A Discovery Session sends Text Responses as large as the initiator
/// declared at Login, which may be more than this side receives (RFC 7143
/// 13.12).
#[tokio::test(flavor = "current_thread")]
async fn text_responses_are_as_large_as_the_initiator_declared_at_login() {
    let mut control = ControlState::new();
    for index in 0..10 {
        control
            .add_target(format!("iqn.2026-01.com.example:disk-{index}"))
            .expect("target");
    }
    control
        .add_portal(
            Ipv4Addr::LOCALHOST.into(),
            0,
            None,
            PortalSettings::default(),
        )
        .await
        .expect("portal");
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let parameters = LoginParameters {
        max_recv_data_segment_length: 512,
        initiator_max_recv_data_segment_length: 8192,
        ..LoginParameters::default()
    };
    let task = spawn_discovery(server, Arc::clone(&runtime), parameters);

    write_pdu(&mut client, &text_all_with_cmd_sn(1, 1))
        .await
        .expect("text");
    let Pdu::TextResponse(answer) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert!(answer.data_segment.len() > 512);
    assert!(answer.final_bit);

    drop(client);
    task.await.expect("join");
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

#[tokio::test(flavor = "current_thread")]
async fn a_reinstating_login_ends_the_task_and_closes_its_connection() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let sessions = DiscoverySessions::new();
    let (server, mut client) = tcp_pair().await;
    let key = DiscoveryKey::new("iqn.initiator", [0; 6], server.local_addr().expect("local"));
    let task = tokio::spawn(discovery_session_task(
        DiscoveryHandoff {
            stream: server,
            initiator_name: "iqn.initiator".into(),
            isid: [0; 6],
            tsih: 1,
            cid: 1,
            stat_sn: 1,
            parameters: LoginParameters::default(),
            link: sessions.open(key.clone(), 1, 1, None).link,
            origin: test_origin(),
        },
        Arc::clone(&runtime),
    ));
    tokio::task::yield_now().await;

    let reinstating = sessions.open(key, 1, 1, None);
    let reinstated = reinstating.replaced.expect("the live Session is found");
    timeout(Duration::from_secs(2), reinstated.end())
        .await
        .expect("the old Connection closes");
    let eof = timeout(Duration::from_secs(2), read_pdu(&mut client))
        .await
        .expect("the client sees the close");
    assert!(
        matches!(eof, Ok(None)),
        "no Logout Response, no Async Message"
    );
    timeout(Duration::from_secs(2), task)
        .await
        .expect("the task ends")
        .expect("join");
    assert_eq!(sessions.len(), 1, "the reinstating Session stays");
}

#[tokio::test(flavor = "current_thread")]
async fn a_reinstating_connection_continues_the_sessions_cmd_sn() {
    let mut control = ControlState::new();
    control
        .add_target("iqn.2026-01.com.example:disk")
        .expect("target");
    let runtime = Arc::new(Mutex::new(control));
    let sessions = DiscoverySessions::new();
    let (server, mut client) = tcp_pair().await;
    let key = DiscoveryKey::new("iqn.initiator", [0; 6], server.local_addr().expect("local"));
    let opened = sessions.open(key.clone(), 1, 1, None);
    let handoff = |stream: TcpStream, link: SessionLink| DiscoveryHandoff {
        stream,
        initiator_name: "iqn.initiator".into(),
        isid: [0; 6],
        tsih: opened.tsih,
        cid: 1,
        stat_sn: 1,
        parameters: LoginParameters::default(),
        link,
        origin: test_origin(),
    };
    let old_task = tokio::spawn(discovery_session_task(
        handoff(server, opened.link),
        Arc::clone(&runtime),
    ));
    write_pdu(&mut client, &text_all_with_cmd_sn(1, 1))
        .await
        .expect("text");
    let Pdu::TextResponse(first) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert_eq!(first.exp_cmd_sn, 2, "CmdSN 1 is taken");

    let rejoined = sessions
        .reinstate_connection(key, opened.tsih, 1, None)
        .expect("the live CID is reinstated");
    timeout(Duration::from_secs(2), rejoined.replaced.end())
        .await
        .expect("the old Connection closes");
    timeout(Duration::from_secs(2), old_task)
        .await
        .expect("the old task ends")
        .expect("join");

    let (server, mut client) = tcp_pair().await;
    let new_task = tokio::spawn(discovery_session_task(
        handoff(server, rejoined.link),
        Arc::clone(&runtime),
    ));
    write_pdu(&mut client, &text_all_with_cmd_sn(2, 2))
        .await
        .expect("text");
    let Pdu::TextResponse(second) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert_eq!(second.exp_cmd_sn, 3, "the Session's CmdSN went on");
    drop(client);
    timeout(Duration::from_secs(2), new_task)
        .await
        .expect("the new task ends")
        .expect("join");
    assert_eq!(sessions.len(), 0);
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

#[tokio::test(flavor = "current_thread")]
async fn close_all_aborts_discovery_task() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, _client) = tcp_pair().await;
    let mut tasks = JoinSet::new();
    tasks.spawn(discovery_session_task(
        DiscoveryHandoff {
            stream: server,
            initiator_name: "iqn.initiator".into(),
            isid: [0; 6],
            tsih: 1,
            cid: 1,
            stat_sn: 1,
            parameters: LoginParameters::default(),
            link: session_link(&DiscoverySessions::new()),
            origin: test_origin(),
        },
        runtime,
    ));
    tasks.abort_all();
    let result = tasks.join_next().await.expect("join");
    assert!(result.unwrap_err().is_cancelled());
}

/// A header of `opcode`, flagged by `flags`, that announces `data_len` bytes
/// and carries `cmd_sn`. Byte 40 is reserved in every initiator PDU but the
/// SNACK and carries a mark, so a Reject is seen to carry the header as sent.
fn raw_bhs(flags_and_opcode: u8, cmd_sn: u32, data_len: usize) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = flags_and_opcode;
    bhs[1] = 0x80;
    bhs[5..8].copy_from_slice(&u32::try_from(data_len).expect("length").to_be_bytes()[1..]);
    bhs[16..20].copy_from_slice(&0x1234_u32.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs[40] = 0xAB;
    bhs
}

async fn write_raw(client: &mut TcpStream, bhs: &[u8; BHS_LENGTH], data_len: usize) {
    let mut wire = bhs.to_vec();
    wire.resize(BHS_LENGTH + data_len.next_multiple_of(4), 0x5A);
    tokio::io::AsyncWriteExt::write_all(client, &wire)
        .await
        .expect("write raw PDU");
}

async fn join_within(task: tokio::task::JoinHandle<()>) {
    timeout(Duration::from_secs(2), task)
        .await
        .expect("discovery task did not end")
        .expect("join");
}

/// RFC 7143 4.3 has a Discovery Session reject every PDU but a Text Request
/// and a Logout that closes the Session, with Command not supported for an
/// opcode no Session of riscsi serves and Protocol Error for any other, and
/// each Reject warns (ADR-0151). The Session goes on, and a rejected command
/// leaves its CmdSN to be sent again (7.3).
#[tokio::test(flavor = "current_thread")]
async fn pdus_a_discovery_session_does_not_take_are_rejected_and_the_session_goes_on() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, mut client) = tcp_pair().await;
    UNSERVED_LINES.with_borrow_mut(std::mem::take);
    let task = spawn_discovery(server, Arc::clone(&runtime), LoginParameters::default());

    let immediate = 0x40;
    let not_taken = "not taken by a Discovery Session";
    let refused = [
        (
            PduOpcode::ScsiCommand as u8,
            0,
            0x04,
            format!("opcode 0x01 (SCSI Command) {not_taken}"),
        ),
        (
            PduOpcode::NopOut as u8,
            0,
            0x04,
            format!("opcode 0x00 (NOP-Out) {not_taken}"),
        ),
        (
            immediate | PduOpcode::ScsiTaskManagement as u8,
            0,
            0x04,
            format!("opcode 0x02 (SCSI Task Management Function Request) {not_taken}"),
        ),
        (
            PduOpcode::ScsiDataOut as u8,
            5,
            0x04,
            format!("opcode 0x05 (SCSI Data-Out) {not_taken}"),
        ),
        (
            0x10,
            0,
            0x05,
            "opcode 0x10 (SNACK Request) not supported".to_owned(),
        ),
        (
            immediate | PduOpcode::LoginRequest as u8,
            0,
            0x04,
            "opcode 0x03 (Login Request) in Full Feature Phase".to_owned(),
        ),
        (
            0x1C,
            5,
            0x05,
            "opcode 0x1c (vendor-specific) not supported".to_owned(),
        ),
        (
            0x07,
            0,
            0x05,
            "opcode 0x07 (reserved) not supported".to_owned(),
        ),
        (
            PduOpcode::ScsiResponse as u8,
            0,
            0x04,
            "opcode 0x21 (SCSI Response) is a target opcode".to_owned(),
        ),
    ];
    for (stat_sn, (flags_and_opcode, data_len, reason, cause)) in (1_u32..).zip(&refused) {
        let bhs = raw_bhs(*flags_and_opcode, 1, *data_len);
        write_raw(&mut client, &bhs, *data_len).await;
        let (header, body) = expect_reject(&mut client).await;
        assert_eq!(header[2], *reason, "{cause}: reason");
        assert_eq!(&header[24..28], &stat_sn.to_be_bytes(), "{cause}: StatSN");
        assert_eq!(&header[28..32], &1_u32.to_be_bytes(), "{cause}: ExpCmdSN");
        assert_eq!(body, bhs, "{cause}: the header as sent");
    }
    let causes: Vec<String> = refused.into_iter().map(|(_, _, _, cause)| cause).collect();
    assert_eq!(UNSERVED_LINES.with_borrow_mut(std::mem::take), causes);

    write_pdu(&mut client, &text_all_with_cmd_sn(1, 1))
        .await
        .expect("text");
    let Pdu::TextResponse(response) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert_eq!(response.exp_cmd_sn, 2, "CmdSN 1 is taken now");

    write_pdu(&mut client, &logout(2)).await.expect("logout");
    let Pdu::LogoutResponse(done) = expect_pdu(&mut client).await else {
        panic!("expected logout response");
    };
    assert_eq!(done.response, 0);
    join_within(task).await;
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

/// A Discovery Session takes only a Logout with reason "close the session"
/// (RFC 7143 4.3): another reason, a reserved one too, is rejected.
#[tokio::test(flavor = "current_thread")]
async fn a_logout_that_does_not_close_the_session_is_rejected() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), LoginParameters::default());

    for (stat_sn, reason) in (1_u32..).zip([1, 2, 5]) {
        let request = Pdu::LogoutRequest(LogoutRequest {
            immediate: false,
            reason,
            itt: stat_sn,
            cid: 1,
            cmd_sn: 1,
            exp_stat_sn: 1,
        });
        write_pdu(&mut client, &request).await.expect("logout");
        let (header, body) = expect_reject(&mut client).await;
        assert_eq!(header[2], 0x04, "reason {reason}: Protocol Error");
        assert_eq!(&header[24..28], &stat_sn.to_be_bytes(), "StatSN");
        assert_eq!(&header[28..32], &1_u32.to_be_bytes(), "ExpCmdSN stays");
        let wire = encode_pdu(&request).expect("encode");
        assert_eq!(&body[..], &wire[..BHS_LENGTH], "the request's header");
    }

    let close = Pdu::LogoutRequest(LogoutRequest {
        immediate: false,
        reason: 0,
        itt: 4,
        cid: 1,
        cmd_sn: 1,
        exp_stat_sn: 1,
    });
    write_pdu(&mut client, &close).await.expect("logout");
    let Pdu::LogoutResponse(done) = expect_pdu(&mut client).await else {
        panic!("expected logout response");
    };
    assert_eq!(done.response, 0);
    assert_eq!(done.exp_cmd_sn, 2, "CmdSN 1 is taken");
    join_within(task).await;
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

/// MaxCmdSN is ExpCmdSN on a Discovery Session, and RFC 7143 4.2.2.1 has a
/// command outside that window silently ignored: no answer, not a Reject,
/// even for a PDU the Session does not take.
#[tokio::test(flavor = "current_thread")]
async fn a_request_outside_the_command_window_gets_no_answer() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), LoginParameters::default());

    write_pdu(&mut client, &text_all_with_cmd_sn(1, 2))
        .await
        .expect("text ahead");
    write_pdu(&mut client, &text_all_with_cmd_sn(2, 0))
        .await
        .expect("text behind");
    let command = raw_bhs(PduOpcode::ScsiCommand as u8, 5, 0);
    write_raw(&mut client, &command, 0).await;
    let late_logout = Pdu::LogoutRequest(LogoutRequest {
        immediate: false,
        reason: 0,
        itt: 3,
        cid: 1,
        cmd_sn: 7,
        exp_stat_sn: 1,
    });
    write_pdu(&mut client, &late_logout).await.expect("logout");

    write_pdu(&mut client, &text_all_with_cmd_sn(4, 1))
        .await
        .expect("text due");
    let Pdu::TextResponse(response) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert_eq!(response.itt, 4, "the first answer is to the due request");
    assert_eq!(response.stat_sn, 1, "nothing was answered before it");
    assert_eq!(response.exp_cmd_sn, 2);

    write_pdu(&mut client, &logout(5)).await.expect("logout");
    let Pdu::LogoutResponse(done) = expect_pdu(&mut client).await else {
        panic!("expected logout response");
    };
    assert_eq!(done.response, 0);
    join_within(task).await;
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

fn take_close_lines() -> Vec<(crate::connection_close::CloseLevel, String)> {
    CLOSE_LINES.with_borrow_mut(std::mem::take)
}

async fn expect_closed(client: &mut TcpStream) {
    let mut byte = [0u8; 1];
    let read = timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(client, &mut byte),
    )
    .await
    .expect("the Connection did not close");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
}

/// RFC 7143 11.10 and 13.12: a header that announces more than the declared
/// MaxRecvDataSegmentLength closes the Connection, with no Reject, before
/// any of its data is read.
#[tokio::test(flavor = "current_thread")]
async fn a_header_over_the_limit_closes_the_connection_and_warns() {
    take_close_lines();
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), discovery_params(8192));

    let bhs = raw_bhs(0x40 | PduOpcode::TextRequest as u8, 1, 8193);
    tokio::io::AsyncWriteExt::write_all(&mut client, &bhs)
        .await
        .expect("write BHS");
    expect_closed(&mut client).await;
    join_within(task).await;
    assert_eq!(
        take_close_lines(),
        [(
            crate::connection_close::CloseLevel::Warn,
            "data segment of 8193 bytes exceeds MaxRecvDataSegmentLength 8192".to_owned()
        )]
    );
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

/// A Text Request whose data segment is exactly the declared limit is taken.
#[tokio::test(flavor = "current_thread")]
async fn a_text_request_as_long_as_the_limit_is_answered() {
    take_close_lines();
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, mut client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), discovery_params(8192));

    let mut data = b"SendTargets=All\0X-com.example.pad=".to_vec();
    data.resize(8191, b'a');
    data.push(0);
    let Pdu::TextRequest(request) = text_all(7) else {
        unreachable!();
    };
    let request = Pdu::TextRequest(TextRequest {
        data_segment: data,
        ..request
    });
    write_pdu(&mut client, &request).await.expect("text");
    let Pdu::TextResponse(response) = expect_pdu(&mut client).await else {
        panic!("expected text response");
    };
    assert_eq!(response.itt, 7);

    write_pdu(&mut client, &logout(8)).await.expect("logout");
    let Pdu::LogoutResponse(_) = expect_pdu(&mut client).await else {
        panic!("expected logout response");
    };
    join_within(task).await;
    assert_eq!(
        take_close_lines(),
        [(
            crate::connection_close::CloseLevel::Silent,
            "the Logout closed it".to_owned()
        )]
    );
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

fn take_text_warnings() -> Vec<String> {
    TEXT_WARNINGS.with_borrow_mut(std::mem::take)
}

const DISK: &str = "iqn.2026-01.com.example:disk";

/// A Discovery Session whose catalog lists `DISK` on a loopback portal, with
/// `mrdsl` on both sides.
async fn start_listing_disk(
    mrdsl: u32,
) -> (
    Arc<Mutex<ControlState>>,
    TcpStream,
    tokio::task::JoinHandle<()>,
) {
    take_close_lines();
    take_text_warnings();
    let mut control = ControlState::new();
    control.add_target(DISK).expect("target");
    add_loopback_portal(&mut control).await;
    let runtime = Arc::new(Mutex::new(control));
    let (server, client) = tcp_pair().await;
    let task = spawn_discovery(server, Arc::clone(&runtime), discovery_params(mrdsl));
    (runtime, client, task)
}

/// Log out, and check that the Session went on to the Logout.
async fn log_out(
    runtime: Arc<Mutex<ControlState>>,
    mut client: TcpStream,
    task: tokio::task::JoinHandle<()>,
) {
    write_pdu(&mut client, &logout(0x99)).await.expect("logout");
    let Pdu::LogoutResponse(done) = expect_pdu(&mut client).await else {
        panic!("expected logout response");
    };
    assert_eq!(done.response, 0);
    join_within(task).await;
    assert_eq!(
        take_close_lines(),
        [(
            crate::connection_close::CloseLevel::Silent,
            "the Logout closed it".to_owned()
        )]
    );
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .expect("drop runtime");
}

/// An immediate Text Request.
fn text_request(itt: u32, ttt: u32, flags: (bool, bool), data: &[u8]) -> Pdu {
    let (final_bit, continue_bit) = flags;
    Pdu::TextRequest(TextRequest {
        immediate: true,
        final_bit,
        continue_bit,
        lun: [0; 8],
        itt,
        ttt,
        cmd_sn: 1,
        exp_stat_sn: 1,
        data_segment: data.to_vec(),
    })
}

const FINAL: (bool, bool) = (true, false);
const OPEN: (bool, bool) = (false, false);
const SPLIT: (bool, bool) = (false, true);

async fn expect_text_response(client: &mut TcpStream) -> TextResponse {
    match expect_pdu(client).await {
        Pdu::TextResponse(response) => response,
        other => panic!("expected text response, got {other:?}"),
    }
}

/// Send `request`, and check that it gets a Reject of `reason` that carries
/// its header.
async fn expect_rejected(client: &mut TcpStream, request: &Pdu, reason: u8) {
    write_pdu(client, request).await.expect("text");
    let (header, body) = expect_reject(client).await;
    assert_eq!(header[2], reason, "reason");
    let wire = encode_pdu(request).expect("encode");
    assert_eq!(&body[..], &wire[..BHS_LENGTH], "the request's header");
}

fn lists_disk(data: &[u8]) -> bool {
    TextKeys::parse(data).expect("keys").lookup("TargetName") == Some(DISK)
}

/// RFC 7143 6.2: a request split by the C bit is taken. Each part but the
/// last gets an empty response with a Target Transfer Tag, and each takes
/// its CmdSN.
#[tokio::test(flavor = "current_thread")]
async fn a_split_text_request_is_acknowledged_and_answered() {
    let (runtime, mut client, task) = start_listing_disk(8192).await;

    let Pdu::TextRequest(first) = text_request(0x1a, RESERVED_TTT, SPLIT, b"SendTar") else {
        unreachable!();
    };
    let first = TextRequest {
        immediate: false,
        ..first
    };
    write_pdu(&mut client, &Pdu::TextRequest(first))
        .await
        .expect("text");
    let ack = expect_text_response(&mut client).await;
    assert!(!ack.final_bit && !ack.continue_bit);
    assert_ne!(ack.ttt, RESERVED_TTT);
    assert!(ack.data_segment.is_empty());
    assert_eq!(ack.exp_cmd_sn, 2, "the part took its CmdSN");

    let last = text_request(0x1a, ack.ttt, FINAL, b"gets=All\0");
    write_pdu(&mut client, &last).await.expect("text");
    let answer = expect_text_response(&mut client).await;
    assert!(answer.final_bit);
    assert_eq!(answer.ttt, RESERVED_TTT);
    assert!(lists_disk(&answer.data_segment));
    assert!(take_text_warnings().is_empty());

    log_out(runtime, client, task).await;
}

/// RFC 7143 11.11.1: a request with F clear gets its answer with F clear, and
/// the sequence ends with a request with F set.
#[tokio::test(flavor = "current_thread")]
async fn a_request_with_f_clear_is_answered_and_ends_on_f_set() {
    let (runtime, mut client, task) = start_listing_disk(8192).await;

    let request = text_request(0x1a, RESERVED_TTT, OPEN, b"SendTargets=All\0");
    write_pdu(&mut client, &request).await.expect("text");
    let answer = expect_text_response(&mut client).await;
    assert!(!answer.final_bit && !answer.continue_bit);
    assert_ne!(answer.ttt, RESERVED_TTT);
    assert!(lists_disk(&answer.data_segment));

    let end = text_request(0x1a, answer.ttt, FINAL, b"");
    write_pdu(&mut client, &end).await.expect("text");
    let closing = expect_text_response(&mut client).await;
    assert!(closing.final_bit);
    assert_eq!(closing.ttt, RESERVED_TTT);
    assert!(closing.data_segment.is_empty());

    log_out(runtime, client, task).await;
}

/// RFC 7143 11.10.4: a new request while an answer is pending resets the
/// sequence, and the old tag names nothing after.
#[tokio::test(flavor = "current_thread")]
async fn a_new_request_resets_a_pending_answer() {
    let (runtime, mut client, task) = start_listing_disk(16).await;

    let first = text_request(0x1a, RESERVED_TTT, FINAL, b"SendTargets=All\0");
    write_pdu(&mut client, &first).await.expect("text");
    let pending = expect_text_response(&mut client).await;
    assert!(pending.continue_bit);

    let second = text_request(0x1b, RESERVED_TTT, FINAL, b"SendTargets=All\0");
    write_pdu(&mut client, &second).await.expect("text");
    let fresh = expect_text_response(&mut client).await;
    assert_eq!(fresh.itt, 0x1b);
    assert_eq!(
        fresh.data_segment, pending.data_segment,
        "the answer starts over"
    );

    let stale = text_request(0x1a, pending.ttt, FINAL, b"");
    expect_rejected(&mut client, &stale, REJECT_REASON_INVALID_PDU_FIELD).await;
    assert_eq!(
        take_text_warnings(),
        [format!(
            "text request rejected: ITT 0x1a with TTT 0x{:x} where 0x{:x} was expected",
            pending.ttt, fresh.ttt
        )]
    );

    log_out(runtime, client, task).await;
}

/// A continuation that names no open sequence gets a Reject, and the Session
/// goes on.
#[tokio::test(flavor = "current_thread")]
async fn a_continuation_with_nothing_pending_is_rejected() {
    let (runtime, mut client, task) = start_listing_disk(8192).await;

    let stray = text_request(0x1a, 5, FINAL, b"");
    expect_rejected(&mut client, &stray, REJECT_REASON_INVALID_PDU_FIELD).await;
    assert_eq!(
        take_text_warnings(),
        ["text request rejected: ITT 0x1a with TTT 0x5, which names no open negotiation sequence"]
    );

    write_pdu(&mut client, &text_all(0x1b)).await.expect("text");
    assert!(lists_disk(
        &expect_text_response(&mut client).await.data_segment
    ));

    log_out(runtime, client, task).await;
}

/// RFC 7143 7.3: a continuation with the wrong TTT or ITT, or with text of
/// its own, gets a Reject that leaves the pending answer as it was.
#[tokio::test(flavor = "current_thread")]
async fn a_mismatched_continuation_is_rejected_and_the_answer_goes_on() {
    let (runtime, mut client, task) = start_listing_disk(16).await;

    write_pdu(&mut client, &text_all(0x1a)).await.expect("text");
    let first = expect_text_response(&mut client).await;
    assert!(first.continue_bit);
    let ttt = first.ttt;

    let cases = [
        (
            text_request(0x1a, ttt + 9, FINAL, b""),
            format!(
                "ITT 0x1a with TTT 0x{:x} where 0x{ttt:x} was expected",
                ttt + 9
            ),
        ),
        (
            text_request(0x2b, ttt, FINAL, b""),
            format!("ITT 0x2b with TTT 0x{ttt:x} where ITT 0x1a was expected"),
        ),
        (
            text_request(0x1a, ttt, FINAL, b"X=1\0"),
            "ITT 0x1a continuing an answer with 4 bytes of text".to_owned(),
        ),
    ];
    for (request, cause) in cases {
        expect_rejected(&mut client, &request, REJECT_REASON_INVALID_PDU_FIELD).await;
        assert_eq!(
            take_text_warnings(),
            [format!("text request rejected: {cause}")]
        );
    }

    let next = text_request(0x1a, ttt, FINAL, b"");
    write_pdu(&mut client, &next).await.expect("text");
    let second = expect_text_response(&mut client).await;
    assert_eq!(second.itt, 0x1a);
    assert!(!second.data_segment.is_empty(), "the answer went on");

    log_out(runtime, client, task).await;
}

/// Text that does not parse as keys gets a Reject with reason Invalid PDU
/// field, as on a Normal Session, and the Session goes on.
#[tokio::test(flavor = "current_thread")]
async fn text_that_does_not_parse_is_rejected() {
    let (runtime, mut client, task) = start_listing_disk(8192).await;

    let garbled = text_request(0x1a, RESERVED_TTT, FINAL, b"SendTargets\0");
    expect_rejected(&mut client, &garbled, REJECT_REASON_INVALID_PDU_FIELD).await;
    assert_eq!(
        take_text_warnings(),
        [
            "text request rejected: ITT 0x1a with text that does not parse: \
             invalid PDU: truncated or malformed text key"
        ]
    );

    write_pdu(&mut client, &text_all(0x1b)).await.expect("text");
    assert!(lists_disk(
        &expect_text_response(&mut client).await.data_segment
    ));

    log_out(runtime, client, task).await;
}

/// A split request whose complete text lacks SendTargets gets a Reject with
/// reason Protocol Error. The sequence goes back to before the last part, so
/// the initiator may send that part again.
#[tokio::test(flavor = "current_thread")]
async fn a_refused_last_part_leaves_the_earlier_parts() {
    let (runtime, mut client, task) = start_listing_disk(8192).await;

    write_pdu(
        &mut client,
        &text_request(0x1a, RESERVED_TTT, SPLIT, b"SendTar"),
    )
    .await
    .expect("text");
    let ack = expect_text_response(&mut client).await;

    let wrong = text_request(0x1a, ack.ttt, FINAL, b"Xgets=All\0");
    expect_rejected(&mut client, &wrong, REJECT_REASON_PROTOCOL_ERROR).await;
    assert_eq!(
        take_text_warnings(),
        ["text request rejected: ITT 0x1a without SendTargets"]
    );

    let right = text_request(0x1a, ack.ttt, FINAL, b"gets=All\0");
    write_pdu(&mut client, &right).await.expect("text");
    assert!(lists_disk(
        &expect_text_response(&mut client).await.data_segment
    ));

    log_out(runtime, client, task).await;
}
