use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use std::collections::BTreeSet;

use riscsi_iscsi::{
    ISCSI_VERSION, InitiatorAcl, LoginRequest, LoginResponse, LoginStage, Pdu,
    STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_AUTH_FAILED, STATUS_DETAIL_AUTHORIZATION_FAILED,
    STATUS_DETAIL_SESSION_DOES_NOT_EXIST, STATUS_DETAIL_TGT_NOT_FOUND,
    STATUS_DETAIL_TOO_MANY_CONNECTIONS, TextKeys, decode_pdu, encode_pdu,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::settings::PortalSettings;
use super::tcp::{SocketTcpOptions, TcpSettings};
use super::*;
use crate::pdu_io::{read_pdu, write_pdu};
use crate::runtime::{ControlState, PortalKey};
use crate::target::IncomingConnection;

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

fn keys(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut text = TextKeys::new();
    for (key, value) in pairs {
        text.push(*key, *value);
    }
    text.serialize()
}

fn login_request(stage: LoginStage, next: LoginStage, transit: bool, data: Vec<u8>) -> Pdu {
    Pdu::LoginRequest(LoginRequest {
        transit,
        continue_login: false,
        current_stage: stage,
        next_stage: next,
        version_max: ISCSI_VERSION,
        version_min: ISCSI_VERSION,
        isid: [0x80, 0, 0, 0, 0, 1],
        tsih: 0,
        itt: 1,
        cid: 1,
        cmd_sn: 0,
        exp_stat_sn: 0,
        data_segment: data,
    })
}

async fn expect_login_response(client: &mut TcpStream) -> LoginResponse {
    let pdu = timeout(Duration::from_secs(2), read_pdu(client))
        .await
        .expect("timeout")
        .expect("read")
        .expect("eof");
    match pdu {
        Pdu::LoginResponse(response) => response,
        other => panic!("expected Login Response, got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn accept_any_yields_connection() {
    let portals: RunningPortalMap = Arc::new(StdMutex::new(Default::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), addr.port());
    lock_running(&portals).insert(
        key,
        RunningPortal {
            listener,
            interface: None,
            settings: PortalSettings::default(),
        },
    );

    let connect = tokio::spawn(async move {
        timeout(Duration::from_secs(2), TcpStream::connect(addr))
            .await
            .expect("connect timeout")
            .expect("connect")
    });

    let (accepted_key, result) = timeout(Duration::from_secs(2), accept_any_portal(&portals))
        .await
        .expect("accept timed out");
    assert_eq!(accepted_key, key);
    let (stream, _peer, _nop) = result.expect("accept");
    assert!(stream.nodelay().expect("nodelay query"));
    connect.await.expect("connect join");
}

/// Install a Running portal on a free loopback port with `settings`.
async fn install_portal(portals: &RunningPortalMap, settings: PortalSettings) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    lock_running(portals).insert(
        PortalKey::new(addr.ip(), addr.port()),
        RunningPortal {
            listener,
            interface: None,
            settings,
        },
    );
    addr
}

/// Connect to `addr` and return what `accept_any_portal` gives for it.
async fn accept_from(
    portals: &RunningPortalMap,
    addr: SocketAddr,
) -> (PortalKey, TcpStream, NopConfig) {
    let connect = tokio::spawn(async move {
        timeout(Duration::from_secs(2), TcpStream::connect(addr))
            .await
            .expect("connect timeout")
            .expect("connect")
    });
    let (key, result) = timeout(Duration::from_secs(2), accept_any_portal(portals))
        .await
        .expect("accept timed out");
    let (stream, _peer, nop) = result.expect("accept");
    connect.await.expect("connect join");
    (key, stream, nop)
}

#[tokio::test(flavor = "current_thread")]
async fn accept_sets_the_tcp_settings_of_the_accepting_portal() {
    let portals: RunningPortalMap = Arc::new(StdMutex::new(Default::default()));
    let keepalive_on = install_portal(
        &portals,
        PortalSettings {
            tcp: TcpSettings {
                keepalive_idle: 600,
                keepalive_interval: 20,
                keepalive_count: 4,
                user_timeout: 0,
            },
            ..PortalSettings::default()
        },
    )
    .await;
    let keepalive_off = install_portal(
        &portals,
        PortalSettings {
            tcp: TcpSettings {
                keepalive_idle: 0,
                keepalive_interval: 12345,
                keepalive_count: 5,
                user_timeout: 45,
            },
            ..PortalSettings::default()
        },
    )
    .await;

    let (key, stream, _nop) = accept_from(&portals, keepalive_on).await;
    assert_eq!(key.port, keepalive_on.port());
    assert_eq!(
        SocketTcpOptions::read(stream.as_fd()),
        SocketTcpOptions {
            keepalive: true,
            keepalive_idle: 600,
            keepalive_interval: 20,
            keepalive_count: 4,
            user_timeout_ms: 0,
        }
    );

    let (key, stream, _nop) = accept_from(&portals, keepalive_off).await;
    assert_eq!(key.port, keepalive_off.port());
    let options = SocketTcpOptions::read(stream.as_fd());
    assert!(!options.keepalive);
    assert_ne!(options.keepalive_interval, 12345, "interval set while off");
    assert_eq!(options.user_timeout_ms, 45_000);
}

/// Each connection comes with the NOP-In settings of the portal that
/// accepted it, as they were at accept (ADR-0148).
#[tokio::test(flavor = "current_thread")]
async fn accept_gives_the_nop_settings_of_the_accepting_portal() {
    let portals: RunningPortalMap = Arc::new(StdMutex::new(Default::default()));
    let pinging = PortalSettings {
        nop: NopConfig::from_secs(5, 9).expect("settings"),
        ..PortalSettings::default()
    };
    let pinging_addr = install_portal(&portals, pinging).await;
    let quiet_addr = install_portal(&portals, PortalSettings::default()).await;

    let (_, _pinging_stream, nop) = accept_from(&portals, pinging_addr).await;
    assert_eq!(nop, pinging.nop);
    let (_, _quiet_stream, nop) = accept_from(&portals, quiet_addr).await;
    assert_eq!(nop, NopConfig::default());

    let key = PortalKey::new(pinging_addr.ip(), pinging_addr.port());
    lock_running(&portals)
        .get_mut(&key)
        .expect("pinging portal")
        .settings
        .nop = NopConfig::from_secs(1, 2).expect("later settings");
    let (_, _later_stream, nop) = accept_from(&portals, pinging_addr).await;
    assert_eq!(nop, NopConfig::from_secs(1, 2).expect("later settings"));
}

#[tokio::test(flavor = "current_thread")]
async fn drop_listener_stops_accepts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);

    let result = timeout(Duration::from_millis(500), TcpStream::connect(addr)).await;
    match result {
        Ok(Err(_)) => {}
        Err(_) => {}
        Ok(Ok(_)) => panic!("connect succeeded after listener drop"),
    }
}

#[test]
fn running_portals_empty_tracks_map() {
    let portals: RunningPortalMap = Arc::new(StdMutex::new(Default::default()));
    assert!(running_portals_empty(&portals));
}

#[test]
fn login_completion_failed_is_distinct() {
    assert!(matches!(LoginCompletion::Failed, LoginCompletion::Failed));
}

#[tokio::test(flavor = "current_thread")]
async fn login_task_eof_is_failed() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, client) = tcp_pair().await;
    drop(client);
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let completion = login_task(server, key, NopConfig::default(), peer, runtime).await;
    assert!(matches!(completion, LoginCompletion::Failed));
}

#[tokio::test(flavor = "current_thread")]
async fn login_task_uses_control_state_timeout() {
    let mut state = ControlState::new();
    state.login_timeout = 1;
    let runtime = Arc::new(Mutex::new(state));
    // The pair is built on the real clock: under a paused clock, a connect the
    // kernel finishes late lets tokio jump past the accept timeout.
    let (server, _client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let completion = login_task(server, key, NopConfig::default(), peer, runtime).await;
    // The client sends nothing, so only the login timeout can end the task.
    // Tokio rounds the deadline up to its next 1 ms tick.
    let elapsed = start.elapsed();
    assert!(
        (Duration::from_secs(1)..=Duration::from_millis(1001)).contains(&elapsed),
        "login ended after {elapsed:?}"
    );
    assert!(matches!(completion, LoginCompletion::Failed));
}

#[tokio::test(flavor = "current_thread")]
async fn login_discovery_completes_with_tsih_and_statsn() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, mut client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&runtime),
    ));

    write_pdu(
        &mut client,
        &login_request(
            LoginStage::LoginOperationalNegotiation,
            LoginStage::FullFeaturePhase,
            true,
            keys(&[
                ("InitiatorName", "iqn.example:init"),
                ("SessionType", "Discovery"),
                ("HeaderDigest", "None"),
                ("DataDigest", "None"),
                ("DefaultTime2Wait", "2"),
                ("DefaultTime2Retain", "0"),
            ]),
        ),
    )
    .await
    .expect("write");

    let response = expect_login_response(&mut client).await;
    assert_eq!(response.status_class, 0);
    assert_ne!(response.tsih, 0);
    assert!(response.transit);
    assert_eq!(response.stat_sn, 0);

    let completion = task.await.expect("join");
    match completion {
        LoginCompletion::Discovery {
            tsih,
            stat_sn,
            link,
            initiator_name,
            ..
        } => {
            assert_eq!(tsih, response.tsih);
            assert_eq!(stat_sn, 1);
            assert_eq!(link.exp_cmd_sn().get(), 0);
            assert_eq!(initiator_name, "iqn.example:init");
        }
        other => panic!("expected Discovery, got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn login_normal_completes_when_target_exists() {
    let mut control = ControlState::new();
    let target_name = "iqn.example:disk";
    control.add_target(target_name).expect("add target");
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&runtime),
    ));

    write_pdu(
        &mut client,
        &login_request(
            LoginStage::LoginOperationalNegotiation,
            LoginStage::FullFeaturePhase,
            true,
            keys(&[
                ("InitiatorName", "iqn.example:init"),
                ("TargetName", target_name),
                ("HeaderDigest", "None"),
                ("DataDigest", "None"),
                ("DefaultTime2Wait", "2"),
                ("DefaultTime2Retain", "0"),
            ]),
        ),
    )
    .await
    .expect("write");

    // The final Login Response is the Target thread's to send (ADR-0040).
    let completion = task.await.expect("join");
    match completion {
        LoginCompletion::Normal {
            tsih,
            target_name: name,
            stat_sn,
            exp_cmd_sn,
            responses,
            ..
        } => {
            assert_ne!(tsih, 0);
            assert_eq!(name, target_name);
            assert_eq!(stat_sn, 0, "no Login Response has gone out");
            assert_eq!(exp_cmd_sn, 0);
            let last = responses.last().expect("the final Login Response");
            assert_eq!(last.status_class, 0);
            assert!(last.transit);
            assert_eq!(last.tsih, tsih);
        }
        other => panic!("expected Normal, got {other:?}"),
    }

    let target = runtime.lock().await.targets.remove(target_name);
    if let Some(target) = target {
        target.close().await.expect("close");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn login_normal_missing_target_sends_not_found() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, mut client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(server, key, NopConfig::default(), peer, runtime));

    write_pdu(
        &mut client,
        &login_request(
            LoginStage::LoginOperationalNegotiation,
            LoginStage::FullFeaturePhase,
            true,
            keys(&[
                ("InitiatorName", "iqn.example:init"),
                ("TargetName", "iqn.example:missing"),
            ]),
        ),
    )
    .await
    .expect("write");

    let response = expect_login_response(&mut client).await;
    assert_eq!(response.status_class, STATUS_CLASS_INITIATOR_ERROR);
    assert_eq!(response.status_detail, STATUS_DETAIL_TGT_NOT_FOUND);
    let completion = task.await.expect("join");
    assert!(matches!(completion, LoginCompletion::Failed));
}

/// A Target `iqn.example:disk` whose ACL lists iqn.example:init with the
/// CHAP name `alice` and `secret`, and with a Target credential when
/// `mutual`, on a Login task. Returns the client end and the task.
async fn chap_login(
    secret: &str,
    mutual: bool,
) -> (
    Arc<Mutex<ControlState>>,
    TcpStream,
    tokio::task::JoinHandle<LoginCompletion>,
) {
    let target_name = "iqn.example:disk";
    let mut control = ControlState::new();
    control.add_target(target_name).expect("add target");
    let target = control.targets.get_mut(target_name).expect("target");
    target.set_initiator_acl(acl_of(&["iqn.example:init"]));
    let (_, credentials) = target.credentials_mut();
    let alice = riscsi_iscsi::ChapSecret::new(secret.to_owned()).expect("secret");
    let alice = riscsi_iscsi::ChapCredential::new("alice".into(), alice).expect("credential");
    credentials.set_initiator("iqn.example:init", alice);
    if mutual {
        let disk = riscsi_iscsi::ChapSecret::new("target-secret".into()).expect("secret");
        let disk = riscsi_iscsi::ChapCredential::new("disk".into(), disk).expect("credential");
        credentials.set_target(disk);
    }
    let runtime = Arc::new(Mutex::new(control));
    let (server, client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&runtime),
    ));
    (runtime, client, task)
}

/// Sends a Security Negotiation request of `pairs` and returns the answer.
async fn security_step(
    client: &mut TcpStream,
    transit: bool,
    pairs: &[(&str, &str)],
) -> LoginResponse {
    security_step_on(client, ([0x80, 0, 0, 0, 0, 1], 0), transit, pairs).await
}

/// [`security_step`] with the ISID and TSIH of `session`.
async fn security_step_on(
    client: &mut TcpStream,
    (isid, tsih): ([u8; 6], u16),
    transit: bool,
    pairs: &[(&str, &str)],
) -> LoginResponse {
    let mut pdu = login_request(
        LoginStage::SecurityNegotiation,
        LoginStage::LoginOperationalNegotiation,
        transit,
        keys(pairs),
    );
    let Pdu::LoginRequest(ref mut request) = pdu else {
        unreachable!();
    };
    request.isid = isid;
    request.tsih = tsih;
    write_pdu(client, &pdu).await.expect("write");
    expect_login_response(client).await
}

/// Runs the CHAP exchange up to the challenge and returns `CHAP_I` and the
/// bytes of `CHAP_C`.
async fn challenge_of(client: &mut TcpStream) -> (u8, Vec<u8>) {
    let first = [
        ("InitiatorName", "iqn.example:init"),
        ("TargetName", "iqn.example:disk"),
        ("AuthMethod", "CHAP,None"),
    ];
    challenge_on(client, ([0x80, 0, 0, 0, 0, 1], 0), &first).await
}

/// [`challenge_of`] on `session`, opened by a request of `first`.
async fn challenge_on(
    client: &mut TcpStream,
    session: ([u8; 6], u16),
    first: &[(&str, &str)],
) -> (u8, Vec<u8>) {
    let offered = security_step_on(client, session, false, first).await;
    let text = TextKeys::parse(&offered.data_segment).expect("text");
    assert_eq!(text.lookup("AuthMethod"), Some("CHAP"));
    let challenged = security_step_on(client, session, false, &[("CHAP_A", "5")]).await;
    let text = TextKeys::parse(&challenged.data_segment).expect("text");
    let identifier = text
        .lookup("CHAP_I")
        .and_then(|id| id.parse().ok())
        .expect("CHAP_I");
    let challenge = text
        .lookup("CHAP_C")
        .and_then(riscsi_iscsi::text::decode_binary)
        .expect("CHAP_C");
    assert_eq!(challenge.len(), riscsi_iscsi::CHALLENGE_LEN);
    (identifier, challenge)
}

#[tokio::test(flavor = "current_thread")]
async fn a_chap_login_with_the_right_secret_completes_with_its_chap_name() {
    let (runtime, mut client, task) = chap_login("alice-secret-1", true).await;
    let (identifier, challenge) = challenge_of(&mut client).await;
    let response =
        riscsi_iscsi::ChapAlgorithm::Md5.response(identifier, b"alice-secret-1", &challenge);
    let response = riscsi_iscsi::text::encode_hex(&response);
    let ours = [0x5a_u8; 16];
    let ours_hex = riscsi_iscsi::text::encode_hex(&ours);
    let authenticated = security_step(
        &mut client,
        true,
        &[
            ("CHAP_N", "alice"),
            ("CHAP_R", response.as_str()),
            ("CHAP_I", "9"),
            ("CHAP_C", ours_hex.as_str()),
        ],
    )
    .await;
    assert_eq!(authenticated.status_class, 0);
    assert!(authenticated.transit);
    let text = TextKeys::parse(&authenticated.data_segment).expect("text");
    assert_eq!(text.lookup("CHAP_N"), Some("disk"));
    let expected = riscsi_iscsi::ChapAlgorithm::Md5.response(9, b"target-secret", &ours);
    assert_eq!(
        text.lookup("CHAP_R"),
        Some(riscsi_iscsi::text::encode_hex(&expected).as_str())
    );

    write_pdu(
        &mut client,
        &login_request(
            LoginStage::LoginOperationalNegotiation,
            LoginStage::FullFeaturePhase,
            true,
            keys(&[("DefaultTime2Wait", "2"), ("DefaultTime2Retain", "0")]),
        ),
    )
    .await
    .expect("write");
    let completion = timeout(Duration::from_secs(5), task)
        .await
        .expect("login task timed out")
        .expect("join");
    let LoginCompletion::Normal { chap_name, .. } = completion else {
        panic!("expected Normal, got {completion:?}");
    };
    assert_eq!(chap_name.as_deref(), Some("alice"));
    let target = runtime.lock().await.targets.remove("iqn.example:disk");
    target.expect("target").close().await.expect("close");
}

#[tokio::test(flavor = "current_thread")]
async fn a_chap_login_with_a_wrong_secret_is_authentication_failure() {
    let (runtime, mut client, task) = chap_login("alice-secret-1", false).await;
    let (identifier, challenge) = challenge_of(&mut client).await;
    let response =
        riscsi_iscsi::ChapAlgorithm::Md5.response(identifier, b"wrong-secret-1", &challenge);
    let response = riscsi_iscsi::text::encode_hex(&response);
    let refused = security_step(
        &mut client,
        true,
        &[("CHAP_N", "alice"), ("CHAP_R", response.as_str())],
    )
    .await;
    assert_eq!(refused.status_class, STATUS_CLASS_INITIATOR_ERROR);
    assert_eq!(refused.status_detail, STATUS_DETAIL_AUTH_FAILED);
    let completion = task.await.expect("join");
    assert!(matches!(completion, LoginCompletion::Failed));
    let target = runtime.lock().await.targets.remove("iqn.example:disk");
    target.expect("target").close().await.expect("close");
}

#[tokio::test(flavor = "current_thread")]
async fn a_chap_only_offer_without_a_credential_is_authentication_failure() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, mut client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(server, key, NopConfig::default(), peer, runtime));
    let response = security_step(
        &mut client,
        true,
        &[
            ("InitiatorName", "iqn.example:init"),
            ("AuthMethod", "CHAP"),
        ],
    )
    .await;
    assert_eq!(response.status_detail, STATUS_DETAIL_AUTH_FAILED);
    let completion = task.await.expect("join");
    assert!(matches!(completion, LoginCompletion::Failed));
}

#[tokio::test(flavor = "current_thread")]
async fn close_all_aborts_login_task() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let (server, _client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(login_task(server, key, NopConfig::default(), peer, runtime));
    tasks.abort_all();
    let result = tasks.join_next().await.expect("join");
    assert!(result.unwrap_err().is_cancelled());
}

#[test]
fn encode_decode_used_by_helpers() {
    let pdu = login_request(
        LoginStage::SecurityNegotiation,
        LoginStage::SecurityNegotiation,
        false,
        Vec::new(),
    );
    let wire = encode_pdu(&pdu).expect("encode");
    assert_eq!(decode_pdu(&wire).expect("decode"), pdu);
}

/// Log in on `tsih` for a Target with one live Session (TSIH 1, ISID all zero,
/// InitiatorName `iqn.example:init`) and return the status detail.
/// A login on `tsih` and `isid` of a Target whose one Session, TSIH 1 with
/// ISID 0, expects CmdSN 7 and takes `max_connections`. Returns the Login
/// Response the initiator gets, after Main has handed a non-leading login
/// to the Target thread.
async fn reply_for_tsih(tsih: u16, isid: [u8; 6], max_connections: u16) -> LoginResponse {
    let target_name = "iqn.example:disk";
    let mut control = ControlState::new();
    control.add_target(target_name).expect("add target");
    let (local, _peer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
    local.set_nonblocking(true).expect("nonblocking");
    let mut incoming = IncomingConnection::with_defaults(0, target_name, local.into());
    incoming.max_recv_data_segment_length = 4096;
    incoming.exp_cmd_sn = 7;
    incoming.max_connections = max_connections;
    control
        .targets
        .get(target_name)
        .expect("target")
        .add_connection(incoming)
        .await
        .expect("add connection");
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&runtime),
    ));

    let mut pdu = login_request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("TargetName", target_name),
        ]),
    );
    let Pdu::LoginRequest(ref mut request) = pdu else {
        unreachable!();
    };
    request.tsih = tsih;
    request.isid = isid;
    request.cmd_sn = 3;
    write_pdu(&mut client, &pdu).await.expect("write");

    let completion = task.await.expect("join");
    let joins = matches!(completion, LoginCompletion::Join { .. });
    let mut discovery = tokio::task::JoinSet::new();
    crate::runtime::handle_login_completion(completion, &runtime, &mut discovery).await;
    let response = expect_login_response(&mut client).await;
    assert_eq!(response.tsih, tsih, "the request's TSIH");
    assert_eq!(
        joins,
        (tsih, isid) == (1, [0; 6]),
        "only the live Session is joined"
    );
    let target = runtime.lock().await.targets.remove(target_name);
    target.expect("target").close().await.expect("close");
    response
}

/// An Initiator ACL of `names`, which need not be valid iSCSI names here.
fn acl_of(names: &[&str]) -> InitiatorAcl {
    InitiatorAcl::Names(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<BTreeSet<_>>(),
    )
}

/// A login from iqn.example:init with ISID 0 on `tsih`, to a Target whose
/// Initiator ACL is `acl` and whose one Session, TSIH 1 with ISID 0, is that
/// initiator's and takes two Connections. Returns the Login Response the
/// initiator gets, and how many Connections the Target holds afterwards.
async fn reply_under_acl(acl: InitiatorAcl, tsih: u16) -> (LoginResponse, usize) {
    let target_name = "iqn.example:disk";
    let mut control = ControlState::new();
    control.add_target(target_name).expect("add target");
    let (local, _peer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
    local.set_nonblocking(true).expect("nonblocking");
    let mut incoming = IncomingConnection::with_defaults(0, target_name, local.into());
    incoming.max_recv_data_segment_length = 4096;
    incoming.max_connections = 2;
    let target = control.targets.get_mut(target_name).expect("target");
    target
        .add_connection(incoming)
        .await
        .expect("add connection");
    target.set_initiator_acl(acl);
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&runtime),
    ));

    let mut pdu = login_request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("TargetName", target_name),
        ]),
    );
    let Pdu::LoginRequest(ref mut request) = pdu else {
        unreachable!();
    };
    request.tsih = tsih;
    request.isid = [0; 6];
    write_pdu(&mut client, &pdu).await.expect("write");

    let completion = timeout(Duration::from_secs(5), task)
        .await
        .expect("login task timed out")
        .expect("join");
    let mut discovery = tokio::task::JoinSet::new();
    crate::runtime::handle_login_completion(completion, &runtime, &mut discovery).await;
    let response = expect_login_response(&mut client).await;
    let target = runtime.lock().await.targets.remove(target_name);
    let target = target.expect("target");
    let connections =
        crate::target::connection_addresses(&target.sessions().await.expect("sessions")).len();
    target.close().await.expect("close");
    (response, connections)
}

#[tokio::test(flavor = "current_thread")]
async fn a_new_session_from_an_unauthorized_initiator_is_refused() {
    for acl in [acl_of(&["iqn.example:other"]), acl_of(&[])] {
        // TSIH 0 with the live Session's ISID would reinstate it.
        let (response, connections) = reply_under_acl(acl, 0).await;
        assert_eq!(response.status_class, STATUS_CLASS_INITIATOR_ERROR);
        assert_eq!(response.status_detail, STATUS_DETAIL_AUTHORIZATION_FAILED);
        assert_eq!(response.tsih, 0);
        assert_eq!(connections, 1, "the live Session is not reinstated");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_join_from_an_initiator_no_longer_authorized_is_refused() {
    let (response, connections) = reply_under_acl(acl_of(&["iqn.example:other"]), 1).await;
    assert_eq!(response.status_class, STATUS_CLASS_INITIATOR_ERROR);
    assert_eq!(
        response.status_detail, STATUS_DETAIL_AUTHORIZATION_FAILED,
        "the ACL, not the Session's room or TSIH"
    );
    assert_eq!(connections, 1, "the live Session keeps its Connection");
}

#[tokio::test(flavor = "current_thread")]
async fn an_authorized_initiator_joins() {
    for acl in [InitiatorAcl::Any, acl_of(&["iqn.example:init"])] {
        let (response, connections) = reply_under_acl(acl, 1).await;
        assert_eq!(response.status_class, riscsi_iscsi::STATUS_CLASS_SUCCESS);
        assert_eq!(response.tsih, 1);
        assert_eq!(connections, 2);
    }
}

async fn status_for_tsih(tsih: u16, isid: [u8; 6]) -> u8 {
    let response = reply_for_tsih(tsih, isid, 1).await;
    assert_eq!(response.status_class, STATUS_CLASS_INITIATOR_ERROR);
    response.status_detail
}

#[tokio::test(flavor = "current_thread")]
async fn login_on_a_full_session_is_too_many_connections() {
    assert_eq!(
        status_for_tsih(1, [0; 6]).await,
        STATUS_DETAIL_TOO_MANY_CONNECTIONS
    );
}

#[tokio::test(flavor = "current_thread")]
async fn login_on_a_live_tsih_joins_with_the_sessions_window() {
    let response = reply_for_tsih(1, [0; 6], 2).await;
    assert_eq!(response.status_class, riscsi_iscsi::STATUS_CLASS_SUCCESS);
    assert!(response.transit);
    assert_eq!(response.next_stage, LoginStage::FullFeaturePhase);
    assert_eq!(response.tsih, 1);
    let window = u32::try_from(crate::target::DEFAULT_TASK_QUEUE_LENGTH).expect("window");
    assert_eq!(
        (response.exp_cmd_sn, response.max_cmd_sn),
        (7, 6 + window),
        "the Session's, not the login's CmdSN 3"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn login_on_an_unknown_tsih_is_session_does_not_exist() {
    assert_eq!(
        status_for_tsih(9, [0; 6]).await,
        STATUS_DETAIL_SESSION_DOES_NOT_EXIST
    );
}

#[tokio::test(flavor = "current_thread")]
async fn login_on_another_isids_tsih_is_session_does_not_exist() {
    assert_eq!(
        status_for_tsih(1, [1; 6]).await,
        STATUS_DETAIL_SESSION_DOES_NOT_EXIST
    );
}

/// A listener on one loopback address, and Connections to it, so that
/// Discovery logins share a TargetAddress.
struct OneAddress {
    listener: TcpListener,
}

impl OneAddress {
    async fn bind() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        Self { listener }
    }

    async fn connect(&self) -> (TcpStream, TcpStream) {
        let addr = self.listener.local_addr().expect("local addr");
        let connect = tokio::spawn(async move {
            timeout(Duration::from_secs(2), TcpStream::connect(addr))
                .await
                .expect("connect timeout")
                .expect("connect")
        });
        let (server, _) = timeout(Duration::from_secs(2), self.listener.accept())
            .await
            .expect("accept timed out")
            .expect("accept");
        (server, connect.await.expect("connect join"))
    }
}

/// Start a Login task on `server` and send it a one-PDU Discovery login of
/// `iqn.example:init` with `isid`.
async fn start_discovery_login(
    runtime: &Arc<Mutex<ControlState>>,
    server: TcpStream,
    client: &mut TcpStream,
    isid: [u8; 6],
) -> tokio::task::JoinHandle<LoginCompletion> {
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(runtime),
    ));
    let mut pdu = login_request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("SessionType", "Discovery"),
            ("DefaultTime2Wait", "2"),
            ("DefaultTime2Retain", "0"),
        ]),
    );
    let Pdu::LoginRequest(ref mut request) = pdu else {
        unreachable!();
    };
    request.isid = isid;
    write_pdu(client, &pdu).await.expect("write");
    task
}

async fn completion_of(task: tokio::task::JoinHandle<LoginCompletion>) -> LoginCompletion {
    timeout(Duration::from_secs(2), task)
        .await
        .expect("the Login task ends")
        .expect("join")
}

async fn live_discovery_sessions(runtime: &Arc<Mutex<ControlState>>) -> usize {
    runtime.lock().await.discovery_sessions().len()
}

#[tokio::test(flavor = "current_thread")]
async fn a_discovery_login_with_a_live_name_isid_and_address_reinstates() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let address = OneAddress::bind().await;
    let isid = [0x80, 0, 0, 0, 0, 7];

    let (server, mut old_client) = address.connect().await;
    let task = start_discovery_login(&runtime, server, &mut old_client, isid).await;
    let old_response = expect_login_response(&mut old_client).await;
    let old = completion_of(task).await;
    assert!(matches!(old, LoginCompletion::Discovery { .. }));
    assert_eq!(live_discovery_sessions(&runtime).await, 1);

    let (server, mut new_client) = address.connect().await;
    let task = start_discovery_login(&runtime, server, &mut new_client, isid).await;
    assert!(
        timeout(Duration::from_millis(100), read_pdu(&mut new_client))
            .await
            .is_err(),
        "no final Login Response while the old Connection is open"
    );
    // The Discovery Session task would close the Connection; here its owner does.
    drop(old);
    let eof = timeout(Duration::from_secs(2), read_pdu(&mut old_client))
        .await
        .expect("the old Connection closes");
    assert!(
        matches!(eof, Ok(None)),
        "no Logout Response, no Async Message"
    );

    let new_response = expect_login_response(&mut new_client).await;
    assert_eq!(new_response.status_class, 0);
    assert!(new_response.transit);
    assert_ne!(new_response.tsih, 0);
    assert_ne!(new_response.tsih, old_response.tsih, "a new Session");
    let new = completion_of(task).await;
    assert!(matches!(new, LoginCompletion::Discovery { .. }));
    assert_eq!(live_discovery_sessions(&runtime).await, 1);
    drop(new);
    assert_eq!(live_discovery_sessions(&runtime).await, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_discovery_login_on_another_address_or_isid_reinstates_nothing() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let address = OneAddress::bind().await;
    let other_address = OneAddress::bind().await;
    let isid = [0x80, 0, 0, 0, 0, 7];
    let other_isid = [0x80, 0, 0, 0, 0, 8];

    let mut live = Vec::new();
    for (address, isid) in [
        (&address, isid),
        (&other_address, isid),
        (&address, other_isid),
    ] {
        let (server, mut client) = address.connect().await;
        let task = start_discovery_login(&runtime, server, &mut client, isid).await;
        let response = expect_login_response(&mut client).await;
        assert_eq!(response.status_class, 0);
        live.push((client, completion_of(task).await));
    }
    assert_eq!(live_discovery_sessions(&runtime).await, 3);
    let tsihs: Vec<u16> = live
        .iter()
        .map(|(_client, completion)| match completion {
            LoginCompletion::Discovery { tsih, .. } => *tsih,
            other => panic!("expected Discovery, got {other:?}"),
        })
        .collect();
    assert_eq!(tsihs, [1, 2, 3]);
}

/// A live Discovery Session of `iqn.example:init`, with CID 1 and ExpCmdSN 5.
struct LiveDiscovery {
    runtime: Arc<Mutex<ControlState>>,
    address: OneAddress,
    isid: [u8; 6],
    tsih: u16,
    client: TcpStream,
    completion: LoginCompletion,
}

async fn live_discovery() -> LiveDiscovery {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let address = OneAddress::bind().await;
    let isid = [0x80, 0, 0, 0, 0, 7];
    let (server, mut client) = address.connect().await;
    let task = start_discovery_login(&runtime, server, &mut client, isid).await;
    let tsih = expect_login_response(&mut client).await.tsih;
    let completion = completion_of(task).await;
    let LoginCompletion::Discovery { link, .. } = &completion else {
        panic!("expected Discovery, got {completion:?}");
    };
    link.exp_cmd_sn().set(5);
    LiveDiscovery {
        runtime,
        address,
        isid,
        tsih,
        client,
        completion,
    }
}

/// Send a non-leading login with no TargetName on `tsih` and `cid`, with
/// `extra` keys and CmdSN 3, to a new Connection at `address`.
async fn start_discovery_join(
    live: &LiveDiscovery,
    address: &OneAddress,
    (tsih, cid): (u16, u16),
    extra: &[(&str, &str)],
) -> (TcpStream, tokio::task::JoinHandle<LoginCompletion>) {
    let (server, mut client) = address.connect().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&live.runtime),
    ));
    let mut pairs = vec![("InitiatorName", "iqn.example:init")];
    pairs.extend_from_slice(extra);
    let mut pdu = login_request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        keys(&pairs),
    );
    let Pdu::LoginRequest(ref mut request) = pdu else {
        unreachable!();
    };
    request.isid = live.isid;
    request.tsih = tsih;
    request.cid = cid;
    request.cmd_sn = 3;
    write_pdu(&mut client, &pdu).await.expect("write");
    (client, task)
}

/// The status of a refused non-leading login, which leaves the Session.
async fn discovery_join_refusal(
    live: &LiveDiscovery,
    address: &OneAddress,
    (tsih, cid): (u16, u16),
    extra: &[(&str, &str)],
) -> (u8, u8) {
    let (mut client, task) = start_discovery_join(live, address, (tsih, cid), extra).await;
    let response = expect_login_response(&mut client).await;
    assert_eq!(response.tsih, tsih, "the request's TSIH");
    assert!(matches!(completion_of(task).await, LoginCompletion::Failed));
    assert_eq!(live_discovery_sessions(&live.runtime).await, 1);
    (response.status_class, response.status_detail)
}

#[tokio::test(flavor = "current_thread")]
async fn a_login_on_a_live_discovery_tsih_and_cid_reinstates_the_connection() {
    let mut live = live_discovery().await;
    let (mut client, task) = start_discovery_join(&live, &live.address, (live.tsih, 1), &[]).await;
    assert!(
        timeout(Duration::from_millis(100), read_pdu(&mut client))
            .await
            .is_err(),
        "no final Login Response while the old Connection is open"
    );
    // The Discovery Session task would close the Connection; here its owner does.
    drop(live.completion);
    let eof = timeout(Duration::from_secs(2), read_pdu(&mut live.client))
        .await
        .expect("the old Connection closes");
    assert!(
        matches!(eof, Ok(None)),
        "no Logout Response, no Async Message"
    );

    let response = expect_login_response(&mut client).await;
    assert_eq!(response.status_class, 0);
    assert!(response.transit);
    assert_eq!(response.tsih, live.tsih, "the same Session");
    assert_eq!(
        (response.exp_cmd_sn, response.max_cmd_sn),
        (5, 5),
        "the Session's, not the login's CmdSN 3"
    );
    match completion_of(task).await {
        LoginCompletion::Discovery {
            tsih, cid, link, ..
        } => {
            assert_eq!((tsih, cid), (live.tsih, 1));
            assert_eq!(link.exp_cmd_sn().get(), 5);
            assert_eq!(live_discovery_sessions(&live.runtime).await, 1);
        }
        other => panic!("expected Discovery, got {other:?}"),
    }
    assert_eq!(live_discovery_sessions(&live.runtime).await, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_login_on_a_live_discovery_tsih_and_another_cid_is_too_many_connections() {
    let live = live_discovery().await;
    assert_eq!(
        discovery_join_refusal(&live, &live.address, (live.tsih, 2), &[]).await,
        (
            STATUS_CLASS_INITIATOR_ERROR,
            STATUS_DETAIL_TOO_MANY_CONNECTIONS
        )
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_login_on_a_discovery_tsih_with_no_session_does_not_exist() {
    let live = live_discovery().await;
    let no_session = (
        STATUS_CLASS_INITIATOR_ERROR,
        STATUS_DETAIL_SESSION_DOES_NOT_EXIST,
    );
    assert_eq!(
        discovery_join_refusal(&live, &live.address, (live.tsih + 1, 1), &[]).await,
        no_session,
        "another TSIH"
    );
    let elsewhere = OneAddress::bind().await;
    assert_eq!(
        discovery_join_refusal(&live, &elsewhere, (live.tsih, 1), &[]).await,
        no_session,
        "another TargetAddress"
    );
    let named = [("TargetName", "iqn.example:disk")];
    assert_eq!(
        discovery_join_refusal(&live, &live.address, (live.tsih, 1), &named).await,
        (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_TGT_NOT_FOUND),
        "a TargetName addresses a Normal Session"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn session_type_on_a_live_discovery_tsih_fails_the_login() {
    let live = live_discovery().await;
    let session_type = [("SessionType", "Discovery")];
    assert_eq!(
        discovery_join_refusal(&live, &live.address, (live.tsih, 1), &session_type).await,
        (STATUS_CLASS_INITIATOR_ERROR, 0x00),
        "a Leading Only key on a non-leading login"
    );
}

/// Gives `iqn.example:init` a Discovery credential with the CHAP name
/// `alice`, and Discovery a Target credential named `portal` when `mutual`.
fn set_discovery_credentials(control: &mut ControlState, secret: &str, mutual: bool) {
    let credentials = &mut control.discovery_credentials;
    let alice = riscsi_iscsi::ChapSecret::new(secret.to_owned()).expect("secret");
    let alice = riscsi_iscsi::ChapCredential::new("alice".into(), alice).expect("credential");
    credentials.set_initiator("iqn.example:init", alice);
    if mutual {
        let portal = riscsi_iscsi::ChapSecret::new("target-secret".into()).expect("secret");
        let portal =
            riscsi_iscsi::ChapCredential::new("portal".into(), portal).expect("credential");
        credentials.set_target(portal);
    }
}

/// The hex `CHAP_R` of `secret` for `identifier` and `challenge`.
fn chap_response(identifier: u8, secret: &[u8], challenge: &[u8]) -> String {
    let response = riscsi_iscsi::ChapAlgorithm::Md5.response(identifier, secret, challenge);
    riscsi_iscsi::text::encode_hex(&response)
}

const DISCOVERY_CHAP_OFFER: [(&str, &str); 3] = [
    ("InitiatorName", "iqn.example:init"),
    ("SessionType", "Discovery"),
    ("AuthMethod", "CHAP,None"),
];

#[tokio::test(flavor = "current_thread")]
async fn a_discovery_login_with_a_credential_authenticates_both_ways() {
    let mut control = ControlState::new();
    set_discovery_credentials(&mut control, "alice-secret-1", true);
    let runtime = Arc::new(Mutex::new(control));
    let (server, mut client) = tcp_pair().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&runtime),
    ));
    let session = ([0x80, 0, 0, 0, 0, 1], 0);

    let (identifier, challenge) = challenge_on(&mut client, session, &DISCOVERY_CHAP_OFFER).await;
    let response = chap_response(identifier, b"alice-secret-1", &challenge);
    let ours = [0x5a_u8; 16];
    let ours_hex = riscsi_iscsi::text::encode_hex(&ours);
    let authenticated = security_step_on(
        &mut client,
        session,
        true,
        &[
            ("CHAP_N", "alice"),
            ("CHAP_R", response.as_str()),
            ("CHAP_I", "9"),
            ("CHAP_C", ours_hex.as_str()),
        ],
    )
    .await;
    assert_eq!(authenticated.status_class, 0);
    assert!(authenticated.transit);
    let text = TextKeys::parse(&authenticated.data_segment).expect("text");
    assert_eq!(text.lookup("CHAP_N"), Some("portal"));
    let expected = chap_response(9, b"target-secret", &ours);
    assert_eq!(text.lookup("CHAP_R"), Some(expected.as_str()));

    write_pdu(
        &mut client,
        &login_request(
            LoginStage::LoginOperationalNegotiation,
            LoginStage::FullFeaturePhase,
            true,
            keys(&[("DefaultTime2Wait", "2"), ("DefaultTime2Retain", "0")]),
        ),
    )
    .await
    .expect("write");
    let done = expect_login_response(&mut client).await;
    assert_eq!(done.status_class, 0);
    let completion = completion_of(task).await;
    assert!(
        matches!(completion, LoginCompletion::Discovery { .. }),
        "{completion:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_discovery_login_with_a_wrong_secret_or_none_is_authentication_failure() {
    let mut control = ControlState::new();
    set_discovery_credentials(&mut control, "alice-secret-1", false);
    let runtime = Arc::new(Mutex::new(control));
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let session = ([0x80, 0, 0, 0, 0, 1], 0);

    let (server, mut client) = tcp_pair().await;
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&runtime),
    ));
    let (identifier, challenge) = challenge_on(&mut client, session, &DISCOVERY_CHAP_OFFER).await;
    let response = chap_response(identifier, b"wrong-secret-1", &challenge);
    let refused = security_step_on(
        &mut client,
        session,
        true,
        &[("CHAP_N", "alice"), ("CHAP_R", response.as_str())],
    )
    .await;
    assert_eq!(
        (refused.status_class, refused.status_detail),
        (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_AUTH_FAILED)
    );
    assert!(matches!(completion_of(task).await, LoginCompletion::Failed));

    let (server, mut client) = tcp_pair().await;
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&runtime),
    ));
    let refused = security_step_on(
        &mut client,
        session,
        true,
        &[
            ("InitiatorName", "iqn.example:init"),
            ("SessionType", "Discovery"),
            ("AuthMethod", "None"),
        ],
    )
    .await;
    assert_eq!(
        (refused.status_class, refused.status_detail),
        (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_AUTH_FAILED),
        "a name with a Discovery credential must use CHAP"
    );
    assert!(matches!(completion_of(task).await, LoginCompletion::Failed));
    assert_eq!(live_discovery_sessions(&runtime).await, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_discovery_connection_that_authenticates_otherwise_than_its_session_is_refused() {
    // A Session that logged in with None, before its name gained a
    // Discovery credential.
    let live = live_discovery().await;
    set_discovery_credentials(&mut *live.runtime.lock().await, "alice-secret-1", false);

    let (server, mut client) = live.address.connect().await;
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let peer = server.peer_addr().expect("peer");
    let task = tokio::spawn(login_task(
        server,
        key,
        NopConfig::default(),
        peer,
        Arc::clone(&live.runtime),
    ));
    let session = (live.isid, live.tsih);
    let offer = [
        ("InitiatorName", "iqn.example:init"),
        ("AuthMethod", "CHAP"),
    ];
    let (identifier, challenge) = challenge_on(&mut client, session, &offer).await;
    let response = chap_response(identifier, b"alice-secret-1", &challenge);
    let authenticated = security_step_on(
        &mut client,
        session,
        true,
        &[("CHAP_N", "alice"), ("CHAP_R", response.as_str())],
    )
    .await;
    assert_eq!(authenticated.status_class, 0, "CHAP itself succeeds");
    let mut pdu = login_request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        Vec::new(),
    );
    let Pdu::LoginRequest(ref mut request) = pdu else {
        unreachable!();
    };
    request.isid = live.isid;
    request.tsih = live.tsih;
    write_pdu(&mut client, &pdu).await.expect("write");
    let refused = expect_login_response(&mut client).await;
    assert_eq!(
        (refused.status_class, refused.status_detail),
        (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_AUTH_FAILED)
    );
    assert!(matches!(completion_of(task).await, LoginCompletion::Failed));
    assert_eq!(
        live_discovery_sessions(&live.runtime).await,
        1,
        "the Session stays"
    );
}

#[test]
fn a_login_origin_names_the_peer_and_the_portal() {
    let origin = LoginOrigin {
        peer: "127.0.0.1:50000".parse().expect("peer"),
        portal: PortalKey::new("127.0.0.1".parse().expect("address"), 3260),
    };
    assert_eq!(
        origin.to_string(),
        "from 127.0.0.1:50000 on portal 127.0.0.1:3260"
    );
}

#[test]
fn login_progress_starts_with_no_request() {
    let progress = LoginProgress::default();
    assert!(!progress.requested);
    assert_eq!(progress.target, None);
    assert_eq!(progress.initiator, None);
}

#[test]
fn login_progress_keeps_the_names_a_request_declared() {
    let challenge = crate::random::chap_challenge().expect("challenge");
    let mut sm = LoginStateMachine::new(challenge);
    let mut progress = LoginProgress::default();
    let request = login_request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        false,
        keys(&[
            ("InitiatorName", "iqn.2026-12.org.example:init"),
            ("TargetName", "iqn.2026-12.org.example:target"),
        ]),
    );
    let _ = sm.step(&request, None);
    progress.note(&sm);
    assert!(progress.requested);
    assert_eq!(
        progress.target.as_deref(),
        Some("iqn.2026-12.org.example:target")
    );
    assert_eq!(
        progress.initiator.as_deref(),
        Some("iqn.2026-12.org.example:init")
    );
}

/// A warning names the TargetName, escaped, then `discovery` for a Discovery
/// login, and `(none)` for a login that named neither (ADR-0143).
#[test]
fn a_login_is_named_by_what_it_asked_for() {
    let cases = [
        (
            Some("iqn.2026-12.com.example:disk"),
            SessionKind::Normal,
            "iqn.2026-12.com.example:disk",
        ),
        (Some("disk\nforged"), SessionKind::Normal, "disk\\nforged"),
        (None, SessionKind::Discovery, "discovery"),
        (None, SessionKind::Normal, "(none)"),
    ];
    for (target, kind, named) in cases {
        assert_eq!(LoginAim::from_seen(target, kind).to_string(), named);
    }
}
