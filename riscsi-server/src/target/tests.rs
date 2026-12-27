use super::command::TargetCommand;
use super::*;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use riscsi_blockdev::{BlockDevice, BlockDeviceName, RawFileBlockDevice, RawFileBlockDeviceConfig};
use uring::IORING_MAX_REG_BUFFERS;

#[test]
fn default_caps_validate() {
    TargetCaps::default().validate().expect("defaults");
}

#[test]
fn caps_reject_zero_fields() {
    let caps = TargetCaps {
        task_queue_length: 0,
        ..TargetCaps::default()
    };
    assert!(caps.validate().unwrap_err().contains("task_queue_length"));

    let caps = TargetCaps {
        max_tcp_connections: 0,
        ..TargetCaps::default()
    };
    assert!(caps.validate().unwrap_err().contains("max_tcp_connections"));
}

/// The daemon value is one a Target may declare: 512 to 2^24 - 1 (RFC 7143
/// 13.12, ADR-0042).
#[test]
fn caps_take_max_recv_data_segment_length_in_its_range() {
    for (bytes, valid) in [
        (0, false),
        (511, false),
        (512, true),
        (16_777_215, true),
        (16_777_216, false),
    ] {
        let caps = TargetCaps {
            max_recv_data_segment_length: bytes,
            ..TargetCaps::default()
        };
        match caps.validate() {
            Ok(()) => assert!(valid, "{bytes} accepted"),
            Err(message) => {
                assert!(!valid, "{bytes} refused: {message}");
                assert_eq!(
                    message,
                    "max_recv_data_segment_length must be between 512 and 16777215"
                );
            }
        }
    }
}

#[test]
fn caps_reject_region_budget_that_cannot_fit() {
    let caps = TargetCaps {
        task_queue_length: 1,
        max_tcp_connections: ((IORING_MAX_REG_BUFFERS - 1 - MEDIUM_REGION_CAP as usize) / 3) + 1,
        max_recv_data_segment_length: DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH,
    };
    let err = caps.validate().unwrap_err();
    assert!(err.contains("region budget"), "{err}");
}

#[test]
fn spawn_has_admin_lun0_and_capacities() {
    let target = Target::spawn(
        "iqn.2026-01.com.example:t0",
        TargetCaps::default(),
        InquiryIdentityDefaults::default(),
    );
    let status = target
        .call_blocking(|reply| TargetCommand::Status { reply })
        .expect("status");
    assert_eq!(status.lun_count, 1);
    assert!(status.luns[0].administrative);
    assert_eq!(status.task_slots_total, DEFAULT_TASK_QUEUE_LENGTH);
    assert_eq!(status.connection_slots_total, DEFAULT_MAX_TCP_CONNECTIONS);
    target.close_blocking().expect("close");
}

#[tokio::test(flavor = "current_thread")]
async fn close_joins_off_runtime() {
    let target = Target::spawn(
        "iqn.2026-01.com.example:async-close",
        TargetCaps::default(),
        InquiryIdentityDefaults::default(),
    );
    target.close().await.expect("close");
}

#[test]
fn add_and_close_lun() {
    let target = Target::spawn(
        "iqn.2026-01.com.example:t1",
        TargetCaps::default(),
        InquiryIdentityDefaults::default(),
    );
    target
        .call_blocking(|reply| TargetCommand::AddLun {
            number: LunNumber::new(1),
            device: None,
            removable: false,
            reply,
        })
        .expect("add lun");
    let status = target
        .call_blocking(|reply| TargetCommand::Status { reply })
        .unwrap();
    assert_eq!(status.lun_count, 2);
    target
        .call_blocking(|reply| TargetCommand::CloseLun {
            number: LunNumber::new(1),
            reply,
        })
        .expect("close lun");
    let status = target
        .call_blocking(|reply| TargetCommand::Status { reply })
        .unwrap();
    assert_eq!(status.lun_count, 1);
    target.close_blocking().unwrap();
}

#[test]
fn add_lun_with_device_records_binding_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.raw");
    std::fs::write(&path, vec![0_u8; 4096]).unwrap();
    let name = BlockDeviceName::new("raw0").unwrap();
    let device: Arc<dyn BlockDevice> = Arc::new(
        RawFileBlockDevice::open(name.clone(), RawFileBlockDeviceConfig::new(&path)).unwrap(),
    );
    let target = Target::spawn(
        "iqn.2026-01.com.example:bio",
        TargetCaps {
            // One medium buffer is MaxBurstLength bytes. A short task queue
            // keeps the registered region inside an 8 MiB locked-memory limit.
            task_queue_length: 4,
            ..TargetCaps::default()
        },
        InquiryIdentityDefaults::default(),
    );
    target
        .call_blocking(|reply| TargetCommand::AddLun {
            number: LunNumber::new(1),
            device: Some((name, device)),
            removable: false,
            reply,
        })
        .expect("add lun");
    let status = target
        .call_blocking(|reply| TargetCommand::Status { reply })
        .unwrap();
    let bound = status
        .luns
        .iter()
        .find(|lun| lun.number == 1)
        .and_then(|lun| lun.block_device.as_deref());
    assert_eq!(bound, Some("raw0"));
    target
        .call_blocking(|reply| TargetCommand::CloseLun {
            number: LunNumber::new(1),
            reply,
        })
        .expect("close lun");
    target.close_blocking().unwrap();
}

fn dummy_stream_fd() -> OwnedFd {
    let (local, peer) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    // The peer must stay open. A zero-length read is the initiator closing
    // the TCP connection, which drops the Connection.
    std::mem::forget(peer);
    OwnedFd::from(local)
}

#[test]
fn connection_slot_full_rejects() {
    let caps = TargetCaps {
        task_queue_length: 4,
        max_tcp_connections: 1,
        max_recv_data_segment_length: DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH,
    };
    let target = Target::spawn(
        "iqn.2026-01.com.example:t2",
        caps,
        InquiryIdentityDefaults::default(),
    );
    let mut incoming =
        IncomingConnection::with_defaults(1, "iqn.2026-01.com.example:t2", dummy_stream_fd());
    // Keep the PDU pools small so a full slot fails as "full", not as memlock.
    incoming.max_recv_data_segment_length = 4096;
    target
        .call_blocking(|reply| TargetCommand::AddConnection { incoming, reply })
        .unwrap();
    let mut second =
        IncomingConnection::with_defaults(2, "iqn.2026-01.com.example:t2", dummy_stream_fd());
    second.tsih = 2;
    second.max_recv_data_segment_length = 4096;
    let err = target
        .call_blocking(|reply| TargetCommand::AddConnection {
            incoming: second,
            reply,
        })
        .unwrap_err();
    assert!(err.to_string().contains("full"), "{err}");
    target.close_blocking().unwrap();
}

#[test]
fn allocate_tsih_skips_zero() {
    let mut target = Target::spawn(
        "iqn.2026-01.com.example:tsih",
        TargetCaps::default(),
        InquiryIdentityDefaults::default(),
    );
    assert_eq!(target.allocate_tsih(), 1);
    assert_eq!(target.allocate_tsih(), 2);
    assert_eq!(
        target.advertised_mrdsl(),
        DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH
    );
    target.close_blocking().unwrap();
}

/// An immediate NOP-Out ping with ITT 0x1111_2222 that solicits a NOP-In.
fn nop_out_ping(cmd_sn: u32) -> [u8; riscsi_iscsi::BHS_LENGTH] {
    let mut bhs = [0u8; riscsi_iscsi::BHS_LENGTH];
    bhs[0] = 0x40;
    bhs[1] = 0x80;
    bhs[16..20].copy_from_slice(&0x1111_2222_u32.to_be_bytes());
    bhs[20..24].copy_from_slice(&0xFFFF_FFFF_u32.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs
}

fn read_pdu(peer: &mut UnixStream) -> ([u8; riscsi_iscsi::BHS_LENGTH], Vec<u8>) {
    use std::io::Read;
    let mut bhs = [0u8; riscsi_iscsi::BHS_LENGTH];
    peer.read_exact(&mut bhs).expect("a PDU header");
    let len = riscsi_iscsi::bhs_data_segment_length(&bhs) as usize;
    let mut data = vec![0u8; riscsi_iscsi::data_segment_padded_len(len)];
    peer.read_exact(&mut data).expect("its data segment");
    data.truncate(len);
    (bhs, data)
}

fn read_bhs(peer: &mut UnixStream) -> [u8; riscsi_iscsi::BHS_LENGTH] {
    use std::io::Read;
    let mut bhs = [0u8; riscsi_iscsi::BHS_LENGTH];
    peer.read_exact(&mut bhs).expect("a PDU header");
    let len = riscsi_iscsi::bhs_data_segment_length(&bhs) as usize;
    let mut data = vec![0u8; riscsi_iscsi::data_segment_padded_len(len)];
    peer.read_exact(&mut data).expect("its data segment");
    bhs
}

/// The leading login of `tsih` on the Target `name`, whose Connection takes
/// one of the small PDU pools, and its peer with bounded reads.
fn leading_login(name: &str, tsih: u16) -> (TargetCommandParts, UnixStream) {
    let (local, peer) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    peer.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("read timeout");
    let mut incoming = IncomingConnection::with_defaults(0, name, OwnedFd::from(local));
    incoming.tsih = tsih;
    incoming.max_recv_data_segment_length = 4096;
    incoming.exp_cmd_sn = 5;
    let response = riscsi_iscsi::LoginResponse {
        transit: true,
        continue_login: false,
        current_stage: riscsi_iscsi::LoginStage::LoginOperationalNegotiation,
        next_stage: riscsi_iscsi::LoginStage::FullFeaturePhase,
        version_max: 0,
        version_active: 0,
        isid: [0; 6],
        tsih,
        itt: 3,
        stat_sn: 0,
        exp_cmd_sn: 0,
        max_cmd_sn: 0,
        status_class: riscsi_iscsi::STATUS_CLASS_SUCCESS,
        status_detail: 0,
        data_segment: Vec::new(),
    };
    ((incoming, vec![response]), peer)
}

type TargetCommandParts = (IncomingConnection, Vec<riscsi_iscsi::LoginResponse>);

fn open_session(target: &Target, (incoming, responses): TargetCommandParts) {
    target
        .call_blocking(|reply| TargetCommand::OpenSession {
            incoming,
            responses,
            reply,
        })
        .expect("the leading login");
}

/// The TSIH of the Login Response `peer` reads next.
fn login_response_tsih(peer: &mut UnixStream) -> u16 {
    let login = read_bhs(peer);
    assert_eq!(
        login[0] & 0x3f,
        riscsi_iscsi::PduOpcode::LoginResponse as u8
    );
    assert_eq!(login[36], 0, "status class");
    u16::from_be_bytes(login[14..16].try_into().unwrap())
}

#[test]
fn a_reinstated_session_is_served_on_a_full_running_target() {
    use std::io::{Read, Write};
    let name = "iqn.2026-01.com.example:session";
    let caps = TargetCaps {
        max_tcp_connections: 1,
        ..TargetCaps::default()
    };
    let target = Target::spawn(name, caps, InquiryIdentityDefaults::default());
    let (login, mut old_peer) = leading_login(name, 1);
    open_session(&target, login);
    assert_eq!(login_response_tsih(&mut old_peer), 1);

    // The one Connection slot is the old Session's until it has ended.
    let (login, mut peer) = leading_login(name, 2);
    open_session(&target, login);
    assert_eq!(login_response_tsih(&mut peer), 2);
    let mut rest = [0u8; 1];
    assert_eq!(
        old_peer.read(&mut rest).expect("EOF"),
        0,
        "the old Session's Connection closed"
    );

    peer.write_all(&nop_out_ping(5)).expect("NOP-Out");
    let nop_in = read_bhs(&mut peer);
    assert_eq!(nop_in[0] & 0x3f, riscsi_iscsi::PduOpcode::NopIn as u8);
    let sessions = target
        .call_blocking(|reply| TargetCommand::Sessions { reply })
        .expect("sessions");
    assert_eq!(
        connection_addresses(&sessions),
        vec![ConnectionAddress { tsih: 2, cid: 0 }]
    );
    target.close_blocking().unwrap();
}

#[test]
fn a_reinstated_connection_is_served_on_the_running_target() {
    use std::io::{Read, Write};
    let name = "iqn.2026-01.com.example:reinstate";
    let target = Target::spawn(
        name,
        TargetCaps::default(),
        InquiryIdentityDefaults::default(),
    );
    let (local, mut old_peer) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    let mut leading = IncomingConnection::with_defaults(0, name, OwnedFd::from(local));
    leading.max_recv_data_segment_length = 4096;
    leading.exp_cmd_sn = 5;
    target
        .call_blocking(|reply| TargetCommand::AddConnection {
            incoming: leading,
            reply,
        })
        .expect("leading connection");

    let (local, mut peer) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    let mut incoming = IncomingConnection::with_defaults(0, name, OwnedFd::from(local));
    incoming.max_recv_data_segment_length = 4096;
    incoming.stat_sn = 20;
    let response = riscsi_iscsi::LoginResponse {
        transit: true,
        continue_login: false,
        current_stage: riscsi_iscsi::LoginStage::LoginOperationalNegotiation,
        next_stage: riscsi_iscsi::LoginStage::FullFeaturePhase,
        version_max: 0,
        version_active: 0,
        isid: [0; 6],
        tsih: 1,
        itt: 3,
        stat_sn: 0,
        exp_cmd_sn: 0,
        max_cmd_sn: 0,
        status_class: riscsi_iscsi::STATUS_CLASS_SUCCESS,
        status_detail: 0,
        data_segment: Vec::new(),
    };
    target
        .call_blocking(|reply| TargetCommand::JoinSession {
            incoming,
            responses: vec![response],
            reply,
        })
        .expect("reinstated");

    let login = read_bhs(&mut peer);
    assert_eq!(
        login[0] & 0x3f,
        riscsi_iscsi::PduOpcode::LoginResponse as u8
    );
    assert_eq!(
        u32::from_be_bytes(login[28..32].try_into().unwrap()),
        5,
        "ExpCmdSN"
    );
    let mut rest = [0u8; 1];
    assert_eq!(
        old_peer.read(&mut rest).expect("EOF"),
        0,
        "the old Connection closed"
    );

    peer.write_all(&nop_out_ping(5)).expect("NOP-Out");
    let nop_in = read_bhs(&mut peer);
    assert_eq!(nop_in[0] & 0x3f, riscsi_iscsi::PduOpcode::NopIn as u8);
    assert_eq!(
        u32::from_be_bytes(nop_in[16..20].try_into().unwrap()),
        0x1111_2222
    );
    assert_eq!(
        u32::from_be_bytes(nop_in[24..28].try_into().unwrap()),
        21,
        "StatSN"
    );
    let sessions = target
        .call_blocking(|reply| TargetCommand::Sessions { reply })
        .expect("sessions");
    assert_eq!(
        connection_addresses(&sessions),
        vec![ConnectionAddress { tsih: 1, cid: 0 }]
    );
    target.close_blocking().unwrap();
}

/// How long a test waits for a PDU it expects.
const READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

fn final_login_response() -> riscsi_iscsi::LoginResponse {
    riscsi_iscsi::LoginResponse {
        transit: true,
        continue_login: false,
        current_stage: riscsi_iscsi::LoginStage::LoginOperationalNegotiation,
        next_stage: riscsi_iscsi::LoginStage::FullFeaturePhase,
        version_max: 0,
        version_active: 0,
        isid: [0; 6],
        tsih: 1,
        itt: 3,
        stat_sn: 0,
        exp_cmd_sn: 0,
        max_cmd_sn: 0,
        status_class: riscsi_iscsi::STATUS_CLASS_SUCCESS,
        status_detail: 0,
        data_segment: Vec::new(),
    }
}

/// A running Target with one Session, TSIH 1, whose Connections CID 0 and
/// CID 1 are logged in. Its Session expects CmdSN 5.
fn two_connection_session(name: &str) -> (Target, UnixStream, UnixStream) {
    let target = Target::spawn(
        name,
        TargetCaps::default(),
        InquiryIdentityDefaults::default(),
    );
    two_connections_on(target, name, 5)
}

/// The same, with LUN 1 on a 4 KiB raw image of 512-byte blocks.
fn two_connection_session_with_disk(
    name: &str,
) -> (Target, UnixStream, UnixStream, tempfile::TempDir) {
    let (target, dir) = target_with_disk(name);
    let (target, first, second) = two_connections_on(target, name, 5);
    (target, first, second, dir)
}

/// As [`two_connection_session_with_disk`], with LUN 1 past the POWER ON
/// OCCURRED it starts with (ADR-0128): the Session begins at CmdSN 4, and a
/// TEST UNIT READY on CID 0 takes it, so the test still begins at CmdSN 5.
/// A NOP-Out that wants no answer acknowledges its status, which a set
/// function would otherwise wait for (ADR-0090).
fn two_connection_session_past_power_on(
    name: &str,
) -> (Target, UnixStream, UnixStream, tempfile::TempDir) {
    use std::io::Write;
    let (target, dir) = target_with_disk(name);
    let (target, mut first, second) = two_connections_on(target, name, 4);
    first
        .write_all(&test_unit_ready(0x0F, 4, 0))
        .expect("TEST UNIT READY");
    let (status, sense) = read_pdu(&mut first);
    assert_eq!(status[3], 0x02, "CHECK CONDITION");
    assert_eq!((sense[2 + 12], sense[2 + 13]), (0x29, 0x01), "power on");
    let mut acknowledge = [0u8; riscsi_iscsi::BHS_LENGTH];
    acknowledge[0] = 0x40;
    acknowledge[1] = 0x80;
    acknowledge[16..24].copy_from_slice(&[0xFF; 8]);
    acknowledge[24..28].copy_from_slice(&5_u32.to_be_bytes());
    acknowledge[28..32].copy_from_slice(&1_u32.to_be_bytes());
    first.write_all(&acknowledge).expect("NOP-Out");
    (target, first, second, dir)
}

/// A Target with a raw disk on LUN 1.
fn target_with_disk(name: &str) -> (Target, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.raw");
    std::fs::write(&path, vec![0_u8; 4096]).unwrap();
    let disk = BlockDeviceName::new("raw0").unwrap();
    let device: Arc<dyn BlockDevice> = Arc::new(
        RawFileBlockDevice::open(disk.clone(), RawFileBlockDeviceConfig::new(&path)).unwrap(),
    );
    let target = Target::spawn(
        name,
        TargetCaps {
            // One task slot, so that one command closes the Session's
            // Command window. It also keeps the medium region inside the
            // locked-memory limit.
            task_queue_length: 1,
            ..TargetCaps::default()
        },
        InquiryIdentityDefaults::default(),
    );
    target
        .call_blocking(|reply| TargetCommand::AddLun {
            number: LunNumber::new(1),
            device: Some((disk, device)),
            removable: false,
            reply,
        })
        .expect("add lun");
    (target, dir)
}

fn two_connections_on(
    target: Target,
    name: &str,
    exp_cmd_sn: u32,
) -> (Target, UnixStream, UnixStream) {
    let (local, first) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    let mut leading = IncomingConnection::with_defaults(0, name, OwnedFd::from(local));
    leading.max_recv_data_segment_length = 4096;
    leading.exp_cmd_sn = exp_cmd_sn;
    leading.max_connections = 2;
    target
        .call_blocking(|reply| TargetCommand::AddConnection {
            incoming: leading,
            reply,
        })
        .expect("leading connection");
    let (local, mut second) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    let mut incoming = IncomingConnection::with_defaults(1, name, OwnedFd::from(local));
    incoming.max_recv_data_segment_length = 4096;
    target
        .call_blocking(|reply| TargetCommand::JoinSession {
            incoming,
            responses: vec![final_login_response()],
            reply,
        })
        .expect("joined");
    let login = read_bhs(&mut second);
    assert_eq!(
        login[0] & 0x3f,
        riscsi_iscsi::PduOpcode::LoginResponse as u8
    );
    // A missing PDU fails the test instead of hanging it.
    for peer in [&first, &second] {
        peer.set_read_timeout(Some(READ_LIMIT)).expect("timeout");
    }
    (target, first, second)
}

fn logout_request(reason: u8, cid: u16, cmd_sn: u32) -> [u8; riscsi_iscsi::BHS_LENGTH] {
    let mut bhs = [0u8; riscsi_iscsi::BHS_LENGTH];
    bhs[0] = riscsi_iscsi::PduOpcode::LogoutRequest as u8;
    bhs[1] = 0x80 | reason;
    bhs[16..20].copy_from_slice(&0x0bad_cafe_u32.to_be_bytes());
    bhs[20..22].copy_from_slice(&cid.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs
}

fn assert_closed_without_a_pdu(peer: &mut UnixStream, what: &str) {
    use std::io::Read;
    let mut rest = [0u8; 1];
    assert_eq!(peer.read(&mut rest).expect("EOF"), 0, "{what}");
}

#[test]
fn logout_of_another_cid_closes_it_and_answers_on_this_one() {
    use std::io::Write;
    let name = "iqn.2026-01.com.example:logout-other";
    let (target, mut first, mut second) = two_connection_session(name);
    second
        .write_all(&logout_request(1, 0, 5))
        .expect("Logout Request");
    let response = read_bhs(&mut second);
    assert_eq!(
        response[0] & 0x3f,
        riscsi_iscsi::PduOpcode::LogoutResponse as u8
    );
    assert_eq!(response[2], 0, "connection closed successfully");
    assert_eq!(
        u32::from_be_bytes(response[28..32].try_into().unwrap()),
        6,
        "ExpCmdSN counts the Logout"
    );
    assert_closed_without_a_pdu(&mut first, "CID 0 closed with no response of its own");

    second.write_all(&nop_out_ping(6)).expect("NOP-Out");
    let nop_in = read_bhs(&mut second);
    assert_eq!(
        nop_in[0] & 0x3f,
        riscsi_iscsi::PduOpcode::NopIn as u8,
        "CID 1 stays"
    );
    let sessions = target
        .call_blocking(|reply| TargetCommand::Sessions { reply })
        .expect("sessions");
    assert_eq!(
        connection_addresses(&sessions),
        vec![ConnectionAddress { tsih: 1, cid: 1 }]
    );
    target.close_blocking().unwrap();
}

#[test]
fn logout_of_the_session_closes_every_connection() {
    use std::io::Write;
    let name = "iqn.2026-01.com.example:logout-session";
    let (target, mut first, mut second) = two_connection_session(name);
    second
        .write_all(&logout_request(0, 1, 5))
        .expect("Logout Request");
    let response = read_bhs(&mut second);
    assert_eq!(
        response[0] & 0x3f,
        riscsi_iscsi::PduOpcode::LogoutResponse as u8
    );
    assert_eq!(response[2], 0, "session closed successfully");
    assert_closed_without_a_pdu(
        &mut second,
        "the asking Connection closes behind its response",
    );
    assert_closed_without_a_pdu(&mut first, "CID 0 closed with no response of its own");
    let sessions = target
        .call_blocking(|reply| TargetCommand::Sessions { reply })
        .expect("sessions");
    assert!(sessions.is_empty());
    target.close_blocking().unwrap();
}

const LUN_1: [u8; 8] = [0, 1, 0, 0, 0, 0, 0, 0];

/// A WRITE(10) of one block at LBA 0 on LUN 1, which waits for an R2T's
/// Data-Out.
fn write_one_block(itt: u32, cmd_sn: u32) -> [u8; riscsi_iscsi::BHS_LENGTH] {
    let mut bhs = [0u8; riscsi_iscsi::BHS_LENGTH];
    bhs[0] = riscsi_iscsi::PduOpcode::ScsiCommand as u8;
    bhs[1] = 0x80 | 0x20 | 0x01;
    bhs[8..16].copy_from_slice(&LUN_1);
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());
    bhs[20..24].copy_from_slice(&512_u32.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs[32] = 0x2a;
    bhs[40] = 1;
    bhs
}

fn test_unit_ready(itt: u32, cmd_sn: u32, exp_stat_sn: u32) -> [u8; riscsi_iscsi::BHS_LENGTH] {
    let mut bhs = [0u8; riscsi_iscsi::BHS_LENGTH];
    bhs[0] = riscsi_iscsi::PduOpcode::ScsiCommand as u8;
    bhs[1] = 0x80 | 0x01;
    bhs[8..16].copy_from_slice(&LUN_1);
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    bhs
}

/// An immediate Task Management Function Request on LUN 1.
fn task_management(
    function: u8,
    referenced: u32,
    cmd_sn: u32,
    exp_stat_sn: u32,
) -> [u8; riscsi_iscsi::BHS_LENGTH] {
    let mut bhs = [0u8; riscsi_iscsi::BHS_LENGTH];
    bhs[0] = 0x40 | riscsi_iscsi::PduOpcode::ScsiTaskManagement as u8;
    bhs[1] = 0x80 | function;
    bhs[8..16].copy_from_slice(&LUN_1);
    bhs[16..20].copy_from_slice(&0x7777_0001_u32.to_be_bytes());
    bhs[20..24].copy_from_slice(&referenced.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    bhs[32..36].copy_from_slice(&5_u32.to_be_bytes());
    bhs
}

fn opcode(bhs: &[u8; riscsi_iscsi::BHS_LENGTH]) -> u8 {
    bhs[0] & 0x3f
}

fn be_u32(bhs: &[u8; riscsi_iscsi::BHS_LENGTH], at: usize) -> u32 {
    u32::from_be_bytes(bhs[at..at + 4].try_into().unwrap())
}

/// CID 0 runs a WRITE that waits for its Data-Out, and holds the Session's
/// Command window closed.
fn write_waiting_on_first(first: &mut UnixStream) {
    use std::io::Write;
    first.write_all(&write_one_block(0x10, 5)).expect("WRITE");
    let r2t = read_bhs(first);
    assert_eq!(opcode(&r2t), riscsi_iscsi::PduOpcode::ReadyToTransfer as u8);
    assert_eq!(be_u32(&r2t, 32), 5, "MaxCmdSN: the window is closed");
}

/// The window-update NOP-In that reopens the window on CID 0 once its task
/// is gone.
fn assert_window_reopens(first: &mut UnixStream) {
    let nop_in = read_bhs(first);
    assert_eq!(opcode(&nop_in), riscsi_iscsi::PduOpcode::NopIn as u8);
    assert_eq!(be_u32(&nop_in, 16), 0xFFFF_FFFF, "reserved ITT");
    assert_eq!((be_u32(&nop_in, 28), be_u32(&nop_in, 32)), (6, 6), "open");
}

#[test]
fn abort_task_reaches_a_task_on_another_connection() {
    use std::io::Write;
    let name = "iqn.2026-01.com.example:abort-other";
    let (target, mut first, mut second, _dir) = two_connection_session_past_power_on(name);
    write_waiting_on_first(&mut first);
    second
        .write_all(&task_management(1, 0x10, 6, 1))
        .expect("ABORT TASK");
    let response = read_bhs(&mut second);
    assert_eq!(
        opcode(&response),
        riscsi_iscsi::PduOpcode::ScsiTaskManagementResponse as u8
    );
    assert_eq!(response[2], 0, "function complete");
    assert_window_reopens(&mut first);
    first.write_all(&nop_out_ping(6)).expect("NOP-Out");
    let nop_in = read_bhs(&mut first);
    assert_eq!(be_u32(&nop_in, 16), 0x1111_2222, "CID 0 carries on");
    target.close_blocking().unwrap();
}

#[test]
fn clear_task_set_ends_its_own_sessions_task_without_a_unit_attention() {
    use std::io::Write;
    let name = "iqn.2026-01.com.example:clear-own";
    let (target, mut first, mut second, _dir) = two_connection_session_past_power_on(name);
    write_waiting_on_first(&mut first);
    second
        .write_all(&task_management(4, 0, 6, 1))
        .expect("CLEAR TASK SET");
    let response = read_bhs(&mut second);
    assert_eq!(
        opcode(&response),
        riscsi_iscsi::PduOpcode::ScsiTaskManagementResponse as u8
    );
    assert_eq!(response[2], 0, "function complete");
    assert_window_reopens(&mut first);
    let stat_sn = be_u32(&response, 24);
    second
        .write_all(&test_unit_ready(0x20, 6, stat_sn.wrapping_add(1)))
        .expect("TEST UNIT READY");
    let (status, sense) = read_pdu(&mut second);
    assert_eq!(opcode(&status), riscsi_iscsi::PduOpcode::ScsiResponse as u8);
    assert_eq!(status[3], 0, "GOOD, not sense {sense:02x?}");
    target.close_blocking().unwrap();
}

/// TARGET WARM RESET ends the task on the issuer's other Connection, which
/// its response tells of, and the Session still hears of the reset on each LU
/// (ADR-0095).
#[test]
fn target_warm_reset_ends_its_own_sessions_task_on_another_connection() {
    use std::io::Write;
    let name = "iqn.2026-01.com.example:warm-own";
    let (target, mut first, mut second, _dir) = two_connection_session_past_power_on(name);
    write_waiting_on_first(&mut first);
    second
        .write_all(&task_management(6, 0xFFFF_FFFF, 6, 1))
        .expect("TARGET WARM RESET");
    let response = read_bhs(&mut second);
    assert_eq!(
        opcode(&response),
        riscsi_iscsi::PduOpcode::ScsiTaskManagementResponse as u8
    );
    assert_eq!(response[2], 0, "function complete");
    assert_window_reopens(&mut first);
    let stat_sn = be_u32(&response, 24);
    second
        .write_all(&test_unit_ready(0x20, 6, stat_sn.wrapping_add(1)))
        .expect("TEST UNIT READY");
    let (status, sense) = read_pdu(&mut second);
    assert_eq!(opcode(&status), riscsi_iscsi::PduOpcode::ScsiResponse as u8);
    assert_eq!(status[3], 0x02, "CHECK CONDITION");
    assert_eq!((sense[2 + 12], sense[2 + 13]), (0x29, 0x03), "the reset");
    second
        .write_all(&test_unit_ready(0x21, 7, stat_sn.wrapping_add(2)))
        .expect("TEST UNIT READY");
    let (status, sense) = read_pdu(&mut second);
    assert_eq!(status[3], 0, "GOOD, not sense {sense:02x?}");
    target.close_blocking().unwrap();
}

/// The fence of a target reset holds status on every LU, on every Connection
/// of the issuing Session.
#[test]
fn the_fence_of_a_target_reset_holds_another_lus_status_on_another_connection() {
    use std::io::Write;
    let name = "iqn.2026-01.com.example:warm-fence";
    let (target, mut first, mut second, _dir) = two_connection_session_with_disk(name);
    second
        .write_all(&task_management(6, 0xFFFF_FFFF, 5, 0))
        .expect("TARGET WARM RESET");
    let response = read_bhs(&mut second);
    assert_eq!(response[2], 0, "function complete");
    assert_eq!(be_u32(&response, 24), 1, "StatSN");

    let mut on_lun_0 = test_unit_ready(0x20, 5, 0);
    on_lun_0[8..16].fill(0);
    first.write_all(&on_lun_0).expect("TEST UNIT READY");
    assert_nothing_arrives(&mut first, "the LUN 0 status on CID 0 waits for the fence");
    assert_solicit(&mut second);
    second.write_all(&nop_out_answer(6, 2)).expect("answer");
    let (status, sense) = read_pdu(&mut first);
    assert_eq!(opcode(&status), riscsi_iscsi::PduOpcode::ScsiResponse as u8);
    assert_eq!((sense[2 + 12], sense[2 + 13]), (0x29, 0x03), "the reset");
    target.close_blocking().unwrap();
}

/// A NOP-Out that answers a solicit NOP-In, carrying `exp_stat_sn`.
fn nop_out_answer(cmd_sn: u32, exp_stat_sn: u32) -> [u8; riscsi_iscsi::BHS_LENGTH] {
    let mut bhs = [0u8; riscsi_iscsi::BHS_LENGTH];
    bhs[0] = 0x40;
    bhs[1] = 0x80;
    bhs[16..20].copy_from_slice(&0xFFFF_FFFF_u32.to_be_bytes());
    bhs[20..24].copy_from_slice(&crate::target::nop::NOPIN_SOLICIT_TTT.to_be_bytes());
    bhs[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    bhs
}

fn assert_nothing_arrives(peer: &mut UnixStream, what: &str) {
    use std::io::Read;
    peer.set_read_timeout(Some(std::time::Duration::from_millis(200)))
        .expect("timeout");
    let mut byte = [0u8; 1];
    match peer.read(&mut byte) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        other => panic!("{what}: {other:?}"),
    }
    peer.set_read_timeout(Some(READ_LIMIT)).expect("timeout");
}

fn assert_solicit(peer: &mut UnixStream) -> [u8; riscsi_iscsi::BHS_LENGTH] {
    let nop_in = read_bhs(peer);
    assert_eq!(opcode(&nop_in), riscsi_iscsi::PduOpcode::NopIn as u8);
    assert_eq!(
        be_u32(&nop_in, 20),
        crate::target::nop::NOPIN_SOLICIT_TTT,
        "a solicit"
    );
    nop_in
}

#[test]
fn a_response_fence_holds_a_status_on_another_connection() {
    use std::io::Write;
    let name = "iqn.2026-01.com.example:fence-other";
    let (target, mut first, mut second, _dir) = two_connection_session_with_disk(name);
    // ABORT TASK SET on CID 1 has nothing to drain. Its response takes
    // StatSN 1 there, after the Login Response, and the fence stands until
    // CID 1 acknowledges it.
    second
        .write_all(&task_management(2, 0, 5, 0))
        .expect("ABORT TASK SET");
    let response = read_bhs(&mut second);
    assert_eq!(response[2], 0, "function complete");
    assert_eq!(be_u32(&response, 24), 1, "StatSN");

    first
        .write_all(&test_unit_ready(0x20, 5, 0))
        .expect("TEST UNIT READY");
    assert_nothing_arrives(&mut first, "the status on CID 0 waits for the fence");
    assert_solicit(&mut second);
    second.write_all(&nop_out_answer(6, 2)).expect("answer");
    let (status, sense) = read_pdu(&mut first);
    assert_eq!(opcode(&status), riscsi_iscsi::PduOpcode::ScsiResponse as u8);
    assert_eq!(status[3], 0x02, "CHECK CONDITION");
    assert_eq!(
        (sense[2 + 12], sense[2 + 13]),
        (0x29, 0x01),
        "the POWER ON OCCURRED that LUN 1 starts with"
    );
    target.close_blocking().unwrap();
}

#[test]
fn a_set_function_waits_for_every_connection_to_acknowledge() {
    use std::io::Write;
    let name = "iqn.2026-01.com.example:ack-every";
    let (target, mut first, mut second, _dir) = two_connection_session_with_disk(name);
    // A status on CID 0 that the initiator has not acknowledged there.
    first
        .write_all(&test_unit_ready(0x20, 5, 0))
        .expect("TEST UNIT READY");
    let status = read_bhs(&mut first);
    assert_eq!(be_u32(&status, 24), 0, "StatSN 0 on CID 0");

    second
        .write_all(&task_management(2, 0, 6, 0))
        .expect("ABORT TASK SET");
    assert_solicit(&mut first);
    assert_nothing_arrives(&mut second, "the response waits for CID 0");
    first.write_all(&nop_out_answer(6, 1)).expect("answer");
    let response = read_bhs(&mut second);
    assert_eq!(
        opcode(&response),
        riscsi_iscsi::PduOpcode::ScsiTaskManagementResponse as u8
    );
    assert_eq!(response[2], 0, "function complete");
    target.close_blocking().unwrap();
}

#[test]
fn a_connection_closing_with_the_command_reopens_the_window_elsewhere() {
    use std::io::Write;
    let name = "iqn.2026-01.com.example:close-reopens";
    let (target, mut first, mut second, _dir) = two_connection_session_past_power_on(name);
    write_waiting_on_first(&mut first);
    // CID 0 goes with the Session's command, so no status opens the window.
    drop(first);
    let nop_in = read_bhs(&mut second);
    assert_eq!(opcode(&nop_in), riscsi_iscsi::PduOpcode::NopIn as u8);
    assert_eq!(be_u32(&nop_in, 16), 0xFFFF_FFFF, "reserved ITT");
    assert_eq!(be_u32(&nop_in, 20), 0xFFFF_FFFF, "wants no answer");
    assert_eq!((be_u32(&nop_in, 28), be_u32(&nop_in, 32)), (6, 6), "open");
    second
        .write_all(&test_unit_ready(0x20, 6, 1))
        .expect("TEST UNIT READY");
    let status = read_bhs(&mut second);
    assert_eq!(opcode(&status), riscsi_iscsi::PduOpcode::ScsiResponse as u8);
    assert_eq!(status[3], 0, "GOOD");
    target.close_blocking().unwrap();
}

#[test]
fn the_worker_cap_takes_1_to_256() {
    assert_eq!(max_io_workers_setting(1).map(NonZeroU32::get), Ok(1));
    assert_eq!(max_io_workers_setting(256).map(NonZeroU32::get), Ok(256));
    for refused in [0, 257, u32::MAX] {
        let message = max_io_workers_setting(refused).expect_err("out of range");
        assert_eq!(message, "max_io_workers must be between 1 and 256");
    }
}

/// A join whose CHAP name differs from its Session's gets Authentication
/// failure, and one with the same name joins (RFC 7143 9.2, ADR-0130).
#[test]
fn a_join_must_authenticate_as_its_session_did() {
    let name = "iqn.2026-12.com.example:chap-join";
    let target = Target::spawn(
        name,
        TargetCaps::default(),
        InquiryIdentityDefaults::default(),
    );
    let (local, _first) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    let mut leading = IncomingConnection::with_defaults(0, name, OwnedFd::from(local));
    leading.max_recv_data_segment_length = 4096;
    leading.max_connections = 4;
    leading.chap_name = Some("alice".into());
    target
        .call_blocking(|reply| TargetCommand::AddConnection {
            incoming: leading,
            reply,
        })
        .expect("leading connection");

    for (cid, chap_name) in [(1, None), (2, Some("mallory"))] {
        let (local, mut peer) = UnixStream::pair().expect("unix pair");
        local.set_nonblocking(true).expect("nonblocking");
        peer.set_read_timeout(Some(READ_LIMIT)).expect("timeout");
        let mut incoming = IncomingConnection::with_defaults(cid, name, OwnedFd::from(local));
        incoming.chap_name = chap_name.map(str::to_owned);
        let refused = target.call_blocking(|reply| TargetCommand::JoinSession {
            incoming,
            responses: vec![final_login_response()],
            reply,
        });
        assert!(refused.is_err(), "{chap_name:?} joined");
        let login = read_bhs(&mut peer);
        assert_eq!(
            login[0] & 0x3f,
            riscsi_iscsi::PduOpcode::LoginResponse as u8
        );
        assert_eq!(
            (login[36], login[37]),
            (
                riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR,
                riscsi_iscsi::STATUS_DETAIL_AUTH_FAILED
            ),
            "{chap_name:?}"
        );
    }

    let (local, mut peer) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    peer.set_read_timeout(Some(READ_LIMIT)).expect("timeout");
    let mut incoming = IncomingConnection::with_defaults(3, name, OwnedFd::from(local));
    incoming.chap_name = Some("alice".into());
    target
        .call_blocking(|reply| TargetCommand::JoinSession {
            incoming,
            responses: vec![final_login_response()],
            reply,
        })
        .expect("the same CHAP name joins");
    let login = read_bhs(&mut peer);
    assert_eq!(login[36], riscsi_iscsi::STATUS_CLASS_SUCCESS);
    target.close_blocking().unwrap();
}

/// Unix seconds now, as the Session listing stamps them.
fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

/// The accepted and the connecting end of one loopback TCP Connection.
fn tcp_pair() -> (std::net::TcpStream, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    let client =
        std::net::TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    server.set_nonblocking(true).expect("nonblocking");
    (server, client)
}

#[test]
fn sessions_list_each_session_with_its_connections() {
    use std::io::Read;
    let name = "iqn.2026-01.com.example:listing";
    let target = Target::spawn(
        name,
        TargetCaps::default(),
        InquiryIdentityDefaults::default(),
    );
    let before = unix_seconds();
    let (server, client) = tcp_pair();
    let mut leading = IncomingConnection::with_defaults(0, name, OwnedFd::from(server));
    leading.isid = [0x40, 0, 0, 0, 0, 1];
    leading.max_recv_data_segment_length = 4096;
    leading.initiator_max_recv_data_segment_length = 8192;
    leading.header_digest = riscsi_iscsi::Digest::Crc32c;
    leading.exp_cmd_sn = 5;
    leading.max_connections = 2;
    leading.first_burst_length = 16_384;
    leading.chap_name = Some("alice".into());
    target
        .call_blocking(|reply| TargetCommand::AddConnection {
            incoming: leading,
            reply,
        })
        .expect("leading connection");
    let (local, mut joined) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    let mut incoming = IncomingConnection::with_defaults(1, name, OwnedFd::from(local));
    incoming.isid = [0x40, 0, 0, 0, 0, 1];
    incoming.max_recv_data_segment_length = 4096;
    incoming.chap_name = Some("alice".into());
    target
        .call_blocking(|reply| TargetCommand::JoinSession {
            incoming,
            responses: vec![final_login_response()],
            reply,
        })
        .expect("joined");
    joined.set_read_timeout(Some(READ_LIMIT)).expect("timeout");
    let mut login = [0u8; riscsi_iscsi::BHS_LENGTH];
    joined.read_exact(&mut login).expect("Login Response");
    let (local, _other) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    let mut other = IncomingConnection::with_defaults(0, name, OwnedFd::from(local));
    other.tsih = 2;
    other.isid = [0x40, 0, 0, 0, 0, 2];
    other.max_recv_data_segment_length = 4096;
    other.immediate_data = false;
    target
        .call_blocking(|reply| TargetCommand::AddConnection {
            incoming: other,
            reply,
        })
        .expect("second session");
    let after = unix_seconds();

    let sessions = target
        .call_blocking(|reply| TargetCommand::Sessions { reply })
        .expect("sessions");
    assert_eq!(
        connection_addresses(&sessions),
        vec![
            ConnectionAddress { tsih: 1, cid: 0 },
            ConnectionAddress { tsih: 1, cid: 1 },
            ConnectionAddress { tsih: 2, cid: 0 },
        ]
    );
    let [first, second] = sessions.as_slice() else {
        panic!("two Sessions: {sessions:?}");
    };
    assert_eq!(
        first.initiator_port.to_string(),
        "iqn.example:init,i,0x400000000001"
    );
    assert_eq!(first.tpgt, riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG);
    assert_eq!(first.chap_name.as_deref(), Some("alice"));
    assert!(!first.ending);
    assert_eq!(first.max_connections, 2);
    assert_eq!(first.max_burst_length, riscsi_iscsi::MAX_BURST_LENGTH);
    assert_eq!(first.first_burst_length, 16_384);
    assert!(first.immediate_data);
    assert_eq!(
        first.iscsi_protocol_level,
        riscsi_iscsi::ISCSI_PROTOCOL_LEVEL
    );
    assert_eq!(
        first.window,
        CommandWindow {
            exp_cmd_sn: 5,
            max_cmd_sn: 4 + DEFAULT_TASK_QUEUE_LENGTH as u32,
        }
    );
    assert_eq!(first.commands_in_flight, 0);
    assert_eq!(first.reinstating, 0);
    assert!((before..=after).contains(&first.logged_in_at));

    let [tcp, unix] = first.connections.as_slice() else {
        panic!("two Connections: {:?}", first.connections);
    };
    assert_eq!(tcp.peer, Some(client.local_addr().expect("client")));
    assert_eq!(tcp.portal, Some(client.peer_addr().expect("server")));
    assert_eq!(tcp.header_digest, riscsi_iscsi::Digest::Crc32c);
    assert_eq!(tcp.data_digest, riscsi_iscsi::Digest::None);
    assert_eq!(tcp.max_recv_data_segment_length, 4096);
    assert_eq!(tcp.initiator_max_recv_data_segment_length, 8192);
    assert!(!tcp.closing);
    assert_eq!((tcp.stat_sn, tcp.exp_stat_sn), (0, 0));
    assert_eq!(tcp.commands, 0);
    assert_eq!(tcp.connected_at, first.logged_in_at);
    assert_eq!((unix.peer, unix.portal), (None, None), "not a TCP socket");
    assert!((first.logged_in_at..=after).contains(&unix.connected_at));

    assert_eq!(second.chap_name, None);
    assert!(!second.immediate_data);
    assert_eq!(
        second.initiator_port.to_string(),
        "iqn.example:init,i,0x400000000002"
    );
    target.close_blocking().unwrap();
}

#[test]
fn a_target_with_no_login_lists_no_sessions() {
    let target = Target::spawn(
        "iqn.2026-01.com.example:listing-empty",
        TargetCaps::default(),
        InquiryIdentityDefaults::default(),
    );
    let sessions = target
        .call_blocking(|reply| TargetCommand::Sessions { reply })
        .expect("sessions");
    assert!(sessions.is_empty());
    target.close_blocking().unwrap();
}
