//! Live Discovery Session test driven by `iscsi-ls` (ADR-0009).

use std::fs::File;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use riscsi_iscsi::{LogoutRequest, Pdu, RESERVED_TTT, TextKeys, TextRequest};

mod raw;

const TARGET_ALPHA: &str = "iqn.2026-01.com.example:alpha";
const TARGET_BETA: &str = "iqn.2026-01.com.example:beta";
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);
const TEARDOWN_TIMEOUT: Duration = Duration::from_secs(5);

struct Server {
    child: Child,
    control_socket: PathBuf,
    cmd_bin: PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let pid = self.child.id() as libc::pid_t;
        // SAFETY: `pid` is the child we spawned; ESRCH if it already exited.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        match wait_timeout(&mut self.child, TEARDOWN_TIMEOUT) {
            Ok(Some(_)) => {}
            _ => {
                let _ = self.child.kill();
                let _ = wait_timeout(&mut self.child, TEARDOWN_TIMEOUT);
            }
        }
    }
}

#[test]
fn sendtargets_all_lists_two_targets() {
    sendtargets_lists_two_targets("");
}

#[test]
fn sendtargets_all_with_a_header_digest() {
    sendtargets_lists_two_targets("?header_digest=crc32c");
}

#[test]
fn sendtargets_and_logout_with_both_digests() {
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    cmd(
        &server,
        &["target", "add", "--name", TARGET_ALPHA],
        "target add",
    );
    let port = add_portal(&server);

    let mut client = raw::login(port, &[("SessionType", "Discovery")]);
    let mut keys = TextKeys::new();
    keys.push("SendTargets", "All");
    client.send_pdu(&Pdu::TextRequest(TextRequest {
        immediate: true,
        final_bit: true,
        continue_bit: false,
        lun: [0; 8],
        itt: 2,
        ttt: RESERVED_TTT,
        cmd_sn: 0,
        exp_stat_sn: 1,
        data_segment: keys.serialize(),
    }));
    let (bhs, data) = client.read();
    assert_eq!(bhs[0] & 0x3F, 0x24, "Text Response");
    let listed = TextKeys::parse(&data).expect("text keys");
    assert_eq!(listed.lookup("TargetName"), Some(TARGET_ALPHA));

    client.send_pdu(&Pdu::LogoutRequest(LogoutRequest {
        immediate: true,
        reason: 0,
        itt: 3,
        cid: 0,
        cmd_sn: 0,
        exp_stat_sn: 2,
    }));
    let (bhs, _) = client.read();
    assert_eq!(bhs[0] & 0x3F, 0x26, "Logout Response");
}

const DISCOVERY: [(&str, &str); 1] = [("SessionType", "Discovery")];

/// A server with one Target, ready for Discovery logins.
fn spawn_server_with_a_target() -> Server {
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    cmd(
        &server,
        &["target", "add", "--name", TARGET_ALPHA],
        "target add",
    );
    server
}

fn loopback(last: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, last], port))
}

/// Open a Discovery Session of `initiator` at `address`.
fn discovery_login(
    address: SocketAddr,
    initiator: &raw::InitiatorPort,
) -> (raw::DigestClient, u16) {
    let (client, response) = raw::try_login_at(address, initiator, &DISCOVERY, 0, 0, 0);
    raw::accepted(&response);
    assert_ne!(response.tsih, 0);
    (client, response.tsih)
}

/// Send a SendTargets=All that takes `cmd_sn`, and check that the Session
/// lists the Target and expects the next CmdSN.
fn send_targets(client: &mut raw::DigestClient, cmd_sn: u32) {
    assert_eq!(listed_targets(client, cmd_sn), [TARGET_ALPHA]);
}

/// Send a SendTargets=All that takes `cmd_sn`, check that the Session
/// expects the next CmdSN, and return the TargetNames it lists.
fn listed_targets(client: &mut raw::DigestClient, cmd_sn: u32) -> Vec<String> {
    listed_values(client, cmd_sn, "TargetName")
}

/// Send a SendTargets=All that takes `cmd_sn`, check that the Session
/// expects the next CmdSN, and return the values of `key` in the answer.
fn listed_values(client: &mut raw::DigestClient, cmd_sn: u32, key: &str) -> Vec<String> {
    let mut keys = TextKeys::new();
    keys.push("SendTargets", "All");
    client.send_pdu(&Pdu::TextRequest(TextRequest {
        immediate: false,
        final_bit: true,
        continue_bit: false,
        lun: [0; 8],
        itt: 0x100 + cmd_sn,
        ttt: RESERVED_TTT,
        cmd_sn,
        exp_stat_sn: 1,
        data_segment: keys.serialize(),
    }));
    let (bhs, data) = client.read();
    assert_eq!(bhs[0] & 0x3F, 0x24, "Text Response");
    let exp_cmd_sn = u32::from_be_bytes(bhs[28..32].try_into().expect("ExpCmdSN"));
    assert_eq!(exp_cmd_sn, cmd_sn.wrapping_add(1), "ExpCmdSN");
    let listed = TextKeys::parse(&data).expect("text keys");
    listed
        .pairs()
        .iter()
        .filter(|pair| pair.key == key)
        .map(|pair| pair.value.clone())
        .collect()
}

/// A Text Request without SendTargets gets a Reject with reason Protocol
/// Error (RFC 7143 4.3). Its CmdSN is not taken, so the next request sends it
/// again (7.3), and the Session goes on.
#[test]
fn a_text_request_without_send_targets_is_rejected_and_the_session_goes_on() {
    let server = spawn_server_with_a_target();
    let address = loopback(1, add_portal(&server));
    let (mut client, _) = discovery_login(address, &raw::InitiatorPort::fresh());

    let mut keys = TextKeys::new();
    keys.push("IFMarker", "No");
    client.send_pdu(&Pdu::TextRequest(TextRequest {
        immediate: false,
        final_bit: true,
        continue_bit: false,
        lun: [0; 8],
        itt: 0x77,
        ttt: RESERVED_TTT,
        cmd_sn: 0,
        exp_stat_sn: 1,
        data_segment: keys.serialize(),
    }));
    let (bhs, data) = client.read();
    assert_eq!(bhs[0] & 0x3F, 0x3F, "Reject");
    assert_eq!(bhs[2], 0x04, "Protocol Error");
    let exp_cmd_sn = u32::from_be_bytes(bhs[28..32].try_into().expect("ExpCmdSN"));
    assert_eq!(exp_cmd_sn, 0, "CmdSN 0 is not taken");
    assert_eq!(data.len(), 48, "the rejected header");
    assert_eq!(data[0] & 0x3F, 0x04, "a Text Request");
    assert_eq!(&data[16..20], &0x77_u32.to_be_bytes(), "its ITT");

    send_targets(&mut client, 0);
}

/// A key answered `Reject` or `NotUnderstood` in a SendTargets request warns
/// with the value sent, naming the Connection as a close warning does
/// (ADR-0143).
#[test]
fn text_keys_answered_reject_or_not_understood_warn() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    let port = add_portal(&server);
    let initiator = raw::InitiatorPort::fresh();
    let (mut client, tsih) = discovery_login(loopback(1, port), &initiator);

    let mut keys = TextKeys::new();
    keys.push("SendTargets", "All");
    keys.push("X-com.example.Foo", "1");
    client.send_pdu(&Pdu::TextRequest(TextRequest {
        immediate: false,
        final_bit: true,
        continue_bit: false,
        lun: [0; 8],
        itt: 0x77,
        ttt: RESERVED_TTT,
        cmd_sn: 0,
        exp_stat_sn: 1,
        data_segment: keys.serialize(),
    }));
    let (bhs, data) = client.read();
    assert_eq!(bhs[0] & 0x3F, 0x24, "Text Response");
    assert_eq!(
        data,
        b"SendTargets=Reject\0X-com.example.Foo=NotUnderstood\0",
        "{}",
        String::from_utf8_lossy(&data)
    );
    assert_eq!(listed_targets(&mut client, 1), Vec::<String>::new());
    drop(client);
    drop(server);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let tail = format!(
        ", initiator {} tsih {tsih} cid 0 from 127.0.0.1:",
        initiator.name
    );
    let origin = format!("on portal 127.0.0.1:{port}");
    for outcome in [
        "answered Reject: SendTargets value \"All\" sent with other keys",
        "answered NotUnderstood: key \"X-com.example.Foo\" value \"1\"",
    ] {
        let start = format!("discovery session text key {outcome}{tail}");
        let lines: Vec<&str> = log.lines().filter(|line| line.contains(&start)).collect();
        assert_eq!(lines.len(), 1, "{outcome}: {log}");
        assert!(lines[0].contains(" WARN "), "{}", lines[0]);
        assert!(lines[0].ends_with(&origin), "{}", lines[0]);
    }
}

/// A Discovery Session rejects a SNACK Request with Command not supported and
/// a SCSI Command with Protocol Error, each Reject warns, and the Session goes
/// on (RFC 7143 4.3, ADR-0151).
#[test]
fn an_unserved_opcode_is_rejected_and_warns() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    let port = add_portal(&server);
    let initiator = raw::InitiatorPort::fresh();
    let (mut client, tsih) = discovery_login(loopback(1, port), &initiator);
    let cases = [
        (0x10, 0x05, "opcode 0x10 (SNACK Request) not supported"),
        (
            0x01,
            0x04,
            "opcode 0x01 (SCSI Command) not taken by a Discovery Session",
        ),
    ];
    for (opcode, reason, cause) in cases {
        let mut bhs = [0u8; 48];
        bhs[0] = opcode;
        bhs[1] = 0x80;
        bhs[16..20].copy_from_slice(&0x77_u32.to_be_bytes());
        bhs[40] = 0xAB;
        client.send_raw(&bhs, &[], false);
        let (reject, header) = client.read();
        assert_eq!(reject[0] & 0x3F, 0x3F, "{cause}: Reject");
        assert_eq!(reject[2], reason, "{cause}: reason");
        let exp_cmd_sn = u32::from_be_bytes(reject[28..32].try_into().expect("ExpCmdSN"));
        assert_eq!(exp_cmd_sn, 0, "{cause}: CmdSN 0 is not taken");
        assert_eq!(header, bhs, "{cause}: the rejected header");
    }
    assert_eq!(listed_targets(&mut client, 0), Vec::<String>::new());
    drop(client);
    drop(server);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let tail = format!(
        ", initiator {} tsih {tsih} cid 0 from 127.0.0.1:",
        initiator.name
    );
    let origin = format!("on portal 127.0.0.1:{port}");
    for (_, _, cause) in cases {
        let start = format!("discovery session pdu rejected: {cause}{tail}");
        let lines: Vec<&str> = log.lines().filter(|line| line.contains(&start)).collect();
        assert_eq!(lines.len(), 1, "{cause}: {log}");
        assert!(lines[0].contains(" WARN "), "{}", lines[0]);
        assert!(lines[0].ends_with(&origin), "{}", lines[0]);
    }
}

/// A key declared twice in a SendTargets request gets a Reject with reason
/// Protocol Error and no Text Response (RFC 7143 6.4). Its CmdSN is not
/// taken, nothing it declared takes effect, the Session goes on, and the
/// Reject warns, naming the key and the Connection (ADR-0143).
#[test]
fn a_key_declared_twice_is_rejected_and_warns() {
    let log_dir = tempfile::tempdir().expect("tempdir");
    let log_path = log_dir.path().join("server.log");
    let log = File::create(&log_path).expect("server log");
    let mut server = spawn_server_with(Stdio::from(log), &[("RUST_LOG", "warn")]);
    wait_until_ready(&mut server);
    cmd(
        &server,
        &["target", "add", "--name", TARGET_ALPHA],
        "target add",
    );
    let port = add_portal(&server);
    let initiator = raw::InitiatorPort::fresh();
    let (mut client, tsih) = discovery_login(loopback(1, port), &initiator);

    let twice = |key: &str, value: &str| {
        let mut keys = TextKeys::new();
        keys.push("SendTargets", "All");
        if key != "SendTargets" {
            keys.push(key, value);
        }
        keys.push(key, value);
        keys
    };
    for keys in [
        twice("SendTargets", "All"),
        twice("MaxRecvDataSegmentLength", "512"),
    ] {
        client.send_pdu(&Pdu::TextRequest(TextRequest {
            immediate: false,
            final_bit: true,
            continue_bit: false,
            lun: [0; 8],
            itt: 0x77,
            ttt: RESERVED_TTT,
            cmd_sn: 0,
            exp_stat_sn: 1,
            data_segment: keys.serialize(),
        }));
        let (bhs, data) = client.read();
        assert_eq!(bhs[0] & 0x3F, 0x3F, "Reject");
        assert_eq!(bhs[2], 0x04, "Protocol Error");
        let exp_cmd_sn = u32::from_be_bytes(bhs[28..32].try_into().expect("ExpCmdSN"));
        assert_eq!(exp_cmd_sn, 0, "CmdSN 0 is not taken");
        assert_eq!(data[0] & 0x3F, 0x04, "the rejected Text Request");
    }
    send_targets(&mut client, 0);
    drop(client);
    drop(server);

    let log = std::fs::read_to_string(&log_path).expect("server log");
    let tail = format!(
        ", initiator {} tsih {tsih} cid 0 from 127.0.0.1:",
        initiator.name
    );
    let origin = format!("on portal 127.0.0.1:{port}");
    for key in ["SendTargets", "MaxRecvDataSegmentLength"] {
        let start =
            format!("discovery session text request rejected: key {key} declared twice{tail}");
        let lines: Vec<&str> = log.lines().filter(|line| line.contains(&start)).collect();
        assert_eq!(lines.len(), 1, "{key}: {log}");
        assert!(lines[0].contains(" WARN "), "{}", lines[0]);
        assert!(lines[0].ends_with(&origin), "{}", lines[0]);
    }
    assert!(!log.contains("text key answered"), "{log}");
}

/// A portal bound to `lo` accepts logins and gives its interface, and
/// SendTargets lists it only on a Connection that arrived through a portal
/// bound to `lo` (ADR-0129).
#[test]
fn a_portal_bound_to_lo_is_listed_only_on_lo() {
    let server = spawn_server_with_a_target();
    let initiator = raw::InitiatorPort::fresh();
    let unbound = add_portal(&server);
    let output = cmd(
        &server,
        &[
            "portal",
            "add",
            "--address",
            "127.0.0.1",
            "--port",
            "0",
            "--interface-name",
            "lo",
        ],
        "portal add on lo",
    );
    let bound = port_from_portal_add(&output.stdout);
    let list = cmd(&server, &["portal", "list"], "portal list");
    let listed: serde_json::Value = serde_json::from_slice(&list.stdout).expect("portal list JSON");
    let interfaces: Vec<_> = listed["ok"]["portals"]
        .as_array()
        .expect("portals")
        .iter()
        .map(|portal| (portal["port"].clone(), portal["interface_name"].clone()))
        .collect();
    let mut expected = vec![
        (serde_json::json!(unbound), serde_json::Value::Null),
        (serde_json::json!(bound), serde_json::json!("lo")),
    ];
    expected.sort_by_key(|(port, _interface)| port.as_u64());
    assert_eq!(interfaces, expected, "{listed}");
    let port_text = bound.to_string();
    let shown = cmd(
        &server,
        &[
            "portal",
            "show",
            "--address",
            "127.0.0.1",
            "--port",
            &port_text,
        ],
        "portal show",
    );
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("portal show JSON");
    assert_eq!(shown["ok"]["interface_name"], "lo", "{shown}");

    let (mut through_unbound, _tsih) = discovery_login(loopback(1, unbound), &initiator);
    assert_eq!(
        listed_values(&mut through_unbound, 0, "TargetAddress"),
        [format!("127.0.0.1:{unbound},1")]
    );
    let other = raw::InitiatorPort::fresh();
    let (mut through_bound, _tsih) = discovery_login(loopback(1, bound), &other);
    let mut ports = [unbound, bound];
    ports.sort_unstable();
    let both: Vec<String> = ports
        .iter()
        .map(|port| format!("127.0.0.1:{port},1"))
        .collect();
    assert_eq!(listed_values(&mut through_bound, 0, "TargetAddress"), both);
}

/// `portal add` on a device that does not exist answers `failed` with
/// ENODEV, and no Network Portal is left behind (ADR-0129).
#[test]
fn portal_add_on_a_missing_interface_fails() {
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    let mut command = Command::new(&server.cmd_bin);
    command
        .arg("--control-socket")
        .arg(&server.control_socket)
        .args([
            "portal",
            "add",
            "--address",
            "127.0.0.1",
            "--port",
            "0",
            "--interface-name",
            "riscsi-nodev0",
        ]);
    let output = run_timeout(command, CHILD_TIMEOUT, "portal add on a missing device");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "stdout={stdout}");
    assert!(stdout.contains("\"failed\""), "stdout={stdout}");
    assert!(
        stdout.contains("portal 127.0.0.1:0 on riscsi-nodev0: No such device"),
        "stdout={stdout}"
    );

    let list = cmd(&server, &["portal", "list"], "portal list");
    let listed: serde_json::Value = serde_json::from_slice(&list.stdout).expect("portal list JSON");
    assert_eq!(listed["ok"]["portals"], serde_json::json!([]), "{listed}");
}

/// SendTargets lists only the Targets whose Initiator ACL authorizes the
/// Discovery Session's InitiatorName, as the ACLs are at each request
/// (ADR-0006).
#[test]
fn sendtargets_lists_only_the_targets_the_initiator_acl_authorizes() {
    let server = spawn_server_with_a_target();
    let initiator = raw::InitiatorPort::fresh();
    cmd(
        &server,
        &[
            "target",
            "add",
            "--name",
            TARGET_BETA,
            "--initiator-acl",
            "iqn.2026-01.com.example:other",
        ],
        "target add",
    );
    let address = loopback(1, add_portal(&server));
    let (mut client, _tsih) = discovery_login(address, &initiator);
    assert_eq!(listed_targets(&mut client, 0), [TARGET_ALPHA]);

    cmd(
        &server,
        &[
            "target",
            "set",
            "--name",
            TARGET_BETA,
            "--initiator-acl",
            initiator.name.as_str(),
        ],
        "target set beta",
    );
    assert_eq!(listed_targets(&mut client, 1), [TARGET_ALPHA, TARGET_BETA]);
    cmd(
        &server,
        &[
            "target",
            "set",
            "--name",
            TARGET_ALPHA,
            "--initiator-acl",
            "none",
        ],
        "target set alpha",
    );
    assert_eq!(listed_targets(&mut client, 2), [TARGET_BETA]);
}

/// The status of a login on Connection `cid` of the Session `tsih` that the
/// target refuses.
fn refused_login(
    address: SocketAddr,
    initiator: &raw::InitiatorPort,
    session_keys: &[(&str, &str)],
    (tsih, cid): (u16, u16),
) -> (u8, u8) {
    let (_client, response) = raw::try_login_at(address, initiator, session_keys, tsih, cid, 1);
    assert_eq!(response.tsih, tsih, "the request's TSIH");
    (response.status_class, response.status_detail)
}

/// A Discovery login with the InitiatorName, ISID and TargetAddress of a live
/// Discovery Session reinstates it (RFC 7143 7.4.2.1, ADR-0047).
#[test]
fn a_discovery_login_at_the_same_address_reinstates_the_session() {
    let server = spawn_server_with_a_target();
    let address = loopback(1, add_portal(&server));
    let initiator = raw::InitiatorPort::fresh();

    let (mut old, old_tsih) = discovery_login(address, &initiator);
    send_targets(&mut old, 0);
    let (mut new, new_tsih) = discovery_login(address, &initiator);
    assert_ne!(new_tsih, old_tsih, "a new Session");
    assert!(old.at_end(), "the old Connection closed with no notice");
    send_targets(&mut new, 0);

    assert_eq!(
        refused_login(address, &initiator, &[], (old_tsih, 0)),
        (0x02, 0x0a),
        "the old Session does not exist"
    );
    send_targets(&mut new, 1);
}

/// Discovery Sessions of one initiator port at other addresses are
/// independent, on another Network Portal and on another address of one
/// wildcard portal alike (RFC 7143 7.4.2.1).
#[test]
fn a_discovery_login_at_another_address_leaves_the_session() {
    let server = spawn_server_with_a_target();
    let first_portal = add_portal(&server);
    let second_portal = add_portal(&server);
    let wildcard_portal = add_portal_at(&server, "0.0.0.0");
    let addresses = [
        loopback(1, first_portal),
        loopback(1, second_portal),
        loopback(1, wildcard_portal),
        loopback(2, wildcard_portal),
    ];
    let initiator = raw::InitiatorPort::fresh();

    let mut sessions: Vec<raw::DigestClient> = addresses
        .iter()
        .map(|address| discovery_login(*address, &initiator).0)
        .collect();
    for session in &mut sessions {
        send_targets(session, 0);
    }

    // One more login at the last address ends the Session there, and no other.
    let (mut reinstating, _tsih) = discovery_login(addresses[3], &initiator);
    let mut reinstated = sessions.pop().expect("four Sessions");
    assert!(reinstated.at_end(), "the Session at the same address ended");
    for session in &mut sessions {
        send_targets(session, 1);
    }
    send_targets(&mut reinstating, 0);
}

/// A login with the TSIH of a live Discovery Session answers as the login
/// table of RFC 7143 6.3.1 says, for a Session of one Connection (ADR-0090).
#[test]
fn a_login_on_a_discovery_tsih_follows_the_login_table() {
    let server = spawn_server_with_a_target();
    let address = loopback(1, add_portal(&server));
    let other_address = loopback(1, add_portal(&server));
    let initiator = raw::InitiatorPort::fresh();
    let (mut old, tsih) = discovery_login(address, &initiator);
    send_targets(&mut old, 0);

    let stranger = raw::InitiatorPort::fresh();
    let refusals = [
        ((0x02, 0x06), address, &initiator, &[][..], (tsih, 1)),
        ((0x02, 0x0a), address, &initiator, &[][..], (tsih + 1, 0)),
        ((0x02, 0x0a), address, &stranger, &[][..], (tsih, 0)),
        ((0x02, 0x0a), other_address, &initiator, &[][..], (tsih, 0)),
        ((0x02, 0x00), address, &initiator, &DISCOVERY[..], (tsih, 0)),
    ];
    for (status, address, initiator, session_keys, session) in refusals {
        assert_eq!(
            refused_login(address, initiator, session_keys, session),
            status,
            "at {address}, {session_keys:?}, TSIH and CID {session:?}"
        );
    }
    send_targets(&mut old, 1);

    // The live CID reinstates the Connection, and the Session goes on.
    let (mut new, response) = raw::try_login_at(address, &initiator, &[], tsih, 0, 2);
    raw::accepted(&response);
    assert_eq!(response.tsih, tsih, "the same Session");
    assert_eq!(
        (response.exp_cmd_sn, response.max_cmd_sn),
        (2, 2),
        "the Session's Command window"
    );
    assert!(old.at_end(), "the old Connection closed with no notice");
    send_targets(&mut new, 2);
}

/// `riscsi-cmd` exits by the response: 0 on success, and non-zero on every
/// error response, which it still prints.
#[test]
fn riscsi_cmd_exit_status_follows_the_response() {
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    let refused = [
        [
            "lun",
            "destroy",
            "--target-name",
            TARGET_ALPHA,
            "--number",
            "1",
        ]
        .as_slice(),
        ["target", "destroy", "--name", TARGET_BETA].as_slice(),
        ["block_device", "destroy", "--name", "absent"].as_slice(),
        ["portal", "destroy", "--address", "127.0.0.1"].as_slice(),
        ["target", "add", "--name", TARGET_ALPHA].as_slice(),
    ];

    cmd(
        &server,
        &["target", "add", "--name", TARGET_ALPHA],
        "target add",
    );

    for args in refused {
        let mut command = Command::new(&server.cmd_bin);
        command
            .arg("--control-socket")
            .arg(&server.control_socket)
            .args(args);
        let output = run_timeout(command, CHILD_TIMEOUT, "refused riscsi-cmd");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(1), "{args:?} stdout={stdout}");
        assert!(stdout.contains("\"error\""), "{args:?} stdout={stdout}");
        assert!(
            !output.stderr.is_empty(),
            "{args:?} names the refusal on stderr"
        );
    }
}

/// `portal add` on a port another socket already listens on answers with the
/// bind error, and no Network Portal is left behind (ADR-0096).
#[test]
fn portal_add_answers_a_failed_bind() {
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    let holder = std::net::TcpListener::bind("127.0.0.1:0").expect("hold a port");
    let port = holder.local_addr().expect("held port").port();
    let port_text = port.to_string();

    let mut command = Command::new(&server.cmd_bin);
    command
        .arg("--control-socket")
        .arg(&server.control_socket)
        .args(["portal", "add", "--address", "127.0.0.1", "--port"])
        .arg(&port_text);
    let output = run_timeout(command, CHILD_TIMEOUT, "portal add on a held port");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "stdout={stdout}");
    assert!(stdout.contains("\"failed\""), "stdout={stdout}");
    assert!(
        stdout.contains(&format!("portal 127.0.0.1:{port}: Address already in use")),
        "stdout={stdout}"
    );
    assert!(!output.stderr.is_empty(), "the refusal is named on stderr");

    let list = cmd(&server, &["portal", "list"], "portal list");
    let listed: serde_json::Value = serde_json::from_slice(&list.stdout).expect("portal list JSON");
    assert_eq!(listed["ok"]["portals"], serde_json::json!([]), "{listed}");
}

/// `portal add` on `127.0.0.1` with port 0. The returned port is the one
/// the server bound.
fn add_portal(server: &Server) -> u16 {
    add_portal_at(server, "127.0.0.1")
}

/// `portal add` on `address` with port 0.
fn add_portal_at(server: &Server, address: &str) -> u16 {
    let output = cmd(
        server,
        &["portal", "add", "--address", address, "--port", "0"],
        "portal add",
    );
    let port = port_from_portal_add(&output.stdout);
    assert_ne!(
        port,
        0,
        "portal add reported port 0: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    port
}

fn port_from_portal_add(stdout: &[u8]) -> u16 {
    let text = String::from_utf8_lossy(stdout);
    let key = "\"port\":";
    let start = text
        .find(key)
        .unwrap_or_else(|| panic!("portal add response has no port: {text}"))
        + key.len();
    let rest = text[start..].trim_start();
    let end = rest
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end]
        .parse()
        .unwrap_or_else(|_| panic!("portal add port is not a number: {text}"))
}

fn sendtargets_lists_two_targets(url_suffix: &str) {
    require_iscsi_ls();

    let mut server = spawn_server();
    wait_until_ready(&mut server);

    cmd(
        &server,
        &["target", "add", "--name", TARGET_ALPHA],
        "target add alpha",
    );
    cmd(
        &server,
        &["target", "add", "--name", TARGET_BETA],
        "target add beta",
    );
    let port = add_portal(&server);

    let url = format!("iscsi://127.0.0.1:{port}{url_suffix}");
    let mut ls = Command::new("iscsi-ls");
    ls.arg(&url);
    let output = run_timeout(ls, CHILD_TIMEOUT, "iscsi-ls");
    assert!(
        output.status.success(),
        "iscsi-ls failed status={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines: Vec<String> = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    lines.sort();
    let expected = [
        format!("Target:{TARGET_ALPHA} Portal:127.0.0.1:{port},1"),
        format!("Target:{TARGET_BETA} Portal:127.0.0.1:{port},1"),
    ];
    assert_eq!(lines, expected, "iscsi-ls stdout={stdout:?}");
}

fn require_iscsi_ls() {
    match Command::new("iscsi-ls").arg("--help").output() {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            panic!("iscsi-ls not found on PATH; install libiscsi-bin");
        }
        Err(error) => panic!("failed to invoke iscsi-ls: {error}"),
    }
}

fn spawn_server() -> Server {
    spawn_server_with(Stdio::inherit(), &[])
}

fn spawn_server_with(stderr: Stdio, envs: &[(&str, &str)]) -> Server {
    let dir = tempfile::tempdir().expect("tempdir");
    let control_socket = dir.path().join("control.sock");
    let server_bin = PathBuf::from(env!("CARGO_BIN_EXE_riscsi-server"));
    let cmd_bin = server_bin.with_file_name("riscsi-cmd");
    assert!(
        cmd_bin.is_file(),
        "riscsi-cmd missing at {}; make test builds it",
        cmd_bin.display()
    );

    let child = Command::new(&server_bin)
        .arg("--control-socket")
        .arg(&control_socket)
        .envs(envs.iter().copied())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap_or_else(|error| panic!("spawn riscsi-server: {error}"));

    Server {
        child,
        control_socket,
        cmd_bin,
        _dir: dir,
    }
}

fn wait_until_ready(server: &mut Server) {
    let deadline = Instant::now() + READY_TIMEOUT;
    let mut last: Option<Output> = None;
    while Instant::now() < deadline {
        if server.control_socket.exists() {
            let mut command = Command::new(&server.cmd_bin);
            command
                .arg("--control-socket")
                .arg(&server.control_socket)
                .args(["daemon", "show"]);
            let output = run_timeout(command, Duration::from_secs(2), "riscsi-cmd daemon show");
            if output.status.success() {
                return;
            }
            last = Some(output);
        }
        match server.child.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => panic!("riscsi-server exited before ready: {status}"),
            Err(error) => panic!("riscsi-server wait: {error}"),
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("riscsi-server not ready after {READY_TIMEOUT:?}; last daemon show={last:?}");
}

fn cmd(server: &Server, args: &[&str], label: &str) -> Output {
    let mut command = Command::new(&server.cmd_bin);
    command
        .arg("--control-socket")
        .arg(&server.control_socket)
        .args(args);
    let output = run_timeout(command, CHILD_TIMEOUT, label);
    assert!(
        output.status.success(),
        "{label} failed status={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn run_timeout(mut command: Command, timeout: Duration, name: &str) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {name}: {error}"));
    match wait_timeout(&mut child, timeout) {
        Ok(Some(_)) => child
            .wait_with_output()
            .unwrap_or_else(|error| panic!("{name} output: {error}")),
        Ok(None) => {
            let _ = child.kill();
            let output = child.wait_with_output();
            panic!("{name} timed out after {timeout:?}: {output:?}");
        }
        Err(error) => panic!("{name} wait: {error}"),
    }
}

fn wait_timeout(
    child: &mut Child,
    timeout: Duration,
) -> io::Result<Option<std::process::ExitStatus>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// The InitiatorName that holds a Discovery credential in the CHAP tests.
const CHAP_INITIATOR: &str = "iqn.2026-12.com.example:chap";
/// An InitiatorName without a Discovery credential.
const PLAIN_INITIATOR: &str = "iqn.2026-12.com.example:plain";

/// `riscsi-cmd` with `secret` and a line ending piped to its stdin.
fn cmd_with_secret(server: &Server, args: &[&str], secret: &str, label: &str) -> Output {
    use std::io::Write;
    let mut child = Command::new(&server.cmd_bin)
        .arg("--control-socket")
        .arg(&server.control_socket)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {label}: {error}"));
    let mut stdin = child.stdin.take().expect("stdin");
    stdin
        .write_all(format!("{secret}\n").as_bytes())
        .expect("write the secret");
    drop(stdin);
    match wait_timeout(&mut child, CHILD_TIMEOUT) {
        Ok(Some(_)) => {}
        Ok(None) => {
            let _ = child.kill();
            panic!("{label} timed out after {CHILD_TIMEOUT:?}");
        }
        Err(error) => panic!("{label} wait: {error}"),
    }
    let output = child
        .wait_with_output()
        .unwrap_or_else(|error| panic!("{label} output: {error}"));
    assert!(
        output.status.success(),
        "{label} failed status={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// `iscsi-ls` as `initiator`, with `user` (`name%secret`) in the URL when
/// given, and `envs`. The TargetNames it listed, or `None` when it failed.
fn chap_listing(
    port: u16,
    initiator: &str,
    user: Option<&str>,
    envs: &[(&str, &str)],
) -> Option<Vec<String>> {
    let user = user.map_or(String::new(), |user| format!("{user}@"));
    let mut ls = Command::new("iscsi-ls");
    ls.args(["-i", initiator, &format!("iscsi://{user}127.0.0.1:{port}")])
        .env_remove("LIBISCSI_CHAP_USERNAME")
        .env_remove("LIBISCSI_CHAP_PASSWORD")
        .env_remove("LIBISCSI_CHAP_TARGET_USERNAME")
        .env_remove("LIBISCSI_CHAP_TARGET_PASSWORD")
        .envs(envs.iter().copied());
    let output = run_timeout(ls, CHILD_TIMEOUT, "iscsi-ls");
    if !output.status.success() {
        return None;
    }
    let mut names: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Target:"))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(ToOwned::to_owned)
        .collect();
    names.sort();
    Some(names)
}

/// A Discovery login from an InitiatorName with a Discovery credential must
/// authenticate with its secret, and then lists the Targets whose ACL admits
/// that name; one without a credential still lists with None, and a
/// Discovery Target credential answers target authentication (ADR-0130).
#[test]
fn discovery_chap_needs_the_right_secret() {
    require_iscsi_ls();
    let mut server = spawn_server();
    wait_until_ready(&mut server);
    for (name, acl) in [
        (TARGET_ALPHA, CHAP_INITIATOR),
        (TARGET_BETA, PLAIN_INITIATOR),
    ] {
        cmd(
            &server,
            &["target", "add", "--name", name, "--initiator-acl", acl],
            "target add",
        );
    }
    let port = add_portal(&server);
    assert_eq!(
        chap_listing(port, CHAP_INITIATOR, None, &[]),
        Some(vec![TARGET_ALPHA.to_owned()]),
        "AuthMethod=None before a Discovery credential"
    );

    cmd_with_secret(
        &server,
        &[
            "discovery",
            "initiator-credential",
            "set",
            "--initiator-name",
            CHAP_INITIATOR,
            "--chap-name",
            "alice",
        ],
        "alice-secret-1",
        "discovery initiator-credential set",
    );
    assert_eq!(
        chap_listing(port, CHAP_INITIATOR, Some("alice%alice-secret-1"), &[]),
        Some(vec![TARGET_ALPHA.to_owned()]),
        "the right secret lists what the ACLs admit"
    );
    assert_eq!(
        chap_listing(port, CHAP_INITIATOR, Some("alice%wrong-secret-1"), &[]),
        None,
        "a wrong secret"
    );
    assert_eq!(
        chap_listing(port, CHAP_INITIATOR, None, &[]),
        None,
        "None is refused"
    );
    assert_eq!(
        chap_listing(port, PLAIN_INITIATOR, None, &[]),
        Some(vec![TARGET_BETA.to_owned()]),
        "a name without a Discovery credential lists with None"
    );

    cmd_with_secret(
        &server,
        &[
            "discovery",
            "target-credential",
            "set",
            "--chap-name",
            "portal",
        ],
        "target-secret-1",
        "discovery target-credential set",
    );
    let mutual = [
        ("LIBISCSI_CHAP_TARGET_USERNAME", "portal"),
        ("LIBISCSI_CHAP_TARGET_PASSWORD", "target-secret-1"),
    ];
    assert_eq!(
        chap_listing(port, CHAP_INITIATOR, Some("alice%alice-secret-1"), &mutual),
        Some(vec![TARGET_ALPHA.to_owned()]),
        "target authentication"
    );
    let forged = [
        ("LIBISCSI_CHAP_TARGET_USERNAME", "portal"),
        ("LIBISCSI_CHAP_TARGET_PASSWORD", "other-secret-1"),
    ];
    assert_eq!(
        chap_listing(port, CHAP_INITIATOR, Some("alice%alice-secret-1"), &forged),
        None,
        "the initiator refuses a Target answer it cannot check"
    );

    let shown = cmd(&server, &["discovery", "show"], "discovery show");
    let text = String::from_utf8_lossy(&shown.stdout);
    assert!(
        !text.contains("alice-secret-1") && !text.contains("target-secret-1"),
        "{text}"
    );
    assert!(text.contains("alice") && text.contains("portal"), "{text}");
}

/// A Target that names Portal Groups is reached only through their portals:
/// SendTargets on a Discovery Session through another portal gives each with
/// the tag of its group, a Normal login through another portal answers 0203,
/// one through a group's portal declares that group's tag, and `all` puts
/// every portal back in group 1 (ADR-0138).
#[test]
fn a_target_is_reached_only_through_its_own_portal_groups() {
    let server = spawn_server_with_a_target();
    let outside = loopback(1, add_portal(&server));
    let inside_port = add_portal_at(&server, "127.0.1.1");
    let inside = SocketAddr::from(([127, 0, 1, 1], inside_port));
    let group = format!("4=127.0.1.1:{inside_port}");
    cmd(
        &server,
        &[
            "target",
            "set",
            "--name",
            TARGET_ALPHA,
            "--portal-group",
            &group,
        ],
        "target set portal groups",
    );
    let (mut client, _tsih) = discovery_login(outside, &raw::InitiatorPort::fresh());
    assert_eq!(
        listed_values(&mut client, 0, "TargetAddress"),
        [format!("127.0.1.1:{inside_port},4")]
    );

    let normal = [("TargetName", TARGET_ALPHA)];
    let tag = |address| {
        let (_client, response) =
            raw::try_login_at(address, &raw::InitiatorPort::fresh(), &normal, 0, 0, 0);
        raw::accepted(&response);
        TextKeys::parse(&response.data_segment)
            .expect("login keys")
            .lookup("TargetPortalGroupTag")
            .map(str::to_owned)
    };
    assert_eq!(
        refused_login(outside, &raw::InitiatorPort::fresh(), &normal, (0, 0)),
        (0x02, 0x03),
        "Not found through a portal outside the groups"
    );
    assert_eq!(tag(inside), Some("4".to_owned()));

    cmd(
        &server,
        &[
            "target",
            "set",
            "--name",
            TARGET_ALPHA,
            "--portal-groups",
            "all",
        ],
        "target set all portals",
    );
    assert_eq!(tag(outside), Some("1".to_owned()));
    assert_eq!(tag(inside), Some("1".to_owned()));
}
