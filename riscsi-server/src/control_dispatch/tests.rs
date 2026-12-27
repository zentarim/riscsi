use super::*;
use std::io::Write;

use crate::portal::DEFAULT_LOGIN_TIMEOUT_SECS;
use crate::runtime::test_main_runtime;
use crate::target::{
    DEFAULT_MAX_TCP_CONNECTIONS, DEFAULT_TASK_QUEUE_LENGTH, MEDIUM_REGION_CAP, TargetCaps,
};
use riscsi_scsi::MAX_LUN_NUMBER;
use uring::IORING_MAX_REG_BUFFERS;

fn temp_raw_file_image(size: usize) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.raw");
    {
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&vec![0_u8; size]).unwrap();
    }
    (dir, path)
}

fn cmd(layer: &str, op: &str, params: serde_json::Value) -> Command {
    Command {
        layer: layer.into(),
        op: op.into(),
        id: "t1".into(),
        params,
    }
}

fn dispatch_now(
    rt: &tokio::runtime::Runtime,
    runtime: &mut ControlState,
    command: Command,
) -> Response {
    rt.block_on(dispatch(runtime, command))
}

/// `portal add` with port 0, returning the port the listener bound.
fn added_portal_port(rt: &tokio::runtime::Runtime, runtime: &mut ControlState) -> u16 {
    let response = dispatch_now(
        rt,
        runtime,
        cmd(
            "portal",
            "add",
            json!({ "address": "127.0.0.1", "port": 0 }),
        ),
    );
    assert!(response.error.is_none(), "{response:?}");
    let ok = response.ok.expect("portal add ok");
    assert_eq!(ok["address"], "127.0.0.1");
    assert!(ok.get("operational").is_none());
    assert_eq!(ok["interface_name"], serde_json::Value::Null);
    let port = u16::try_from(ok["port"].as_u64().expect("port")).expect("port fits u16");
    assert_ne!(port, 0, "portal add reported port 0");
    port
}

#[test]
fn five_command_sequence_via_dispatch() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    // Default task depth registers more locked memory than an 8 MiB memlock.
    runtime.target_caps.task_queue_length = 4;

    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({ "name": "disk0", "path": path }),
        ),
    );
    assert!(response.error.is_none(), "{response:?}");

    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:storage" }),
        ),
    );
    assert!(response.error.is_none(), "{response:?}");

    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "lun",
            "add",
            json!({
                "target_name": "iqn.2026-01.example:storage",
                "number": 1,
                "block_device_name": "disk0",
            }),
        ),
    );
    assert!(response.error.is_none(), "{response:?}");
    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "lun",
            "show",
            json!({ "target_name": "iqn.2026-01.example:storage", "number": 1 }),
        ),
    );
    assert_eq!(
        response.ok, shown.ok,
        "lun add answers what lun show reports"
    );
    assert_eq!(shown.ok.as_ref().unwrap()["block_device_name"], "disk0");

    let port = added_portal_port(&rt, &mut runtime);

    let list = dispatch_now(&rt, &mut runtime, cmd("portal", "list", json!({})));
    let portals = list.ok.unwrap();
    assert_eq!(portals["portals"][0]["port"], port);
    assert!(portals["portals"][0].get("operational").is_none());

    let luns = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "lun",
            "list",
            json!({ "target_name": "iqn.2026-01.example:storage" }),
        ),
    );
    let ok = luns.ok.unwrap();
    assert_eq!(ok["luns"][1]["number"], 1);
    assert_eq!(ok["luns"][1]["block_device_name"], "disk0");

    let _ = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "destroy",
            json!({ "address": "127.0.0.1", "port": port }),
        ),
    );
}

#[test]
fn destroy_closes_listening_portal() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let port = added_portal_port(&rt, &mut runtime);
    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "destroy",
            json!({ "address": "127.0.0.1", "port": port }),
        ),
    );
    assert!(response.error.is_none(), "{response:?}");
    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "show",
            json!({ "address": "127.0.0.1", "port": port }),
        ),
    );
    assert_eq!(shown.error.as_ref().unwrap().code, "not_found");
}

#[test]
fn add_duplicate_portal_is_already_exists() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let port = added_portal_port(&rt, &mut runtime);
    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "add",
            json!({ "address": "127.0.0.1", "port": port }),
        ),
    );
    assert_eq!(response.error.as_ref().unwrap().code, "already_exists");
    let _ = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "destroy",
            json!({ "address": "127.0.0.1", "port": port }),
        ),
    );
}

/// A Network Portal address is an IP literal; IPv6 may come in brackets and
/// is stored in canonical form (ADR-0096).
#[test]
fn portal_address_is_an_ip_literal() {
    let parsed = |text| parse_portal_address(text).unwrap();
    assert_eq!(parsed("127.0.0.1"), IpAddr::from([127, 0, 0, 1]));
    assert_eq!(parsed("[::1]"), IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(parsed("::1"), IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(
        PortalKey::new(parsed("::0"), 3260),
        PortalKey::new(parsed("::"), 3260),
    );
    assert_eq!(parsed("0:0::1").to_string(), "::1");
    for refused in ["localhost", "fe80::1%eth0", "[127.0.0.1]", "[::1", ""] {
        let error = parse_portal_address(refused).unwrap_err();
        assert_eq!(
            error,
            format!("portal address is not an IP address: {refused}")
        );
    }
}

/// Every portal op refuses a host name as invalid_params, before any bind.
#[test]
fn portal_host_name_is_invalid_params() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    for op in ["add", "destroy", "show"] {
        let response = dispatch_now(
            &rt,
            &mut runtime,
            cmd("portal", op, json!({ "address": "localhost", "port": 0 })),
        );
        let error = response.error.as_ref().expect("refused");
        assert_eq!(error.code, "invalid_params", "{op}: {error:?}");
        assert!(
            error
                .message
                .contains("portal address is not an IP address: localhost"),
            "{op}: {error:?}"
        );
    }
    assert!(runtime.portal_list().is_empty());
}

/// `portal add` refuses an interface name Linux would cut or drop, before
/// any bind (ADR-0129).
#[test]
fn portal_interface_name_is_checked() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    for refused in ["", "a234567890123456", "..", "eth0:1", "eth 0"] {
        let response = dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "portal",
                "add",
                json!({ "address": "127.0.0.1", "port": 0, "interface_name": refused }),
            ),
        );
        let error = response.error.as_ref().expect("refused");
        assert_eq!(error.code, "invalid_params", "{refused:?}: {error:?}");
        assert!(error.message.contains("interface name"), "{error:?}");
    }
    assert!(runtime.portal_list().is_empty());
}

/// `portal add`, `show` and `list` give the Portal interface; a missing
/// device answers `failed` (ADR-0129).
#[test]
fn portal_replies_give_the_interface() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let added = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "add",
            json!({ "address": "127.0.0.1", "port": 0, "interface_name": "lo" }),
        ),
    );
    let ok = added.ok.expect("portal add ok");
    assert_eq!(ok["interface_name"], "lo");
    let port = ok["port"].clone();

    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "show",
            json!({ "address": "127.0.0.1", "port": port }),
        ),
    );
    assert_eq!(shown.ok.expect("portal show ok")["interface_name"], "lo");
    let listed = dispatch_now(&rt, &mut runtime, cmd("portal", "list", json!({})));
    assert_eq!(
        listed.ok.expect("portal list ok")["portals"][0]["interface_name"],
        "lo"
    );

    let missing = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "add",
            json!({ "address": "127.0.0.1", "port": 0, "interface_name": "riscsi-nodev0" }),
        ),
    );
    let error = missing.error.as_ref().expect("refused");
    assert_eq!(error.code, "failed", "{error:?}");
    assert!(error.message.contains("on riscsi-nodev0"), "{error:?}");
    assert_eq!(runtime.portal_list().len(), 1);
}

/// The TCP settings of a portal reply.
fn reply_tcp(reply: &serde_json::Value) -> [u64; 4] {
    [
        "tcp_keepalive_idle",
        "tcp_keepalive_interval",
        "tcp_keepalive_count",
        "tcp_user_timeout",
    ]
    .map(|field| {
        reply[field]
            .as_u64()
            .unwrap_or_else(|| panic!("{field}: {reply}"))
    })
}

/// `portal add` gives the TCP settings their defaults unless it names them,
/// and refuses one out of range before any bind (ADR-0147).
#[test]
fn portal_add_takes_tcp_settings() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let port = added_portal_port(&rt, &mut runtime);
    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "show",
            json!({ "address": "127.0.0.1", "port": port }),
        ),
    );
    assert_eq!(
        reply_tcp(&shown.ok.expect("portal show ok")),
        [7200, 75, 9, 0]
    );

    let added = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "add",
            json!({
                "address": "127.0.0.1",
                "port": 0,
                "tcp_keepalive_idle": 0,
                "tcp_user_timeout": 30,
            }),
        ),
    );
    assert_eq!(reply_tcp(&added.ok.expect("portal add ok")), [0, 75, 9, 30]);

    let refused = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "add",
            json!({ "address": "127.0.0.1", "port": 0, "tcp_keepalive_count": 128 }),
        ),
    );
    let error = refused.error.as_ref().expect("refused");
    assert_eq!(error.code, "invalid_params", "{error:?}");
    assert_eq!(error.message, "tcp_keepalive_count must be 1 to 127");
    assert_eq!(runtime.portal_list().len(), 2);
}

/// `portal set` patches only the TCP settings it names, and `show` and
/// `list` report them (ADR-0147).
#[test]
fn portal_set_patches_tcp_settings() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let port = added_portal_port(&rt, &mut runtime);
    let set = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "set",
            json!({
                "address": "127.0.0.1",
                "port": port,
                "tcp_keepalive_interval": 10,
                "tcp_keepalive_count": 3,
            }),
        ),
    );
    let ok = set.ok.expect("portal set ok");
    assert_eq!(ok["port"], port);
    assert_eq!(ok["interface_name"], serde_json::Value::Null);
    assert_eq!(reply_tcp(&ok), [7200, 10, 3, 0]);

    let again = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "set",
            json!({ "address": "127.0.0.1", "port": port, "tcp_user_timeout": 60 }),
        ),
    );
    assert_eq!(
        reply_tcp(&again.ok.expect("portal set ok")),
        [7200, 10, 3, 60]
    );
    let listed = dispatch_now(&rt, &mut runtime, cmd("portal", "list", json!({})));
    assert_eq!(
        reply_tcp(&listed.ok.expect("portal list ok")["portals"][0]),
        [7200, 10, 3, 60]
    );
}

/// `portal set` refuses no fields, a value out of range, and a missing
/// portal, and changes nothing when it refuses (ADR-0147).
#[test]
fn portal_set_refusals() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let port = added_portal_port(&rt, &mut runtime);
    let cases = [
        (
            json!({ "address": "127.0.0.1", "port": port }),
            "invalid_params",
            "portal set requires at least one field".to_owned(),
        ),
        (
            json!({
                "address": "127.0.0.1",
                "port": port,
                "tcp_keepalive_idle": 30,
                "tcp_keepalive_interval": 0,
            }),
            "invalid_params",
            "tcp_keepalive_interval must be 1 to 32767".to_owned(),
        ),
        (
            json!({ "address": "127.0.0.1", "port": port + 1, "tcp_keepalive_idle": 30 }),
            "not_found",
            format!("portal not found: 127.0.0.1:{}", port + 1),
        ),
    ];
    for (params, code, message) in cases {
        let response = dispatch_now(&rt, &mut runtime, cmd("portal", "set", params));
        let error = response.error.as_ref().expect("refused");
        assert_eq!((error.code.as_str(), &error.message), (code, &message));
    }
    let key = PortalKey::new("127.0.0.1".parse().unwrap(), port);
    assert_eq!(
        runtime.portal_settings(&key),
        Some(PortalSettings::default())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn portal_start_and_request_shutdown_are_unsupported() {
    let mut runtime = ControlState::new();
    let start = dispatch(
        &mut runtime,
        cmd(
            "portal",
            "start",
            json!({ "address": "127.0.0.1", "port": 3260 }),
        ),
    )
    .await;
    assert_eq!(start.error.as_ref().unwrap().code, "unsupported_op");
    let shutdown = dispatch(
        &mut runtime,
        cmd(
            "portal",
            "request_shutdown",
            json!({ "address": "127.0.0.1", "port": 3260 }),
        ),
    )
    .await;
    assert_eq!(shutdown.error.as_ref().unwrap().code, "unsupported_op");
}

#[test]
fn add_lun_zero_is_invalid() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    dispatch_now(
        &rt,
        &mut runtime,
        cmd("target", "add", json!({ "name": "iqn.2026-01.example:t" })),
    );
    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "lun",
            "add",
            json!({ "target_name": "iqn.2026-01.example:t", "number": 0 }),
        ),
    );
    assert_eq!(response.error.as_ref().unwrap().code, "invalid_params");
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_answers_what_show_reports() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    let added = dispatch(
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({
                "name": "disk0",
                "path": path,
                "logical_block_size": 4096,
            }),
        ),
    )
    .await;
    let shown = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "disk0" })),
    )
    .await;
    let show_ok = shown.ok.unwrap();
    assert_eq!(added.ok.unwrap(), show_ok);
    assert_eq!(show_ok["name"], "disk0");
    assert_eq!(show_ok["path"], path.to_str().unwrap());
    assert_eq!(show_ok["logical_block_size"], 4096);
    assert_eq!(show_ok["physical_block_size"], 4096);
    assert_eq!(show_ok["rotation_rate"], 0);
    assert_eq!(show_ok["capacity_bytes"], 4096);
    assert_eq!(show_ok["backend"], "raw_file");
    assert_eq!(show_ok["provisioning"], "thin");
    assert_eq!(show_ok["direct"], false);
    assert_eq!(show_ok["read_only"], false);
    assert_eq!(show_ok["lost"], false);
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_applies_read_only_to_every_backend() {
    let (_dir, path) = temp_raw_file_image(4096);
    let qcow2 = path.with_extension("qcow2");
    riscsi_qcow2::write_image(&qcow2, &riscsi_qcow2::ImageSpec::empty(4096)).unwrap();
    let mut runtime = ControlState::new();
    for (name, path, backend) in [("raw0", &path, "raw_file"), ("disk0", &qcow2, "qcow2")] {
        let added = dispatch(
            &mut runtime,
            cmd(
                "block_device",
                "add",
                json!({ "name": name, "path": path, "backend": backend, "read_only": true }),
            ),
        )
        .await;
        assert!(added.error.is_none(), "{:?}", added.error);
        let shown = dispatch(
            &mut runtime,
            cmd("block_device", "show", json!({ "name": name })),
        )
        .await;
        assert_eq!(shown.ok.unwrap()["read_only"], true, "{backend}");
    }
}

/// The Physical block size is the logical block size times a power of two
/// (ADR-0132).
#[tokio::test(flavor = "current_thread")]
async fn block_device_add_takes_a_physical_block_size() {
    let (_dir, path) = temp_raw_file_image(8192);
    let mut runtime = ControlState::new();
    let add = |name: &str, physical: u64| {
        cmd(
            "block_device",
            "add",
            json!({
                "name": name,
                "path": path,
                "logical_block_size": 512,
                "physical_block_size": physical,
            }),
        )
    };
    let refused = dispatch(&mut runtime, add("disk0", 1536)).await;
    let error = refused.error.unwrap();
    assert_eq!(error.code, "invalid_params");
    assert!(
        error.message.contains("physical_block_size 1536"),
        "{}",
        error.message
    );
    assert!(runtime.block_devices.is_empty());

    assert!(
        dispatch(&mut runtime, add("disk0", 4096))
            .await
            .ok
            .is_some()
    );
    let shown = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "disk0" })),
    )
    .await;
    assert_eq!(shown.ok.unwrap()["physical_block_size"], 4096);
}

/// The rotation rate is one SBC-4 defines (ADR-0133).
#[tokio::test(flavor = "current_thread")]
async fn block_device_add_takes_a_rotation_rate() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    let add = |rate: u16| {
        cmd(
            "block_device",
            "add",
            json!({ "name": "disk0", "path": path, "rotation_rate": rate }),
        )
    };
    for reserved in [2, 1024, 65535] {
        let error = dispatch(&mut runtime, add(reserved)).await.error.unwrap();
        assert_eq!(error.code, "invalid_params");
        assert!(error.message.contains("rotation_rate"), "{}", error.message);
    }
    assert!(runtime.block_devices.is_empty());

    assert!(dispatch(&mut runtime, add(1)).await.ok.is_some());
    let shown = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "disk0" })),
    )
    .await;
    assert_eq!(shown.ok.unwrap()["rotation_rate"], 1);
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_refuses_a_zero_logical_block_size() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    for backend in ["raw_file", "qcow2"] {
        let added = dispatch(
            &mut runtime,
            cmd(
                "block_device",
                "add",
                json!({
                    "name": "disk0",
                    "path": path,
                    "backend": backend,
                    "logical_block_size": 0,
                }),
            ),
        )
        .await;
        let error = added.error.expect(backend);
        assert_eq!(error.code, "invalid_params", "{backend}");
        assert!(error.message.contains("logical_block_size"), "{backend}");
    }
    assert!(runtime.block_devices.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_applies_provisioning() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    let added = dispatch(
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({ "name": "disk0", "path": path, "provisioning": "full" }),
        ),
    )
    .await;
    assert!(added.ok.is_some(), "{added:?}");
    let shown = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "disk0" })),
    )
    .await;
    assert_eq!(shown.ok.unwrap()["provisioning"], "full");
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_applies_direct() {
    // tmpfs reports no direct I/O alignment, so the image sits in the build
    // directory.
    let build = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    let dir = tempfile::tempdir_in(build).unwrap();
    let path = dir.path().join("disk.raw");
    std::fs::write(&path, vec![0_u8; 1 << 16]).unwrap();
    let mut runtime = ControlState::new();
    let added = dispatch(
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({
                "name": "disk0",
                "path": path,
                "logical_block_size": 4096,
                "direct": true,
            }),
        ),
    )
    .await;
    if let Some(error) = added.error {
        assert_eq!(error.code, "invalid_params");
        assert!(error.message.contains("direct I/O"), "{}", error.message);
        return;
    }
    let shown = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "disk0" })),
    )
    .await;
    assert_eq!(shown.ok.unwrap()["direct"], true);
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_applies_direct_to_qcow2() {
    // tmpfs reports no direct I/O alignment, so the image sits in the build
    // directory.
    let build = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    let dir = tempfile::tempdir_in(build).unwrap();
    let path = dir.path().join("disk.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(1 << 16);
    spec.cluster_bits = 12;
    riscsi_qcow2::write_image(&path, &spec).unwrap();
    let mut runtime = ControlState::new();
    let added = dispatch(
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({
                "name": "disk0",
                "path": path,
                "backend": "qcow2",
                "logical_block_size": 4096,
                "direct": true,
            }),
        ),
    )
    .await;
    if let Some(error) = added.error {
        assert_eq!(error.code, "invalid_params");
        assert!(error.message.contains("direct I/O"), "{}", error.message);
        return;
    }
    let shown = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "disk0" })),
    )
    .await;
    assert_eq!(shown.ok.unwrap()["direct"], true);
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_refuses_unknown_provisioning() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    let added = dispatch(
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({ "name": "disk0", "path": path, "provisioning": "thick" }),
        ),
    )
    .await;
    assert_eq!(added.error.as_ref().unwrap().code, "invalid_params");
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_list_reads_opened_devices_and_sorts_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let path_b = dir.path().join("b.raw");
    let path_a = dir.path().join("a.raw");
    std::fs::write(&path_b, vec![0_u8; 4096]).unwrap();
    std::fs::write(&path_a, vec![0_u8; 8192]).unwrap();
    let mut runtime = ControlState::new();

    assert!(
        dispatch(
            &mut runtime,
            cmd(
                "block_device",
                "add",
                json!({ "name": "disk-b", "path": path_b }),
            ),
        )
        .await
        .error
        .is_none()
    );
    assert!(
        dispatch(
            &mut runtime,
            cmd(
                "block_device",
                "add",
                json!({ "name": "disk-a", "path": path_a }),
            ),
        )
        .await
        .error
        .is_none()
    );

    let listed = dispatch(&mut runtime, cmd("block_device", "list", json!({}))).await;
    let devices = listed.ok.unwrap()["block_devices"].clone();
    assert_eq!(devices[0]["name"], "disk-a");
    assert_eq!(devices[0]["path"], path_a.to_str().unwrap());
    assert_eq!(devices[0]["logical_block_size"], 512);
    assert_eq!(devices[0]["capacity_bytes"], 8192);
    assert_eq!(devices[0]["backend"], "raw_file");
    assert_eq!(devices[1]["name"], "disk-b");
    assert_eq!(devices[1]["path"], path_b.to_str().unwrap());
    assert_eq!(devices[1]["capacity_bytes"], 4096);
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_show_missing_is_not_found() {
    let mut runtime = ControlState::new();
    let response = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "missing" })),
    )
    .await;
    assert_eq!(response.error.as_ref().unwrap().code, "not_found");
}

#[tokio::test(flavor = "current_thread")]
async fn host_block_device_refuses_a_regular_file_and_qcow2_caches() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    let added = dispatch(
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({ "name": "host0", "path": path, "backend": "host_block_device" }),
        ),
    )
    .await;
    let error = added.error.unwrap();
    assert_eq!(error.code, "invalid_params");
    assert!(
        error.message.ends_with("; use backend raw_file"),
        "{}",
        error.message
    );
    for (option, value) in [
        ("l2_cache_size", json!(65536)),
        ("refcount_cache_size", json!(65536)),
        ("guess_backing_format", json!(true)),
    ] {
        let added = dispatch(
            &mut runtime,
            cmd(
                "block_device",
                "add",
                json!({
                    "name": "host0",
                    "path": path,
                    "backend": "host_block_device",
                    option: value,
                }),
            ),
        )
        .await;
        let error = added.error.expect(option);
        assert_eq!(error.code, "invalid_params", "{option}");
        assert!(error.message.contains("host_block_device"), "{option}");
    }
    assert!(runtime.block_devices.is_empty());
}

/// On the device named by `RISCSI_TEST_HOST_BLOCK_DEVICE`, when set: the
/// defaults a Host Block Device takes, and a second name for it refused.
#[tokio::test(flavor = "current_thread")]
async fn host_block_device_defaults_to_full_and_is_held_once() {
    let Some(path) = std::env::var_os("RISCSI_TEST_HOST_BLOCK_DEVICE") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut runtime = ControlState::new();
    let add = |name: &str| {
        cmd(
            "block_device",
            "add",
            json!({ "name": name, "path": path, "backend": "host_block_device" }),
        )
    };
    let added = dispatch(&mut runtime, add("host0")).await;
    assert!(added.error.is_none(), "{:?}", added.error);
    let shown = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "host0" })),
    )
    .await
    .ok
    .unwrap();
    assert_eq!(shown["backend"], "host_block_device");
    assert_eq!(shown["provisioning"], "full");
    assert_eq!(shown["direct"], false);
    assert!(shown["logical_block_size"].as_u64().unwrap() >= 512);
    let second = dispatch(&mut runtime, add("host1")).await.error.unwrap();
    assert_eq!(second.code, "busy");
    assert!(
        second
            .message
            .ends_with("is already open in block device host0"),
        "the in-use check names the holder before the kernel claim refuses: {}",
        second.message
    );
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_rejects_an_unknown_backend() {
    let mut runtime = ControlState::new();
    let response = dispatch(
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({
                "name": "disk0",
                "path": "/tmp/disk.qcow2",
                "backend": "nbd",
            }),
        ),
    )
    .await;
    assert_eq!(response.error.as_ref().unwrap().code, "invalid_params");
}

#[test]
fn daemon_show_returns_default_caps() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let response = dispatch_now(&rt, &mut runtime, cmd("daemon", "show", json!({})));
    let ok = response.ok.expect("show");
    assert_eq!(ok["task_queue_length"], DEFAULT_TASK_QUEUE_LENGTH);
    assert_eq!(ok["max_tcp_connections"], DEFAULT_MAX_TCP_CONNECTIONS);
    assert_eq!(ok["max_recv_data_segment_length"], 262_144);
    assert_eq!(ok["login_timeout"], DEFAULT_LOGIN_TIMEOUT_SECS);
}

#[test]
fn daemon_set_patches_one_field_and_echoes_full_snapshot() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd("daemon", "set", json!({ "task_queue_length": 8 })),
    );
    let ok = response.ok.expect("set");
    assert_eq!(ok["task_queue_length"], 8);
    assert_eq!(ok["max_tcp_connections"], DEFAULT_MAX_TCP_CONNECTIONS);
    assert_eq!(ok["max_recv_data_segment_length"], 262_144);
    assert_eq!(ok["login_timeout"], DEFAULT_LOGIN_TIMEOUT_SECS);
    assert_eq!(runtime.target_caps.task_queue_length, 8);
    assert_eq!(runtime.login_timeout, DEFAULT_LOGIN_TIMEOUT_SECS);
}

#[test]
fn daemon_set_login_timeout_patches_and_echoes_full_snapshot() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd("daemon", "set", json!({ "login_timeout": 5 })),
    );
    let ok = response.ok.expect("set");
    assert_eq!(ok["login_timeout"], 5);
    assert_eq!(ok["task_queue_length"], DEFAULT_TASK_QUEUE_LENGTH);
    assert_eq!(ok["max_tcp_connections"], DEFAULT_MAX_TCP_CONNECTIONS);
    assert_eq!(ok["max_recv_data_segment_length"], 262_144);
    assert_eq!(runtime.login_timeout, 5);
    assert_eq!(runtime.target_caps, TargetCaps::default());
}

#[test]
fn daemon_set_login_timeout_zero_is_invalid() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd("daemon", "set", json!({ "login_timeout": 0 })),
    );
    assert_eq!(response.error.as_ref().unwrap().code, "invalid_params");
    assert_eq!(runtime.login_timeout, DEFAULT_LOGIN_TIMEOUT_SECS);
    assert_eq!(runtime.target_caps, TargetCaps::default());
}

#[test]
fn daemon_set_empty_is_invalid() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let response = dispatch_now(&rt, &mut runtime, cmd("daemon", "set", json!({})));
    assert_eq!(response.error.as_ref().unwrap().code, "invalid_params");
    assert_eq!(runtime.target_caps, TargetCaps::default());
    assert_eq!(runtime.login_timeout, DEFAULT_LOGIN_TIMEOUT_SECS);
}

#[test]
fn daemon_set_zero_is_invalid() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd("daemon", "set", json!({ "task_queue_length": 0 })),
    );
    assert_eq!(response.error.as_ref().unwrap().code, "invalid_params");
    assert_eq!(
        runtime.target_caps.task_queue_length,
        DEFAULT_TASK_QUEUE_LENGTH
    );
    assert_eq!(runtime.login_timeout, DEFAULT_LOGIN_TIMEOUT_SECS);
}

#[test]
fn daemon_set_region_budget_impossible_is_invalid() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let too_many = ((IORING_MAX_REG_BUFFERS - 1 - MEDIUM_REGION_CAP as usize) / 3) + 1;
    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd("daemon", "set", json!({ "max_tcp_connections": too_many })),
    );
    assert_eq!(response.error.as_ref().unwrap().code, "invalid_params");
    assert!(
        response
            .error
            .as_ref()
            .unwrap()
            .message
            .contains("region budget"),
        "{response:?}"
    );
    assert_eq!(
        runtime.target_caps.max_tcp_connections,
        DEFAULT_MAX_TCP_CONNECTIONS
    );
    assert_eq!(runtime.login_timeout, DEFAULT_LOGIN_TIMEOUT_SECS);
}

#[test]
fn target_add_after_set_uses_new_caps_existing_target_unchanged() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    assert!(
        dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "target",
                "add",
                json!({ "name": "iqn.2026-01.example:old" })
            ),
        )
        .error
        .is_none()
    );
    assert!(
        dispatch_now(
            &rt,
            &mut runtime,
            cmd("daemon", "set", json!({ "task_queue_length": 8 })),
        )
        .error
        .is_none()
    );
    assert!(
        dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "target",
                "add",
                json!({ "name": "iqn.2026-01.example:new" })
            ),
        )
        .error
        .is_none()
    );
    let old = rt
        .block_on(runtime.target_status("iqn.2026-01.example:old"))
        .expect("old");
    let new = rt
        .block_on(runtime.target_status("iqn.2026-01.example:new"))
        .expect("new");
    assert_eq!(old.task_slots_total, DEFAULT_TASK_QUEUE_LENGTH);
    assert_eq!(new.task_slots_total, 8);
}

#[test]
fn target_destroy_drains_thread() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    assert!(
        dispatch_now(
            &rt,
            &mut runtime,
            cmd("target", "add", json!({ "name": "iqn.2026-01.example:t" })),
        )
        .error
        .is_none()
    );
    let response = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "destroy",
            json!({ "name": "iqn.2026-01.example:t" }),
        ),
    );
    assert!(response.error.is_none(), "{response:?}");
    assert!(!runtime.targets.contains_key("iqn.2026-01.example:t"));
}

#[test]
fn target_add_refuses_a_name_that_is_not_an_iscsi_name() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let too_long = format!("iqn.2026-01.example:{}", "a".repeat(204));
    let cases = [
        ("iqn.example:t", "an iqn. name needs a yyyy-mm. date"),
        ("iqn.2026-01.com.Example:t", "has uppercase letters"),
        ("t", "does not start with iqn., eui. or naa."),
        (too_long.as_str(), "is longer than 223 bytes"),
    ];
    for (name, reason) in cases {
        let response = dispatch_now(
            &rt,
            &mut runtime,
            cmd("target", "add", json!({ "name": name })),
        );
        let error = response.error.as_ref().expect("refused");
        assert_eq!(error.code, "invalid_params", "{name}");
        assert_eq!(error.message, format!("target name {name:?} {reason}"));
        assert!(!runtime.targets.contains_key(name), "{name}");
    }
}

/// A Target carries no NOP-In settings: they belong to the Network Portal
/// (ADR-0148).
#[test]
fn target_replies_carry_no_nop_settings() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let name = "iqn.2026-01.example:nop";

    let added = dispatch_now(
        &rt,
        &mut runtime,
        cmd("target", "add", json!({ "name": name })),
    );
    let added = added.ok.expect("target add ok");
    assert!(added.get("nop_idle_interval").is_none(), "{added}");
    assert!(added.get("nop_response_timeout").is_none(), "{added}");

    let nop_only = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": name, "nop_idle_interval": 5 }),
        ),
    );
    let error = nop_only.error.as_ref().expect("refused");
    assert_eq!(
        (error.code.as_str(), error.message.as_str()),
        ("invalid_params", "target set requires at least one field")
    );
}

/// The NOP-In settings of a portal: `portal add` takes them with defaults 0
/// and 30, `portal set` patches only those it names, `show` and `list`
/// report them, and a zero response timeout is refused (ADR-0148).
#[test]
fn portal_nop_settings_default_patch_and_reject_zero() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let nop = |reply: &serde_json::Value| {
        [
            reply["nop_idle_interval"]
                .as_u64()
                .expect("nop_idle_interval"),
            reply["nop_response_timeout"]
                .as_u64()
                .expect("nop_response_timeout"),
        ]
    };

    let added = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "add",
            json!({ "address": "127.0.0.1", "port": 0 }),
        ),
    );
    let added = added.ok.expect("portal add ok");
    assert_eq!(nop(&added), [0, 30]);
    let port = added["port"].as_u64().expect("port");

    let explicit = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "add",
            json!({
                "address": "127.0.0.1",
                "port": 0,
                "nop_idle_interval": 5,
                "nop_response_timeout": 8,
            }),
        ),
    );
    assert_eq!(nop(&explicit.ok.expect("portal add ok")), [5, 8]);

    let patched = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "set",
            json!({ "address": "127.0.0.1", "port": port, "nop_idle_interval": 5 }),
        ),
    );
    let patched = patched.ok.expect("portal set ok");
    assert_eq!(nop(&patched), [5, 30]);
    assert_eq!(patched["tcp_keepalive_idle"], 7200, "TCP settings kept");
    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "portal",
            "show",
            json!({ "address": "127.0.0.1", "port": port }),
        ),
    );
    assert_eq!(
        Some(patched),
        shown.ok,
        "portal set answers what show reports"
    );

    for (op, port) in [("add", 0), ("set", port)] {
        let zero = dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "portal",
                op,
                json!({ "address": "127.0.0.1", "port": port, "nop_response_timeout": 0 }),
            ),
        );
        let error = zero.error.as_ref().expect("refused");
        assert_eq!(
            (error.code.as_str(), error.message.as_str()),
            ("invalid_params", "nop_response_timeout must be at least 1"),
            "portal {op}"
        );
    }

    let listed = dispatch_now(&rt, &mut runtime, cmd("portal", "list", json!({})));
    let listed = listed.ok.expect("portal list ok");
    let portals = listed["portals"].as_array().expect("portals");
    assert_eq!(portals.len(), 2);
    let mine = portals
        .iter()
        .find(|portal| portal["port"] == port)
        .expect("the patched portal");
    assert_eq!(nop(mine), [5, 30], "a refused set changes nothing");
}

#[test]
fn target_initiator_acl_is_set_by_add_and_replaced_by_set() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let ok = |response: &Response| {
        response
            .ok
            .clone()
            .unwrap_or_else(|| panic!("{response:?}"))
    };
    let host_a = "iqn.2026-11.com.example:a";
    let host_b = "iqn.2026-11.com.example:b";

    let default = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:open" }),
        ),
    );
    assert_eq!(ok(&default)["initiator_acl"], "any");

    let added = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:acl", "initiator_acl": [host_b, host_a] }),
        ),
    );
    assert_eq!(
        ok(&added)["initiator_acl"],
        json!([host_a, host_b]),
        "sorted"
    );
    let acl = runtime.targets["iqn.2026-01.example:acl"].initiator_acl();
    assert!(acl.authorizes(host_a) && !acl.authorizes("iqn.2026-11.com.example:c"));

    let replaced = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": "iqn.2026-01.example:acl", "initiator_acl": [host_b] }),
        ),
    );
    let reply = ok(&replaced);
    assert_eq!(reply["initiator_acl"], json!([host_b]), "replaced whole");
    assert_eq!(
        reply["immediate_data"], true,
        "the reply echoes every setting"
    );

    let emptied = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": "iqn.2026-01.example:acl", "initiator_acl": [], "immediate_data": false }),
        ),
    );
    assert_eq!(ok(&emptied)["initiator_acl"], json!([]));
    assert_eq!(ok(&emptied)["immediate_data"], false);
    assert!(
        !runtime.targets["iqn.2026-01.example:acl"]
            .initiator_acl()
            .authorizes(host_b)
    );

    let other_only = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": "iqn.2026-01.example:acl", "immediate_data": true }),
        ),
    );
    assert_eq!(ok(&other_only)["initiator_acl"], json!([]), "left alone");

    let opened = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": "iqn.2026-01.example:acl", "initiator_acl": "any" }),
        ),
    );
    assert_eq!(ok(&opened)["initiator_acl"], "any");
    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "show",
            json!({ "name": "iqn.2026-01.example:acl" }),
        ),
    );
    assert_eq!(ok(&shown)["initiator_acl"], "any");
    assert_eq!(ok(&shown)["immediate_data"], true);
}

/// `immediate_data` is true unless `target add` sets it, and `target set`
/// changes it for later logins (ADR-0103).
#[test]
fn target_immediate_data_is_set_by_add_and_by_set() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let ok = |response: &Response| {
        response
            .ok
            .clone()
            .unwrap_or_else(|| panic!("{response:?}"))
    };
    let default = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:default" }),
        ),
    );
    assert_eq!(ok(&default)["immediate_data"], true);

    let added = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:no", "immediate_data": false }),
        ),
    );
    assert_eq!(ok(&added)["immediate_data"], false);
    assert!(!runtime.targets["iqn.2026-01.example:no"].immediate_data());

    let set = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": "iqn.2026-01.example:no", "immediate_data": true }),
        ),
    );
    assert_eq!(ok(&set)["immediate_data"], true, "set alone is enough");
    assert_eq!(
        ok(&set)["initiator_acl"],
        "any",
        "the reply echoes every setting"
    );

    let other_only = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": "iqn.2026-01.example:no", "initiator_acl": [] }),
        ),
    );
    assert_eq!(ok(&other_only)["immediate_data"], true, "left alone");
    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "show",
            json!({ "name": "iqn.2026-01.example:no" }),
        ),
    );
    assert_eq!(ok(&shown)["immediate_data"], true);

    let refused = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:bad", "immediate_data": "yes" }),
        ),
    );
    assert!(refused.ok.is_none(), "{refused:?}");
}

/// `max_io_workers` is 4 unless `target add` sets it, `target set` changes it
/// on the running Target, and both refuse a cap outside 1 to 256 (ADR-0104).
#[test]
fn target_max_io_workers_is_set_by_add_and_by_set() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let ok = |response: &Response| {
        response
            .ok
            .clone()
            .unwrap_or_else(|| panic!("{response:?}"))
    };
    let default = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:default" }),
        ),
    );
    assert_eq!(ok(&default)["max_io_workers"], 4);

    let added = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:many", "max_io_workers": 16 }),
        ),
    );
    assert_eq!(ok(&added)["max_io_workers"], 16);

    let set = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": "iqn.2026-01.example:many", "max_io_workers": 256 }),
        ),
    );
    assert_eq!(ok(&set)["max_io_workers"], 256, "set alone is enough");
    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "show",
            json!({ "name": "iqn.2026-01.example:many" }),
        ),
    );
    assert_eq!(ok(&shown)["max_io_workers"], 256);

    for workers in [0, 257] {
        let refused_add = dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "target",
                "add",
                json!({ "name": "iqn.2026-01.example:bad", "max_io_workers": workers }),
            ),
        );
        assert!(refused_add.ok.is_none(), "{refused_add:?}");
        let refused_set = dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "target",
                "set",
                json!({ "name": "iqn.2026-01.example:many", "max_io_workers": workers, "immediate_data": false }),
            ),
        );
        assert!(refused_set.ok.is_none(), "{refused_set:?}");
    }
    assert!(!runtime.targets.contains_key("iqn.2026-01.example:bad"));
    let after = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "show",
            json!({ "name": "iqn.2026-01.example:many" }),
        ),
    );
    assert_eq!(ok(&after)["max_io_workers"], 256);
    assert_eq!(
        ok(&after)["immediate_data"],
        true,
        "a refused set changes nothing"
    );
}

#[test]
fn target_initiator_acl_refuses_what_is_not_a_set_of_iscsi_names() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let name = "iqn.2026-01.example:acl";
    let host_a = "iqn.2026-11.com.example:a";
    assert!(
        dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "target",
                "add",
                json!({ "name": name, "initiator_acl": [host_a] })
            ),
        )
        .error
        .is_none()
    );
    let cases = [
        (
            json!("none"),
            "initiator_acl must be \"any\" or a list of names, not \"none\"",
        ),
        (
            json!(7),
            "initiator_acl must be \"any\" or a list of names, not 7",
        ),
        (json!([host_a, 7]), "initiator_acl: entry 7 is not a string"),
        (
            json!(["Iqn.2026-11.com.example:a"]),
            "initiator_acl: initiator name \"Iqn.2026-11.com.example:a\" has uppercase letters",
        ),
        (
            json!([host_a, host_a]),
            "initiator_acl: initiator name \"iqn.2026-11.com.example:a\" is listed twice",
        ),
    ];
    for (acl, message) in cases {
        for op in ["add", "set"] {
            let response = dispatch_now(
                &rt,
                &mut runtime,
                cmd(
                    "target",
                    op,
                    json!({ "name": format!("{name}-{op}"), "initiator_acl": acl }),
                ),
            );
            let error = response.error.expect("refused");
            assert_eq!(error.code, "invalid_params", "{op} {acl}");
            assert_eq!(error.message, message, "{op} {acl}");
        }
    }
    assert!(!runtime.targets.contains_key(&format!("{name}-add")));
    let refused = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": name, "immediate_data": false, "initiator_acl": ["bad"] }),
        ),
    );
    assert!(refused.error.is_some());
    let target = &runtime.targets[name];
    assert!(target.immediate_data(), "nothing applied");
    assert!(target.initiator_acl().authorizes(host_a));
}

#[test]
fn target_max_burst_length_is_set_by_add_within_its_range() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let code = |response: &Response| response.error.as_ref().map(|error| error.code.clone());

    let default = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:default" }),
        ),
    );
    assert_eq!(default.ok.as_ref().unwrap()["max_burst_length"], 262_144);

    for bytes in [65_536, 16_777_215] {
        let name = format!("iqn.2026-01.example:burst-{bytes}");
        let added = dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "target",
                "add",
                json!({ "name": name, "max_burst_length": bytes }),
            ),
        );
        assert_eq!(added.ok.as_ref().unwrap()["max_burst_length"], bytes);
        let shown = dispatch_now(
            &rt,
            &mut runtime,
            cmd("target", "show", json!({ "name": name })),
        );
        assert_eq!(shown.ok.as_ref().unwrap()["max_burst_length"], bytes);
    }

    for bytes in [65_535, 16_777_216] {
        let name = format!("iqn.2026-01.example:burst-{bytes}");
        let refused = dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "target",
                "add",
                json!({ "name": name, "max_burst_length": bytes }),
            ),
        );
        assert_eq!(code(&refused).as_deref(), Some("invalid_params"), "{bytes}");
        assert!(!runtime.targets.contains_key(&name), "{bytes}");
    }

    let set = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": "iqn.2026-01.example:default", "max_burst_length": 1_048_576 }),
        ),
    );
    assert_eq!(code(&set).as_deref(), Some("invalid_params"));
    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "show",
            json!({ "name": "iqn.2026-01.example:default" }),
        ),
    );
    assert_eq!(shown.ok.as_ref().unwrap()["max_burst_length"], 262_144);
}

/// Each runtime failure keeps the response code a client saw when the code
/// was derived from the message text.
#[test]
fn each_runtime_failure_has_its_code() {
    let portal = || PortalKey::new("127.0.0.1".parse().unwrap(), 3260);
    let target = |error| RuntimeError::Target {
        action: "remove data LUN",
        error,
    };
    let cases = [
        (
            RuntimeError::InvalidRequest("LUN 0 is administrative".into()),
            "invalid_params",
            "LUN 0 is administrative",
        ),
        (
            RuntimeError::TargetExists("iqn.a".into()),
            "already_exists",
            "target already exists: iqn.a",
        ),
        (
            RuntimeError::TargetNotFound("iqn.a".into()),
            "not_found",
            "target not found: iqn.a",
        ),
        (
            RuntimeError::TargetHasBindings("iqn.a".into()),
            "busy",
            "target iqn.a still has bound Block Devices",
        ),
        (
            target(TargetError::LunInUse {
                lun: 1,
                holder: "a format is running",
            }),
            "busy",
            "remove data LUN failed: LUN 1 is still referenced: a format is running",
        ),
        (
            target(TargetError::Closing),
            "invalid_params",
            "remove data LUN failed: target is closing",
        ),
        (
            RuntimeError::LunExists {
                target: "iqn.a".into(),
                lun: 1,
            },
            "already_exists",
            "LUN 1 already exists on target iqn.a",
        ),
        (
            RuntimeError::LunNotFound {
                target: "iqn.a".into(),
                lun: 1,
            },
            "not_found",
            "LUN 1 not found on target iqn.a",
        ),
        (
            RuntimeError::BlockDeviceNotFound("disk0".into()),
            "not_found",
            "block device not found: disk0",
        ),
        (
            RuntimeError::BlockDeviceNotOpened("disk0".into()),
            "not_found",
            "block device disk0 is not opened on the server",
        ),
        (
            RuntimeError::BlockDeviceInUse("disk0".into()),
            "busy",
            "block device disk0 is still referenced by one or more LUNs",
        ),
        (
            RuntimeError::Qcow2AlreadyBound("disk0".into()),
            "invalid_params",
            "qcow2 block device disk0 is already bound to a LUN",
        ),
        (
            RuntimeError::BlockDeviceLost("disk0".into()),
            "failed",
            "block device disk0 has lost its medium",
        ),
        (
            RuntimeError::CapacityRescanBusy {
                block_device: "disk0".into(),
                targets: vec!["iqn.a".into()],
            },
            "busy",
            "a format keeps the old capacity of block device disk0 on iqn.a; \
             rescan again once it ends",
        ),
        (
            RuntimeError::FileInUse {
                path: "/a.raw".into(),
                layer: 0,
                holder: "disk0".into(),
            },
            "busy",
            "/a.raw is already open in block device disk0",
        ),
        (
            RuntimeError::PortalExists(portal()),
            "already_exists",
            "portal already exists: 127.0.0.1:3260",
        ),
        (
            RuntimeError::PortalNotFound(portal()),
            "not_found",
            "portal not found: 127.0.0.1:3260",
        ),
        (
            RuntimeError::PortalIo {
                portal: "127.0.0.1:3260".into(),
                error: std::io::Error::from(std::io::ErrorKind::AddrInUse),
            },
            "failed",
            "portal 127.0.0.1:3260: address in use",
        ),
        (
            RuntimeError::BlockDevice(riscsi_blockdev::Error::Busy("/dev/sdz is mounted".into())),
            "busy",
            "block device busy: /dev/sdz is mounted",
        ),
        (
            RuntimeError::BlockDevice(riscsi_blockdev::Error::NotFound("/a.raw".into())),
            "not_found",
            "image not found: /a.raw",
        ),
        (
            RuntimeError::BlockDevice(riscsi_blockdev::Error::Qcow2(
                riscsi_qcow2::Error::NotFound("/a.qcow2".into()),
            )),
            "not_found",
            "qcow2: image not found: /a.qcow2",
        ),
        (
            RuntimeError::BlockDevice(riscsi_blockdev::Error::Qcow2(
                riscsi_qcow2::Error::InvalidImage("missing QCOW2 magic".into()),
            )),
            "invalid_params",
            "qcow2: invalid qcow2 image: missing QCOW2 magic",
        ),
        (
            RuntimeError::BlockDevice(riscsi_blockdev::Error::Qcow2(
                riscsi_qcow2::Error::InvalidPath("empty path".into()),
            )),
            "invalid_params",
            "qcow2: invalid image path: empty path",
        ),
        (
            RuntimeError::BlockDeviceShared("disk0".into()),
            "busy",
            "block device disk0 is bound by another LUN too",
        ),
        (
            RuntimeError::NoFreeLun("iqn.a".into()),
            "busy",
            "no free LUN on target iqn.a",
        ),
        (
            RuntimeError::NotAnExport {
                target: "iqn.a".into(),
                lun: 1,
                reason: "it is removable",
            },
            "invalid_params",
            "LUN 1 on target iqn.a is no Export: it is removable",
        ),
        (
            RuntimeError::ExportFlushFailed {
                target: "iqn.a".into(),
                lun: 1,
                block_device: "disk0".into(),
                reason: "EIO".into(),
            },
            "failed",
            "LUN 1 removed from target iqn.a and block device disk0 closed; the last flush \
             failed: EIO",
        ),
        (
            RuntimeError::ExportLeftOpen {
                target: "iqn.a".into(),
                lun: 1,
                block_device: "disk0".into(),
                reason: "still referenced".into(),
            },
            "failed",
            "LUN 1 removed from target iqn.a, but block device disk0 is still open: still \
             referenced",
        ),
        (
            RuntimeError::NameUnavailable(std::io::Error::from(std::io::ErrorKind::Other)),
            "failed",
            "no random block device name: other error",
        ),
    ];
    for (error, code, message) in cases {
        let response = map_runtime_err("t1", error);
        let error = response.error.expect("a failure");
        assert_eq!(
            (error.code.as_str(), error.message.as_str()),
            (code, message)
        );
    }
}

async fn shown_block_device(runtime: &mut ControlState, name: &str) -> serde_json::Value {
    let shown = cmd("block_device", "show", json!({ "name": name }));
    dispatch(runtime, shown).await.ok.unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_show_reports_the_qcow2_metadata_cache() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.qcow2");
    riscsi_qcow2::write_image(&path, &riscsi_qcow2::ImageSpec::empty(4096)).unwrap();
    let mut runtime = ControlState::new();
    let add = |name: &str, extra: serde_json::Value| {
        let mut params = json!({ "name": name, "path": path, "backend": "qcow2" });
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        cmd("block_device", "add", params)
    };
    assert!(
        dispatch(&mut runtime, add("disk0", json!({})))
            .await
            .error
            .is_none()
    );
    let shown = shown_block_device(&mut runtime, "disk0").await;
    assert_eq!(shown["guess_backing_format"], false);
    assert_eq!(shown["l2_cache_size"], 2 * 512, "two 512-byte tables");
    assert_eq!(shown["refcount_cache_size"], 4 * 512);
    dispatch(
        &mut runtime,
        cmd("block_device", "destroy", json!({ "name": "disk0" })),
    )
    .await;
    let chosen = json!({ "l2_cache_size": 4096, "refcount_cache_size": 8192 });
    assert!(
        dispatch(&mut runtime, add("disk1", chosen))
            .await
            .error
            .is_none()
    );
    let shown = shown_block_device(&mut runtime, "disk1").await;
    assert_eq!(shown["l2_cache_size"], 4096);
    assert_eq!(shown["refcount_cache_size"], 8192);
    let below = add("disk2", json!({ "refcount_cache_size": 512 }));
    dispatch(
        &mut runtime,
        cmd("block_device", "destroy", json!({ "name": "disk1" })),
    )
    .await;
    let error = dispatch(&mut runtime, below).await.error.unwrap();
    assert_eq!(error.code, "invalid_params");
    assert!(
        error.message.contains("refcount_cache_size 512"),
        "{}",
        error.message
    );
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_refuses_qcow2_options_for_a_raw_file() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    for (option, value) in [
        ("l2_cache_size", json!(1 << 20)),
        ("refcount_cache_size", json!(1 << 20)),
        ("guess_backing_format", json!(false)),
    ] {
        let added = dispatch(
            &mut runtime,
            cmd(
                "block_device",
                "add",
                json!({ "name": "disk0", "path": path, option: value }),
            ),
        )
        .await;
        let error = added.error.unwrap();
        assert_eq!(error.code, "invalid_params");
        assert_eq!(
            error.message,
            format!("{option} is not supported for raw_file")
        );
    }
    assert!(runtime.block_devices.is_empty());
    let added = dispatch(
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({ "name": "disk0", "path": path }),
        ),
    )
    .await;
    assert!(added.error.is_none());
    let shown = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "disk0" })),
    )
    .await
    .ok
    .unwrap();
    assert!(shown.get("l2_cache_size").is_none());
    assert!(shown.get("guess_backing_format").is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn punch_holes_is_shown_for_a_thin_device_and_refused_for_a_full_one() {
    let (_dir, raw) = temp_raw_file_image(4096);
    let dir = tempfile::tempdir().unwrap();
    let qcow2 = dir.path().join("disk.qcow2");
    riscsi_qcow2::write_image(&qcow2, &riscsi_qcow2::ImageSpec::empty(4096)).unwrap();
    let mut runtime = ControlState::new();
    for (backend, path) in [("raw_file", raw), ("qcow2", qcow2)] {
        for (options, shown) in [
            (json!({}), json!(true)),
            (json!({ "punch_holes": true }), json!(true)),
            (json!({ "punch_holes": false }), json!(false)),
            (json!({ "provisioning": "full" }), json!(null)),
        ] {
            let mut params = json!({ "name": "disk0", "path": path, "backend": backend });
            params
                .as_object_mut()
                .unwrap()
                .extend(options.as_object().unwrap().clone());
            let added = dispatch(&mut runtime, cmd("block_device", "add", params)).await;
            assert!(
                added.error.is_none(),
                "{backend} {options}: {:?}",
                added.error
            );
            let device = shown_block_device(&mut runtime, "disk0").await;
            assert_eq!(device["punch_holes"], shown, "{backend} {options}");
            let destroy = cmd("block_device", "destroy", json!({ "name": "disk0" }));
            assert!(dispatch(&mut runtime, destroy).await.error.is_none());
        }
        let full = json!({
            "name": "disk0",
            "path": path,
            "backend": backend,
            "provisioning": "full",
            "punch_holes": true,
        });
        let refused = dispatch(&mut runtime, cmd("block_device", "add", full)).await;
        let error = refused.error.expect(backend);
        assert_eq!(error.code, "invalid_params");
        assert!(
            error
                .message
                .contains("punch_holes needs provisioning thin"),
            "{}",
            error.message
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_add_guesses_a_backing_format_only_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("base.raw"), vec![0x22; 4096]).unwrap();
    let path = dir.path().join("overlay.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(4096);
    spec.backing_name = Some("base.raw".into());
    riscsi_qcow2::write_image(&path, &spec).unwrap();
    let mut runtime = ControlState::new();
    let add = |extra: serde_json::Value| {
        let mut params = json!({ "name": "disk0", "path": path, "backend": "qcow2" });
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        cmd("block_device", "add", params)
    };
    for refused in [json!({}), json!({ "guess_backing_format": false })] {
        let error = dispatch(&mut runtime, add(refused)).await.error.unwrap();
        assert_eq!(error.code, "invalid_params");
        assert!(
            error.message.contains("guess_backing_format"),
            "{}",
            error.message
        );
    }
    let added = dispatch(&mut runtime, add(json!({ "guess_backing_format": true }))).await;
    assert!(added.error.is_none(), "{:?}", added.error);
    let shown = shown_block_device(&mut runtime, "disk0").await;
    assert_eq!(shown["guess_backing_format"], true);
}

/// A Target `iqn.2026-12.example:chap` whose ACL lists `initiators`.
fn chap_target(
    rt: &tokio::runtime::Runtime,
    runtime: &mut ControlState,
    initiators: &[&str],
) -> &'static str {
    let name = "iqn.2026-12.example:chap";
    let added = dispatch_now(
        rt,
        runtime,
        cmd(
            "target",
            "add",
            json!({ "name": name, "initiator_acl": initiators }),
        ),
    );
    assert!(added.ok.is_some(), "{added:?}");
    name
}

fn reply_of(response: Response) -> serde_json::Value {
    response
        .ok
        .clone()
        .unwrap_or_else(|| panic!("{response:?}"))
}

fn error_of(response: &Response) -> String {
    let error = response
        .error
        .as_ref()
        .unwrap_or_else(|| panic!("expected an error: {response:?}"));
    assert_eq!(error.code, "invalid_params", "{response:?}");
    error.message.clone()
}

#[test]
fn credentials_are_set_cleared_and_shown_without_secrets() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let host_a = "iqn.2026-12.com.example:a";
    let target = chap_target(&rt, &mut runtime, &[host_a]);

    let set = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set_initiator_credential",
            json!({ "name": target, "initiator_name": host_a, "chap_secret": "secret-of-a-1" }),
        ),
    ));
    assert_eq!(set["changed"], true);
    assert_eq!(
        set["initiator_credentials"],
        json!({ host_a: { "chap_name": host_a } }),
        "the CHAP name defaults to the InitiatorName"
    );
    let again = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set_initiator_credential",
            json!({ "name": target, "initiator_name": host_a, "chap_secret": "secret-of-a-1" }),
        ),
    ));
    assert_eq!(
        again["changed"], false,
        "the same credential changes nothing"
    );

    let mutual = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set_target_credential",
            json!({ "name": target, "chap_secret": "target-secret" }),
        ),
    ));
    assert_eq!(mutual["changed"], true);
    assert_eq!(mutual["target_credential"], json!({ "chap_name": target }));

    let shown = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd("target", "show", json!({ "name": target })),
    ));
    let text = shown.to_string();
    assert!(
        !text.contains("secret-of-a-1") && !text.contains("target-secret"),
        "{text}"
    );
    assert_eq!(shown["initiator_credentials"][host_a]["chap_name"], host_a);

    let cleared = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "clear_initiator_credential",
            json!({ "name": target, "initiator_name": host_a }),
        ),
    ));
    assert_eq!(cleared["changed"], true);
    assert_eq!(cleared["initiator_credentials"], json!({}));
    let cleared = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "clear_target_credential",
            json!({ "name": target }),
        ),
    ));
    assert_eq!(cleared["changed"], true);
    assert_eq!(cleared["target_credential"], serde_json::Value::Null);
    let cleared = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "clear_target_credential",
            json!({ "name": target }),
        ),
    ));
    assert_eq!(cleared["changed"], false);
}

#[test]
fn a_credential_names_its_chap_name_and_reaches_the_login_snapshot() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let host_a = "iqn.2026-12.com.example:a";
    let target = chap_target(&rt, &mut runtime, &[host_a]);
    let set = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set_initiator_credential",
            json!({
                "name": target,
                "initiator_name": host_a,
                "chap_name": "alice",
                "chap_secret": "secret-of-a-1",
            }),
        ),
    ));
    assert_eq!(set["initiator_credentials"][host_a]["chap_name"], "alice");
    let credentials = runtime.targets[target].credentials();
    let credential = credentials.initiator(host_a).expect("credential");
    assert_eq!(credential.name(), "alice");
    assert_eq!(credential.secret().as_bytes(), b"secret-of-a-1");
}

#[test]
fn credential_refusals_never_quote_the_secret() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let host_a = "iqn.2026-12.com.example:a";
    let host_b = "iqn.2026-12.com.example:b";
    let target = chap_target(&rt, &mut runtime, &[host_a, host_b]);
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set_initiator_credential",
            json!({ "name": target, "initiator_name": host_a, "chap_secret": "secret-of-a-1" }),
        ),
    ));

    let cases = [
        (
            "set_initiator_credential",
            json!({ "name": target, "initiator_name": host_b, "chap_secret": "short-11ch" }),
            "short-11ch",
        ),
        (
            "set_initiator_credential",
            json!({ "name": target, "initiator_name": "iqn.2026-12.com.example:c", "chap_secret": "secret-of-c-1" }),
            "secret-of-c-1",
        ),
        (
            "set_target_credential",
            json!({ "name": target, "chap_secret": "secret-of-a-1" }),
            "secret-of-a-1",
        ),
        (
            "set_target_credential",
            json!({ "name": target, "chap_secret": "has a space!" }),
            "has a space!",
        ),
    ];
    for (op, params, secret) in cases {
        let message = error_of(&dispatch_now(&rt, &mut runtime, cmd("target", op, params)));
        assert!(!message.contains(secret), "{op}: {message}");
    }
    let missing = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "clear_target_credential",
            json!({ "name": "iqn.2026-12.example:none" }),
        ),
    );
    assert_eq!(missing.error.expect("refused").code, "not_found");
}

#[test]
fn a_secret_that_is_not_a_string_is_never_quoted() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let host = "iqn.2026-12.com.example:a";
    let target = chap_target(&rt, &mut runtime, &[host]);
    let secrets = [
        (json!(123456789012345_u64), "123456789012345"),
        (json!(-987654321098765_i64), "987654321098765"),
        (json!(3.25e-7), "3.25"),
        (json!(true), "true"),
        (json!(["secret-in-a-list"]), "secret-in-a-list"),
        (json!({ "inner": "secret-in-a-map" }), "secret-in-a-map"),
        (json!(null), "null"),
    ];
    for (secret, quoted) in secrets {
        let commands = [
            cmd(
                "target",
                "set_initiator_credential",
                json!({ "name": target, "initiator_name": host, "chap_secret": secret }),
            ),
            cmd(
                "target",
                "set_target_credential",
                json!({ "name": target, "chap_secret": secret }),
            ),
            cmd(
                "discovery",
                "set_initiator_credential",
                json!({ "initiator_name": host, "chap_secret": secret }),
            ),
            cmd(
                "discovery",
                "set_target_credential",
                json!({ "chap_name": "discovery", "chap_secret": secret }),
            ),
        ];
        for command in commands {
            let op = format!("{} {}", command.layer, command.op);
            let error = dispatch_now(&rt, &mut runtime, command)
                .error
                .expect("refused");
            assert_eq!(error.code, "invalid_params", "{op}");
            assert!(!error.message.contains(quoted), "{op}: {}", error.message);
            assert!(
                error.message.contains("chap_secret"),
                "{op}: {}",
                error.message
            );
        }
    }
}

#[test]
fn an_initiator_credential_needs_a_listed_name() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let open = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-12.example:open" }),
        ),
    ));
    assert_eq!(open["initiator_credentials"], json!({}));
    assert_eq!(open["target_credential"], serde_json::Value::Null);
    let message = error_of(&dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set_initiator_credential",
            json!({
                "name": "iqn.2026-12.example:open",
                "initiator_name": "iqn.2026-12.com.example:a",
                "chap_secret": "secret-of-a-1",
            }),
        ),
    ));
    assert!(message.contains("any"), "{message}");
}

#[test]
fn a_new_acl_drops_the_credentials_of_the_names_it_removes() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let host_a = "iqn.2026-12.com.example:a";
    let host_b = "iqn.2026-12.com.example:b";
    let target = chap_target(&rt, &mut runtime, &[host_a, host_b]);
    for (host, secret) in [(host_a, "secret-of-a-1"), (host_b, "secret-of-b-1")] {
        reply_of(dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "target",
                "set_initiator_credential",
                json!({ "name": target, "initiator_name": host, "chap_secret": secret }),
            ),
        ));
    }
    let set = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": target, "initiator_acl": [host_b, "iqn.2026-12.com.example:c"] }),
        ),
    ));
    assert_eq!(
        set["initiator_credentials"],
        json!({ host_b: { "chap_name": host_b } }),
        "the name that stays keeps its credential"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn block_device_rescan_reports_the_new_capacity_or_keeps_the_old() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    let added = dispatch(
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({ "name": "disk0", "path": path }),
        ),
    )
    .await;
    assert!(added.error.is_none());
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let rescan = || cmd("block_device", "rescan", json!({ "name": "disk0" }));

    file.set_len(8192).unwrap();
    let rescanned = dispatch(&mut runtime, rescan()).await;
    assert_eq!(rescanned.ok.unwrap()["capacity_bytes"], 8192);

    file.set_len(8000).unwrap();
    let refused = dispatch(&mut runtime, rescan()).await;
    assert_eq!(refused.error.unwrap().code, "invalid_params");
    let shown = dispatch(
        &mut runtime,
        cmd("block_device", "show", json!({ "name": "disk0" })),
    )
    .await;
    assert_eq!(shown.ok.unwrap()["capacity_bytes"], 8192);

    let missing = dispatch(
        &mut runtime,
        cmd("block_device", "rescan", json!({ "name": "absent" })),
    )
    .await;
    assert_eq!(missing.error.unwrap().code, "not_found");
}

/// Each Registration names its Initiator port, the TPGT of its Target port,
/// its Reservation key as sixteen hexadecimal digits, a top-bit key among
/// them, and whether it is a holder (ADR-0117).
#[test]
fn registrations_json_names_each_nexus_key_and_holder() {
    use crate::target::{PortName, RegistrationStatus};
    let registration = |isid: u8, key, holder| RegistrationStatus {
        port: PortName {
            name: "iqn.2026-12.com.example:a".to_owned(),
            isid: [0x40, 0, 0, 0, 0, isid],
        },
        tpgt: u16::from(isid) + 1,
        key,
        holder,
    };
    let status = PersistentReservationStatus {
        generation: 3,
        reservation: Some(ReservationType::WriteExclusiveAllRegistrants),
        registrations: vec![
            registration(1, 0xAB, true),
            registration(2, 0x8000_0000_0000_0001, true),
        ],
    };
    assert_eq!(
        registrations_json(&status),
        json!([
            {
                "initiator_port": "iqn.2026-12.com.example:a,i,0x400000000001",
                "tpgt": 2,
                "reservation_key": 0xab_u64,
                "holder": true,
            },
            {
                "initiator_port": "iqn.2026-12.com.example:a,i,0x400000000002",
                "tpgt": 3,
                "reservation_key": 0x8000_0000_0000_0001_u64,
                "holder": true,
            },
        ])
    );
    assert_eq!(
        registrations_json(&PersistentReservationStatus::default()),
        json!([])
    );
}

/// The six types of SPC-3 table 107 in snake_case.
#[test]
fn reservation_types_are_named_in_snake_case() {
    let names: Vec<_> = [1, 3, 5, 6, 7, 8]
        .into_iter()
        .map(|code| reservation_type_name(ReservationType::from_code(code).unwrap()))
        .collect();
    assert_eq!(
        names,
        [
            "write_exclusive",
            "exclusive_access",
            "write_exclusive_registrants_only",
            "exclusive_access_registrants_only",
            "write_exclusive_all_registrants",
            "exclusive_access_all_registrants",
        ]
    );
}

/// `lun show` of a data LUN, bound or not, reports PRGENERATION, the type of
/// any Persistent reservation, and its Registrations. LUN 0 reports none.
#[test]
fn lun_show_reports_the_persistent_reservation_of_a_data_lun() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let target = "iqn.2026-12.example:t";
    dispatch_now(
        &rt,
        &mut runtime,
        cmd("target", "add", json!({ "name": target })),
    );
    let added = dispatch_now(
        &rt,
        &mut runtime,
        cmd("lun", "add", json!({ "target_name": target, "number": 1 })),
    );
    assert!(added.error.is_none(), "{added:?}");
    let show = |runtime: &mut ControlState, number| {
        let response = dispatch_now(
            &rt,
            runtime,
            cmd(
                "lun",
                "show",
                json!({ "target_name": target, "number": number }),
            ),
        );
        assert!(response.error.is_none(), "{response:?}");
        response.ok.expect("lun show")
    };
    let shown = show(&mut runtime, 1);
    assert_eq!(shown["block_device_name"], serde_json::Value::Null);
    assert_eq!(shown["prgeneration"], 0);
    assert_eq!(shown["persistent_reservation"], serde_json::Value::Null);
    assert_eq!(shown["registrations"], json!([]));
    let shown = show(&mut runtime, 0);
    assert_eq!(shown["kind"], "administrative");
    for absent in ["prgeneration", "persistent_reservation", "registrations"] {
        assert!(shown.get(absent).is_none(), "{absent}: {shown}");
    }
}

/// `discovery <op>` with `params`, answered.
fn discovery_reply_of(
    rt: &tokio::runtime::Runtime,
    runtime: &mut ControlState,
    op: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    reply_of(dispatch_now(rt, runtime, cmd("discovery", op, params)))
}

#[test]
fn discovery_credentials_are_set_cleared_and_shown_without_secrets() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let host_a = "iqn.2026-12.com.example:a";

    let empty = discovery_reply_of(&rt, &mut runtime, "show", json!({}));
    assert_eq!(
        empty,
        json!({ "initiator_credentials": {}, "target_credential": null })
    );

    let set = json!({ "initiator_name": host_a, "chap_secret": "secret-of-a-1" });
    let reply = discovery_reply_of(&rt, &mut runtime, "set_initiator_credential", set.clone());
    assert_eq!(reply["changed"], true);
    assert_eq!(
        reply["initiator_credentials"],
        json!({ host_a: { "chap_name": host_a } }),
        "the CHAP name defaults to the InitiatorName"
    );
    let again = discovery_reply_of(&rt, &mut runtime, "set_initiator_credential", set);
    assert_eq!(
        again["changed"], false,
        "the same credential changes nothing"
    );

    let mutual = discovery_reply_of(
        &rt,
        &mut runtime,
        "set_target_credential",
        json!({ "chap_name": "portal", "chap_secret": "target-secret" }),
    );
    assert_eq!(mutual["changed"], true);
    assert_eq!(
        mutual["target_credential"],
        json!({ "chap_name": "portal" })
    );

    let shown = discovery_reply_of(&rt, &mut runtime, "show", json!({}));
    let text = shown.to_string();
    assert!(
        !text.contains("secret-of-a-1") && !text.contains("target-secret"),
        "{text}"
    );
    assert_eq!(shown.get("changed"), None, "show changes nothing");
    let credentials = &runtime.discovery_credentials;
    let credential = credentials.initiator(host_a).expect("credential");
    assert_eq!(credential.secret().as_bytes(), b"secret-of-a-1");
    assert_eq!(
        credentials.target().map(ChapCredential::name),
        Some("portal")
    );

    let cleared = discovery_reply_of(
        &rt,
        &mut runtime,
        "clear_initiator_credential",
        json!({ "initiator_name": host_a }),
    );
    assert_eq!(cleared["changed"], true);
    assert_eq!(cleared["initiator_credentials"], json!({}));
    let cleared = discovery_reply_of(&rt, &mut runtime, "clear_target_credential", json!({}));
    assert_eq!(cleared["changed"], true);
    assert_eq!(cleared["target_credential"], serde_json::Value::Null);
    let cleared = discovery_reply_of(&rt, &mut runtime, "clear_target_credential", json!({}));
    assert_eq!(cleared["changed"], false);
}

#[test]
fn discovery_credential_refusals_never_quote_the_secret() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let host_a = "iqn.2026-12.com.example:a";
    discovery_reply_of(
        &rt,
        &mut runtime,
        "set_initiator_credential",
        json!({ "initiator_name": host_a, "chap_secret": "secret-of-a-1" }),
    );

    let cases = [
        (
            "set_initiator_credential",
            json!({ "initiator_name": "iqn.2026-12.com.example:b", "chap_secret": "short-11ch" }),
            "short-11ch",
        ),
        (
            "set_initiator_credential",
            json!({ "initiator_name": "IQN.2026-12.com.example:B", "chap_secret": "secret-of-b-1" }),
            "secret-of-b-1",
        ),
        (
            "set_target_credential",
            json!({ "chap_name": "portal", "chap_secret": "secret-of-a-1" }),
            "secret-of-a-1",
        ),
        (
            "set_target_credential",
            json!({ "chap_secret": "target-secret" }),
            "target-secret",
        ),
    ];
    for (op, params, secret) in cases {
        let message = error_of(&dispatch_now(
            &rt,
            &mut runtime,
            cmd("discovery", op, params),
        ));
        assert!(!message.contains(secret), "{op}: {message}");
    }
    let unsupported = dispatch_now(&rt, &mut runtime, cmd("discovery", "list", json!({})));
    assert_eq!(unsupported.error.expect("refused").code, "unsupported_op");
}

/// What `layer` `op` refuses with, which must end with `holder` and not
/// quote `secret`.
fn assert_clash(
    rt: &tokio::runtime::Runtime,
    runtime: &mut ControlState,
    (layer, op, params): (&str, &str, serde_json::Value),
    secret: &str,
    holder: &str,
) {
    let message = error_of(&dispatch_now(rt, runtime, cmd(layer, op, params)));
    assert!(
        message.ends_with(&format!("{holder} holds it")),
        "{layer} {op}: {message}"
    );
    assert!(!message.contains(secret), "{layer} {op}: {message}");
}

#[test]
fn secrets_of_the_two_directions_differ_across_the_daemon() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let host = "iqn.2026-12.com.example:a";
    let target_a = chap_target(&rt, &mut runtime, &[host]);
    let target_b = "iqn.2026-12.example:other";
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": target_b, "initiator_acl": [host] }),
        ),
    ));
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set_initiator_credential",
            json!({ "name": target_a, "initiator_name": host, "chap_secret": "secret-of-a-1" }),
        ),
    ));
    let on_a = format!("the Initiator credential of {host} on target {target_a}");
    assert_clash(
        &rt,
        &mut runtime,
        (
            "target",
            "set_target_credential",
            json!({ "name": target_b, "chap_secret": "secret-of-a-1" }),
        ),
        "secret-of-a-1",
        &on_a,
    );
    assert_clash(
        &rt,
        &mut runtime,
        (
            "discovery",
            "set_target_credential",
            json!({ "chap_name": "portal", "chap_secret": "secret-of-a-1" }),
        ),
        "secret-of-a-1",
        &on_a,
    );
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set_target_credential",
            json!({ "name": target_b, "chap_secret": "secret-of-b-t" }),
        ),
    ));
    let of_b = format!("the Target credential of target {target_b}");
    assert_clash(
        &rt,
        &mut runtime,
        (
            "target",
            "set_initiator_credential",
            json!({ "name": target_a, "initiator_name": host, "chap_secret": "secret-of-b-t" }),
        ),
        "secret-of-b-t",
        &of_b,
    );
    assert_clash(
        &rt,
        &mut runtime,
        (
            "discovery",
            "set_initiator_credential",
            json!({ "initiator_name": host, "chap_secret": "secret-of-b-t" }),
        ),
        "secret-of-b-t",
        &of_b,
    );
    discovery_reply_of(
        &rt,
        &mut runtime,
        "set_target_credential",
        json!({ "chap_name": "portal", "chap_secret": "portal-secret" }),
    );
    assert_clash(
        &rt,
        &mut runtime,
        (
            "target",
            "set_initiator_credential",
            json!({ "name": target_b, "initiator_name": host, "chap_secret": "portal-secret" }),
        ),
        "portal-secret",
        "the Discovery Target credential",
    );
    let shared = discovery_reply_of(
        &rt,
        &mut runtime,
        "set_initiator_credential",
        json!({ "initiator_name": host, "chap_secret": "secret-of-a-1" }),
    );
    assert_eq!(shared["changed"], true, "{shared}");
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "clear_initiator_credential",
            json!({ "name": target_a, "initiator_name": host }),
        ),
    ));
    assert_clash(
        &rt,
        &mut runtime,
        (
            "target",
            "set_target_credential",
            json!({ "name": target_a, "chap_secret": "secret-of-a-1" }),
        ),
        "secret-of-a-1",
        &format!("the Discovery credential of {host}"),
    );
}

/// `portal_groups` is `"all"` when no `target add` names it, comes back by
/// tag with each group's portals sorted, is replaced whole by `target set`,
/// and gives a login its tag through the portal it names (ADR-0138).
#[test]
fn target_portal_groups_are_set_by_add_and_replaced_by_set() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let ok = |response: &Response| {
        response
            .ok
            .clone()
            .unwrap_or_else(|| panic!("{response:?}"))
    };
    let name = "iqn.2026-01.example:groups";
    let default = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:all" }),
        ),
    );
    assert_eq!(ok(&default)["portal_groups"], "all");

    let added = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "add",
            json!({
                "name": name,
                "portal_groups": [
                    { "tag": 7, "portals": [{ "address": "[::1]", "port": 3261 }] },
                    { "tag": 2, "portals": [
                        { "address": "192.0.2.9" },
                        { "address": "192.0.2.1", "port": 3262 },
                    ] },
                ],
            }),
        ),
    );
    assert_eq!(
        ok(&added)["portal_groups"],
        json!([
            { "tag": 2, "portals": [
                { "address": "192.0.2.1", "port": 3262 },
                { "address": "192.0.2.9", "port": 3260 },
            ] },
            { "tag": 7, "portals": [{ "address": "::1", "port": 3261 }] },
        ])
    );
    let groups = runtime.targets[name].portal_groups();
    let key = |address: &str, port| PortalKey::new(address.parse().unwrap(), port);
    assert_eq!(groups.tag_of(&key("192.0.2.9", 3260)), Some(2));
    assert_eq!(groups.tag_of(&key("::1", 3261)), Some(7));
    assert_eq!(groups.tag_of(&key("192.0.2.9", 3261)), None);

    let replaced = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": name, "portal_groups": [] }),
        ),
    );
    assert_eq!(ok(&replaced)["portal_groups"], json!([]), "replaced whole");
    assert_eq!(
        runtime.targets[name].portal_groups().tags(),
        Vec::<u16>::new()
    );

    let all = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "target",
            "set",
            json!({ "name": name, "portal_groups": "all" }),
        ),
    );
    assert_eq!(ok(&all)["portal_groups"], "all");
    let shown = dispatch_now(
        &rt,
        &mut runtime,
        cmd("target", "show", json!({ "name": name })),
    );
    assert_eq!(ok(&shown)["portal_groups"], "all");
}

#[test]
fn target_portal_groups_refuse_what_is_not_a_set_of_groups() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let name = "iqn.2026-01.example:groups";
    let portal = json!({ "address": "192.0.2.1", "port": 3260 });
    let cases = [
        (
            json!("none"),
            "portal_groups must be \"all\" or a list of groups",
        ),
        (
            json!([{ "tag": 0, "portals": [portal] }]),
            "tag 0 is reserved",
        ),
        (
            json!([{ "tag": 65536, "portals": [portal] }]),
            "portal_groups: ",
        ),
        (
            json!([{ "tag": 1, "portals": [] }]),
            "group 1 names no portal",
        ),
        (
            json!([{ "tag": 1, "portals": [portal] }, { "tag": 1, "portals": [portal] }]),
            "tag 1 is named twice",
        ),
        (
            json!([{ "tag": 1, "portals": [portal] }, { "tag": 2, "portals": [portal] }]),
            "named twice in the portal groups",
        ),
        (
            json!([{ "tag": 1, "portals": [{ "address": "host.example" }] }]),
            "not an IP address",
        ),
    ];
    for (groups, message) in cases {
        let refused = dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "target",
                "add",
                json!({ "name": name, "portal_groups": groups }),
            ),
        );
        let error = refused.error.unwrap_or_else(|| panic!("{groups} accepted"));
        assert_eq!(error.code, "invalid_params");
        assert!(error.message.contains(message), "{}", error.message);
        assert!(
            !runtime.targets.contains_key(name),
            "{groups} added a Target"
        );
    }
}

/// Each Session names its Initiator port as Registrations do, and leaves out
/// a CHAP name it has not and the addresses of a Connection whose socket is
/// gone, since a TOML document has no null (ADR-0141).
#[test]
fn session_json_reports_each_session_and_connection() {
    use crate::target::{CommandWindow, ConnectionStatus, PortName, SessionStatus};
    let connection = |cid, peer: Option<&str>| ConnectionStatus {
        cid,
        peer: peer.map(|address| address.parse().expect("peer")),
        portal: peer.map(|_| "[::1]:3260".parse().expect("portal")),
        header_digest: riscsi_iscsi::Digest::Crc32c,
        data_digest: riscsi_iscsi::Digest::None,
        max_recv_data_segment_length: 8192,
        initiator_max_recv_data_segment_length: 65_536,
        closing: peer.is_none(),
        stat_sn: 7,
        exp_stat_sn: 6,
        commands: 1,
        connected_at: 1_800_000_000 + u64::from(cid),
    };
    let mut session = SessionStatus {
        tsih: 3,
        initiator_port: PortName {
            name: "iqn.2026-12.com.example:a".to_owned(),
            isid: [0x40, 0, 0, 0, 0, 1],
        },
        tpgt: 2,
        chap_name: Some("alice".to_owned()),
        ending: false,
        max_connections: 2,
        max_burst_length: 262_144,
        first_burst_length: 65_536,
        immediate_data: true,
        iscsi_protocol_level: 1,
        window: CommandWindow {
            exp_cmd_sn: 10,
            max_cmd_sn: 41,
        },
        commands_in_flight: 1,
        reinstating: 0,
        logged_in_at: 1_800_000_000,
        connections: vec![connection(0, Some("[::1]:50000")), connection(1, None)],
    };
    assert_eq!(
        session_json(&session),
        json!({
            "tsih": 3,
            "initiator_port": "iqn.2026-12.com.example:a,i,0x400000000001",
            "tpgt": 2,
            "chap_name": "alice",
            "ending": false,
            "max_connections": 2,
            "max_burst_length": 262_144,
            "first_burst_length": 65_536,
            "immediate_data": true,
            "iscsi_protocol_level": 1,
            "exp_cmd_sn": 10,
            "max_cmd_sn": 41,
            "commands_in_flight": 1,
            "reinstating": 0,
            "logged_in_at": 1_800_000_000_u64,
            "connections": [
                {
                    "cid": 0,
                    "peer": "[::1]:50000",
                    "portal": "[::1]:3260",
                    "header_digest": "CRC32C",
                    "data_digest": "None",
                    "max_recv_data_segment_length": 8192,
                    "initiator_max_recv_data_segment_length": 65_536,
                    "closing": false,
                    "stat_sn": 7,
                    "exp_stat_sn": 6,
                    "commands": 1,
                    "connected_at": 1_800_000_000_u64,
                },
                {
                    "cid": 1,
                    "header_digest": "CRC32C",
                    "data_digest": "None",
                    "max_recv_data_segment_length": 8192,
                    "initiator_max_recv_data_segment_length": 65_536,
                    "closing": true,
                    "stat_sn": 7,
                    "exp_stat_sn": 6,
                    "commands": 1,
                    "connected_at": 1_800_000_001_u64,
                },
            ],
        })
    );
    session.chap_name = None;
    assert!(session_json(&session).get("chap_name").is_none());
}

/// `session list` names its Target and lists none before a login; an unknown
/// Target is not found, and only `list` is an op of the layer.
#[test]
fn session_list_names_the_target() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let target = "iqn.2026-12.example:t";
    dispatch_now(
        &rt,
        &mut runtime,
        cmd("target", "add", json!({ "name": target })),
    );
    let listed = dispatch_now(
        &rt,
        &mut runtime,
        cmd("session", "list", json!({ "target_name": target })),
    );
    assert_eq!(
        listed.ok.expect("session list"),
        json!({ "target_name": target, "sessions": [] })
    );
    let missing = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "session",
            "list",
            json!({ "target_name": "iqn.2026-12.example:none" }),
        ),
    );
    assert_eq!(missing.error.expect("refused").code, "not_found");
    let no_target = dispatch_now(&rt, &mut runtime, cmd("session", "list", json!({})));
    assert_eq!(no_target.error.expect("refused").code, "invalid_params");
    let show = dispatch_now(
        &rt,
        &mut runtime,
        cmd("session", "show", json!({ "target_name": target })),
    );
    assert_eq!(show.error.expect("refused").code, "unsupported_op");
}

/// The code of a refused `response`.
fn code_of(response: &Response) -> &str {
    response
        .error
        .as_ref()
        .unwrap_or_else(|| panic!("expected an error: {response:?}"))
        .code
        .as_str()
}

/// The names of every open Block Device.
fn block_device_names(rt: &tokio::runtime::Runtime, runtime: &mut ControlState) -> Vec<String> {
    let listed = reply_of(dispatch_now(
        rt,
        runtime,
        cmd("block_device", "list", json!({})),
    ));
    listed["block_devices"]
        .as_array()
        .expect("block_devices")
        .iter()
        .map(|device| device["name"].as_str().expect("name").to_owned())
        .collect()
}

/// `export add` opens the image under a random UUID, binds it to the lowest
/// free LUN as a fixed LUN, and answers with both `show` records; `export
/// destroy` takes both away, and the number is free again (ADR-0149).
#[test]
fn export_add_binds_a_fresh_block_device_to_the_lowest_free_lun() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    runtime.target_caps.task_queue_length = 4;
    let target = "iqn.2026-12.example:t";
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd("target", "add", json!({ "name": target })),
    ));
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "lun",
            "add",
            json!({ "target_name": target, "number": 1, "removable": true }),
        ),
    ));

    let added = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "export",
            "add",
            json!({ "target_name": target, "path": path, "logical_block_size": 4096 }),
        ),
    ));
    let name = added["block_device"]["name"].as_str().expect("name");
    let groups: Vec<usize> = name.split('-').map(str::len).collect();
    assert_eq!(groups, [8, 4, 4, 4, 12], "{name}");
    let shown_device = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd("block_device", "show", json!({ "name": name })),
    ));
    assert_eq!(added["block_device"], shown_device);
    assert_eq!(shown_device["logical_block_size"], 4096);
    let shown_lun = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd("lun", "show", json!({ "target_name": target, "number": 2 })),
    ));
    assert_eq!(added["lun"], shown_lun);
    assert_eq!(shown_lun["block_device_name"], name);
    assert_eq!(shown_lun["removable"], false);

    // The file is open for writing, so a second Export of it is refused and
    // leaves nothing behind.
    let again = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "export",
            "add",
            json!({ "target_name": target, "path": path }),
        ),
    );
    assert_eq!(code_of(&again), "busy", "{again:?}");
    assert_eq!(block_device_names(&rt, &mut runtime), [name]);

    let name = name.to_owned();
    let destroyed = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "export",
            "destroy",
            json!({ "target_name": target, "number": 2 }),
        ),
    );
    assert_eq!(reply_of(destroyed), json!({}));
    assert!(block_device_names(&rt, &mut runtime).is_empty());
    assert!(!runtime.device_is_bound(&BlockDeviceName::new(name.as_str()).unwrap()));

    let readded = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "export",
            "add",
            json!({ "target_name": target, "path": path }),
        ),
    ));
    assert_eq!(readded["lun"]["number"], 2);
    assert_ne!(readded["block_device"]["name"], name.as_str());
}

/// A refused `export add` opens nothing (ADR-0149).
#[test]
fn export_add_refusals_open_nothing() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    runtime.target_caps.task_queue_length = 4;
    let target = "iqn.2026-12.example:t";
    let missing = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "export",
            "add",
            json!({ "target_name": target, "path": path }),
        ),
    );
    assert_eq!(code_of(&missing), "not_found", "{missing:?}");
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd("target", "add", json!({ "name": target })),
    ));
    let cache = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "export",
            "add",
            json!({ "target_name": target, "path": path, "l2_cache_size": 65536 }),
        ),
    );
    assert_eq!(
        error_of(&cache),
        "l2_cache_size is not supported for raw_file"
    );
    for number in 1..=MAX_LUN_NUMBER {
        reply_of(dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "lun",
                "add",
                json!({ "target_name": target, "number": number, "removable": true }),
            ),
        ));
    }
    let full = dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "export",
            "add",
            json!({ "target_name": target, "path": path }),
        ),
    );
    assert_eq!(code_of(&full), "busy", "{full:?}");
    assert_eq!(
        full.error.as_ref().unwrap().message,
        format!("no free LUN on target {target}")
    );
    assert!(block_device_names(&rt, &mut runtime).is_empty());
}

/// `export destroy` refuses what is no Export, and changes nothing
/// (ADR-0149).
#[test]
fn export_destroy_refuses_what_is_no_export() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    runtime.target_caps.task_queue_length = 4;
    let target = "iqn.2026-12.example:t";
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd("target", "add", json!({ "name": target })),
    ));
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "lun",
            "add",
            json!({ "target_name": target, "number": 1, "removable": true }),
        ),
    ));
    reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd(
            "block_device",
            "add",
            json!({ "name": "shared", "path": path }),
        ),
    ));
    for number in [2, 3] {
        reply_of(dispatch_now(
            &rt,
            &mut runtime,
            cmd(
                "lun",
                "add",
                json!({
                    "target_name": target,
                    "number": number,
                    "block_device_name": "shared",
                }),
            ),
        ));
    }
    let destroy = |runtime: &mut ControlState, target: &str, number: u64| {
        dispatch_now(
            &rt,
            runtime,
            cmd(
                "export",
                "destroy",
                json!({ "target_name": target, "number": number }),
            ),
        )
    };
    assert_eq!(
        error_of(&destroy(&mut runtime, target, 0)),
        format!("LUN 0 on target {target} is no Export: it is the administrative LUN")
    );
    assert_eq!(
        error_of(&destroy(&mut runtime, target, 1)),
        format!("LUN 1 on target {target} is no Export: it is removable")
    );
    let shared = destroy(&mut runtime, target, 2);
    assert_eq!(code_of(&shared), "busy", "{shared:?}");
    assert_eq!(code_of(&destroy(&mut runtime, target, 9)), "not_found");
    assert_eq!(
        code_of(&destroy(&mut runtime, "iqn.2026-12.example:none", 2)),
        "not_found"
    );
    let listed = reply_of(dispatch_now(
        &rt,
        &mut runtime,
        cmd("lun", "list", json!({ "target_name": target })),
    ));
    assert_eq!(listed["luns"].as_array().expect("luns").len(), 4);
    assert_eq!(block_device_names(&rt, &mut runtime), ["shared"]);
}
