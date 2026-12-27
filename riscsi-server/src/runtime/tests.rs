use super::*;
use crate::portal::settings::PortalSettings;
use std::io::Write;
use std::time::Duration;

use riscsi_blockdev::LogicalBlockSize;
use riscsi_iscsi::LoginParameters;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::discovery::DiscoveryKey;
use crate::portal::{self, LoginCompletion};
use crate::target::{ConnectionAddress, MediumStatus, connection_addresses};

const LOOPBACK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

#[tokio::test(flavor = "current_thread")]
async fn control_state_constructs_empty() {
    let runtime = ControlState::new();
    assert!(runtime.block_devices.is_empty());
    assert!(runtime.device_binding_index.is_empty());
    assert!(runtime.targets.is_empty());
    assert!(lock_running_portals(&runtime.running_portals()).is_empty());
}

#[test]
fn add_target_spawns_worker_with_lun0() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    runtime
        .add_target("iqn.2026-01.com.example:disk")
        .expect("add target");
    assert_eq!(runtime.targets.len(), 1);
    let status = rt
        .block_on(runtime.target_status("iqn.2026-01.com.example:disk"))
        .unwrap();
    assert_eq!(status.lun_count, 1);
    assert!(status.luns[0].administrative);
}

#[test]
fn add_target_rejects_duplicate_name() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    runtime
        .add_target("iqn.2026-01.com.example:disk")
        .expect("first add");
    let err = runtime
        .add_target("iqn.2026-01.com.example:disk")
        .expect_err("duplicate");
    assert!(matches!(err, RuntimeError::TargetExists(_)));
}

#[test]
fn discovery_lists_only_the_targets_that_authorize_the_initiator() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let host_a = "iqn.2026-11.com.example:a";
    let host_b = "iqn.2026-11.com.example:b";
    let acl = |names: &[&str]| {
        InitiatorAcl::from_names(names.iter().map(|name| (*name).to_owned())).expect("valid")
    };
    for (name, initiator_acl) in [
        ("iqn.2026-11.com.example:open", InitiatorAcl::Any),
        ("iqn.2026-11.com.example:for-a", acl(&[host_a])),
        ("iqn.2026-11.com.example:closed", acl(&[])),
    ] {
        runtime
            .add_target_with(
                name,
                crate::target::DEFAULT_MAX_BURST_LENGTH,
                initiator_acl,
                crate::target::DEFAULT_IMMEDIATE_DATA,
                crate::target::DEFAULT_MAX_IO_WORKERS,
            )
            .expect("add target");
    }
    let names = |targets: Vec<crate::text_keys::ListedTarget>| -> Vec<String> {
        targets.into_iter().map(|target| target.name).collect()
    };
    let for_a = names(runtime.discovery_snapshot(host_a));
    assert_eq!(
        for_a,
        [
            "iqn.2026-11.com.example:for-a",
            "iqn.2026-11.com.example:open"
        ]
    );
    let for_b = names(runtime.discovery_snapshot(host_b));
    assert_eq!(for_b, ["iqn.2026-11.com.example:open"]);
}

/// Depth 4 keeps MaxBurstLength medium buffers and Connection PDU regions
/// inside an 8 MiB locked-memory limit.
fn limit_task_queue_for_memlock(runtime: &mut ControlState) {
    runtime.target_caps.task_queue_length = 4;
}

fn temp_qcow2_image() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.qcow2");
    riscsi_qcow2::write_image(&path, &riscsi_qcow2::ImageSpec::empty(4096)).unwrap();
    (dir, path)
}

fn temp_raw_file_image(size: usize) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.raw");
    {
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&vec![0_u8; size]).unwrap();
    }
    (dir, path)
}

#[tokio::test(flavor = "current_thread")]
async fn upsert_opens_server_owned_device() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    let name = BlockDeviceName::new("raw0").unwrap();
    let device = runtime
        .upsert_raw_file_block_device(name.clone(), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    assert_eq!(device.capacity_bytes(), 4096);
    assert_eq!(device.path(), path.as_path());
    assert_eq!(device.logical_block_size(), LogicalBlockSize::DEFAULT);
    assert!(runtime.block_devices.contains_key(&name));
}

#[tokio::test(flavor = "current_thread")]
async fn upsert_applies_logical_block_size_on_opened_device() {
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    let name = BlockDeviceName::new("raw0").unwrap();
    let device = runtime
        .upsert_raw_file_block_device(
            name,
            RawFileBlockDeviceConfig::new(&path)
                .with_logical_block_size(LogicalBlockSize::new(4096).unwrap()),
        )
        .unwrap();
    assert_eq!(device.logical_block_size().get(), 4096);
}

#[test]
fn add_lun_creates_and_optionally_binds() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    let target_name = "iqn.2026-01.com.example:disk";
    runtime.add_target(target_name).unwrap();
    let name = BlockDeviceName::new("raw0").unwrap();
    runtime
        .upsert_raw_file_block_device(name.clone(), RawFileBlockDeviceConfig::new(&path))
        .unwrap();

    let lun = LunNumber::new(1);
    rt.block_on(runtime.add_lun(target_name, lun, Some(name.clone()), false))
        .unwrap();
    assert!(runtime.device_is_bound(&name));
    let status = rt.block_on(runtime.target_status(target_name)).unwrap();
    assert_eq!(
        status
            .luns
            .iter()
            .find(|lun_status| lun_status.number == 1)
            .and_then(|lun_status| lun_status.block_device.as_deref()),
        Some("raw0")
    );
}

#[test]
fn lun_status_shows_removable_and_medium() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let target_name = "iqn.2026-01.com.example:disk";
    runtime.add_target(target_name).unwrap();
    rt.block_on(runtime.add_lun(target_name, LunNumber::new(1), None, true))
        .unwrap();
    rt.block_on(runtime.add_lun(target_name, LunNumber::new(2), None, false))
        .unwrap();
    let status = rt.block_on(runtime.target_status(target_name)).unwrap();
    let of = |number: u64| {
        let lun = status
            .luns
            .iter()
            .find(|lun| lun.number == number)
            .expect("lun");
        (lun.removable, lun.medium)
    };
    assert_eq!(of(0), (false, MediumStatus::None));
    assert_eq!(of(1), (true, MediumStatus::None));
    assert_eq!(of(2), (false, MediumStatus::None));
}

#[test]
fn add_lun_rejects_lun0_and_duplicates() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let target_name = "iqn.2026-01.com.example:disk";
    runtime.add_target(target_name).unwrap();
    let err = rt
        .block_on(runtime.add_lun(target_name, LunNumber::ADMINISTRATIVE, None, false))
        .unwrap_err();
    assert!(matches!(err, RuntimeError::InvalidRequest(_)));

    rt.block_on(runtime.add_lun(target_name, LunNumber::new(1), None, false))
        .unwrap();
    let dup = rt
        .block_on(runtime.add_lun(target_name, LunNumber::new(1), None, false))
        .unwrap_err();
    assert!(
        matches!(dup, RuntimeError::LunExists { lun: 1, .. }),
        "{dup}"
    );
}

#[test]
fn add_lun_rejects_numbers_the_lun_field_cannot_carry() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let target_name = "iqn.2026-01.com.example:disk";
    runtime.add_target(target_name).unwrap();
    for number in [256, u64::MAX] {
        let err = rt
            .block_on(runtime.add_lun(target_name, LunNumber::new(number), None, false))
            .unwrap_err();
        assert!(matches!(err, RuntimeError::InvalidRequest(_)));
    }
    rt.block_on(runtime.add_lun(target_name, LunNumber::new(255), None, false))
        .unwrap();
}

#[test]
fn portal_add_listens_and_destroy_closes() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let port = rt
        .block_on(runtime.add_portal(LOOPBACK, 0, None, PortalSettings::default()))
        .unwrap();
    assert_ne!(port, 0);
    let key = PortalKey::new(LOOPBACK, port);
    assert!(
        lock_running_portals(&runtime.running_portals()).contains_key(&key),
        "Running portal installed during add turn"
    );

    let already = rt
        .block_on(runtime.add_portal(LOOPBACK, port, None, PortalSettings::default()))
        .unwrap_err();
    assert!(matches!(already, RuntimeError::PortalExists(_)));

    runtime.remove_portal(LOOPBACK, port).unwrap();
    assert!(
        !lock_running_portals(&runtime.running_portals()).contains_key(&key),
        "Running portal removed during destroy turn"
    );

    let missing = runtime.remove_portal(LOOPBACK, port).unwrap_err();
    assert!(matches!(missing, RuntimeError::PortalNotFound(_)));
}

/// A portal bound to `lo` keeps its interface, and a second add on its
/// address and port is refused whatever interface it names (ADR-0129).
#[test]
fn portal_add_binds_to_an_interface_outside_the_key() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let lo = InterfaceName::parse("lo").unwrap();
    let port = rt
        .block_on(runtime.add_portal(LOOPBACK, 0, Some(lo.clone()), PortalSettings::default()))
        .unwrap();
    let key = PortalKey::new(LOOPBACK, port);
    assert_eq!(
        runtime.portal(&key),
        Some(NetworkPortal {
            key,
            interface: Some(lo.clone()),
        })
    );
    assert_eq!(runtime.portal_list()[0].interface, Some(lo));

    for interface in [None, Some(InterfaceName::parse("eth0").unwrap())] {
        let again = rt
            .block_on(runtime.add_portal(LOOPBACK, port, interface, PortalSettings::default()))
            .unwrap_err();
        assert!(matches!(again, RuntimeError::PortalExists(_)), "{again}");
    }
    runtime.remove_portal(LOOPBACK, port).unwrap();
}

/// A device that does not exist fails the bind with ENODEV, and no Network
/// Portal is left behind.
#[test]
fn portal_add_on_a_missing_interface_is_a_socket_error() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let missing = InterfaceName::parse("riscsi-nodev0").unwrap();
    let error = rt
        .block_on(runtime.add_portal(LOOPBACK, 0, Some(missing), PortalSettings::default()))
        .unwrap_err();
    let RuntimeError::PortalIo { portal, error } = &error else {
        panic!("expected a socket error, got {error}");
    };
    assert_eq!(portal, "127.0.0.1:0 on riscsi-nodev0");
    assert_eq!(error.raw_os_error(), Some(libc::ENODEV), "{error}");
    assert!(runtime.portal_list().is_empty());
}

#[test]
fn port_zero_assigns_distinct_ports() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    let first = rt
        .block_on(runtime.add_portal(LOOPBACK, 0, None, PortalSettings::default()))
        .unwrap();
    let second = rt
        .block_on(runtime.add_portal(LOOPBACK, 0, None, PortalSettings::default()))
        .unwrap();
    assert_ne!(first, 0);
    assert_ne!(second, 0);
    assert_ne!(first, second);
    assert!(runtime.portal(&PortalKey::new(LOOPBACK, first)).is_some());
    assert!(!runtime.portal(&PortalKey::new(LOOPBACK, 0)).is_some());
    runtime.remove_portal(LOOPBACK, first).unwrap();
    runtime.remove_portal(LOOPBACK, second).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn add_portal_accepts_before_control_connection_ends() {
    let mut runtime = ControlState::new();
    let port = runtime
        .add_portal(LOOPBACK, 0, None, PortalSettings::default())
        .await
        .unwrap();
    assert_ne!(port, 0);
    let key = PortalKey::new(LOOPBACK, port);

    let running = runtime.running_portals();
    assert!(!portal::running_portals_empty(&running));

    let connect = tokio::spawn(async move {
        timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .expect("connect timed out")
        .expect("connect while Running portal is live")
    });

    let (accepted_key, result) =
        timeout(Duration::from_secs(2), portal::accept_any_portal(&running))
            .await
            .expect("accept timed out");
    assert_eq!(accepted_key, key);
    let (_stream, _peer, _nop) = result.expect("accept");
    connect.await.expect("connect join");

    runtime.remove_portal(LOOPBACK, port).unwrap();
    assert!(portal::running_portals_empty(&running));
}

#[test]
fn add_lun_with_device_attaches_shared_arc_and_name() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    let target_name = "iqn.2026-01.com.example:disk";
    runtime.add_target(target_name).unwrap();
    let lun = LunNumber::new(1);

    let name = BlockDeviceName::new("raw0").unwrap();
    runtime
        .upsert_raw_file_block_device(name.clone(), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    rt.block_on(runtime.add_lun(target_name, lun, Some(name.clone()), false))
        .unwrap();

    assert!(runtime.device_is_bound(&name));
    let status = rt.block_on(runtime.target_status(target_name)).unwrap();
    let bound = status
        .luns
        .iter()
        .find(|lun_status| lun_status.number == lun.get())
        .and_then(|lun_status| lun_status.block_device.as_deref());
    assert_eq!(bound, Some("raw0"));
}

#[test]
fn same_device_can_bind_on_two_targets() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    runtime.add_target("iqn.2026-01.com.example:a").unwrap();
    runtime.add_target("iqn.2026-01.com.example:b").unwrap();
    let lun = LunNumber::new(1);
    let name = BlockDeviceName::new("raw0").unwrap();
    runtime
        .upsert_raw_file_block_device(name.clone(), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    rt.block_on(runtime.add_lun("iqn.2026-01.com.example:a", lun, Some(name.clone()), false))
        .unwrap();
    rt.block_on(runtime.add_lun("iqn.2026-01.com.example:b", lun, Some(name.clone()), false))
        .unwrap();

    assert_eq!(runtime.device_binding_index.get(&name).copied(), Some(2));
    assert!(Arc::strong_count(runtime.block_devices.get(&name).unwrap()) >= 3);
}

#[test]
fn same_device_two_luns_on_one_target() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    let target_name = "iqn.2026-01.com.example:disk";
    runtime.add_target(target_name).unwrap();
    let name = BlockDeviceName::new("raw0").unwrap();
    runtime
        .upsert_raw_file_block_device(name.clone(), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    rt.block_on(runtime.add_lun(target_name, LunNumber::new(1), Some(name.clone()), false))
        .unwrap();
    rt.block_on(runtime.add_lun(target_name, LunNumber::new(2), Some(name.clone()), false))
        .unwrap();
    assert_eq!(runtime.device_binding_index.get(&name).copied(), Some(2));
    rt.block_on(runtime.remove_lun(target_name, LunNumber::new(1)))
        .unwrap();
    assert!(runtime.device_is_bound(&name));
    rt.block_on(runtime.remove_lun(target_name, LunNumber::new(2)))
        .unwrap();
    assert!(!runtime.device_is_bound(&name));
}

#[test]
fn a_second_qcow2_bind_is_refused_on_the_same_target_or_another() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_qcow2_image();
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    let first = "iqn.2026-01.com.example:a";
    let second = "iqn.2026-01.com.example:b";
    runtime.add_target(first).unwrap();
    runtime.add_target(second).unwrap();
    let name = BlockDeviceName::new("disk0").unwrap();
    runtime
        .upsert_qcow2_block_device(name.clone(), Qcow2BlockDeviceConfig::new(&path))
        .unwrap();
    rt.block_on(runtime.add_lun(first, LunNumber::new(1), Some(name.clone()), false))
        .unwrap();

    let same_target = rt
        .block_on(runtime.add_lun(first, LunNumber::new(2), Some(name.clone()), false))
        .unwrap_err();
    assert!(matches!(same_target, RuntimeError::Qcow2AlreadyBound(_)));

    let other_target = rt
        .block_on(runtime.add_lun(second, LunNumber::new(1), Some(name.clone()), false))
        .unwrap_err();
    assert!(matches!(other_target, RuntimeError::Qcow2AlreadyBound(_)));
    assert_eq!(runtime.device_binding_index.get(&name).copied(), Some(1));

    rt.block_on(runtime.remove_lun(first, LunNumber::new(1)))
        .unwrap();
    rt.block_on(runtime.add_lun(second, LunNumber::new(1), Some(name.clone()), false))
        .unwrap();
    assert_eq!(runtime.device_binding_index.get(&name).copied(), Some(1));
}

#[test]
fn remove_block_device_rejects_while_bound() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    let target_name = "iqn.2026-01.com.example:disk";
    runtime.add_target(target_name).unwrap();
    let lun = LunNumber::new(1);
    let name = BlockDeviceName::new("raw0").unwrap();
    runtime
        .upsert_raw_file_block_device(name.clone(), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    rt.block_on(runtime.add_lun(target_name, lun, Some(name.clone()), false))
        .unwrap();

    let err = runtime.remove_block_device(&name).unwrap_err();
    assert!(matches!(err, RuntimeError::BlockDeviceInUse(_)));

    rt.block_on(runtime.remove_lun(target_name, lun)).unwrap();
    runtime.remove_block_device(&name).unwrap();
    assert!(!runtime.block_devices.contains_key(&name));
}

#[test]
fn remove_target_rejects_while_device_bound() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    let target_name = "iqn.2026-01.com.example:disk";
    runtime.add_target(target_name).unwrap();
    let lun = LunNumber::new(1);
    let name = BlockDeviceName::new("raw0").unwrap();
    runtime
        .upsert_raw_file_block_device(name.clone(), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    rt.block_on(runtime.add_lun(target_name, lun, Some(name.clone()), false))
        .unwrap();

    let err = rt.block_on(runtime.remove_target(target_name)).unwrap_err();
    assert!(matches!(err, RuntimeError::TargetHasBindings(_)));

    rt.block_on(runtime.remove_lun(target_name, lun)).unwrap();
    rt.block_on(runtime.remove_target(target_name)).unwrap();
    assert!(!runtime.targets.contains_key(target_name));
}

#[test]
fn remove_lun_unbinds_then_drops() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    let target_name = "iqn.2026-01.com.example:disk";
    runtime.add_target(target_name).unwrap();
    let lun = LunNumber::new(1);
    let name = BlockDeviceName::new("raw0").unwrap();
    runtime
        .upsert_raw_file_block_device(name.clone(), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    rt.block_on(runtime.add_lun(target_name, lun, Some(name.clone()), false))
        .unwrap();
    rt.block_on(runtime.remove_lun(target_name, lun)).unwrap();
    assert!(!runtime.device_is_bound(&name));
    let status = rt.block_on(runtime.target_status(target_name)).unwrap();
    assert!(
        !status
            .luns
            .iter()
            .any(|lun_status| lun_status.number == lun.get())
    );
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

async fn peer_saw_close(peer: &TcpStream) {
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut buf = [0_u8; 1];
    match peer.try_read(&mut buf) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("unexpected after socket close: {other:?}"),
    }
}

/// The final Login Response of a leading login that got `tsih`, unstamped.
fn final_login_response(tsih: u16) -> riscsi_iscsi::LoginResponse {
    riscsi_iscsi::LoginResponse {
        transit: true,
        continue_login: false,
        current_stage: riscsi_iscsi::LoginStage::LoginOperationalNegotiation,
        next_stage: riscsi_iscsi::LoginStage::FullFeaturePhase,
        version_max: 0,
        version_active: 0,
        isid: [0; 6],
        tsih,
        itt: 9,
        stat_sn: 0,
        exp_cmd_sn: 0,
        max_cmd_sn: 0,
        status_class: riscsi_iscsi::STATUS_CLASS_SUCCESS,
        status_detail: 0,
        data_segment: Vec::new(),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dispatch_failed_is_noop() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let mut discovery_tasks = JoinSet::new();
    handle_login_completion(LoginCompletion::Failed, &runtime, &mut discovery_tasks).await;
    assert!(discovery_tasks.is_empty());
    assert!(runtime.lock().await.targets.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn dispatch_normal_missing_target_closes_socket() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let mut discovery_tasks = JoinSet::new();
    let (server, client) = tcp_pair().await;

    handle_login_completion(
        LoginCompletion::Normal {
            stream: server,
            target_name: "iqn.2026-01.com.example:missing".into(),
            initiator_name: "iqn.example:init".into(),
            isid: [0; 6],
            tpgt: 1,
            tsih: 1,
            cid: 1,
            stat_sn: 1,
            exp_cmd_sn: 0,
            parameters: LoginParameters::default(),
            responses: vec![final_login_response(1)],
            chap_name: None,
            nop: crate::target::NopConfig::default(),
        },
        &runtime,
        &mut discovery_tasks,
    )
    .await;

    assert!(discovery_tasks.is_empty());
    assert!(runtime.lock().await.targets.is_empty());
    peer_saw_close(&client).await;
}

#[test]
fn dispatch_normal_adds_connection_on_running_target() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut control = ControlState::new();
    limit_task_queue_for_memlock(&mut control);
    let target_name = "iqn.2026-01.com.example:disk";
    control.add_target(target_name).unwrap();
    let runtime = Arc::new(Mutex::new(control));
    rt.block_on(async {
        let mut discovery_tasks = JoinSet::new();
        let (server, _client) = tcp_pair().await;

        handle_login_completion(
            LoginCompletion::Normal {
                stream: server,
                target_name: target_name.into(),
                initiator_name: "iqn.example:init".into(),
                isid: [0; 6],
                tpgt: 1,
                tsih: 1,
                cid: 0,
                stat_sn: 1,
                exp_cmd_sn: 0,
                parameters: LoginParameters::default(),
                responses: vec![final_login_response(1)],
                chap_name: None,
                nop: crate::target::NopConfig::default(),
            },
            &runtime,
            &mut discovery_tasks,
        )
        .await;

        assert!(discovery_tasks.is_empty());
        let sessions = runtime
            .lock()
            .await
            .target_sessions(target_name)
            .await
            .unwrap();
        assert_eq!(
            connection_addresses(&sessions),
            vec![ConnectionAddress { tsih: 1, cid: 0 }]
        );
    });
}

#[test]
fn dispatch_two_normal_sessions_with_cid_zero() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut control = ControlState::new();
    limit_task_queue_for_memlock(&mut control);
    let target_name = "iqn.2026-01.com.example:disk";
    control.add_target(target_name).unwrap();
    let runtime = Arc::new(Mutex::new(control));
    rt.block_on(async {
        let mut discovery_tasks = JoinSet::new();
        let mut peers = Vec::new();
        // Default MRDSL is 256 KiB. Two connections of that size exceed the
        // locked-memory limit while the rest of the suite is running.
        let parameters = LoginParameters {
            max_recv_data_segment_length: 4096,
            ..LoginParameters::default()
        };
        for tsih in [1_u16, 2] {
            let (server, client) = tcp_pair().await;
            peers.push(client);
            handle_login_completion(
                LoginCompletion::Normal {
                    stream: server,
                    target_name: target_name.into(),
                    initiator_name: "iqn.example:init".into(),
                    // The same ISID would reinstate the first Session.
                    isid: [0, 0, 0, 0, 0, tsih as u8],
                    tpgt: 1,
                    tsih,
                    cid: 0,
                    stat_sn: 1,
                    exp_cmd_sn: 0,
                    parameters: parameters.clone(),
                    responses: vec![final_login_response(tsih)],
                    chap_name: None,
                    nop: crate::target::NopConfig::default(),
                },
                &runtime,
                &mut discovery_tasks,
            )
            .await;
        }

        assert!(discovery_tasks.is_empty());
        let sessions = runtime
            .lock()
            .await
            .target_sessions(target_name)
            .await
            .unwrap();
        assert_eq!(
            connection_addresses(&sessions),
            vec![
                ConnectionAddress { tsih: 1, cid: 0 },
                ConnectionAddress { tsih: 2, cid: 0 },
            ]
        );
        drop(peers);
    });
}

#[tokio::test(flavor = "current_thread")]
async fn dispatch_discovery_spawns_session_that_ends_on_tcp_close() {
    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let mut discovery_tasks = JoinSet::new();
    let (server, client) = tcp_pair().await;
    let sessions = runtime.lock().await.discovery_sessions();
    let local = server.local_addr().expect("local address");
    let link = sessions
        .open(
            DiscoveryKey::new("iqn.initiator", [0; 6], local),
            1,
            1,
            None,
        )
        .link;

    handle_login_completion(
        LoginCompletion::Discovery {
            stream: server,
            initiator_name: "iqn.initiator".into(),
            isid: [0; 6],
            tsih: 1,
            cid: 1,
            stat_sn: 1,
            parameters: LoginParameters::default(),
            link,
            origin: portal::LoginOrigin {
                peer: "127.0.0.1:40312".parse().expect("peer"),
                portal: PortalKey::new("127.0.0.1".parse().expect("portal"), 3260),
            },
        },
        &runtime,
        &mut discovery_tasks,
    )
    .await;

    assert!(!discovery_tasks.is_empty());
    assert_eq!(sessions.len(), 1);
    drop(client);
    timeout(Duration::from_secs(2), discovery_tasks.join_next())
        .await
        .expect("the Discovery Session task ends")
        .expect("spawned")
        .expect("join");
    assert_eq!(sessions.len(), 0, "a closed Session leaves the table");
}

fn raw_overlay(dir: &std::path::Path, file: &str, base: &str) -> std::path::PathBuf {
    let path = dir.join(file);
    let mut spec = riscsi_qcow2::ImageSpec::empty(4096);
    spec.backing_name = Some(base.into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    riscsi_qcow2::write_image(&path, &spec).unwrap();
    path
}

fn refused_layer(opened: Result<Arc<dyn BlockDevice>, RuntimeError>) -> (usize, String) {
    match opened {
        Err(RuntimeError::FileInUse { layer, holder, .. }) => (layer, holder),
        Err(other) => panic!("expected FileInUse, got {other}"),
        Ok(_) => panic!("expected FileInUse, the device opened"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_written_file_is_refused_under_another_name_or_link() {
    let (dir, path) = temp_raw_file_image(4096);
    let link = dir.path().join("link.raw");
    std::fs::hard_link(&path, &link).unwrap();
    let mut runtime = ControlState::new();
    let name = |text| BlockDeviceName::new(text).unwrap();
    runtime
        .upsert_raw_file_block_device(name("raw0"), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    for path in [&path, &link] {
        let error =
            runtime.upsert_raw_file_block_device(name("raw1"), RawFileBlockDeviceConfig::new(path));
        assert_eq!(refused_layer(error), (0, "raw0".into()));
    }
    assert!(!runtime.block_devices.contains_key(&name("raw1")));
    runtime
        .upsert_raw_file_block_device(name("raw0"), RawFileBlockDeviceConfig::new(&link))
        .unwrap();
}

/// A Block Device whose host storage is gone, over the file of `inner`.
struct LostDevice(RawFileBlockDevice);

impl BlockDevice for LostDevice {
    fn name(&self) -> &BlockDeviceName {
        self.0.name()
    }

    fn logical_block_size(&self) -> LogicalBlockSize {
        self.0.logical_block_size()
    }

    fn capacity_bytes(&self) -> u64 {
        self.0.capacity_bytes()
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn layer_fds(&self) -> &[OwnedFd] {
        self.0.layer_fds()
    }

    fn backend_kind(&self) -> riscsi_blockdev::BlockDeviceBackendKind {
        riscsi_blockdev::BlockDeviceBackendKind::HostBlockDevice
    }

    fn provisioning(&self) -> riscsi_blockdev::Provisioning {
        self.0.provisioning()
    }

    fn is_lost(&self) -> bool {
        true
    }

    fn begin_read(
        &self,
        ring: &uring::IORing,
        fds: &std::rc::Rc<[OwnedFd]>,
        offset: u64,
        buf: uring::Buffer,
        len: usize,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        self.0.begin_read(ring, fds, offset, buf, len, scratch)
    }

    fn begin_write(
        &self,
        ring: &uring::IORing,
        fds: &std::rc::Rc<[OwnedFd]>,
        offset: u64,
        buf: uring::Buffer,
        len: usize,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        self.0.begin_write(ring, fds, offset, buf, len, scratch)
    }

    fn begin_flush(
        &self,
        ring: &uring::IORing,
        fds: &std::rc::Rc<[OwnedFd]>,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        self.0.begin_flush(ring, fds, scratch)
    }

    fn begin_unmap(
        &self,
        ring: &uring::IORing,
        fds: &std::rc::Rc<[OwnedFd]>,
        offset: u64,
        len: u64,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        self.0.begin_unmap(ring, fds, offset, len, scratch)
    }
}

/// A lost Block Device holds nothing, so a disk that comes back under the
/// same number can be added (ADR-0109).
#[tokio::test(flavor = "current_thread")]
async fn a_lost_block_device_does_not_hold_its_file() {
    let (_dir, path) = temp_raw_file_image(4096);
    let name = |text| BlockDeviceName::new(text).unwrap();
    let mut runtime = ControlState::new();
    let lost = RawFileBlockDevice::open(name("old"), RawFileBlockDeviceConfig::new(&path)).unwrap();
    runtime
        .block_devices
        .insert(name("old"), Arc::new(LostDevice(lost)));
    runtime
        .upsert_raw_file_block_device(name("new"), RawFileBlockDeviceConfig::new(&path))
        .expect("the lost device holds nothing");
}

#[tokio::test(flavor = "current_thread")]
async fn two_overlays_share_a_backing_file_that_neither_writes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("base.raw"), vec![0x22; 4096]).unwrap();
    let first = raw_overlay(dir.path(), "a.qcow2", "base.raw");
    let second = raw_overlay(dir.path(), "b.qcow2", "base.raw");
    let mut runtime = ControlState::new();
    for (name, path) in [("disk0", &first), ("disk1", &second)] {
        runtime
            .upsert_qcow2_block_device(
                BlockDeviceName::new(name).unwrap(),
                Qcow2BlockDeviceConfig::new(path),
            )
            .unwrap();
    }
    assert_eq!(runtime.block_devices.len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_backing_file_another_device_writes_is_refused_either_way() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 4096]).unwrap();
    let overlay = raw_overlay(dir.path(), "overlay.qcow2", "base.raw");
    let name = |text| BlockDeviceName::new(text).unwrap();
    let mut runtime = ControlState::new();
    runtime
        .upsert_raw_file_block_device(name("raw0"), RawFileBlockDeviceConfig::new(&base))
        .unwrap();
    let error =
        runtime.upsert_qcow2_block_device(name("disk0"), Qcow2BlockDeviceConfig::new(&overlay));
    assert_eq!(refused_layer(error), (1, "raw0".into()));
    assert!(!runtime.block_devices.contains_key(&name("disk0")));
    let mut runtime = ControlState::new();
    runtime
        .upsert_qcow2_block_device(name("disk0"), Qcow2BlockDeviceConfig::new(&overlay))
        .unwrap();
    let error =
        runtime.upsert_raw_file_block_device(name("raw0"), RawFileBlockDeviceConfig::new(&base));
    assert_eq!(refused_layer(error), (0, "disk0".into()));
}

#[tokio::test(flavor = "current_thread")]
async fn read_only_block_devices_share_a_file_that_none_writes() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 4096]).unwrap();
    let overlay = raw_overlay(dir.path(), "overlay.qcow2", "base.raw");
    let name = |text| BlockDeviceName::new(text).unwrap();
    let read_only_raw = |path: &Path| RawFileBlockDeviceConfig::new(path).with_read_only(true);
    let read_only_qcow2 = |path: &Path| Qcow2BlockDeviceConfig::new(path).with_read_only(true);
    let mut runtime = ControlState::new();
    runtime
        .upsert_raw_file_block_device(name("raw0"), read_only_raw(&base))
        .unwrap();
    runtime
        .upsert_raw_file_block_device(name("raw1"), read_only_raw(&base))
        .expect("two read-only Raw Files share a file");
    runtime
        .upsert_qcow2_block_device(name("disk0"), Qcow2BlockDeviceConfig::new(&overlay))
        .expect("a read-only Raw File may be a Backing file");
    runtime
        .upsert_qcow2_block_device(name("disk1"), read_only_qcow2(&overlay))
        .map(|_| ())
        .expect_err("a written Overlay is not shared");
    let mut runtime = ControlState::new();
    for disk in ["disk0", "disk1"] {
        runtime
            .upsert_qcow2_block_device(name(disk), read_only_qcow2(&overlay))
            .expect("two read-only Overlays share a file");
    }
    assert!(
        runtime
            .block_devices
            .values()
            .all(|device| device.read_only())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_only_block_device_is_refused_on_a_written_file_either_way() {
    let (_dir, path) = temp_raw_file_image(4096);
    let name = |text| BlockDeviceName::new(text).unwrap();
    let read_only = RawFileBlockDeviceConfig::new(&path).with_read_only(true);
    let mut runtime = ControlState::new();
    runtime
        .upsert_raw_file_block_device(name("raw0"), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    let error = runtime.upsert_raw_file_block_device(name("raw1"), read_only.clone());
    assert_eq!(refused_layer(error), (0, "raw0".into()));
    let mut runtime = ControlState::new();
    runtime
        .upsert_raw_file_block_device(name("raw0"), read_only)
        .unwrap();
    let error =
        runtime.upsert_raw_file_block_device(name("raw1"), RawFileBlockDeviceConfig::new(&path));
    assert_eq!(refused_layer(error), (0, "raw0".into()));
}

/// A block special file is known by the device it names, so another node
/// for that device is the same file.
#[test]
fn a_host_block_device_is_known_by_the_device_it_names() {
    let Some(path) = std::env::var_os("RISCSI_TEST_HOST_BLOCK_DEVICE") else {
        return;
    };
    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(
        FileIdentity::of(&metadata),
        FileIdentity::BlockDevice {
            rdev: metadata.rdev()
        }
    );
    let file = tempfile::NamedTempFile::new().unwrap();
    let metadata = std::fs::metadata(file.path()).unwrap();
    assert_eq!(
        FileIdentity::of(&metadata),
        FileIdentity::File {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    );
}

#[test]
fn a_lun_is_unbound_after_success_or_a_failed_last_flush_only() {
    assert!(left_unbound(&Ok(())));
    assert!(left_unbound(&Err(TargetError::UnboundWithError(
        "io: Input/output error".into()
    ))));
    for refused in [
        TargetError::Closing,
        TargetError::LunNotFound(1),
        TargetError::LunInUse {
            lun: 1,
            holder: "a format is running",
        },
        TargetError::Refused("target wake failed".into()),
    ] {
        assert!(!left_unbound(&Err(refused.clone())), "{refused}");
    }
}

/// A rescan serves the new size on every Target that binds the device, and
/// one without a binding changes nothing (ADR-0131).
#[test]
fn a_rescan_serves_the_new_capacity_on_every_target() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let (_dir, path) = temp_raw_file_image(4096);
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    let targets = [
        "iqn.2026-01.com.example:a",
        "iqn.2026-01.com.example:b",
        "iqn.2026-01.com.example:c",
    ];
    for target in targets {
        runtime.add_target(target).unwrap();
    }
    let lun = LunNumber::new(1);
    let name = BlockDeviceName::new("raw0").unwrap();
    runtime
        .upsert_raw_file_block_device(name.clone(), RawFileBlockDeviceConfig::new(&path))
        .unwrap();
    for target in &targets[..2] {
        rt.block_on(runtime.add_lun(target, lun, Some(name.clone()), false))
            .unwrap();
    }
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(8192)
        .unwrap();

    let device = rt.block_on(runtime.rescan_block_device(&name)).unwrap();
    assert_eq!(device.capacity_bytes(), 8192);
    for target in targets {
        let served = rt.block_on(runtime.targets[target].rescan_capacity(name.clone(), 8192));
        assert_eq!(served, Ok(None), "{target} serves 8192 already");
    }
}

/// A rescan answers busy, naming in order each Target a format held, while
/// the others serve the new size; a Target that failed outright decides the
/// answer instead (ADR-0131).
#[test]
fn a_rescan_names_each_target_a_format_held() {
    let name = BlockDeviceName::new("raw0").unwrap();
    let held = || TargetError::LunInUse {
        lun: 1,
        holder: "a format is running",
    };
    let answers = vec![
        ("iqn.2026-01.com.example:a".to_string(), Err(held())),
        ("iqn.2026-01.com.example:b".to_string(), Ok(Some(4096))),
        ("iqn.2026-01.com.example:c".to_string(), Ok(None)),
        ("iqn.2026-01.com.example:d".to_string(), Err(held())),
    ];
    match rescan_outcome(&name, 8192, answers) {
        Err(RuntimeError::CapacityRescanBusy {
            block_device,
            targets,
        }) => {
            assert_eq!(block_device, "raw0");
            assert_eq!(
                targets,
                ["iqn.2026-01.com.example:a", "iqn.2026-01.com.example:d"]
            );
        }
        other => panic!("expected busy, got {other:?}"),
    }

    let answers = vec![
        ("iqn.2026-01.com.example:a".to_string(), Err(held())),
        (
            "iqn.2026-01.com.example:b".to_string(),
            Err(TargetError::Closing),
        ),
        ("iqn.2026-01.com.example:c".to_string(), Ok(Some(4096))),
    ];
    assert!(matches!(
        rescan_outcome(&name, 8192, answers),
        Err(RuntimeError::Target {
            action: "rescan capacity",
            error: TargetError::Closing,
        })
    ));

    let answers = vec![
        ("iqn.2026-01.com.example:a".to_string(), Ok(Some(4096))),
        ("iqn.2026-01.com.example:b".to_string(), Ok(None)),
    ];
    assert!(matches!(rescan_outcome(&name, 8192, answers), Ok(())));
}

#[tokio::test(flavor = "current_thread")]
async fn a_rescan_refuses_a_missing_lost_or_qcow2_device() {
    let name = |text| BlockDeviceName::new(text).unwrap();
    let mut runtime = ControlState::new();
    assert!(matches!(
        runtime.rescan_block_device(&name("absent")).await,
        Err(RuntimeError::BlockDeviceNotFound(_))
    ));

    let (_raw_dir, path) = temp_raw_file_image(4096);
    let lost = RawFileBlockDevice::open(name("old"), RawFileBlockDeviceConfig::new(&path)).unwrap();
    runtime
        .block_devices
        .insert(name("old"), Arc::new(LostDevice(lost)));
    assert!(matches!(
        runtime.rescan_block_device(&name("old")).await,
        Err(RuntimeError::BlockDeviceLost(_))
    ));

    let (_qcow2_dir, image) = temp_qcow2_image();
    runtime
        .upsert_qcow2_block_device(name("disk0"), Qcow2BlockDeviceConfig::new(&image))
        .unwrap();
    assert!(matches!(
        runtime.rescan_block_device(&name("disk0")).await,
        Err(RuntimeError::BlockDevice(
            riscsi_blockdev::Error::InvalidOption(_)
        ))
    ));
}

/// Discovery lists each Target with the Running portals that reach it: every
/// one in tag 1 when it names no group, its own groups' portals with their
/// tags when it does, and none when its groups name no Running portal
/// (ADR-0138).
#[test]
fn discovery_lists_the_portals_that_reach_each_target() {
    let rt = test_main_runtime();
    let _enter = rt.enter();
    let mut runtime = ControlState::new();
    limit_task_queue_for_memlock(&mut runtime);
    let first = rt
        .block_on(runtime.add_portal(LOOPBACK, 0, None, PortalSettings::default()))
        .unwrap();
    let second = rt
        .block_on(runtime.add_portal(LOOPBACK, 0, None, PortalSettings::default()))
        .unwrap();
    for name in ["iqn.2026-12.com.example:all", "iqn.2026-12.com.example:one"] {
        runtime.add_target(name).expect("add target");
    }
    let only_second = PortalGroups::named(vec![PortalGroup {
        tag: 5,
        portals: vec![PortalKey::new(LOOPBACK, second)],
    }])
    .expect("groups");
    rt.block_on(runtime.set_portal_groups("iqn.2026-12.com.example:one", only_second))
        .expect("set groups");
    let reached = |targets: &[crate::text_keys::ListedTarget], index: usize| -> Vec<(u16, u16)> {
        targets[index]
            .portals
            .iter()
            .map(|reach| (reach.portal.key.port, reach.tag))
            .collect()
    };
    let targets = runtime.discovery_snapshot("iqn.2026-12.com.example:host");
    let mut both = vec![(first, 1), (second, 1)];
    both.sort_unstable();
    let mut all = reached(&targets, 0);
    all.sort_unstable();
    assert_eq!(all, both);
    assert_eq!(reached(&targets, 1), [(second, 5)]);

    runtime.remove_portal(LOOPBACK, second).unwrap();
    let targets = runtime.discovery_snapshot("iqn.2026-12.com.example:host");
    assert_eq!(reached(&targets, 1), [], "its one portal is gone");
    assert!(matches!(
        rt.block_on(runtime.set_portal_groups("iqn.2026-12.com.example:none", PortalGroups::All)),
        Err(RuntimeError::TargetNotFound(_))
    ));
}
