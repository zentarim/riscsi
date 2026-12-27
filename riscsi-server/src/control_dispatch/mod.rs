//! Dispatch control commands onto [`ControlState`].

use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;

use riscsi_blockdev::{
    BlockDevice, BlockDeviceBackendKind, BlockDeviceName, HostBlockDeviceConfig, LogicalBlockSize,
    Provisioning, Qcow2BlockDeviceConfig, RawFileBlockDeviceConfig, RotationRate,
};
use riscsi_control::{Command, ControlError, Response};
use riscsi_iscsi::{
    ChapCredential, ChapCredentials, ChapDirection, ChapSecret, InitiatorAcl, check_distinct,
    check_iscsi_name,
};
use riscsi_scsi::{LunNumber, ReservationType};
use serde::Deserialize;
use serde_json::json;

use crate::portal::InterfaceName;
use crate::portal::settings::{PortalSettings, PortalSettingsPatch};
use crate::runtime::{
    BlockDeviceConfig, ControlState, DEFAULT_PORTAL_PORT, NetworkPortal, PortalGroup, PortalGroups,
    PortalKey, RuntimeError,
};
use crate::target::{
    DEFAULT_IMMEDIATE_DATA, DEFAULT_MAX_BURST_LENGTH, DEFAULT_MAX_IO_WORKERS,
    PersistentReservationStatus, SessionStatus, Target, TargetError, max_io_workers_setting,
};

/// Apply one control [`Command`] to `runtime` and return a wire [`Response`].
pub async fn dispatch(runtime: &mut ControlState, command: Command) -> Response {
    let id = command.id.clone();
    match command.layer.as_str() {
        "daemon" => dispatch_daemon(runtime, &id, &command.op, command.params).await,
        "block_device" => dispatch_block_device(runtime, &id, &command.op, command.params).await,
        "target" => dispatch_target(runtime, &id, &command.op, command.params).await,
        "lun" => dispatch_lun(runtime, &id, &command.op, command.params).await,
        "export" => dispatch_export(runtime, &id, &command.op, command.params).await,
        "portal" => dispatch_portal(runtime, &id, &command.op, command.params).await,
        "discovery" => dispatch_discovery(runtime, &id, &command.op, command.params),
        "session" => dispatch_session(runtime, &id, &command.op, command.params).await,
        other => Response::failure(
            id,
            ControlError {
                code: "unsupported_layer".into(),
                message: format!("unsupported control layer: {other}"),
            },
        ),
    }
}

#[derive(Debug, Deserialize)]
struct NameParam {
    name: String,
}

#[derive(Debug, Deserialize)]
struct TargetAddParams {
    name: String,
    /// Fixed for the Target's life: it sizes the medium buffers (ADR-0048).
    max_burst_length: Option<u32>,
    /// `"any"` or a list of iSCSI names; absent means `"any"`.
    initiator_acl: Option<serde_json::Value>,
    /// Absent means `true` (ADR-0103).
    immediate_data: Option<bool>,
    /// Absent means [`DEFAULT_MAX_IO_WORKERS`] (ADR-0104).
    max_io_workers: Option<u32>,
    /// `"all"` or a list of Portal Groups; absent means `"all"` (ADR-0138).
    portal_groups: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct TargetSetParams {
    name: String,
    /// Refused: only `target add` sets it.
    max_burst_length: Option<serde_json::Value>,
    /// Replaces the Initiator ACL whole.
    initiator_acl: Option<serde_json::Value>,
    /// For later logins; a Session keeps what it agreed (ADR-0103).
    immediate_data: Option<bool>,
    /// Applied to the running Target thread (ADR-0104).
    max_io_workers: Option<u32>,
    /// Replaces the Portal Groups whole, for later logins (ADR-0138).
    portal_groups: Option<serde_json::Value>,
}

/// One Portal Group of `portal_groups`: its tag and its portals (ADR-0138).
#[derive(Debug, Deserialize)]
struct PortalGroupParams {
    tag: u16,
    portals: Vec<PortalParams>,
}

/// `set_initiator_credential`. `chap_name` defaults to the InitiatorName.
#[derive(Deserialize)]
struct InitiatorCredentialParams {
    name: String,
    initiator_name: String,
    chap_name: Option<String>,
    #[serde(deserialize_with = "deserialize_chap_secret")]
    chap_secret: String,
}

#[derive(Debug, Deserialize)]
struct InitiatorParam {
    name: String,
    initiator_name: String,
}

/// `set_target_credential`. `chap_name` defaults to the TargetName.
#[derive(Deserialize)]
struct TargetCredentialParams {
    name: String,
    chap_name: Option<String>,
    #[serde(deserialize_with = "deserialize_chap_secret")]
    chap_secret: String,
}

/// `discovery set_initiator_credential`. `chap_name` defaults to the
/// InitiatorName.
#[derive(Deserialize)]
struct DiscoveryInitiatorCredentialParams {
    initiator_name: String,
    chap_name: Option<String>,
    #[serde(deserialize_with = "deserialize_chap_secret")]
    chap_secret: String,
}

#[derive(Debug, Deserialize)]
struct DiscoveryInitiatorParam {
    initiator_name: String,
}

/// `discovery set_target_credential`. A Discovery login names no Target, so
/// `chap_name` has no default (ADR-0130).
#[derive(Deserialize)]
struct DiscoveryTargetCredentialParams {
    chap_name: String,
    #[serde(deserialize_with = "deserialize_chap_secret")]
    chap_secret: String,
}

#[derive(Debug, Deserialize)]
struct BlockDeviceAddParams {
    name: String,
    #[serde(flatten)]
    options: BlockDeviceOptions,
}

/// `export add` (ADR-0149): the Target and the Block Device to open, whose
/// name the server draws.
#[derive(Debug, Deserialize)]
struct ExportAddParams {
    target_name: String,
    #[serde(flatten)]
    options: BlockDeviceOptions,
}

#[derive(Debug, Deserialize)]
struct ExportDestroyParams {
    target_name: String,
    number: u64,
}

/// What `block_device add` and `export add` open, but the name.
#[derive(Debug, Deserialize)]
struct BlockDeviceOptions {
    path: String,
    logical_block_size: Option<u32>,
    /// Physical block size in bytes: the logical block size times a power of
    /// two (ADR-0132). Defaults to the device's physical sector size on a
    /// Host Block Device, and to the logical block size otherwise.
    physical_block_size: Option<u64>,
    /// MEDIUM ROTATION RATE: 0, 1, or 1025 to 65534 rpm (ADR-0133). Defaults
    /// to 1 on a Host Block Device that does not rotate, and to 0 otherwise.
    rotation_rate: Option<u16>,
    /// `raw_file` (default), `qcow2` or `host_block_device`.
    backend: Option<String>,
    /// `thin` or `full`. Defaults to `full` for `host_block_device` and to
    /// `thin` otherwise.
    provisioning: Option<String>,
    /// Give the host back the space an unmap frees (ADR-0150). Defaults to
    /// `true`; only for a thin Block Device.
    punch_holes: Option<bool>,
    /// Open every file of the Block Device for direct I/O. Defaults to
    /// `false`.
    direct: Option<bool>,
    /// Open every file for reading only and write-protect every LUN that
    /// binds the device (ADR-0119). Defaults to `false`.
    read_only: Option<bool>,
    /// Bytes of QCOW2 L2 tables to cache (ADR-0084).
    l2_cache_size: Option<u64>,
    /// Bytes of QCOW2 refcount blocks to cache (ADR-0084).
    refcount_cache_size: Option<u64>,
    /// Guess the Backing format of a QCOW2 Layer that records none from the
    /// Backing file's name (ADR-0145). Defaults to `false`.
    guess_backing_format: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct LunAddParams {
    target_name: String,
    number: u64,
    block_device_name: Option<String>,
    /// Report a removable medium (ADR-0100). Defaults to `false`.
    removable: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct LunInsertMediumParams {
    target_name: String,
    number: u64,
    block_device_name: String,
}

#[derive(Debug, Deserialize)]
struct TargetParam {
    target_name: String,
}

#[derive(Debug, Deserialize)]
struct LunRefParams {
    target_name: String,
    number: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct PortalParams {
    #[serde(deserialize_with = "deserialize_portal_address")]
    address: IpAddr,
    port: Option<u16>,
}

#[derive(Debug, Deserialize)]
struct PortalAddParams {
    #[serde(deserialize_with = "deserialize_portal_address")]
    address: IpAddr,
    port: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_portal_interface")]
    interface_name: Option<InterfaceName>,
    /// The settings it names; the rest take their defaults (ADR-0147,
    /// ADR-0148).
    #[serde(flatten)]
    settings: PortalSettingsPatch,
}

#[derive(Debug, Deserialize)]
struct PortalSetParams {
    #[serde(deserialize_with = "deserialize_portal_address")]
    address: IpAddr,
    port: Option<u16>,
    /// For later accepts; live connections keep theirs (ADR-0147,
    /// ADR-0148).
    #[serde(flatten)]
    settings: PortalSettingsPatch,
}

/// A `chap_secret` must be a string. Serde's own type error quotes the value
/// it got, so any other value is refused with a message that does not, as no
/// reply or error may quote a secret (ADR-0130).
fn deserialize_chap_secret<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(secret) => Ok(secret),
        _ => Err(serde::de::Error::custom("chap_secret must be a string")),
    }
}

/// A Portal interface is a device name Linux would accept (ADR-0129).
fn deserialize_portal_interface<'de, D>(deserializer: D) -> Result<Option<InterfaceName>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .map(|text| InterfaceName::parse(&text))
        .transpose()
        .map_err(serde::de::Error::custom)
}

/// A Network Portal address is an IP literal (ADR-0096). An IPv6 address may
/// come in brackets.
fn deserialize_portal_address<'de, D>(deserializer: D) -> Result<IpAddr, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let text = String::deserialize(deserializer)?;
    parse_portal_address(&text).map_err(serde::de::Error::custom)
}

fn parse_portal_address(text: &str) -> Result<IpAddr, String> {
    let bracketed = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    let parsed = match bracketed {
        Some(inner) => inner.parse::<Ipv6Addr>().map(IpAddr::V6),
        None => text.parse::<IpAddr>(),
    };
    parsed.map_err(|_| format!("portal address is not an IP address: {text}"))
}

#[derive(Debug, Deserialize)]
struct DaemonSetParams {
    task_queue_length: Option<usize>,
    max_tcp_connections: Option<usize>,
    max_recv_data_segment_length: Option<usize>,
    login_timeout: Option<u64>,
}

#[allow(clippy::unused_async)]
async fn dispatch_daemon(
    runtime: &mut ControlState,
    id: &str,
    op: &str,
    params: serde_json::Value,
) -> Response {
    match op {
        "show" => {
            let _ = params;
            Response::success(id, daemon_json(runtime))
        }
        "set" => match serde_json::from_value::<DaemonSetParams>(params) {
            Ok(params) => {
                let caps_patch = params.task_queue_length.is_some()
                    || params.max_tcp_connections.is_some()
                    || params.max_recv_data_segment_length.is_some();
                if !caps_patch && params.login_timeout.is_none() {
                    return fail(
                        id,
                        "invalid_params",
                        "daemon set requires at least one field",
                    );
                }
                if let Some(login_timeout) = params.login_timeout
                    && login_timeout < 1
                {
                    return fail(id, "invalid_params", "login_timeout must be at least 1");
                }
                let mut caps = runtime.target_caps;
                if let Some(task_queue_length) = params.task_queue_length {
                    caps.task_queue_length = task_queue_length;
                }
                if let Some(max_tcp_connections) = params.max_tcp_connections {
                    caps.max_tcp_connections = max_tcp_connections;
                }
                if let Some(max_recv_data_segment_length) = params.max_recv_data_segment_length {
                    caps.max_recv_data_segment_length = max_recv_data_segment_length;
                }
                if caps_patch && let Err(message) = caps.validate() {
                    return fail(id, "invalid_params", message);
                }
                if caps_patch {
                    runtime.target_caps = caps;
                }
                if let Some(login_timeout) = params.login_timeout {
                    runtime.login_timeout = login_timeout;
                }
                Response::success(id, daemon_json(runtime))
            }
            Err(error) => invalid_params(id, error),
        },
        other => unsupported_op(id, "daemon", other),
    }
}

fn daemon_json(runtime: &ControlState) -> serde_json::Value {
    json!({
        "task_queue_length": runtime.target_caps.task_queue_length,
        "max_tcp_connections": runtime.target_caps.max_tcp_connections,
        "max_recv_data_segment_length": runtime.target_caps.max_recv_data_segment_length,
        "login_timeout": runtime.login_timeout,
    })
}

#[allow(clippy::unused_async)]
async fn dispatch_block_device(
    runtime: &mut ControlState,
    id: &str,
    op: &str,
    params: serde_json::Value,
) -> Response {
    match op {
        "add" => match serde_json::from_value::<BlockDeviceAddParams>(params) {
            Ok(params) => {
                let name = match BlockDeviceName::new(&params.name) {
                    Ok(name) => name,
                    Err(error) => return map_blockdev_err(id, error),
                };
                if runtime.block_devices.contains_key(&name) {
                    return fail(
                        id,
                        "already_exists",
                        format!("block device already exists: {}", params.name),
                    );
                }
                let config = match block_device_config(&params.options) {
                    Ok(config) => config,
                    Err((code, message)) => return fail(id, code, message),
                };
                match runtime.open_block_device(name, config) {
                    Ok(device) => Response::success(id, block_device_show_json(device.as_ref())),
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "destroy" => match serde_json::from_value::<NameParam>(params) {
            Ok(params) => {
                let name = match BlockDeviceName::new(&params.name) {
                    Ok(name) => name,
                    Err(error) => return map_blockdev_err(id, error),
                };
                match runtime.remove_block_device(&name) {
                    Ok(()) => Response::success(id, json!({})),
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "rescan" => match serde_json::from_value::<NameParam>(params) {
            Ok(params) => {
                let name = match BlockDeviceName::new(&params.name) {
                    Ok(name) => name,
                    Err(error) => return map_blockdev_err(id, error),
                };
                match runtime.rescan_block_device(&name).await {
                    Ok(device) => Response::success(id, block_device_show_json(device.as_ref())),
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "show" => match serde_json::from_value::<NameParam>(params) {
            Ok(params) => {
                let name = match BlockDeviceName::new(&params.name) {
                    Ok(name) => name,
                    Err(error) => return map_blockdev_err(id, error),
                };
                match runtime.block_devices.get(&name) {
                    Some(device) => Response::success(id, block_device_show_json(device.as_ref())),
                    None => fail(
                        id,
                        "not_found",
                        format!("block device not found: {}", params.name),
                    ),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "list" => {
            let _ = params;
            let mut devices: Vec<_> = runtime
                .block_devices
                .values()
                .map(|device| block_device_show_json(device.as_ref()))
                .collect();
            devices.sort_by(|left, right| left["name"].as_str().cmp(&right["name"].as_str()));
            Response::success(id, json!({ "block_devices": devices }))
        }
        other => unsupported_op(id, "block_device", other),
    }
}

/// Check `options` against their backend and build what to open. The error
/// is the reply's code and message.
fn block_device_config(
    options: &BlockDeviceOptions,
) -> Result<BlockDeviceConfig, (&'static str, String)> {
    let invalid = |message: &str| Err(("invalid_params", message.to_owned()));
    let provisioning = match options.provisioning.as_deref() {
        None => None,
        Some(text) => match Provisioning::parse(text) {
            Some(provisioning) => Some(provisioning),
            None => return invalid(&format!("unsupported provisioning: {text}")),
        },
    };
    let blockdev_error = |error: riscsi_blockdev::Error| (blockdev_code(&error), error.to_string());
    let logical_block_size = options
        .logical_block_size
        .map(LogicalBlockSize::new)
        .transpose()
        .map_err(blockdev_error)?;
    let rotation_rate = options
        .rotation_rate
        .map(RotationRate::new)
        .transpose()
        .map_err(blockdev_error)?;
    let direct = options.direct.unwrap_or(false);
    let read_only = options.read_only.unwrap_or(false);
    let path = PathBuf::from(&options.path);
    match options.backend.as_deref().unwrap_or("raw_file") {
        "raw_file" if options.l2_cache_size.is_some() => {
            invalid("l2_cache_size is not supported for raw_file")
        }
        "raw_file" if options.refcount_cache_size.is_some() => {
            invalid("refcount_cache_size is not supported for raw_file")
        }
        "raw_file" if options.guess_backing_format.is_some() => {
            invalid("guess_backing_format is not supported for raw_file")
        }
        "raw_file" => {
            let mut config = RawFileBlockDeviceConfig::new(path)
                .with_provisioning(provisioning.unwrap_or_default())
                .with_direct(direct)
                .with_read_only(read_only);
            if let Some(lbs) = logical_block_size {
                config = config.with_logical_block_size(lbs);
            }
            if let Some(bytes) = options.physical_block_size {
                config = config.with_physical_block_size(bytes);
            }
            if let Some(rate) = rotation_rate {
                config = config.with_rotation_rate(rate);
            }
            if let Some(punch_holes) = options.punch_holes {
                config = config.with_punch_holes(punch_holes);
            }
            Ok(BlockDeviceConfig::RawFile(config))
        }
        "qcow2" => {
            let mut config = Qcow2BlockDeviceConfig::new(path)
                .with_provisioning(provisioning.unwrap_or_default())
                .with_direct(direct)
                .with_read_only(read_only);
            if let Some(lbs) = logical_block_size {
                config = config.with_logical_block_size(lbs);
            }
            if let Some(bytes) = options.physical_block_size {
                config = config.with_physical_block_size(bytes);
            }
            if let Some(rate) = rotation_rate {
                config = config.with_rotation_rate(rate);
            }
            if let Some(punch_holes) = options.punch_holes {
                config = config.with_punch_holes(punch_holes);
            }
            if let Some(bytes) = options.l2_cache_size {
                config = config.with_l2_cache_size(bytes);
            }
            if let Some(bytes) = options.refcount_cache_size {
                config = config.with_refcount_cache_size(bytes);
            }
            if let Some(guess) = options.guess_backing_format {
                config = config.with_guess_backing_format(guess);
            }
            Ok(BlockDeviceConfig::Qcow2(config))
        }
        "host_block_device"
            if options.l2_cache_size.is_some() || options.refcount_cache_size.is_some() =>
        {
            invalid("l2_cache_size and refcount_cache_size are not supported for host_block_device")
        }
        "host_block_device" if options.guess_backing_format.is_some() => {
            invalid("guess_backing_format is not supported for host_block_device")
        }
        "host_block_device" => {
            let mut config = HostBlockDeviceConfig::new(path)
                .with_direct(direct)
                .with_read_only(read_only);
            if let Some(provisioning) = provisioning {
                config = config.with_provisioning(provisioning);
            }
            if let Some(lbs) = logical_block_size {
                config = config.with_logical_block_size(lbs);
            }
            if let Some(bytes) = options.physical_block_size {
                config = config.with_physical_block_size(bytes);
            }
            if let Some(rate) = rotation_rate {
                config = config.with_rotation_rate(rate);
            }
            if let Some(punch_holes) = options.punch_holes {
                config = config.with_punch_holes(punch_holes);
            }
            Ok(BlockDeviceConfig::HostBlockDevice(config))
        }
        other => invalid(&format!("unsupported block device backend: {other}")),
    }
}

/// `export add` and `export destroy` (ADR-0149): a Block Device and the
/// fixed LUN that alone binds it, made and removed in one Control turn.
async fn dispatch_export(
    runtime: &mut ControlState,
    id: &str,
    op: &str,
    params: serde_json::Value,
) -> Response {
    match op {
        "add" => match serde_json::from_value::<ExportAddParams>(params) {
            Ok(params) => {
                let config = match block_device_config(&params.options) {
                    Ok(config) => config,
                    Err((code, message)) => return fail(id, code, message),
                };
                let (device, number) = match runtime.add_export(&params.target_name, config).await {
                    Ok(added) => added,
                    Err(error) => return map_runtime_err(id, error),
                };
                let lun = match shown_lun(runtime, id, &params.target_name, number.get()).await {
                    Ok(lun) => lun,
                    Err(response) => return response,
                };
                Response::success(
                    id,
                    json!({
                        "block_device": block_device_show_json(device.as_ref()),
                        "lun": lun,
                    }),
                )
            }
            Err(error) => invalid_params(id, error),
        },
        "destroy" => match serde_json::from_value::<ExportDestroyParams>(params) {
            Ok(params) => match runtime
                .remove_export(&params.target_name, LunNumber::new(params.number))
                .await
            {
                Ok(()) => Response::success(id, json!({})),
                Err(error) => map_runtime_err(id, error),
            },
            Err(error) => invalid_params(id, error),
        },
        other => unsupported_op(id, "export", other),
    }
}

fn block_device_show_json(device: &dyn BlockDevice) -> serde_json::Value {
    let mut shown = json!({
        "name": device.name().as_str(),
        "path": device.path(),
        "logical_block_size": device.logical_block_size().get(),
        "physical_block_size":
            u64::from(device.logical_block_size()) << device.physical_block_exponent(),
        "rotation_rate": device.rotation_rate().get(),
        "capacity_bytes": device.capacity_bytes(),
        "backend": match device.backend_kind() {
            BlockDeviceBackendKind::RawFile => "raw_file",
            BlockDeviceBackendKind::Qcow2 => "qcow2",
            BlockDeviceBackendKind::HostBlockDevice => "host_block_device",
        },
        "provisioning": device.provisioning().as_str(),
        "direct": device.direct(),
        "read_only": device.read_only(),
        "lost": device.probe_lost(),
    });
    if let Some(punch_holes) = device.punch_holes() {
        shown["punch_holes"] = punch_holes.into();
    }
    if let Some(guess) = device.guess_backing_format() {
        shown["guess_backing_format"] = guess.into();
    }
    if let Some(cache) = device.metadata_cache() {
        shown["l2_cache_size"] = cache.l2.into();
        shown["refcount_cache_size"] = cache.refcount.into();
    }
    shown
}

async fn dispatch_target(
    runtime: &mut ControlState,
    id: &str,
    op: &str,
    params: serde_json::Value,
) -> Response {
    match op {
        "add" => match serde_json::from_value::<TargetAddParams>(params) {
            Ok(params) => {
                let initiator_acl = match params.initiator_acl.map(parse_initiator_acl) {
                    None => InitiatorAcl::Any,
                    Some(Ok(acl)) => acl,
                    Some(Err(message)) => return fail(id, "invalid_params", message),
                };
                let portal_groups = match params.portal_groups.map(parse_portal_groups) {
                    None => PortalGroups::All,
                    Some(Ok(groups)) => groups,
                    Some(Err(message)) => return fail(id, "invalid_params", message),
                };
                let added = runtime.add_target_with(
                    &params.name,
                    params.max_burst_length.unwrap_or(DEFAULT_MAX_BURST_LENGTH),
                    initiator_acl,
                    params.immediate_data.unwrap_or(DEFAULT_IMMEDIATE_DATA),
                    params.max_io_workers.unwrap_or(DEFAULT_MAX_IO_WORKERS),
                );
                let added = match added {
                    Ok(()) if portal_groups != PortalGroups::All => {
                        runtime.set_portal_groups(&params.name, portal_groups).await
                    }
                    added => added,
                };
                match added {
                    Ok(()) => match runtime.targets.get(&params.name) {
                        Some(target) => Response::success(id, target_json(&params.name, target)),
                        None => fail(
                            id,
                            "not_found",
                            format!("target not found: {}", params.name),
                        ),
                    },
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "set" => match serde_json::from_value::<TargetSetParams>(params) {
            Ok(params) => set_target(runtime, id, params).await,
            Err(error) => invalid_params(id, error),
        },
        "destroy" => match serde_json::from_value::<NameParam>(params) {
            Ok(params) => match runtime.remove_target(&params.name).await {
                Ok(()) => Response::success(id, json!({})),
                Err(error) => map_runtime_err(id, error),
            },
            Err(error) => invalid_params(id, error),
        },
        "show" => match serde_json::from_value::<NameParam>(params) {
            Ok(params) => {
                if let Some(target) = runtime.targets.get(&params.name) {
                    Response::success(id, target_json(&params.name, target))
                } else {
                    fail(
                        id,
                        "not_found",
                        format!("target not found: {}", params.name),
                    )
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "set_initiator_credential" => {
            match serde_json::from_value::<InitiatorCredentialParams>(params) {
                Ok(params) => set_initiator_credential(runtime, id, params),
                Err(error) => invalid_params(id, error),
            }
        }
        "clear_initiator_credential" => match serde_json::from_value::<InitiatorParam>(params) {
            Ok(params) => clear_initiator_credential(runtime, id, &params),
            Err(error) => invalid_params(id, error),
        },
        "set_target_credential" => match serde_json::from_value::<TargetCredentialParams>(params) {
            Ok(params) => set_target_credential(runtime, id, params),
            Err(error) => invalid_params(id, error),
        },
        "clear_target_credential" => match serde_json::from_value::<NameParam>(params) {
            Ok(params) => clear_target_credential(runtime, id, &params.name),
            Err(error) => invalid_params(id, error),
        },
        "list" => {
            let mut targets: Vec<_> = runtime
                .targets
                .keys()
                .map(|name| json!({ "name": name }))
                .collect();
            targets.sort_by(|left, right| left["name"].as_str().cmp(&right["name"].as_str()));
            Response::success(id, json!({ "targets": targets }))
        }
        other => unsupported_op(id, "target", other),
    }
}

/// `target set`: each field given replaces the stored one, and the reply
/// echoes every setting `set` may change.
async fn set_target(runtime: &mut ControlState, id: &str, params: TargetSetParams) -> Response {
    if params.max_burst_length.is_some() {
        return fail(
            id,
            "invalid_params",
            "max_burst_length is set only by target add",
        );
    }
    let initiator_acl = match params.initiator_acl.map(parse_initiator_acl).transpose() {
        Ok(acl) => acl,
        Err(message) => return fail(id, "invalid_params", message),
    };
    let max_io_workers = match params
        .max_io_workers
        .map(max_io_workers_setting)
        .transpose()
    {
        Ok(bounded) => bounded,
        Err(message) => return fail(id, "invalid_params", message),
    };
    let portal_groups = match params.portal_groups.map(parse_portal_groups).transpose() {
        Ok(groups) => groups,
        Err(message) => return fail(id, "invalid_params", message),
    };
    if initiator_acl.is_none()
        && params.immediate_data.is_none()
        && max_io_workers.is_none()
        && portal_groups.is_none()
    {
        return fail(
            id,
            "invalid_params",
            "target set requires at least one field",
        );
    }
    if let Some(groups) = portal_groups
        && runtime.targets.contains_key(&params.name)
    {
        log::info!(
            "target {}: portal_groups set to {}",
            params.name,
            portal_groups_json(&groups)
        );
        // Live Sessions stay: the groups gate logins only (ADR-0138).
        if let Err(error) = runtime.set_portal_groups(&params.name, groups).await {
            return map_runtime_err(id, error);
        }
    }
    let Some(target) = runtime.targets.get_mut(&params.name) else {
        return fail(
            id,
            "not_found",
            format!("target not found: {}", params.name),
        );
    };
    if let Some(acl) = initiator_acl {
        log::info!(
            "target {}: initiator_acl set to {}",
            params.name,
            initiator_acl_json(&acl)
        );
        // Live Sessions stay: the ACL gates logins only (ADR-0006).
        for dropped in target.set_initiator_acl(acl) {
            log::info!(
                "target {}: initiator credential of {dropped} cleared with its ACL entry",
                params.name
            );
        }
    }
    if let Some(immediate_data) = params.immediate_data {
        log::info!(
            "target {}: immediate_data set to {immediate_data}",
            params.name
        );
        target.set_immediate_data(immediate_data);
    }
    if let Some(bounded) = max_io_workers {
        if let Err(error) = target.set_max_io_workers(bounded).await {
            return fail(id, "invalid_params", error.to_string());
        }
        log::info!("target {}: max_io_workers set to {bounded}", params.name);
    }
    Response::success(id, target_json(&params.name, target))
}

/// A credential from a control request: `chap_name`, or `default_name`, and
/// `chap_secret`. An error never quotes the secret.
fn credential(
    chap_name: Option<String>,
    default_name: &str,
    chap_secret: String,
) -> Result<ChapCredential, String> {
    let secret = ChapSecret::new(chap_secret)?;
    ChapCredential::new(chap_name.unwrap_or_else(|| default_name.to_owned()), secret)
}

/// `set_initiator_credential`: the InitiatorName must be in the Target's
/// Initiator ACL, and no Target credential in the daemon may hold the secret
/// (ADR-0130). Setting the credential it already has changes nothing and logs
/// nothing.
fn set_initiator_credential(
    runtime: &mut ControlState,
    id: &str,
    params: InitiatorCredentialParams,
) -> Response {
    let credential = match credential(params.chap_name, &params.initiator_name, params.chap_secret)
    {
        Ok(credential) => credential,
        Err(message) => return fail(id, "invalid_params", message),
    };
    let Some(target) = runtime.targets.get(&params.name) else {
        return target_not_found(id, &params.name);
    };
    if let Err(message) = target
        .initiator_acl()
        .admits_credential(&params.initiator_name)
    {
        return fail(id, "invalid_params", message);
    }
    let sets = runtime.chap_sets();
    if let Err(message) = check_distinct(sets, ChapDirection::Initiator, credential.secret()) {
        return fail(id, "invalid_params", message);
    }
    let Some(target) = runtime.targets.get_mut(&params.name) else {
        return target_not_found(id, &params.name);
    };
    let chap_name = credential.name().to_owned();
    let changed = target
        .credentials_mut()
        .1
        .set_initiator(&params.initiator_name, credential);
    if changed {
        log::info!(
            "target {}: initiator credential of {} set, CHAP name {chap_name:?}",
            params.name,
            params.initiator_name
        );
    }
    credential_reply(id, &params.name, target, changed)
}

fn clear_initiator_credential(
    runtime: &mut ControlState,
    id: &str,
    params: &InitiatorParam,
) -> Response {
    let Some(target) = runtime.targets.get_mut(&params.name) else {
        return target_not_found(id, &params.name);
    };
    let changed = target
        .credentials_mut()
        .1
        .clear_initiator(&params.initiator_name);
    if changed {
        log::info!(
            "target {}: initiator credential of {} cleared",
            params.name,
            params.initiator_name
        );
    }
    credential_reply(id, &params.name, target, changed)
}

/// `set_target_credential`: no Initiator credential in the daemon may hold
/// the secret (ADR-0130).
fn set_target_credential(
    runtime: &mut ControlState,
    id: &str,
    params: TargetCredentialParams,
) -> Response {
    let credential = match credential(params.chap_name, &params.name, params.chap_secret) {
        Ok(credential) => credential,
        Err(message) => return fail(id, "invalid_params", message),
    };
    if !runtime.targets.contains_key(&params.name) {
        return target_not_found(id, &params.name);
    }
    let sets = runtime.chap_sets();
    if let Err(message) = check_distinct(sets, ChapDirection::Target, credential.secret()) {
        return fail(id, "invalid_params", message);
    }
    let Some(target) = runtime.targets.get_mut(&params.name) else {
        return target_not_found(id, &params.name);
    };
    let chap_name = credential.name().to_owned();
    let changed = target.credentials_mut().1.set_target(credential);
    if changed {
        log::info!(
            "target {}: target credential set, CHAP name {chap_name:?}",
            params.name
        );
    }
    credential_reply(id, &params.name, target, changed)
}

fn clear_target_credential(runtime: &mut ControlState, id: &str, name: &str) -> Response {
    let Some(target) = runtime.targets.get_mut(name) else {
        return target_not_found(id, name);
    };
    let changed = target.credentials_mut().1.clear_target();
    if changed {
        log::info!("target {name}: target credential cleared");
    }
    credential_reply(id, name, target, changed)
}

/// The `discovery` layer: the Discovery credentials and the Discovery Target
/// credential (ADR-0130). They live on Main and apply to later Discovery
/// logins.
fn dispatch_discovery(
    runtime: &mut ControlState,
    id: &str,
    op: &str,
    params: serde_json::Value,
) -> Response {
    match op {
        "show" => {
            let _ = params;
            discovery_reply(id, &runtime.discovery_credentials, None)
        }
        "set_initiator_credential" => {
            match serde_json::from_value::<DiscoveryInitiatorCredentialParams>(params) {
                Ok(params) => set_discovery_initiator_credential(runtime, id, params),
                Err(error) => invalid_params(id, error),
            }
        }
        "clear_initiator_credential" => {
            match serde_json::from_value::<DiscoveryInitiatorParam>(params) {
                Ok(params) => {
                    let changed = runtime
                        .discovery_credentials
                        .clear_initiator(&params.initiator_name);
                    if changed {
                        log::info!(
                            "discovery: initiator credential of {} cleared",
                            params.initiator_name
                        );
                    }
                    discovery_reply(id, &runtime.discovery_credentials, Some(changed))
                }
                Err(error) => invalid_params(id, error),
            }
        }
        "set_target_credential" => {
            match serde_json::from_value::<DiscoveryTargetCredentialParams>(params) {
                Ok(params) => set_discovery_target_credential(runtime, id, params),
                Err(error) => invalid_params(id, error),
            }
        }
        "clear_target_credential" => {
            let _ = params;
            let changed = runtime.discovery_credentials.clear_target();
            if changed {
                log::info!("discovery: target credential cleared");
            }
            discovery_reply(id, &runtime.discovery_credentials, Some(changed))
        }
        other => unsupported_op(id, "discovery", other),
    }
}

/// `discovery set_initiator_credential`: the InitiatorName must be an iSCSI
/// name by the rule of an Initiator ACL entry (ADR-0006), and no Target
/// credential in the daemon may hold the secret (ADR-0130). Setting the
/// credential it already has changes nothing and logs nothing.
fn set_discovery_initiator_credential(
    runtime: &mut ControlState,
    id: &str,
    params: DiscoveryInitiatorCredentialParams,
) -> Response {
    if let Err(reason) = check_iscsi_name(&params.initiator_name) {
        return fail(
            id,
            "invalid_params",
            format!("initiator name {:?} {reason}", params.initiator_name),
        );
    }
    let credential = match credential(params.chap_name, &params.initiator_name, params.chap_secret)
    {
        Ok(credential) => credential,
        Err(message) => return fail(id, "invalid_params", message),
    };
    let sets = runtime.chap_sets();
    if let Err(message) = check_distinct(sets, ChapDirection::Initiator, credential.secret()) {
        return fail(id, "invalid_params", message);
    }
    let chap_name = credential.name().to_owned();
    let credentials = &mut runtime.discovery_credentials;
    let changed = credentials.set_initiator(&params.initiator_name, credential);
    if changed {
        log::info!(
            "discovery: initiator credential of {} set, CHAP name {chap_name:?}",
            params.initiator_name
        );
    }
    discovery_reply(id, credentials, Some(changed))
}

/// `discovery set_target_credential`: no Initiator credential in the daemon
/// may hold the secret (ADR-0130).
fn set_discovery_target_credential(
    runtime: &mut ControlState,
    id: &str,
    params: DiscoveryTargetCredentialParams,
) -> Response {
    let credential = match ChapSecret::new(params.chap_secret)
        .and_then(|secret| ChapCredential::new(params.chap_name, secret))
    {
        Ok(credential) => credential,
        Err(message) => return fail(id, "invalid_params", message),
    };
    let sets = runtime.chap_sets();
    if let Err(message) = check_distinct(sets, ChapDirection::Target, credential.secret()) {
        return fail(id, "invalid_params", message);
    }
    let chap_name = credential.name().to_owned();
    let credentials = &mut runtime.discovery_credentials;
    let changed = credentials.set_target(credential);
    if changed {
        log::info!("discovery: target credential set, CHAP name {chap_name:?}");
    }
    discovery_reply(id, credentials, Some(changed))
}

/// What `discovery show` answers, and every other `discovery` operation with
/// whether it `changed` anything.
fn discovery_reply(id: &str, credentials: &ChapCredentials, changed: Option<bool>) -> Response {
    let mut reply = json!({
        "initiator_credentials": initiator_credentials_json(credentials),
        "target_credential": target_credential_json(credentials),
    });
    if let Some(changed) = changed {
        reply["changed"] = changed.into();
    }
    Response::success(id, reply)
}

fn target_not_found(id: &str, name: &str) -> Response {
    fail(id, "not_found", format!("target not found: {name}"))
}

/// What a credential operation answers: the Target as `target show` reports
/// it, and whether the operation changed it.
fn credential_reply(id: &str, name: &str, target: &Target, changed: bool) -> Response {
    let mut reply = target_json(name, target);
    reply["changed"] = changed.into();
    Response::success(id, reply)
}

/// Each InitiatorName with a credential, and its CHAP name. A secret is
/// never shown.
fn initiator_credentials_json(credentials: &ChapCredentials) -> serde_json::Value {
    let credentials: serde_json::Map<String, serde_json::Value> = credentials
        .initiators()
        .map(|(initiator, credential)| {
            (
                initiator.to_owned(),
                json!({ "chap_name": credential.name() }),
            )
        })
        .collect();
    serde_json::Value::Object(credentials)
}

/// The Target credential's CHAP name, or `null`. Its secret is never shown.
fn target_credential_json(credentials: &ChapCredentials) -> serde_json::Value {
    credentials.target().map_or(
        serde_json::Value::Null,
        |credential| json!({ "chap_name": credential.name() }),
    )
}

/// An Initiator ACL from the control JSON: `"any"`, or an array of iSCSI
/// names, which may be empty (ADR-0006).
fn parse_initiator_acl(value: serde_json::Value) -> Result<InitiatorAcl, String> {
    match value {
        serde_json::Value::String(text) if text == "any" => Ok(InitiatorAcl::Any),
        serde_json::Value::Array(entries) => {
            let names = entries
                .into_iter()
                .map(|entry| match entry {
                    serde_json::Value::String(name) => Ok(name),
                    other => Err(format!("initiator_acl: entry {other} is not a string")),
                })
                .collect::<Result<Vec<_>, _>>()?;
            InitiatorAcl::from_names(names).map_err(|message| format!("initiator_acl: {message}"))
        }
        other => Err(format!(
            "initiator_acl must be \"any\" or a list of names, not {other}"
        )),
    }
}

/// `"any"`, or the names sorted.
fn initiator_acl_json(acl: &InitiatorAcl) -> serde_json::Value {
    match acl {
        InitiatorAcl::Any => json!("any"),
        InitiatorAcl::Names(names) => json!(names),
    }
}

/// Portal Groups from the control JSON: `"all"`, or a list of groups, each a
/// `tag` and its `portals`, which may be empty (ADR-0138).
fn parse_portal_groups(value: serde_json::Value) -> Result<PortalGroups, String> {
    match value {
        serde_json::Value::String(text) if text == "all" => Ok(PortalGroups::All),
        value @ serde_json::Value::Array(_) => {
            let groups = serde_json::from_value::<Vec<PortalGroupParams>>(value)
                .map_err(|error| format!("portal_groups: {error}"))?;
            let groups = groups
                .into_iter()
                .map(|group| PortalGroup {
                    tag: group.tag,
                    portals: group
                        .portals
                        .into_iter()
                        .map(|portal| {
                            PortalKey::new(
                                portal.address,
                                portal.port.unwrap_or(DEFAULT_PORTAL_PORT),
                            )
                        })
                        .collect(),
                })
                .collect();
            PortalGroups::named(groups).map_err(|message| format!("portal_groups: {message}"))
        }
        other => Err(format!(
            "portal_groups must be \"all\" or a list of groups, not {other}"
        )),
    }
}

/// `"all"`, or each group by tag with its portals sorted.
fn portal_groups_json(groups: &PortalGroups) -> serde_json::Value {
    match groups {
        PortalGroups::All => json!("all"),
        PortalGroups::Named(groups) => groups
            .iter()
            .map(|group| {
                json!({
                    "tag": group.tag,
                    "portals": group
                        .portals
                        .iter()
                        .map(|portal| json!({
                            "address": portal.address.to_string(),
                            "port": portal.port,
                        }))
                        .collect::<Vec<_>>(),
                })
            })
            .collect(),
    }
}

/// What `target add` and `target set` answer and `target show` reports.
fn target_json(name: &str, target: &Target) -> serde_json::Value {
    json!({
        "name": name,
        "max_burst_length": target.max_burst_length(),
        "initiator_acl": initiator_acl_json(target.initiator_acl()),
        "initiator_credentials": initiator_credentials_json(target.credentials()),
        "target_credential": target_credential_json(target.credentials()),
        "immediate_data": target.immediate_data(),
        "max_io_workers": target.max_io_workers().get(),
        "portal_groups": portal_groups_json(target.portal_groups()),
    })
}

/// The snake_case name of a type of SPC-3 table 107.
fn reservation_type_name(kind: ReservationType) -> &'static str {
    match kind {
        ReservationType::WriteExclusive => "write_exclusive",
        ReservationType::ExclusiveAccess => "exclusive_access",
        ReservationType::WriteExclusiveRegistrantsOnly => "write_exclusive_registrants_only",
        ReservationType::ExclusiveAccessRegistrantsOnly => "exclusive_access_registrants_only",
        ReservationType::WriteExclusiveAllRegistrants => "write_exclusive_all_registrants",
        ReservationType::ExclusiveAccessAllRegistrants => "exclusive_access_all_registrants",
    }
}

/// Each Registration of a LUN, in the order they were made, with the
/// Initiator port and the TPGT of the Target port of its I_T nexus. A
/// Reservation key is a raw integer, which riscsi-cmd formats for its output
/// (ADR-0117).
fn registrations_json(status: &PersistentReservationStatus) -> serde_json::Value {
    status
        .registrations
        .iter()
        .map(|registration| {
            json!({
                "initiator_port": registration.port.to_string(),
                "tpgt": registration.tpgt,
                "reservation_key": registration.key,
                "holder": registration.holder,
            })
        })
        .collect()
}

/// What `lun add` answers and `lun show` reports: one LUN of a Target, read
/// from the Target thread's status.
async fn show_lun(runtime: &mut ControlState, id: &str, target: &str, number: u64) -> Response {
    match shown_lun(runtime, id, target, number).await {
        Ok(shown) => Response::success(id, shown),
        Err(response) => response,
    }
}

/// The `lun show` record of `number`, or the failure to reply with.
async fn shown_lun(
    runtime: &mut ControlState,
    id: &str,
    target: &str,
    number: u64,
) -> Result<serde_json::Value, Response> {
    let status = match runtime.target_status(target).await {
        Ok(status) => status,
        Err(error) => return Err(map_runtime_err(id, error)),
    };
    let Some(lun) = status.luns.iter().find(|lun| lun.number == number) else {
        return Err(fail(
            id,
            "not_found",
            format!("LUN {number} not found on target {target}"),
        ));
    };
    if lun.administrative {
        return Ok(json!({
            "target_name": target,
            "number": 0,
            "kind": "administrative",
        }));
    }
    Ok(json!({
            "target_name": target,
            "number": number,
            "kind": "data",
            "block_device_name": lun.block_device,
            "removable": lun.removable,
            "medium": lun.medium.as_str(),
            "prgeneration": lun.persistent_reservation.generation,
            "persistent_reservation": lun
                .persistent_reservation
                .reservation
                .map(reservation_type_name),
        "registrations": registrations_json(&lun.persistent_reservation),
    }))
}

async fn dispatch_lun(
    runtime: &mut ControlState,
    id: &str,
    op: &str,
    params: serde_json::Value,
) -> Response {
    match op {
        "add" => match serde_json::from_value::<LunAddParams>(params) {
            Ok(params) => {
                let number = LunNumber::new(params.number);
                let block_device = match params.block_device_name {
                    Some(name) => match BlockDeviceName::new(name) {
                        Ok(name) => Some(name),
                        Err(error) => return map_blockdev_err(id, error),
                    },
                    None => None,
                };
                let removable = params.removable.unwrap_or(false);
                match runtime
                    .add_lun(&params.target_name, number, block_device, removable)
                    .await
                {
                    Ok(()) => show_lun(runtime, id, &params.target_name, params.number).await,
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "destroy" => match serde_json::from_value::<LunRefParams>(params) {
            Ok(params) => {
                let Some(number) = params.number else {
                    return fail(id, "invalid_params", "lun destroy requires number");
                };
                match runtime
                    .remove_lun(&params.target_name, LunNumber::new(number))
                    .await
                {
                    Ok(()) => Response::success(id, json!({})),
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "insert_medium" => match serde_json::from_value::<LunInsertMediumParams>(params) {
            Ok(params) => {
                let name = match BlockDeviceName::new(params.block_device_name) {
                    Ok(name) => name,
                    Err(error) => return map_blockdev_err(id, error),
                };
                match runtime
                    .insert_medium(&params.target_name, LunNumber::new(params.number), name)
                    .await
                {
                    Ok(()) => Response::success(id, json!({})),
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "remove_medium" => match serde_json::from_value::<LunRefParams>(params) {
            Ok(params) => {
                let Some(number) = params.number else {
                    return fail(id, "invalid_params", "lun remove_medium requires number");
                };
                match runtime
                    .remove_medium(&params.target_name, LunNumber::new(number))
                    .await
                {
                    Ok(()) => Response::success(id, json!({})),
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "show" => match serde_json::from_value::<LunRefParams>(params) {
            Ok(params) => {
                let Some(number) = params.number else {
                    return fail(id, "invalid_params", "lun show requires number");
                };
                show_lun(runtime, id, &params.target_name, number).await
            }
            Err(error) => invalid_params(id, error),
        },
        "list" => match serde_json::from_value::<LunRefParams>(params) {
            Ok(params) => {
                let status = match runtime.target_status(&params.target_name).await {
                    Ok(status) => status,
                    Err(error) => return map_runtime_err(id, error),
                };
                let mut luns = Vec::new();
                for lun in status.luns {
                    if lun.administrative {
                        luns.push(json!({
                            "number": 0,
                            "kind": "administrative",
                        }));
                    } else {
                        luns.push(json!({
                            "number": lun.number,
                            "kind": "data",
                            "block_device_name": lun.block_device,
                            "removable": lun.removable,
                            "medium": lun.medium.as_str(),
                        }));
                    }
                }
                Response::success(
                    id,
                    json!({ "target_name": params.target_name, "luns": luns }),
                )
            }
            Err(error) => invalid_params(id, error),
        },
        other => unsupported_op(id, "lun", other),
    }
}

async fn dispatch_portal(
    runtime: &mut ControlState,
    id: &str,
    op: &str,
    params: serde_json::Value,
) -> Response {
    match op {
        "add" => match serde_json::from_value::<PortalAddParams>(params) {
            Ok(params) => {
                let port = params.port.unwrap_or(DEFAULT_PORTAL_PORT);
                let interface = params.interface_name;
                let settings = match params.settings.applied_to(PortalSettings::default()) {
                    Ok(settings) => settings,
                    Err(message) => return fail(id, "invalid_params", message),
                };
                match runtime
                    .add_portal(params.address, port, interface.clone(), settings)
                    .await
                {
                    Ok(bound_port) => {
                        runtime.publish_portals().await;
                        Response::success(
                            id,
                            portal_json(
                                &NetworkPortal {
                                    key: PortalKey::new(params.address, bound_port),
                                    interface,
                                },
                                &settings,
                            ),
                        )
                    }
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "destroy" => match serde_json::from_value::<PortalParams>(params) {
            Ok(params) => {
                let port = params.port.unwrap_or(DEFAULT_PORTAL_PORT);
                match runtime.remove_portal(params.address, port) {
                    Ok(()) => {
                        runtime.publish_portals().await;
                        Response::success(id, json!({}))
                    }
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "show" => match serde_json::from_value::<PortalParams>(params) {
            Ok(params) => {
                let port = params.port.unwrap_or(DEFAULT_PORTAL_PORT);
                let key = PortalKey::new(params.address, port);
                match runtime.portal(&key).zip(runtime.portal_settings(&key)) {
                    Some((portal, settings)) => {
                        Response::success(id, portal_json(&portal, &settings))
                    }
                    None => fail(id, "not_found", format!("portal not found: {key}")),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "set" => match serde_json::from_value::<PortalSetParams>(params) {
            Ok(params) => {
                if params.settings.is_empty() {
                    return fail(
                        id,
                        "invalid_params",
                        "portal set requires at least one field",
                    );
                }
                let port = params.port.unwrap_or(DEFAULT_PORTAL_PORT);
                let key = PortalKey::new(params.address, port);
                match runtime.set_portal(&key, &params.settings) {
                    Ok(settings) => {
                        let PortalSettings { tcp, nop } = settings;
                        log::info!(
                            "portal {key}: settings set to keepalive idle {} s, interval {} s, \
                             count {}, user timeout {} s, NOP-In interval {} s, NOP-In response \
                             timeout {} s",
                            tcp.keepalive_idle,
                            tcp.keepalive_interval,
                            tcp.keepalive_count,
                            tcp.user_timeout,
                            nop.interval_secs(),
                            nop.response_timeout_secs()
                        );
                        match runtime.portal(&key) {
                            Some(portal) => Response::success(id, portal_json(&portal, &settings)),
                            None => fail(id, "not_found", format!("portal not found: {key}")),
                        }
                    }
                    Err(error) => map_runtime_err(id, error),
                }
            }
            Err(error) => invalid_params(id, error),
        },
        "list" => {
            let portals: Vec<_> = runtime
                .portal_list()
                .iter()
                .filter_map(|portal| {
                    let settings = runtime.portal_settings(&portal.key)?;
                    Some(portal_json(portal, &settings))
                })
                .collect();
            Response::success(id, json!({ "portals": portals }))
        }
        other => unsupported_op(id, "portal", other),
    }
}

fn portal_json(portal: &NetworkPortal, settings: &PortalSettings) -> serde_json::Value {
    let PortalSettings { tcp, nop } = settings;
    json!({
        "address": portal.key.address.to_string(),
        "port": portal.key.port,
        "interface_name": portal.interface.as_ref().map(InterfaceName::as_str),
        "tcp_keepalive_idle": tcp.keepalive_idle,
        "tcp_keepalive_interval": tcp.keepalive_interval,
        "tcp_keepalive_count": tcp.keepalive_count,
        "tcp_user_timeout": tcp.user_timeout,
        "nop_idle_interval": nop.interval_secs(),
        "nop_response_timeout": nop.response_timeout_secs(),
    })
}

fn map_blockdev_err(id: &str, error: riscsi_blockdev::Error) -> Response {
    fail(id, blockdev_code(&error), error.to_string())
}

fn map_runtime_err(id: &str, error: RuntimeError) -> Response {
    fail(id, runtime_code(&error), error.to_string())
}

fn blockdev_code(error: &riscsi_blockdev::Error) -> &'static str {
    match error {
        riscsi_blockdev::Error::NotFound(_) => "not_found",
        riscsi_blockdev::Error::InvalidPath(_)
        | riscsi_blockdev::Error::InvalidName(_)
        | riscsi_blockdev::Error::InvalidOption(_)
        | riscsi_blockdev::Error::InvalidIo(_) => "invalid_params",
        riscsi_blockdev::Error::Qcow2(error) => qcow2_code(error),
        riscsi_blockdev::Error::Io(_)
        | riscsi_blockdev::Error::OutOfRange(_)
        | riscsi_blockdev::Error::TooLong { .. } => "failed",
        riscsi_blockdev::Error::PoolExhausted | riscsi_blockdev::Error::Busy(_) => "busy",
    }
}

/// A QCOW2 open fails as a Raw File open does: a missing file is
/// `not_found`, and a file that cannot serve as the image is
/// `invalid_params`.
fn qcow2_code(error: &riscsi_qcow2::Error) -> &'static str {
    match error {
        riscsi_qcow2::Error::NotFound(_) => "not_found",
        riscsi_qcow2::Error::InvalidPath(_) | riscsi_qcow2::Error::InvalidImage(_) => {
            "invalid_params"
        }
        riscsi_qcow2::Error::InvalidRequest(_)
        | riscsi_qcow2::Error::NoFreeCluster
        | riscsi_qcow2::Error::Io(_) => "failed",
    }
}

fn runtime_code(error: &RuntimeError) -> &'static str {
    match error {
        RuntimeError::InvalidRequest(_)
        | RuntimeError::Qcow2AlreadyBound(_)
        | RuntimeError::NotAnExport { .. } => "invalid_params",
        RuntimeError::TargetExists(_)
        | RuntimeError::LunExists { .. }
        | RuntimeError::PortalExists(_) => "already_exists",
        RuntimeError::TargetNotFound(_)
        | RuntimeError::LunNotFound { .. }
        | RuntimeError::BlockDeviceNotFound(_)
        | RuntimeError::BlockDeviceNotOpened(_)
        | RuntimeError::PortalNotFound(_) => "not_found",
        RuntimeError::TargetHasBindings(_)
        | RuntimeError::BlockDeviceInUse(_)
        | RuntimeError::BlockDeviceShared(_)
        | RuntimeError::NoFreeLun(_)
        | RuntimeError::FileInUse { .. }
        | RuntimeError::CapacityRescanBusy { .. } => "busy",
        RuntimeError::BlockDeviceLost(_)
        | RuntimeError::ExportFlushFailed { .. }
        | RuntimeError::ExportLeftOpen { .. }
        | RuntimeError::NameUnavailable(_) => "failed",
        RuntimeError::Target { error, .. } => match error {
            TargetError::LunInUse { .. } => "busy",
            TargetError::UnboundWithError(_) => "failed",
            _ => "invalid_params",
        },
        RuntimeError::PortalIo { .. } => "failed",
        RuntimeError::BlockDevice(error) => blockdev_code(error),
    }
}

fn fail(id: impl Into<String>, code: &str, message: impl Into<String>) -> Response {
    Response::failure(
        id,
        ControlError {
            code: code.into(),
            message: message.into(),
        },
    )
}

fn invalid_params(id: &str, error: serde_json::Error) -> Response {
    fail(id, "invalid_params", error.to_string())
}

/// `session list`: the live Normal Sessions of a Target (ADR-0141).
async fn dispatch_session(
    runtime: &mut ControlState,
    id: &str,
    op: &str,
    params: serde_json::Value,
) -> Response {
    match op {
        "list" => match serde_json::from_value::<TargetParam>(params) {
            Ok(params) => match runtime.target_sessions(&params.target_name).await {
                Ok(sessions) => Response::success(
                    id,
                    json!({
                        "target_name": params.target_name,
                        "sessions": sessions.iter().map(session_json).collect::<Vec<_>>(),
                    }),
                ),
                Err(error) => map_runtime_err(id, error),
            },
            Err(error) => invalid_params(id, error),
        },
        other => unsupported_op(id, "session", other),
    }
}

/// One Session of `session list`. A field with no value is left out, since
/// a TOML document has no null.
fn session_json(session: &SessionStatus) -> serde_json::Value {
    let mut entry = json!({
        "tsih": session.tsih,
        "initiator_port": session.initiator_port.to_string(),
        "tpgt": session.tpgt,
        "ending": session.ending,
        "max_connections": session.max_connections,
        "max_burst_length": session.max_burst_length,
        "first_burst_length": session.first_burst_length,
        "immediate_data": session.immediate_data,
        "iscsi_protocol_level": session.iscsi_protocol_level,
        "exp_cmd_sn": session.window.exp_cmd_sn,
        "max_cmd_sn": session.window.max_cmd_sn,
        "commands_in_flight": session.commands_in_flight,
        "reinstating": session.reinstating,
        "logged_in_at": session.logged_in_at,
        "connections": session
            .connections
            .iter()
            .map(|connection| {
                let mut entry = json!({
                    "cid": connection.cid,
                    "header_digest": connection.header_digest.wire_name(),
                    "data_digest": connection.data_digest.wire_name(),
                    "max_recv_data_segment_length": connection.max_recv_data_segment_length,
                    "initiator_max_recv_data_segment_length":
                        connection.initiator_max_recv_data_segment_length,
                    "closing": connection.closing,
                    "stat_sn": connection.stat_sn,
                    "exp_stat_sn": connection.exp_stat_sn,
                    "commands": connection.commands,
                    "connected_at": connection.connected_at,
                });
                if let Some(peer) = connection.peer {
                    entry["peer"] = json!(peer.to_string());
                }
                if let Some(portal) = connection.portal {
                    entry["portal"] = json!(portal.to_string());
                }
                entry
            })
            .collect::<Vec<_>>(),
    });
    if let Some(chap_name) = &session.chap_name {
        entry["chap_name"] = json!(chap_name);
    }
    entry
}

fn unsupported_op(id: &str, layer: &str, op: &str) -> Response {
    fail(
        id,
        "unsupported_op",
        format!("unsupported op `{op}` for layer `{layer}`"),
    )
}

#[cfg(test)]
mod tests;
