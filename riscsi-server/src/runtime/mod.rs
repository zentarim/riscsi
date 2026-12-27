//! Main runtime for `riscsi-server`: the multiplex loop and Control state.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};

use anyhow::Result;
use riscsi_blockdev::{
    BlockDevice, BlockDeviceBackendKind, BlockDeviceName, HostBlockDevice, HostBlockDeviceConfig,
    Qcow2BlockDevice, Qcow2BlockDeviceConfig, RawFileBlockDevice, RawFileBlockDeviceConfig,
};
use riscsi_iscsi::{ChapCredentials, ChapScope, InitiatorAcl, LoginBool, check_iscsi_name};
use riscsi_scsi::{LunNumber, MAX_LUN_NUMBER, ScsiGlobalConfig};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::Mutex;
use tokio::sync::mpsc::unbounded_channel;
use tokio::task::JoinSet;

use crate::cli::DEFAULT_CONTROL_SOCKET;
use crate::control_listen;
use crate::discovery::{self, DiscoverySessions};
use crate::portal::settings::{PortalSettings, PortalSettingsPatch};
use crate::portal::{self, InterfaceName, LoginCompletion, LoginOrigin};
use crate::service_notify;
use crate::target::{
    IncomingConnection, MAX_BURST_LENGTH_SETTING, SessionStatus, Target, TargetCaps, TargetError,
    TargetStatus,
};
use crate::text_keys::ListedTarget;

mod error;
mod portal_groups;

pub use error::RuntimeError;
pub use portal_groups::{GroupPortal, PortalGroup, PortalGroups};

/// What to open as a Block Device, by backend.
pub enum BlockDeviceConfig {
    RawFile(RawFileBlockDeviceConfig),
    Qcow2(Qcow2BlockDeviceConfig),
    HostBlockDevice(HostBlockDeviceConfig),
}

/// Default iSCSI portal TCP port when omitted.
pub const DEFAULT_PORTAL_PORT: u16 = 3260;

/// Identity of a Network Portal: its IP address and listening TCP port
/// (ADR-0096).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortalKey {
    pub address: IpAddr,
    pub port: u16,
}

impl PortalKey {
    pub fn new(address: IpAddr, port: u16) -> Self {
        Self { address, port }
    }

    /// The socket address the Network Portal listens on.
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.address, self.port)
    }
}

impl std::fmt::Display for PortalKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.socket_addr().fmt(formatter)
    }
}

/// A Network Portal as replies and SendTargets give it: its key, and its
/// Portal interface when it names one (ADR-0129).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPortal {
    pub key: PortalKey,
    pub interface: Option<InterfaceName>,
}

/// A Running portal's listen socket, the Portal interface it is bound to,
/// and the settings it gives each connection it accepts (ADR-0147,
/// ADR-0148).
#[derive(Debug)]
pub struct RunningPortal {
    pub listener: TcpListener,
    pub interface: Option<InterfaceName>,
    pub settings: PortalSettings,
}

/// Backlog of a portal's listen socket, the value tokio's own bind uses.
const PORTAL_LISTEN_BACKLOG: u32 = 128;

/// Main-wake Close-all signal for the multiplex loop (ADR-0044).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseAll;

/// Shared Running-portal listen map mutated under Control turn; Main polls it (ADR-0044).
pub type RunningPortalMap = Arc<StdMutex<HashMap<PortalKey, RunningPortal>>>;

pub(crate) fn lock_running_portals(
    map: &RunningPortalMap,
) -> std::sync::MutexGuard<'_, HashMap<PortalKey, RunningPortal>> {
    map.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Shared Control-turn state: only a Mutex holder may mutate it (ADR-0044).
pub struct ControlState {
    pub scsi_config: ScsiGlobalConfig,
    /// Targets keyed by iSCSI Name (Main-owned handles; ADR-0038).
    pub targets: HashMap<String, Target>,
    /// Server-owned opened Block Devices (ADR-0034).
    pub block_devices: HashMap<BlockDeviceName, Arc<dyn BlockDevice>>,
    /// Main-side ADR-0034 binding refcounts (updated after successful LUN commands).
    pub device_binding_index: HashMap<BlockDeviceName, usize>,
    /// Running portals by key; Control turn installs/removes (ADR-0044).
    running_portals: RunningPortalMap,
    /// Server-wide Target capacities (copy-at-spawn from daemon config, ADR-0042).
    pub target_caps: TargetCaps,
    /// Server-wide Login timeout in seconds (snapshotted onto each Login task, ADR-0044).
    pub login_timeout: u64,
    /// The live Discovery Sessions (ADR-0047).
    discovery_sessions: DiscoverySessions,
    /// The Discovery credentials and the Discovery Target credential, read
    /// in the login snapshot of each Discovery login (ADR-0130).
    pub discovery_credentials: ChapCredentials,
}

impl ControlState {
    pub fn new() -> Self {
        Self::with_target_caps(TargetCaps::default())
    }

    /// Construct with explicit Target capacities (e.g. from `[daemon]` TOML).
    pub fn with_target_caps(target_caps: TargetCaps) -> Self {
        Self {
            scsi_config: ScsiGlobalConfig::default(),
            targets: HashMap::new(),
            block_devices: HashMap::new(),
            device_binding_index: HashMap::new(),
            running_portals: Arc::new(StdMutex::new(HashMap::new())),
            target_caps,
            login_timeout: portal::DEFAULT_LOGIN_TIMEOUT_SECS,
            discovery_sessions: DiscoverySessions::new(),
            discovery_credentials: ChapCredentials::default(),
        }
    }

    /// Every set of CHAP credentials in the daemon: each Target's and the
    /// Discovery set, which a secret is checked against (ADR-0130).
    pub fn chap_sets(&self) -> impl Iterator<Item = (ChapScope<'_>, &ChapCredentials)> {
        self.targets
            .iter()
            .map(|(name, target)| (ChapScope::Target(name), target.credentials()))
            .chain([(ChapScope::Discovery, &self.discovery_credentials)])
    }

    /// Handle for Main to poll Running portals without taking the ControlState mutex.
    pub fn running_portals(&self) -> RunningPortalMap {
        Arc::clone(&self.running_portals)
    }

    /// Handle to the table of live Discovery Sessions, which has its own lock.
    pub fn discovery_sessions(&self) -> DiscoverySessions {
        self.discovery_sessions.clone()
    }

    /// Spawn a Target thread with the default settings and insert the
    /// Main-side handle (ADR-0001 / ADR-0038).
    #[cfg(test)]
    pub fn add_target(&mut self, name: impl Into<String>) -> Result<(), RuntimeError> {
        let name = name.into();
        if self.targets.contains_key(&name) {
            return Err(RuntimeError::TargetExists(name));
        }
        self.insert_target(
            name,
            crate::target::DEFAULT_MAX_BURST_LENGTH,
            InitiatorAcl::Any,
            crate::target::DEFAULT_IMMEDIATE_DATA,
            NonZeroU32::new(crate::target::DEFAULT_MAX_IO_WORKERS)
                .expect("the default is not zero"),
        )
    }

    /// Spawn a Target thread with an explicit `max_burst_length` and
    /// `max_io_workers`, and insert the Main-side handle with
    /// `initiator_acl` and `immediate_data` (ADR-0001 / ADR-0038 / ADR-0006 /
    /// ADR-0103 / ADR-0104). `name` must be an iSCSI name (ADR-0127).
    pub fn add_target_with(
        &mut self,
        name: impl Into<String>,
        max_burst_length: u32,
        initiator_acl: InitiatorAcl,
        immediate_data: bool,
        max_io_workers: u32,
    ) -> Result<(), RuntimeError> {
        let name = name.into();
        if let Err(reason) = check_iscsi_name(&name) {
            return Err(RuntimeError::InvalidRequest(format!(
                "target name {name:?} {reason}"
            )));
        }
        if !MAX_BURST_LENGTH_SETTING.contains(&max_burst_length) {
            return Err(RuntimeError::InvalidRequest(format!(
                "max_burst_length must be between {} and {}",
                MAX_BURST_LENGTH_SETTING.start(),
                MAX_BURST_LENGTH_SETTING.end()
            )));
        }
        let max_io_workers = crate::target::max_io_workers_setting(max_io_workers)
            .map_err(RuntimeError::InvalidRequest)?;
        self.insert_target(
            name,
            max_burst_length,
            initiator_acl,
            immediate_data,
            max_io_workers,
        )
    }

    fn insert_target(
        &mut self,
        name: impl Into<String>,
        max_burst_length: u32,
        initiator_acl: InitiatorAcl,
        immediate_data: bool,
        max_io_workers: NonZeroU32,
    ) -> Result<(), RuntimeError> {
        let name = name.into();
        if self.targets.contains_key(&name) {
            return Err(RuntimeError::TargetExists(name));
        }
        let mut target = Target::spawn_configured(
            name.clone(),
            self.target_caps,
            self.scsi_config.inquiry.clone(),
            self.scsi_config.lun0_peripheral_type,
            max_burst_length,
            max_io_workers,
            PortalGroups::All.reach(&self.portal_list()).into(),
        );
        target.set_initiator_acl(initiator_acl);
        target.set_immediate_data(immediate_data);
        self.targets.insert(name, target);
        Ok(())
    }

    /// Drain and remove a Target only when it has no LUN device bindings.
    pub async fn remove_target(&mut self, name: &str) -> Result<(), RuntimeError> {
        let Some(target) = self.targets.get(name) else {
            return Err(RuntimeError::TargetNotFound(name.to_owned()));
        };
        let status = target
            .status()
            .await
            .map_err(target_failed("target status"))?;
        if status.luns.iter().any(|lun| lun.block_device.is_some()) {
            return Err(RuntimeError::TargetHasBindings(name.to_owned()));
        }
        let target = self.targets.remove(name).expect("checked above");
        target
            .close()
            .await
            .map_err(target_failed("target close"))?;
        Ok(())
    }

    /// True if the Main-side binding index shows any LUN holding `name`.
    pub fn device_is_bound(&self, name: &BlockDeviceName) -> bool {
        self.device_binding_index
            .get(name)
            .is_some_and(|count| *count > 0)
    }

    fn binding_index_add(&mut self, name: &BlockDeviceName) {
        *self.device_binding_index.entry(name.clone()).or_insert(0) += 1;
    }

    fn binding_index_remove(&mut self, name: &BlockDeviceName) {
        if let Some(count) = self.device_binding_index.get_mut(name) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.device_binding_index.remove(name);
            }
        }
    }

    /// Open (or replace idle) a Raw File Block Device under the server (ADR-0034).
    pub fn upsert_raw_file_block_device(
        &mut self,
        name: BlockDeviceName,
        config: RawFileBlockDeviceConfig,
    ) -> Result<Arc<dyn BlockDevice>, RuntimeError> {
        self.refuse_written_path(&name, &config.path, config.read_only)?;
        let device = Arc::new(RawFileBlockDevice::open(name.clone(), config)?);
        self.refuse_shared_layers(&name, device.as_ref())?;
        self.adopt_block_device(name, device)
    }

    /// Claim and open a Host Block Device (ADR-0098).
    pub fn upsert_host_block_device(
        &mut self,
        name: BlockDeviceName,
        config: HostBlockDeviceConfig,
    ) -> Result<Arc<dyn BlockDevice>, RuntimeError> {
        self.refuse_written_path(&name, &config.path, config.read_only)?;
        let device = Arc::new(HostBlockDevice::open(name.clone(), config)?);
        self.refuse_shared_layers(&name, device.as_ref())?;
        self.adopt_block_device(name, device)
    }

    /// Open (or replace idle) a QCOW2 Block Device. A dirty image is repaired
    /// before this returns, so no Target can see it unrepaired.
    pub fn upsert_qcow2_block_device(
        &mut self,
        name: BlockDeviceName,
        config: Qcow2BlockDeviceConfig,
    ) -> Result<Arc<dyn BlockDevice>, RuntimeError> {
        self.refuse_written_path(&name, &config.path, config.read_only)?;
        let device = Arc::new(Qcow2BlockDevice::open(name.clone(), config)?);
        self.refuse_shared_layers(&name, device.as_ref())?;
        self.adopt_block_device(name, device)
    }

    /// Open `config` as the Block Device `name`, by its backend.
    pub fn open_block_device(
        &mut self,
        name: BlockDeviceName,
        config: BlockDeviceConfig,
    ) -> Result<Arc<dyn BlockDevice>, RuntimeError> {
        match config {
            BlockDeviceConfig::RawFile(config) => self.upsert_raw_file_block_device(name, config),
            BlockDeviceConfig::Qcow2(config) => self.upsert_qcow2_block_device(name, config),
            BlockDeviceConfig::HostBlockDevice(config) => {
                self.upsert_host_block_device(name, config)
            }
        }
    }

    /// `export add` (ADR-0149): open `config` under a random name and bind it
    /// to the lowest free data LUN of `target_name`, as a fixed LUN. A Target
    /// with no free LUN number opens nothing, and a failed bind closes the
    /// Block Device again.
    pub async fn add_export(
        &mut self,
        target_name: &str,
        config: BlockDeviceConfig,
    ) -> Result<(Arc<dyn BlockDevice>, LunNumber), RuntimeError> {
        let number = self.free_lun_number(target_name).await?;
        let name = self.fresh_block_device_name()?;
        let device = self.open_block_device(name.clone(), config)?;
        match self
            .add_lun(target_name, number, Some(name.clone()), false)
            .await
        {
            Ok(()) => Ok((device, number)),
            Err(error) => {
                // A reference held here would keep the Block Device open.
                drop(device);
                if let Err(close) = self.remove_block_device(&name) {
                    log::error!(
                        "export add on target {target_name}: block device {} stays open \
                         after its LUN failed: {close}",
                        name.as_str()
                    );
                }
                Err(error)
            }
        }
    }

    /// The lowest data LUN number that names no LUN on `target_name`.
    async fn free_lun_number(&self, target_name: &str) -> Result<LunNumber, RuntimeError> {
        let status = self.target_status(target_name).await?;
        (1..=MAX_LUN_NUMBER)
            .find(|number| status.luns.iter().all(|lun| lun.number != *number))
            .map(LunNumber::new)
            .ok_or_else(|| RuntimeError::NoFreeLun(target_name.to_owned()))
    }

    /// A random UUID that names no Block Device yet.
    fn fresh_block_device_name(&self) -> Result<BlockDeviceName, RuntimeError> {
        loop {
            let text = crate::random::uuid_v4().map_err(RuntimeError::NameUnavailable)?;
            let name = BlockDeviceName::new(text)?;
            if !self.block_devices.contains_key(&name) {
                return Ok(name);
            }
        }
    }

    /// `export destroy` (ADR-0149): remove the fixed data LUN `number` of
    /// `target_name` and close the Block Device that only it binds. Anything
    /// else, or a LUN an initiator still uses, is refused with nothing
    /// changed.
    pub async fn remove_export(
        &mut self,
        target_name: &str,
        number: LunNumber,
    ) -> Result<(), RuntimeError> {
        let not_an_export = |reason| RuntimeError::NotAnExport {
            target: target_name.to_owned(),
            lun: number.get(),
            reason,
        };
        if number.is_administrative() {
            return Err(not_an_export("it is the administrative LUN"));
        }
        let status = self.target_status(target_name).await?;
        let entry = status
            .luns
            .iter()
            .find(|lun| lun.number == number.get())
            .ok_or_else(|| RuntimeError::LunNotFound {
                target: target_name.to_owned(),
                lun: number.get(),
            })?;
        if entry.removable {
            return Err(not_an_export("it is removable"));
        }
        let name = entry
            .block_device
            .as_ref()
            .and_then(|name| BlockDeviceName::new(name).ok())
            .ok_or_else(|| not_an_export("it binds no Block Device"))?;
        if self.device_binding_index.get(&name).copied().unwrap_or(0) > 1 {
            return Err(RuntimeError::BlockDeviceShared(name.as_str().into()));
        }
        let target = self
            .targets
            .get(target_name)
            .ok_or_else(|| RuntimeError::TargetNotFound(target_name.to_owned()))?;
        let flush_failure = match target.close_idle_lun(number).await {
            Ok(()) => None,
            Err(TargetError::UnboundWithError(reason)) => Some(reason),
            Err(error) => {
                return Err(RuntimeError::Target {
                    action: "export destroy",
                    error,
                });
            }
        };
        self.binding_index_remove(&name);
        if let Err(error) = self.remove_block_device(&name) {
            return Err(RuntimeError::ExportLeftOpen {
                target: target_name.to_owned(),
                lun: number.get(),
                block_device: name.as_str().into(),
                reason: error.to_string(),
            });
        }
        if let Some(reason) = flush_failure {
            return Err(RuntimeError::ExportFlushFailed {
                target: target_name.to_owned(),
                lun: number.get(),
                block_device: name.as_str().into(),
                reason,
            });
        }
        Ok(())
    }

    /// Refuse a path whose file another Block Device has open, before the open
    /// can write it: a Raw File and an Overlay are written unless the Block
    /// Device is read-only, and a dirty writable Overlay is repaired during the
    /// open (ADR-0034).
    fn refuse_written_path(
        &self,
        name: &BlockDeviceName,
        path: &Path,
        read_only: bool,
    ) -> Result<(), RuntimeError> {
        // A path that cannot be read is left to the open, which reports it.
        let Ok(metadata) = std::fs::metadata(path) else {
            return Ok(());
        };
        self.refuse_shared_files(name, path, &[FileIdentity::of(&metadata)], read_only)
    }

    /// Refuse an opened device that shares a file with another Block Device,
    /// found from the open descriptors, so links and Backing files count.
    fn refuse_shared_layers(
        &self,
        name: &BlockDeviceName,
        device: &dyn BlockDevice,
    ) -> Result<(), RuntimeError> {
        let layers = layer_identities(device)?;
        self.refuse_shared_files(name, device.path(), &layers, device.read_only())
    }

    /// Refuse `files`, in Layer order, when one is a file that another Block
    /// Device has open and either side writes it. Layer 0, a Raw File or an
    /// Overlay, is the only one written, and only when its Block Device is not
    /// `read_only`, so a Backing file, or a file only read-only Block Devices
    /// hold, may be shared. A host block device is never shared, read-only or
    /// not, because its claim is exclusive (ADR-0098). A device of the same name is the one being replaced, and is skipped.
    /// So is a lost one: its host storage is gone, and a disk plugged in
    /// again may take the number it held, or a filesystem mounted again the
    /// inode number of its file (ADR-0109). It is probed here,
    /// because nothing may have failed on it since.
    fn refuse_shared_files(
        &self,
        name: &BlockDeviceName,
        path: &Path,
        files: &[FileIdentity],
        read_only: bool,
    ) -> Result<(), RuntimeError> {
        for (other_name, other) in &self.block_devices {
            if other_name == name || other.probe_lost() {
                continue;
            }
            let theirs = layer_identities(other.as_ref())?;
            for (layer, file) in files.iter().enumerate() {
                let conflicts = |their_layer: usize| {
                    matches!(file, FileIdentity::BlockDevice { .. })
                        || (layer == 0 && !read_only)
                        || (their_layer == 0 && !other.read_only())
                };
                if theirs
                    .iter()
                    .enumerate()
                    .any(|(their_layer, their)| their == file && conflicts(their_layer))
                {
                    return Err(RuntimeError::FileInUse {
                        path: path.display().to_string(),
                        layer,
                        holder: other_name.as_str().into(),
                    });
                }
            }
        }
        Ok(())
    }

    fn adopt_block_device(
        &mut self,
        name: BlockDeviceName,
        device: Arc<dyn BlockDevice>,
    ) -> Result<Arc<dyn BlockDevice>, RuntimeError> {
        if self.device_is_bound(&name) {
            return Err(RuntimeError::BlockDeviceInUse(name.as_str().into()));
        }
        if let Some(existing) = self.block_devices.get(&name)
            && Arc::strong_count(existing) > 1
        {
            return Err(RuntimeError::BlockDeviceInUse(name.as_str().into()));
        }
        self.block_devices.insert(name, Arc::clone(&device));
        Ok(device)
    }

    /// Remove a server-owned Block Device only when no LUN holds a ref.
    pub fn remove_block_device(&mut self, name: &BlockDeviceName) -> Result<(), RuntimeError> {
        if self.device_is_bound(name) {
            return Err(RuntimeError::BlockDeviceInUse(name.as_str().into()));
        }
        let Some(device) = self.block_devices.get(name) else {
            return Err(RuntimeError::BlockDeviceNotFound(name.as_str().into()));
        };
        if Arc::strong_count(device) > 1 {
            return Err(RuntimeError::BlockDeviceInUse(name.as_str().into()));
        }
        self.block_devices.remove(name);
        Ok(())
    }

    /// `block_device rescan`: read the size of the storage under `name` again
    /// and serve it on every Target that binds the device (ADR-0131). A lost
    /// medium has no size to read. A Target with a format running on an LU
    /// of the device keeps its capacity, and the rescan answers busy, naming
    /// it, once every other Target has the new one; a later rescan finishes
    /// the change.
    pub async fn rescan_block_device(
        &self,
        name: &BlockDeviceName,
    ) -> Result<Arc<dyn BlockDevice>, RuntimeError> {
        let device = self
            .block_devices
            .get(name)
            .ok_or_else(|| RuntimeError::BlockDeviceNotFound(name.as_str().into()))?;
        if device.probe_lost() {
            return Err(RuntimeError::BlockDeviceLost(name.as_str().into()));
        }
        let before = device.capacity_bytes();
        let capacity_bytes = device.rescan_capacity()?;
        if capacity_bytes != before {
            log::info!(
                "block_device {} rescanned: capacity changed from {before} to {capacity_bytes} \
                 bytes",
                name.as_str()
            );
        }
        let mut targets: Vec<_> = self.targets.iter().collect();
        targets.sort_by(|left, right| left.0.cmp(right.0));
        let mut answers = Vec::with_capacity(targets.len());
        for (target_name, target) in targets {
            let answer = target.rescan_capacity(name.clone(), capacity_bytes).await;
            answers.push((target_name.clone(), answer));
        }
        rescan_outcome(name, capacity_bytes, answers)?;
        Ok(Arc::clone(device))
    }

    /// Create a data LUN and optionally bind an opened Block Device (ADR-0017).
    pub async fn add_lun(
        &mut self,
        target_name: &str,
        number: LunNumber,
        block_device: Option<BlockDeviceName>,
        removable: bool,
    ) -> Result<(), RuntimeError> {
        if number.is_administrative() {
            return Err(RuntimeError::InvalidRequest(
                "LUN 0 is administrative and cannot be added as a data LUN".into(),
            ));
        }
        if !number.is_addressable() {
            return Err(RuntimeError::InvalidRequest(format!(
                "LUN {} is above the highest LUN number, {MAX_LUN_NUMBER}",
                number.get()
            )));
        }

        let device = match block_device {
            Some(name) => {
                let disk = self
                    .block_devices
                    .get(&name)
                    .ok_or_else(|| RuntimeError::BlockDeviceNotOpened(name.as_str().into()))?
                    .clone();
                if disk.backend_kind() == BlockDeviceBackendKind::Qcow2
                    && self.device_is_bound(&name)
                {
                    return Err(RuntimeError::Qcow2AlreadyBound(name.as_str().into()));
                }
                Some((name, disk))
            }
            None => None,
        };

        let target = self
            .targets
            .get(target_name)
            .ok_or_else(|| RuntimeError::TargetNotFound(target_name.to_owned()))?;

        let bound_name = device.as_ref().map(|(name, _)| name.clone());
        target
            .add_lun(number, device, removable)
            .await
            .map_err(|error| match error {
                TargetError::LunExists(lun) => RuntimeError::LunExists {
                    target: target_name.to_owned(),
                    lun,
                },
                error => RuntimeError::Target {
                    action: "add data LUN",
                    error,
                },
            })?;

        if let Some(name) = bound_name {
            self.binding_index_add(&name);
        }
        Ok(())
    }

    /// Remove a data LUN after unbinding any live device ref.
    pub async fn remove_lun(
        &mut self,
        target_name: &str,
        number: LunNumber,
    ) -> Result<(), RuntimeError> {
        if number.is_administrative() {
            return Err(RuntimeError::InvalidRequest(
                "LUN 0 is administrative and cannot be destroyed".into(),
            ));
        }

        let target = self
            .targets
            .get(target_name)
            .ok_or_else(|| RuntimeError::TargetNotFound(target_name.to_owned()))?;

        let status = target
            .status()
            .await
            .map_err(target_failed("target status"))?;
        let entry = status
            .luns
            .iter()
            .find(|lun| lun.number == number.get())
            .ok_or_else(|| RuntimeError::LunNotFound {
                target: target_name.to_owned(),
                lun: number.get(),
            })?;
        let bound = entry
            .block_device
            .as_ref()
            .and_then(|name| BlockDeviceName::new(name).ok());

        let closed = target.close_lun(number).await;
        if left_unbound(&closed)
            && let Some(name) = bound
        {
            self.binding_index_remove(&name);
        }
        closed.map_err(target_failed("remove data LUN"))
    }

    /// Put an opened Block Device into an unbound removable LUN (ADR-0100).
    pub async fn insert_medium(
        &mut self,
        target_name: &str,
        number: LunNumber,
        name: BlockDeviceName,
    ) -> Result<(), RuntimeError> {
        if number.is_administrative() {
            return Err(RuntimeError::InvalidRequest(
                "LUN 0 is administrative and has no medium".into(),
            ));
        }
        let disk = self
            .block_devices
            .get(&name)
            .ok_or_else(|| RuntimeError::BlockDeviceNotOpened(name.as_str().into()))?
            .clone();
        if disk.backend_kind() == BlockDeviceBackendKind::Qcow2 && self.device_is_bound(&name) {
            return Err(RuntimeError::Qcow2AlreadyBound(name.as_str().into()));
        }
        let target = self
            .targets
            .get(target_name)
            .ok_or_else(|| RuntimeError::TargetNotFound(target_name.to_owned()))?;
        target
            .insert_medium(number, (name.clone(), disk))
            .await
            .map_err(|error| match error {
                TargetError::LunNotFound(lun) => RuntimeError::LunNotFound {
                    target: target_name.to_owned(),
                    lun,
                },
                error => RuntimeError::Target {
                    action: "insert medium",
                    error,
                },
            })?;
        self.binding_index_add(&name);
        Ok(())
    }

    /// Take the Block Device out of a removable LUN, which stays.
    pub async fn remove_medium(
        &mut self,
        target_name: &str,
        number: LunNumber,
    ) -> Result<(), RuntimeError> {
        if number.is_administrative() {
            return Err(RuntimeError::InvalidRequest(
                "LUN 0 is administrative and has no medium".into(),
            ));
        }
        let target = self
            .targets
            .get(target_name)
            .ok_or_else(|| RuntimeError::TargetNotFound(target_name.to_owned()))?;
        let status = target
            .status()
            .await
            .map_err(target_failed("target status"))?;
        let entry = status
            .luns
            .iter()
            .find(|lun| lun.number == number.get())
            .ok_or_else(|| RuntimeError::LunNotFound {
                target: target_name.to_owned(),
                lun: number.get(),
            })?;
        let bound = entry
            .block_device
            .as_ref()
            .and_then(|name| BlockDeviceName::new(name).ok());
        let unbound = target.remove_medium(number).await;
        if left_unbound(&unbound)
            && let Some(name) = bound
        {
            self.binding_index_remove(&name);
        }
        unbound.map_err(target_failed("remove medium"))
    }

    /// Query Target status for control show/list.
    pub async fn target_status(&self, name: &str) -> Result<TargetStatus, RuntimeError> {
        let target = self
            .targets
            .get(name)
            .ok_or_else(|| RuntimeError::TargetNotFound(name.to_owned()))?;
        target
            .status()
            .await
            .map_err(target_failed("target status"))
    }

    /// The live Normal Sessions of the Target `name`, for `session list`
    /// (ADR-0141).
    pub async fn target_sessions(&self, name: &str) -> Result<Vec<SessionStatus>, RuntimeError> {
        let target = self
            .targets
            .get(name)
            .ok_or_else(|| RuntimeError::TargetNotFound(name.to_owned()))?;
        target
            .sessions()
            .await
            .map_err(target_failed("target sessions"))
    }

    /// Bind and install a Running portal during this Control turn (ADR-0044).
    ///
    /// The address is an IP literal, so no name lookup runs, and bind and
    /// listen do not wait (ADR-0096). A `port` of 0 asks the kernel for an
    /// unused port. The returned port is the one the listener bound, and the
    /// portal is stored under that port. An `interface` binds the socket to
    /// that device before bind(2), and is not part of the key (ADR-0129).
    /// Each connection the portal accepts gets `settings` (ADR-0147,
    /// ADR-0148).
    pub async fn add_portal(
        &mut self,
        address: IpAddr,
        port: u16,
        interface: Option<InterfaceName>,
        settings: PortalSettings,
    ) -> Result<u16, RuntimeError> {
        let requested = PortalKey::new(address, port);
        if port != 0 && lock_running_portals(&self.running_portals).contains_key(&requested) {
            return Err(RuntimeError::PortalExists(requested));
        }

        let portal_io = |error| RuntimeError::PortalIo {
            portal: match &interface {
                Some(name) => format!("{requested} on {name}"),
                None => requested.to_string(),
            },
            error,
        };
        let listener = listen_on(requested.socket_addr(), interface.as_ref()).map_err(portal_io)?;
        let bound_port = listener.local_addr().map_err(portal_io)?.port();
        if bound_port == 0 {
            return Err(RuntimeError::InvalidRequest(format!(
                "portal {requested} bind did not assign a port"
            )));
        }
        let key = PortalKey::new(address, bound_port);
        let mut portals = lock_running_portals(&self.running_portals);
        if portals.contains_key(&key) {
            return Err(RuntimeError::PortalExists(key));
        }
        portals.insert(
            key,
            RunningPortal {
                listener,
                interface,
                settings,
            },
        );
        Ok(bound_port)
    }

    /// Patch the settings of the Running portal under `key`. Connections it
    /// accepted before keep theirs (ADR-0147, ADR-0148).
    pub fn set_portal(
        &mut self,
        key: &PortalKey,
        patch: &PortalSettingsPatch,
    ) -> Result<PortalSettings, RuntimeError> {
        let mut portals = lock_running_portals(&self.running_portals);
        let Some(running) = portals.get_mut(key) else {
            return Err(RuntimeError::PortalNotFound(*key));
        };
        running.settings = patch
            .applied_to(running.settings)
            .map_err(RuntimeError::InvalidRequest)?;
        Ok(running.settings)
    }

    /// The settings of the Running portal under `key`, if there is one.
    pub fn portal_settings(&self, key: &PortalKey) -> Option<PortalSettings> {
        lock_running_portals(&self.running_portals)
            .get(key)
            .map(|running| running.settings)
    }

    /// Close the listen socket and forget the Network Portal (ADR-0044).
    ///
    /// Does not cancel in-flight Login tasks, Connections, or Sessions.
    pub fn remove_portal(&mut self, address: IpAddr, port: u16) -> Result<(), RuntimeError> {
        let key = PortalKey::new(address, port);
        let removed = lock_running_portals(&self.running_portals).remove(&key);
        if removed.is_none() {
            return Err(RuntimeError::PortalNotFound(key));
        }
        Ok(())
    }

    /// The Running portal under `key`, if there is one.
    pub fn portal(&self, key: &PortalKey) -> Option<NetworkPortal> {
        lock_running_portals(&self.running_portals)
            .get(key)
            .map(|running| NetworkPortal {
                key: *key,
                interface: running.interface.clone(),
            })
    }

    /// The Running portals in a stable order, for list and SendTargets
    /// (ADR-0046).
    pub fn portal_list(&self) -> Arc<[NetworkPortal]> {
        let mut portals: Vec<NetworkPortal> = lock_running_portals(&self.running_portals)
            .iter()
            .map(|(key, running)| NetworkPortal {
                key: *key,
                interface: running.interface.clone(),
            })
            .collect();
        portals.sort_by(|left, right| {
            left.key
                .address
                .cmp(&right.key.address)
                .then(left.key.port.cmp(&right.key.port))
        });
        portals.into()
    }

    /// Push to every Target the Running portals that reach it, with the tags
    /// of their Portal Groups, and its Target ports. The data path of a
    /// Normal Session reads that copy and never takes a lock on the shared
    /// map (ADR-0046). Call it in the Control turn that changed the map.
    pub async fn publish_portals(&self) {
        let running = self.portal_list();
        for (name, target) in &self.targets {
            publish_target_portals(name, target, &running).await;
        }
    }

    /// Replace the Portal Groups of the Target `name` and push what reaches
    /// it now (ADR-0138). Live Sessions keep their Connections.
    pub async fn set_portal_groups(
        &mut self,
        name: &str,
        groups: PortalGroups,
    ) -> Result<(), RuntimeError> {
        let running = self.portal_list();
        let Some(target) = self.targets.get_mut(name) else {
            return Err(RuntimeError::TargetNotFound(name.to_owned()));
        };
        target.set_portal_groups(groups);
        publish_target_portals(name, target, &running).await;
        Ok(())
    }

    /// The Targets whose Initiator ACL authorizes `initiator_name`, each with
    /// the Running portals that reach it, for Discovery SendTargets (caller
    /// holds the Control turn). A Target left out answers as an unknown name
    /// (ADR-0006).
    pub fn discovery_snapshot(&self, initiator_name: &str) -> Vec<ListedTarget> {
        let running = self.portal_list();
        let mut targets: Vec<ListedTarget> = self
            .targets
            .iter()
            .filter(|(_, target)| target.initiator_acl().authorizes(initiator_name))
            .map(|(name, target)| ListedTarget {
                name: name.clone(),
                portals: target.portal_groups().reach(&running).into(),
            })
            .collect();
        targets.sort_by(|left, right| left.name.cmp(&right.name));
        targets
    }
}

/// Open a listen socket on `address`, bound to `interface` when one is
/// named. A missing device fails the setsockopt with ENODEV.
fn listen_on(address: SocketAddr, interface: Option<&InterfaceName>) -> io::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    if let Some(name) = interface {
        socket.bind_device(Some(name.as_str().as_bytes()))?;
    }
    socket.bind(address)?;
    socket.listen(PORTAL_LISTEN_BACKLOG)
}

/// Push to `target` the Running portals of `running` that reach it and its
/// Target ports. A Target that cannot take them keeps its last copy.
async fn publish_target_portals(name: &str, target: &Target, running: &[NetworkPortal]) {
    let groups = target.portal_groups();
    let reach: Arc<[GroupPortal]> = groups.reach(running).into();
    if let Err(error) = target.set_portals(reach, groups.tags().into()).await {
        log::warn!("portal list for Target {name} not delivered: {error}");
    }
}

/// Wrap a Target thread refusal of `action`.
/// Whether a LUN no longer holds its Block Device after `result`: it gave the
/// device up, even when the last flush failed (ADR-0058).
fn left_unbound(result: &Result<(), TargetError>) -> bool {
    matches!(result, Ok(()) | Err(TargetError::UnboundWithError(_)))
}

fn target_failed(action: &'static str) -> impl FnOnce(TargetError) -> RuntimeError {
    move |error| RuntimeError::Target { action, error }
}

/// Dispatches a Login completion (ADR-0044). Main-only: never called from the Login task.
pub(crate) async fn handle_login_completion(
    completion: LoginCompletion,
    runtime: &Arc<Mutex<ControlState>>,
    discovery_tasks: &mut JoinSet<()>,
) {
    match completion {
        LoginCompletion::Failed => {}
        LoginCompletion::Discovery {
            stream,
            initiator_name,
            isid,
            tsih,
            cid,
            stat_sn,
            parameters,
            link,
            origin,
        } => {
            log::debug!("login Discovery: initiator {initiator_name}");
            let runtime = Arc::clone(runtime);
            discovery_tasks.spawn(discovery::discovery_session_task(
                discovery::DiscoveryHandoff {
                    stream,
                    initiator_name,
                    isid,
                    tsih,
                    cid,
                    stat_sn,
                    parameters,
                    link,
                    origin,
                },
                runtime,
            ));
        }
        LoginCompletion::Normal {
            stream,
            target_name,
            initiator_name,
            isid,
            tpgt,
            tsih,
            cid,
            stat_sn,
            exp_cmd_sn,
            parameters,
            responses,
            chap_name,
            nop,
        } => match stream.into_std() {
            Ok(std_stream) => {
                dispatch_normal_handoff(
                    runtime,
                    responses,
                    IncomingConnection {
                        cid,
                        tsih,
                        target_name,
                        initiator_name,
                        isid,
                        tpgt,
                        stream: OwnedFd::from(std_stream),
                        header_digest: parameters.header_digest,
                        data_digest: parameters.data_digest,
                        max_recv_data_segment_length: parameters.max_recv_data_segment_length
                            as usize,
                        initiator_max_recv_data_segment_length: parameters
                            .initiator_max_recv_data_segment_length
                            as usize,
                        stat_sn,
                        exp_cmd_sn,
                        max_connections: parameters.max_connections,
                        max_burst_length: parameters.max_burst_length,
                        immediate_data: parameters.immediate_data == LoginBool::Yes,
                        first_burst_length: parameters.first_burst_length,
                        iscsi_protocol_level: parameters.iscsi_protocol_level,
                        chap_name,
                        nop,
                    },
                )
                .await;
            }
            Err(error) => {
                log::warn!("login Normal: into_std failed for {target_name}: {error}");
            }
        },
        LoginCompletion::Join {
            stream,
            target_name,
            initiator_name,
            isid,
            tpgt,
            tsih,
            cid,
            stat_sn,
            parameters,
            responses,
            chap_name,
            origin,
            nop,
        } => match stream.into_std() {
            Ok(std_stream) => {
                let incoming = IncomingConnection {
                    cid,
                    tsih,
                    target_name,
                    initiator_name,
                    isid,
                    tpgt,
                    stream: OwnedFd::from(std_stream),
                    header_digest: parameters.header_digest,
                    data_digest: parameters.data_digest,
                    max_recv_data_segment_length: parameters.max_recv_data_segment_length as usize,
                    initiator_max_recv_data_segment_length: parameters
                        .initiator_max_recv_data_segment_length
                        as usize,
                    stat_sn,
                    exp_cmd_sn: 0,
                    max_connections: parameters.max_connections,
                    max_burst_length: parameters.max_burst_length,
                    immediate_data: parameters.immediate_data == LoginBool::Yes,
                    first_burst_length: parameters.first_burst_length,
                    iscsi_protocol_level: parameters.iscsi_protocol_level,
                    chap_name,
                    nop,
                };
                dispatch_join(runtime, incoming, responses, origin).await;
            }
            Err(error) => {
                log::warn!("login join: into_std failed for {target_name}: {error}");
            }
        },
    }
}

/// Hand a non-leading login to its Target, which answers it (ADR-0090). Main
/// handles Login completions one at a time, so the leading Connection of the
/// Session is already on the Target.
async fn dispatch_join(
    runtime: &Arc<Mutex<ControlState>>,
    incoming: IncomingConnection,
    responses: Vec<riscsi_iscsi::LoginResponse>,
    origin: LoginOrigin,
) {
    let target_name = incoming.target_name.clone();
    let initiator_name = incoming.initiator_name.clone();
    let guard = runtime.lock().await;
    let Some(target) = guard.targets.get(&target_name) else {
        log::warn!("login join: no running Target {target_name}; closing socket");
        return;
    };
    if let Err(error) = target.join_session(incoming, responses).await {
        let outcome = format_args!("refused: {error}");
        let aim = portal::LoginAim::Target(&target_name);
        portal::warn_login(aim, Some(&initiator_name), outcome, origin);
    }
}

/// Hand a leading login to its Target, which opens the Session and answers
/// the login (ADR-0040).
async fn dispatch_normal_handoff(
    runtime: &Arc<Mutex<ControlState>>,
    responses: Vec<riscsi_iscsi::LoginResponse>,
    incoming: IncomingConnection,
) {
    let target_name = incoming.target_name.clone();
    let guard = runtime.lock().await;
    let Some(target) = guard.targets.get(&target_name) else {
        log::warn!("login Normal: no running Target {target_name}; closing socket");
        return;
    };
    if let Err(error) = target.open_session(incoming, responses).await {
        log::warn!("login Normal to {target_name} refused: {error}");
    }
}

/// Runs the Main multiplex loop (ADR-0044).
pub async fn run(control_sockets: Vec<String>) -> Result<()> {
    let control = ControlState::new();
    let running_portals = control.running_portals();
    let runtime = Arc::new(Mutex::new(control));
    let (close_tx, mut close_rx) = unbounded_channel::<CloseAll>();

    let mut control_listeners: HashMap<String, tokio::net::UnixListener> = HashMap::new();
    let mut control_tasks: JoinSet<()> = JoinSet::new();
    let mut login_tasks: JoinSet<LoginCompletion> = JoinSet::new();
    let mut discovery_tasks: JoinSet<()> = JoinSet::new();

    for endpoint in &control_sockets {
        if endpoint == "-" {
            let connection = control_listen::ControlConnection::accept(endpoint);
            let runtime = Arc::clone(&runtime);
            control_tasks.spawn(async move {
                let stdin = tokio::io::stdin();
                let stdout = tokio::io::stdout();
                let mut read = tokio::io::BufReader::new(stdin);
                let mut write = stdout;
                if let Err(error) =
                    control_listen::serve_connection(&mut read, &mut write, connection, runtime)
                        .await
                {
                    log::warn!("{connection} ended: {error}");
                }
            });
            continue;
        }
        match control_listen::bind_control_endpoint(endpoint) {
            Ok(listener) => {
                log::info!("control listener on {endpoint}");
                control_listeners.insert(endpoint.clone(), listener);
            }
            Err(error) => {
                log::error!("failed to bind control endpoint {endpoint}: {error}");
                return Err(error);
            }
        }
    }

    log::info!(
        "starting riscsi-server with {} control endpoint(s)",
        control_sockets.len()
    );
    if control_sockets.is_empty() {
        log::warn!("no control endpoints configured; default would be {DEFAULT_CONTROL_SOCKET}");
    }

    let mut closing = false;

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    // Control endpoints are bound and signals armed, so a unit's ExecStartPost
    // can connect and a stop is a clean drain.
    match service_notify::notify(service_notify::READY) {
        Ok(true) => log::info!("told the service manager riscsi-server is ready"),
        Ok(false) => {}
        Err(error) => {
            log::warn!("failed to tell the service manager riscsi-server is ready: {error}")
        }
    }

    loop {
        if closing
            && portal::running_portals_empty(&running_portals)
            && control_listeners.is_empty()
            && control_tasks.is_empty()
            && login_tasks.is_empty()
            && discovery_tasks.is_empty()
        {
            break;
        }

        tokio::select! {
            biased;  // Preserve tasks handling order.

            _ = sigterm.recv(), if !closing => {
                let _ = close_tx.send(CloseAll);
            }
            _ = sigint.recv(), if !closing => {
                let _ = close_tx.send(CloseAll);
            }

            event = close_rx.recv() => {
                match event {
                    None => break,
                    Some(CloseAll) => {
                        log::info!("Main wake Close all: draining");
                        closing = true;
                        // Drop listens; Network Portals are the Running-portal map.
                        // The Targets keep their last list: they close next.
                        lock_running_portals(&running_portals).clear();
                        control_listeners.clear();
                        login_tasks.abort_all();
                        discovery_tasks.abort_all();
                        control_tasks.abort_all();
                    }
                }
            }

            (key, result) = portal::accept_any_portal(&running_portals),
                if !portal::running_portals_empty(&running_portals) && !closing => {
                match result {
                    Ok((stream, peer, nop)) => {
                        let runtime = Arc::clone(&runtime);
                        login_tasks.spawn(portal::login_task(stream, key, nop, peer, runtime));
                    }
                    Err(error) => {
                        log::warn!("portal {key} accept error: {error}");
                        // Forget the Network Portal; already-accepted work is not cancelled.
                        lock_running_portals(&running_portals).remove(&key);
                        // Not inline: Main polls the portal map without the Control
                        // mutex (ADR-0044), and waiting for a Control turn and then
                        // for Target threads here would stop every accept and the
                        // Close all wake. The task takes its own Control turn, and
                        // the snapshot is taken in it, so the last push wins.
                        let runtime = Arc::clone(&runtime);
                        control_tasks.spawn(async move {
                            runtime.lock().await.publish_portals().await;
                        });
                    }
                }
            }

            (endpoint, result) = control_listen::accept_any_control(&mut control_listeners),
                if !control_listeners.is_empty() && !closing => {
                match result {
                    Ok(stream) => {
                        let connection = control_listen::ControlConnection::accept(&endpoint);
                        let runtime = Arc::clone(&runtime);
                        control_tasks.spawn(async move {
                            if let Err(error) = control_listen::serve_unix_connection(
                                stream, connection, runtime,
                            )
                            .await
                            {
                                log::warn!("{connection} ended: {error}");
                            }
                        });
                    }
                    Err(error) => {
                        log::warn!("control accept on {endpoint} failed: {error}");
                        control_listeners.remove(&endpoint);
                    }
                }
            }

            finished = control_tasks.join_next(), if !control_tasks.is_empty() => {
                if let Some(Err(error)) = finished
                    && !(closing && error.is_cancelled())
                {
                    log::warn!("control task join error: {error}");
                }
            }

            finished = login_tasks.join_next(), if !login_tasks.is_empty() => {
                match finished {
                    Some(Ok(completion)) if closing => {
                        if !matches!(completion, LoginCompletion::Failed) {
                            log::debug!("login success during Close all: dropping socket");
                        }
                    }
                    Some(Ok(completion)) => {
                        handle_login_completion(
                            completion,
                            &runtime,
                            &mut discovery_tasks,
                        )
                        .await;
                    }
                    Some(Err(error)) if !(closing && error.is_cancelled()) => {
                        log::warn!("login task join error: {error}");
                    }
                    Some(Err(_)) | None => {}
                }
            }

            finished = discovery_tasks.join_next(), if !discovery_tasks.is_empty() => {
                if let Some(Err(error)) = finished
                    && !(closing && error.is_cancelled())
                {
                    log::warn!("discovery task join error: {error}");
                }
            }
        }
    }

    // Tear down Targets off the Main runtime (Drop joins each Target thread).
    let runtime_for_drop = runtime;
    tokio::task::spawn_blocking(move || {
        drop(runtime_for_drop);
    })
    .await?;

    Ok(())
}

#[cfg(test)]
pub(crate) fn test_main_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test main runtime")
}

/// A host file by device and inode, which every path and hard link to it
/// shares. A block special file is known by the device it names instead,
/// which every node for that device shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileIdentity {
    File { device: u64, inode: u64 },
    BlockDevice { rdev: u64 },
}

impl FileIdentity {
    fn of(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::FileTypeExt;

        if metadata.file_type().is_block_device() {
            return Self::BlockDevice {
                rdev: metadata.rdev(),
            };
        }
        Self::File {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

/// The file behind each Layer descriptor of `device`, in Layer order.
fn layer_identities(device: &dyn BlockDevice) -> Result<Vec<FileIdentity>, RuntimeError> {
    let stat = |fd: &OwnedFd| -> io::Result<FileIdentity> {
        let file = File::from(fd.try_clone()?);
        Ok(FileIdentity::of(&file.metadata()?))
    };
    device
        .layer_fds()
        .iter()
        .map(stat)
        .collect::<io::Result<_>>()
        .map_err(|error| RuntimeError::BlockDevice(error.into()))
}

/// Main's answer to a rescan, from each Target's answer in name order
/// (ADR-0131). A Target that failed outright decides it; otherwise each
/// Target a format held is named in a `busy` answer.
fn rescan_outcome(
    name: &BlockDeviceName,
    capacity_bytes: u64,
    answers: Vec<(String, Result<Option<u64>, TargetError>)>,
) -> Result<(), RuntimeError> {
    let mut busy = Vec::new();
    let mut failed = None;
    for (target_name, answer) in answers {
        match answer {
            Ok(Some(served)) => log::info!(
                "target {target_name}: block_device {} capacity changed from {served} to \
                 {capacity_bytes} bytes",
                name.as_str()
            ),
            Ok(None) => {}
            Err(TargetError::LunInUse { lun, holder }) => {
                log::warn!(
                    "target {target_name}: block_device {} keeps its capacity on LUN {lun}: \
                     {holder}",
                    name.as_str()
                );
                busy.push(target_name);
            }
            Err(error) => {
                log::warn!(
                    "target {target_name}: block_device {} rescan failed: {error}",
                    name.as_str()
                );
                failed.get_or_insert(error);
            }
        }
    }
    if let Some(error) = failed {
        return Err(RuntimeError::Target {
            action: "rescan capacity",
            error,
        });
    }
    if !busy.is_empty() {
        return Err(RuntimeError::CapacityRescanBusy {
            block_device: name.as_str().into(),
            targets: busy,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
