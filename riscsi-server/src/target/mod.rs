//! Main-owned Target: command channel + per-Target thread (ADR-0001).

mod attention;
mod close;
mod command;
mod connection;
mod copy_results;
mod deferred;
mod error;
mod fence;
mod ffp;
mod lun;
mod missing_lun;
mod nop;
mod registrations;
mod task;
mod thread;
mod writeback;

use std::num::NonZeroU32;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;

use riscsi_blockdev::{BlockDevice, BlockDeviceName};
use riscsi_iscsi::{ChapCredentials, InitiatorAcl, MAX_RECV_DATA_SEGMENT_LENGTH_RANGE};
use riscsi_scsi::{InquiryIdentityDefaults, LunNumber};
use tokio::sync::oneshot;
use uring::{IORING_MAX_REG_BUFFERS, Wake};

use crate::runtime::{GroupPortal, PortalGroups};

#[cfg(test)]
pub use connection::ConnectionAddress;
pub use connection::IncomingConnection;
pub use error::TargetError;
pub use nop::NopConfig;
#[cfg(test)]
pub use registrations::RegistrationStatus;
pub use registrations::{PersistentReservationStatus, PortName};

use command::{CommandReply, TargetCommand};
use thread::{Started, TargetThreadConfig, target_thread};

/// Default SCSI/iSCSI task-set depth (daemon `[daemon] task_queue_length`, ADR-0042).
pub const DEFAULT_TASK_QUEUE_LENGTH: usize = 32;

/// Default Target-wide max concurrent Normal TCP Connections. Login also
/// offers it as a Session's MaxConnections (ADR-0090).
pub const DEFAULT_MAX_TCP_CONNECTIONS: usize = 16;

/// Default target-side advertised MaxRecvDataSegmentLength (ADR-0042).
pub const DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH: usize =
    riscsi_iscsi::MAX_RECV_DATA_SEGMENT_LENGTH as usize;

/// A Target's `max_burst_length` unless `target add` sets one.
pub const DEFAULT_MAX_BURST_LENGTH: u32 = riscsi_iscsi::MAX_BURST_LENGTH;

/// A Target's `immediate_data` unless `target add` sets it (ADR-0103).
pub const DEFAULT_IMMEDIATE_DATA: bool = true;

/// The `max_burst_length` a Target accepts, in bytes. The floor keeps UNMAP's
/// parameter list of 4095 descriptors, 65528 bytes, inside one medium buffer;
/// the ceiling is RFC 7143 13.13's.
pub const MAX_BURST_LENGTH_SETTING: RangeInclusive<u32> = 65_536..=16_777_215;

/// A Target's `max_io_workers` unless `target add` sets one (ADR-0104).
pub const DEFAULT_MAX_IO_WORKERS: u32 = 4;

/// The `max_io_workers` a Target accepts. A worker only runs while an
/// operation waits for it, and the Target's ring holds 256 entries.
pub const MAX_IO_WORKERS_SETTING: RangeInclusive<u32> = 1..=256;

/// `value` as a worker cap, or why it is refused.
pub fn max_io_workers_setting(value: u32) -> Result<NonZeroU32, String> {
    match NonZeroU32::new(value) {
        Some(bounded) if MAX_IO_WORKERS_SETTING.contains(&value) => Ok(bounded),
        _ => Err(format!(
            "max_io_workers must be between {} and {}",
            MAX_IO_WORKERS_SETTING.start(),
            MAX_IO_WORKERS_SETTING.end()
        )),
    }
}

/// Medium Buffer regions one Target may register (one per bound Block Device).
pub const MEDIUM_REGION_CAP: u32 = 256;

/// Regions of spare IoBufs one Target may register, all its Block Devices
/// together (ADR-0154).
pub const SPARE_REGION_CAP: u32 = 256;

/// Spawn-time capacities copied from server-wide daemon defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetCaps {
    pub task_queue_length: usize,
    pub max_tcp_connections: usize,
    pub max_recv_data_segment_length: usize,
}

impl Default for TargetCaps {
    fn default() -> Self {
        Self {
            task_queue_length: DEFAULT_TASK_QUEUE_LENGTH,
            max_tcp_connections: DEFAULT_MAX_TCP_CONNECTIONS,
            max_recv_data_segment_length: DEFAULT_MAX_RECV_DATA_SEGMENT_LENGTH,
        }
    }
}

impl TargetCaps {
    /// Reject values that cannot spawn a Target, or that RFC 7143 13.12 does
    /// not allow a Target to declare (ADR-0041 / ADR-0042).
    pub fn validate(&self) -> Result<(), String> {
        if self.task_queue_length < 1 {
            return Err("task_queue_length must be at least 1".into());
        }
        if self.max_tcp_connections < 1 {
            return Err("max_tcp_connections must be at least 1".into());
        }
        let declared = u32::try_from(self.max_recv_data_segment_length).ok();
        if !declared.is_some_and(|bytes| MAX_RECV_DATA_SEGMENT_LENGTH_RANGE.contains(&bytes)) {
            return Err(format!(
                "max_recv_data_segment_length must be between {} and {}",
                MAX_RECV_DATA_SEGMENT_LENGTH_RANGE.start(),
                MAX_RECV_DATA_SEGMENT_LENGTH_RANGE.end()
            ));
        }
        let budget = self.region_budget()?;
        let max_user = (IORING_MAX_REG_BUFFERS - 1) as u32;
        if budget > max_user {
            return Err(format!(
                "region budget {budget} exceeds {max_user} (two regions per medium device, {SPARE_REGION_CAP} of spare IoBufs and three per connection)"
            ));
        }
        Ok(())
    }

    /// Caller-visible Buffer region slots: two per medium device, those of
    /// spare IoBufs, and three per Connection (ADR-0041).
    pub fn region_budget(&self) -> Result<u32, String> {
        let connections = u32::try_from(self.max_tcp_connections)
            .map_err(|_| "max_tcp_connections does not fit u32".to_owned())?;
        let connection_regions = connections
            .checked_mul(3)
            .ok_or_else(|| "connection region count overflow".to_owned())?;
        let medium_regions = MEDIUM_REGION_CAP
            .checked_mul(2)
            .and_then(|regions| regions.checked_add(SPARE_REGION_CAP))
            .ok_or_else(|| "region budget overflow".to_owned())?;
        medium_regions
            .checked_add(connection_regions)
            .ok_or_else(|| "region budget overflow".to_owned())
    }
}

/// One LUN in a Target status snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LunStatusEntry {
    pub number: u64,
    pub administrative: bool,
    pub block_device: Option<String>,
    pub removable: bool,
    pub medium: MediumStatus,
    /// Empty on the administrative LUN, which refuses PERSISTENT RESERVE IN
    /// and OUT.
    pub persistent_reservation: PersistentReservationStatus,
}

/// Whether a data LUN has a medium an initiator can reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediumStatus {
    Loaded,
    /// An initiator ejected it, and the Block Device stays bound.
    Ejected,
    /// The bound Block Device's host storage is gone (ADR-0109).
    Lost,
    /// No Block Device is bound.
    None,
}

impl MediumStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Ejected => "ejected",
            Self::Lost => "lost",
            Self::None => "none",
        }
    }
}

/// A Session's Command window as the Target thread sees it now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandWindow {
    pub exp_cmd_sn: u32,
    pub max_cmd_sn: u32,
}

/// Structural snapshot of a Target thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetStatus {
    pub lun_count: usize,
    pub luns: Vec<LunStatusEntry>,
    pub task_slots_used: usize,
    pub task_slots_total: usize,
    pub connection_slots_total: usize,
}

/// One live Normal Session of a Target, as `session list` reports it
/// (ADR-0141).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStatus {
    pub tsih: u16,
    pub initiator_port: PortName,
    pub tpgt: u16,
    /// The CHAP name its leading login authenticated, or `None` for
    /// `AuthMethod=None`.
    pub chap_name: Option<String>,
    /// The Session is in Session closure, and goes with its last Connection.
    pub ending: bool,
    pub max_connections: u16,
    pub max_burst_length: u32,
    pub first_burst_length: u32,
    pub immediate_data: bool,
    pub iscsi_protocol_level: u8,
    /// The Command window, as the next response gives it.
    pub window: CommandWindow,
    pub commands_in_flight: u32,
    /// Connection reinstatements waiting for their old Connection to close.
    pub reinstating: usize,
    /// Unix seconds when its Leading Connection was installed.
    pub logged_in_at: u64,
    /// Sorted by CID.
    pub connections: Vec<ConnectionStatus>,
}

/// The address of every Connection in `sessions`, in their order.
#[cfg(test)]
#[must_use]
pub fn connection_addresses(sessions: &[SessionStatus]) -> Vec<ConnectionAddress> {
    sessions
        .iter()
        .flat_map(|session| {
            session
                .connections
                .iter()
                .map(|connection| ConnectionAddress {
                    tsih: session.tsih,
                    cid: connection.cid,
                })
        })
        .collect()
}

/// One Connection of a [`SessionStatus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionStatus {
    pub cid: u16,
    /// The initiator's address, or `None` once the socket is gone.
    pub peer: Option<std::net::SocketAddr>,
    /// The local address the Connection reached, or `None` once the socket
    /// is gone.
    pub portal: Option<std::net::SocketAddr>,
    pub header_digest: riscsi_iscsi::Digest,
    pub data_digest: riscsi_iscsi::Digest,
    /// The largest data segment this side receives.
    pub max_recv_data_segment_length: usize,
    /// The largest data segment this side sends.
    pub initiator_max_recv_data_segment_length: usize,
    pub closing: bool,
    /// The StatSN of the next status.
    pub stat_sn: u32,
    /// The highest ExpStatSN the initiator has acknowledged.
    pub exp_stat_sn: u32,
    /// Live commands with allegiance to this Connection.
    pub commands: usize,
    /// Unix seconds when the Target thread installed it.
    pub connected_at: u64,
}

/// Main-owned control surface for one configured Target (iSCSI Name).
pub struct Target {
    cmd_tx: Sender<TargetCommand>,
    wake: Wake,
    join: Option<JoinHandle<()>>,
    advertised_mrdsl: usize,
    max_connections: u16,
    next_tsih: u16,
    max_burst_length: u32,
    /// Checked by Main alone, at login and in Discovery SendTargets; the
    /// Target thread never sees it (ADR-0006).
    initiator_acl: InitiatorAcl,
    /// Read by Main alone, at login, like the Initiator ACL (ADR-0130).
    credentials: ChapCredentials,
    /// Whether login may answer ImmediateData=Yes. Read by Main alone, at
    /// login (ADR-0103).
    immediate_data: bool,
    /// The cap on the Target thread's I/O workers (ADR-0104).
    max_io_workers: NonZeroU32,
    /// Checked by Main at login and in SendTargets, which the Target thread
    /// learns only as the portals that reach it and its Target ports
    /// (ADR-0138).
    portal_groups: PortalGroups,
}

impl Target {
    /// Spawn the Target thread and return a Main-side handle.
    #[cfg(test)]
    pub fn spawn(
        name: impl Into<String>,
        caps: TargetCaps,
        inquiry: InquiryIdentityDefaults,
    ) -> Self {
        Self::spawn_configured(
            name,
            caps,
            inquiry,
            riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            DEFAULT_MAX_BURST_LENGTH,
            NonZeroU32::new(DEFAULT_MAX_IO_WORKERS).expect("the default is not zero"),
            Arc::from([]),
        )
    }

    /// Spawn with the daemon LUN 0 peripheral device type,
    /// `max_burst_length`, which must lie in [`MAX_BURST_LENGTH_SETTING`], and
    /// `max_io_workers`. `portals` is the Running portals at this moment, all
    /// in the one Portal Group of a Target that names none (ADR-0046,
    /// ADR-0138).
    pub fn spawn_configured(
        name: impl Into<String>,
        caps: TargetCaps,
        inquiry: InquiryIdentityDefaults,
        lun0_peripheral_type: u8,
        max_burst_length: u32,
        max_io_workers: NonZeroU32,
        portals: Arc<[GroupPortal]>,
    ) -> Self {
        let name = name.into();
        let budget = match caps.validate().and_then(|_| caps.region_budget()) {
            Ok(budget) => budget,
            Err(message) => panic!("Target {name}: {message}"),
        };
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (started_tx, started_rx) = mpsc::channel();
        let config = TargetThreadConfig {
            task_queue_length: caps.task_queue_length,
            max_tcp_connections: caps.max_tcp_connections,
            inquiry,
            lun0_peripheral_type,
            portals,
            max_burst_length,
            max_io_workers,
        };
        let thread_name = name.clone();
        let join = std::thread::Builder::new()
            .name(format!("target-{}", sanitize_thread_name(&thread_name)))
            .spawn(move || target_thread(config, budget, cmd_rx, started_tx))
            .expect("spawn Target thread");

        let wake = match started_rx.recv() {
            Ok(Started::Ready(wake)) => wake,
            Ok(Started::Failed(message)) => panic!("Target {name}: {message}"),
            Err(_) => panic!("Target {name}: Target thread exited before it was ready"),
        };

        Self {
            cmd_tx,
            wake,
            join: Some(join),
            advertised_mrdsl: caps.max_recv_data_segment_length,
            max_connections: u16::try_from(caps.max_tcp_connections).unwrap_or(u16::MAX),
            next_tsih: 1,
            max_burst_length,
            initiator_acl: InitiatorAcl::Any,
            credentials: ChapCredentials::default(),
            immediate_data: DEFAULT_IMMEDIATE_DATA,
            max_io_workers,
            portal_groups: PortalGroups::All,
        }
    }

    /// The most one Burst carries, and the bytes of one medium buffer
    /// (ADR-0048). Login answers MaxBurstLength with at most this.
    #[must_use]
    pub const fn max_burst_length(&self) -> u32 {
        self.max_burst_length
    }

    #[must_use]
    pub const fn initiator_acl(&self) -> &InitiatorAcl {
        &self.initiator_acl
    }

    /// Replace the Initiator ACL for later logins. Live Sessions stay
    /// (ADR-0006). The InitiatorNames it leaves out lose their credentials,
    /// and are returned.
    pub fn set_initiator_acl(&mut self, acl: InitiatorAcl) -> Vec<String> {
        let dropped = self.credentials.follow_acl(&acl);
        self.initiator_acl = acl;
        dropped
    }

    #[must_use]
    pub const fn credentials(&self) -> &ChapCredentials {
        &self.credentials
    }

    /// The CHAP credentials, for a change that takes effect at later logins
    /// (ADR-0130). The ACL is passed alongside, since an Initiator credential
    /// needs its name in it.
    pub fn credentials_mut(&mut self) -> (&InitiatorAcl, &mut ChapCredentials) {
        (&self.initiator_acl, &mut self.credentials)
    }

    #[must_use]
    pub const fn portal_groups(&self) -> &PortalGroups {
        &self.portal_groups
    }

    /// Replace the Portal Groups for later logins and SendTargets. The
    /// caller pushes what reaches the Target to its thread.
    pub fn set_portal_groups(&mut self, groups: PortalGroups) {
        self.portal_groups = groups;
    }

    /// Whether login answers an offer of ImmediateData=Yes with Yes.
    #[must_use]
    pub const fn immediate_data(&self) -> bool {
        self.immediate_data
    }

    /// Replace `immediate_data` for later logins. A Session keeps the
    /// ImmediateData it agreed (ADR-0103).
    pub fn set_immediate_data(&mut self, immediate_data: bool) {
        self.immediate_data = immediate_data;
    }

    /// The cap on the Target thread's I/O workers.
    #[must_use]
    pub const fn max_io_workers(&self) -> NonZeroU32 {
        self.max_io_workers
    }

    /// Replace the cap on the Target thread's I/O workers. Workers past a
    /// lowered cap exit once they are idle.
    pub async fn set_max_io_workers(&mut self, bounded: NonZeroU32) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::SetMaxIoWorkers { bounded, reply })
            .await?;
        self.max_io_workers = bounded;
        Ok(())
    }

    /// Serve `capacity_bytes` for the Block Device `block_device`, if this
    /// Target binds it (ADR-0131), and return the capacity it served before,
    /// when it changed. A format on one of its LUs refuses it with
    /// [`TargetError::LunInUse`].
    pub async fn rescan_capacity(
        &self,
        block_device: BlockDeviceName,
        capacity_bytes: u64,
    ) -> Result<Option<u64>, TargetError> {
        self.call(|reply| TargetCommand::RescanCapacity {
            block_device,
            capacity_bytes,
            reply,
        })
        .await
    }

    /// Replace the Running portal list that Normal Session SendTargets
    /// advertises (ADR-0046).
    pub async fn set_portals(
        &self,
        portals: Arc<[GroupPortal]>,
        target_ports: Arc<[u16]>,
    ) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::SetPortals {
            portals,
            target_ports,
            reply,
        })
        .await
    }

    #[must_use]
    pub const fn advertised_mrdsl(&self) -> usize {
        self.advertised_mrdsl
    }

    /// The MaxConnections login offers a new Session: `max_tcp_connections`.
    #[must_use]
    pub const fn max_connections(&self) -> u16 {
        self.max_connections
    }

    /// Allocates a non-zero TSIH unique among this Target's new sessions.
    pub fn allocate_tsih(&mut self) -> u16 {
        allocate_tsih(&mut self.next_tsih)
    }

    /// Shut down and join the Target thread.
    pub async fn close(mut self) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::Close { reply }).await?;
        self.join_thread_off_runtime().await
    }

    pub async fn add_lun(
        &self,
        number: LunNumber,
        device: Option<(BlockDeviceName, Arc<dyn BlockDevice>)>,
        removable: bool,
    ) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::AddLun {
            number,
            device,
            removable,
            reply,
        })
        .await
    }

    pub async fn close_lun(&self, number: LunNumber) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::CloseLun { number, reply })
            .await
    }

    /// Close a LUN only if nothing uses it, which `export destroy` asks for
    /// (ADR-0149). A refusal changes nothing.
    pub async fn close_idle_lun(&self, number: LunNumber) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::CloseIdleLun { number, reply })
            .await
    }

    pub async fn insert_medium(
        &self,
        number: LunNumber,
        device: (BlockDeviceName, Arc<dyn BlockDevice>),
    ) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::InsertMedium {
            number,
            device,
            reply,
        })
        .await
    }

    pub async fn remove_medium(&self, number: LunNumber) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::RemoveMedium { number, reply })
            .await
    }

    #[cfg(test)]
    pub async fn add_connection(&self, incoming: IncomingConnection) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::AddConnection { incoming, reply })
            .await
    }

    /// Open the Session of the leading login `incoming`. The Target thread
    /// settles the login and sends `responses`, its final Login Responses,
    /// or a refusal in their place (ADR-0040). An error says why it refused.
    pub async fn open_session(
        &self,
        incoming: IncomingConnection,
        responses: Vec<riscsi_iscsi::LoginResponse>,
    ) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::OpenSession {
            incoming,
            responses,
            reply,
        })
        .await
    }

    /// The Command window of `tsih`, if it is a live Session of this
    /// initiator and ISID through the Target port `tpgt`.
    pub async fn session_window(
        &self,
        initiator_name: String,
        isid: [u8; 6],
        tpgt: u16,
        tsih: u16,
    ) -> Result<Option<CommandWindow>, TargetError> {
        self.call(|reply| TargetCommand::SessionWindow {
            initiator_name,
            isid,
            tpgt,
            tsih,
            reply,
        })
        .await
    }

    /// Join `incoming` to its live Session. The Target thread settles the
    /// login and sends `responses`, its final Login Responses, or a refusal
    /// in their place (ADR-0090). An error says why it refused.
    pub async fn join_session(
        &self,
        incoming: IncomingConnection,
        responses: Vec<riscsi_iscsi::LoginResponse>,
    ) -> Result<(), TargetError> {
        self.call(|reply| TargetCommand::JoinSession {
            incoming,
            responses,
            reply,
        })
        .await
    }

    pub async fn status(&self) -> Result<TargetStatus, TargetError> {
        self.call(|reply| TargetCommand::Status { reply }).await
    }

    /// The live Normal Sessions of the Target, sorted by TSIH (ADR-0141).
    pub async fn sessions(&self) -> Result<Vec<SessionStatus>, TargetError> {
        self.call(|reply| TargetCommand::Sessions { reply }).await
    }

    async fn call<T: Send + 'static>(
        &self,
        build: impl FnOnce(CommandReply<T>) -> TargetCommand,
    ) -> Result<T, TargetError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(build(reply_tx))
            .map_err(|_| TargetError::from("target command channel closed"))?;
        self.wake
            .signal()
            .map_err(|err| TargetError::Refused(format!("target wake: {err}")))?;
        reply_rx
            .await
            .map_err(|_| TargetError::from("Target thread dropped reply"))?
    }

    fn join_thread(&mut self) -> Result<(), TargetError> {
        if let Some(join) = self.join.take() {
            join.join()
                .map_err(|_| TargetError::from("Target thread panicked"))?;
        }
        Ok(())
    }

    /// Join the Target thread off the caller's runtime (ADR-0044).
    async fn join_thread_off_runtime(&mut self) -> Result<(), TargetError> {
        let Some(join) = self.join.take() else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || {
            join.join()
                .map_err(|_| TargetError::from("Target thread panicked"))
        })
        .await
        .map_err(|error| TargetError::Refused(format!("target join task failed: {error}")))?
    }

    #[cfg(test)]
    pub(crate) fn call_blocking<T>(
        &self,
        build: impl FnOnce(CommandReply<T>) -> TargetCommand,
    ) -> Result<T, TargetError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(build(reply_tx))
            .map_err(|_| TargetError::from("target command channel closed"))?;
        self.wake
            .signal()
            .map_err(|err| TargetError::Refused(format!("target wake: {err}")))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| TargetError::from("Target thread dropped reply"))?
    }

    #[cfg(test)]
    pub(crate) fn close_blocking(mut self) -> Result<(), TargetError> {
        self.call_blocking(|reply| TargetCommand::Close { reply })?;
        self.join_thread()
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        if self.join.is_some() {
            // Joining waits for Close to finish, so the reply is not needed.
            let (reply_tx, _reply_rx) = oneshot::channel();
            let _ = self.cmd_tx.send(TargetCommand::Close { reply: reply_tx });
            let _ = self.wake.signal();
            let _ = self.join_thread();
        }
    }
}

fn sanitize_thread_name(name: &str) -> String {
    name.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .take(40)
        .collect()
}

pub(crate) fn allocate_tsih(counter: &mut u16) -> u16 {
    let tsih = *counter;
    *counter = counter.wrapping_add(1);
    if *counter == 0 {
        *counter = 1;
    }
    tsih
}

#[cfg(test)]
mod tests;
