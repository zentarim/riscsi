//! Commands sent from Main into a Target thread via the command channel.

use std::num::NonZeroU32;
use std::sync::Arc;

use riscsi_blockdev::{BlockDevice, BlockDeviceName};
use riscsi_iscsi::LoginResponse;
use riscsi_scsi::LunNumber;
use tokio::sync::oneshot;

use super::connection::IncomingConnection;
use super::{CommandWindow, SessionStatus, TargetError, TargetStatus};
use crate::runtime::GroupPortal;

/// Result returned to Main for mutating / query commands.
pub type CommandReply<T> = oneshot::Sender<Result<T, TargetError>>;

/// Commands accepted by the Target thread loop.
pub enum TargetCommand {
    /// The Command window of `tsih`, if it is a live Session of this
    /// initiator and ISID.
    SessionWindow {
        initiator_name: String,
        isid: [u8; 6],
        tpgt: u16,
        tsih: u16,
        reply: CommandReply<Option<CommandWindow>>,
    },
    /// Abort in-flight work, close descriptors, then stop the Target thread.
    Close {
        reply: CommandReply<()>,
    },
    AddLun {
        number: LunNumber,
        device: Option<(BlockDeviceName, Arc<dyn BlockDevice>)>,
        removable: bool,
        reply: CommandReply<()>,
    },
    CloseLun {
        number: LunNumber,
        reply: CommandReply<()>,
    },
    /// Close a LUN that nothing uses: no task on it, no copy that names it,
    /// no Registration, no prevention of medium removal and no format
    /// (ADR-0149).
    CloseIdleLun {
        number: LunNumber,
        reply: CommandReply<()>,
    },
    /// Put a Block Device into an unbound removable LUN (ADR-0100).
    InsertMedium {
        number: LunNumber,
        device: (BlockDeviceName, Arc<dyn BlockDevice>),
        reply: CommandReply<()>,
    },
    /// Take the Block Device out of a removable LUN.
    RemoveMedium {
        number: LunNumber,
        reply: CommandReply<()>,
    },
    /// Add a Connection and open its Session, with no login to answer.
    #[cfg(test)]
    AddConnection {
        incoming: IncomingConnection,
        reply: CommandReply<()>,
    },
    /// Settle a leading login: open its Session, send its final Login
    /// Responses, then add the Connection (ADR-0040).
    OpenSession {
        incoming: IncomingConnection,
        responses: Vec<LoginResponse>,
        reply: CommandReply<()>,
    },
    /// Settle a non-leading login and send its final Login Responses, then
    /// add the Connection to its Session (ADR-0090).
    JoinSession {
        incoming: IncomingConnection,
        responses: Vec<LoginResponse>,
        reply: CommandReply<()>,
    },
    Status {
        reply: CommandReply<TargetStatus>,
    },
    /// A snapshot of the live Normal Sessions and their Connections
    /// (ADR-0141).
    Sessions {
        reply: CommandReply<Vec<SessionStatus>>,
    },
    /// Replace the Running portals that reach the Target, with their
    /// Portal Group tags, which Normal Session SendTargets advertises, and
    /// the Target ports, which a REGISTER with ALL_TG_PT registers through
    /// (ADR-0046, ADR-0138). Main sends it after every portal change and
    /// every change of the Target's Portal Groups.
    SetPortals {
        portals: Arc<[GroupPortal]>,
        target_ports: Arc<[u16]>,
        reply: CommandReply<()>,
    },
    /// Replace the cap on the Target thread's I/O workers (ADR-0104).
    SetMaxIoWorkers {
        bounded: NonZeroU32,
        reply: CommandReply<()>,
    },
    /// Serve `capacity_bytes` for the Block Device `block_device`, which a
    /// rescan read (ADR-0131). The reply is the capacity the Target served
    /// before, when it changed; a Target that does not bind the device, or
    /// serves the size already, changes nothing.
    RescanCapacity {
        block_device: BlockDeviceName,
        capacity_bytes: u64,
        reply: CommandReply<Option<u64>>,
    },
}
