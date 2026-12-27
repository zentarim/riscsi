//! Target thread: inbox, event dispatch, and the state one [`IORing`] drives.

#[cfg(test)]
use std::cell::Cell;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use riscsi_blockdev::{
    BlockDevice, BlockDeviceName, BufferedIO, Error as IoError, IoBuf, LostFlag, Provisioning,
    TransferStep,
};
use riscsi_iscsi::{
    BHS_LENGTH, DEFAULT_TARGET_PORTAL_GROUP_TAG, DIGEST_LENGTH, Digest, Echoed,
    ISCSI_PROTOCOL_LEVEL, MAX_BURST_LENGTH, PduOpcode, R2tBurst, REJECT_REASON_DATA_DIGEST,
    REJECT_REASON_TOO_MANY_IMMEDIATE_COMMANDS, RESERVED_TTT, Residual, ScsiStatusFields,
    SessionKind, TMF_ABORT_TASK, TMF_ABORT_TASK_SET, TMF_CLEAR_TASK_SET, TMF_FUNCTION_COMPLETE,
    TMF_FUNCTION_REJECTED, TMF_LOGICAL_UNIT_RESET, TMF_LUN_DOES_NOT_EXIST, TMF_NOT_SUPPORTED,
    TMF_REASSIGNMENT_NOT_SUPPORTED, TMF_TARGET_COLD_RESET, TMF_TARGET_WARM_RESET,
    TMF_TASK_DOES_NOT_EXIST, TMF_TASK_REASSIGN, UnservedOpcode, bhs_buffer_len, bhs_cmd_sn,
    bhs_data_segment_length, bhs_exp_stat_sn, bhs_final, bhs_immediate, bhs_itt, bhs_lun,
    bhs_opcode, data_buffer_len, data_segment_padded_len, data_segment_read_len, digest_trailer,
    encode_data_in, encode_nop_in, encode_r2t, encode_reject, encode_scsi_response,
    encode_task_management_response, nop_in_advances_stat_sn, nop_in_echo_len, nop_out_ttt,
    scsi_command_expected_data_transfer_length, scsi_command_write, scsi_data_out_buffer_offset,
    scsi_data_out_data_sn, scsi_data_out_ttt, tmf_function, tmf_ref_cmd_sn,
    tmf_referenced_task_tag, validate_ffp_initiator_bhs,
};
use riscsi_scsi::{
    BASIC_PARAMETER_LIST_LEN, InquiryIdentityDefaults, LunNumber, STATUS_CHECK_CONDITION,
    STATUS_GOOD, STATUS_TASK_SET_FULL, SameCursor, SameStep, SenseData, UnmapRange,
    check_format_header, check_mode_select, format_ranges, lun_from_iscsi, lun_to_iscsi,
    parse_register_list, parse_unmap_parameter_list,
};
use uring::{
    Buffer, BufferRegionId, Buffers, Carried, CopyReport, IORing, IoResult, MAX_SEND_RANGES, OpFut,
    RegionSpec, Transfer, Transferred,
};

use super::attention::{Clearing, PendingAttentions, UnitAttention, same_kind};
use super::close::{
    Awaited, CloseCause, DataOutFault, HeaderFault, NopOutFault, QuietOn, RECEIVE_NOT_SCHEDULED,
    SEND_NOT_SCHEDULED, STAGE_MISMATCH, nop_out_fault,
};
use super::command::{CommandReply, TargetCommand};
use super::connection::{ConnectionAddress, IncomingConnection};
use super::copy_results::CopyResults;
use super::deferred::DeferredErrors;
use super::fence::{FenceStep, FenceWait, LuSet, ResponseFence, acknowledged, next_exp_stat_sn};
use super::ffp::{
    CommandContext, LunPresence, MediumRange, OPCODE_REPORT_LUNS, OPCODE_TEST_UNIT_READY,
    ParameterListKind, ParameterListTransfer, Plan, Respond, SequenceKind, StopFlush, TargetPort,
    WriteSameTransfer, command_fault, plan_command, task_attribute,
};
use super::lun::{DeviceSlot, FormatState, LuState, Lun, Medium, Power};
use super::nop::{NOPIN_PING_TTT, NOPIN_SOLICIT_TTT, NopOutClass, NopTick};
use super::registrations::{InitiatorPort, Nexus, Registrations};
use super::task::{
    Access, Attribute, InFlight, OpProgress, Reach, ReachStage, ScsiTask, TaskSlots, find_task,
};
use super::writeback::WritebackReports;
use super::{
    LunStatusEntry, MEDIUM_REGION_CAP, MediumStatus, SPARE_REGION_CAP, TargetError, TargetStatus,
};
use crate::runtime::GroupPortal;

mod batch;
mod command;
mod copy;
mod join;
mod lba_status;
mod lifecycle;
mod listing;
mod logout;
mod medium;
mod open;
mod order;
mod persistent_reserve;
mod ping;
mod response;
mod same;
mod sequence;
mod socket;
mod text;
mod tmf;

use self::batch::SendBatch;
use self::command::*;
use self::copy::*;
use self::lifecycle::*;
use self::listing::ListingNotes;
use self::medium::{FormatStart, MediumOp};
use self::order::*;
use self::ping::*;
use self::response::*;
use self::same::*;
use self::sequence::*;
use self::socket::*;
use crate::target::missing_lun::{MissingLunNote, MissingLunWarnings};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Continue,
    Stop,
}

#[cfg(test)]
mod io_trace {
    use std::cell::RefCell;
    use std::rc::Rc;

    /// One socket or medium completion recorded while a test is watching the Target thread.
    #[derive(Clone)]
    pub struct IoTrace {
        pub kind: &'static str,
        pub token: u64,
        pub transferred: usize,
        pub buffer_index: u32,
        pub bytes: Vec<u8>,
        /// The send carried more than one range: the PDU's data segment
        /// behind the header in `bytes`.
        pub joined: bool,
        /// Heap allocations on this thread when the socket completion is dispatched.
        pub allocs: u64,
        /// Payload copies noted on this thread when the socket completion is dispatched.
        pub copies: u64,
    }

    pub type IoRecorder = Rc<RefCell<dyn FnMut(IoTrace)>>;
}

#[cfg(test)]
pub(super) use io_trace::{IoRecorder, IoTrace};

const TARGET_SQ_ENTRIES: u32 = 256;
/// Where a SCSI Command BHS holds the operation code of its CDB.
const CDB_OPCODE: usize = 32;

/// The Target Transfer Tag of the R2T of the task at `task_index`. It names
/// the task's slot, so a Data-Out finds its task without a scan, and it is
/// never the reserved value.
fn write_ttt(task_index: usize) -> u32 {
    u32::try_from(task_index)
        .ok()
        .and_then(|slot| slot.checked_add(1))
        .filter(|ttt| *ttt != RESERVED_TTT)
        .unwrap_or(0)
}

/// The task slot a Target Transfer Tag of [`write_ttt`] names.
fn ttt_task(ttt: u32) -> Option<usize> {
    usize::try_from(ttt.checked_sub(1)?).ok()
}

/// Outcome of the Target thread's ring setup, sent back to Main.
pub(super) enum Started {
    Ready(uring::Wake),
    Failed(String),
}

pub(super) struct TargetThreadConfig {
    pub task_queue_length: usize,
    pub max_tcp_connections: usize,
    pub inquiry: InquiryIdentityDefaults,
    pub lun0_peripheral_type: u8,
    pub portals: Arc<[GroupPortal]>,
    /// The Target's `max_burst_length`: the bytes a medium buffer holds.
    pub max_burst_length: u32,
    /// The cap on this thread's I/O workers (ADR-0104).
    pub max_io_workers: NonZeroU32,
}

/// One Block Device bound on the Target, at its [`DeviceSlot`] (ADR-0081).
struct BufferedIoEntry {
    name: BlockDeviceName,
    io: BufferedIO,
    lun_refs: usize,
    /// The device's lost flag, read here without a call through the device
    /// (ADR-0109). A backend that finds no loss gets one that stays clear.
    lost: Arc<LostFlag>,
    /// The device is read-only, which is fixed while it exists, read here
    /// without a call through the device (ADR-0119).
    read_only: bool,
    /// The OPTIMAL UNMAP GRANULARITY its Block Limits reports, fixed while
    /// the device exists, read here without a call through the device.
    unmap_granularity_blocks: u32,
    /// The LOGICAL BLOCKS PER PHYSICAL BLOCK EXPONENT, fixed while the
    /// device exists (ADR-0132), read here without a call through the
    /// device.
    physical_block_exponent: u8,
    /// The MEDIUM ROTATION RATE, fixed while the device exists (ADR-0133),
    /// read here without a call through the device.
    rotation_rate: u16,
    /// The writeback errors this binding and its I_T_L Nexuses have yet to
    /// report (ADR-0124), for a backend that counts them.
    writeback: Option<WritebackReports>,
}

/// One Normal Session on the Target, addressed by its TSIH.
struct TargetSession {
    tsih: u16,
    initiator_name: String,
    isid: [u8; 6],
    /// The TPGT of the Target port its leading login came through. With the
    /// Initiator port, it names the Session's I_T nexus.
    tpgt: u16,
    /// Indexes of this Session's Connections in the Target's slot table.
    connections: Vec<usize>,
    /// The MaxConnections its leading login negotiated (ADR-0090).
    max_connections: u16,
    /// The MaxBurstLength its leading login negotiated: the most one Burst
    /// carries, on every Connection of the Session.
    max_burst_length: usize,
    /// The most Immediate data one command may carry: the FirstBurstLength
    /// its leading login agreed, or 0 when it agreed ImmediateData=No
    /// (ADR-0103). FirstBurstLength is at least 512, so 0 is never agreed.
    immediate_limit: u32,
    /// The `iSCSIProtocolLevel` its leading login agreed, which standard
    /// INQUIRY data reports in its iSCSI version descriptor (ADR-0111).
    iscsi_protocol_level: u8,
    /// The CHAP name its leading login authenticated, or `None`. Every
    /// Connection of the Session authenticated as the same (ADR-0130).
    chap_name: Option<String>,
    /// Connection reinstatements waiting for their old Connection to close.
    /// The Session stays while one waits, even with no Connection left.
    reinstating: usize,
    /// The Session is in Session closure: a Session reinstatement, a Logout
    /// that closes the Session or TARGET COLD RESET is closing it (ADR-0047,
    /// ADR-0090). No login finds it any more, and it goes with its last
    /// Connection.
    ending: bool,
    /// The next CmdSN this Session expects. CmdSN is numbered per Session,
    /// across all its Connections (RFC 7143 4.2.2.1, ADR-0090).
    exp_cmd_sn: u32,
    /// Configured LUNs for this I_T, one I_T_L each. Scanned by LUN number.
    itl: Vec<LunNumber>,
    /// The I_T_L Nexuses holding a prevention of medium removal. Dropped with
    /// the Session, which is the I_T nexus loss that ends them (SBC-3 5.9).
    prevented: Vec<LunNumber>,
    /// Unit attention conditions, each on one of `itl`. A new Session has
    /// POWER ON OCCURRED on each (ADR-0128).
    attentions: PendingAttentions,
    /// How many commands the Command window holds: the Target's
    /// `task_queue_length`.
    window: u32,
    /// Commands of this Session from admission until their status, or the
    /// end that aborts them, is on the socket, less the immediate ones:
    /// `ConnectionSlot::immediate_command` holds those (ADR-0094).
    in_flight: u32,
    /// PDUs held ahead of a CmdSN gap, and CmdSNs that count as received with
    /// no PDU (ADR-0093). At most one for each CmdSN of the Command window.
    ahead: Vec<HeldAhead>,
    /// Functions of this Session on a set of tasks that wait for the commands
    /// below their CmdSN (RFC 7143 4.2.3.3).
    function_waits: Vec<FunctionWait>,
}

impl TargetSession {
    /// The I_T nexus of this Session.
    fn nexus(&self) -> Nexus<'_> {
        Nexus {
            port: InitiatorPort {
                name: &self.initiator_name,
                isid: self.isid,
            },
            tpgt: self.tpgt,
        }
    }
}

/// One Connection of the Target thread, found by its index in the
/// connection table on every PDU and command.
///
/// Mind the size when adding a field. Indexing computes `index * size`: a
/// size such as 1016 takes one three-operand `imul`, but a power of two
/// such as 1024 takes `mov` and `shl`, since `shl` overwrites its operand,
/// and 1032 takes a `lea` on top of those. Each extra instruction repeats
/// in every function that indexes the table, about 30 per command, and the
/// CPU gate counts it as a regression although the shift is no slower
/// (ADR-0083).
struct ConnectionSlot {
    address: ConnectionAddress,
    /// This Connection's Session, as its index in the Target's Session table.
    session: usize,
    /// The Target port of its Session, which INQUIRY names.
    target_port: TargetPort,
    fd: Option<OwnedFd>,
    header_region: BufferRegionId,
    data_region: BufferRegionId,
    /// The region of this Connection's one Receive buffer (ADR-0041).
    receive_region: BufferRegionId,
    header_digest: Digest,
    data_digest: Digest,
    /// What this Connection receives, and what its data buffers hold.
    max_recv_data_segment_length: usize,
    /// Its Session's MaxBurstLength.
    max_burst_length: usize,
    /// Its Session's `immediate_limit`.
    immediate_limit: u32,
    /// Its Session's `iscsi_protocol_level`.
    iscsi_protocol_level: u8,
    /// The largest data segment the initiator can receive, as declared at
    /// Login or by a later MaxRecvDataSegmentLength (RFC 7143 13.12). A PDU
    /// copied into a data buffer holds no more than that buffer, while one
    /// sent from the IoBuf of a read can carry this much (ADR-0042).
    send_limit: usize,
    stat_sn: u32,
    /// The highest ExpStatSN this Connection has acknowledged (`fence`).
    exp_stat_sn: u32,
    /// How many of the Target's commands (`TargetThreadState::commands`)
    /// belong to this Connection.
    live_commands: u32,
    /// The tag of this Connection's immediate SCSI Command in flight. It
    /// takes no place in the Command window (ADR-0094).
    immediate_command: Option<u32>,
    /// The Data-In and status of one command, while a PDU of it is still to
    /// go on the socket, or something follows its status there.
    sending: Option<SendRun>,
    receive: Option<InflightPdu>,
    /// The Receive buffer while no READ into it is in flight, and the bytes
    /// in it not yet taken.
    incoming: Incoming,
    /// The BHS of the PDU whose data segment is being received.
    parked_header: Option<[u8; BHS_LENGTH]>,
    /// The ring's send of what a direct send left over (ADR-0152).
    transmit: Option<InflightPdu>,
    /// Socket futures stored here, or awaited by a connection task that was
    /// aborted.
    inflight_sockets: u32,
    /// Close has started. Do not arm or resume a PDU transfer.
    closing: bool,
    /// Its ping, and the count of its socket completions that the ping
    /// clock looks at (ADR-0148).
    nop: super::nop::NopPing,
    /// The ping clock found this Connection's wait over (ADR-0148).
    nop_due: bool,
    /// The ring sends what a direct send left over, or a data segment without
    /// copying it. No PDU goes on the socket until it has.
    rest_on_ring: bool,
    /// Whether the kernel copies this Connection's zero-copy sends after all,
    /// which ends them (ADR-0154).
    copy_report: CopyReport,
    /// The PDU first in the Receive buffer has to wait: a second request of
    /// one kind before the first has its answer on the socket (RFC 7143
    /// 4.2.2.1), any PDU while a Reject waits in the Transmit queue, or any
    /// PDU after an accepted Logout Request. Nothing behind it is taken and
    /// no READ is armed until it has been taken, so PDUs stay in order.
    held: bool,
    /// The Transmit queue: PDUs that wait for the socket, oldest first. A
    /// status behind the Response Fence of its LU waits here too, and what
    /// is behind it passes.
    outgoing: VecDeque<Outgoing>,
    /// ABORT TASK whose task still has a Ring operation running.
    pending_abort: Option<PendingAbort>,
    /// The function that aborts a set of tasks, until its fence clears (ADR-0075).
    fence: Option<ResponseFence>,
    /// The StatSN each other Connection of the Session must see acknowledged
    /// before this one's function answers (RFC 7143 11.6.1), taken when its
    /// tasks have ended. `None` until then.
    ack_marks: Option<Vec<(ConnectionAddress, u32)>>,
    /// A function on another Connection of the Session waits for this one's
    /// acknowledgement, so a solicit is due here.
    solicit_due: bool,
    /// A status that told this Third-party Session of aborted tasks, on each LU
    /// until its acknowledgement (ADR-0078).
    attention_fences: Vec<ResponseFence>,
    /// Another Session's CLEAR TASK SET took a task here, and this Connection's
    /// turn has yet to end it.
    cleared_tasks_due: bool,
    /// An aborted task left MaxCmdSN changed with no status to carry it.
    window_update_due: bool,
    /// This Connection closes while it holds commands of the Session in
    /// flight, so the Session's other Connections carry the window once it
    /// has gone (ADR-0090).
    holds_window: bool,
    /// Logout that closes this Connection, once the Request has been accepted.
    logout: Option<logout::PendingLogout>,
    /// Aborted tasks whose Data-Out may still arrive.
    aborted: AbortedTags,
    /// The open Negotiation sequence, if any, and the Target Transfer Tags
    /// its Text Responses carry (`text.rs`).
    text: riscsi_iscsi::TextNegotiation,
    /// A held command may go on, and this Connection's turn must start it.
    kicked: bool,
    /// Wakes the turn that is polling this Connection.
    turn_waker: Option<Waker>,
    /// The PDUs that go on the socket together (ADR-0152).
    batch: SendBatch,
    /// The task slots of this Connection's commands with a medium transfer
    /// in [`TargetThreadState::transfers`], which its turn polls. Its
    /// capacity is the task queue length, so it never allocates.
    medium_ops: Vec<usize>,
}

/// One PDU in a Connection's Transmit queue. Its sequence numbers are set
/// when it goes on the socket, not when it is queued.
enum Outgoing {
    /// A command's status, behind its Data-In when it has any. A status
    /// that waits on a Response Fence holds no IoBuf.
    Status {
        admitted: Admitted,
        response: Respond,
        admission: bool,
        data_in: DataIn,
        after: AfterSend,
    },
    /// The R2T of the collecting command at `task_index`, while it is the
    /// command of that tag.
    R2t {
        task_index: usize,
        itt: u32,
    },
    TaskManagement {
        itt: u32,
        response: u8,
    },
    /// The answer to an initiator's ping, with the data it echoes.
    NopIn {
        itt: u32,
        payload: Vec<u8>,
    },
    /// The Target's own ping, which waits here behind a send that has not
    /// finished (ADR-0148).
    Ping,
    /// The Reject of the PDU that `header` came in.
    Reject {
        reason: u8,
        header: [u8; BHS_LENGTH],
    },
    Text(text::TextReply),
}

/// The tags of tasks aborted on one Connection, whose Data-Out may still be
/// on the wire, oldest first. It holds at most one per task slot, and the
/// oldest goes to make room.
struct AbortedTags {
    tags: Vec<u32>,
    limit: usize,
}

impl AbortedTags {
    fn new(limit: usize) -> Self {
        let limit = limit.max(1);
        Self {
            tags: Vec::with_capacity(limit),
            limit,
        }
    }

    fn insert(&mut self, itt: u32) {
        if self.contains(itt) {
            return;
        }
        if self.tags.len() == self.limit {
            self.tags.remove(0);
        }
        self.tags.push(itt);
    }

    fn contains(&self, itt: u32) -> bool {
        self.tags.contains(&itt)
    }

    /// A new command took the tag, so its Data-Out is that command's.
    fn forget(&mut self, itt: u32) {
        if let Some(position) = self.tags.iter().position(|tag| *tag == itt) {
            self.tags.remove(position);
        }
    }
}

#[derive(Clone, Copy)]
struct PendingAbort {
    task_index: usize,
    tmf_itt: u32,
}

/// One in-flight socket transfer: a receive into one buffer, or the ring's
/// send of what a direct send left over (ADR-0152).
struct InflightPdu {
    /// Sequence of this submission. A resumed short transfer gets a new one.
    token: u64,
    future: OpFut<Transferred>,
    role: BufferRole,
    offset: usize,
    remaining: usize,
}

/// The data segment of a PDU on its way to the socket: `len` bytes from
/// `start` in `buffer`, a Connection PDU buffer or the IoBuf of a read
/// (ADR-0087).
pub(super) struct Segment {
    pub(super) buffer: Buffer,
    pub(super) start: usize,
    pub(super) len: usize,
}

/// Give back what one socket transfer held: the buffer of a read or write,
/// or every buffer of a send.
fn give_back_transferred(ring: &IORing, result: Transferred) {
    match result.carried {
        Carried::Buffer(buffer) => ring.give_back(buffer),
        Carried::Ranges(mut ranges) => ring.give_back_ranges(&mut ranges),
    }
}

/// The close of one Connection's socket.
struct TrackedClose {
    future: OpFut<()>,
    parked: Rc<RefCell<ParkedClose>>,
    address: ConnectionAddress,
}

struct SocketDone {
    direction: PduDirection,
    role: BufferRole,
    offset: usize,
    remaining: usize,
    result: Transferred,
}

enum Wakeup {
    Socket {
        index: usize,
        token: u64,
        done: SocketDone,
    },
    /// The ping clock found this Connection's wait over.
    Nop {
        index: usize,
    },
    Scsi(ScsiDone),
    Closed(TrackedClose),
    /// A command held on this Connection may go on.
    Kick {
        index: usize,
    },
    /// A Background operation may go on.
    BackgroundKick,
    Idle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PduDirection {
    Receive,
    Transmit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BufferRole {
    /// The Receive buffer, which a READ fills with whatever bytes have
    /// arrived.
    Incoming,
    /// The ranges of a send, not one buffer: what a direct send left over.
    Rest,
    /// The data segment of a Data-In, which the ring sends without copying it
    /// (ADR-0154).
    ZeroCopy,
    /// A data segment in a Connection PDU buffer.
    Data,
    /// The bytes of a Data-Out, received straight into the IoBuf of the
    /// command that collects them (ADR-0136).
    Collect,
    /// The Immediate data of a write, received straight into an IoBuf taken
    /// for it when its header was read (ADR-0136).
    Immediate,
}

impl BufferRole {
    /// The buffer is an IoBuf, which a receive reaches by address.
    fn is_iobuf(self) -> bool {
        matches!(self, Self::Collect | Self::Immediate)
    }
}

/// The size of a Connection's Receive buffer. The bytes of a data segment
/// that arrive in it are copied once, so it stays small next to a large
/// write's data, which is received straight into its IoBuf (ADR-0136).
const RECEIVE_BUFFER_LEN: usize = 16 * 1024;

/// The buffers of a Connection's data-segment region: one for the PDU being
/// received and one for the PDU on the socket, since a Connection has at most
/// one incoming and one outgoing PDU transfer (ADR-0040, ADR-0041).
const DATA_SEGMENT_BUFFERS: usize = 2;

/// A Connection's Receive buffer and the bytes `start..end` in it that have
/// arrived and not been taken. The buffer is `None` while a READ into it is
/// in flight, and once the Connection has given it back.
#[derive(Default)]
struct Incoming {
    buffer: Option<Buffer>,
    start: usize,
    end: usize,
    /// The PDUs in the buffer are being taken. A PDU that asks for the
    /// next one leaves it to that loop.
    parsing: bool,
}

struct SocketRequest {
    role: BufferRole,
    offset: usize,
    remaining: usize,
}

/// Who hears that a Block Device has unbound.
enum DetachWaiter {
    /// The control client that destroyed its last LUN.
    Reply(CommandReply<()>),
    /// A close of the whole Target, which counts it among what it waits for.
    Parked(Rc<RefCell<ParkedClose>>),
}

/// A Block Device unbound after its flush, and how that went.
struct Detached {
    waiter: DetachWaiter,
    result: Result<(), String>,
}

struct ParkedClose {
    reply: Option<CommandReply<()>>,
    left: usize,
    stop: bool,
}

enum WaitKind {
    Shutdown,
    /// `lun destroy`, or `lun remove_medium`, waits for the tasks on this LUN.
    Lun(u64, Cutoff),
    Connection(ConnectionAddress),
}

/// Why a command lost its LU under it, which says how it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Cutoff {
    /// `lun destroy`: the logical unit is gone (ADR-0089).
    #[default]
    Destroyed,
    /// `lun remove_medium`: the logical unit stays, with no medium (ADR-0100).
    Unbound,
}

impl Cutoff {
    /// The sense a command cut off this way ends with.
    pub(super) fn sense(self) -> SenseData {
        match self {
            Self::Destroyed => SenseData::logical_unit_not_supported(),
            Self::Unbound => SenseData::medium_not_present(),
        }
    }
}

struct AbortWait {
    kind: WaitKind,
    tasks_left: usize,
    sockets_left: usize,
    reply: CommandReply<()>,
    stop: bool,
}

/// What drives a command: the Connection at an index of the Target's slot
/// table, or the Background turn, once its status has gone out and no
/// Connection owns it (ADR-0099).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner(usize);

impl Owner {
    /// No Connection is at this index, so whatever is sent there is dropped.
    const BACKGROUND: Self = Self(usize::MAX);

    const fn of(index: usize) -> Self {
        Self(index)
    }

    /// Whether the Connection at `index` owns the command.
    fn is(self, index: usize) -> bool {
        self.0 == index
    }

    fn connection(self) -> Option<usize> {
        (self != Self::BACKGROUND).then_some(self.0)
    }

    fn is_background(self) -> bool {
        self == Self::BACKGROUND
    }

    /// The Connection's index, or one no Connection has for the Background
    /// turn. Only paths no Background operation reaches read it.
    fn slot(self) -> usize {
        self.0
    }
}

impl From<usize> for Owner {
    fn from(index: usize) -> Self {
        Self::of(index)
    }
}

/// A command of the Target, at the slot of its task.
struct LiveCommand {
    task_index: usize,
    /// Its Connection, or the Background turn.
    connection: Owner,
    itt: u32,
    lun: [u8; 8],
    edtl: u32,
    stage: LiveStage,
}

enum LiveStage {
    Collecting(CollectWrite),
    /// Its LUN was destroyed while it collected Data-Out (ADR-0089).
    Discarding(DiscardData),
    Medium(MediumKind),
}

/// The Data-In bytes of a command, sent from where they already are.
enum DataIn {
    /// Bytes the planner built, or a read's bytes once copied out.
    Bytes(Vec<u8>),
    /// The first `len` bytes of the IoBuf a read filled (ADR-0087).
    Medium { buffer: IoBuf, len: usize },
    /// The IoBuf of `Medium` is on the socket, in the send of one of its
    /// Data-In PDUs, and comes back with that send (ADR-0087).
    Lent { len: usize },
}

impl DataIn {
    /// The bytes, unless the IoBuf that holds them is on the socket.
    fn as_slice(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            Self::Medium { buffer, len } => Some(&buffer.as_slice()[..*len]),
            Self::Lent { .. } => None,
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Medium { len, .. } | Self::Lent { len } => *len,
        }
    }

    /// Whether the bytes are in an IoBuf, which their Data-In PDUs can be
    /// sent from (ADR-0087).
    fn in_iobuf(&self) -> bool {
        matches!(self, Self::Medium { .. })
    }

    /// Hand the IoBuf to the send of one Data-In PDU. Only `Medium` has one.
    fn lend(&mut self) -> Option<Buffer> {
        let Self::Medium { len, .. } = *self else {
            return None;
        };
        let Self::Medium { buffer, .. } = std::mem::replace(self, Self::Lent { len }) else {
            return None;
        };
        Some(buffer.into_buffer())
    }

    /// Take back the IoBuf a send held. Refused unless it is out.
    fn take_back(&mut self, buffer: Buffer) -> Result<(), Buffer> {
        let Self::Lent { len } = *self else {
            return Err(buffer);
        };
        *self = Self::Medium {
            buffer: IoBuf::from_buffer(buffer),
            len,
        };
        Ok(())
    }

    /// Return the IoBuf, if this holds it. One on the socket comes back
    /// with its send, which gives it back.
    fn release(self, ring: &IORing) {
        if let Self::Medium { buffer, .. } = self {
            buffer.release(ring);
        }
    }

    /// Return the IoBuf to its region and keep no bytes, for a Data-In that
    /// will never be sent.
    fn give_back(&mut self, ring: &IORing) {
        std::mem::replace(self, Self::Bytes(Vec::new())).release(ring);
    }

    /// Copy the bytes out of the IoBuf and return it to its region, so that
    /// a status the Response Fence holds back keeps no medium buffer while
    /// it waits on the initiator.
    fn copy_out(&mut self, ring: &IORing) {
        if !matches!(self, Self::Medium { .. }) {
            return;
        }
        let Self::Medium { buffer, len } = std::mem::replace(self, Self::Bytes(Vec::new())) else {
            return;
        };
        let bytes = &buffer.as_slice()[..len];
        command::copy_note(bytes.len());
        *self = Self::Bytes(bytes.to_vec());
        buffer.release(ring);
    }
}

enum AfterSend {
    Nothing,
    /// The status was the GOOD of a stop or SYNCHRONIZE CACHE with
    /// `IMMED=1`. Flush after it.
    Flush(DeviceSlot, ImmediateFlush),
    /// The status was the answer to a FORMAT UNIT with `IMMED=1`. The format
    /// runs on the Background turn once it is on the socket (ADR-0099).
    Format(Box<FormatAfter>),
}

impl AfterSend {
    /// Whether the task keeps its slot past the start of its status.
    fn keeps_task(&self) -> bool {
        matches!(self, Self::Flush(..) | Self::Format(_))
    }

    fn release(self, ring: &IORing) {
        if let Self::Format(format) = self {
            release_readback(ring, format.zeros);
        }
    }

    /// Give a format's buffer of zeros back, so that its Block Device can
    /// unbind while the status is still on its way. Only shutdown does, and
    /// the format then never runs.
    fn give_back_zeros(&mut self, ring: &IORing) {
        if let Self::Format(format) = self {
            release_readback(ring, format.zeros.take());
        }
    }
}

/// A format whose GOOD is queued or on the socket.
struct FormatAfter {
    device: DeviceSlot,
    capacity_blocks: u64,
    /// The buffer of zeros a fully provisioned LU writes.
    zeros: Option<IoBuf>,
}

/// A FORMAT UNIT with `IMMED=1` on the Background turn, at the slot of its
/// task. Its I_T_L takes the deferred error of a failure (ADR-0085) while its
/// Session lasts.
struct BackgroundFormat {
    task_index: usize,
    tsih: Option<u16>,
}

/// One command's Data-In and status on a Connection's socket. Nothing else
/// goes on the socket until they have all gone, so another command's Data-In
/// never interleaves with them. A run whose status is in the Send batch ends
/// there, unless something follows that status. `data_in` is the command's
/// Data-In, of which the bytes before `buffer_offset` are packetized.
struct SendRun {
    admitted: Admitted,
    /// The status is on the socket, so the command is no longer in flight.
    current_is_status: bool,
    data_in: DataIn,
    buffer_offset: u32,
    next_data_sn: u32,
    status: u8,
    residual: Residual,
    after: AfterSend,
}

impl SendRun {
    fn release(self, ring: &IORing) {
        self.data_in.release(ring);
        self.after.release(ring);
    }
}

struct CollectWrite {
    /// The IoBuf the bytes go to. `None` while a receive of a Data-Out's
    /// bytes holds it, which gives it back when it completes (ADR-0136).
    medium: Option<IoBuf>,
    filled: usize,
    total: usize,
    /// Where the Burst of the last R2T ends, at most MaxBurstLength past
    /// where it starts. [`TargetThreadState::start_r2t`] sets the first. A
    /// `u32` keeps the record small, which every Stage moves, and a Burst
    /// ends inside the medium buffer, far below 4 GiB (ADR-0048).
    burst_end: u32,
    /// The DataSN the next Data-Out of the Burst carries. Each Burst starts
    /// at 0 (RFC 7143 11.7.5).
    next_data_sn: u32,
    /// The R2TSN of the R2T that solicits the current Burst, from 0 for the
    /// command's first (RFC 7143 11.8.3).
    r2t_sn: u32,
    ttt: u32,
    fua: bool,
    lba: u64,
    device: DeviceSlot,
    residual: Residual,
    /// A Data-Out failed its Data-Digest, so the collected bytes are not used.
    digest_failed: bool,
    purpose: Collected,
    /// Taken with `medium`, for the read back of `BYTCHK=1` or the read the
    /// collected bytes wait for.
    readback: Option<IoBuf>,
}

/// What collected Data-Out is for. One field holds all three, which keeps
/// the record small.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Collected {
    /// Guest data that a write puts on the medium.
    Write,
    /// A parameter list, not guest data.
    ParameterList(ParameterListKind),
    /// Bytes that act only once their range is read.
    ReadFirst(ReadFirst),
}

/// Collected Data-Out that acts only once its range is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadFirst {
    /// An Uninterrupted sequence (ADR-0071).
    Sequence(SequenceKind),
    /// VERIFY with a byte check: the Data-Out is compared with each run of
    /// as many of the `read` bytes, and nothing is written. A `u32` keeps the
    /// record small, and the range fits in the medium buffer (ADR-0048).
    Verify { read: u32 },
}

impl CollectWrite {
    /// Where the Burst of the last R2T ends.
    fn burst_end(&self) -> usize {
        self.burst_end as usize
    }

    fn release(self, ring: &IORing) {
        release_readback(ring, self.medium);
        release_readback(ring, self.readback);
    }

    /// Give the buffers back and keep only where the sequence stands.
    fn discard(self, ring: &IORing, cutoff: Cutoff) -> DiscardData {
        let discard = DiscardData {
            filled: self.filled,
            end: self.burst_end(),
            next_data_sn: self.next_data_sn,
            r2t_sn: self.r2t_sn,
            ttt: self.ttt,
            cutoff,
        };
        self.release(ring);
        discard
    }
}

/// Where the Data-Out sequence of a command whose LUN was destroyed or
/// unbound stands. Its bytes are not kept, and the F bit ends it (ADR-0089).
/// Only the Burst already solicited is read.
#[derive(Default)]
struct DiscardData {
    filled: usize,
    /// Where that Burst ends.
    end: usize,
    next_data_sn: u32,
    /// The R2TSN of the R2T that solicits that Burst.
    r2t_sn: u32,
    ttt: u32,
    cutoff: Cutoff,
}

fn release_readback(ring: &IORing, readback: Option<IoBuf>) {
    if let Some(readback) = readback {
        readback.release(ring);
    }
}

enum MediumKind {
    Read {
        total: usize,
        residual: Residual,
    },
    Write {
        device: DeviceSlot,
        residual: Residual,
    },
    Flush {
        device: DeviceSlot,
        residual: Residual,
        after: AfterFlush,
    },
    Unmap {
        device: DeviceSlot,
        ranges: Vec<UnmapRange>,
        next: usize,
        residual: Residual,
        /// These ranges are a format, not a guest UNMAP.
        format: bool,
        /// A range kept its host space, and the log says so.
        warned: bool,
    },
    /// FORMAT UNIT, until every older command on the LU has finished.
    FormatDraining {
        device: DeviceSlot,
        capacity_blocks: u64,
        residual: Residual,
        /// The buffer of zeros a fully provisioned LU writes.
        zeros: Option<IoBuf>,
    },
    /// A command held until the tasks it must wait for have ended (ADR-0071,
    /// ADR-0092). It has no Ring operation.
    Waiting(Deferred),
    /// COMPARE AND WRITE or ORWRITE, while its read runs.
    Sequence {
        device: DeviceSlot,
        residual: Residual,
        lba: u64,
        /// Bytes read and written on the medium.
        bytes: usize,
        kind: SequenceKind,
        fua: bool,
        /// The Data-Out bytes, until the read gives way to the write.
        data: Option<IoBuf>,
    },
    /// WRITE SAME, from its first step to its last.
    WriteSame {
        device: DeviceSlot,
        residual: Residual,
        cursor: SameCursor,
        /// The repeated block, while no write holds it.
        block: Option<IoBuf>,
        /// These writes are a format of a fully provisioned LU.
        format: bool,
    },
    /// VERIFY with a byte check, while its read runs.
    VerifyCompare {
        residual: Residual,
        /// Bytes of Data-Out in `data`.
        data_bytes: usize,
        /// Bytes read from the medium.
        read_bytes: usize,
        /// The Data-Out bytes, until the compare.
        data: Option<IoBuf>,
    },
    /// EXTENDED COPY, from its first piece to its last (ADR-0113).
    Copy(Box<CopyJob>),
    /// GET LBA STATUS (16), while it looks at the Block Device's map
    /// (ADR-0114).
    LbaStatus(super::ffp::LbaStatusPlan),
    /// WRITE AND VERIFY with `BYTCHK=1`, from the write to the compare.
    WriteVerify {
        device: DeviceSlot,
        residual: Residual,
        lba: u64,
        total: usize,
        /// The guest bytes, once the write has given them back.
        written: Option<Buffer>,
        /// The empty buffer, until the read back takes it.
        readback: Option<IoBuf>,
    },
}

/// What ends a flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterFlush {
    Respond,
    /// As `Respond`, and while it runs a START is refused (SBC-3 5.23).
    RespondToStop,
    /// As `Respond`, and it ends a format.
    RespondToFormat,
    /// The status already went out (`IMMED=1`), so nothing is sent.
    Silent(ImmediateFlush),
}

/// The command whose `IMMED=1` GOOD went out ahead of its flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImmediateFlush {
    StartStopUnit,
    SynchronizeCache,
}

impl ImmediateFlush {
    const fn command(self) -> &'static str {
        match self {
            Self::StartStopUnit => "START STOP UNIT",
            Self::SynchronizeCache => "SYNCHRONIZE CACHE",
        }
    }
}

/// The Immediate data of the SCSI Command being delivered, until that
/// command copies it into its medium buffer or ends without it (ADR-0103).
enum ImmediateSegment {
    /// Still in the data buffer it was read into, on the Connection at
    /// `connection`. A close of that Connection gives the buffer back first,
    /// since its region cannot go while the buffer is out (ADR-0041).
    Read {
        connection: usize,
        buffer: Buffer,
        len: usize,
    },
    /// Copied when its command was held ahead of a CmdSN gap (ADR-0093).
    Held(Vec<u8>),
    /// The first `len` bytes of an IoBuf taken when the header was read, and
    /// received straight into it (ADR-0136).
    Medium { buffer: IoBuf, len: usize },
    /// `len` bytes already in the IoBuf of the command being delivered,
    /// which took that IoBuf out of `Medium`.
    InPlace { len: usize },
}

impl ImmediateSegment {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Read { buffer, len, .. } => buffer.as_slice().get(..*len).unwrap_or_default(),
            Self::Held(bytes) => bytes,
            Self::Medium { buffer, len } => buffer.as_slice().get(..*len).unwrap_or_default(),
            Self::InPlace { .. } => &[],
        }
    }

    fn release(self, ring: &IORing) {
        match self {
            Self::Read { buffer, .. } => ring.give_back(buffer),
            Self::Medium { buffer, .. } => buffer.release(ring),
            Self::Held(_) | Self::InPlace { .. } => {}
        }
    }
}

struct TargetThreadState {
    inquiry: InquiryIdentityDefaults,
    lun0_peripheral_type: u8,
    pdu_buffer_depth: usize,
    task_queue_length: usize,
    /// The Target's `max_burst_length`, which sizes every medium buffer
    /// (ADR-0048).
    max_burst_length: usize,
    luns: Vec<Option<Lun>>,
    buffered_ios: Vec<Option<BufferedIoEntry>>,
    sessions: Vec<Option<TargetSession>>,
    /// Non-leading logins that reinstate a Connection, until it has closed.
    pending_joins: Vec<join::PendingJoin>,
    /// Leading logins waiting for the Session they reinstate to end, and
    /// those queued behind them, in arrival order (ADR-0047).
    pending_opens: Vec<open::PendingOpen>,
    /// Connections whose function waits on other Connections' ExpStatSN
    /// (`ack_marks`). An entry may be stale: its marks are checked first.
    ack_waiters: Vec<usize>,
    /// Deferred errors of every Session, nearly always none (ADR-0085).
    deferred_errors: DeferredErrors,
    /// What RECEIVE COPY RESULTS reports of the copies that have ended, on
    /// every I_T_L of the Target (ADR-0113).
    copy_results: CopyResults,
    /// The Registrations of every LUN, kept apart from the Sessions between
    /// their ports (ADR-0117).
    registrations: Registrations,
    /// The TPGT of each Target port of the Target, which a REGISTER with
    /// ALL_TG_PT registers through (ADR-0117), as Main last pushed them.
    target_ports: Arc<[u16]>,
    connections: Vec<Option<ConnectionSlot>>,
    /// The Connections with a Send batch, by index. One may be listed after
    /// its batch has gone.
    batched: Vec<usize>,
    /// What `session list` reports of each Session and Connection slot, and
    /// no command reads (ADR-0141).
    listing: ListingNotes,
    /// The Missing LUNs each Session slot has warned about (ADR-0143).
    missing_luns: MissingLunWarnings,
    tasks: TaskSlots,
    /// What each task's command is doing, at the slot of its task.
    commands: Vec<Option<LiveCommand>>,
    /// The medium transfer of each task that has one, at the slot of its
    /// task (ADR-0057).
    transfers: Vec<Option<MediumOp>>,
    /// The task slots of Background operations with a medium transfer.
    background_ops: Vec<usize>,
    connection_tasks: Vec<Option<uring::JoinHandle<()>>>,
    closes: Vec<TrackedClose>,
    /// Block Devices flushing before they unbind.
    detaches: Vec<uring::JoinHandle<Detached>>,
    closing: bool,
    stop_requested: bool,
    next_seq: u64,
    aborts: Vec<AbortWait>,
    /// Commands held until they may go on. Non-zero makes each turn check them.
    commands_waiting: usize,
    /// The next value of [`ScsiTask::order`]. A task set up with none is
    /// older than every admitted one.
    next_task_order: u64,
    /// Formats waiting for older commands. Non-zero makes each turn check them.
    formats_draining: usize,
    /// Formats with `IMMED=1` whose GOOD has gone out, nearly always none.
    background: Vec<BackgroundFormat>,
    /// A Background operation may go on, and the Background turn must start
    /// it.
    background_kicked: bool,
    /// Wakes the Background turn.
    background_waker: Option<Waker>,
    /// The Background turn, until shutdown.
    background_turn: Option<uring::JoinHandle<()>>,
    ping_clock: PingClock,
    /// The task that ticks [`Self::ping_clock`], until shutdown.
    ping_clock_task: Option<uring::JoinHandle<()>>,
    cmd_rx: Receiver<TargetCommand>,
    #[cfg(test)]
    recorder: Option<IoRecorder>,
    /// The Running portals that reach the Target, with their Portal Group
    /// tags, as Main last pushed them (ADR-0046, ADR-0138).
    portals: Arc<[GroupPortal]>,
    /// The Immediate data of the SCSI Command being delivered, if any.
    immediate: Option<ImmediateSegment>,
}

impl TargetThreadState {
    fn new(config: TargetThreadConfig, cmd_rx: Receiver<TargetCommand>) -> Self {
        let pdu_buffer_depth = config.task_queue_length + 1;
        Self {
            inquiry: config.inquiry,
            lun0_peripheral_type: config.lun0_peripheral_type,
            pdu_buffer_depth,
            task_queue_length: config.task_queue_length,
            max_burst_length: config.max_burst_length as usize,
            luns: vec![Some(Lun::administrative())],
            buffered_ios: Vec::new(),
            sessions: (0..config.max_tcp_connections).map(|_| None).collect(),
            pending_joins: Vec::new(),
            pending_opens: Vec::new(),
            ack_waiters: Vec::new(),
            deferred_errors: DeferredErrors::default(),
            copy_results: CopyResults::default(),
            registrations: Registrations::default(),
            target_ports: Arc::from([DEFAULT_TARGET_PORTAL_GROUP_TAG]),
            connections: (0..config.max_tcp_connections).map(|_| None).collect(),
            batched: Vec::with_capacity(config.max_tcp_connections),
            listing: ListingNotes::new(config.max_tcp_connections),
            missing_luns: MissingLunWarnings::new(config.max_tcp_connections),
            tasks: TaskSlots::new(config.task_queue_length),
            commands: (0..config.task_queue_length).map(|_| None).collect(),
            transfers: (0..config.task_queue_length).map(|_| None).collect(),
            background_ops: Vec::with_capacity(config.task_queue_length),
            connection_tasks: (0..config.max_tcp_connections).map(|_| None).collect(),
            closes: Vec::new(),
            detaches: Vec::new(),
            closing: false,
            stop_requested: false,
            next_seq: 1,
            aborts: Vec::new(),
            commands_waiting: 0,
            next_task_order: 1,
            formats_draining: 0,
            background: Vec::new(),
            background_kicked: false,
            background_waker: None,
            background_turn: None,
            ping_clock: PingClock::default(),
            ping_clock_task: None,
            cmd_rx,
            #[cfg(test)]
            recorder: None,
            portals: config.portals,
            immediate: None,
        }
    }

    fn on_inbox(&mut self, ring: &IORing) -> Step {
        let mut stop = self.reap_detaches() == Step::Stop;
        loop {
            match self.cmd_rx.try_recv() {
                Ok(command) => {
                    if self.handle_command(ring, command) == Step::Stop {
                        stop = true;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.stop_requested = true;
                    stop = true;
                    break;
                }
            }
        }
        if (stop || self.stop_requested) && !self.busy() {
            Step::Stop
        } else {
            Step::Continue
        }
    }

    fn busy(&self) -> bool {
        !self.aborts.is_empty()
            || !self.closes.is_empty()
            || !self.detaches.is_empty()
            || self.transfers.iter().any(Option::is_some)
    }

    fn alloc_seq(&mut self) -> u64 {
        let value = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        value
    }

    fn handle_command(&mut self, ring: &IORing, command: TargetCommand) -> Step {
        match command {
            TargetCommand::Close { reply } => self.begin_shutdown(ring, reply, true),
            TargetCommand::AddLun {
                number,
                device,
                removable,
                reply,
            } => {
                let Some(reply) = self.refuse_if_closing(reply) else {
                    return Step::Continue;
                };
                let result = self.add_lun(ring, number, device, removable);
                let _ = reply.send(result);
                Step::Continue
            }
            TargetCommand::CloseLun { number, reply } => {
                if let Some(reply) = self.refuse_if_closing(reply) {
                    self.close_lun(ring, number, reply)
                } else {
                    Step::Continue
                }
            }
            TargetCommand::CloseIdleLun { number, reply } => {
                if let Some(reply) = self.refuse_if_closing(reply) {
                    self.close_idle_lun(ring, number, reply)
                } else {
                    Step::Continue
                }
            }
            TargetCommand::InsertMedium {
                number,
                device,
                reply,
            } => {
                let Some(reply) = self.refuse_if_closing(reply) else {
                    return Step::Continue;
                };
                let result = self.insert_medium(ring, number, device);
                let _ = reply.send(result);
                Step::Continue
            }
            TargetCommand::RemoveMedium { number, reply } => {
                if let Some(reply) = self.refuse_if_closing(reply) {
                    self.remove_medium(ring, number, reply)
                } else {
                    Step::Continue
                }
            }
            #[cfg(test)]
            TargetCommand::AddConnection { incoming, reply } => {
                let Some(reply) = self.refuse_if_closing(reply) else {
                    return Step::Continue;
                };
                let result = self.add_connection(ring, incoming);
                let _ = reply.send(result.map_err(TargetError::from));
                Step::Continue
            }
            TargetCommand::OpenSession {
                incoming,
                responses,
                reply,
            } => {
                let Some(reply) = self.refuse_if_closing(reply) else {
                    return Step::Continue;
                };
                self.begin_open(ring, incoming, responses, reply);
                Step::Continue
            }
            TargetCommand::JoinSession {
                incoming,
                responses,
                reply,
            } => {
                let Some(reply) = self.refuse_if_closing(reply) else {
                    return Step::Continue;
                };
                self.begin_join(ring, incoming, responses, reply);
                Step::Continue
            }
            TargetCommand::SessionWindow {
                initiator_name,
                isid,
                tpgt,
                tsih,
                reply,
            } => {
                let window = self
                    .live_session(tsih, &initiator_name, isid, tpgt)
                    .map(|session| self.session_window(session));
                let _ = reply.send(Ok(window));
                Step::Continue
            }
            TargetCommand::Status { reply } => {
                if self.closing {
                    let _ = reply.send(Err(TargetError::Closing));
                    return Step::Continue;
                }
                let _ = reply.send(Ok(self.status()));
                Step::Continue
            }
            TargetCommand::Sessions { reply } => {
                if self.closing {
                    let _ = reply.send(Err(TargetError::Closing));
                    return Step::Continue;
                }
                let _ = reply.send(Ok(self.sessions_status()));
                Step::Continue
            }
            TargetCommand::SetPortals {
                portals,
                target_ports,
                reply,
            } => {
                self.portals = portals;
                self.target_ports = target_ports;
                let _ = reply.send(Ok(()));
                Step::Continue
            }
            TargetCommand::SetMaxIoWorkers { bounded, reply } => {
                let Some(reply) = self.refuse_if_closing(reply) else {
                    return Step::Continue;
                };
                let set = ring
                    .set_max_io_workers(bounded)
                    .map(drop)
                    .map_err(|err| format!("max_io_workers: {err}").into());
                let _ = reply.send(set);
                Step::Continue
            }
            TargetCommand::RescanCapacity {
                block_device,
                capacity_bytes,
                reply,
            } => {
                let Some(reply) = self.refuse_if_closing(reply) else {
                    return Step::Continue;
                };
                let _ = reply.send(self.rescan_capacity(&block_device, capacity_bytes));
                Step::Continue
            }
        }
    }
}

/// Poll until one close is ready and take it. The rest stay queued, because
/// one wakeup carries one close and the ring can finish several at once.
fn poll_closes(closes: &mut Vec<TrackedClose>, context: &mut Context<'_>) -> Option<TrackedClose> {
    let ready = closes
        .iter_mut()
        .position(|close| Pin::new(&mut close.future).poll(context).is_ready())?;
    Some(closes.swap_remove(ready))
}

/// Poll one connection's socket futures, its medium transfers, and queued
/// closes. The sockets and the transfers stay in the state while the turn is
/// parked, so that another turn or the inbox can stop them one by one.
///
/// `ALL_CLOSES` is for the test root, which is the only task polling the loop.
/// A connection task passes `false` and only drives closes for `address`. A
/// constant, so a connection's turn carries none of the root's checks.
async fn poll_turn<const ALL_CLOSES: bool>(
    state: &Rc<RefCell<TargetThreadState>>,
    ring: &IORing,
    index: usize,
    address: ConnectionAddress,
) -> Wakeup {
    let (ticked, mut closes) = {
        let mut state = state.borrow_mut();
        (
            state.sync_nop(index, address),
            state.take_closes(address, ALL_CLOSES),
        )
    };
    let wakeup = std::future::poll_fn(|context| {
        let mut state = state.borrow_mut();
        if ALL_CLOSES && std::mem::take(&mut state.background_kicked) {
            return Poll::Ready(Wakeup::BackgroundKick);
        }
        let mut sockets_idle = true;
        if let Some(connection) = state.connections.get_mut(index).and_then(Option::as_mut) {
            if std::mem::take(&mut connection.kicked) {
                return Poll::Ready(Wakeup::Kick { index });
            }
            if std::mem::take(&mut connection.nop_due) {
                return Poll::Ready(Wakeup::Nop { index });
            }
            connection.turn_waker = Some(context.waker().clone());
            for (direction, socket) in [
                (PduDirection::Receive, &mut connection.receive),
                (PduDirection::Transmit, &mut connection.transmit),
            ] {
                let Some(inflight) = socket else {
                    continue;
                };
                if let Poll::Ready(result) = Pin::new(&mut inflight.future).poll(context) {
                    let (token, role) = (inflight.token, inflight.role);
                    let (offset, remaining) = (inflight.offset, inflight.remaining);
                    *socket = None;
                    let done = SocketDone {
                        direction,
                        role,
                        offset,
                        remaining,
                        result,
                    };
                    return Poll::Ready(Wakeup::Socket { index, token, done });
                }
                sockets_idle = false;
            }
        }
        if let Some(done) = state.poll_medium(ring, Owner::of(index), context) {
            return Poll::Ready(Wakeup::Scsi(done));
        }
        if ALL_CLOSES && let Some(done) = state.poll_medium(ring, Owner::BACKGROUND, context) {
            return Poll::Ready(Wakeup::Scsi(done));
        }
        let medium_idle = state.medium_idle(Owner::of(index))
            && (!ALL_CLOSES || state.medium_idle(Owner::BACKGROUND));
        if let Some(close) = poll_closes(&mut closes, context) {
            return Poll::Ready(Wakeup::Closed(close));
        }
        if sockets_idle && !ticked && medium_idle && closes.is_empty() {
            return Poll::Ready(Wakeup::Idle);
        }
        Poll::Pending
    })
    .await;
    let mut state = state.borrow_mut();
    if let Some(connection) = state.connections.get_mut(index).and_then(Option::as_mut) {
        // The turn runs what it woke for, and a transfer it launches
        // meanwhile is polled when it comes back, so nothing wakes it.
        connection.turn_waker = None;
    }
    state.closes.extend(closes);
    wakeup
}

impl TargetThreadState {
    fn dispatch(&mut self, ring: &IORing, wakeup: Wakeup) -> Step {
        let step = self.dispatch_wakeup(ring, wakeup);
        self.kick_waiting();
        #[cfg(test)]
        self.check_in_flight();
        step
    }

    fn dispatch_wakeup(&mut self, ring: &IORing, wakeup: Wakeup) -> Step {
        match wakeup {
            Wakeup::Socket { index, token, done } => {
                #[cfg(test)]
                self.trace_socket(index, token, &done);
                #[cfg(not(test))]
                let _ = token;
                self.on_socket(ring, index, done)
            }
            Wakeup::Nop { index } => self.on_nop_due(ring, index),
            Wakeup::Scsi(done) => self.apply_scsi(ring, done),
            Wakeup::Closed(close) => self.apply_close(ring, close),
            Wakeup::Kick { index } => {
                self.on_kick(ring, index);
                Step::Continue
            }
            Wakeup::BackgroundKick => {
                self.on_background_kick(ring);
                Step::Continue
            }
            Wakeup::Idle => Step::Continue,
        }
    }
}

/// Run the Target thread on this thread until close.
pub(super) fn target_thread(
    config: TargetThreadConfig,
    budget: u32,
    cmd_rx: Receiver<TargetCommand>,
    started: Sender<Started>,
) {
    #[cfg(test)]
    crate::alloc_count::track_this_thread();
    let ring = match IORing::new(TARGET_SQ_ENTRIES, budget) {
        Ok(ring) => ring,
        Err(err) => {
            let _ = started.send(Started::Failed(err.to_string()));
            return;
        }
    };
    if let Err(err) = ring.set_max_io_workers(config.max_io_workers) {
        let _ = started.send(Started::Failed(format!("max_io_workers: {err}")));
        return;
    }
    if started.send(Started::Ready(ring.wake())).is_err() {
        return;
    }
    let state = Rc::new(RefCell::new(TargetThreadState::new(config, cmd_rx)));
    let background = ring.spawn_local(background_turn(Rc::clone(&state), ring.clone()));
    state.borrow_mut().background_turn = Some(background);
    let clock = spawn_ping_clock(&state, &ring);
    state.borrow_mut().ping_clock_task = Some(clock);
    ring.block_on_with(inbox(Rc::clone(&state), ring.clone()), || {
        state.borrow_mut().send_batches(&ring);
    });
}

async fn inbox(state: Rc<RefCell<TargetThreadState>>, ring: IORing) {
    let mut wake = None;
    loop {
        let result = poll_inbox(&ring, &mut wake).await;
        ring.give_back(result.buffer);
        let stop = {
            let mut state = state.borrow_mut();
            let stop = state.on_inbox(&ring);
            state.resume_joins(&ring);
            state.resume_opens(&ring);
            stop
        };
        spawn_connections(&state, &ring);
        if stop == Step::Stop {
            disarm_wake(&ring, &mut wake).await;
            stop_connections(&state).await;
            drain_closes(&state, &ring).await;
            break;
        }
    }
}

/// Eventfd read. Connection closes stay with their task.
async fn poll_inbox(ring: &IORing, wake: &mut Option<OpFut<usize>>) -> IoResult {
    if wake.is_none() {
        *wake = Some(match ring.wait_wake() {
            Ok(wake) => wake,
            Err(err) => panic!("target inbox wake: {err}"),
        });
    }
    std::future::poll_fn(|context| {
        let fut = wake.as_mut().expect("armed above");
        let Poll::Ready(result) = Pin::new(fut).poll(context) else {
            return Poll::Pending;
        };
        *wake = None;
        Poll::Ready(result)
    })
    .await
}

async fn disarm_wake(ring: &IORing, wake: &mut Option<OpFut<usize>>) {
    let Some(mut wake) = wake.take() else {
        return;
    };
    if wake.cancel() {
        let result = wake.await;
        ring.give_back(result.buffer);
    }
}

fn spawn_connections(state: &Rc<RefCell<TargetThreadState>>, ring: &IORing) {
    let present: Vec<(usize, ConnectionAddress)> = state
        .borrow()
        .connections
        .iter()
        .enumerate()
        .filter_map(|(index, slot)| slot.as_ref().map(|connection| (index, connection.address)))
        .collect();
    for (index, address) in present {
        if running_connection_task(state, index) {
            continue;
        }
        let task_state = Rc::clone(state);
        let task_ring = ring.clone();
        let handle = ring.spawn_local(async move {
            connection_task(Rc::clone(&task_state), task_ring.clone(), index, address).await;
            // A reinstatement may wait for this task to end (`resume_joins`,
            // `resume_opens`).
            if task_state.borrow().logins_waiting() {
                let _ = task_ring.wake().signal();
            }
        });
        state.borrow_mut().connection_tasks[index] = Some(handle);
    }
}

/// `true` when this slot's connection task has not finished.
fn running_connection_task(state: &Rc<RefCell<TargetThreadState>>, index: usize) -> bool {
    let mut state = state.borrow_mut();
    let Some(mut handle) = state.connection_tasks[index].take() else {
        return false;
    };
    let mut context = Context::from_waker(Waker::noop());
    if Pin::new(&mut handle).poll(&mut context).is_pending() {
        state.connection_tasks[index] = Some(handle);
        true
    } else {
        false
    }
}

/// The turn that drives Background operations, which no Connection owns
/// (ADR-0099). It lives as long as the Target thread, and sleeps while there
/// is none.
async fn background_turn(state: Rc<RefCell<TargetThreadState>>, ring: IORing) {
    loop {
        if ring.is_aborted() {
            settle_aborted_medium(&state, &ring, Owner::BACKGROUND).await;
            return;
        }
        let wakeup = poll_background(&state, &ring).await;
        if ring.is_aborted() {
            settle_aborted_wakeup(&state, &ring, wakeup);
            settle_aborted_medium(&state, &ring, Owner::BACKGROUND).await;
            return;
        }
        let step = state.borrow_mut().dispatch(&ring, wakeup);
        if step == Step::Stop || state.borrow().stop_requested {
            let _ = ring.wake().signal();
        }
    }
}

/// Wait until a Background operation's Ring operation ends, or one may go
/// on. Pending while there is none, until the turn is aborted.
async fn poll_background(state: &Rc<RefCell<TargetThreadState>>, ring: &IORing) -> Wakeup {
    let wakeup = std::future::poll_fn(|context| {
        if ring.is_aborted() {
            return Poll::Ready(Wakeup::Idle);
        }
        let mut state = state.borrow_mut();
        if std::mem::take(&mut state.background_kicked) {
            return Poll::Ready(Wakeup::BackgroundKick);
        }
        state.background_waker = Some(context.waker().clone());
        match state.poll_medium(ring, Owner::BACKGROUND, context) {
            Some(done) => Poll::Ready(Wakeup::Scsi(done)),
            None => Poll::Pending,
        }
    })
    .await;
    state.borrow_mut().background_waker = None;
    wakeup
}

/// The ping clock: one sleep for the whole Target thread, which ticks once
/// a second while some Connection's ping or wait needs it (ADR-0148). A
/// Connection only counts its socket completions, and the clock looks at the
/// count on each tick.
async fn ping_clock(state: Rc<RefCell<TargetThreadState>>, ring: IORing) {
    loop {
        let wanted = std::future::poll_fn(|context| {
            if ring.is_aborted() {
                return Poll::Ready(false);
            }
            let mut state = state.borrow_mut();
            if state.ping_clock.wanted {
                return Poll::Ready(true);
            }
            state.ping_clock.waker = Some(context.waker().clone());
            Poll::Pending
        })
        .await;
        if !wanted {
            return;
        }
        let mut sleep = ring.sleep(PING_TICK);
        let ticked = std::future::poll_fn(|context| {
            if ring.is_aborted() {
                return Poll::Ready(false);
            }
            Pin::new(&mut sleep).poll(context).map(|_| true)
        })
        .await;
        if !ticked {
            if sleep.cancel() {
                let _ = sleep.await;
            }
            return;
        }
        state.borrow_mut().on_ping_tick();
    }
}

fn spawn_ping_clock(
    state: &Rc<RefCell<TargetThreadState>>,
    ring: &IORing,
) -> uring::JoinHandle<()> {
    ring.spawn_local(ping_clock(Rc::clone(state), ring.clone()))
}

/// How often the ping clock ticks. Every NOP setting is in whole seconds.
const PING_TICK: Duration = Duration::from_secs(1);

async fn connection_task(
    state: Rc<RefCell<TargetThreadState>>,
    ring: IORing,
    index: usize,
    address: ConnectionAddress,
) {
    loop {
        if ring.is_aborted() {
            finish_aborted(&state, &ring, index, address).await;
            return;
        }
        let wakeup = poll_turn::<false>(&state, &ring, index, address).await;
        if ring.is_aborted() {
            settle_aborted_wakeup(&state, &ring, wakeup);
            finish_aborted(&state, &ring, index, address).await;
            return;
        }
        if matches!(wakeup, Wakeup::Idle) {
            return;
        }
        let step = {
            let mut state = state.borrow_mut();
            let step = state.dispatch(&ring, wakeup);
            state.send_full_batch(&ring, index);
            step
        };
        // The inbox owns device closes and the decision to leave `block_on`.
        if step == Step::Stop || state.borrow().stop_requested {
            let _ = ring.wake().signal();
        }
    }
}

#[cfg(test)]
mod tests;
