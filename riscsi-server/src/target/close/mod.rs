//! Why the Target thread closes a Connection of a Normal Session, and the
//! level its line is logged at (ADR-0143).
//!
//! The Target thread names the cause and writes the line. This type only says
//! what the line reads and how loud it is.

use std::fmt;
use std::io;

pub use crate::connection_close::{CloseLevel, HeaderFault};

use riscsi_iscsi::{
    RESERVED_TTT, TMF_ABORT_TASK_SET, TMF_CLEAR_TASK_SET, TMF_LOGICAL_UNIT_RESET,
    TMF_TARGET_COLD_RESET, TMF_TARGET_WARM_RESET,
};

/// Logged on a failed receive the Target thread could not schedule.
pub const RECEIVE_NOT_SCHEDULED: &str = "a receive could not be scheduled";
/// Logged on a failed send the Target thread could not schedule.
pub const SEND_NOT_SCHEDULED: &str = "a send could not be scheduled";
/// Logged when a command's stage is not the one its next step needs.
pub const STAGE_MISMATCH: &str = "a command was not in the stage its next step needs";

/// Why a Connection of a Normal Session closes.
#[derive(Debug)]
pub enum CloseCause {
    Header(HeaderFault),
    ScsiCommand {
        itt: u32,
        fault: CommandFault,
    },
    /// The ITT names a task of the Session already (RFC 7143 11.2.1.8).
    DuplicateItt {
        itt: u32,
    },
    DataOut {
        itt: u32,
        fault: DataOutFault,
    },
    /// A Data-Out of a task a Response Fence drains failed its Data-Digest,
    /// which at ErrorRecoveryLevel 0 ends the function by dropping the
    /// Connection (RFC 7143 11.5.1).
    FencedDataOut {
        itt: u32,
    },
    NopOut(NopOutFault),
    /// A Task Management Function on a task set whose CmdSN is behind
    /// ExpCmdSN: the commands it affects cannot be told apart.
    FunctionBehind {
        function: u8,
        itt: u32,
        cmd_sn: u32,
        exp_cmd_sn: u32,
    },
    LogoutUndecodable(String),
    LogoutReservedReason(u8),
    /// The normal end of a Logout that closes this Connection.
    LoggedOut,
    /// A ping went unanswered while the Connection stayed quiet (ADR-0148).
    PingUnanswered {
        on: QuietOn,
        seconds: u64,
    },
    WaitOver {
        awaited: Awaited,
        seconds: u64,
    },
    PeerClosed,
    Receive(io::Error),
    Send(io::Error),
    Internal(&'static str),
    /// A session-ending fault on the Connection with this CID ended the
    /// Session, and every other Connection of it closes with it.
    SessionEnded {
        cid: u16,
    },
}

/// A SCSI Command that closes the Connection (RFC 7143 11.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandFault {
    BothDirections,
    NeitherDirection { edtl: u32 },
}

/// A Data-Out that continues no Burst of its task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataOutFault {
    NoTask { ttt: u32 },
    Ttt { got: u32, want: u32 },
    DataSn { got: u32, want: u32 },
    Offset { got: u32, want: usize },
    PastBurst { end: usize, burst_end: usize },
    FinalEarly { burst_end: usize },
}

/// A NOP-Out that is neither a ping nor an answer to one (RFC 7143 11.18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NopOutFault {
    ReservedIttNotImmediate,
    TttOnPing { itt: u32, ttt: u32 },
    AnswersNoPing { ttt: u32 },
}

/// What a quiet Connection was waiting on when its ping went unanswered
/// (ADR-0148).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuietOn {
    /// The rest of a PDU header.
    Header,
    /// The rest of the data segment of a PDU with this opcode.
    DataSegment { opcode: u8 },
    /// The Data-Out of a write.
    DataOut { itt: u32 },
    /// The initiator to take what was sent.
    Send,
    /// Nothing of the initiator's: the Connection was idle, or waited on its
    /// own work.
    Nothing,
}

/// What a wait for the initiator was waiting for when its time ran out
/// (ADR-0075).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Awaited {
    CmdSn(u32),
    DataOut { itt: u32 },
    StatSn(u32),
    OtherConnections,
    Unknown,
}

impl CloseCause {
    #[must_use]
    pub const fn level(&self) -> CloseLevel {
        match self {
            Self::PeerClosed | Self::LoggedOut => CloseLevel::Silent,
            Self::Receive(_) | Self::Send(_) => CloseLevel::Debug,
            Self::Internal(_) => CloseLevel::Error,
            _ => CloseLevel::Warn,
        }
    }

    /// The cause is a session-ending fault, which closes every Connection of
    /// the Session: a format error (RFC 7143 7.7), or a Data-Out whose DataSN
    /// leaves a gap in its Burst, which RFC 7143 7.9 counts as a digest error
    /// and riscsi escalates to session recovery (7.8). A cause that RFC 7143
    /// does not make a format error closes only its Connection: a Header-Digest
    /// failure (7.8), a PDU that riscsi does not take, a connection failure
    /// (7.14), or a fault inside riscsi.
    #[must_use]
    pub const fn ends_session(&self) -> bool {
        match self {
            Self::Header(fault) => matches!(
                fault,
                HeaderFault::Bhs { .. } | HeaderFault::OverLimit { .. }
            ),
            // RFC 7143 11.3.1 asks a SCSI Command for a direction with a
            // length, and for an Additional Header Segment with both.
            Self::ScsiCommand { .. }
            | Self::DataOut { .. }
            | Self::DuplicateItt { .. }
            | Self::NopOut(_)
            | Self::LogoutUndecodable(_)
            | Self::LogoutReservedReason(_) => true,
            // RFC 7143 11.5.1 completes the function by dropping the
            // Connection.
            Self::FencedDataOut { .. }
            | Self::FunctionBehind { .. }
            | Self::LoggedOut
            | Self::PingUnanswered { .. }
            | Self::WaitOver { .. }
            | Self::PeerClosed
            | Self::Receive(_)
            | Self::Send(_)
            | Self::Internal(_)
            | Self::SessionEnded { .. } => false,
        }
    }
}

/// The fault of a NOP-Out that `NopPing::classify` rejects.
#[cold]
#[inline(never)]
#[must_use]
pub fn nop_out_fault(itt: u32, ttt: u32) -> NopOutFault {
    if itt == RESERVED_TTT {
        NopOutFault::AnswersNoPing { ttt }
    } else {
        NopOutFault::TttOnPing { itt, ttt }
    }
}

impl fmt::Display for CloseCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(fault) => write!(formatter, "{fault}"),
            Self::ScsiCommand { itt, fault } => {
                write!(formatter, "SCSI Command ITT 0x{itt:x} {fault}")
            }
            Self::DuplicateItt { itt } => {
                write!(
                    formatter,
                    "ITT 0x{itt:x} already names a task of the Session"
                )
            }
            Self::DataOut { itt, fault } => write!(formatter, "Data-Out for ITT 0x{itt:x} {fault}"),
            Self::FencedDataOut { itt } => write!(
                formatter,
                "Data-Out for ITT 0x{itt:x} failed its Data-Digest while a Response Fence drains its task"
            ),
            Self::NopOut(fault) => write!(formatter, "{fault}"),
            Self::FunctionBehind {
                function,
                itt,
                cmd_sn,
                exp_cmd_sn,
            } => write!(
                formatter,
                "{} ITT 0x{itt:x} with CmdSN {cmd_sn} behind ExpCmdSN {exp_cmd_sn}",
                FunctionName(*function)
            ),
            Self::LogoutUndecodable(error) => write!(formatter, "Logout Request refused: {error}"),
            Self::LogoutReservedReason(reason) => {
                write!(
                    formatter,
                    "Logout Request with reserved reason code {reason}"
                )
            }
            Self::LoggedOut => formatter.write_str("the Logout closed it"),
            Self::PingUnanswered { on, seconds } => {
                write!(formatter, "no answer to a ping within {seconds} s{on}")
            }
            Self::WaitOver { awaited, seconds } => {
                write!(formatter, "{awaited} within {seconds} s")
            }
            Self::PeerClosed => formatter.write_str("the initiator closed the TCP connection"),
            Self::Receive(error) => write!(formatter, "receive failed: {error}"),
            Self::Send(error) => write!(formatter, "send failed: {error}"),
            Self::Internal(what) => write!(formatter, "internal error: {what}"),
            Self::SessionEnded { cid } => {
                write!(formatter, "a fault on cid {cid} ended the session")
            }
        }
    }
}

/// A Task Management Function on a task set by its name in RFC 7143 11.5.1.
struct FunctionName(u8);

impl fmt::Display for FunctionName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            TMF_ABORT_TASK_SET => "ABORT TASK SET",
            TMF_CLEAR_TASK_SET => "CLEAR TASK SET",
            TMF_LOGICAL_UNIT_RESET => "LOGICAL UNIT RESET",
            TMF_TARGET_WARM_RESET => "TARGET WARM RESET",
            TMF_TARGET_COLD_RESET => "TARGET COLD RESET",
            other => return write!(formatter, "Task Management Function {other}"),
        };
        formatter.write_str(name)
    }
}

impl fmt::Display for CommandFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BothDirections => formatter.write_str("with both the R and W bits set"),
            Self::NeitherDirection { edtl } => write!(
                formatter,
                "with neither the R nor the W bit set and Expected Data Transfer Length {edtl}"
            ),
        }
    }
}

impl fmt::Display for DataOutFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTask { ttt } => {
                write!(
                    formatter,
                    "with TTT 0x{ttt:x}, which names no task awaiting data"
                )
            }
            Self::Ttt { got, want } => {
                write!(
                    formatter,
                    "with TTT 0x{got:x} where 0x{want:x} was expected"
                )
            }
            Self::DataSn { got, want } => {
                write!(formatter, "with DataSN {got} where {want} was expected")
            }
            Self::Offset { got, want } => {
                write!(
                    formatter,
                    "with Buffer Offset {got} where {want} was expected"
                )
            }
            Self::PastBurst { end, burst_end } => write!(
                formatter,
                "ending at byte {end}, past the end of its Burst at byte {burst_end}"
            ),
            Self::FinalEarly { burst_end } => write!(
                formatter,
                "with the F bit set before the end of its Burst at byte {burst_end}"
            ),
        }
    }
}

impl fmt::Display for NopOutFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReservedIttNotImmediate => {
                formatter.write_str("NOP-Out with the reserved ITT and the I bit clear")
            }
            Self::TttOnPing { itt, ttt } => write!(
                formatter,
                "NOP-Out with ITT 0x{itt:x} and TTT 0x{ttt:x} where 0x{RESERVED_TTT:x} was expected"
            ),
            Self::AnswersNoPing { ttt } => {
                write!(
                    formatter,
                    "NOP-Out with TTT 0x{ttt:x}, which answers no ping"
                )
            }
        }
    }
}

impl fmt::Display for QuietOn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header => formatter.write_str(", waiting for the rest of a PDU header"),
            Self::DataSegment { opcode } => write!(
                formatter,
                ", waiting for the data segment of a PDU with opcode 0x{opcode:02x}"
            ),
            Self::DataOut { itt } => {
                write!(formatter, ", waiting for the Data-Out of ITT 0x{itt:x}")
            }
            Self::Send => formatter.write_str(", waiting for the initiator to take a send"),
            Self::Nothing => Ok(()),
        }
    }
}

impl fmt::Display for Awaited {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CmdSn(cmd_sn) => write!(formatter, "CmdSN {cmd_sn} did not arrive"),
            Self::DataOut { itt } => write!(formatter, "the Data-Out of ITT 0x{itt:x} did not end"),
            Self::StatSn(stat_sn) => write!(formatter, "StatSN {stat_sn} was not acknowledged"),
            Self::OtherConnections => formatter
                .write_str("another Connection of the Session did not acknowledge its StatSN"),
            Self::Unknown => formatter.write_str("the initiator did not answer"),
        }
    }
}

#[cfg(test)]
mod tests;
