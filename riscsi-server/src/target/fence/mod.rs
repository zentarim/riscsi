//! The Response Fence of a Task Management Function that aborts a set of tasks,
//! or of a PERSISTENT RESERVE OUT PREEMPT AND ABORT (ADR-0118), and the
//! ExpStatSN arithmetic it rests on (ADR-0075).
//!
//! The Connection supplies StatSN and ExpStatSN, and acts on [`FenceStep`]. This
//! type does not sleep and does not encode PDUs.

/// The ExpStatSN to keep once `received` has arrived, where `current` is the
/// one kept so far and `stat_sn` is the next StatSN to send.
///
/// StatSN arithmetic is modulo 2**32 (RFC 7143 4.2.2.2). A value from `current`
/// up to `stat_sn` moves the acknowledgement. Any other value acknowledges
/// nothing, and it is ignored rather than treated as a fault: a stale value is
/// legal, and the wait it leaves standing has a timeout of its own.
#[must_use]
pub fn next_exp_stat_sn(current: u32, received: u32, stat_sn: u32) -> u32 {
    if received.wrapping_sub(current) <= stat_sn.wrapping_sub(current) {
        return received;
    }
    // libiscsi 1.20.0 takes the StatSN of an R2T as received, though an R2T
    // only states the next one (RFC 7143 11.8.3): `iscsi_process_pdu_serials`
    // in lib/pdu.c undoes that for a reserved tag and not for an R2T. Its
    // ExpStatSN is then one past `stat_sn` until the next status, and a NOP-Out
    // cannot correct it. A PDU that carries this value came after that R2T, so
    // what was sent before the R2T has arrived. Ignoring it could close a
    // Connection that has nothing wrong with it.
    if received == stat_sn.wrapping_add(1) {
        return stat_sn;
    }
    current
}

/// Whether every response before StatSN `until` is acknowledged. `exp_stat_sn`
/// and `until` both trail `stat_sn`, so distances from it order them across a
/// wrap.
#[must_use]
pub fn acknowledged(exp_stat_sn: u32, until: u32, stat_sn: u32) -> bool {
    stat_sn.wrapping_sub(exp_stat_sn) <= stat_sn.wrapping_sub(until)
}

/// The logical units a function that aborts a set of tasks reaches, and on
/// which its fence holds status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LuSet {
    /// The LU of the function's LUN field.
    Lun([u8; 8]),
    /// Every LU of the Target: TARGET WARM RESET (ADR-0095).
    Target,
}

impl LuSet {
    /// Whether `lun` is one of the LUs reached.
    #[must_use]
    #[inline]
    pub fn covers(&self, lun: &[u8; 8]) -> bool {
        match self {
            Self::Lun(own) => own == lun,
            Self::Target => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Affected tasks still have a Ring operation or a Target Transfer Tag,
    /// or commands the function affects are still to come.
    Draining { itt: u32 },
    /// The function is complete. Its response waits for the responses sent
    /// until then to be acknowledged (RFC 7143 11.6.1).
    Acknowledging { itt: u32, until: u32 },
    /// Only the acknowledgement of the fenced response is left (RFC 7143
    /// 4.2.2.3.3 c). This stage carries no tag, because the fenced response
    /// need not be a Task Management Function Response.
    Fenced { until: u32 },
}

/// What the Connection does next for its fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceStep {
    /// Affected tasks have not ended, or have not all come.
    Drain,
    /// Nothing is owed to anyone, so no wait runs.
    Idle,
    /// An acknowledgement is due and nothing has asked for it yet.
    Solicit,
    /// An acknowledgement is due and has been asked for.
    AwaitAck,
    /// Send the response of this tag, "Function complete" or the held
    /// status, then call `response_sent`.
    Respond { itt: u32 },
    /// The fence is cleared.
    Clear,
}

/// What a fence waits for from the initiator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceWait {
    /// Commands below the function's CmdSN (RFC 7143 4.2.3.3).
    Commands,
    /// Affected tasks to end, among them any whose Data-Out has not all come.
    Tasks,
    /// The acknowledgement of every StatSN before `until`.
    Acknowledgement { until: u32 },
}

/// One multi-task function on a Connection, from its request until the
/// acknowledgement of its response.
#[derive(Debug)]
pub struct ResponseFence {
    lus: LuSet,
    stage: Stage,
    /// The response is the status of a PERSISTENT RESERVE OUT PREEMPT AND
    /// ABORT, which completes only once its tasks have ended. A status on
    /// its LU before then precedes it, so only the Fenced stage holds one.
    status: bool,
    /// Slots of the affected tasks that have not ended.
    affected: Vec<usize>,
    /// Commands of the issuing Session below the function's CmdSN have not
    /// all come (RFC 7143 4.2.3.3).
    awaits_commands: bool,
    /// The NOP-In of this stage has gone. One is enough, since it follows what
    /// it asks about on the socket, and more could go on forever.
    solicited: bool,
}

impl ResponseFence {
    #[must_use]
    pub fn new(itt: u32, lus: LuSet, affected: Vec<usize>) -> Self {
        Self {
            lus,
            stage: Stage::Draining { itt },
            status: false,
            affected,
            awaits_commands: false,
            solicited: false,
        }
    }

    /// The fence of the status of PERSISTENT RESERVE OUT PREEMPT AND ABORT
    /// `itt` on `lun`, which waits for the `affected` tasks (RFC 7143
    /// 4.2.2.3.4 f, ADR-0118).
    #[must_use]
    pub fn for_status(itt: u32, lun: [u8; 8], affected: Vec<usize>) -> Self {
        Self {
            status: true,
            ..Self::new(itt, LuSet::Lun(lun), affected)
        }
    }

    /// The response held is a SCSI status, not a Task Management Function
    /// Response.
    #[must_use]
    pub const fn holds_status(&self) -> bool {
        self.status
    }

    /// The function's CmdSN is ahead of ExpCmdSN: the commands in between are
    /// affected too, and the function is not complete before they have come.
    pub fn await_commands(&mut self) {
        self.awaits_commands = true;
    }

    /// Every command below the function's CmdSN has come. Returns whether
    /// nothing is left to drain.
    pub fn commands_received(&mut self) -> bool {
        self.awaits_commands = false;
        self.affected.is_empty()
    }

    /// The fence of a status that has just taken StatSN `stat_sn` on a
    /// Third-party Session (ADR-0078). No function runs here, so only the
    /// acknowledgement is left.
    #[must_use]
    pub fn behind_status(lun: [u8; 8], stat_sn: u32) -> Self {
        Self {
            lus: LuSet::Lun(lun),
            stage: Stage::Fenced {
                until: stat_sn.wrapping_add(1),
            },
            status: false,
            affected: Vec::new(),
            awaits_commands: false,
            solicited: false,
        }
    }

    /// The LUs whose status the fence holds.
    #[must_use]
    pub const fn lus(&self) -> LuSet {
        self.lus
    }

    /// Further status on this LU waits for the fence (RFC 7143 4.2.2.3.3 d).
    #[must_use]
    #[inline]
    pub fn covers(&self, lun: &[u8; 8]) -> bool {
        self.lus.covers(lun) && (!self.status || matches!(self.stage, Stage::Fenced { .. }))
    }

    /// Every affected task has come and ended, and the function's
    /// acknowledgement wait starts at its next step.
    #[must_use]
    pub fn drained(&self) -> bool {
        matches!(self.stage, Stage::Draining { .. })
            && self.affected.is_empty()
            && !self.awaits_commands
    }

    /// What the fence waits for, or `None` when it is drained and its next
    /// step has not run.
    #[must_use]
    pub fn waits_for(&self) -> Option<FenceWait> {
        match self.stage {
            Stage::Draining { .. } if self.awaits_commands => Some(FenceWait::Commands),
            Stage::Draining { .. } if !self.affected.is_empty() => Some(FenceWait::Tasks),
            Stage::Draining { .. } => None,
            Stage::Acknowledging { until, .. } | Stage::Fenced { until } => {
                Some(FenceWait::Acknowledgement { until })
            }
        }
    }

    /// The slots of the affected tasks that have not ended.
    #[must_use]
    pub fn affected(&self) -> &[usize] {
        &self.affected
    }

    /// This task is one the fence is waiting for.
    #[must_use]
    pub fn affects(&self, task_index: usize) -> bool {
        self.affected.contains(&task_index)
    }

    /// `itt` is the tag of this function, and its response has not gone.
    #[must_use]
    pub fn awaits_response(&self, itt: u32) -> bool {
        matches!(
            self.stage,
            Stage::Draining { itt: own } | Stage::Acknowledging { itt: own, .. } if own == itt
        )
    }

    /// One affected task has ended. Returns whether nothing is left to drain.
    pub fn task_ended(&mut self, task_index: usize) -> bool {
        self.affected.retain(|task| *task != task_index);
        self.affected.is_empty() && !self.awaits_commands
    }

    /// The fence's next step. `status_held` says a status waits behind it.
    pub fn next_step(&mut self, exp_stat_sn: u32, stat_sn: u32, status_held: bool) -> FenceStep {
        if let Stage::Draining { itt } = self.stage {
            if !self.affected.is_empty() || self.awaits_commands {
                return FenceStep::Drain;
            }
            self.stage = Stage::Acknowledging {
                itt,
                until: stat_sn,
            };
            self.solicited = false;
        }
        match self.stage {
            Stage::Draining { .. } => FenceStep::Drain,
            Stage::Acknowledging { itt, until } => {
                if acknowledged(exp_stat_sn, until, stat_sn) {
                    FenceStep::Respond { itt }
                } else {
                    self.ask()
                }
            }
            Stage::Fenced { until } => {
                if acknowledged(exp_stat_sn, until, stat_sn) {
                    FenceStep::Clear
                } else if status_held {
                    self.ask()
                } else {
                    // A status dropped from behind the fence leaves no wait,
                    // and the next one needs a solicit of its own.
                    self.solicited = false;
                    FenceStep::Idle
                }
            }
        }
    }

    fn ask(&self) -> FenceStep {
        if self.solicited {
            FenceStep::AwaitAck
        } else {
            FenceStep::Solicit
        }
    }

    /// The NOP-In that `FenceStep::Solicit` asked for is on the socket.
    pub fn note_solicited(&mut self) {
        self.solicited = true;
    }

    /// The response took StatSN `stat_sn`. The fence clears only on its
    /// acknowledgement (RFC 7143 4.2.2.3.3 c).
    pub fn response_sent(&mut self, stat_sn: u32) {
        self.stage = Stage::Fenced {
            until: stat_sn.wrapping_add(1),
        };
        self.solicited = false;
    }
}

#[cfg(test)]
mod tests;
