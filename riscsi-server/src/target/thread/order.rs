//! CmdSN order on a Session (ADR-0093): the PDUs held ahead of a CmdSN gap,
//! the CmdSNs counted as received with no PDU, and the functions on a set of
//! tasks that wait for the commands below their CmdSN.

use super::*;

/// Where its CmdSN puts a received PDU (RFC 7143 4.2.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// It is taken now.
    Due,
    /// It is inside the Command window and ahead of ExpCmdSN.
    Ahead,
    /// It is outside the Command window, or its CmdSN has come before.
    Ignored,
}

/// One CmdSN ahead of ExpCmdSN that has come.
pub(super) struct HeldAhead {
    cmd_sn: u32,
    /// `None` when the CmdSN counts as received and nothing is left to
    /// deliver.
    pdu: Option<AheadPdu>,
}

/// A PDU held until ExpCmdSN reaches its CmdSN.
struct AheadPdu {
    /// The index of its Connection in the Target's slot table.
    connection: usize,
    bhs: [u8; BHS_LENGTH],
    /// The data segment of a NOP-Out or a Text Request, or the Immediate
    /// data of a SCSI Command (ADR-0103).
    payload: Vec<u8>,
}

/// A function on a set of tasks whose CmdSN is ahead of ExpCmdSN: the commands
/// of its Session in between are among the tasks it aborts.
pub(super) struct FunctionWait {
    /// The Connection that holds the function's Response Fence.
    connection: usize,
    lus: LuSet,
    cmd_sn: u32,
}

/// Whether `earlier` comes before `later` in Serial Number Arithmetic
/// (RFC 1982), as CmdSN is compared (RFC 7143 4.2.2.1).
pub(super) fn serial_before(earlier: u32, later: u32) -> bool {
    let distance = later.wrapping_sub(earlier);
    distance != 0 && distance < 1 << 31
}

impl TargetSession {
    /// How many more non-immediate commands the Command window takes.
    fn free(&self) -> u32 {
        self.window.saturating_sub(self.in_flight)
    }

    /// `cmd_sn` is ahead of ExpCmdSN and has come.
    fn holds_cmd_sn(&self, cmd_sn: u32) -> bool {
        self.ahead.iter().any(|held| held.cmd_sn == cmd_sn)
    }

    /// `cmd_sn` is in the Command window, from ExpCmdSN to MaxCmdSN.
    fn in_window(&self, cmd_sn: u32) -> bool {
        cmd_sn.wrapping_sub(self.exp_cmd_sn) < self.free()
    }
}

impl TargetThreadState {
    /// Where its CmdSN puts a PDU of a kind that carries one.
    #[inline]
    pub(super) fn cmd_sn_place(&self, index: usize, bhs: &[u8; BHS_LENGTH]) -> Place {
        // An immediate PDU takes no CmdSN, and the one it carries may lie
        // anywhere.
        if bhs_immediate(bhs) {
            return Place::Due;
        }
        let Some(session) = self.session_of(index) else {
            return Place::Due;
        };
        let cmd_sn = bhs_cmd_sn(bhs);
        if !session.ahead.is_empty() && session.holds_cmd_sn(cmd_sn) {
            return Place::Ignored;
        }
        if cmd_sn == session.exp_cmd_sn {
            // Only a command needs room in the window. Any other PDU is taken
            // while commands fill it (ADR-0093).
            let command = bhs_opcode(bhs) == PduOpcode::ScsiCommand as u8;
            if command && session.free() == 0 {
                Place::Ignored
            } else {
                Place::Due
            }
        } else if session.in_window(cmd_sn) {
            Place::Ahead
        } else {
            Place::Ignored
        }
    }

    /// Take a PDU whose CmdSN is ahead of ExpCmdSN. ABORT TASK acts at once,
    /// because it may be what closes the gap it is behind (RFC 7143 7.11), and
    /// its own CmdSN counts as received. TARGET COLD RESET acts at once too,
    /// and ends the Session with the gap (RFC 7143 4.2.3.3). Any other PDU is
    /// held.
    #[cold]
    pub(super) fn take_ahead(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        payload: Vec<u8>,
    ) {
        let cmd_sn = bhs_cmd_sn(&bhs);
        let acts_at_once = bhs_opcode(&bhs) == PduOpcode::ScsiTaskManagement as u8
            && matches!(tmf_function(&bhs), TMF_ABORT_TASK | TMF_TARGET_COLD_RESET);
        let Some(session) = self.session_of_mut(index) else {
            return;
        };
        if acts_at_once {
            session.ahead.push(HeldAhead { cmd_sn, pdu: None });
            self.on_task_management(ring, index, &bhs);
            return;
        }
        session.ahead.push(HeldAhead {
            cmd_sn,
            pdu: Some(AheadPdu {
                connection: index,
                bhs,
                payload,
            }),
        });
    }

    /// Deliver the PDUs this Connection holds ahead of a gap, while ExpCmdSN
    /// has reached the next one. A PDU of another Connection of the Session
    /// goes in that Connection's turn. One that this Connection would not
    /// read now stays held, and is tried again when the socket is free.
    #[inline]
    pub(super) fn deliver_due(&mut self, ring: &IORing, index: usize) {
        let holds = self
            .session_of(index)
            .is_some_and(|session| !session.ahead.is_empty());
        if holds {
            self.deliver_held(ring, index);
        }
    }

    #[cold]
    fn deliver_held(&mut self, ring: &IORing, index: usize) {
        loop {
            let closing = self
                .connections
                .get(index)
                .and_then(Option::as_ref)
                .is_none_or(|connection| connection.closing);
            if closing {
                return;
            }
            let Some(session) = self.session_of(index) else {
                return;
            };
            let exp_cmd_sn = session.exp_cmd_sn;
            let due = session.ahead.iter().position(|held| {
                held.cmd_sn == exp_cmd_sn
                    && held.pdu.as_ref().is_some_and(|pdu| {
                        pdu.connection == index && !self.holds_incoming(index, &pdu.bhs)
                    })
            });
            let Some(position) = due else {
                return;
            };
            let pdu = self
                .session_of_mut(index)
                .and_then(|session| session.ahead.swap_remove(position).pdu);
            let Some(pdu) = pdu else {
                return;
            };
            if bhs_opcode(&pdu.bhs) == PduOpcode::ScsiCommand as u8 && !pdu.payload.is_empty() {
                self.immediate = Some(ImmediateSegment::Held(pdu.payload));
                self.deliver_pdu(ring, index, pdu.bhs, &[]);
                self.immediate = None;
            } else {
                self.deliver_pdu(ring, index, pdu.bhs, &pdu.payload);
            }
        }
    }

    /// ExpCmdSN moved, or a CmdSN ahead of it came. Pass each CmdSN that
    /// counts as received, end the wait of each function whose CmdSN is
    /// reached, and have the Connection of the PDU that is due deliver it in
    /// its own turn.
    #[cold]
    pub(super) fn settle_cmd_sn(&mut self, session_index: usize) {
        loop {
            let Some(session) = self
                .sessions
                .get_mut(session_index)
                .and_then(Option::as_mut)
            else {
                return;
            };
            let exp_cmd_sn = session.exp_cmd_sn;
            let reached = session
                .function_waits
                .iter()
                .position(|wait| wait.cmd_sn == exp_cmd_sn);
            if let Some(position) = reached {
                let wait = session.function_waits.swap_remove(position);
                self.function_has_its_commands(wait.connection);
                continue;
            }
            let Some(position) = session
                .ahead
                .iter()
                .position(|held| held.cmd_sn == exp_cmd_sn)
            else {
                return;
            };
            let owner = session.ahead[position]
                .pdu
                .as_ref()
                .map(|pdu| pdu.connection);
            if let Some(owner) = owner {
                self.kick(owner);
                return;
            }
            session.ahead.swap_remove(position);
            session.exp_cmd_sn = exp_cmd_sn.wrapping_add(1);
        }
    }

    /// Every command below the CmdSN of the function on this Connection has
    /// come. The fence moves in the Connection's own turn.
    fn function_has_its_commands(&mut self, index: usize) {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        let drained = connection
            .fence
            .as_mut()
            .is_some_and(ResponseFence::commands_received);
        if drained {
            connection.end_function_wait(self.ping_clock.ticks);
        }
        self.kick(index);
    }

    /// The index of the Session of the Connection at `index`.
    fn session_index(&self, index: usize) -> Option<usize> {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .map(|connection| connection.session)
    }

    /// A Connection that closes or logs out takes the PDUs held for it with
    /// it. Their CmdSNs are gaps again (RFC 7143 7.11).
    pub(super) fn drop_ahead_of(&mut self, index: usize) {
        if let Some(session) = self.session_of_mut(index) {
            session
                .ahead
                .retain(|held| held.pdu.as_ref().is_none_or(|pdu| pdu.connection != index));
        }
    }

    /// ABORT TASK whose tag names no task (RFC 7143 11.6.1 b and c). A PDU
    /// with the tag that is held ahead of a gap ends here. Failing that, a
    /// RefCmdSN in the Command window and below the function's CmdSN counts
    /// as received, which closes the gap a lost command left.
    #[cold]
    pub(super) fn abort_unreceived(
        &mut self,
        index: usize,
        referenced: u32,
        bhs: &[u8; BHS_LENGTH],
    ) -> u8 {
        let Some(session_index) = self.session_index(index) else {
            return TMF_TASK_DOES_NOT_EXIST;
        };
        let Some(session) = self
            .sessions
            .get_mut(session_index)
            .and_then(Option::as_mut)
        else {
            return TMF_TASK_DOES_NOT_EXIST;
        };
        let held = session.ahead.iter_mut().find(|held| {
            held.pdu
                .as_ref()
                .is_some_and(|pdu| bhs_itt(&pdu.bhs) == referenced)
        });
        if let Some(held) = held {
            held.pdu = None;
            self.settle_cmd_sn(session_index);
            return TMF_FUNCTION_COMPLETE;
        }
        let ref_cmd_sn = tmf_ref_cmd_sn(bhs);
        if !session.in_window(ref_cmd_sn) || !serial_before(ref_cmd_sn, bhs_cmd_sn(bhs)) {
            return TMF_TASK_DOES_NOT_EXIST;
        }
        if !session.holds_cmd_sn(ref_cmd_sn) {
            session.ahead.push(HeldAhead {
                cmd_sn: ref_cmd_sn,
                pdu: None,
            });
            self.settle_cmd_sn(session_index);
        }
        TMF_FUNCTION_COMPLETE
    }

    /// The function on this Connection's fence waits for the commands of its
    /// Session below `cmd_sn` (RFC 7143 4.2.3.3). The wait is on the clock of
    /// the fence.
    pub(super) fn await_commands_below(&mut self, index: usize, lus: LuSet, cmd_sn: u32) {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        let Some(fence) = connection.fence.as_mut() else {
            return;
        };
        fence.await_commands();
        self.ping_clock.begin_wait(&mut connection.nop);
        if let Some(session) = self.session_of_mut(index) {
            session.function_waits.push(FunctionWait {
                connection: index,
                lus,
                cmd_sn,
            });
        }
    }

    /// A function of this Session that reaches the LU of this command waits
    /// for the commands below its CmdSN, and this is one, so it is one of the
    /// tasks the function aborts. An immediate command from there on runs.
    #[inline]
    pub(super) fn function_takes(&self, index: usize, bhs: &[u8; BHS_LENGTH]) -> bool {
        self.session_of(index).is_some_and(|session| {
            !session.function_waits.is_empty()
                && session.function_waits.iter().any(|wait| {
                    wait.lus.covers(&bhs_lun(bhs)) && serial_before(bhs_cmd_sn(bhs), wait.cmd_sn)
                })
        })
    }

    /// The fence of this Connection has gone, and its function waits for no
    /// command any more.
    pub(super) fn drop_function_wait(&mut self, index: usize) {
        if let Some(session) = self.session_of_mut(index) {
            session
                .function_waits
                .retain(|wait| wait.connection != index);
        }
    }

    /// The PDUs of this Connection's Session that are held ahead of a gap.
    #[cfg(test)]
    pub(super) fn held_ahead(&self, index: usize) -> usize {
        self.session_of(index).map_or(0, |session| {
            session
                .ahead
                .iter()
                .filter(|held| held.pdu.is_some())
                .count()
        })
    }
}
