//! NOP-In pings and NOP-Out answers on a Normal Connection (ADR-0148).

use super::*;

/// One sleep for the whole Target thread, ticking once a second while some
/// Connection's ping or wait needs it (ADR-0148). A Connection notes the
/// tick its wait began on instead of reading a clock.
#[derive(Default)]
pub(super) struct PingClock {
    /// Ticks so far. The count stands still while the clock is stopped.
    pub(super) ticks: u64,
    /// Some Connection's ping or wait needs the clock to run.
    pub(super) wanted: bool,
    /// Wakes the clock's task while it is stopped.
    pub(super) waker: Option<Waker>,
}

impl PingClock {
    /// Start the clock if it is stopped.
    pub(super) fn want(&mut self) {
        if self.wanted {
            return;
        }
        self.wanted = true;
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// Start a wait for the initiator on `nop`, on this clock.
    pub(super) fn begin_wait(&mut self, nop: &mut crate::target::nop::NopPing) {
        nop.begin_wait(self.ticks);
        self.want();
    }
}

impl TargetThreadState {
    /// Start the ping clock for this Connection if its ping or a wait needs
    /// it. Returns whether it does, which keeps its turn from ending while
    /// nothing else is in flight.
    pub(super) fn sync_nop(&mut self, index: usize, address: ConnectionAddress) -> bool {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return false;
        };
        if connection.closing || connection.nop.is_off() {
            return false;
        }
        let mine = connection.address == address;
        self.ping_clock.want();
        mine
    }

    /// The ping clock ticked. Look at each Connection's completions, wake
    /// each whose wait is over, and stop the clock once no Connection needs
    /// it.
    pub(super) fn on_ping_tick(&mut self) {
        self.ping_clock.ticks += 1;
        let tick = self.ping_clock.ticks;
        let mut wanted = false;
        for connection in self.connections.iter_mut().flatten() {
            if connection.closing || connection.nop.is_off() {
                continue;
            }
            wanted = true;
            connection.nop.observe(tick);
            if connection.nop.is_due(tick) {
                connection.nop_due = true;
                if let Some(waker) = connection.turn_waker.take() {
                    waker.wake();
                }
            }
        }
        self.ping_clock.wanted = wanted;
    }

    /// What the Connection at `index` was waiting on while it stayed quiet
    /// (ADR-0148).
    #[cold]
    #[inline(never)]
    pub(super) fn quiet_on(&self, index: usize) -> QuietOn {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return QuietOn::Nothing;
        };
        if let Some(bhs) = connection.parked_header {
            return QuietOn::DataSegment {
                opcode: bhs[0] & 0x3F,
            };
        }
        if !connection.held && connection.incoming.start != connection.incoming.end {
            return QuietOn::Header;
        }
        let sending = !connection.socket_free();
        let collecting = self.commands_of(index).find_map(|task_index| {
            self.command_ref(task_index)
                .filter(|command| {
                    matches!(
                        command.stage,
                        LiveStage::Collecting(_) | LiveStage::Discarding(_)
                    )
                })
                .map(|command| command.itt)
        });
        if let Some(itt) = collecting {
            return QuietOn::DataOut { itt };
        }
        if sending {
            return QuietOn::Send;
        }
        QuietOn::Nothing
    }

    /// Why a wait for the initiator on the Connection at `index` ran out:
    /// what its fences were waiting for (ADR-0075).
    #[cold]
    #[inline(never)]
    pub(super) fn wait_over(&self, index: usize) -> CloseCause {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return CloseCause::Internal("a wait ran out on a Connection that is gone");
        };
        let seconds = connection.nop.response_timeout_secs();
        let awaited = self.awaited(index);
        CloseCause::WaitOver { awaited, seconds }
    }

    fn awaited(&self, index: usize) -> Awaited {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return Awaited::Unknown;
        };
        let (exp_stat_sn, stat_sn) = (connection.exp_stat_sn, connection.stat_sn);
        let unacknowledged = |until: u32| {
            (!acknowledged(exp_stat_sn, until, stat_sn)).then(|| until.wrapping_sub(1))
        };
        if let Some(fence) = connection.fence.as_ref() {
            match fence.waits_for() {
                Some(FenceWait::Commands) => return Awaited::CmdSn(self.exp_cmd_sn(index)),
                Some(FenceWait::Tasks) => {
                    if let Some(itt) = self.collecting_itt(fence.affected()) {
                        return Awaited::DataOut { itt };
                    }
                }
                Some(FenceWait::Acknowledgement { until }) => {
                    return unacknowledged(until)
                        .map_or(Awaited::OtherConnections, Awaited::StatSn);
                }
                None => {}
            }
        }
        connection
            .attention_fences
            .iter()
            .find_map(|fence| match fence.waits_for() {
                Some(FenceWait::Acknowledgement { until }) => unacknowledged(until),
                _ => None,
            })
            .map_or(Awaited::Unknown, Awaited::StatSn)
    }

    /// The ITT of the first of `tasks` whose command waits for Data-Out.
    fn collecting_itt(&self, tasks: &[usize]) -> Option<u32> {
        tasks.iter().find_map(|&task_index| {
            self.command_ref(task_index)
                .filter(|command| {
                    matches!(
                        command.stage,
                        LiveStage::Collecting(_) | LiveStage::Discarding(_)
                    )
                })
                .map(|command| command.itt)
        })
    }

    pub(super) fn on_nop_due(&mut self, ring: &IORing, index: usize) -> Step {
        let tick = self.ping_clock.ticks;
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return Step::Continue;
        };
        if connection.closing {
            return Step::Continue;
        }
        match connection.nop.on_deadline(tick) {
            NopTick::SendPing => self.queue(ring, index, Outgoing::Ping),
            NopTick::Unanswered => {
                let seconds = connection.nop.response_timeout_secs();
                let on = self.quiet_on(index);
                self.fault_close(ring, index, CloseCause::PingUnanswered { on, seconds });
            }
            NopTick::WaitOver => {
                let cause = self.wait_over(index);
                self.fault_close(ring, index, cause);
            }
            NopTick::Wait => {}
        }
        Step::Continue
    }

    pub(super) fn on_nop_out(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: &[u8; BHS_LENGTH],
        payload: &[u8],
    ) {
        let itt = bhs_itt(bhs);
        if itt == RESERVED_TTT && !bhs_immediate(bhs) {
            self.fault_close(
                ring,
                index,
                CloseCause::NopOut(NopOutFault::ReservedIttNotImmediate),
            );
            return;
        }
        let class = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .map(|connection| connection.nop.classify(itt, nop_out_ttt(bhs)))
            .unwrap_or(NopOutClass::Reject);
        match class {
            NopOutClass::Reject => self.fault_close(
                ring,
                index,
                CloseCause::NopOut(nop_out_fault(itt, nop_out_ttt(bhs))),
            ),
            NopOutClass::PingAnswer => {
                let tick = self.ping_clock.ticks;
                self.with_nop(index, |nop| nop.on_ping_answered(tick));
                if self.resume_receive(ring, index).is_err() {
                    self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
                }
            }
            NopOutClass::Activity => {
                if self.resume_receive(ring, index).is_err() {
                    self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
                }
            }
            NopOutClass::InitiatorPing { itt } => {
                if !bhs_immediate(bhs) {
                    self.bump_exp_cmd_sn(index);
                }
                let payload = payload.to_vec();
                self.queue(ring, index, Outgoing::NopIn { itt, payload });
                if self.resume_receive(ring, index).is_err() {
                    self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
                }
            }
        }
    }

    pub(super) fn send_nop_ping(&mut self, ring: &IORing, index: usize) {
        self.send_nop_in(ring, index, RESERVED_TTT, NOPIN_PING_TTT, &[], false);
    }

    /// Ask for an acknowledgement (RFC 7143 4.2.2.3.3 b). The answer is a
    /// NOP-Out, whose ExpStatSN is read like any other.
    pub(super) fn send_nop_solicit(&mut self, ring: &IORing, index: usize) {
        self.send_nop_in(ring, index, RESERVED_TTT, NOPIN_SOLICIT_TTT, &[], false);
    }

    pub(super) fn with_nop(
        &mut self,
        index: usize,
        update: impl FnOnce(&mut crate::target::nop::NopPing),
    ) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            update(&mut connection.nop);
        }
    }

    pub(super) fn send_nop_in(
        &mut self,
        ring: &IORing,
        index: usize,
        itt: u32,
        ttt: u32,
        payload: &[u8],
        response: bool,
    ) {
        if !self.side_transmit_free(index) {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("the socket was busy for a NOP-In"),
            );
            return;
        }
        let echo_len = if response {
            let max_recv = self
                .connections
                .get(index)
                .and_then(Option::as_ref)
                .map(|connection| connection.send_limit)
                .unwrap_or(0);
            nop_in_echo_len(payload.len(), max_recv)
        } else {
            0
        };
        let (stat_sn, exp_cmd_sn) = self.sn_pair(index);
        let max_cmd_sn = self.max_cmd_sn(index);
        let bhs = encode_nop_in(
            itt, ttt, &[0u8; 8], stat_sn, exp_cmd_sn, max_cmd_sn, echo_len,
        );
        let advance = nop_in_advances_stat_sn(response);
        self.send_side_pdu(ring, index, &bhs, &payload[..echo_len], advance);
    }
}
