//! Task Management Functions on a Normal Session Connection (ADR-0074), the
//! Response Fence of a function that aborts a set of tasks (ADR-0075), what
//! CLEAR TASK SET does to Third-party Sessions (ADR-0078), LOGICAL UNIT
//! RESET (ADR-0086), and the target resets (ADR-0095).

use super::logout::ClosingResponse;
use super::*;

/// Which tasks a function that aborts a set of tasks reaches.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetScope {
    /// ABORT TASK SET: those of the issuing Session.
    Session,
    /// CLEAR TASK SET: those of every Session (ADR-0078).
    TaskSet,
    /// LOGICAL UNIT RESET: those of every Session, and the LU is reset
    /// (ADR-0086).
    LogicalUnit,
    /// TARGET WARM RESET: LOGICAL UNIT RESET on every LU of the Target
    /// (ADR-0095).
    Target,
}

impl SetScope {
    /// The unit attention that tells a Third-party Session of a lost task,
    /// or `None` when the function reaches no other Session (SAM-3 5.7.3).
    const fn third_party_notice(self) -> Option<UnitAttention> {
        match self {
            Self::Session => None,
            Self::TaskSet => Some(UnitAttention::CommandsClearedByAnotherInitiator),
            Self::LogicalUnit | Self::Target => Some(UnitAttention::LogicalUnitReset),
        }
    }
}

impl ConnectionSlot {
    /// Status on this LU waits for a fence.
    pub(super) fn fences(&self, lun: &[u8; 8]) -> bool {
        self.fence.as_ref().is_some_and(|fence| fence.covers(lun))
            || self.attention_fences.iter().any(|fence| fence.covers(lun))
    }

    /// The LUNs of the statuses in the Transmit queue, oldest first.
    pub(super) fn queued_status_luns(&self) -> impl Iterator<Item = [u8; 8]> + '_ {
        self.outgoing.iter().filter_map(|outgoing| match outgoing {
            Outgoing::Status { admitted, .. } => Some(admitted.lun),
            _ => None,
        })
    }

    /// A status on an LU of `lus` waits in the Transmit queue.
    fn holds_status_on(&self, lus: &LuSet) -> bool {
        self.queued_status_luns().any(|held| lus.covers(&held))
    }

    /// The wait of the issued function is over. A status held behind an
    /// attention fence has a wait of its own, which goes on.
    pub(super) fn end_function_wait(&mut self, tick: u64) {
        let status_waits = self
            .queued_status_luns()
            .any(|lun| self.attention_fences.iter().any(|fence| fence.covers(&lun)));
        if !status_waits {
            self.nop.end_wait(tick);
        }
    }
}

impl TargetThreadState {
    pub(super) fn on_task_management(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: &[u8; BHS_LENGTH],
    ) {
        let function = tmf_function(bhs);
        let cmd_sn = bhs_cmd_sn(bhs);
        let exp_cmd_sn = self.exp_cmd_sn(index);
        // ABORT TASK names its task by tag, so its own CmdSN places nothing.
        // That of a function on a set marks which commands it affects: with
        // one below ExpCmdSN, the commands from it on are tasks the function
        // must leave, and nothing here tells them apart.
        let on_a_set = matches!(
            function,
            TMF_ABORT_TASK_SET
                | TMF_CLEAR_TASK_SET
                | TMF_LOGICAL_UNIT_RESET
                | TMF_TARGET_WARM_RESET
                | TMF_TARGET_COLD_RESET
        );
        if on_a_set && cmd_sn != exp_cmd_sn && !serial_before(exp_cmd_sn, cmd_sn) {
            self.fault_close(
                ring,
                index,
                CloseCause::FunctionBehind {
                    function,
                    itt: bhs_itt(bhs),
                    cmd_sn,
                    exp_cmd_sn,
                },
            );
            return;
        }
        // A function that is not immediate comes here in its turn. Only an
        // ABORT TASK or a TARGET COLD RESET ahead of ExpCmdSN does not, and
        // its CmdSN is counted already (`take_ahead`).
        if !bhs_immediate(bhs) && cmd_sn == exp_cmd_sn {
            self.bump_exp_cmd_sn(index);
        }
        let itt = bhs_itt(bhs);
        match function {
            TMF_ABORT_TASK => {
                let response = self.abort_task(ring, index, itt, bhs);
                if let Some(response) = response {
                    self.send_tmf_response(ring, index, itt, response);
                }
            }
            TMF_ABORT_TASK_SET => self.abort_set(ring, index, itt, bhs, SetScope::Session),
            TMF_CLEAR_TASK_SET => self.abort_set(ring, index, itt, bhs, SetScope::TaskSet),
            TMF_LOGICAL_UNIT_RESET => {
                self.abort_set(ring, index, itt, bhs, SetScope::LogicalUnit);
            }
            TMF_TARGET_WARM_RESET => self.abort_set(ring, index, itt, bhs, SetScope::Target),
            TMF_TARGET_COLD_RESET => self.cold_reset(ring, index, itt),
            // At ErrorRecoveryLevel=0 (ADR-0011) no task changes its
            // Connection, and RFC 7143 7.2.2 names the answer.
            TMF_TASK_REASSIGN => {
                self.send_tmf_response(ring, index, itt, TMF_REASSIGNMENT_NOT_SUPPORTED);
            }
            _ => self.send_tmf_response(ring, index, itt, TMF_NOT_SUPPORTED),
        }
    }

    /// The response to ABORT TASK, or `None` when a Ring operation has to end
    /// first: no response may follow the Task Management Function Response.
    fn abort_task(
        &mut self,
        ring: &IORing,
        index: usize,
        itt: u32,
        bhs: &[u8; BHS_LENGTH],
    ) -> Option<u8> {
        let referenced = tmf_referenced_task_tag(bhs);
        // RFC 7143 11.5.1: the tag can be a Text exchange, which ends here.
        if self.abort_text_exchange(index, referenced) {
            return Some(TMF_FUNCTION_COMPLETE);
        }
        let lun = bhs_lun(bhs);
        let connection = self.connections.get(index).and_then(Option::as_ref)?;
        let manages_a_function = connection
            .pending_abort
            .is_some_and(|pending| pending.tmf_itt == referenced)
            || connection
                .fence
                .as_ref()
                .is_some_and(|fence| fence.awaits_response(referenced));
        if manages_a_function {
            return Some(TMF_FUNCTION_REJECTED);
        }
        // Its LUN may be gone, but the task is still there (ADR-0089).
        if let Some(response) = self.abort_detached(ring, index, referenced, &lun) {
            return Some(response);
        }
        if matches!(self.presence_of(&lun).0, LunPresence::Missing) {
            self.note_missing_lun(index, lun);
            return Some(TMF_LUN_DOES_NOT_EXIST);
        }
        // The status has not gone, so without this it would follow the response.
        if self.drop_held_status(ring, index, referenced, &lun) {
            self.advance_fence(ring, index);
            return Some(TMF_FUNCTION_COMPLETE);
        }
        // A task a set function is draining will never have a status. The set
        // function ends it, and its Target Transfer Tag must stay answerable.
        let task_index = self.own_task(index, referenced).filter(|&task_index| {
            self.command_ref(task_index)
                .is_some_and(|command| command.lun == lun)
                && !self.fence_drains_task(index, task_index)
        });
        let Some(task_index) = task_index else {
            return self.abort_on_session(ring, index, itt, bhs);
        };
        let running = self
            .tasks
            .get(task_index)
            .is_some_and(|task| task.inflight.is_some());
        self.release_held_command(ring, task_index);
        let address = self.address(index);
        let connection = self.connections.get_mut(index).and_then(Option::as_mut)?;
        connection.aborted.insert(referenced);
        if !running {
            return Some(TMF_FUNCTION_COMPLETE);
        }
        connection.pending_abort = Some(PendingAbort {
            task_index,
            tmf_itt: itt,
        });
        self.abort_matching(ring, |task| {
            task.address == address && task.itt == referenced && !task.answered
        });
        None
    }

    /// The task of this Connection with tag `itt` whose command can still be
    /// aborted: its Data-In and status have not started.
    fn own_task(&self, index: usize, itt: u32) -> Option<usize> {
        let address = self.address(index)?;
        let task_index = find_task(&self.tasks, address, itt)?;
        self.command_ref(task_index)
            .is_some_and(|command| command.connection.is(index))
            .then_some(task_index)
    }

    /// ABORT TASK whose task is not on this Connection. On another Connection
    /// of the Session (ADR-0090), a status held there is dropped, and a
    /// command there ends in that Connection's turn, as a task another
    /// Session clears does. `None` while its Ring operation runs: the response
    /// goes once that has ended (`tell_issuers`). A tag that names no task is
    /// answered by its RefCmdSN (`abort_unreceived`).
    fn abort_on_session(
        &mut self,
        ring: &IORing,
        index: usize,
        itt: u32,
        bhs: &[u8; BHS_LENGTH],
    ) -> Option<u8> {
        let referenced = tmf_referenced_task_tag(bhs);
        let lun = &bhs_lun(bhs);
        let members: Vec<usize> = self
            .session_of(index)
            .map(|session| session.connections.clone())
            .unwrap_or_default();
        for &member in members.iter().filter(|&&member| member != index) {
            if self.drop_held_status(ring, member, referenced, lun) {
                self.kick(member);
                return Some(TMF_FUNCTION_COMPLETE);
            }
            let Some(task_index) = self.own_task(member, referenced).filter(|&task_index| {
                self.command_ref(task_index)
                    .is_some_and(|command| command.lun == *lun)
            }) else {
                continue;
            };
            // A set function of the Session has it, and ends it.
            if members
                .iter()
                .any(|&holder| self.fence_drains_task(holder, task_index))
            {
                return Some(TMF_TASK_DOES_NOT_EXIST);
            }
            let Some(task) = self.tasks.get_mut(task_index) else {
                continue;
            };
            let running = task.inflight.is_some();
            task.cleared = true;
            task.awaited |= running;
            if let Some(connection) = self.connections[member].as_mut() {
                connection.cleared_tasks_due = true;
            }
            self.kick(member);
            if !running {
                return Some(TMF_FUNCTION_COMPLETE);
            }
            if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
                connection.pending_abort = Some(PendingAbort {
                    task_index,
                    tmf_itt: itt,
                });
            }
            return None;
        }
        Some(self.abort_unreceived(index, referenced, bhs))
    }

    /// ABORT TASK SET (SAM-3 7.3), CLEAR TASK SET (7.5) or LOGICAL UNIT RESET
    /// (7.6): the tasks of `scope` on the LU, in an order that leaves no status
    /// behind the response (RFC 7143 4.2.3.3). The function affects the
    /// commands below its CmdSN. With that at ExpCmdSN they have all come.
    /// With it ahead, the function also waits for the rest, and each ends as
    /// it comes (`end_under_function`). A command from its CmdSN on is not
    /// affected.
    fn abort_set(
        &mut self,
        ring: &IORing,
        index: usize,
        itt: u32,
        bhs: &[u8; BHS_LENGTH],
        scope: SetScope,
    ) {
        let overlapping = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| connection.fence.is_some());
        if overlapping {
            self.send_tmf_response(ring, index, itt, TMF_FUNCTION_REJECTED);
            return;
        }
        // The LUN field of a target reset is reserved (RFC 7143 11.5.3), and
        // the reset reaches every LU while there is no access control.
        let (lus, numbers) = if scope == SetScope::Target {
            (LuSet::Target, self.configured_itl())
        } else {
            let lun = bhs_lun(bhs);
            let (presence, number) = self.presence_of(&lun);
            if matches!(presence, LunPresence::Missing) {
                self.note_missing_lun(index, lun);
                self.send_tmf_response(ring, index, itt, TMF_LUN_DOES_NOT_EXIST);
                return;
            }
            (LuSet::Lun(lun), vec![LunNumber::new(number)])
        };
        let Some(address) = self.address(index) else {
            return;
        };
        let (mut affected, collecting) = self.end_own_tasks_on(ring, index, address, lus, &numbers);
        for &number in &numbers {
            affected.extend(self.clear_elsewhere(
                address,
                number,
                scope.third_party_notice().as_slice(),
                None,
            ));
        }
        // What the copy manager sent there is in this Task Set too, so a copy
        // of another LU that uses the LU ends (ADR-0113).
        if scope != SetScope::Session {
            for &number in &numbers {
                self.reset_copy_targets(number);
            }
        }
        // SAM-3 7.6: the reset is done before the response can go.
        if matches!(scope, SetScope::LogicalUnit | SetScope::Target) {
            for &number in &numbers {
                self.reset_logical_unit(number);
            }
        }
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        // A Ring operation ends by itself. An initiator may never end a
        // sequence, so that wait alone is on a clock.
        if collecting {
            self.ping_clock.begin_wait(&mut connection.nop);
        }
        connection.fence = Some(ResponseFence::new(itt, lus, affected));
        let cmd_sn = bhs_cmd_sn(bhs);
        if serial_before(self.exp_cmd_sn(index), cmd_sn) {
            self.await_commands_below(index, lus, cmd_sn);
        }
        self.advance_fence(ring, index);
    }

    /// End the tasks of Connection `index` on `lus`, as a function that
    /// aborts a set of tasks ends them on its own Connection (ADR-0075).
    /// Returns those it waits for, and whether one of them collects Data-Out.
    fn end_own_tasks_on(
        &mut self,
        ring: &IORing,
        index: usize,
        address: ConnectionAddress,
        lus: LuSet,
        numbers: &[LunNumber],
    ) -> (Vec<usize>, bool) {
        // A status in the Transmit queue has not started, and would follow the
        // response (RFC 7143 11.6.1).
        while self.drop_queued_status_on(ring, index, &lus) {}
        // Each command of this Connection on the LU ends, but one that still
        // waits for Data-Out keeps its slot until the sequence ends (RFC 7143
        // 11.5.1). Nothing refuses a data segment on this PDU (11.5.2), and one
        // can finish arriving after a status has started. A command that far
        // on has no task left in the set: no response of it can follow, since
        // its transmit comes first.
        let mut collecting = Vec::new();
        for task_index in 0..self.commands.len() {
            let Some(command) = self.command_ref(task_index) else {
                continue;
            };
            if !command.connection.is(index)
                || !lus.covers(&command.lun)
                || is_silent_flush(&command.stage)
                || self.is_detached(task_index)
            {
                continue;
            }
            if awaits_data_out(&command.stage) {
                collecting.push(task_index);
            } else {
                let itt = command.itt;
                self.release_held_command(ring, task_index);
                self.note_aborted(index, itt);
            }
        }
        let in_set = |task: &ScsiTask| {
            task.address == Some(address)
                && numbers.iter().any(|&number| task.on_lun(number))
                && !task.answered
        };
        self.abort_matching(ring, in_set);
        let mut affected: Vec<usize> = self
            .tasks
            .iter()
            .filter(|(_, task)| in_set(task) && task.inflight.is_some())
            .map(|(task_index, _)| task_index)
            .collect();
        affected.extend(collecting.iter().copied());
        (affected, !collecting.is_empty())
    }

    /// The tasks of PERSISTENT RESERVE OUT PREEMPT AND ABORT on the LU of
    /// `admitted`, which has preempted the Initiator ports whose live
    /// Sessions are `sessions` (SPC-3 5.6.10.5, ADR-0118). Every task of
    /// those Sessions on the LU ends, but the PROUT itself, whose status
    /// `response` waits for them behind a Response Fence (RFC 7143 4.2.2.3.4
    /// f). A Third-party Session that loses one hears of it on that I_T_L,
    /// and the issuer's own Session only by the status (SAM-3 5.7.2). Each
    /// of the Sessions drops its prevention of medium removal there (SPC-3
    /// 6.13).
    #[inline(never)]
    pub(super) fn preempt_and_abort(
        &mut self,
        ring: &IORing,
        index: usize,
        (admitted, response): (Admitted, Respond),
        number: LunNumber,
        sessions: &[u16],
    ) {
        let Some(address) = self.address(index) else {
            return;
        };
        let lus = LuSet::Lun(admitted.lun);
        let (mut affected, collecting) = if sessions.contains(&address.tsih) {
            self.end_own_tasks_on(ring, index, address, lus, &[number])
        } else {
            (Vec::new(), false)
        };
        let notices = [
            UnitAttention::RegistrationsPreempted {
                aborted_tasks: true,
            },
            UnitAttention::CommandsClearedByAnotherInitiator,
        ];
        affected.extend(self.clear_elsewhere(address, number, &notices, Some(sessions)));
        affected.extend(self.preempt_copy_targets(number, sessions));
        for session in self.sessions.iter_mut().flatten() {
            if sessions.contains(&session.tsih) {
                session.prevented.retain(|held| *held != number);
            }
        }
        self.leave_task_set(admitted.task_index);
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        if collecting {
            self.ping_clock.begin_wait(&mut connection.nop);
        }
        connection.fence = Some(ResponseFence::for_status(
            admitted.itt,
            admitted.lun,
            affected,
        ));
        connection.outgoing.push_back(Outgoing::Status {
            admitted,
            response,
            admission: false,
            data_in: DataIn::Bytes(Vec::new()),
            after: AfterSend::Nothing,
        });
        self.advance_fence(ring, index);
        self.send_queued(ring, index);
    }

    /// TARGET COLD RESET (RFC 7143 11.5.1): every Session of the Target ends,
    /// as a power-on ends it (SAM-3 6.3.1), and every stopped LU starts. It
    /// ends the way a Logout that closes the Session does. Every other
    /// Connection closes and goes, which ends its Ring operations. Then this
    /// Connection's tasks end, the response goes, and this Connection
    /// closes. A function standing here never answers, and what this
    /// Connection held ahead of a CmdSN gap goes (RFC 7143 4.2.3.3).
    fn cold_reset(&mut self, ring: &IORing, index: usize, itt: u32) {
        let Some(address) = self.address(index) else {
            return;
        };
        // No command can store a stop behind this: none is admitted on a
        // Connection that closes. The flush of an `IMMED=1` stop or
        // SYNCHRONIZE CACHE runs on, and so does a format whose `IMMED=1` GOOD
        // has gone out.
        for state in self.luns.iter_mut().flatten().filter_map(Lun::state_mut) {
            state.power = Power::Active;
        }
        // A power-on drops every Registration, since riscsi keeps none
        // through a power loss (SPC-3 6.12.3, ADR-0117).
        self.registrations.clear();
        // No login joins a Session of the Target from here on, and a Session
        // that only a waiting Connection reinstatement kept goes now.
        for session in 0..self.sessions.len() {
            self.begin_closure(session);
        }
        let others = self
            .connections
            .iter()
            .flatten()
            .map(|connection| connection.address)
            .filter(|&other| other != address)
            .collect();
        let response = ClosingResponse::TaskManagement(TMF_FUNCTION_COMPLETE);
        self.begin_logout(ring, index, address, itt, others, response);
    }

    /// Take the tasks on this LU of the issuing Session's other Connections
    /// (ADR-0090), and with `notices`, those of other Sessions too (ADR-0078),
    /// raising them in order on each Session that loses one. With `sessions`,
    /// only the Sessions of those TSIHs lose any, the issuer's own included.
    /// Each task ends in its own Connection's turn, the only one that holds
    /// its Ring operation. Returns those with a Ring operation, which the
    /// response has to outlast.
    pub(super) fn clear_elsewhere(
        &mut self,
        issuer: ConnectionAddress,
        number: LunNumber,
        notices: &[UnitAttention],
        sessions: Option<&[u16]>,
    ) -> Vec<usize> {
        let mut running = Vec::new();
        for task_index in 0..self.tasks.slot_count() {
            let Some(task) = self.tasks.get(task_index) else {
                continue;
            };
            if !task.on_lun(number) || task.address == Some(issuer) {
                continue;
            }
            let tsih = task.address.map(|address| address.tsih);
            let reached =
                sessions.is_none_or(|sessions| tsih.is_some_and(|tsih| sessions.contains(&tsih)));
            // The issuer's own Session loses a task to its own function, whose
            // response tells it: no unit attention (SAM-3 5.7.3). A task whose
            // status has gone, and only its flush is left, is spared.
            let own_session = tsih == Some(issuer.tsih);
            if !reached || (!own_session && notices.is_empty()) || task.answered {
                continue;
            }
            let in_ring = task.inflight.is_some();
            let owner = self.connection_of_task(task_index);
            if in_ring {
                running.push(task_index);
            }
            let notify = owner.filter(|owner| !self.aborted_by_its_session(*owner, task_index));
            let Some(task) = self.tasks.get_mut(task_index) else {
                continue;
            };
            task.awaited |= in_ring;
            if let Some(owner) = notify
                && !std::mem::replace(&mut task.cleared, true)
            {
                if !own_session {
                    for &notice in notices {
                        self.raise_notice(tsih, number, notice);
                    }
                }
                if let Some(connection) = self.connections[owner].as_mut() {
                    connection.cleared_tasks_due = true;
                }
                self.kick(owner);
            }
        }
        running
    }

    /// A function of the task's own Session has it, and that function's
    /// response is the notice.
    fn aborted_by_its_session(&self, index: usize, task_index: usize) -> bool {
        self.fence_drains_task(index, task_index)
            || self
                .connections
                .get(index)
                .and_then(Option::as_ref)
                .and_then(|connection| connection.pending_abort)
                .is_some_and(|pending| pending.task_index == task_index)
    }

    fn raise_notice(&mut self, tsih: Option<u16>, number: LunNumber, notice: UnitAttention) {
        if let Some(session) = self
            .sessions
            .iter_mut()
            .flatten()
            .find(|session| Some(session.tsih) == tsih)
        {
            session.attentions.raise(number, notice);
        }
    }

    /// The rest of a logical unit reset once its tasks are taken (SAM-3
    /// 6.3.3, ADR-0086): a unit attention on every I_T_L of the LU, issuer
    /// included, no prevention of medium removal left (SBC-4 5.14), and no
    /// copy results (SPC-3 6.17.2), with no flush. Stop and format state stay
    /// as they are.
    fn reset_logical_unit(&mut self, number: LunNumber) {
        self.raise_on_lu(number, UnitAttention::LogicalUnitReset, None);
        self.end_preventions(number);
        self.copy_results.forget_lun(number);
    }

    /// End what another Session's CLEAR TASK SET took from this Connection.
    /// An R2T already on the socket still goes, and the Data-Out it solicits
    /// is dropped as an aborted task's.
    pub(super) fn end_cleared_tasks(&mut self, ring: &IORing, index: usize) {
        let Some(address) = self.address(index) else {
            return;
        };
        let due = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| connection.cleared_tasks_due && !connection.closing);
        if !due {
            return;
        }
        let cleared = |tasks: &TaskSlots, task_index: usize| {
            tasks.get(task_index).is_some_and(|task| task.cleared)
        };
        // A status that has not started is the pending status of SAM-3 7.5.
        while let Some((admitted, data_in, after)) = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .and_then(|connection| {
                let tasks = &self.tasks;
                connection.take_queued_status(|admitted| cleared(tasks, admitted.task_index))
            })
        {
            data_in.release(ring);
            after.release(ring);
            self.free_idle_task(admitted.task_index);
            self.end_in_flight(index, admitted.itt);
        }
        for task_index in 0..self.commands.len() {
            let itt = self
                .command_ref(task_index)
                .filter(|command| command.connection.is(index) && cleared(&self.tasks, task_index))
                .map(|command| command.itt);
            if let Some(itt) = itt {
                self.release_held_command(ring, task_index);
                self.note_aborted(index, itt);
            }
        }
        self.abort_matching(ring, |task| task.cleared && task.address == Some(address));
        let ending = self
            .tasks
            .tasks()
            .any(|task| task.cleared && task.address == Some(address) && task.inflight.is_some());
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.cleared_tasks_due = false;
            connection.window_update_due = !ending;
        }
        if self.resume_receive(ring, index).is_err() {
            self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
        }
    }

    /// Carry a MaxCmdSN that no PDU will (RFC 7143 11.4). This NOP-In wants no
    /// answer and takes no StatSN (11.19).
    pub(super) fn send_window_update(&mut self, ring: &IORing, index: usize) {
        let due = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| connection.window_update_due);
        if !due {
            return;
        }
        let closed = self.window_closed(index);
        let free = self.side_transmit_free(index);
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        // Commands came first and filled the window, so the initiator knew
        // of its places, and their statuses carry the next ones.
        if closed {
            connection.window_update_due = false;
        } else if free {
            connection.window_update_due = false;
            self.send_nop_in(ring, index, RESERVED_TTT, RESERVED_TTT, &[], false);
        }
    }

    /// A task with a Ring operation ended, and functions on other Connections
    /// may wait for it. Their own turns move their fences (ADR-0074).
    pub(super) fn tell_issuers(&mut self, task_index: usize) {
        let owner = self.connection_of_task(task_index);
        for index in 0..self.connections.len() {
            if Some(index) == owner {
                continue;
            }
            let Some(connection) = self.connections[index].as_mut() else {
                continue;
            };
            let drained = connection
                .fence
                .as_mut()
                .is_some_and(|fence| fence.affects(task_index) && fence.task_ended(task_index));
            if drained {
                connection.end_function_wait(self.ping_clock.ticks);
                self.kick(index);
            }
            // ABORT TASK from another Connection of the Session: its response
            // goes in its own Connection's turn.
            let Some(connection) = self.connections[index].as_mut() else {
                continue;
            };
            if let Some(pending) = connection
                .pending_abort
                .take_if(|pending| pending.task_index == task_index)
            {
                connection.outgoing.push_back(Outgoing::TaskManagement {
                    itt: pending.tmf_itt,
                    response: TMF_FUNCTION_COMPLETE,
                });
                self.kick(index);
            }
        }
    }

    /// The status that took StatSN `stat_sn` told this Session of aborted tasks
    /// on `lun` (RFC 7143 4.2.3.3 e).
    pub(super) fn fence_status(&mut self, index: usize, lun: [u8; 8], stat_sn: u32) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection
                .attention_fences
                .push(ResponseFence::behind_status(lun, stat_sn));
        }
    }

    /// Move the fences as far as they can go now. Everything that can move one
    /// calls this: an ExpStatSN, the end of a task, the end of a transmit, a
    /// status.
    #[inline]
    pub(super) fn advance_fence(&mut self, ring: &IORing, index: usize) {
        // Nearly every call finds nothing to move: one look decides.
        let idle = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_none_or(|connection| {
                !connection.solicit_due
                    && connection.fence.is_none()
                    && connection.attention_fences.is_empty()
            });
        if !idle {
            self.move_fences(ring, index);
        }
    }

    #[inline(never)]
    fn move_fences(&mut self, ring: &IORing, index: usize) {
        self.send_due_solicit(ring, index);
        self.advance_function_fence(ring, index);
        self.advance_attention_fences(ring, index);
    }

    /// A function on another Connection of the Session waits for this one's
    /// acknowledgement (`ack_marks`), so ask for it here.
    fn send_due_solicit(&mut self, ring: &IORing, index: usize) {
        let due = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| connection.solicit_due && !connection.closing);
        if due && self.side_transmit_free(index) {
            if let Some(connection) = self.connections[index].as_mut() {
                connection.solicit_due = false;
            }
            self.send_nop_solicit(ring, index);
        }
    }

    fn advance_function_fence(&mut self, ring: &IORing, index: usize) {
        let Some(lus) = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .filter(|connection| !connection.closing)
            .and_then(|connection| connection.fence.as_ref())
            .map(ResponseFence::lus)
        else {
            return;
        };
        let status_held = self.session_holds_status(index, &lus);
        self.mark_session_acks(index);
        let others_pending = self.others_unacknowledged(index);
        let free = self.side_transmit_free(index);
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        let (exp_stat_sn, stat_sn) = (connection.exp_stat_sn, connection.stat_sn);
        let Some(fence) = connection.fence.as_mut() else {
            return;
        };
        let mut cleared = false;
        let mut held_status = None;
        match fence.next_step(exp_stat_sn, stat_sn, status_held) {
            FenceStep::Drain => {}
            FenceStep::Idle => connection.end_function_wait(self.ping_clock.ticks),
            FenceStep::AwaitAck => self.ping_clock.begin_wait(&mut connection.nop),
            FenceStep::Solicit => {
                self.ping_clock.begin_wait(&mut connection.nop);
                if free {
                    fence.note_solicited();
                    self.send_nop_solicit(ring, index);
                }
            }
            // The other Connections of the Session have yet to acknowledge
            // what they sent before the function ended (RFC 7143 11.6.1).
            FenceStep::Respond { .. } if others_pending => {
                self.ping_clock.begin_wait(&mut connection.nop)
            }
            FenceStep::Respond { itt } if fence.holds_status() => {
                if free {
                    held_status = Some(itt);
                }
            }
            FenceStep::Respond { itt } => {
                if free {
                    fence.response_sent(stat_sn);
                    connection.ack_marks = None;
                    connection.end_function_wait(self.ping_clock.ticks);
                    self.send_tmf_response(ring, index, itt, TMF_FUNCTION_COMPLETE);
                }
            }
            FenceStep::Clear => {
                connection.fence = None;
                connection.end_function_wait(self.ping_clock.ticks);
                cleared = true;
            }
        }
        if let Some(itt) = held_status {
            self.send_fenced_status(ring, index, itt);
        }
        if cleared {
            self.kick_other_members(index);
        }
    }

    /// Put the status of PERSISTENT RESERVE OUT PREEMPT AND ABORT `itt` on
    /// the socket, which is free, now that its tasks have ended and what was
    /// sent before is acknowledged (ADR-0118). A status on its LU still
    /// queued ahead of it precedes it and goes first. Another Session's
    /// function may have dropped it, and then the fence has nothing to hold.
    #[inline(never)]
    fn send_fenced_status(&mut self, ring: &IORing, index: usize, itt: u32) {
        let stat_sn = self.sn_pair(index).0;
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        let Some(lus) = connection.fence.as_ref().map(ResponseFence::lus) else {
            return;
        };
        let position = connection.outgoing.iter().position(|outgoing| {
            matches!(outgoing, Outgoing::Status { admitted, .. }
                if admitted.itt == itt || lus.covers(&admitted.lun))
        });
        let Some(position) = position else {
            connection.fence = None;
            connection.end_function_wait(self.ping_clock.ticks);
            self.kick_other_members(index);
            return;
        };
        let ours = matches!(
            connection.outgoing.get(position),
            Some(Outgoing::Status { admitted, .. }) if admitted.itt == itt
        );
        if !ours {
            self.send_queued(ring, index);
            return;
        }
        let Some(Outgoing::Status {
            admitted,
            response,
            admission,
            data_in,
            after,
        }) = connection.outgoing.remove(position)
        else {
            return;
        };
        if let Some(fence) = connection.fence.as_mut() {
            fence.response_sent(stat_sn);
        }
        connection.ack_marks = None;
        connection.end_function_wait(self.ping_clock.ticks);
        self.start_status(ring, index, admitted, response, admission, data_in, after);
    }

    /// The other Connections of this Connection's Session.
    fn other_members(&self, index: usize) -> Vec<usize> {
        self.session_of(index)
            .filter(|session| session.connections.len() > 1)
            .map(|session| {
                session
                    .connections
                    .iter()
                    .copied()
                    .filter(|&member| member != index)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A fence here has cleared or gone, and a status held behind it on
    /// another Connection of the Session may go (ADR-0090).
    pub(super) fn kick_other_members(&mut self, index: usize) {
        for member in self.other_members(index) {
            self.kick(member);
        }
    }

    /// A status on an LU of `lus` is held on some Connection of this one's
    /// Session.
    fn session_holds_status(&self, index: usize, lus: &LuSet) -> bool {
        let holds = |member: usize| {
            self.connections
                .get(member)
                .and_then(Option::as_ref)
                .is_some_and(|connection| connection.holds_status_on(lus))
        };
        holds(index) || self.other_members(index).into_iter().any(holds)
    }

    /// The function's tasks have ended: mark the StatSN each other Connection
    /// of the Session has to see acknowledged, and solicit it there (RFC 7143
    /// 11.6.1).
    fn mark_session_acks(&mut self, index: usize) {
        let drained = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| {
                connection.ack_marks.is_none()
                    && connection
                        .fence
                        .as_ref()
                        .is_some_and(ResponseFence::drained)
            });
        if !drained {
            return;
        }
        let mut marks = Vec::new();
        for member in self.other_members(index) {
            let Some(connection) = self.connections[member].as_mut() else {
                continue;
            };
            if connection.closing || connection.exp_stat_sn == connection.stat_sn {
                continue;
            }
            marks.push((connection.address, connection.stat_sn));
            connection.solicit_due = true;
            self.kick(member);
        }
        if !marks.is_empty() && !self.ack_waiters.contains(&index) {
            self.ack_waiters.push(index);
        }
        if let Some(connection) = self.connections[index].as_mut() {
            connection.ack_marks = Some(marks);
        }
    }

    /// Drop each mark its Connection has acknowledged, or that has gone.
    /// Returns whether any is left.
    fn others_unacknowledged(&mut self, index: usize) -> bool {
        let Some(marks) = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| connection.ack_marks.as_ref())
            .filter(|marks| !marks.is_empty())
        else {
            return false;
        };
        let left: Vec<(ConnectionAddress, u32)> = marks
            .iter()
            .copied()
            .filter(|&(address, until)| {
                self.connection_index(address)
                    .and_then(|member| self.connections[member].as_ref())
                    .is_some_and(|connection| {
                        !connection.closing
                            && !acknowledged(connection.exp_stat_sn, until, connection.stat_sn)
                    })
            })
            .collect();
        let pending = !left.is_empty();
        if let Some(connection) = self.connections[index].as_mut() {
            connection.ack_marks = Some(left);
        }
        if !pending {
            self.ack_waiters.retain(|&waiter| waiter != index);
        }
        pending
    }

    /// This Connection's ExpStatSN moved, and a function on another
    /// Connection of the Session may have waited for it.
    fn tell_ack_waiters(&mut self, index: usize) {
        let Some(address) = self.address(index) else {
            return;
        };
        for waiter in self.ack_waiters.clone() {
            let waits = self
                .connections
                .get(waiter)
                .and_then(Option::as_ref)
                .and_then(|connection| connection.ack_marks.as_ref())
                .is_some_and(|marks| marks.iter().any(|(marked, _)| *marked == address));
            if waits {
                self.kick(waiter);
            }
        }
    }

    /// Only the fence of a held status has anything to ask for or wait on.
    fn advance_attention_fences(&mut self, ring: &IORing, index: usize) {
        let fenced = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .filter(|connection| !connection.closing && !connection.attention_fences.is_empty());
        let Some(connection) = fenced else {
            return;
        };
        // Statuses held on any Connection of the Session (ADR-0090).
        let mut held: Vec<[u8; 8]> = connection.queued_status_luns().collect();
        for member in self.other_members(index) {
            if let Some(other) = self.connections[member].as_ref() {
                held.extend(other.queued_status_luns());
            }
        }
        let free = self.side_transmit_free(index);
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        let (exp_stat_sn, stat_sn) = (connection.exp_stat_sn, connection.stat_sn);
        let mut step = FenceStep::Idle;
        let before = connection.attention_fences.len();
        connection.attention_fences.retain_mut(|fence| {
            let status_held = held.iter().any(|lun| fence.covers(lun));
            let next = fence.next_step(exp_stat_sn, stat_sn, status_held);
            if status_held {
                step = next;
            }
            next != FenceStep::Clear
        });
        let cleared = connection.attention_fences.len() != before;
        match step {
            FenceStep::AwaitAck => self.ping_clock.begin_wait(&mut connection.nop),
            FenceStep::Solicit => {
                self.ping_clock.begin_wait(&mut connection.nop);
                if free {
                    if let Some(fence) = connection
                        .attention_fences
                        .iter_mut()
                        .find(|fence| held.iter().any(|lun| fence.covers(lun)))
                    {
                        fence.note_solicited();
                    }
                    self.send_nop_solicit(ring, index);
                }
            }
            _ if connection.fence.is_none() => connection.nop.end_wait(self.ping_clock.ticks),
            _ => {}
        }
        if cleared {
            self.kick_other_members(index);
        }
    }

    /// Keep `received` if it acknowledges more. Returns whether a fence stands
    /// that this may move. Inlined, so that the cold caller does not take it
    /// off the receive path.
    #[inline(always)]
    pub(super) fn note_exp_stat_sn(&mut self, index: usize, received: u32) -> bool {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return false;
        };
        let exp_stat_sn = next_exp_stat_sn(connection.exp_stat_sn, received, connection.stat_sn);
        let moved = exp_stat_sn != connection.exp_stat_sn;
        connection.exp_stat_sn = exp_stat_sn;
        let fenced = connection.fence.is_some() || !connection.attention_fences.is_empty();
        if moved && !self.ack_waiters.is_empty() {
            self.tell_ack_waiters(index);
        }
        moved && fenced
    }

    /// The initiator will hear no more of this function: the Connection is
    /// closing, and what the fence held closes with it.
    pub(super) fn drop_fence(&mut self, index: usize) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.fence = None;
            connection.ack_marks = None;
            connection.attention_fences.clear();
            connection.nop.end_wait(self.ping_clock.ticks);
        }
        self.drop_function_wait(index);
        self.ack_waiters.retain(|&waiter| waiter != index);
        self.kick_other_members(index);
    }

    /// Status on this LU waits for a fence of this Connection, or of another
    /// Connection of its Session (ADR-0090). Only a Session of several
    /// Connections pays for the second look.
    pub(super) fn fences(&self, index: usize, lun: &[u8; 8]) -> bool {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return false;
        };
        connection.fences(lun) || self.other_member_fences(connection.session, index, lun)
    }

    #[inline(never)]
    fn other_member_fences(&self, session: usize, index: usize, lun: &[u8; 8]) -> bool {
        let Some(session) = self.sessions.get(session).and_then(Option::as_ref) else {
            return false;
        };
        session.connections.len() > 1
            && session.connections.iter().any(|&member| {
                member != index
                    && self
                        .connections
                        .get(member)
                        .and_then(Option::as_ref)
                        .is_some_and(|connection| connection.fences(lun))
            })
    }

    /// The task is one this Connection's fence is waiting for. Only a task
    /// with a Target Transfer Tag keeps its command after the function starts.
    pub(super) fn fence_drains_task(&self, index: usize, task_index: usize) -> bool {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| connection.fence.as_ref())
            .is_some_and(|fence| fence.affects(task_index))
    }

    /// A Data-Out of a sequence the fence is waiting for (RFC 7143 11.5.1). Its
    /// bytes are never used, so they are not kept. The F bit ends the wait: the
    /// initiator is told to end the sequence early, so it may not be all the
    /// data, and all the data without the F bit is not the end.
    pub(super) fn drain_data_out(
        &mut self,
        ring: &IORing,
        index: usize,
        task_index: usize,
        bhs: &[u8; BHS_LENGTH],
        dsl: usize,
    ) {
        let Some((end, _)) = self.data_out_end(task_index, bhs, dsl) else {
            if !self.is_data_out_of_aborted_task(index, bhs_itt(bhs)) {
                self.fault_close(ring, index, self.data_out_fault(index, bhs, dsl));
            }
            return;
        };
        if bhs_final(bhs) {
            self.end_drained_command(ring, index, task_index);
            return;
        }
        match self
            .command_mut(task_index)
            .map(|command| &mut command.stage)
        {
            Some(LiveStage::Collecting(collect)) => {
                collect.filled = end;
                collect.next_data_sn = collect.next_data_sn.wrapping_add(1);
            }
            Some(LiveStage::Discarding(discard)) => {
                discard.filled = end;
                discard.next_data_sn = discard.next_data_sn.wrapping_add(1);
            }
            _ => {}
        }
    }

    fn end_drained_command(&mut self, ring: &IORing, index: usize, task_index: usize) {
        let Some(itt) = self.command_ref(task_index).map(|command| command.itt) else {
            return;
        };
        self.release_held_command(ring, task_index);
        self.note_aborted(index, itt);
        self.task_left_fence(ring, index, task_index);
    }

    fn task_left_fence(&mut self, ring: &IORing, index: usize, task_index: usize) {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        let drained = connection
            .fence
            .as_mut()
            .is_some_and(|fence| fence.task_ended(task_index));
        if drained {
            // Whatever comes next starts a wait of its own.
            connection.end_function_wait(self.ping_clock.ticks);
            self.advance_fence(ring, index);
        }
    }

    /// The task's LUN was destroyed while it collected Data-Out (ADR-0089).
    fn is_detached(&self, task_index: usize) -> bool {
        self.tasks.get(task_index).is_some_and(|task| task.detached)
    }

    /// ABORT TASK of a command whose LUN was destroyed while it collected
    /// Data-Out. It is still a task, so it ends with no status, and the rest
    /// of its sequence is dropped as an aborted task's. A set function that
    /// drains it answers for it instead. `None` when the tag names no such
    /// command.
    fn abort_detached(
        &mut self,
        ring: &IORing,
        index: usize,
        referenced: u32,
        lun: &[u8; 8],
    ) -> Option<u8> {
        let task_index = self
            .own_task(index, referenced)
            .filter(|&task_index| {
                self.command_ref(task_index).is_some_and(|command| {
                    command.lun == *lun && matches!(command.stage, LiveStage::Discarding(_))
                })
            })
            .filter(|task_index| self.is_detached(*task_index))?;
        if self.fence_drains_task(index, task_index) {
            return Some(TMF_TASK_DOES_NOT_EXIST);
        }
        self.release_held_command(ring, task_index);
        self.note_aborted(index, referenced);
        Some(TMF_FUNCTION_COMPLETE)
    }

    /// Data-Out of this task may already be on the wire.
    fn note_aborted(&mut self, index: usize, itt: u32) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.aborted.insert(itt);
        }
    }

    /// Drop the first status on an LU of `lus` that waits in this
    /// Connection's Transmit queue. It clears nothing it would have reported.
    fn drop_queued_status_on(&mut self, ring: &IORing, index: usize, lus: &LuSet) -> bool {
        let held = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .and_then(|connection| {
                connection.take_queued_status(|admitted| lus.covers(&admitted.lun))
            });
        let Some((admitted, data_in, after)) = held else {
            return false;
        };
        data_in.release(ring);
        after.release(ring);
        self.free_idle_task(admitted.task_index);
        self.end_in_flight(index, admitted.itt);
        true
    }

    /// Drop a status held for this task. It clears nothing it would have
    /// reported: that happens only when a status starts (`emit_response`).
    fn drop_held_status(&mut self, ring: &IORing, index: usize, itt: u32, lun: &[u8; 8]) -> bool {
        let held = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .and_then(|connection| {
                connection
                    .take_queued_status(|admitted| admitted.itt == itt && admitted.lun == *lun)
            });
        let Some((admitted, data_in, after)) = held else {
            return false;
        };
        data_in.release(ring);
        after.release(ring);
        self.free_idle_task(admitted.task_index);
        self.end_in_flight(index, admitted.itt);
        true
    }

    /// The aborted task's Ring operation has ended, however it ended, so the
    /// response can go. Returns the connection the abort belonged to.
    pub(super) fn finish_abort(&mut self, ring: &IORing, task_index: usize) -> bool {
        let Some(index) = self.connection_of_task(task_index) else {
            return false;
        };
        let in_set = self.fence_drains_task(index, task_index);
        let pending = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| connection.pending_abort)
            .filter(|pending| pending.task_index == task_index);
        let cleared = self.tasks.get(task_index).is_some_and(|task| task.cleared);
        if !in_set && pending.is_none() && !cleared {
            return false;
        }
        // A cleared task whose operation ended before its own turn could end
        // it still has its command, and no status.
        if let Some(command) = self.take_command(task_index) {
            let itt = command.itt;
            self.drop_command(ring, command);
            self.note_aborted(index, itt);
        }
        self.tasks.free(task_index);
        if cleared {
            if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
                connection.window_update_due = true;
            }
            self.send_window_update(ring, index);
        }
        if let Some(pending) = pending {
            if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
                connection.pending_abort = None;
            }
            self.send_tmf_response(ring, index, pending.tmf_itt, TMF_FUNCTION_COMPLETE);
        }
        if in_set {
            self.task_left_fence(ring, index, task_index);
        }
        true
    }

    /// Send the response now, or queue it until the socket is free.
    pub(super) fn send_tmf_response(
        &mut self,
        ring: &IORing,
        index: usize,
        itt: u32,
        response: u8,
    ) {
        self.queue(ring, index, Outgoing::TaskManagement { itt, response });
    }

    /// Data-Out of an aborted task may already have been on the wire.
    pub(super) fn is_data_out_of_aborted_task(&self, index: usize, itt: u32) -> bool {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| connection.aborted.contains(itt))
    }
}

/// A Target Transfer Tag of this command is still valid (RFC 7143 11.5.1). The
/// F bit of its last Burst moves a command out of these stages, and all the
/// data without that bit does not.
fn awaits_data_out(stage: &LiveStage) -> bool {
    matches!(stage, LiveStage::Collecting(_) | LiveStage::Discarding(_))
}
