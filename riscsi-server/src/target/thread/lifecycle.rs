//! LUN, Connection, and Session lifecycle on the Target thread, and orderly close.

use super::*;
use crate::target::registrations::NexusName;

impl TargetThreadState {
    /// Returns the reply when the command may proceed.
    pub(super) fn refuse_if_closing<T>(&self, reply: CommandReply<T>) -> Option<CommandReply<T>> {
        if self.closing {
            let _ = reply.send(Err(TargetError::Closing));
            None
        } else {
            Some(reply)
        }
    }

    pub(super) fn begin_shutdown(
        &mut self,
        ring: &IORing,
        reply: CommandReply<()>,
        stop: bool,
    ) -> Step {
        if self.closing {
            let _ = reply.send(Err(TargetError::Closing));
            return Step::Continue;
        }
        self.closing = true;
        self.stop_requested = true;
        self.refuse_pending_joins();
        self.refuse_pending_opens();
        // Nothing may start a write while the Connections close (ADR-0089).
        self.end_collecting_on(ring, Cutoff::Destroyed, |_| true);
        self.end_waiting_formats(ring);
        let sockets_left = self.abort_connection_pdu(ring, None);
        let tasks_left = self.abort_matching(ring, |_| true);
        if sockets_left == 0 && tasks_left == 0 {
            self.close_everything(ring, reply, stop)
        } else {
            self.aborts.push(AbortWait {
                kind: WaitKind::Shutdown,
                tasks_left,
                sockets_left,
                reply,
                stop,
            });
            Step::Continue
        }
    }

    /// Shutdown is the one thing that stops a format with `IMMED=1`
    /// (ADR-0099). One that still waits for older commands has no Ring
    /// operation to abort, so it ends here and gives its buffer back.
    fn end_waiting_formats(&mut self, ring: &IORing) {
        for task_index in 0..self.commands.len() {
            let waiting = self.command_ref(task_index).is_some_and(|command| {
                command.connection.is_background()
                    && matches!(
                        command.stage,
                        LiveStage::Medium(MediumKind::FormatDraining { .. })
                    )
            });
            if waiting && let Some(command) = self.take_command(task_index) {
                self.drop_command(ring, command);
            }
        }
    }

    pub(super) fn abort_matching(
        &mut self,
        _ring: &IORing,
        mut pred: impl FnMut(&ScsiTask) -> bool,
    ) -> usize {
        let mut matched = Vec::new();
        for (index, task) in self.tasks.iter() {
            if pred(task) && task.inflight.is_some() {
                matched.push(index);
            }
        }
        let mut waiting = 0;
        for index in matched {
            let Some(task) = self.tasks.get_mut(index) else {
                continue;
            };
            let Some(inflight) = task.inflight.as_mut() else {
                continue;
            };
            if !inflight.aborted {
                inflight.aborted = true;
                self.cut_medium(index);
            }
            waiting += 1;
        }
        waiting
    }

    pub(super) fn close_everything(
        &mut self,
        ring: &IORing,
        reply: CommandReply<()>,
        stop: bool,
    ) -> Step {
        self.tasks.clear();
        let parked = Rc::new(RefCell::new(ParkedClose {
            reply: Some(reply),
            left: 0,
            stop,
        }));
        self.give_back_format_zeros(ring, |_| true);
        self.give_back_data_in(ring);
        self.end_collecting_on(ring, Cutoff::Destroyed, |_| true);
        let scheduled =
            self.schedule_connection_closes(ring, &parked) + self.unbind_devices(ring, &parked);
        parked.borrow_mut().left = scheduled;
        if scheduled == 0 {
            if let Some(reply) = parked.borrow_mut().reply.take() {
                let _ = reply.send(Ok(()));
            }
            if stop { Step::Stop } else { Step::Continue }
        } else {
            Step::Continue
        }
    }

    pub(super) fn schedule_connection_closes(
        &mut self,
        ring: &IORing,
        parked: &Rc<RefCell<ParkedClose>>,
    ) -> usize {
        if let Some(immediate) = self.immediate.take() {
            immediate.release(ring);
        }
        let mut pending = Vec::new();
        for slot in &mut self.connections {
            let Some(connection) = slot.as_mut() else {
                continue;
            };
            if let Some(buffer) = connection.incoming.buffer.take() {
                ring.give_back(buffer);
            }
            let _ = ring.unregister_region(connection.header_region);
            let _ = ring.unregister_region(connection.data_region);
            let _ = ring.unregister_region(connection.receive_region);
            if let Some(fd) = connection.fd.take() {
                pending.push((connection.address, fd));
            }
        }
        let mut scheduled = 0;
        for (address, fd) in pending {
            self.closes.push(TrackedClose {
                future: ring.close(fd),
                parked: Rc::clone(parked),
                address,
            });
            scheduled += 1;
        }
        scheduled
    }

    /// Unbind every Block Device, which closes the Target's descriptors for
    /// it (ADR-0081). Returns how many flush first and end `parked` later.
    pub(super) fn unbind_devices(
        &mut self,
        ring: &IORing,
        parked: &Rc<RefCell<ParkedClose>>,
    ) -> usize {
        let mut flushing = 0;
        for entry in std::mem::take(&mut self.buffered_ios).into_iter().flatten() {
            if entry.io.device().needs_flush() {
                let waiter = DetachWaiter::Parked(Rc::clone(parked));
                self.flush_then_unbind(ring, entry.io, entry.writeback, waiter);
                flushing += 1;
            } else {
                let _ = entry.io.unregister(ring);
            }
        }
        flushing
    }

    /// Flush `io` on a Ring task, then unbind it and wake the inbox, which
    /// tells `waiter`. Changes still in memory would be lost when the
    /// descriptors close. A flush that returns GOOD still fails when a
    /// writeback error was counted since the binding began (ADR-0124).
    fn flush_then_unbind(
        &mut self,
        ring: &IORing,
        io: BufferedIO,
        writeback: Option<WritebackReports>,
        waiter: DetachWaiter,
    ) {
        let task_ring = ring.clone();
        let handle = ring.spawn_local(async move {
            let flushed = flush_device(&task_ring, &io).await.and_then(|()| {
                if writeback
                    .as_ref()
                    .is_some_and(WritebackReports::binding_owes)
                {
                    Err("a writeback error since the binding began may have lost writes".into())
                } else {
                    Ok(())
                }
            });
            if let Err(error) = &flushed {
                log::warn!(
                    "flush before Block Device {} unbinds failed: {error}",
                    io.device().name()
                );
            }
            let unbound = io.unregister(&task_ring).map_err(|error| error.to_string());
            let _ = task_ring.wake().signal();
            Detached {
                waiter,
                result: flushed.and(unbound),
            }
        });
        self.detaches.push(handle);
    }

    /// Tell the waiters of every Block Device that has flushed and unbound.
    pub(super) fn reap_detaches(&mut self) -> Step {
        let mut step = Step::Continue;
        let mut context = Context::from_waker(Waker::noop());
        let mut at = 0;
        while at < self.detaches.len() {
            let Poll::Ready(detached) = Pin::new(&mut self.detaches[at]).poll(&mut context) else {
                at += 1;
                continue;
            };
            // The task has ended, so its handle may go.
            drop(self.detaches.swap_remove(at));
            let next = match detached.waiter {
                DetachWaiter::Reply(reply) => {
                    let _ = reply.send(detached.result.map_err(TargetError::UnboundWithError));
                    Step::Continue
                }
                DetachWaiter::Parked(parked) => complete_parked(&parked),
            };
            if next == Step::Stop {
                step = Step::Stop;
            }
        }
        step
    }

    pub(super) fn close_lun(
        &mut self,
        ring: &IORing,
        number: LunNumber,
        reply: CommandReply<()>,
    ) -> Step {
        if number.is_administrative() {
            let _ = reply.send(Err("LUN 0 is administrative and cannot be destroyed".into()));
            return Step::Continue;
        }
        let idx = number.get() as usize;
        if idx >= self.luns.len() || self.luns[idx].is_none() {
            let _ = reply.send(Err(TargetError::LunNotFound(number.get())));
            return Step::Continue;
        }
        if let Some(held) = self.medium_held(number) {
            let _ = reply.send(Err(held));
            return Step::Continue;
        }
        self.cut_off_lun(ring, number, Cutoff::Destroyed, reply)
    }

    /// `export destroy` (ADR-0149): close `number` as `lun destroy` does, but
    /// only if no initiator uses it, and change nothing otherwise.
    pub(super) fn close_idle_lun(
        &mut self,
        ring: &IORing,
        number: LunNumber,
        reply: CommandReply<()>,
    ) -> Step {
        if let Some(busy) = self.lun_in_use(number) {
            let _ = reply.send(Err(busy));
            return Step::Continue;
        }
        self.close_lun(ring, number, reply)
    }

    /// What uses `number`, beyond what [`Self::medium_held`] finds: a task
    /// on it, a copy that names it, or a Registration on it.
    fn lun_in_use(&self, number: LunNumber) -> Option<TargetError> {
        let holder = if self.tasks.iter().any(|(_, task)| task.on_lun(number)) {
            "a command is in flight on it"
        } else if self.copy_names(number) {
            "an EXTENDED COPY names it"
        } else if self.registrations.is_registered(number) {
            "an initiator holds a Registration on it"
        } else {
            return None;
        };
        Some(TargetError::LunInUse {
            lun: number.get(),
            holder,
        })
    }

    /// What keeps the medium of `number` in place: a prevention of its
    /// removal (ADR-0100) or a format. A prevention has nothing left to keep
    /// once the medium is lost (ADR-0109). A format still holds, because only
    /// shutdown stops one that answered with `IMMED=1` (ADR-0099); on a lost
    /// medium its every operation fails, so it ends soon.
    fn medium_held(&self, number: LunNumber) -> Option<TargetError> {
        let holder = if self.removal_prevented(number) && !self.medium_lost(number) {
            "an initiator prevents its removal"
        } else if self.format_holds(number) {
            "a format is running"
        } else {
            return None;
        };
        Some(TargetError::LunInUse {
            lun: number.get(),
            holder,
        })
    }

    /// Whether the Block Device bound on `number` is lost.
    fn medium_lost(&self, number: LunNumber) -> bool {
        self.luns
            .get(number.get() as usize)
            .and_then(Option::as_ref)
            .and_then(Lun::binding)
            .and_then(|binding| self.device(binding))
            .is_some_and(|entry| entry.io.device().is_lost())
    }

    /// End every command on `number` as `cutoff` says (ADR-0089), and finish
    /// the destroy or removal once none has a Ring operation left.
    fn cut_off_lun(
        &mut self,
        ring: &IORing,
        number: LunNumber,
        cutoff: Cutoff,
        reply: CommandReply<()>,
    ) -> Step {
        self.end_waiting_on(ring, number, cutoff);
        self.end_collecting_on(ring, cutoff, |lun| lun == Some(number.get()));
        let waiting = self.abort_matching(ring, |task| task.on_lun(number))
            + self.abort_copy_pieces_on(number);
        if waiting > 0 {
            self.aborts.push(AbortWait {
                kind: WaitKind::Lun(number.get(), cutoff),
                tasks_left: waiting,
                sockets_left: 0,
                reply,
                stop: false,
            });
            return Step::Continue;
        }
        match cutoff {
            Cutoff::Destroyed => self.finish_lun_detach(ring, number, reply),
            Cutoff::Unbound => self.finish_remove_medium(ring, number, reply),
        }
    }

    /// How a command on `lun` whose Ring operation was aborted ends: as the
    /// `lun remove_medium` that waits for it says, or else as a gone LU.
    pub(super) fn cutoff_of(&self, lun: u64) -> Cutoff {
        self.aborts
            .iter()
            .find_map(|wait| match wait.kind {
                WaitKind::Lun(number, cutoff) if number == lun => Some(cutoff),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// The data LUN `number` of a removable medium, or why it is not one.
    fn removable_lun(&mut self, number: LunNumber) -> Result<&mut Lun, TargetError> {
        if number.is_administrative() {
            return Err("LUN 0 is administrative and has no medium".into());
        }
        let lun = self
            .luns
            .get_mut(number.get() as usize)
            .and_then(Option::as_mut)
            .ok_or(TargetError::LunNotFound(number.get()))?;
        if !lun.removable() {
            return Err(format!(
                "LUN {} has a fixed medium, which only lun destroy takes away",
                number.get()
            )
            .into());
        }
        Ok(lun)
    }

    /// `lun insert_medium`: put the Block Device into an unbound removable LUN.
    /// Its medium is loaded and the LU starts (ADR-0100). Its VPD pages now
    /// report the Block Device, so INQUIRY DATA HAS CHANGED follows NOT READY
    /// TO READY CHANGE (ADR-0135).
    pub(super) fn insert_medium(
        &mut self,
        ring: &IORing,
        number: LunNumber,
        (name, device): (BlockDeviceName, Arc<dyn BlockDevice>),
    ) -> Result<(), TargetError> {
        if self.removable_lun(number)?.binding().is_some() {
            return Err(format!("LUN {} already has a Block Device", number.get()).into());
        }
        let binding = self.attach_buffered_io(ring, name, device)?;
        let lun = self.removable_lun(number)?;
        lun.bind(binding);
        if let Some(state) = lun.state_mut() {
            *state = LuState::default();
        }
        self.raise_on_lu(number, UnitAttention::NotReadyToReadyChange, None);
        self.raise_on_lu(number, UnitAttention::InquiryDataHasChanged, None);
        Ok(())
    }

    /// `block_device rescan` read `capacity_bytes` for the Block Device
    /// `name` (ADR-0131). A format on an LU that binds it refuses the size,
    /// because the format covers the capacity it began with. A binding that
    /// serves the size already changes nothing. Otherwise every I_T_L Nexus
    /// of each LU that binds it and has a medium, neither ejected nor lost,
    /// hears CAPACITY DATA HAS CHANGED. Returns the capacity it served
    /// before, when it changed.
    pub(super) fn rescan_capacity(
        &mut self,
        name: &BlockDeviceName,
        capacity_bytes: u64,
    ) -> Result<Option<u64>, TargetError> {
        let Some(binding) = self.slot_named(name) else {
            return Ok(None);
        };
        let numbers: Vec<LunNumber> = self
            .luns
            .iter()
            .flatten()
            .filter(|lun| lun.binding() == Some(binding))
            .map(Lun::number)
            .collect();
        if let Some(number) = numbers.iter().find(|number| self.format_holds(**number)) {
            return Err(TargetError::LunInUse {
                lun: number.get(),
                holder: "a format is running",
            });
        }
        let entry = self.buffered_ios[binding.index()]
            .as_mut()
            .expect("a named slot is bound");
        let served = entry.io.capacity_bytes();
        if served == capacity_bytes {
            return Ok(None);
        }
        entry.io.set_capacity_bytes(capacity_bytes);
        if entry.lost.is_set() {
            return Ok(Some(served));
        }
        for number in numbers {
            let loaded = self
                .luns
                .get(number.get() as usize)
                .and_then(Option::as_ref)
                .and_then(Lun::state)
                .is_some_and(|state| state.medium == Medium::Loaded);
            if loaded {
                self.raise_on_lu(number, UnitAttention::CapacityDataHasChanged, None);
            }
        }
        Ok(Some(served))
    }

    /// `lun remove_medium`: take the Block Device out of a removable LUN,
    /// ejected or not. A prevention or a format refuses it, as it refuses
    /// `lun destroy`. Commands on the LUN end as for `lun destroy`, with
    /// MEDIUM NOT PRESENT.
    pub(super) fn remove_medium(
        &mut self,
        ring: &IORing,
        number: LunNumber,
        reply: CommandReply<()>,
    ) -> Step {
        let refusal = match self.removable_lun(number) {
            Ok(lun) if lun.binding().is_none() => Some(TargetError::Refused(format!(
                "LUN {} has no Block Device",
                number.get()
            ))),
            Ok(_) => self.medium_held(number),
            Err(error) => Some(error),
        };
        if let Some(refusal) = refusal {
            let _ = reply.send(Err(refusal));
            return Step::Continue;
        }
        self.cut_off_lun(ring, number, Cutoff::Unbound, reply)
    }

    /// The LU stays, in its first state: format corrupt goes with the
    /// medium (ADR-0100).
    pub(super) fn finish_remove_medium(
        &mut self,
        ring: &IORing,
        number: LunNumber,
        reply: CommandReply<()>,
    ) -> Step {
        let Some(lun) = self
            .luns
            .get_mut(number.get() as usize)
            .and_then(Option::as_mut)
        else {
            let _ = reply.send(Err(TargetError::LunNotFound(number.get())));
            return Step::Continue;
        };
        let binding = lun.take_binding();
        // An LU that reported its medium lost has said MEDIUM NOT PRESENT
        // already, and nothing changes for the initiator (ADR-0109).
        let told = lun
            .state()
            .is_some_and(|state| state.medium == Medium::Lost);
        if let Some(state) = lun.state_mut() {
            *state = LuState::default();
        }
        let Some(binding) = binding else {
            let _ = reply.send(Ok(()));
            return Step::Continue;
        };
        if !told {
            self.raise_on_lu(number, UnitAttention::MediumRemoved, None);
        }
        // The VPD pages lose the Block Device's limits, lost or not (ADR-0135).
        self.raise_on_lu(number, UnitAttention::InquiryDataHasChanged, None);
        self.forget_writeback_lun(binding, number);
        self.give_back_format_zeros(ring, |lun| lun == Some(number.get()));
        self.detach_device(ring, binding, reply)
    }

    pub(super) fn finish_lun_detach(
        &mut self,
        ring: &IORing,
        number: LunNumber,
        reply: CommandReply<()>,
    ) -> Step {
        let idx = number.get() as usize;
        let Some(mut lun) = self.luns.get_mut(idx).and_then(Option::take) else {
            let _ = reply.send(Err(TargetError::LunNotFound(number.get())));
            return Step::Continue;
        };
        self.remove_itl(number);
        self.raise_on_every_itl(UnitAttention::ReportedLunsDataHasChanged);
        let binding = lun.take_binding();
        while self.luns.len() > 1 && self.luns.last().is_some_and(|slot| slot.is_none()) {
            self.luns.pop();
        }
        let Some(binding) = binding else {
            let _ = reply.send(Ok(()));
            return Step::Continue;
        };
        self.forget_writeback_lun(binding, number);
        self.give_back_format_zeros(ring, |lun| lun == Some(number.get()));
        self.detach_device(ring, binding, reply)
    }

    /// Give back the IoBuf of every Data-In on the socket or in the Transmit
    /// queue, when the whole Target closes. Its socket operations have ended,
    /// so nothing more goes out, and the Connection slots are then dropped.
    fn give_back_data_in(&mut self, ring: &IORing) {
        for connection in self.connections.iter_mut().flatten() {
            if let Some(run) = connection.sending.as_mut() {
                run.data_in.give_back(ring);
            }
            for outgoing in &mut connection.outgoing {
                if let Outgoing::Status { data_in, .. } = outgoing {
                    data_in.give_back(ring);
                }
            }
        }
    }

    /// Give back the buffer of zeros of every format with `IMMED=1` on a LUN
    /// that `on_lun` picks whose GOOD is on the socket or in the Transmit
    /// queue. Its format then never runs. A read's IoBuf stays with its
    /// Data-In, which goes on from an Orphaned medium region (ADR-0087).
    fn give_back_format_zeros(
        &mut self,
        ring: &IORing,
        mut on_lun: impl FnMut(Option<u64>) -> bool,
    ) {
        for connection in self.connections.iter_mut().flatten() {
            if let Some(run) = connection.sending.as_mut()
                && on_lun(lun_from_iscsi(&run.admitted.lun))
            {
                run.after.give_back_zeros(ring);
            }
            for outgoing in &mut connection.outgoing {
                if let Outgoing::Status {
                    admitted, after, ..
                } = outgoing
                    && on_lun(lun_from_iscsi(&admitted.lun))
                {
                    after.give_back_zeros(ring);
                }
            }
        }
    }

    /// Give back the buffers of every command on a LUN that `on_lun` picks
    /// which still collects Data-Out, so that the Block Device can unbind. The
    /// rest of its sequence is read and dropped, and then it ends as `cutoff`
    /// says. Its task leaves the LU, so a LUN added under the same number
    /// never sees it (ADR-0089).
    pub(super) fn end_collecting_on(
        &mut self,
        ring: &IORing,
        cutoff: Cutoff,
        mut on_lun: impl FnMut(Option<u64>) -> bool,
    ) {
        for task_index in 0..self.commands.len() {
            let Some(command) = self.command_mut(task_index) else {
                continue;
            };
            if !on_lun(lun_from_iscsi(&command.lun)) {
                continue;
            }
            match &mut command.stage {
                stage @ LiveStage::Collecting(_) => {
                    let placeholder = LiveStage::Discarding(DiscardData::default());
                    let LiveStage::Collecting(collect) = std::mem::replace(stage, placeholder)
                    else {
                        continue;
                    };
                    *stage = LiveStage::Discarding(collect.discard(ring, cutoff));
                }
                _ => continue,
            }
            self.leave_task_set(task_index);
            if let Some(task) = self.tasks.get_mut(task_index) {
                task.detached = true;
            }
        }
    }

    pub(super) fn detach_device(
        &mut self,
        ring: &IORing,
        binding: DeviceSlot,
        reply: CommandReply<()>,
    ) -> Step {
        let Some(place) = self.buffered_ios.get_mut(binding.index()) else {
            let _ = reply.send(Ok(()));
            return Step::Continue;
        };
        let Some(entry) = place.as_mut() else {
            let _ = reply.send(Ok(()));
            return Step::Continue;
        };
        entry.lun_refs = entry.lun_refs.saturating_sub(1);
        if entry.lun_refs > 0 {
            let _ = reply.send(Ok(()));
            return Step::Continue;
        }
        let entry = place.take().expect("just checked");
        if entry.io.device().needs_flush() {
            let waiter = DetachWaiter::Reply(reply);
            self.flush_then_unbind(ring, entry.io, entry.writeback, waiter);
            return Step::Continue;
        }
        let result = entry
            .io
            .unregister(ring)
            .map_err(|error| TargetError::UnboundWithError(error.to_string()));
        let _ = reply.send(result);
        Step::Continue
    }

    pub(super) fn close_connection(
        &mut self,
        ring: &IORing,
        address: ConnectionAddress,
        reply: CommandReply<()>,
    ) -> Step {
        let found = self.connection_index(address);
        let Some(index) = found else {
            let _ = reply.send(Err(format!("connection {address} not found").into()));
            return Step::Continue;
        };
        if self.connections[index]
            .as_ref()
            .is_some_and(|connection| connection.closing)
        {
            let _ = reply.send(Err(format!("connection {address} is closing").into()));
            return Step::Continue;
        }
        let in_flight = self.in_flight_on(index);
        if let Some(connection) = self.connections[index].as_mut() {
            // Its immediate command holds no place in the window.
            connection.holds_window =
                in_flight > usize::from(connection.immediate_command.is_some());
        }
        self.give_receive_buffers(ring, index);
        self.release_immediate_of(ring, index);
        self.drop_fence(index);
        self.drop_ahead_of(index);
        // The flush of an `IMMED=1` stop or SYNCHRONIZE CACHE keeps its command
        // and runs on.
        let silent = self
            .commands_of(index)
            .filter(|&task_index| self.flush_is_silent(task_index))
            .count();
        self.drop_commands_of(ring, index);
        self.drop_send_run(ring, index);
        self.drop_queued_statuses(ring, index);
        let sockets_left = self.abort_connection_pdu(ring, Some(address));
        let tasks_left = self
            .abort_matching(ring, |task| task.address == Some(address) && !task.answered)
            + silent;
        if sockets_left == 0 && tasks_left == 0 {
            self.finish_connection_close(ring, address, reply)
        } else {
            self.aborts.push(AbortWait {
                kind: WaitKind::Connection(address),
                tasks_left,
                sockets_left,
                reply,
                stop: false,
            });
            Step::Continue
        }
    }

    /// The commands of the Connection at `index` that are in flight: those
    /// whose status, or the end that aborts them, is not yet on the socket.
    pub(super) fn in_flight_on(&self, index: usize) -> usize {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return 0;
        };
        let commands = self
            .commands_of(index)
            .filter(|&task_index| !self.flush_is_silent(task_index))
            .count();
        let queued = connection
            .outgoing
            .iter()
            .filter(|outgoing| matches!(outgoing, Outgoing::Status { .. }))
            .count();
        let sending = connection
            .sending
            .as_ref()
            .is_some_and(|run| !run.current_is_status);
        commands + queued + usize::from(sending)
    }

    /// Give up the send run on the socket, as a closing Connection does. A
    /// status not yet on the socket gives its place in the window back.
    pub(super) fn drop_send_run(&mut self, ring: &IORing, index: usize) {
        let Some(run) = self.take_send_run(index) else {
            return;
        };
        if !run.current_is_status {
            self.end_in_flight(index, run.admitted.itt);
        }
        // A format whose GOOD has started may have reached the initiator, so
        // it runs on (ADR-0099).
        let SendRun {
            admitted,
            data_in,
            after,
            ..
        } = run;
        data_in.release(ring);
        if let AfterSend::Format(format) = after {
            self.run_in_background(ring, &admitted, *format);
            return;
        }
        // Only the flush of an `IMMED=1` stop or SYNCHRONIZE CACHE kept the
        // slot past the start, and it does not run now.
        if after.keeps_task() {
            self.free_idle_task(admitted.task_index);
        }
        after.release(ring);
    }

    pub(super) fn finish_connection_close(
        &mut self,
        ring: &IORing,
        address: ConnectionAddress,
        reply: CommandReply<()>,
    ) -> Step {
        let Some(slot_index) = self.connection_index(address) else {
            let _ = reply.send(Err(format!("connection {address} not found").into()));
            return Step::Continue;
        };
        let (regions, fd) = {
            let Some(connection) = self.connections[slot_index].as_mut() else {
                let _ = reply.send(Err(format!("connection {address} not found").into()));
                return Step::Continue;
            };
            (connection.regions(), connection.fd.take())
        };
        self.give_receive_buffers(ring, slot_index);
        unregister_connection_regions(ring, regions);
        let Some(fd) = fd else {
            self.clear_connection(slot_index);
            self.wake_for_joins(ring);
            self.logouts_after_close();
            let _ = reply.send(Ok(()));
            return Step::Continue;
        };
        let parked = Rc::new(RefCell::new(ParkedClose {
            reply: Some(reply),
            left: 1,
            stop: false,
        }));
        self.closes.push(TrackedClose {
            future: ring.close(fd),
            parked,
            address,
        });
        Step::Continue
    }

    pub(super) fn add_lun(
        &mut self,
        ring: &IORing,
        number: LunNumber,
        device: Option<(BlockDeviceName, Arc<dyn BlockDevice>)>,
        removable: bool,
    ) -> Result<(), TargetError> {
        if number.is_administrative() {
            return Err("LUN 0 is administrative and cannot be added as a data LUN".into());
        }
        if !number.is_addressable() {
            return Err(format!("LUN {} is not addressable", number.get()).into());
        }
        let idx = number.get() as usize;
        self.ensure_lun_capacity(number.get());
        if self.luns[idx].is_some() {
            return Err(TargetError::LunExists(number.get()));
        }
        let binding = match device {
            Some((name, disk)) => Some(self.attach_buffered_io(ring, name, disk)?),
            None => None,
        };
        self.luns[idx] = Some(Lun::data(number, binding, removable)?);
        self.append_itl(number);
        self.raise_on_every_itl(UnitAttention::ReportedLunsDataHasChanged);
        Ok(())
    }

    pub(super) fn attach_buffered_io(
        &mut self,
        ring: &IORing,
        name: BlockDeviceName,
        device: Arc<dyn BlockDevice>,
    ) -> Result<DeviceSlot, String> {
        if let Some(binding) = self.slot_named(&name) {
            let entry = self.buffered_ios[binding.index()]
                .as_mut()
                .expect("a named slot is bound");
            entry.lun_refs += 1;
            // The LUN's I_T_L Nexuses begin now, after those already here.
            self.catch_up_writeback(binding);
            return Ok(binding);
        }
        let free = self.buffered_ios.iter().position(Option::is_none);
        let index = free.unwrap_or(self.buffered_ios.len());
        if index >= MEDIUM_REGION_CAP as usize {
            return Err(format!("medium region cap {MEDIUM_REGION_CAP} reached"));
        }
        let lbs = usize::from(device.logical_block_size());
        let count = self.max_burst_length.div_ceil(lbs);
        // One past the task count: WRITE AND VERIFY with BYTCHK=1 holds two
        // buffers, and without a spare it could never run with one task.
        let slots = self.task_queue_length + 1;
        let lost = device.lost_flag().cloned().unwrap_or_default();
        let read_only = device.read_only();
        let unmap_granularity_blocks = device.reported_unmap_granularity_blocks();
        let physical_block_exponent = device.physical_block_exponent();
        let rotation_rate = device.rotation_rate().get();
        let writeback = device.writeback().cloned().map(WritebackReports::new);
        let io = BufferedIO::register(device, ring, slots, count).map_err(|err| err.to_string())?;
        let entry = BufferedIoEntry {
            name,
            io,
            lun_refs: 1,
            lost,
            read_only,
            unmap_granularity_blocks,
            physical_block_exponent,
            rotation_rate,
            writeback,
        };
        match self.buffered_ios.get_mut(index) {
            Some(place) => *place = Some(entry),
            None => self.buffered_ios.push(Some(entry)),
        }
        Ok(DeviceSlot::new(index))
    }

    /// The slot where the Block Device `name` is bound on this Target.
    pub(super) fn slot_named(&self, name: &BlockDeviceName) -> Option<DeviceSlot> {
        let index = self
            .buffered_ios
            .iter()
            .position(|place| place.as_ref().is_some_and(|entry| entry.name == *name))?;
        Some(DeviceSlot::new(index))
    }

    /// Add the Connection of a leading login, which opens its Session.
    #[cfg(test)]
    pub(super) fn add_connection(
        &mut self,
        ring: &IORing,
        incoming: IncomingConnection,
    ) -> Result<(), String> {
        let (index, session, regions) = self.prepare_session(ring, &incoming)?;
        let stat_sn = incoming.stat_sn;
        self.place_connection(ring, index, session, incoming, regions, stat_sn)
    }

    /// Take a Connection slot, the PDU buffer regions and a Session for the
    /// leading Connection `incoming`. Returns the slot, the Session's index
    /// and the regions, or leaves nothing behind.
    pub(super) fn prepare_session(
        &mut self,
        ring: &IORing,
        incoming: &IncomingConnection,
    ) -> Result<(usize, usize, ConnectionRegions), String> {
        if self.session(incoming.tsih).is_some() {
            return Err(format!("TSIH {} already present", incoming.tsih));
        }
        let regions = self.register_connection_regions(ring, incoming)?;
        let Some(index) = self.free_connection_slot() else {
            unregister_connection_regions(ring, regions);
            return Err("connection slots full".into());
        };
        match self.insert_session(incoming, index) {
            Ok(session) => Ok((index, session, regions)),
            Err(error) => {
                unregister_connection_regions(ring, regions);
                Err(error)
            }
        }
    }

    /// The header and data regions of a new Connection's PDU buffers.
    pub(super) fn register_connection_regions(
        &self,
        ring: &IORing,
        incoming: &IncomingConnection,
    ) -> Result<ConnectionRegions, String> {
        let header_len = bhs_buffer_len(incoming.header_digest);
        let data_len = data_buffer_len(incoming.max_recv_data_segment_length, incoming.data_digest);
        let header = register_region(ring, header_len, self.pdu_buffer_depth)?;
        let data = match register_region(ring, data_len, DATA_SEGMENT_BUFFERS) {
            Ok(data) => data,
            Err(error) => {
                let _ = ring.unregister_region(header);
                return Err(error);
            }
        };
        match register_region(ring, RECEIVE_BUFFER_LEN, 1) {
            Ok(receive) => Ok(ConnectionRegions {
                header,
                data,
                receive,
            }),
            Err(error) => {
                let _ = ring.unregister_region(header);
                let _ = ring.unregister_region(data);
                Err(error)
            }
        }
    }

    pub(super) fn free_connection_slot(&self) -> Option<usize> {
        self.connections.iter().position(Option::is_none)
    }

    /// Put `incoming` in the free slot `index`, as a Connection of the Session
    /// at `session`, and start reading its first PDU. `stat_sn` is the StatSN
    /// of its next response.
    pub(super) fn place_connection(
        &mut self,
        ring: &IORing,
        index: usize,
        session: usize,
        incoming: IncomingConnection,
        regions: ConnectionRegions,
        stat_sn: u32,
    ) -> Result<(), String> {
        let (max_burst_length, immediate_limit, iscsi_protocol_level, tpgt) =
            self.sessions.get(session).and_then(Option::as_ref).map_or(
                (
                    MAX_BURST_LENGTH as usize,
                    0,
                    ISCSI_PROTOCOL_LEVEL,
                    DEFAULT_TARGET_PORTAL_GROUP_TAG,
                ),
                |session| {
                    (
                        session.max_burst_length,
                        session.immediate_limit,
                        session.iscsi_protocol_level,
                        session.tpgt,
                    )
                },
            );
        let slot = ConnectionSlot {
            address: incoming.address(),
            session,
            target_port: TargetPort {
                target_name: incoming.target_name.into_boxed_str(),
                tpgt,
            },
            fd: Some(incoming.stream),
            header_region: regions.header,
            data_region: regions.data,
            receive_region: regions.receive,
            header_digest: incoming.header_digest,
            data_digest: incoming.data_digest,
            max_recv_data_segment_length: incoming.max_recv_data_segment_length,
            max_burst_length,
            immediate_limit,
            iscsi_protocol_level,
            send_limit: incoming.initiator_max_recv_data_segment_length,
            stat_sn,
            exp_stat_sn: stat_sn,
            live_commands: 0,
            sending: None,
            copy_report: CopyReport::default(),
            receive: None,
            incoming: Incoming::default(),
            parked_header: None,
            transmit: None,
            inflight_sockets: 0,
            closing: false,
            nop: crate::target::nop::NopPing::new(incoming.nop),
            nop_due: false,
            rest_on_ring: false,
            held: false,
            outgoing: VecDeque::new(),
            pending_abort: None,
            fence: None,
            attention_fences: Vec::new(),
            ack_marks: None,
            solicit_due: false,
            cleared_tasks_due: false,
            window_update_due: false,
            holds_window: false,
            immediate_command: None,
            logout: None,
            aborted: AbortedTags::new(self.task_queue_length),
            text: riscsi_iscsi::TextNegotiation::default(),
            kicked: false,
            turn_waker: None,
            medium_ops: Vec::with_capacity(self.task_queue_length),
            batch: SendBatch::new(),
        };
        self.connections[index] = Some(slot);
        self.listing.install_connection(index, session);
        let started = match ring.checkout(regions.receive) {
            Ok(buffer) => {
                if let Some(connection) = self.connections[index].as_mut() {
                    connection.incoming.buffer = Some(buffer);
                }
                self.resume_receive(ring, index)
            }
            Err(error) => Err(format!("receive buffer checkout: {error}")),
        };
        if let Err(error) = started {
            self.drop_connection_slot(ring, index);
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn connection_index(&self, address: ConnectionAddress) -> Option<usize> {
        self.connections.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|connection| connection.address == address)
        })
    }

    /// Abort in-flight PDU transfers. `only` limits the abort to one connection.
    /// Marks each affected connection so a completion is not resumed.
    pub(super) fn abort_connection_pdu(
        &mut self,
        ring: &IORing,
        only: Option<ConnectionAddress>,
    ) -> usize {
        for index in 0..self.connections.len() {
            let affected = self.connections[index]
                .as_ref()
                .is_some_and(|connection| only.is_none_or(|address| connection.address == address));
            if affected {
                self.send_last_batch(ring, index);
            }
        }
        let mut waiting = 0;
        for connection in self.connections.iter_mut().flatten() {
            if only.is_some_and(|address| connection.address != address) {
                continue;
            }
            connection.closing = true;
            for socket in [&mut connection.receive, &mut connection.transmit] {
                if cancel_socket(socket) {
                    connection.inflight_sockets = connection.inflight_sockets.saturating_sub(1);
                }
            }
            waiting += connection.inflight_sockets as usize;
        }
        waiting
    }

    /// A socket transfer of the Connection completed. It counts as the
    /// Connection moving for its ping (ADR-0148).
    pub(super) fn dec_socket(&mut self, index: usize) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.inflight_sockets = connection.inflight_sockets.saturating_sub(1);
            connection.nop.note_moved();
        }
    }

    pub(super) fn drop_connection_slot(&mut self, ring: &IORing, index: usize) {
        self.forget_commands(index);
        let Some(slot) = self.connections[index].take() else {
            return;
        };
        self.leave_session(slot.address.tsih, index);
        let regions = slot.regions();
        if let Some(buffer) = slot.incoming.buffer {
            ring.give_back(buffer);
        }
        unregister_connection_regions(ring, regions);
    }

    /// Drop the Connection and its Session. Regions and the fd are already gone.
    pub(super) fn clear_connection(&mut self, index: usize) {
        self.forget_commands(index);
        let Some(slot) = self.connections[index].take() else {
            return;
        };
        self.leave_session(slot.address.tsih, index);
        if slot.holds_window {
            self.update_window_elsewhere(slot.session);
        }
    }

    /// Drop what is left of the commands of a Connection that has gone, as the
    /// whole Target's close leaves them. Their buffers' regions are gone.
    fn forget_commands(&mut self, index: usize) {
        for place in &mut self.commands {
            if place
                .as_ref()
                .is_some_and(|command| command.connection.is(index))
            {
                *place = None;
            }
        }
    }

    /// Commands of the Session in flight have gone with their Connection,
    /// and no status will carry the places they give back. Each other
    /// Connection carries a window update instead (RFC 7143 11.4, ADR-0090).
    fn update_window_elsewhere(&mut self, session: usize) {
        let Some(members) = self
            .sessions
            .get(session)
            .and_then(Option::as_ref)
            .map(|session| session.connections.clone())
        else {
            return;
        };
        for member in members {
            let Some(connection) = self.connections.get_mut(member).and_then(Option::as_mut) else {
                continue;
            };
            if connection.closing {
                continue;
            }
            connection.window_update_due = true;
            self.kick(member);
        }
    }

    pub(super) fn configured_itl(&self) -> Vec<LunNumber> {
        self.luns.iter().flatten().map(Lun::number).collect()
    }

    pub(super) fn session(&self, tsih: u16) -> Option<&TargetSession> {
        self.sessions
            .iter()
            .flatten()
            .find(|session| session.tsih == tsih)
    }

    /// Open a Session whose first Connection is in `connection_index`, and
    /// return its index in the Session table.
    pub(super) fn insert_session(
        &mut self,
        incoming: &IncomingConnection,
        connection_index: usize,
    ) -> Result<usize, String> {
        let itl = self.configured_itl();
        let Some(session_index) = self.sessions.iter().position(Option::is_none) else {
            return Err("session slots full".into());
        };
        // The Session's I_T_L Nexuses begin now, after those already here.
        self.catch_up_every_writeback();
        self.sessions[session_index] = Some(TargetSession {
            tsih: incoming.tsih,
            initiator_name: incoming.initiator_name.clone(),
            isid: incoming.isid,
            tpgt: incoming.tpgt,
            connections: vec![connection_index],
            max_connections: incoming.max_connections.max(1),
            max_burst_length: incoming.max_burst_length as usize,
            immediate_limit: if incoming.immediate_data {
                incoming.first_burst_length
            } else {
                0
            },
            iscsi_protocol_level: incoming.iscsi_protocol_level,
            chap_name: incoming.chap_name.clone(),
            reinstating: 0,
            ending: false,
            exp_cmd_sn: incoming.exp_cmd_sn,
            attentions: PendingAttentions::powered_on(&itl),
            itl,
            prevented: Vec::new(),
            window: u32::try_from(self.task_queue_length).unwrap_or(u32::MAX),
            in_flight: 0,
            ahead: Vec::new(),
            function_waits: Vec::new(),
        });
        self.listing
            .open_session(session_index, incoming.first_burst_length);
        self.missing_luns.open_session(session_index);
        Ok(session_index)
    }

    /// Remove one Connection from its Session. The last one closes the Session.
    pub(super) fn leave_session(&mut self, tsih: u16, connection_index: usize) {
        for slot in &mut self.sessions {
            let Some(session) = slot.as_mut().filter(|session| session.tsih == tsih) else {
                continue;
            };
            session
                .connections
                .retain(|index| *index != connection_index);
            if session.connections.is_empty() && session.reinstating == 0 {
                *slot = None;
                self.deferred_errors.forget_session(tsih);
                self.copy_results.forget_session(tsih);
                self.forget_writeback_session(tsih);
                self.forget_background_session(tsih);
            }
            return;
        }
    }

    /// Bring the writeback record of `slot` up to its Block Device's count,
    /// so that every I_T_L Nexus there now owes a failure counted since the
    /// last catch-up (ADR-0124). Runs before an I_T_L begins there, and when
    /// a flush ends.
    pub(super) fn catch_up_writeback(&mut self, slot: DeviceSlot) {
        let behind = self
            .device(slot)
            .and_then(|entry| entry.writeback.as_ref())
            .is_some_and(WritebackReports::behind);
        if !behind {
            return;
        }
        let itls: Vec<(u16, LunNumber)> = self
            .sessions
            .iter()
            .flatten()
            .flat_map(|session| session.itl.iter().map(|lun| (session.tsih, *lun)))
            .filter(|(_, lun)| {
                self.luns
                    .get(lun.get() as usize)
                    .and_then(Option::as_ref)
                    .and_then(Lun::binding)
                    == Some(slot)
            })
            .collect();
        if let Some(reports) = self.writeback_mut(slot) {
            reports.catch_up(itls);
        }
    }

    /// [`Self::catch_up_writeback`] on every binding, before a Session begins.
    fn catch_up_every_writeback(&mut self) {
        for index in 0..self.buffered_ios.len() {
            self.catch_up_writeback(DeviceSlot::new(index));
        }
    }

    pub(super) fn writeback_mut(&mut self, slot: DeviceSlot) -> Option<&mut WritebackReports> {
        self.buffered_ios
            .get_mut(slot.index())?
            .as_mut()?
            .writeback
            .as_mut()
    }

    pub(super) fn forget_writeback_session(&mut self, tsih: u16) {
        for entry in self.buffered_ios.iter_mut().flatten() {
            if let Some(reports) = entry.writeback.as_mut() {
                reports.forget_session(tsih);
            }
        }
    }

    fn forget_writeback_lun(&mut self, slot: DeviceSlot, lun: LunNumber) {
        if let Some(reports) = self.writeback_mut(slot) {
            reports.forget_lun(lun);
        }
    }

    /// Begin the I_T_L of `lun` on every Session, with POWER ON OCCURRED
    /// (ADR-0128).
    pub(super) fn append_itl(&mut self, lun: LunNumber) {
        for session in self.sessions.iter_mut().flatten() {
            if !session.itl.contains(&lun) {
                session.itl.push(lun);
                session
                    .attentions
                    .raise(lun, UnitAttention::PowerOnOccurred);
            }
        }
    }

    pub(super) fn remove_itl(&mut self, lun: LunNumber) {
        for session in self.sessions.iter_mut().flatten() {
            session.itl.retain(|present| *present != lun);
            session.prevented.retain(|held| *held != lun);
            session.attentions.forget_lun(lun);
        }
        self.deferred_errors.forget_lun(lun);
        self.copy_results.forget_lun(lun);
        self.registrations.forget_lun(lun);
    }

    /// Establish `kind` on every I_T_L of every Session on this Target.
    pub(super) fn raise_on_every_itl(&mut self, kind: UnitAttention) {
        for session in self.sessions.iter_mut().flatten() {
            for lun in &session.itl {
                session.attentions.raise(*lun, kind);
            }
        }
        // A status waiting for the socket was planned before this, and a
        // REPORT LUNS among them holds the inventory as it was then. Reporting
        // a condition twice does no harm, and losing it would.
        // A deferred error it reports is still reported, so that clearing stays.
        for connection in self.connections.iter_mut().flatten() {
            for response in connection.queued_responses_mut() {
                if !matches!(response.clears, Some(Clearing::Deferred { .. })) {
                    response.clears = None;
                }
            }
        }
    }

    /// Establish `kind` on every I_T_L of `number`, but not on the one of the
    /// Session `except`, whose command made the change, as SPC-4 6.11 does
    /// for changed mode parameters.
    pub(super) fn raise_on_lu(
        &mut self,
        number: LunNumber,
        kind: UnitAttention,
        except: Option<u16>,
    ) {
        self.raise_on_sessions(number, kind, |session| Some(session.tsih) != except);
    }

    /// Establish `kind` on the I_T_L of `number` of every Session of one of
    /// `nexuses`. A nexus with no Session gets none: its next Session is a
    /// new I_T nexus (ADR-0118).
    pub(super) fn raise_on_nexuses(
        &mut self,
        number: LunNumber,
        nexuses: &[NexusName],
        kind: UnitAttention,
    ) {
        if nexuses.is_empty() {
            return;
        }
        self.raise_on_sessions(number, kind, |session| {
            nexuses.iter().any(|nexus| nexus.is(session.nexus()))
        });
    }

    /// The TSIHs of the live Sessions of `nexuses`.
    pub(super) fn sessions_of_nexuses(&self, nexuses: &[NexusName]) -> Vec<u16> {
        self.sessions
            .iter()
            .flatten()
            .filter(|session| nexuses.iter().any(|nexus| nexus.is(session.nexus())))
            .map(|session| session.tsih)
            .collect()
    }

    /// Establish `kind` on the I_T_L of `number` of every Session `chosen`
    /// picks.
    fn raise_on_sessions(
        &mut self,
        number: LunNumber,
        kind: UnitAttention,
        chosen: impl Fn(&TargetSession) -> bool,
    ) {
        for session in self.sessions.iter_mut().flatten() {
            if chosen(session) && session.itl.contains(&number) {
                session.attentions.raise(number, kind);
            }
        }
        // A status held since before this may report an earlier one of the
        // kind, and clearing it would take this one too. Reporting it twice
        // does no harm.
        for connection in self.connections.iter_mut().flatten() {
            for response in connection.queued_responses_mut() {
                if matches!(
                    response.clears,
                    Some(Clearing::Reported { lun, kind: held })
                        if lun == number && same_kind(held, kind)
                ) {
                    response.clears = None;
                }
            }
        }
    }

    /// The condition to report next on this Connection's I_T_L of `lun`.
    pub(super) fn oldest_attention(
        &self,
        connection_index: usize,
        lun: LunNumber,
    ) -> Option<UnitAttention> {
        let tsih = self.address(connection_index)?.tsih;
        self.session(tsih)?.attentions.oldest(lun)
    }

    pub(super) fn apply_clearing(&mut self, connection_index: usize, clearing: Option<Clearing>) {
        let Some(clearing) = clearing else {
            return;
        };
        let Some(tsih) = self.address(connection_index).map(|address| address.tsih) else {
            return;
        };
        if let Clearing::Deferred { lun } = clearing {
            self.deferred_errors.clear(tsih, lun);
            return;
        }
        if let Some(session) = self
            .sessions
            .iter_mut()
            .flatten()
            .find(|session| session.tsih == tsih)
        {
            session.attentions.clear(clearing);
        }
    }

    /// The deferred error waiting on this Connection's I_T_L of `lun`.
    pub(super) fn deferred_error(
        &self,
        connection_index: usize,
        lun: LunNumber,
    ) -> Option<SenseData> {
        if self.deferred_errors.is_empty() {
            return None;
        }
        let tsih = self.address(connection_index)?.tsih;
        self.deferred_errors.get(tsih, lun)
    }

    /// Record this Session's prevention of medium removal on `lun`. Returns
    /// whether this released the last one any Session held.
    pub(super) fn set_prevented(
        &mut self,
        connection_index: usize,
        lun: LunNumber,
        prevent: bool,
    ) -> bool {
        let Some(tsih) = self.address(connection_index).map(|address| address.tsih) else {
            return false;
        };
        let Some(session) = self
            .sessions
            .iter_mut()
            .flatten()
            .find(|session| session.tsih == tsih)
        else {
            return false;
        };
        let held = session.prevented.contains(&lun);
        if prevent {
            if !held {
                session.prevented.push(lun);
            }
            return false;
        }
        session.prevented.retain(|present| *present != lun);
        held && !self.removal_prevented(lun)
    }

    fn format_holds(&self, number: LunNumber) -> bool {
        let Some(lun) = lun_to_iscsi(number) else {
            return false;
        };
        self.luns
            .get(number.get() as usize)
            .and_then(Option::as_ref)
            .is_some_and(|slot| self.live_state(slot, &lun).format.running().is_some())
    }

    /// End every prevention of medium removal on `lun`, as a logical unit
    /// reset does (SBC-4 5.14). No flush runs: the reset has no task to run
    /// one with, as a lost Session has none (ADR-0100, ADR-0086).
    pub(super) fn end_preventions(&mut self, lun: LunNumber) {
        for session in self.sessions.iter_mut().flatten() {
            session.prevented.retain(|held| *held != lun);
        }
    }

    /// Any I_T_L Nexus of `lun` holds a prevention of medium removal.
    pub(super) fn removal_prevented(&self, lun: LunNumber) -> bool {
        self.sessions
            .iter()
            .flatten()
            .any(|session| session.prevented.contains(&lun))
    }

    /// Scan the I_T_L list of this Connection's Session for `lun`.
    pub(super) fn find_itl(&self, connection_index: usize, lun: LunNumber) -> Option<usize> {
        self.inventory(connection_index)
            .iter()
            .position(|present| *present == lun)
    }

    /// The I_T_L list of this Connection's Session.
    pub(super) fn inventory(&self, connection_index: usize) -> &[LunNumber] {
        self.connections
            .get(connection_index)
            .and_then(Option::as_ref)
            .and_then(|connection| self.session(connection.address.tsih))
            .map_or(&[], |session| session.itl.as_slice())
    }

    pub(super) fn apply_close(&mut self, ring: &IORing, close: TrackedClose) -> Step {
        if let Some(index) = self.connection_index(close.address) {
            self.clear_connection(index);
            self.wake_for_joins(ring);
            self.logouts_after_close();
        }
        complete_parked(&close.parked)
    }

    pub(super) fn account_abort(
        &mut self,
        ring: &IORing,
        lun: u64,
        address: Option<ConnectionAddress>,
    ) -> Step {
        for wait in &mut self.aborts {
            let matches = match wait.kind {
                WaitKind::Shutdown => true,
                WaitKind::Lun(number, _) => number == lun,
                WaitKind::Connection(id) => address == Some(id),
            };
            if matches {
                wait.tasks_left = wait.tasks_left.saturating_sub(1);
            }
        }
        self.finish_ready_aborts(ring)
    }

    pub(super) fn note_socket_finished(
        &mut self,
        ring: &IORing,
        address: ConnectionAddress,
    ) -> Step {
        for wait in &mut self.aborts {
            let matches = match wait.kind {
                WaitKind::Shutdown => true,
                WaitKind::Connection(id) => id == address,
                WaitKind::Lun(..) => false,
            };
            if matches {
                wait.sockets_left = wait.sockets_left.saturating_sub(1);
            }
        }
        self.finish_ready_aborts(ring)
    }

    pub(super) fn finish_ready_aborts(&mut self, ring: &IORing) -> Step {
        let mut ready = Vec::new();
        for (index, wait) in self.aborts.iter().enumerate() {
            if wait.tasks_left == 0 && wait.sockets_left == 0 {
                ready.push(index);
            }
        }
        let mut step = Step::Continue;
        for index in ready.into_iter().rev() {
            let wait = self.aborts.remove(index);
            let next = match wait.kind {
                WaitKind::Shutdown => self.close_everything(ring, wait.reply, wait.stop),
                WaitKind::Lun(number, Cutoff::Destroyed) => {
                    self.finish_lun_detach(ring, LunNumber::new(number), wait.reply)
                }
                WaitKind::Lun(number, Cutoff::Unbound) => {
                    self.finish_remove_medium(ring, LunNumber::new(number), wait.reply)
                }
                WaitKind::Connection(id) => self.finish_connection_close(ring, id, wait.reply),
            };
            if next == Step::Stop {
                step = Step::Stop;
            }
        }
        step
    }

    pub(super) fn finish_pdu_abort(
        &mut self,
        ring: &IORing,
        index: usize,
        direction: PduDirection,
        result: Transferred,
    ) -> Step {
        self.dec_socket(index);
        let address = self
            .connections
            .get(index)
            .and_then(|slot| slot.as_ref())
            .map(|connection| connection.address);
        if let Some(connection) = self
            .connections
            .get_mut(index)
            .and_then(|slot| slot.as_mut())
        {
            match direction {
                PduDirection::Receive => connection.receive = None,
                PduDirection::Transmit => connection.transmit = None,
            }
        }
        if direction == PduDirection::Receive {
            self.give_receive_buffers(ring, index);
        }
        give_back_transferred(ring, result);
        let Some(address) = address else {
            return Step::Continue;
        };
        self.note_socket_finished(ring, address)
    }

    pub(super) fn status(&self) -> TargetStatus {
        let mut lun_entries = Vec::new();
        for lun in self.luns.iter().flatten() {
            let block_device = lun
                .binding()
                .and_then(|binding| self.device(binding))
                .map(|entry| entry.name.as_str().to_owned());
            let lost = lun
                .binding()
                .and_then(|binding| self.device(binding))
                .is_some_and(|entry| entry.io.device().is_lost());
            let ejected = lun
                .state()
                .is_some_and(|state| state.medium == Medium::Ejected);
            let medium = match block_device {
                Some(_) if lost => MediumStatus::Lost,
                Some(_) if ejected => MediumStatus::Ejected,
                Some(_) => MediumStatus::Loaded,
                None => MediumStatus::None,
            };
            lun_entries.push(LunStatusEntry {
                number: lun.number().get(),
                administrative: lun.is_administrative(),
                block_device,
                removable: lun.removable(),
                medium,
                persistent_reservation: self.registrations.status(lun.number()),
            });
        }
        TargetStatus {
            lun_count: lun_entries.len(),
            luns: lun_entries,
            task_slots_used: self.tasks.occupied_count(),
            task_slots_total: self.tasks.slot_count(),
            connection_slots_total: self.connections.len(),
        }
    }

    pub(super) fn ensure_lun_capacity(&mut self, number: u64) {
        let need = number as usize + 1;
        if self.luns.len() < need {
            self.luns.resize_with(need, || None);
        }
    }

    #[inline]
    pub(super) fn take_closes(
        &mut self,
        address: ConnectionAddress,
        all: bool,
    ) -> Vec<TrackedClose> {
        // Every turn of every Connection asks, and nearly always none waits.
        if self.closes.is_empty() {
            return Vec::new();
        }
        self.extract_closes(address, all)
    }

    #[inline(never)]
    fn extract_closes(&mut self, address: ConnectionAddress, all: bool) -> Vec<TrackedClose> {
        self.closes
            .extract_if(.., |close| all || close.address == address)
            .collect()
    }
}

pub(super) fn complete_parked(parked: &Rc<RefCell<ParkedClose>>) -> Step {
    let mut parked = parked.borrow_mut();
    parked.left = parked.left.saturating_sub(1);
    if parked.left > 0 {
        return Step::Continue;
    }
    if let Some(reply) = parked.reply.take() {
        let _ = reply.send(Ok(()));
    }
    if parked.stop {
        Step::Stop
    } else {
        Step::Continue
    }
}

/// The three Buffer regions of one Connection (ADR-0041).
#[derive(Clone, Copy)]
pub(super) struct ConnectionRegions {
    pub(super) header: BufferRegionId,
    pub(super) data: BufferRegionId,
    pub(super) receive: BufferRegionId,
}

impl ConnectionSlot {
    pub(super) fn regions(&self) -> ConnectionRegions {
        ConnectionRegions {
            header: self.header_region,
            data: self.data_region,
            receive: self.receive_region,
        }
    }
}

pub(super) fn unregister_connection_regions(ring: &IORing, regions: ConnectionRegions) {
    let _ = ring.unregister_region(regions.header);
    let _ = ring.unregister_region(regions.data);
    let _ = ring.unregister_region(regions.receive);
}

pub(super) fn register_region(
    ring: &IORing,
    size: usize,
    count: usize,
) -> Result<BufferRegionId, String> {
    let spec = RegionSpec::aligned(size, count).map_err(|err| err.to_string())?;
    ring.register_region(spec).map_err(|err| err.to_string())
}

pub(super) async fn stop_connections(state: &Rc<RefCell<TargetThreadState>>) {
    let handles = {
        let mut state = state.borrow_mut();
        let mut handles = Vec::new();
        // The Background turn leaves what it drives to `drain_closes`.
        if let Some(handle) = state.background_turn.take() {
            handle.abort();
            handles.push(handle);
        }
        if let Some(handle) = state.ping_clock_task.take() {
            handle.abort();
            handles.push(handle);
        }
        for slot in &mut state.connection_tasks {
            if let Some(handle) = slot.take() {
                handle.abort();
                handles.push(handle);
            }
        }
        handles
    };
    for handle in handles {
        handle.await;
    }
}

pub(super) async fn finish_aborted(
    state: &Rc<RefCell<TargetThreadState>>,
    ring: &IORing,
    index: usize,
    address: ConnectionAddress,
) {
    let (receive, transmit) = {
        let mut state = state.borrow_mut();
        state.give_receive_buffers(ring, index);
        state.discard_batch(ring, index);
        (state.take_receive(index), state.take_transmit(index))
    };
    for (direction, inflight) in [
        (PduDirection::Receive, receive),
        (PduDirection::Transmit, transmit),
    ] {
        let Some(mut inflight) = inflight else {
            continue;
        };
        let _ = inflight.future.cancel();
        let result = inflight.future.await;
        let _ = state
            .borrow_mut()
            .finish_pdu_abort(ring, index, direction, result);
    }
    settle_aborted_medium(state, ring, Owner::of(index)).await;
    drain_connection_closes(state, ring, index, address).await;
}

/// End every medium transfer of `owner`, whose turn was aborted, as
/// aborted.
pub(super) async fn settle_aborted_medium(
    state: &Rc<RefCell<TargetThreadState>>,
    ring: &IORing,
    owner: Owner,
) {
    loop {
        let Some((task_index, medium)) = state.borrow_mut().take_medium(owner) else {
            return;
        };
        let done = medium.settle(task_index).await;
        let _ = state.borrow_mut().apply_scsi(ring, done);
    }
}

pub(super) async fn drain_connection_closes(
    state: &Rc<RefCell<TargetThreadState>>,
    ring: &IORing,
    index: usize,
    address: ConnectionAddress,
) {
    loop {
        let wakeup = poll_turn::<false>(state, ring, index, address).await;
        match wakeup {
            Wakeup::Idle => break,
            Wakeup::Closed(close) => {
                let step = state.borrow_mut().dispatch(ring, Wakeup::Closed(close));
                if step == Step::Stop || state.borrow().stop_requested {
                    let _ = ring.wake().signal();
                }
            }
            other => settle_aborted_wakeup(state, ring, other),
        }
    }
}

pub(super) fn settle_aborted_wakeup(
    state: &Rc<RefCell<TargetThreadState>>,
    ring: &IORing,
    wakeup: Wakeup,
) {
    let mut state = state.borrow_mut();
    match wakeup {
        Wakeup::Socket { index, done, .. } => {
            let _ = state.finish_pdu_abort(ring, index, done.direction, done.result);
        }
        Wakeup::Scsi(done) => {
            if done.aborted {
                let _ = state.apply_scsi(ring, done);
            } else {
                let task_index = done.task_index;
                ring.give_back_all(done.buffers);
                if state.runs_in_background(task_index)
                    && let Some(command) = state.take_command(task_index)
                {
                    if let Some(task) = state.tasks.get_mut(task_index) {
                        task.inflight = None;
                    }
                    state.drop_command(ring, command);
                }
                state.tasks.free(task_index);
            }
        }
        Wakeup::Closed(close) => {
            let _ = state.apply_close(ring, close);
        }
        Wakeup::Idle | Wakeup::Nop { .. } | Wakeup::Kick { .. } | Wakeup::BackgroundKick => {}
    }
}

pub(super) async fn drain_closes(state: &Rc<RefCell<TargetThreadState>>, ring: &IORing) {
    loop {
        // TSIH 0 is never assigned, so this sweep does not claim a live Connection's tasks.
        let wakeup = poll_turn::<true>(state, ring, 0, ConnectionAddress { tsih: 0, cid: 0 }).await;
        if matches!(wakeup, Wakeup::Idle) {
            break;
        }
        state.borrow_mut().dispatch(ring, wakeup);
    }
}

/// Run one flush of `io` to its end.
async fn flush_device(ring: &IORing, io: &BufferedIO) -> Result<(), String> {
    let mut transfer = io.schedule_flush(ring).map_err(|error| error.to_string())?;
    let mut done = None;
    loop {
        match transfer.poll(ring, done.take()) {
            Ok(TransferStep::Pending(op)) => done = Some(op.await),
            // A flush never punches.
            Ok(TransferStep::Finished | TransferStep::Unpunched(_)) => {
                ring.give_back_all(transfer.take_all());
                return Ok(());
            }
            Err(error) => {
                ring.give_back_all(transfer.take_all());
                return Err(error.to_string());
            }
        }
    }
}
