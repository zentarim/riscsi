//! Task-owned medium transfers for READ, WRITE, flush, and UNMAP (ADR-0057).

use super::*;

impl TargetThreadState {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn arm_medium(
        &mut self,
        ring: &IORing,
        owner: impl Into<Owner>,
        admitted: &Admitted,
        stage: LiveStage,
        progress: OpProgress,
        transfer: Box<dyn riscsi_blockdev::MediumTransfer>,
    ) {
        self.install(owner, admitted, stage);
        self.launch_medium(ring, admitted.task_index, progress, transfer);
    }

    pub(super) fn launch_medium(
        &mut self,
        ring: &IORing,
        task_index: usize,
        progress: OpProgress,
        mut transfer: Box<dyn riscsi_blockdev::MediumTransfer>,
    ) {
        // A transfer that needs no Ring operation, such as a QCOW2 unmap of
        // clusters only the cluster map records, ends here without a task.
        let first = match transfer.poll(ring, None) {
            Ok(TransferStep::Pending(op)) => op,
            Ok(TransferStep::Finished) => {
                self.finish_held(ring, task_index, transfer.take_all(), progress);
                return;
            }
            // A punch is a Ring operation, so this takes a later poll.
            Ok(TransferStep::Unpunched(error)) => {
                self.warn_unpunched(task_index, &error);
                self.finish_held(ring, task_index, transfer.take_all(), progress);
                return;
            }
            Err(error) => {
                log_transfer_error(&error);
                ring.give_back_all(transfer.take_all());
                self.finish_medium_error(ring, task_index);
                return;
            }
        };
        if let Some(task) = self.tasks.get_mut(task_index) {
            task.inflight = Some(InFlight { aborted: false });
        }
        self.transfers[task_index] = Some(MediumOp {
            transfer,
            op: first,
            progress,
            cut: false,
        });
        // The turn of the command's owner submits the first Ring operation,
        // so each completion wakes that turn.
        let owner = self
            .command_ref(task_index)
            .map_or(Owner::BACKGROUND, |command| command.connection);
        let connection = owner
            .connection()
            .and_then(|index| self.connections.get_mut(index))
            .and_then(Option::as_mut);
        let (list, waker) = match connection {
            Some(connection) => (&mut connection.medium_ops, &mut connection.turn_waker),
            None => (&mut self.background_ops, &mut self.background_waker),
        };
        list.push(task_index);
        if let Some(waker) = waker.take() {
            waker.wake();
        }
    }

    /// Poll the medium transfers of `owner`, and take the first that ends.
    /// A completion that leaves more to do schedules the next Ring
    /// operation here, so a transfer of several operations costs no turn
    /// between them.
    pub(super) fn poll_medium(
        &mut self,
        ring: &IORing,
        owner: Owner,
        context: &mut Context<'_>,
    ) -> Option<ScsiDone> {
        #[cfg(test)]
        let recorder = self.recorder.clone();
        let Self {
            connections,
            background_ops,
            transfers,
            tasks,
            ..
        } = self;
        let list = match owner.connection() {
            Some(index) => &mut connections.get_mut(index)?.as_mut()?.medium_ops,
            None => background_ops,
        };
        let mut slot = 0;
        while let Some(&task_index) = list.get(slot) {
            let medium = transfers[task_index]
                .as_mut()
                .expect("a listed task has its transfer");
            let done = if medium.cut {
                cancelled()
            } else {
                match Pin::new(&mut medium.op).poll(context) {
                    Poll::Ready(done) => done,
                    Poll::Pending => {
                        slot += 1;
                        continue;
                    }
                }
            };
            // An abort of the command, or of the turn, which aborts
            // everything its owner runs.
            let aborted = medium.cut
                || ring.is_aborted()
                || tasks
                    .get(task_index)
                    .and_then(|task| task.inflight.as_ref())
                    .is_some_and(|inflight| inflight.aborted);
            if aborted {
                let _ = list.swap_remove(slot);
                let medium = transfers[task_index]
                    .take()
                    .expect("the transfer polled above");
                return Some(medium.abandon(task_index, done));
            }
            #[cfg(test)]
            trace_flush(recorder.as_ref(), &medium.progress, &done);
            let failed = match medium.transfer.poll(ring, Some(done)) {
                Ok(TransferStep::Pending(next)) => {
                    medium.op = next;
                    continue;
                }
                Ok(TransferStep::Finished) => false,
                Ok(TransferStep::Unpunched(error)) => {
                    let _ = list.swap_remove(slot);
                    let medium = transfers[task_index]
                        .take()
                        .expect("the transfer polled above");
                    self.warn_unpunched(task_index, &error);
                    return Some(medium.end(task_index, false));
                }
                Err(error) => {
                    log_transfer_error(&error);
                    true
                }
            };
            let _ = list.swap_remove(slot);
            let medium = transfers[task_index]
                .take()
                .expect("the transfer polled above");
            return Some(medium.end(task_index, failed));
        }
        None
    }

    /// An unmap could not give its space back to the host. The command still
    /// succeeds, because its LBAs read zeros, and warns once however many of
    /// its ranges fail (ADR-0150).
    #[cold]
    #[inline(never)]
    fn warn_unpunched(&mut self, task_index: usize, error: &std::io::Error) {
        if let Some(LiveStage::Medium(MediumKind::Unmap { warned, .. })) = self
            .command_mut(task_index)
            .map(|command| &mut command.stage)
            && std::mem::replace(warned, true)
        {
            return;
        }
        let (lun, _) = self.task_identity(task_index);
        log::warn!("unmapped blocks keep their host space, a punch failed: lun={lun}: {error}");
        #[cfg(test)]
        if let Some(recorder) = self.recorder.as_ref() {
            trace_event(recorder, "unpunched");
        }
    }

    /// `owner` has no medium transfer.
    pub(super) fn medium_idle(&self, owner: Owner) -> bool {
        match owner.connection() {
            Some(index) => self
                .connections
                .get(index)
                .and_then(Option::as_ref)
                .is_none_or(|connection| connection.medium_ops.is_empty()),
            None => self.background_ops.is_empty(),
        }
    }

    /// Stop the medium transfer of `task_index` at its Ring operation. Its
    /// owner's turn then ends it as aborted.
    pub(super) fn cut_medium(&mut self, task_index: usize) {
        if let Some(medium) = self.transfers.get_mut(task_index).and_then(Option::as_mut)
            && !medium.op.cancel()
        {
            // Not submitted yet, so it never is.
            medium.cut = true;
        }
    }

    /// Take one medium transfer of `owner` and stop its Ring operation, for
    /// a turn that was aborted.
    pub(super) fn take_medium(&mut self, owner: Owner) -> Option<(usize, MediumOp)> {
        let list = match owner.connection() {
            Some(index) => &mut self.connections.get_mut(index)?.as_mut()?.medium_ops,
            None => &mut self.background_ops,
        };
        let task_index = list.pop()?;
        let mut medium = self.transfers[task_index]
            .take()
            .expect("a listed task has its transfer");
        let _ = medium.op.cancel();
        Some((task_index, medium))
    }

    pub(super) fn apply_scsi(&mut self, ring: &IORing, done: ScsiDone) -> Step {
        let ScsiDone {
            task_index,
            progress,
            aborted,
            failed,
            buffers,
        } = done;
        let mut awaited = false;
        let mut requested = false;
        if let Some(task) = self.tasks.get_mut(task_index) {
            requested = task
                .inflight
                .take()
                .is_some_and(|inflight| inflight.aborted);
            awaited = task.awaited;
        }
        // An operation that finished before the abort reached it still ends
        // as aborted, so whatever waits on the abort is told.
        let aborted = aborted || requested;
        if awaited {
            self.tell_issuers(task_index);
        }
        let (lun, address) = self.task_identity(task_index);
        // A Logout lets the flush of an `IMMED=1` stop or SYNCHRONIZE CACHE
        // end on its own.
        let logout_index = self
            .connection_of_task(task_index)
            .filter(|&index| self.is_logging_out(index))
            .filter(|_| {
                !matches!(progress, OpProgress::Flush) || !self.flush_is_silent(task_index)
            });
        let abort_ended = self.finish_abort(ring, task_index);
        if abort_ended || logout_index.is_some() {
            // An operation that won the race against the abort arrives with
            // `aborted` false. Whatever its result, the task ends here: its next
            // step or its status must not start.
            ring.give_back_all(buffers);
            if !abort_ended {
                self.release_stage_buffers(ring, task_index);
                self.tasks.free(task_index);
            }
            let step = if aborted {
                self.account_abort(ring, lun, address)
            } else {
                Step::Continue
            };
            if let Some(index) = logout_index {
                self.finish_logout_drain(ring, index);
            }
            return step;
        }
        if aborted {
            // A piece of a copy on another LU that `lun destroy` or
            // `lun remove_medium` cut off ends the copy with THIRD PARTY
            // DEVICE FAILURE, unless the copy's own LU is cut off too
            // (ADR-0113).
            let piece_lun = self
                .copy_piece_lun(task_index)
                .filter(|piece| piece.get() != lun);
            let copy_sense = piece_lun
                .filter(|_| self.cutoff_pending(LunNumber::new(lun)).is_none())
                .and_then(|piece| self.cutoff_pending(piece))
                .and_then(|cutoff| self.copy_cut_off_sense(task_index, cutoff));
            if let Some(piece) = piece_lun {
                self.account_copy_piece(piece);
            }
            ring.give_back_all(buffers);
            self.release_stage_buffers(ring, task_index);
            // A command no abort path took, as `lun destroy` or
            // `lun remove_medium` leaves one, ends as a command that lost its
            // LU or its medium does (ADR-0089). On a closing Connection it
            // just ends.
            if let Some(command) = self.take_command(task_index) {
                let open = self
                    .connections
                    .get(command.connection.slot())
                    .and_then(Option::as_ref)
                    .is_some_and(|connection| !connection.closing);
                if open {
                    let (index, admitted) = (command.connection.slot(), admitted_from(&command));
                    if let Some(sense) = copy_sense {
                        self.keep_cut_off_copy(&admitted, &command.stage, sense);
                    }
                    self.release_stage(ring, command.stage);
                    let sense = copy_sense.unwrap_or_else(|| self.cutoff_of(lun).sense());
                    self.emit_check(ring, index, admitted, sense, false);
                    return self.account_abort(ring, lun, address);
                }
                self.drop_command(ring, command);
            }
            self.tasks.free(task_index);
            return self.account_abort(ring, lun, address);
        }
        // A flush that returned GOOD still fails when its I_T_L owes a
        // writeback error that another flush took (ADR-0124).
        let failed = (matches!(progress, OpProgress::Flush)
            && self.take_writeback_error(task_index))
            || failed;
        if matches!(progress, OpProgress::Flush) && self.flush_is_silent(task_index) {
            ring.give_back_all(buffers);
            return self.end_silent_flush(ring, task_index, failed);
        }
        if failed {
            ring.give_back_all(buffers);
            self.finish_medium_error(ring, task_index);
            return Step::Continue;
        }
        self.finish_held(ring, task_index, buffers, progress);
        Step::Continue
    }

    pub(super) fn finish_held(
        &mut self,
        ring: &IORing,
        task_index: usize,
        buffers: Buffers,
        progress: OpProgress,
    ) {
        match progress {
            OpProgress::Flush => {
                ring.give_back_all(buffers);
                self.finish_flush(ring, task_index);
            }
            OpProgress::Read => {
                let guest = ring.keep_first(buffers);
                match guest {
                    Some(guest) => self.finish_read(ring, task_index, guest),
                    None => self.finish_medium_error(ring, task_index),
                }
            }
            OpProgress::DiscardRead => {
                let read = ring.keep_first(buffers);
                match read {
                    Some(read) => self.finish_discarded_read(ring, task_index, read),
                    None => self.finish_medium_error(ring, task_index),
                }
            }
            OpProgress::Write { fua } => {
                let guest = ring.keep_first(buffers);
                match guest {
                    Some(guest) => self.finish_write(ring, task_index, guest, fua),
                    None => self.finish_medium_error(ring, task_index),
                }
            }
            OpProgress::Unmap => {
                ring.give_back_all(buffers);
                self.finish_unmap(ring, task_index);
            }
            OpProgress::VerifyRead => {
                let read = ring.keep_first(buffers);
                match read {
                    Some(read) => self.finish_verify_read(ring, task_index, read),
                    None => self.finish_medium_error(ring, task_index),
                }
            }
            OpProgress::WriteSame => self.finish_same_step(ring, task_index, buffers),
            OpProgress::SequenceRead => {
                let read = ring.keep_first(buffers);
                match read {
                    Some(read) => self.finish_sequence_read(ring, task_index, read),
                    None => self.finish_medium_error(ring, task_index),
                }
            }
            OpProgress::CompareRead => {
                let read = ring.keep_first(buffers);
                match read {
                    Some(read) => self.finish_compare_read(ring, task_index, read),
                    None => self.finish_medium_error(ring, task_index),
                }
            }
            OpProgress::CopyRead => {
                let read = ring.keep_first(buffers);
                match read {
                    Some(read) => self.finish_copy_read(ring, task_index, read),
                    None => self.finish_medium_error(ring, task_index),
                }
            }
            OpProgress::CopyWrite => {
                ring.give_back_all(buffers);
                self.finish_copy_write(ring, task_index);
            }
            OpProgress::LbaStatus => {
                let scan = ring.keep_first(buffers);
                match scan {
                    Some(scan) => self.finish_lba_status(ring, task_index, scan),
                    None => self.finish_medium_error(ring, task_index),
                }
            }
        }
    }

    pub(super) fn finish_flush(&mut self, ring: &IORing, task_index: usize) {
        if self.flush_is_silent(task_index) {
            let _ = self.end_silent_flush(ring, task_index, false);
        } else if self.verify_stage_mut(task_index).is_some() {
            self.start_verify_read(ring, task_index);
        } else {
            self.finish_format_flush(task_index);
            if self.runs_in_background(task_index) {
                self.end_background_command(ring, task_index, false);
            } else {
                self.complete_good(ring, task_index);
            }
        }
    }

    /// Whether the task's command is a Background operation (ADR-0099).
    pub(super) fn runs_in_background(&self, task_index: usize) -> bool {
        self.command_ref(task_index)
            .is_some_and(|command| command.connection.is_background())
    }

    /// Take the command of a format with `IMMED=1` from the Background turn,
    /// and end it (`end_background_format`).
    fn end_background_command(&mut self, ring: &IORing, task_index: usize, failed: bool) {
        let Some(command) = self.take_command(task_index) else {
            self.free_idle_task(task_index);
            self.forget_background(task_index);
            return;
        };
        let lun = command.lun;
        self.release_stage(ring, command.stage);
        self.end_background_format(task_index, &lun, failed);
    }

    /// A format with `IMMED=1` has ended, and its command has been taken.
    /// GOOD already went out, so a failure leaves the LU format corrupt and is
    /// a deferred error on the format's I_T_L, while its Session lasts
    /// (ADR-0085, ADR-0099). It is also logged, because that Session may end
    /// before reporting it.
    pub(super) fn end_background_format(&mut self, task_index: usize, lun: &[u8; 8], failed: bool) {
        let tsih = self
            .background
            .iter()
            .find(|format| format.task_index == task_index)
            .and_then(|format| format.tsih);
        if failed {
            eprintln!("riscsi: FORMAT UNIT with IMMED=1 failed, so the LU is format corrupt");
            if let Some(number) = lun_from_iscsi(lun) {
                self.notice_probed_loss(LunNumber::new(number));
            }
            if let (Some(tsih), Some(number)) = (tsih, lun_from_iscsi(lun)) {
                let sense = SenseData::medium_error().deferred();
                self.deferred_errors
                    .raise(tsih, LunNumber::new(number), sense);
            }
        }
        self.free_idle_task(task_index);
        self.forget_background(task_index);
    }

    pub(super) fn forget_background(&mut self, task_index: usize) {
        if !self.background.is_empty() {
            self.background
                .retain(|format| format.task_index != task_index);
        }
    }

    /// A Session has ended, so no failure of a format it started can be
    /// reported to it, and its TSIH may later name another Session.
    pub(super) fn forget_background_session(&mut self, tsih: u16) {
        for format in &mut self.background {
            if format.tsih == Some(tsih) {
                format.tsih = None;
            }
        }
    }

    /// The format's GOOD is on the socket, or started before its Connection
    /// gave it up, so the format runs on with no Connection: its task leaves
    /// the Connection, and waits for the older commands on the LU on the
    /// Background turn (ADR-0099).
    pub(super) fn run_in_background(
        &mut self,
        ring: &IORing,
        admitted: &Admitted,
        format: FormatAfter,
    ) {
        // Shutdown stops a format, and one it caught in its status is not
        // started.
        if self.closing {
            release_readback(ring, format.zeros);
            self.free_idle_task(admitted.task_index);
            return;
        }
        let Some(task) = self.tasks.get_mut(admitted.task_index) else {
            release_readback(ring, format.zeros);
            return;
        };
        let tsih = task.address.take().map(|address| address.tsih);
        self.background.push(BackgroundFormat {
            task_index: admitted.task_index,
            tsih,
        });
        self.install(
            Owner::BACKGROUND,
            admitted,
            LiveStage::Medium(MediumKind::FormatDraining {
                device: format.device,
                capacity_blocks: format.capacity_blocks,
                residual: Residual::Exact,
                zeros: format.zeros,
            }),
        );
        self.formats_draining += 1;
    }

    /// The flush that ends a format leaves the LU formatted.
    fn finish_format_flush(&mut self, task_index: usize) {
        let lun = self.command_ref(task_index).and_then(|command| {
            matches!(
                command.stage,
                LiveStage::Medium(MediumKind::Flush {
                    after: AfterFlush::RespondToFormat,
                    ..
                })
            )
            .then_some(command.lun)
        });
        if let Some(state) = lun.and_then(|lun| self.lu_state_mut(&lun)) {
            state.format = FormatState::Idle;
        }
    }

    /// The WRITE AND VERIFY stage of a task, as `(device, lba, total, written,
    /// readback)`, while that is what the task is doing.
    #[allow(clippy::type_complexity)]
    fn verify_stage_mut(
        &mut self,
        task_index: usize,
    ) -> Option<(
        DeviceSlot,
        u64,
        usize,
        &mut Option<Buffer>,
        &mut Option<IoBuf>,
    )> {
        match &mut self.command_mut(task_index)?.stage {
            LiveStage::Medium(MediumKind::WriteVerify {
                device,
                lba,
                total,
                written,
                readback,
                ..
            }) => Some((*device, *lba, *total, written, readback)),
            _ => None,
        }
    }

    /// An aborted task gets no completion, so its held buffers go back here.
    fn release_stage_buffers(&mut self, ring: &IORing, task_index: usize) {
        if let Some((_, _, _, written, readback)) = self.verify_stage_mut(task_index) {
            let written = written.take();
            let readback = readback.take();
            if let Some(written) = written {
                ring.give_back(written);
            }
            release_readback(ring, readback);
        }
        let stage = self
            .command_mut(task_index)
            .map(|command| &mut command.stage);
        if let Some(LiveStage::Medium(
            MediumKind::WriteSame { block, .. }
            | MediumKind::Sequence { data: block, .. }
            | MediumKind::VerifyCompare { data: block, .. },
        )) = stage
        {
            let block = block.take();
            release_readback(ring, block);
        }
    }

    /// The flushed bytes come back through the Block Device path.
    fn start_verify_read(&mut self, ring: &IORing, task_index: usize) {
        let Some((device, lba, total, _, readback)) = self.verify_stage_mut(task_index) else {
            self.finish_medium_error(ring, task_index);
            return;
        };
        let Some(readback) = readback.take() else {
            self.finish_medium_error(ring, task_index);
            return;
        };
        let scheduled = match self.device(device) {
            Some(entry) => entry.io.schedule_read(ring, lba, total, readback),
            None => {
                readback.release(ring);
                self.finish_medium_error(ring, task_index);
                return;
            }
        };
        match scheduled {
            Ok(transfer) => {
                self.launch_medium(ring, task_index, OpProgress::VerifyRead, transfer);
            }
            Err(error) => self.finish_unscheduled(ring, task_index, &error),
        }
    }

    fn finish_verify_read(&mut self, ring: &IORing, task_index: usize, read: Buffer) {
        let Some(command) = self.take_command(task_index) else {
            ring.give_back(read);
            self.free_idle_task(task_index);
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let residual = stage_residual(&command.stage);
        let matched = match &command.stage {
            LiveStage::Medium(MediumKind::WriteVerify {
                total,
                written: Some(written),
                ..
            }) => match (
                written.as_slice().get(..*total),
                read.as_slice().get(..*total),
            ) {
                (Some(written), Some(read)) => Some(written == read),
                _ => None,
            },
            _ => None,
        };
        ring.give_back(read);
        self.release_stage(ring, command.stage);
        match matched {
            Some(true) => self.emit_response(ring, index, admitted, good_response(residual), false),
            Some(false) => self.emit_check(ring, index, admitted, SenseData::miscompare(), false),
            None => self.emit_check(ring, index, admitted, SenseData::medium_error(), false),
        }
    }

    /// The task's command is a flush whose status already went out. A close
    /// or Logout lets that flush run to its end, since I_T nexus loss does not
    /// abort it (SAM-3 5.5).
    pub(super) fn flush_is_silent(&self, task_index: usize) -> bool {
        self.command_ref(task_index)
            .is_some_and(|command| is_silent_flush(&command.stage))
    }

    /// End every command of the Connection at `index` that would have a
    /// status, as a close or Logout does. The flush of an `IMMED=1` stop or
    /// SYNCHRONIZE CACHE runs on.
    pub(super) fn drop_commands_of(&mut self, ring: &IORing, index: usize) {
        for task_index in 0..self.commands.len() {
            let mine = self.command_ref(task_index).is_some_and(|command| {
                command.connection.is(index) && !is_silent_flush(&command.stage)
            });
            if mine {
                self.release_held_command(ring, task_index);
            }
        }
    }

    /// The flush of an `IMMED=1` stop or SYNCHRONIZE CACHE has ended. GOOD
    /// already went out, so a failure is a deferred error on the I_T_L of the
    /// command (ADR-0085). It is also logged, because its Session may end
    /// before reporting it.
    pub(super) fn end_silent_flush(
        &mut self,
        ring: &IORing,
        task_index: usize,
        failed: bool,
    ) -> Step {
        let (lun, address) = self.task_identity(task_index);
        if failed {
            let command = self
                .command_ref(task_index)
                .and_then(|command| match command.stage {
                    LiveStage::Medium(MediumKind::Flush {
                        after: AfterFlush::Silent(of),
                        ..
                    }) => Some(of.command()),
                    _ => None,
                });
            let command = command.unwrap_or("a command");
            eprintln!("riscsi: flush after {command} with IMMED=1 failed");
            self.notice_probed_loss(LunNumber::new(lun));
            if let Some(address) = address {
                let sense = SenseData::medium_error().deferred();
                self.deferred_errors
                    .raise(address.tsih, LunNumber::new(lun), sense);
            }
        }
        let Some(index) = self.connection_of_task(task_index) else {
            self.free_idle_task(task_index);
            return Step::Continue;
        };
        self.release_held_command(ring, task_index);
        // A Logout or a close of this Connection waited for the flush.
        if self.is_logging_out(index) {
            self.finish_logout_drain(ring, index);
            return Step::Continue;
        }
        let closing = self
            .aborts
            .iter()
            .any(|wait| matches!(wait.kind, WaitKind::Connection(id) if Some(id) == address));
        if closing {
            return self.account_abort(ring, lun, address);
        }
        // The command already has its status, so the next one can be read.
        self.release_held(ring, index);
        if self.resume_receive(ring, index).is_err() {
            self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
        }
        Step::Continue
    }

    pub(super) fn finish_medium_error(&mut self, ring: &IORing, task_index: usize) {
        if self.is_copy(task_index) {
            self.fail_copy_piece(ring, task_index);
            return;
        }
        if self.runs_in_background(task_index) {
            self.end_background_command(ring, task_index, true);
            return;
        }
        if self.flush_is_silent(task_index) {
            // Only a flush that fails before its Ring operation gets here, and
            // its Connection still reads commands, so the step is Continue.
            let _ = self.end_silent_flush(ring, task_index, true);
            return;
        }
        let Some(command) = self.take_command(task_index) else {
            self.free_idle_task(task_index);
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        self.release_stage(ring, command.stage);
        self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
    }

    /// A later step of a command could not start. With no free scratch
    /// buffer the command ends with TASK SET FULL, as at admission, so the
    /// initiator retries it; any other error is a MEDIUM ERROR.
    pub(super) fn finish_unscheduled(&mut self, ring: &IORing, task_index: usize, error: &IoError) {
        if !matches!(error, IoError::PoolExhausted)
            || self.flush_is_silent(task_index)
            || self.runs_in_background(task_index)
        {
            log_transfer_error(error);
            self.finish_medium_error(ring, task_index);
            return;
        }
        let Some(command) = self.take_command(task_index) else {
            self.free_idle_task(task_index);
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        self.release_stage(ring, command.stage);
        self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
    }

    /// End the task's command with no status (`drop_command`).
    pub(super) fn release_held_command(&mut self, ring: &IORing, task_index: usize) {
        if let Some(command) = self.take_command(task_index) {
            self.drop_command(ring, command);
        }
    }

    // Every READ starts here, and VERIFY without a byte check too: a call
    // costs more than inlining it into both.
    #[inline(always)]
    pub(super) fn start_read(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        range: MediumRange,
        discard: bool,
    ) {
        if range.bytes == 0 {
            self.emit_response(ring, index, admitted, good_response(range.residual), true);
            return;
        }
        let Some(device) = self.bound_device(&admitted.lun) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        let Some((block_size, slot_blocks)) = self.buffer_shape(device) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        if block_size == 0 {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        }
        // A short Expected Data Transfer Length can end mid-block: the medium
        // gives whole blocks, and only `range.bytes` go out (ADR-0056).
        let blocks = range.bytes.div_ceil(block_size);
        if blocks > slot_blocks {
            self.emit_check(
                ring,
                index,
                admitted,
                SenseData::invalid_field_in_cdb(),
                true,
            );
            return;
        }
        let medium_bytes = blocks * block_size;
        if range.lba.checked_mul(block_size as u64).is_none() {
            self.emit_check(
                ring,
                index,
                admitted,
                SenseData::invalid_field_in_cdb(),
                true,
            );
            return;
        }
        let scheduled = {
            let Some(entry) = self.device(device) else {
                self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
                return;
            };
            entry.io.checkout(ring).and_then(|medium| {
                entry
                    .io
                    .schedule_read(ring, range.lba, medium_bytes, medium)
            })
        };
        match scheduled {
            Ok(transfer) => self.arm_medium(
                ring,
                index,
                &admitted,
                LiveStage::Medium(MediumKind::Read {
                    total: range.bytes,
                    residual: range.residual,
                }),
                if discard {
                    OpProgress::DiscardRead
                } else {
                    OpProgress::Read
                },
                transfer,
            ),
            Err(IoError::PoolExhausted) => {
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
            }
            Err(error) => {
                log_transfer_error(&error);
                self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            }
        }
    }

    pub(super) fn start_write(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        range: MediumRange,
    ) {
        if range.bytes == 0 {
            self.emit_response(ring, index, admitted, good_response(range.residual), true);
            return;
        }
        let Some(device) = self.bound_device(&admitted.lun) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        let Some((block_size, slot_blocks)) = self.buffer_shape(device) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        if block_size == 0 || !range.bytes.is_multiple_of(block_size) {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        }
        let blocks = (range.bytes / block_size) as u64;
        if blocks > slot_blocks as u64 {
            self.emit_check(
                ring,
                index,
                admitted,
                SenseData::invalid_field_in_cdb(),
                true,
            );
            return;
        }
        // The IoBuf its Immediate data came into, if it did (ADR-0136).
        let checked_out = match self.take_early_iobuf(device) {
            Some(medium) => Ok(medium),
            None => self.device(device).map_or_else(
                || Err(IoError::InvalidIo("medium region is gone".into())),
                |entry| entry.io.checkout(ring),
            ),
        };
        let medium = match checked_out {
            Ok(medium) => medium,
            Err(IoError::PoolExhausted) => {
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
                return;
            }
            Err(_) => {
                self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
                return;
            }
        };
        // Taken now so that running out fails before anything is written.
        let readback = if range.compare {
            let checkout = self.device(device).map(|entry| entry.io.checkout(ring));
            match checkout {
                Some(Ok(readback)) => Some(readback),
                Some(Err(IoError::PoolExhausted)) => {
                    medium.release(ring);
                    self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
                    return;
                }
                Some(Err(_)) | None => {
                    medium.release(ring);
                    self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
                    return;
                }
            }
        } else {
            None
        };
        let collect = CollectWrite {
            digest_failed: false,
            medium: Some(medium),
            filled: 0,
            total: range.bytes,
            burst_end: 0,
            r2t_sn: 0,
            next_data_sn: 0,
            ttt: write_ttt(admitted.task_index),
            fua: range.fua,
            lba: range.lba,
            device,
            residual: range.residual,
            purpose: Collected::Write,
            readback,
        };
        match self.start_r2t(ring, index, &admitted, collect) {
            SendStart::Done => {}
            SendStart::NoBuffer => {
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
            }
        }
    }

    pub(super) fn start_parameter_list(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        transfer: ParameterListTransfer,
    ) {
        if transfer.bytes == 0 {
            self.emit_response(
                ring,
                index,
                admitted,
                good_response(transfer.residual),
                true,
            );
            return;
        }
        let Some(device) = self.bound_device(&admitted.lun) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        // The IoBuf its Immediate data came into, if it did (ADR-0136).
        let checked_out = match self.take_early_iobuf(device) {
            Some(medium) => Ok(medium),
            None => self.device(device).map_or_else(
                || Err(IoError::InvalidIo("medium region is gone".into())),
                |entry| entry.io.checkout(ring),
            ),
        };
        let medium = match checked_out {
            Ok(medium) => medium,
            Err(IoError::PoolExhausted) => {
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
                return;
            }
            Err(_) => {
                self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
                return;
            }
        };
        if medium.len() < transfer.bytes {
            medium.release(ring);
            self.emit_check(
                ring,
                index,
                admitted,
                SenseData::invalid_field_in_cdb(),
                true,
            );
            return;
        }
        let collect = CollectWrite {
            digest_failed: false,
            medium: Some(medium),
            filled: 0,
            total: transfer.bytes,
            burst_end: 0,
            r2t_sn: 0,
            next_data_sn: 0,
            ttt: write_ttt(admitted.task_index),
            fua: false,
            lba: 0,
            device,
            residual: transfer.residual,
            purpose: Collected::ParameterList(transfer.kind),
            readback: None,
        };
        match self.start_r2t(ring, index, &admitted, collect) {
            SendStart::Done => {}
            SendStart::NoBuffer => {
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
            }
        }
    }

    pub(super) fn schedule_unmap_list(
        &mut self,
        ring: &IORing,
        index: usize,
        medium: riscsi_blockdev::IoBuf,
        total: usize,
        list: UnmapList,
    ) {
        let data = medium.as_slice().get(..total).map(|slice| {
            copy_note(slice.len());
            slice.to_vec()
        });
        medium.release(ring);
        let Some(data) = data else {
            self.emit_check(ring, index, list.admitted, SenseData::medium_error(), false);
            return;
        };
        match parse_unmap_parameter_list(&data, list.capacity_blocks) {
            Err(sense) => self.emit_check(ring, index, list.admitted, sense, false),
            Ok(ranges) => {
                let start = ranges.iter().map(|range| range.lba).min();
                let end = ranges
                    .iter()
                    .map(|range| range.lba + u64::from(range.blocks))
                    .max();
                let task_index = list.admitted.task_index;
                let punch = UnmapPunch {
                    admitted: list.admitted,
                    device: list.device,
                    ranges,
                    next: 0,
                    residual: list.residual,
                    format: false,
                    warned: false,
                };
                // Until here the UNMAP held off its Session on the whole LU.
                let reach = start
                    .zip(end)
                    .and_then(|(start, end)| Reach::new(start, end - start, Access::Write));
                self.narrow_reach(task_index, reach);
                if self.may_start(task_index) {
                    self.punch_unmap(ring, index, punch);
                } else {
                    let admitted = punch.admitted;
                    self.hold_command(index, &admitted, Deferred::Unmap(punch));
                }
            }
        }
    }

    /// FORMAT UNIT. New commands are refused from here on, and the medium is
    /// left alone until the older commands have finished: an older WRITE
    /// landing after the unmap would survive the format. It claims the whole
    /// LU as an Uninterrupted sequence does, so a command that was admitted
    /// behind it before this point waits for it. A fully
    /// provisioned LU writes zeros, and takes its buffer now so that running
    /// out is Task Set Full with nothing changed.
    pub(super) fn start_format(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        format: FormatStart,
        admission: bool,
    ) {
        let FormatStart {
            capacity_blocks,
            residual,
            immed,
        } = format;
        let Some(device) = self.bound_device(&admitted.lun) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), admission);
            return;
        };
        let running = lun_from_iscsi(&admitted.lun)
            .and_then(|number| self.luns.get(number as usize))
            .and_then(Option::as_ref)
            .and_then(|slot| self.live_state(slot, &admitted.lun).format.running());
        if let Some(progress) = running {
            let sense = SenseData::format_in_progress(progress);
            self.emit_check(ring, index, admitted, sense, admission);
            return;
        }
        let zeros = match self.zeros_for_format(ring, device) {
            Ok(zeros) => zeros,
            Err(IoError::PoolExhausted) => {
                self.emit_response(
                    ring,
                    index,
                    admitted,
                    task_set_full(admitted.edtl),
                    admission,
                );
                return;
            }
            Err(_) => {
                self.emit_check(ring, index, admitted, SenseData::medium_error(), admission);
                return;
            }
        };
        if let Some(state) = self.lu_state_mut(&admitted.lun) {
            state.format = FormatState::Draining;
        }
        // GOOD goes first, and the format waits in it. A Connection that
        // drops it before it starts takes the format with it, and nothing
        // has been erased (ADR-0099).
        if immed {
            let format = FormatAfter {
                device,
                capacity_blocks,
                zeros,
            };
            let good = good_response(residual);
            self.emit_response_then_format(ring, index, admitted, good, format);
            return;
        }
        self.install(
            index,
            &admitted,
            LiveStage::Medium(MediumKind::FormatDraining {
                device,
                capacity_blocks,
                residual,
                zeros,
            }),
        );
        self.formats_draining += 1;
    }

    fn zeros_for_format(
        &self,
        ring: &IORing,
        device: DeviceSlot,
    ) -> Result<Option<IoBuf>, IoError> {
        let entry = self
            .device(device)
            .ok_or_else(|| IoError::InvalidIo("format of an unbound device".into()))?;
        if entry.io.device().provisioning() == Provisioning::Thin {
            return Ok(None);
        }
        let mut zeros = entry.io.checkout(ring)?;
        zeros.as_mut_slice().fill(0);
        Ok(Some(zeros))
    }

    /// Whether an older task on the LU has not ended.
    pub(super) fn older_command_runs(&self, task_index: usize) -> bool {
        let Some(task) = self.tasks.get(task_index) else {
            return false;
        };
        self.tasks
            .tasks()
            .any(|other| other.order < task.order && !other.ended && other.on_lun(task.lun))
    }

    /// A format waits for every older task, as an ORDERED command does, and
    /// for a newer command that reached the medium before the format's
    /// parameter list had arrived.
    pub(super) fn format_must_wait(&self, task_index: usize) -> bool {
        self.older_command_runs(task_index) || self.must_wait(task_index)
    }

    pub(super) fn begin_format(&mut self, ring: &IORing, task_index: usize) {
        let Some(command) = self.take_command(task_index) else {
            return;
        };
        let (owner, admitted) = (command.connection, admitted_from(&command));
        let LiveStage::Medium(MediumKind::FormatDraining {
            device,
            capacity_blocks,
            residual,
            zeros,
        }) = command.stage
        else {
            self.drop_command(ring, command);
            if let Some(index) = owner.connection() {
                self.fault_close(ring, index, CloseCause::Internal(STAGE_MISMATCH));
            }
            return;
        };
        let granularity = self
            .device(device)
            .map_or(1, |entry| entry.io.device().unmap_granularity_blocks());
        self.reach_runs(task_index);
        if let Some(state) = self.lu_state_mut(&admitted.lun) {
            state.format = FormatState::InProgress { progress: 0 };
        }
        if let Some(zeros) = zeros {
            self.install(
                owner,
                &admitted,
                LiveStage::Medium(MediumKind::WriteSame {
                    device,
                    residual,
                    cursor: SameCursor::writes(0, capacity_blocks),
                    block: Some(zeros),
                    format: true,
                }),
            );
            self.advance_write_same(ring, task_index);
            return;
        }
        self.punch_unmap(
            ring,
            owner,
            UnmapPunch {
                admitted,
                device,
                ranges: format_ranges(capacity_blocks, granularity),
                next: 0,
                residual,
                format: true,
                warned: false,
            },
        );
    }

    /// The last range of a format is done, so only its flush is left.
    pub(super) fn flush_format(
        &mut self,
        ring: &IORing,
        owner: Owner,
        admitted: Admitted,
        device: DeviceSlot,
        residual: Residual,
    ) {
        self.install(
            owner,
            &admitted,
            LiveStage::Medium(MediumKind::Flush {
                device,
                residual,
                after: AfterFlush::RespondToFormat,
            }),
        );
        self.start_flush(ring, admitted.task_index);
    }

    /// Send `response`, or end a Background operation with it: its GOOD
    /// already went out, so any other status is a failure (ADR-0099).
    pub(super) fn respond_as(
        &mut self,
        ring: &IORing,
        owner: Owner,
        admitted: Admitted,
        response: Respond,
        admission: bool,
    ) {
        match owner.connection() {
            Some(index) => self.emit_response(ring, index, admitted, response, admission),
            None => {
                let failed = response.status != STATUS_GOOD;
                self.end_background_format(admitted.task_index, &admitted.lun, failed);
            }
        }
    }

    /// [`Self::respond_as`] with a MEDIUM ERROR.
    pub(super) fn medium_error_as(&mut self, ring: &IORing, owner: Owner, admitted: Admitted) {
        match owner.connection() {
            Some(index) => self.emit_check(ring, index, admitted, SenseData::medium_error(), false),
            None => self.end_background_format(admitted.task_index, &admitted.lun, true),
        }
    }

    pub(super) fn punch_unmap(
        &mut self,
        ring: &IORing,
        owner: impl Into<Owner>,
        mut punch: UnmapPunch,
    ) {
        let owner = owner.into();
        if punch.format && punch.next >= punch.ranges.len() {
            self.flush_format(ring, owner, punch.admitted, punch.device, punch.residual);
            return;
        }
        if punch.format {
            let progress = punch.next * usize::from(u16::MAX) / punch.ranges.len();
            if let Some(state) = self.lu_state_mut(&punch.admitted.lun) {
                state.format = FormatState::InProgress {
                    progress: progress as u16,
                };
            }
        }
        if punch.next >= punch.ranges.len() {
            let good = good_response(punch.residual);
            self.respond_as(ring, owner, punch.admitted, good, false);
            return;
        }
        let range = punch.ranges[punch.next];
        punch.next += 1;
        let scheduled = {
            let Some(entry) = self.device(punch.device) else {
                self.medium_error_as(ring, owner, punch.admitted);
                return;
            };
            entry
                .io
                .schedule_unmap(ring, range.lba, u64::from(range.blocks))
        };
        match scheduled {
            Ok(transfer) => {
                let task_index = punch.admitted.task_index;
                self.install(
                    owner,
                    &punch.admitted,
                    LiveStage::Medium(MediumKind::Unmap {
                        device: punch.device,
                        ranges: punch.ranges,
                        next: punch.next,
                        residual: punch.residual,
                        format: punch.format,
                        warned: punch.warned,
                    }),
                );
                self.launch_medium(ring, task_index, OpProgress::Unmap, transfer);
            }
            Err(IoError::PoolExhausted) => {
                let edtl = punch.admitted.edtl;
                self.respond_as(ring, owner, punch.admitted, task_set_full(edtl), true);
            }
            Err(error) => {
                log_transfer_error(&error);
                self.medium_error_as(ring, owner, punch.admitted);
            }
        }
    }

    pub(super) fn finish_unmap(&mut self, ring: &IORing, task_index: usize) {
        let Some(next) = self
            .command_ref(task_index)
            .and_then(|command| match &command.stage {
                LiveStage::Medium(MediumKind::Unmap {
                    next,
                    ranges,
                    format: false,
                    ..
                }) if *next >= ranges.len() => Some(None),
                LiveStage::Medium(MediumKind::Unmap { next, .. }) => Some(Some(*next)),
                _ => None,
            })
        else {
            self.finish_medium_error(ring, task_index);
            return;
        };
        let Some(next) = next else {
            self.complete_good(ring, task_index);
            return;
        };
        let Some(command) = self.take_command(task_index) else {
            self.free_idle_task(task_index);
            return;
        };
        let (owner, admitted) = (command.connection, admitted_from(&command));
        let LiveStage::Medium(MediumKind::Unmap {
            device,
            ranges,
            residual,
            format,
            warned,
            ..
        }) = command.stage
        else {
            self.install_existing(
                owner,
                task_index,
                command.itt,
                command.lun,
                command.edtl,
                command.stage,
            );
            self.finish_medium_error(ring, task_index);
            return;
        };
        self.punch_unmap(
            ring,
            owner,
            UnmapPunch {
                admitted,
                device,
                ranges,
                next,
                residual,
                format,
                warned,
            },
        );
    }

    pub(super) fn schedule_collected(&mut self, ring: &IORing, task_index: usize) {
        let Some(command) = self.take_command(task_index) else {
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let mut collect = match command.stage {
            LiveStage::Collecting(collect) => collect,
            stage => {
                self.end_without_status(ring, index, admitted, stage);
                self.fault_close(ring, index, CloseCause::Internal(STAGE_MISMATCH));
                return;
            }
        };
        // The claim was made at admission. From here every Session sees it.
        self.reach_collected(task_index);
        let clear = match collect.purpose {
            // It waits in its own stage.
            Collected::ParameterList(ParameterListKind::Format { .. }) => true,
            // Its LBAs are in the list, so it starts once that is read.
            Collected::ParameterList(ParameterListKind::Unmap { .. }) => {
                !self.must_wait(task_index)
            }
            purpose if self.preempt_waits(index, &purpose) => false,
            _ => self.may_start(task_index),
        };
        if !clear {
            self.hold_command(index, &admitted, Deferred::Collected(collect));
            return;
        }
        // A receive holds the IoBuf only until the Data-Out it reads is in,
        // and that is before the last one (ADR-0136).
        let Some(medium) = collect.medium.take() else {
            self.end_without_status(ring, index, admitted, LiveStage::Collecting(collect));
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a collected command had no medium buffer"),
            );
            return;
        };
        if let Collected::ReadFirst(read_first) = collect.purpose {
            self.read_for_sequence(ring, index, admitted, read_first, (collect, medium));
            return;
        }
        let CollectWrite {
            total,
            fua,
            lba,
            device,
            residual,
            purpose,
            readback,
            ..
        } = collect;
        let list = match purpose {
            Collected::ParameterList(kind) => Some(kind),
            Collected::Write | Collected::ReadFirst(_) => None,
        };
        match list {
            Some(ParameterListKind::Unmap { capacity_blocks }) => {
                self.schedule_unmap_list(
                    ring,
                    index,
                    medium,
                    total,
                    UnmapList {
                        admitted,
                        device,
                        residual,
                        capacity_blocks,
                    },
                );
                return;
            }
            Some(ParameterListKind::Format {
                long_list,
                capacity_blocks,
            }) => {
                let checked = medium
                    .as_slice()
                    .get(..total)
                    .map_or(Err(SenseData::medium_error()), |header| {
                        check_format_header(header, long_list)
                    });
                medium.release(ring);
                match checked {
                    Ok(header) => {
                        let format = FormatStart {
                            capacity_blocks,
                            residual,
                            immed: header.immed,
                        };
                        self.start_format(ring, index, admitted, format, false);
                    }
                    Err(sense) => self.emit_check(ring, index, admitted, sense, false),
                }
                return;
            }
            Some(ParameterListKind::ExtendedCopy) => {
                self.start_copy(ring, index, admitted, medium, total, residual);
                return;
            }
            Some(ParameterListKind::WriteSame(same)) => {
                self.start_write_same(
                    ring,
                    index,
                    admitted,
                    medium,
                    SameJob {
                        device,
                        same,
                        residual,
                    },
                );
                return;
            }
            Some(ParameterListKind::ReserveOut(action)) => {
                let mut list = [0; BASIC_PARAMETER_LIST_LEN as usize];
                let collected = medium.as_slice().get(..total).unwrap_or_default();
                let len = collected.len().min(list.len());
                list[..len].copy_from_slice(&collected[..len]);
                medium.release(ring);
                self.reserve_out(ring, index, admitted, &list[..len], (action, residual));
                return;
            }
            Some(ParameterListKind::ModeSelect { form, disk }) => {
                let checked = medium
                    .as_slice()
                    .get(..total)
                    .map_or(Err(SenseData::medium_error()), |list| {
                        check_mode_select(list, form, disk)
                    });
                medium.release(ring);
                match checked {
                    Ok(()) => {
                        self.emit_response(ring, index, admitted, good_response(residual), false)
                    }
                    Err(sense) => self.emit_check(ring, index, admitted, sense, false),
                }
                return;
            }
            None => {}
        }
        let block_size = self
            .device(device)
            .map(|entry| entry.io.buffer_block_size())
            .unwrap_or(0);
        if block_size == 0 || lba.checked_mul(block_size as u64).is_none() {
            medium.release(ring);
            release_readback(ring, readback);
            self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            return;
        }
        let scheduled = {
            let Some(entry) = self.device(device) else {
                medium.release(ring);
                release_readback(ring, readback);
                self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
                return;
            };
            entry.io.schedule_write(ring, lba, total, medium)
        };
        match scheduled {
            Ok(transfer) => {
                let stage = match readback {
                    Some(readback) => MediumKind::WriteVerify {
                        device,
                        residual,
                        lba,
                        total,
                        written: None,
                        readback: Some(readback),
                    },
                    None => MediumKind::Write { device, residual },
                };
                self.arm_medium(
                    ring,
                    index,
                    &admitted,
                    LiveStage::Medium(stage),
                    OpProgress::Write { fua },
                    transfer,
                );
            }
            Err(IoError::PoolExhausted) => {
                release_readback(ring, readback);
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
            }
            Err(error) => {
                log_transfer_error(&error);
                release_readback(ring, readback);
                self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            }
        }
    }

    pub(super) fn finish_read(&mut self, ring: &IORing, task_index: usize, buffer: Buffer) {
        let total = self.read_total(task_index).unwrap_or(0);
        let Some(command) = self.take_command(task_index) else {
            ring.give_back(buffer);
            return;
        };
        let residual = stage_residual(&command.stage);
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        self.release_stage(ring, command.stage);
        if buffer.len() < total {
            ring.give_back(buffer);
            self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            return;
        }
        self.emit_read(
            ring,
            index,
            admitted,
            Respond {
                status: STATUS_GOOD,
                sense: None,
                data: Vec::new(),
                residual,
                clears: None,
            },
            (IoBuf::from_buffer(buffer), total),
        );
    }

    /// VERIFY without a byte check: GOOD once the whole range has been read.
    // Out of line, so that READ, which ends in the same match, stays as small
    // as it was without it.
    #[inline(never)]
    pub(super) fn finish_discarded_read(
        &mut self,
        ring: &IORing,
        task_index: usize,
        buffer: Buffer,
    ) {
        let total = self.read_total(task_index).unwrap_or(0);
        let read_whole = buffer.len() >= total;
        ring.give_back(buffer);
        let Some(command) = self.take_command(task_index) else {
            return;
        };
        let residual = stage_residual(&command.stage);
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        self.release_stage(ring, command.stage);
        if read_whole {
            self.emit_response(ring, index, admitted, good_response(residual), false);
        } else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
        }
    }

    pub(super) fn finish_write(
        &mut self,
        ring: &IORing,
        task_index: usize,
        buffer: Buffer,
        fua: bool,
    ) {
        if let Some((_, _, _, written, _)) = self.verify_stage_mut(task_index) {
            *written = Some(buffer);
            self.start_flush(ring, task_index);
            return;
        }
        ring.give_back(buffer);
        if fua {
            self.start_flush(ring, task_index);
        } else {
            self.complete_good(ring, task_index);
        }
    }

    /// SYNCHRONIZE CACHE: the same flush a FUA write ends with. With `immed`
    /// GOOD goes first and the flush runs after it, but a status behind a
    /// fence starts no transmit to run it behind, so there the flush goes
    /// first (ADR-0116).
    pub(super) fn start_sync_cache(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        residual: Residual,
        immed: bool,
    ) {
        let Some(device) = self.bound_device(&admitted.lun) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        if immed && !self.fences(index, &admitted.lun) {
            let flush = (device, ImmediateFlush::SynchronizeCache);
            self.emit_response_then_flush(ring, index, admitted, good_response(residual), flush);
            return;
        }
        self.install(
            index,
            &admitted,
            LiveStage::Medium(MediumKind::Flush {
                device,
                residual,
                after: AfterFlush::Respond,
            }),
        );
        self.start_flush(ring, admitted.task_index);
    }

    /// PREVENT ALLOW MEDIUM REMOVAL. The release that ends the last prevention
    /// on a bound LU flushes first (SBC-3 5.9).
    pub(super) fn medium_removal(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        prevent: bool,
        residual: Residual,
    ) {
        let lun = lun_from_iscsi(&admitted.lun).map(LunNumber::new);
        let ended_last = lun.is_some_and(|lun| self.set_prevented(index, lun, prevent));
        match self.bound_device(&admitted.lun) {
            Some(_) if ended_last => self.start_sync_cache(ring, index, admitted, residual, false),
            _ => self.emit_response(ring, index, admitted, good_response(residual), true),
        }
    }

    /// START STOP UNIT. The LU changes before any flush, so a stop refuses new
    /// medium commands while it flushes. Commands already running finish.
    /// A prevention held by any Session refuses an eject (SBC-4 4.4), and a
    /// change of medium is told to the other Sessions (ADR-0100).
    pub(super) fn start_stop(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        (stop, loej, flush): (bool, bool, StopFlush),
        residual: Residual,
    ) {
        let lun = lun_from_iscsi(&admitted.lun).map(LunNumber::new);
        if loej && stop && lun.is_some_and(|lun| self.removal_prevented(lun)) {
            let sense = SenseData::medium_removal_prevented();
            self.emit_check(ring, index, admitted, sense, true);
            return;
        }
        let mut changed = false;
        if let Some(state) = self.lu_state_mut(&admitted.lun) {
            state.power = if stop { Power::Stopped } else { Power::Active };
            if loej {
                let medium = if stop {
                    Medium::Ejected
                } else {
                    Medium::Loaded
                };
                changed = state.medium != medium;
                state.medium = medium;
            }
        }
        if changed && let Some(lun) = lun {
            let kind = if stop {
                UnitAttention::MediumRemoved
            } else {
                UnitAttention::NotReadyToReadyChange
            };
            self.raise_on_lu(lun, kind, self.address(index).map(|address| address.tsih));
        }
        if flush == StopFlush::None {
            self.emit_response(ring, index, admitted, good_response(residual), true);
            return;
        }
        let Some(device) = self.bound_device(&admitted.lun) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        // A status behind a fence starts no transmit that could carry the flush
        // of `IMMED=1` after it, so the flush goes first.
        if flush == StopFlush::BeforeStatus || self.fences(index, &admitted.lun) {
            self.install(
                index,
                &admitted,
                LiveStage::Medium(MediumKind::Flush {
                    device,
                    residual,
                    after: AfterFlush::RespondToStop,
                }),
            );
            self.start_flush(ring, admitted.task_index);
            return;
        }
        let flush = (device, ImmediateFlush::StartStopUnit);
        self.emit_response_then_flush(ring, index, admitted, good_response(residual), flush);
    }

    /// The flush of `task_index` has ended. Whether its I_T_L owed a writeback
    /// error counted after it began, which this flush reports, failed or not:
    /// a failure of its own is reported with it (ADR-0124). The flush that
    /// ends a format reports none.
    fn take_writeback_error(&mut self, task_index: usize) -> bool {
        let slot = self
            .command_ref(task_index)
            .and_then(|command| match command.stage {
                LiveStage::Medium(MediumKind::Flush {
                    after: AfterFlush::RespondToFormat,
                    ..
                }) => None,
                LiveStage::Medium(
                    MediumKind::Flush { device, .. } | MediumKind::WriteVerify { device, .. },
                ) => Some(device),
                _ => None,
            });
        let Some(slot) = slot else {
            return false;
        };
        let may_owe = self
            .device(slot)
            .and_then(|entry| entry.writeback.as_ref())
            .is_some_and(WritebackReports::may_owe);
        if !may_owe {
            return false;
        }
        let (lun, address) = self.task_identity(task_index);
        let Some(address) = address else {
            return false;
        };
        self.catch_up_writeback(slot);
        self.writeback_mut(slot)
            .is_some_and(|reports| reports.take(address.tsih, LunNumber::new(lun)))
    }

    pub(super) fn start_flush(&mut self, ring: &IORing, task_index: usize) {
        if self.command_ref(task_index).is_none() {
            self.free_idle_task(task_index);
            return;
        }
        let Some(device) = self.write_device(task_index) else {
            self.finish_medium_error(ring, task_index);
            return;
        };
        let (residual, after) = self
            .command_ref(task_index)
            .map(|command| match command.stage {
                LiveStage::Medium(MediumKind::Flush {
                    residual, after, ..
                }) => (residual, after),
                ref stage => (stage_residual(stage), AfterFlush::Respond),
            })
            .unwrap_or((Residual::Exact, AfterFlush::Respond));
        let scheduled = self
            .device(device)
            .map(|entry| entry.io.schedule_flush(ring));
        let Some(scheduled) = scheduled else {
            self.finish_medium_error(ring, task_index);
            return;
        };
        match scheduled {
            Ok(transfer) => {
                if let Some(command) = self.command_mut(task_index)
                    && !matches!(
                        command.stage,
                        LiveStage::Medium(MediumKind::WriteVerify { .. })
                    )
                {
                    command.stage = LiveStage::Medium(MediumKind::Flush {
                        device,
                        residual,
                        after,
                    });
                }
                self.launch_medium(ring, task_index, OpProgress::Flush, transfer);
            }
            Err(error) => self.finish_unscheduled(ring, task_index, &error),
        }
    }
}

pub(super) struct UnmapList {
    pub(super) admitted: Admitted,
    pub(super) device: DeviceSlot,
    pub(super) residual: Residual,
    pub(super) capacity_blocks: u64,
}

/// A format whose parameter list header, if any, has been checked.
pub(super) struct FormatStart {
    pub(super) capacity_blocks: u64,
    pub(super) residual: Residual,
    /// GOOD goes out before the format runs (ADR-0099).
    pub(super) immed: bool,
}

pub(super) struct UnmapPunch {
    pub(super) admitted: Admitted,
    pub(super) device: DeviceSlot,
    pub(super) ranges: Vec<UnmapRange>,
    pub(super) next: usize,
    pub(super) residual: Residual,
    /// These ranges are a format: progress is kept and a flush ends them.
    pub(super) format: bool,
    /// A range kept its host space, and the log says so.
    pub(super) warned: bool,
}

/// A medium transfer and the Ring operation it waits on, kept at its
/// command's task slot (ADR-0057).
pub(super) struct MediumOp {
    transfer: Box<dyn riscsi_blockdev::MediumTransfer>,
    op: uring::OpFut<uring::Completion>,
    progress: OpProgress,
    /// An abort found the operation not yet submitted, so it never is.
    cut: bool,
}

impl MediumOp {
    /// The transfer finished, or failed, and hands back every buffer.
    fn end(mut self, task_index: usize, failed: bool) -> ScsiDone {
        ScsiDone {
            task_index,
            progress: self.progress,
            aborted: false,
            failed,
            buffers: self.transfer.take_all(),
        }
    }

    /// The transfer is polled no more, so it drops what it holds on the
    /// Block Device, such as a QCOW2 cluster reserved for a write.
    pub(super) fn abandon(mut self, task_index: usize, done: uring::Completion) -> ScsiDone {
        self.transfer.abandon(&done.value);
        let mut buffers = Buffers::from(done.buffer);
        buffers.extend(self.transfer.take_all());
        ScsiDone {
            task_index,
            progress: self.progress,
            aborted: true,
            failed: false,
            buffers,
        }
    }

    /// Wait for the Ring operation, which [`TargetThreadState::take_medium`]
    /// stopped, and abandon the transfer.
    pub(super) async fn settle(mut self, task_index: usize) -> ScsiDone {
        let done = if self.cut {
            cancelled()
        } else {
            (&mut self.op).await
        };
        self.abandon(task_index, done)
    }
}

/// The completion of a Ring operation that was never submitted.
fn cancelled() -> uring::Completion {
    uring::Completion {
        value: Err(std::io::Error::from_raw_os_error(libc::ECANCELED)),
        buffer: None,
    }
}

#[cfg(test)]
fn trace_flush(recorder: Option<&IoRecorder>, progress: &OpProgress, done: &uring::Completion) {
    if matches!(progress, OpProgress::Flush)
        && done.value.is_ok()
        && done.buffer.is_none()
        && let Some(recorder) = recorder
    {
        trace_event(recorder, "fsync");
    }
}

/// Record an event that carries no bytes.
#[cfg(test)]
fn trace_event(recorder: &IoRecorder, kind: &'static str) {
    recorder.borrow_mut()(IoTrace {
        kind,
        token: 0,
        transferred: 0,
        buffer_index: 0,
        bytes: Vec::new(),
        joined: false,
        allocs: crate::alloc_count::allocations(),
        copies: payload_copies(),
    });
}

/// MEDIUM ERROR carries no cause, so a failed Block Device transfer logs it
/// first.
pub(super) fn log_transfer_error(error: &IoError) {
    log::warn!("medium transfer failed: {error}");
}
