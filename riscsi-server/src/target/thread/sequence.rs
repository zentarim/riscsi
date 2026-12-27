//! The waits of commands on one LU: Task attributes and Restricted
//! reordering (ADR-0092), Uninterrupted sequences (ADR-0071), which are
//! COMPARE AND WRITE and ORWRITE, and VERIFY with a byte check, which also
//! reads before its Data-Out acts.

use super::command::Held;
use super::medium::UnmapPunch;
use super::*;

/// What a command that must wait does once it may go on.
pub(super) enum Deferred {
    /// A command that solicits no Data-Out and has done nothing yet. Its
    /// header is planned again, on the LU as it is then.
    Command(Box<Held>),
    /// Data-Out has arrived, and `schedule_collected` goes on from here.
    Collected(CollectWrite),
    /// An UNMAP whose parameter list gave it its LBAs.
    Unmap(UnmapPunch),
    /// `lun destroy` took the LU away, or `lun remove_medium` its medium, and
    /// only the status is left.
    Gone(Cutoff),
}

impl Deferred {
    pub(super) fn residual(&self) -> Residual {
        match self {
            Self::Collected(collect) => collect.residual,
            Self::Unmap(punch) => punch.residual,
            Self::Command(_) | Self::Gone(_) => Residual::Exact,
        }
    }

    pub(super) fn release(self, ring: &IORing) {
        match self {
            Self::Command(_) | Self::Unmap(_) | Self::Gone(_) => {}
            Self::Collected(collect) => collect.release(ring),
        }
    }
}

/// `read` differs from the compare instance at the returned byte offset, or
/// the write instance now sits where the write takes it from.
fn merge_compare(data: &mut [u8], read: &[u8]) -> Result<(), u32> {
    let bytes = read.len();
    if let Some(offset) = data[..bytes]
        .iter()
        .zip(read)
        .position(|(left, right)| left != right)
    {
        return Err(offset as u32);
    }
    data.copy_within(bytes..bytes * 2, 0);
    Ok(())
}

/// Whether `read_bytes` of `read` repeat the first `data_bytes` of `data`.
/// `None` when either buffer is short or the lengths do not divide.
fn matches_each_run(
    data: &[u8],
    data_bytes: usize,
    read: &[u8],
    read_bytes: usize,
) -> Option<bool> {
    let data = data.get(..data_bytes)?;
    let read = read.get(..read_bytes)?;
    if data_bytes == 0 || !read_bytes.is_multiple_of(data_bytes) {
        return None;
    }
    Some(read.chunks_exact(data_bytes).all(|run| run == data))
}

fn merge_or(data: &mut [u8], read: &[u8]) {
    for (byte, stored) in data.iter_mut().zip(read) {
        *byte |= stored;
    }
}

impl TargetThreadState {
    /// Whether a task that has not ended holds this one off: an older one
    /// its Task attribute or Restricted reordering makes it wait for, or one
    /// an Uninterrupted sequence must not interleave with.
    pub(super) fn must_wait(&self, task_index: usize) -> bool {
        self.tasks.must_wait(task_index)
    }

    /// Whether the command may start its medium work now. From then on a
    /// command that must not interleave with it waits, older or not.
    pub(super) fn may_start(&mut self, task_index: usize) -> bool {
        if self.must_wait(task_index) {
            return false;
        }
        self.reach_runs(task_index);
        true
    }

    pub(super) fn reach_runs(&mut self, task_index: usize) {
        self.set_reach_stage(task_index, ReachStage::Running);
    }

    /// The command has all of its Data-Out, so every Session sees its claim.
    pub(super) fn reach_collected(&mut self, task_index: usize) {
        self.set_reach_stage(task_index, ReachStage::Collected);
    }

    fn set_reach_stage(&mut self, task_index: usize, stage: ReachStage) {
        if let Some(reach) = self
            .tasks
            .get_mut(task_index)
            .and_then(|task| task.reach.as_mut())
        {
            reach.stage = stage;
        }
    }

    /// An UNMAP has its parameter list, and claims the LBAs it names.
    pub(super) fn narrow_reach(&mut self, task_index: usize, reach: Option<Reach>) {
        if let Some(task) = self.tasks.get_mut(task_index) {
            task.reach = reach.map(|reach| Reach {
                stage: ReachStage::Collected,
                ..reach
            });
        }
    }

    /// The task has ended, for the tasks that wait for it: its status is
    /// queued, or its LU is gone.
    pub(super) fn leave_task_set(&mut self, task_index: usize) {
        if let Some(task) = self.tasks.get_mut(task_index) {
            task.reach = None;
            task.ended = true;
        }
    }

    /// Hold a command that has no Ring operation until it may go on.
    pub(super) fn hold_command(&mut self, index: usize, admitted: &Admitted, work: Deferred) {
        self.install(
            index,
            admitted,
            LiveStage::Medium(MediumKind::Waiting(work)),
        );
        self.commands_waiting += 1;
    }

    /// Walk the tasks, and have the Connection of each held command that may
    /// go on run it in its own turn: that is what polls the Ring operations
    /// and the socket it starts.
    pub(super) fn kick_ready(&mut self) {
        self.commands_waiting = 0;
        self.formats_draining = 0;
        for task_index in 0..self.commands.len() {
            let Some(command) = self.command_ref(task_index) else {
                continue;
            };
            let (waiting, draining) = match command.stage {
                LiveStage::Medium(MediumKind::Waiting(_)) => (1, 0),
                LiveStage::Medium(MediumKind::FormatDraining { .. }) => (0, 1),
                _ => continue,
            };
            let owner = command.connection;
            self.commands_waiting += waiting;
            self.formats_draining += draining;
            if self.command_may_go_on(task_index) {
                self.kick_owner(owner);
            }
        }
    }

    fn command_may_go_on(&self, task_index: usize) -> bool {
        let Some(command) = self.command_ref(task_index) else {
            return false;
        };
        match command.stage {
            LiveStage::Medium(MediumKind::Waiting(Deferred::Collected(ref collect)))
                if self.preempt_waits(command.connection.slot(), &collect.purpose) =>
            {
                false
            }
            LiveStage::Medium(MediumKind::Waiting(_)) => !self.must_wait(task_index),
            LiveStage::Medium(MediumKind::FormatDraining { .. }) => {
                !self.format_must_wait(task_index)
            }
            _ => false,
        }
    }

    /// Have the turn that drives `owner`'s commands run the one that may go
    /// on.
    pub(super) fn kick_owner(&mut self, owner: Owner) {
        match owner.connection() {
            Some(index) => self.kick(index),
            None => {
                self.background_kicked = true;
                if let Some(waker) = self.background_waker.take() {
                    waker.wake();
                }
            }
        }
    }

    /// The Background turn, kicked because a format with `IMMED=1` may begin
    /// its erase: no older command on its LU is left (ADR-0099).
    pub(super) fn on_background_kick(&mut self, ring: &IORing) {
        for task_index in 0..self.commands.len() {
            let draining = self.command_ref(task_index).is_some_and(|command| {
                command.connection.is_background()
                    && matches!(
                        command.stage,
                        LiveStage::Medium(MediumKind::FormatDraining { .. })
                    )
            });
            if draining && self.command_may_go_on(task_index) {
                self.begin_format(ring, task_index);
            }
        }
    }

    pub(super) fn kick(&mut self, index: usize) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.kicked = true;
            if let Some(waker) = connection.turn_waker.take() {
                waker.wake();
            }
        }
    }

    /// [`Self::kick_ready`] when a command waits at all.
    pub(super) fn kick_waiting(&mut self) {
        if self.commands_waiting > 0 || self.formats_draining > 0 {
            self.kick_ready();
        }
    }

    /// This Connection's turn, kicked because a held command of it may go on,
    /// because another Connection's turn left work here (ADR-0078), or because
    /// its Send batch has gone and something waited for that (ADR-0152).
    pub(super) fn on_kick(&mut self, ring: &IORing, index: usize) {
        self.resume_send_run(ring, index);
        self.release_held(ring, index);
        for task_index in 0..self.commands.len() {
            let mine = self
                .command_ref(task_index)
                .is_some_and(|command| command.connection.is(index));
            if !mine || !self.command_may_go_on(task_index) {
                continue;
            }
            let draining = self.command_ref(task_index).is_some_and(|command| {
                matches!(
                    command.stage,
                    LiveStage::Medium(MediumKind::FormatDraining { .. })
                )
            });
            if draining {
                self.begin_format(ring, task_index);
            } else {
                self.resume_command(ring, task_index);
            }
        }
    }

    fn resume_command(&mut self, ring: &IORing, task_index: usize) {
        let Some(command) = self.take_command(task_index) else {
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let work = match command.stage {
            LiveStage::Medium(MediumKind::Waiting(work)) => work,
            stage => {
                self.end_without_status(ring, index, admitted, stage);
                self.fault_close(ring, index, CloseCause::Internal(STAGE_MISMATCH));
                return;
            }
        };
        match work {
            Deferred::Command(held) => self.restart_command(ring, index, admitted, *held),
            Deferred::Collected(collect) => {
                self.install(index, &admitted, LiveStage::Collecting(collect));
                self.schedule_collected(ring, task_index);
            }
            Deferred::Unmap(punch) => {
                self.reach_runs(task_index);
                self.punch_unmap(ring, index, punch);
            }
            Deferred::Gone(cutoff) => self.emit_check(ring, index, admitted, cutoff.sense(), false),
        }
    }

    /// `lun destroy` or `lun remove_medium`: a waiting command has no Ring
    /// operation to abort, and it must let go of its buffers before the region
    /// goes. Its status follows in its own Connection's turn.
    pub(super) fn end_waiting_on(&mut self, ring: &IORing, number: LunNumber, cutoff: Cutoff) {
        for task_index in 0..self.commands.len() {
            let waiting = self.command_ref(task_index).is_some_and(|command| {
                matches!(command.stage, LiveStage::Medium(MediumKind::Waiting(_)))
                    && lun_from_iscsi(&command.lun) == Some(number.get())
            });
            if !waiting {
                continue;
            }
            let Some(command) = self.take_command(task_index) else {
                continue;
            };
            let (owner, admitted) = (command.connection, admitted_from(&command));
            self.release_stage(ring, command.stage);
            self.leave_task_set(admitted.task_index);
            self.install(
                owner,
                &admitted,
                LiveStage::Medium(MediumKind::Waiting(Deferred::Gone(cutoff))),
            );
            self.kick_owner(owner);
        }
    }

    /// COMPARE AND WRITE, ORWRITE or VERIFY with a byte check: collect
    /// `data_out` bytes of Data-Out, with the buffer the read will need taken
    /// first so that running out changes nothing.
    pub(super) fn start_sequence(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        read_first: ReadFirst,
        range: MediumRange,
        data_out: usize,
    ) {
        if range.bytes == 0 {
            let good = good_response(range.residual);
            self.emit_response(ring, index, admitted, good, true);
            return;
        }
        let Some(device) = self.bound_device(&admitted.lun) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        let Some(entry) = self.device(device) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        let medium = entry.io.checkout(ring);
        let readback = entry.io.checkout(ring);
        let (medium, readback) = match (medium, readback) {
            (Ok(medium), Ok(readback)) => (medium, readback),
            (medium, readback) => {
                for buffer in [medium, readback].into_iter().flatten() {
                    buffer.release(ring);
                }
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
                return;
            }
        };
        let collect = CollectWrite {
            digest_failed: false,
            medium: Some(medium),
            filled: 0,
            total: data_out,
            burst_end: 0,
            r2t_sn: 0,
            next_data_sn: 0,
            ttt: write_ttt(admitted.task_index),
            fua: range.fua,
            lba: range.lba,
            device,
            residual: range.residual,
            purpose: Collected::ReadFirst(read_first),
            readback: Some(readback),
        };
        match self.start_r2t(ring, index, &admitted, collect) {
            SendStart::Done => {}
            SendStart::NoBuffer => {
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
            }
        }
    }

    /// The range is held, so read what the data will compare with or merge
    /// into. `medium` holds the collected bytes, taken out of `collect`.
    pub(super) fn read_for_sequence(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        read_first: ReadFirst,
        (collect, medium): (CollectWrite, IoBuf),
    ) {
        let CollectWrite {
            total,
            fua,
            lba,
            device,
            residual,
            readback,
            ..
        } = collect;
        let bytes = match read_first {
            ReadFirst::Sequence(kind) => kind.read_bytes(total),
            ReadFirst::Verify { read } => read as usize,
        };
        let scheduled = match (self.device(device), readback) {
            (Some(entry), Some(readback)) => entry.io.schedule_read(ring, lba, bytes, readback),
            (_, readback) => {
                release_readback(ring, readback);
                Err(IoError::InvalidIo("sequence read without a device".into()))
            }
        };
        let (stage, progress) = match read_first {
            ReadFirst::Sequence(kind) => (
                MediumKind::Sequence {
                    device,
                    residual,
                    lba,
                    bytes,
                    kind,
                    fua,
                    data: Some(medium),
                },
                OpProgress::SequenceRead,
            ),
            ReadFirst::Verify { .. } => (
                MediumKind::VerifyCompare {
                    residual,
                    data_bytes: total,
                    read_bytes: bytes,
                    data: Some(medium),
                },
                OpProgress::CompareRead,
            ),
        };
        match scheduled {
            Ok(transfer) => self.arm_medium(
                ring,
                index,
                &admitted,
                LiveStage::Medium(stage),
                progress,
                transfer,
            ),
            Err(_) => {
                self.release_stage(ring, LiveStage::Medium(stage));
                self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            }
        }
    }

    /// VERIFY with a byte check: the Data-Out matches each run of as many
    /// bytes read, or the command ends in MISCOMPARE. SBC-4 5.34 gives the
    /// sense no INFORMATION.
    pub(super) fn finish_compare_read(&mut self, ring: &IORing, task_index: usize, read: Buffer) {
        let Some(command) = self.take_command(task_index) else {
            ring.give_back(read);
            self.free_idle_task(task_index);
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let residual = stage_residual(&command.stage);
        let matched = match &command.stage {
            LiveStage::Medium(MediumKind::VerifyCompare {
                data_bytes,
                read_bytes,
                data: Some(data),
                ..
            }) => matches_each_run(data.as_slice(), *data_bytes, read.as_slice(), *read_bytes),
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

    pub(super) fn finish_sequence_read(&mut self, ring: &IORing, task_index: usize, read: Buffer) {
        let Some(command) = self.take_command(task_index) else {
            ring.give_back(read);
            self.free_idle_task(task_index);
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let LiveStage::Medium(MediumKind::Sequence {
            device,
            residual,
            lba,
            bytes,
            kind,
            fua,
            data: Some(mut data),
        }) = command.stage
        else {
            ring.give_back(read);
            self.release_stage(ring, command.stage);
            self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            return;
        };
        let merged = match read.as_slice().get(..bytes) {
            Some(stored) => match kind {
                SequenceKind::CompareAndWrite => {
                    merge_compare(data.as_mut_slice(), stored).map_err(SenseData::miscompare_at)
                }
                SequenceKind::OrWrite => {
                    merge_or(data.as_mut_slice(), stored);
                    Ok(())
                }
            },
            None => Err(SenseData::medium_error()),
        };
        ring.give_back(read);
        if let Err(sense) = merged {
            data.release(ring);
            self.emit_check(ring, index, admitted, sense, false);
            return;
        }
        let scheduled = match self.device(device) {
            Some(entry) => entry.io.schedule_write(ring, lba, bytes, data),
            None => {
                data.release(ring);
                Err(IoError::InvalidIo("sequence write without a device".into()))
            }
        };
        match scheduled {
            Ok(transfer) => self.arm_medium(
                ring,
                index,
                &admitted,
                LiveStage::Medium(MediumKind::Write { device, residual }),
                OpProgress::Write { fua },
                transfer,
            ),
            Err(_) => {
                self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            }
        }
    }
}
