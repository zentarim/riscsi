//! EXTENDED COPY: the copy manager of a data LU, which copies between the
//! data LUs of its Target, one piece of a segment at a time (ADR-0113).
//!
//! A piece is read into a buffer of the source's Block Device, and written from
//! it, or from a copy in a buffer of the destination's when the two differ. So
//! a copy holds a buffer of one Block Device at a time, and `lun destroy` or
//! `lun remove_medium` of a copy target only waits for the piece on it.

use riscsi_scsi::copy::{
    MAX_CONCURRENT_COPIES, PARAMETER_LIST_HEADER_LEN, SEGMENT_DESTINATION_LBA_OFFSET,
    SEGMENT_SOURCE_LBA_OFFSET, TARGET_DESCRIPTOR_LEN, TARGET_DISK_BLOCK_LENGTH_OFFSET,
};
use riscsi_scsi::inquiry::logical_unit_designator;
use riscsi_scsi::{
    CopyAbort, CopyList, CopyManagerStatus, CopyProgress, FieldPointer, PERIPHERAL_DIRECT_ACCESS,
    TargetStatus, copy_status, parse_copy_parameter_list,
};

use super::*;
use crate::target::copy_results::FailedCopy;
use crate::target::ffp::{CopyResultsAction, data_in_response, state_sense};
use crate::target::registrations::NexusName;
use riscsi_scsi::{Excluded, STATUS_RESERVATION_CONFLICT};

/// Identification descriptor fields of the LU designator (ADR-0112): code
/// set binary, association logical unit, identifier type vendor specific.
const DESIGNATOR_CODE_SET: u8 = 0x01;
const DESIGNATOR_ASSOCIATION: u8 = 0x00;
const DESIGNATOR_TYPE: u8 = 0x00;

/// Byte of a segment descriptor where its source index starts.
const SEGMENT_SOURCE_INDEX_OFFSET: u16 = 4;
/// Byte of a segment descriptor where its destination index starts.
const SEGMENT_DESTINATION_INDEX_OFFSET: u16 = 6;

/// SAM-3 status codes a copy target device returns to the copy manager.
const STATUS_TASK_ABORTED: u8 = 0x40;

/// One EXTENDED COPY from its first segment to its last.
pub(super) struct CopyJob {
    list: CopyList,
    /// The LU each target descriptor names, found when the copy starts. None
    /// for a NUL descriptor and for a designator no LU of the Target has.
    targets: Vec<Option<LunNumber>>,
    /// The segment being processed.
    segment: usize,
    /// Its checks have passed, and how it is copied.
    current: Option<SegmentPlan>,
    /// Blocks of the segment written so far.
    done: u32,
    /// The piece on the medium.
    piece: Option<Piece>,
    residual: Residual,
    /// The target descriptor of a copy target that a logical unit reset or a
    /// CLEAR TASK SET reached, which aborted the copy manager's command there.
    reset: Option<u16>,
    /// A PERSISTENT RESERVE OUT PREEMPT AND ABORT took the port that sent
    /// the copy on one of its copy targets, so a read in flight writes
    /// nothing, and the copy ends where it stands (ADR-0118).
    preempted: bool,
    /// A piece has been written, so a buffer shortage no longer turns the
    /// whole command away with TASK SET FULL.
    written: bool,
    /// Bytes written to destinations, for COPY STATUS.
    bytes_written: u64,
    /// The I_T nexus that sent the EXTENDED COPY, whose access each copy
    /// target checks against its Persistent reservation (ADR-0118).
    nexus: Option<NexusName>,
}

impl CopyJob {
    pub(super) fn list_id(&self) -> u8 {
        self.list.list_id
    }

    /// The segments processed, the one being processed included (SPC-3
    /// 6.17.2).
    fn segments_processed(&self) -> u16 {
        let processed = (self.segment + 1).min(self.list.segments.len());
        u16::try_from(processed).unwrap_or(u16::MAX)
    }

    /// The COPY STATUS of the copy while it runs.
    fn progress(&self) -> CopyProgress {
        CopyProgress {
            status: CopyManagerStatus::InProgress,
            segments_processed: self.segments_processed(),
            bytes_written: self.bytes_written,
        }
    }

    pub(super) fn residual(&self) -> Residual {
        self.residual
    }

    /// The LU the piece on the medium reads or writes.
    pub(super) fn piece_lun(&self) -> Option<LunNumber> {
        let piece = self.piece?;
        let current = self.current?;
        Some(if piece.writing {
            current.destination.lun
        } else {
            current.source.lun
        })
    }

    fn names(&self, number: LunNumber) -> Option<u16> {
        self.targets
            .iter()
            .position(|target| *target == Some(number))
            .and_then(|index| u16::try_from(index).ok())
    }

    /// A COPY ABORTED of the segment being processed. The residual is set
    /// once a block of it is written: what is left of it, or all of it when
    /// it is copied from its end, which leaves nothing done from its start
    /// (SPC-3 6.3.3 c).
    fn aborted(
        &self,
        (code, qualifier): (u8, u8),
        field_pointer: FieldPointer,
        target: Option<TargetStatus>,
    ) -> SenseData {
        let blocks = self
            .list
            .segments
            .get(self.segment)
            .map_or(0, |segment| u32::from(segment.blocks));
        let backwards = self.current.is_some_and(|current| current.backwards);
        let residual = (self.done > 0).then(|| {
            if backwards {
                blocks
            } else {
                blocks - self.done
            }
        });
        SenseData::copy_aborted(
            code,
            qualifier,
            CopyAbort {
                segment: u16::try_from(self.segment).unwrap_or(u16::MAX),
                field_pointer: Some(field_pointer),
                target,
            },
            residual,
        )
    }

    /// THIRD PARTY DEVICE FAILURE: the copy target of descriptor `index`
    /// returned `status` and `sense` (SPC-3 6.3.3 f).
    fn target_failed(
        &self,
        index: u16,
        destination: bool,
        status: u8,
        sense: Option<SenseData>,
    ) -> SenseData {
        self.aborted(
            THIRD_PARTY_DEVICE_FAILURE,
            descriptor_pointer(index, 0),
            Some(TargetStatus {
                destination,
                status,
                sense: sense.map(SenseData::fixed_bytes),
            }),
        )
    }
}

/// ASC and ASCQ of the COPY ABORTED endings (SPC-3 table 28).
const NO_ADDITIONAL_SENSE: (u8, u8) = (0x00, 0x00);
const UNREACHABLE_COPY_TARGET: (u8, u8) = (0x08, 0x04);
const THIRD_PARTY_DEVICE_FAILURE: (u8, u8) = (0x0D, 0x01);
const COPY_TARGET_DEVICE_NOT_REACHABLE: (u8, u8) = (0x0D, 0x02);
const INCORRECT_COPY_TARGET_DEVICE_TYPE: (u8, u8) = (0x0D, 0x03);

/// A byte of target descriptor `index`, counted from the start of the
/// parameter list.
fn descriptor_pointer(index: u16, byte: u16) -> FieldPointer {
    let start = PARAMETER_LIST_HEADER_LEN + usize::from(index) * TARGET_DESCRIPTOR_LEN;
    FieldPointer {
        in_segment: false,
        byte: u16::try_from(start)
            .unwrap_or(u16::MAX)
            .saturating_add(byte),
    }
}

/// A byte of the segment descriptor being processed.
const fn segment_pointer(byte: u16) -> FieldPointer {
    FieldPointer {
        in_segment: true,
        byte,
    }
}

/// How the segment being processed is copied.
#[derive(Clone, Copy)]
struct SegmentPlan {
    source: CopyEnd,
    destination: CopyEnd,
    /// The destination starts inside the source on the same Block Device, so
    /// the pieces go from the end of the range to its start, and every block
    /// is read before it is written over.
    backwards: bool,
    /// The logical block size of both ends.
    block_size: u32,
}

/// One end of a segment.
#[derive(Clone, Copy)]
struct CopyEnd {
    index: u16,
    lun: LunNumber,
    destination: bool,
}

/// One piece of a segment.
#[derive(Clone, Copy)]
struct Piece {
    source_lba: u64,
    destination_lba: u64,
    blocks: u32,
    /// The read is done, and the write runs.
    writing: bool,
}

/// What a copy target LU offers a piece: its Block Device, its logical block
/// size, and its capacity in blocks.
struct Ready {
    device: DeviceSlot,
    block_size: u32,
    capacity_blocks: u64,
}

/// The next step of a copy.
enum CopyStep {
    /// Every segment is done.
    Done,
    Fail(SenseData),
    /// No buffer was free before any block was written.
    TaskSetFull,
    Started(Box<dyn riscsi_blockdev::MediumTransfer>, OpProgress),
}

impl TargetThreadState {
    /// The parameter list has arrived and the copy may start: check it, and
    /// copy its first piece.
    pub(super) fn start_copy(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        medium: IoBuf,
        total: usize,
        residual: Residual,
    ) {
        let parsed = medium
            .as_slice()
            .get(..total)
            .map_or(Err(SenseData::medium_error()), parse_copy_parameter_list);
        medium.release(ring);
        let list = match parsed {
            Ok(list) => list,
            Err(sense) => {
                self.emit_check(ring, index, admitted, sense, false);
                return;
            }
        };
        if self.copy_running(admitted.task_index, list.list_id) {
            let sense = SenseData::operation_in_progress();
            self.emit_check(ring, index, admitted, sense, false);
            return;
        }
        if self.copies_on(&admitted.lun) >= usize::from(MAX_CONCURRENT_COPIES) {
            self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), false);
            return;
        }
        let key = self.copy_key(admitted.task_index, &admitted.lun, list.list_id);
        if let Some((tsih, lun, list_id)) = key {
            self.copy_results.forget(tsih, lun, list_id);
        }
        if list.segments.is_empty() {
            if let Some(key) = key.filter(|_| !list.nrcr) {
                self.copy_results.keep(key, 0, 0, None);
            }
            self.emit_response(ring, index, admitted, good_response(residual), false);
            return;
        }
        let target_name = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .map(|connection| String::from(&*connection.target_port.target_name))
            .unwrap_or_default();
        let targets = list
            .targets
            .iter()
            .map(|target| {
                let named = !target.null
                    && target.designator.code_set == DESIGNATOR_CODE_SET
                    && target.designator.association == DESIGNATOR_ASSOCIATION
                    && target.designator.designator_type == DESIGNATOR_TYPE;
                named
                    .then(|| self.lun_with_designator(&target_name, &target.designator.value))
                    .flatten()
            })
            .collect();
        let nexus = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| self.sessions.get(connection.session))
            .and_then(Option::as_ref)
            .map(|session| session.nexus().to_name());
        let job = CopyJob {
            list,
            targets,
            segment: 0,
            current: None,
            done: 0,
            piece: None,
            residual,
            reset: None,
            preempted: false,
            written: false,
            bytes_written: 0,
            nexus,
        };
        self.install(
            index,
            &admitted,
            LiveStage::Medium(MediumKind::Copy(Box::new(job))),
        );
        self.advance_copy(ring, admitted.task_index);
    }

    /// The Session, LU and list identifier that the results of a copy are
    /// kept under.
    fn copy_key(
        &self,
        task_index: usize,
        lun: &[u8; 8],
        list_id: u8,
    ) -> Option<(u16, LunNumber, u8)> {
        let tsih = self.tasks.get(task_index)?.address?.tsih;
        let lun = LunNumber::new(lun_from_iscsi(lun)?);
        Some((tsih, lun, list_id))
    }

    /// RECEIVE COPY RESULTS about the copy `list_id` of this I_T_L, which
    /// may still run (SPC-3 6.17.2, 6.17.5). One that runs with NRCR=1 is
    /// as unknown as one that has ended with it.
    pub(super) fn copy_results_of(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        action: CopyResultsAction,
        (list_id, allocation_length): (u8, u32),
    ) {
        let page = self
            .copy_key(admitted.task_index, &admitted.lun, list_id)
            .and_then(|key| {
                let running = self
                    .copies()
                    .find(|(_, task, job)| {
                        task.address.map(|address| address.tsih) == Some(key.0)
                            && task.lun == key.1
                            && job.list_id() == list_id
                    })
                    .map(|(_, _, job)| (job.list.nrcr, job.progress()));
                match (action, running) {
                    (CopyResultsAction::CopyStatus, Some((false, progress))) => {
                        Some(copy_status(progress))
                    }
                    (_, Some(_)) => None,
                    (CopyResultsAction::CopyStatus, None) => {
                        self.copy_results.take_status(key.0, key.1, list_id)
                    }
                    (CopyResultsAction::FailedSegmentDetails, None) => self
                        .copy_results
                        .failed_segment_details(key, allocation_length),
                }
            });
        match page {
            Some(page) => {
                let response = data_in_response(page, allocation_length, admitted.edtl);
                self.emit_response(ring, index, admitted, response, true);
            }
            None => {
                let sense = SenseData::invalid_field_in_cdb();
                self.emit_check(ring, index, admitted, sense, true);
            }
        }
    }

    /// Keep what RECEIVE COPY RESULTS reports of a copy that has ended, with
    /// `failed` set if it ended with an error. A copy with NRCR=1 leaves
    /// nothing.
    fn keep_copy_results(
        &mut self,
        admitted: &Admitted,
        job: &CopyJob,
        failed: Option<FailedCopy>,
    ) {
        if job.list.nrcr {
            return;
        }
        if let Some(key) = self.copy_key(admitted.task_index, &admitted.lun, job.list_id()) {
            let segments = job.segments_processed();
            self.copy_results
                .keep(key, segments, job.bytes_written, failed);
        }
    }

    /// A copy of `stage` ends with CHECK CONDITION and `sense` because
    /// `lun destroy` or `lun remove_medium` cut off its piece on a copy target.
    pub(super) fn keep_cut_off_copy(
        &mut self,
        admitted: &Admitted,
        stage: &LiveStage,
        sense: SenseData,
    ) {
        if let LiveStage::Medium(MediumKind::Copy(job)) = stage {
            let failed = FailedCopy {
                status: STATUS_CHECK_CONDITION,
                sense: Some(sense),
            };
            self.keep_copy_results(admitted, job, Some(failed));
        }
    }

    /// The data LU of this Target whose LU designator is `value`.
    fn lun_with_designator(&self, target_name: &str, value: &[u8]) -> Option<LunNumber> {
        self.luns
            .iter()
            .flatten()
            .filter(|lun| !lun.is_administrative())
            .map(Lun::number)
            .find(|number| logical_unit_designator(target_name, number.get()) == value)
    }

    /// Another copy of the same Session on the same LU runs under
    /// `list_id` (SPC-3 6.3.1).
    fn copy_running(&self, task_index: usize, list_id: u8) -> bool {
        let Some(task) = self.tasks.get(task_index) else {
            return false;
        };
        let session = task.address.map(|address| address.tsih);
        self.copies().any(|(other_index, other, job)| {
            other_index != task_index
                && other.lun == task.lun
                && other.address.map(|address| address.tsih) == session
                && job.list_id() == list_id
        })
    }

    /// How many copies run on `lun`.
    fn copies_on(&self, lun: &[u8; 8]) -> usize {
        let number = lun_from_iscsi(lun);
        self.copies()
            .filter(|(_, task, _)| Some(task.lun.get()) == number)
            .count()
    }

    /// Every running copy, with its task.
    fn copies(&self) -> impl Iterator<Item = (usize, &ScsiTask, &CopyJob)> {
        self.commands
            .iter()
            .enumerate()
            .filter_map(|(task_index, command)| match &command.as_ref()?.stage {
                LiveStage::Medium(MediumKind::Copy(job)) => {
                    let task = self.tasks.get(task_index)?;
                    Some((task_index, task, job.as_ref()))
                }
                _ => None,
            })
    }

    /// The LU whose medium the copy of `task_index` reads or writes now.
    pub(super) fn copy_piece_lun(&self, task_index: usize) -> Option<LunNumber> {
        match &self.command_ref(task_index)?.stage {
            LiveStage::Medium(MediumKind::Copy(job)) => job.piece_lun(),
            _ => None,
        }
    }

    /// A running copy names `number` in a target descriptor, or runs on it.
    pub(super) fn copy_names(&self, number: LunNumber) -> bool {
        self.copies()
            .any(|(_, task, job)| task.lun == number || job.names(number).is_some())
    }

    /// `lun destroy` or `lun remove_medium` of `number`: abort each piece of a
    /// copy of another LU on its medium, and count them. Each ends the copy
    /// with THIRD PARTY DEVICE FAILURE ([`Self::copy_cut_off_sense`]).
    pub(super) fn abort_copy_pieces_on(&mut self, number: LunNumber) -> usize {
        let pieces: Vec<usize> = self
            .copies()
            .filter(|(_, task, job)| task.lun != number && job.piece_lun() == Some(number))
            .map(|(task_index, _, _)| task_index)
            .collect();
        let mut waiting = 0;
        for task_index in pieces {
            let Some(inflight) = self
                .tasks
                .get_mut(task_index)
                .and_then(|task| task.inflight.as_mut())
            else {
                continue;
            };
            if !inflight.aborted {
                inflight.aborted = true;
                self.cut_medium(task_index);
            }
            waiting += 1;
        }
        waiting
    }

    /// The sense that ends a copy whose piece on `target` was cut off.
    pub(super) fn copy_cut_off_sense(
        &self,
        task_index: usize,
        cutoff: Cutoff,
    ) -> Option<SenseData> {
        let LiveStage::Medium(MediumKind::Copy(job)) = &self.command_ref(task_index)?.stage else {
            return None;
        };
        let piece = job.piece?;
        let current = job.current?;
        let end = if piece.writing {
            current.destination
        } else {
            current.source
        };
        Some(job.target_failed(
            end.index,
            end.destination,
            STATUS_CHECK_CONDITION,
            Some(cutoff.sense()),
        ))
    }

    /// The `lun destroy` or `lun remove_medium` that waits for `number`, if
    /// any.
    pub(super) fn cutoff_pending(&self, number: LunNumber) -> Option<Cutoff> {
        self.aborts.iter().find_map(|wait| match wait.kind {
            WaitKind::Lun(lun, cutoff) if lun == number.get() => Some(cutoff),
            _ => None,
        })
    }

    /// An aborted piece on `number` has ended, for the `lun destroy` or
    /// `lun remove_medium` that counted it.
    pub(super) fn account_copy_piece(&mut self, number: LunNumber) {
        for wait in &mut self.aborts {
            if matches!(wait.kind, WaitKind::Lun(lun, _) if lun == number.get()) {
                wait.tasks_left = wait.tasks_left.saturating_sub(1);
            }
        }
    }

    /// A logical unit reset or a CLEAR TASK SET on `number` aborted what the
    /// copy manager had sent there, in every copy of another LU that has it
    /// for a copy target. Each copy ends at its next piece.
    pub(super) fn reset_copy_targets(&mut self, number: LunNumber) {
        for task_index in 0..self.commands.len() {
            let own = self
                .tasks
                .get(task_index)
                .is_some_and(|task| task.lun == number);
            if own {
                continue;
            }
            if let Some(LiveCommand {
                stage: LiveStage::Medium(MediumKind::Copy(job)),
                ..
            }) = self.commands[task_index].as_mut()
                && job.reset.is_none()
            {
                job.reset = job.names(number);
            }
        }
    }

    /// A PERSISTENT RESERVE OUT PREEMPT AND ABORT on `number` took the
    /// Sessions `sessions` (ADR-0118). Each copy of another LU that one of
    /// them sent and that has `number` for a copy target ends where it
    /// stands, and writes nothing more. Returns the copies whose piece in
    /// flight reads or writes `number`, which the status of the PREEMPT AND
    /// ABORT waits for.
    pub(super) fn preempt_copy_targets(
        &mut self,
        number: LunNumber,
        sessions: &[u16],
    ) -> Vec<usize> {
        let mut running = Vec::new();
        for task_index in 0..self.commands.len() {
            let Some(task) = self.tasks.get(task_index) else {
                continue;
            };
            let preempted = task
                .address
                .is_some_and(|address| sessions.contains(&address.tsih));
            if task.lun == number || !preempted {
                continue;
            }
            let in_ring = task.inflight.is_some();
            let Some(LiveCommand {
                stage: LiveStage::Medium(MediumKind::Copy(job)),
                ..
            }) = self.commands[task_index].as_mut()
            else {
                continue;
            };
            let Some(target) = job.names(number) else {
                continue;
            };
            job.reset = job.reset.or(Some(target));
            job.preempted = true;
            let uses = job.current.is_some_and(|current| {
                current.source.lun == number || current.destination.lun == number
            });
            if in_ring && job.piece.is_some() && uses {
                running.push(task_index);
            }
        }
        for &task_index in &running {
            if let Some(task) = self.tasks.get_mut(task_index) {
                task.awaited = true;
            }
        }
        running
    }

    /// Run the next piece of the copy of `task_index`, or end it.
    pub(super) fn advance_copy(&mut self, ring: &IORing, task_index: usize) {
        let Some(command) = self.take_command(task_index) else {
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let LiveStage::Medium(MediumKind::Copy(mut job)) = command.stage else {
            self.end_without_status(ring, index, admitted, command.stage);
            self.fault_close(ring, index, CloseCause::Internal(STAGE_MISMATCH));
            return;
        };
        let step = self.next_piece(ring, &mut job);
        self.run_copy_step(ring, index, admitted, job, step);
    }

    fn run_copy_step(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        job: Box<CopyJob>,
        step: CopyStep,
    ) {
        let failed = match &step {
            CopyStep::Started(..) => None,
            CopyStep::Done => Some(None),
            CopyStep::Fail(sense) => Some(Some(FailedCopy {
                status: STATUS_CHECK_CONDITION,
                sense: Some(*sense),
            })),
            CopyStep::TaskSetFull => Some(Some(FailedCopy {
                status: STATUS_TASK_SET_FULL,
                sense: None,
            })),
        };
        if let Some(failed) = failed {
            self.keep_copy_results(&admitted, &job, failed);
        }
        match step {
            CopyStep::Done => {
                let residual = job.residual;
                self.emit_response(ring, index, admitted, good_response(residual), false);
            }
            CopyStep::Fail(sense) => self.emit_check(ring, index, admitted, sense, false),
            CopyStep::TaskSetFull => {
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), false);
            }
            CopyStep::Started(transfer, progress) => self.arm_medium(
                ring,
                index,
                &admitted,
                LiveStage::Medium(MediumKind::Copy(job)),
                progress,
                transfer,
            ),
        }
    }

    /// Check the segment when the copy reaches it, then read the next piece.
    fn next_piece(&self, ring: &IORing, job: &mut CopyJob) -> CopyStep {
        loop {
            if let Some(index) = job.reset {
                let destination = job
                    .current
                    .is_some_and(|current| current.destination.index == index);
                return CopyStep::Fail(job.target_failed(
                    index,
                    destination,
                    STATUS_TASK_ABORTED,
                    None,
                ));
            }
            let Some(segment) = job.list.segments.get(job.segment).copied() else {
                return CopyStep::Done;
            };
            let current = match job.current {
                Some(current) => current,
                None => match self.plan_segment(job) {
                    Ok(current) => {
                        job.current = Some(current);
                        current
                    }
                    Err(sense) => return CopyStep::Fail(sense),
                },
            };
            let remaining = u32::from(segment.blocks) - job.done;
            if remaining == 0 {
                job.segment += 1;
                job.current = None;
                job.done = 0;
                continue;
            }
            let source = match self.ready_end(job, current.source) {
                Ok(ready) => ready,
                Err(sense) => return CopyStep::Fail(sense),
            };
            let destination = match self.ready_end(job, current.destination) {
                Ok(ready) => ready,
                Err(sense) => return CopyStep::Fail(sense),
            };
            let room = |ready: &Ready| {
                self.device(ready.device)
                    .map_or(0, |entry| entry.io.buffer_size_blocks())
            };
            let most = room(&source).min(room(&destination));
            let blocks = remaining.min(u32::try_from(most).unwrap_or(u32::MAX));
            if blocks == 0 {
                return CopyStep::Fail(job.target_failed(
                    current.source.index,
                    false,
                    STATUS_CHECK_CONDITION,
                    Some(SenseData::medium_error()),
                ));
            }
            let offset = u64::from(if current.backwards {
                remaining - blocks
            } else {
                job.done
            });
            let piece = Piece {
                source_lba: segment.source_lba + offset,
                destination_lba: segment.destination_lba + offset,
                blocks,
                writing: false,
            };
            job.piece = Some(piece);
            return self.read_piece(ring, job, &source, current.source);
        }
    }

    fn read_piece(&self, ring: &IORing, job: &CopyJob, source: &Ready, end: CopyEnd) -> CopyStep {
        let Some(piece) = job.piece else {
            return CopyStep::Done;
        };
        let Some(entry) = self.device(source.device) else {
            return self.piece_failed(job, end, SenseData::medium_error());
        };
        let bytes = piece.blocks as usize * source.block_size as usize;
        let scheduled = entry.io.checkout(ring).and_then(|buffer| {
            entry
                .io
                .schedule_read(ring, piece.source_lba, bytes, buffer)
        });
        match scheduled {
            Ok(transfer) => CopyStep::Started(transfer, OpProgress::CopyRead),
            Err(error) => self.unscheduled(job, end, &error),
        }
    }

    /// A piece that could not start. With no free buffer before any block
    /// was written, the command ends with TASK SET FULL so that the initiator
    /// retries it; after that, the copy target returned TASK SET FULL.
    fn unscheduled(&self, job: &CopyJob, end: CopyEnd, error: &IoError) -> CopyStep {
        if !matches!(error, IoError::PoolExhausted) {
            super::medium::log_transfer_error(error);
            return self.piece_failed(job, end, SenseData::medium_error());
        }
        if !job.written {
            return CopyStep::TaskSetFull;
        }
        CopyStep::Fail(job.target_failed(end.index, end.destination, STATUS_TASK_SET_FULL, None))
    }

    /// THIRD PARTY DEVICE FAILURE with the sense the copy target returned,
    /// a lost medium included (ADR-0109).
    fn piece_failed(&self, job: &CopyJob, end: CopyEnd, sense: SenseData) -> CopyStep {
        let sense = if sense == SenseData::medium_error() {
            self.lost_medium_sense(end.lun).unwrap_or(sense)
        } else {
            sense
        };
        CopyStep::Fail(job.target_failed(
            end.index,
            end.destination,
            STATUS_CHECK_CONDITION,
            Some(sense),
        ))
    }

    fn lost_medium_sense(&self, number: LunNumber) -> Option<SenseData> {
        let binding = self.luns.get(number.get() as usize)?.as_ref()?.binding()?;
        self.device(binding)?
            .lost
            .is_set()
            .then(SenseData::medium_not_present)
    }

    /// The checks of a segment before its first piece (SPC-3 6.3.3, 6.3.7):
    /// both ends, then the ranges, which COPY ABORTED reports by the byte
    /// in error.
    fn plan_segment(&self, job: &CopyJob) -> Result<SegmentPlan, SenseData> {
        let segment = job.list.segments[job.segment];
        let source = self.copy_end(job, segment.source, false)?;
        let destination = self.copy_end(job, segment.destination, true)?;
        let source_ready = self.ready_end(job, source)?;
        let destination_ready = self.ready_end(job, destination)?;
        for (ready, end) in [(&source_ready, source), (&destination_ready, destination)] {
            let disk_block_length = job.list.targets[usize::from(end.index)].disk_block_length;
            if disk_block_length != ready.block_size {
                let pointer = descriptor_pointer(end.index, TARGET_DISK_BLOCK_LENGTH_OFFSET);
                return Err(job.aborted(NO_ADDITIONAL_SENSE, pointer, None));
            }
        }
        if source_ready.block_size != destination_ready.block_size {
            let pointer = descriptor_pointer(destination.index, TARGET_DISK_BLOCK_LENGTH_OFFSET);
            return Err(job.aborted(NO_ADDITIONAL_SENSE, pointer, None));
        }
        let blocks = u64::from(segment.blocks);
        let in_range = |lba: u64, ready: &Ready| {
            lba.checked_add(blocks)
                .is_some_and(|end| end <= ready.capacity_blocks)
        };
        if !in_range(segment.source_lba, &source_ready) {
            let pointer = segment_pointer(SEGMENT_SOURCE_LBA_OFFSET);
            return Err(job.aborted(NO_ADDITIONAL_SENSE, pointer, None));
        }
        if !in_range(segment.destination_lba, &destination_ready) {
            let pointer = segment_pointer(SEGMENT_DESTINATION_LBA_OFFSET);
            return Err(job.aborted(NO_ADDITIONAL_SENSE, pointer, None));
        }
        let backwards = source_ready.device == destination_ready.device
            && segment.destination_lba > segment.source_lba
            && segment.destination_lba < segment.source_lba + blocks;
        Ok(SegmentPlan {
            source,
            destination,
            backwards,
            block_size: source_ready.block_size,
        })
    }

    /// The copy target that index `index` of a segment names.
    fn copy_end(&self, job: &CopyJob, index: u16, destination: bool) -> Result<CopyEnd, SenseData> {
        let Some(target) = job.list.targets.get(usize::from(index)) else {
            let byte = if destination {
                SEGMENT_DESTINATION_INDEX_OFFSET
            } else {
                SEGMENT_SOURCE_INDEX_OFFSET
            };
            return Err(job.aborted(UNREACHABLE_COPY_TARGET, segment_pointer(byte), None));
        };
        let pointer = descriptor_pointer(index, 0);
        // SPC-3 6.3.6.1: a command for a null device ends as one for a copy
        // target that cannot be reached.
        if target.null {
            return Err(job.aborted(COPY_TARGET_DEVICE_NOT_REACHABLE, pointer, None));
        }
        let Some(lun) = job.targets[usize::from(index)] else {
            return Err(job.aborted(UNREACHABLE_COPY_TARGET, pointer, None));
        };
        if target.peripheral != PERIPHERAL_DIRECT_ACCESS {
            return Err(job.aborted(INCORRECT_COPY_TARGET_DEVICE_TYPE, pointer, None));
        }
        Ok(CopyEnd {
            index,
            lun,
            destination,
        })
    }

    /// What `end` offers a piece, or the THIRD PARTY DEVICE FAILURE of the
    /// command the copy manager would have sent it: the sense that LU
    /// returns to a block command now, or that of a reset of it, or the
    /// RESERVATION CONFLICT of a read or a write from the port that sent the
    /// copy (ADR-0118), or the WRITE PROTECTED of a write (ADR-0119).
    fn ready_end(&self, job: &CopyJob, end: CopyEnd) -> Result<Ready, SenseData> {
        let failed = |sense| {
            job.target_failed(
                end.index,
                end.destination,
                STATUS_CHECK_CONDITION,
                Some(sense),
            )
        };
        if let Some(cutoff) = self.cutoff_pending(end.lun) {
            return Err(failed(cutoff.sense()));
        }
        let Some(lun) = lun_to_iscsi(end.lun) else {
            return Err(failed(SenseData::logical_unit_not_supported()));
        };
        let presence = self.presence_of(&lun).0;
        if matches!(
            presence,
            LunPresence::Bound { .. } | LunPresence::Unbound { .. }
        ) && self.copy_conflicts(job, end)
        {
            return Err(job.target_failed(
                end.index,
                end.destination,
                STATUS_RESERVATION_CONFLICT,
                None,
            ));
        }
        let (block_size, capacity_bytes, state, write_protected) = match presence {
            LunPresence::Missing | LunPresence::Administrative { .. } => {
                return Err(failed(SenseData::logical_unit_not_supported()));
            }
            LunPresence::Unbound { .. } => return Err(failed(SenseData::medium_not_present())),
            LunPresence::Bound { block_size: 0, .. } => {
                return Err(failed(SenseData::medium_error()));
            }
            LunPresence::Bound {
                block_size,
                capacity_bytes,
                state,
                write_protected,
                ..
            } => (block_size, capacity_bytes, state, write_protected),
        };
        let sense = state_sense(state);
        if sense != SenseData::no_sense() {
            return Err(failed(sense));
        }
        // A write to a write-protected destination would be refused, as a
        // WRITE is (ADR-0119). A write-protected source is only read.
        if end.destination && write_protected {
            return Err(failed(SenseData::write_protected()));
        }
        let device = self
            .bound_device(&lun)
            .ok_or_else(|| failed(SenseData::medium_not_present()))?;
        Ok(Ready {
            device,
            block_size,
            capacity_blocks: capacity_bytes / u64::from(block_size),
        })
    }

    /// A read of the source or a write of the destination at `end`, from
    /// the port that sent the copy, conflicts with the Persistent
    /// reservation there, as READ and WRITE would (SBC-3 table 5).
    fn copy_conflicts(&self, job: &CopyJob, end: CopyEnd) -> bool {
        if !self.registrations.is_reserved(end.lun) {
            return false;
        }
        let Some(nexus) = &job.nexus else {
            return false;
        };
        self.registrations
            .restriction(end.lun, nexus.as_nexus())
            .is_some_and(|restriction| match restriction.excluded {
                Some(Excluded::ReadsAndWrites) => true,
                Some(Excluded::Writes) => end.destination,
                None => false,
            })
    }

    /// The read of a piece is done: write it.
    pub(super) fn finish_copy_read(&mut self, ring: &IORing, task_index: usize, read: Buffer) {
        let Some(command) = self.take_command(task_index) else {
            ring.give_back(read);
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let LiveStage::Medium(MediumKind::Copy(mut job)) = command.stage else {
            ring.give_back(read);
            self.end_without_status(ring, index, admitted, command.stage);
            self.fault_close(ring, index, CloseCause::Internal(STAGE_MISMATCH));
            return;
        };
        let step = self.write_piece(ring, &mut job, read);
        self.run_copy_step(ring, index, admitted, job, step);
    }

    fn write_piece(&self, ring: &IORing, job: &mut CopyJob, read: Buffer) -> CopyStep {
        let (Some(mut piece), Some(current)) = (job.piece, job.current) else {
            ring.give_back(read);
            return CopyStep::Done;
        };
        if job.preempted {
            ring.give_back(read);
            return self.next_piece(ring, job);
        }
        let source = match self.ready_end(job, current.source) {
            Ok(ready) => ready,
            Err(sense) => {
                ring.give_back(read);
                return CopyStep::Fail(sense);
            }
        };
        let bytes = piece.blocks as usize * source.block_size as usize;
        if read.len() < bytes {
            ring.give_back(read);
            return self.piece_failed(job, current.source, SenseData::medium_error());
        }
        let destination = match self.ready_end(job, current.destination) {
            Ok(ready) => ready,
            Err(sense) => {
                ring.give_back(read);
                return CopyStep::Fail(sense);
            }
        };
        let Some(entry) = self.device(destination.device) else {
            ring.give_back(read);
            return self.piece_failed(job, current.destination, SenseData::medium_error());
        };
        let buffer = if destination.device == source.device {
            IoBuf::from_buffer(read)
        } else {
            match entry.io.checkout(ring) {
                Ok(mut buffer) => {
                    buffer.as_mut_slice()[..bytes].copy_from_slice(&read.as_slice()[..bytes]);
                    ring.give_back(read);
                    buffer
                }
                Err(error) => {
                    ring.give_back(read);
                    return self.unscheduled(job, current.destination, &error);
                }
            }
        };
        piece.writing = true;
        job.piece = Some(piece);
        match entry
            .io
            .schedule_write(ring, piece.destination_lba, bytes, buffer)
        {
            Ok(transfer) => CopyStep::Started(transfer, OpProgress::CopyWrite),
            Err(error) => self.unscheduled(job, current.destination, &error),
        }
    }

    /// The write of a piece is done: on to the next.
    pub(super) fn finish_copy_write(&mut self, ring: &IORing, task_index: usize) {
        if let Some(LiveCommand {
            stage: LiveStage::Medium(MediumKind::Copy(job)),
            ..
        }) = self.commands.get_mut(task_index).and_then(Option::as_mut)
            && let Some(piece) = job.piece.take()
        {
            job.done += piece.blocks;
            job.written = true;
            let block_size = job.current.map_or(0, |current| current.block_size);
            job.bytes_written += u64::from(piece.blocks) * u64::from(block_size);
        }
        self.advance_copy(ring, task_index);
    }

    /// A piece failed on its medium.
    pub(super) fn fail_copy_piece(&mut self, ring: &IORing, task_index: usize) {
        let Some(command) = self.take_command(task_index) else {
            self.free_idle_task(task_index);
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let LiveStage::Medium(MediumKind::Copy(job)) = command.stage else {
            self.release_stage(ring, command.stage);
            self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            return;
        };
        let end = job.piece.zip(job.current).map(|(piece, current)| {
            if piece.writing {
                current.destination
            } else {
                current.source
            }
        });
        let step = match end {
            Some(end) => self.piece_failed(&job, end, SenseData::medium_error()),
            None => CopyStep::Fail(SenseData::medium_error()),
        };
        self.run_copy_step(ring, index, admitted, job, step);
    }

    /// The command of `task_index` is a copy.
    pub(super) fn is_copy(&self, task_index: usize) -> bool {
        self.command_ref(task_index)
            .is_some_and(|command| matches!(command.stage, LiveStage::Medium(MediumKind::Copy(_))))
    }
}
