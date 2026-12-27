//! WRITE SAME: one block repeated in one medium buffer, written in slot-sized
//! pieces (ADR-0073). A format of a fully provisioned LU runs here too.

use super::*;

/// A WRITE SAME whose logical block is in the first bytes of a medium buffer.
pub(super) struct SameJob {
    pub(super) device: DeviceSlot,
    pub(super) same: WriteSameTransfer,
    pub(super) residual: Residual,
}

/// What one step of a WRITE SAME scheduled.
enum Scheduled {
    Started(Box<dyn riscsi_blockdev::MediumTransfer>),
    /// No scratch buffer was free.
    Full,
    Failed,
}

impl TargetThreadState {
    /// WRITE SAME with `NDOB=1`: an all-zero block that never crossed the wire.
    pub(super) fn start_write_same_of_zeros(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        same: WriteSameTransfer,
        residual: Residual,
    ) {
        let Some(device) = self.bound_device(&admitted.lun) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            return;
        };
        let checked_out = self.device(device).map(|entry| entry.io.checkout(ring));
        let mut medium = match checked_out {
            Some(Ok(medium)) => medium,
            Some(Err(IoError::PoolExhausted)) => {
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
                return;
            }
            Some(Err(_)) | None => {
                self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
                return;
            }
        };
        medium.as_mut_slice().fill(0);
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
    }

    /// Repeat the block across the buffer and run the first step. Only
    /// `UNMAP=1` with an all-zero block deallocates (SBC-4 4.7.3.4.4).
    pub(super) fn start_write_same(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        mut medium: IoBuf,
        job: SameJob,
    ) {
        let SameJob {
            device,
            same,
            residual,
        } = job;
        let Some(entry) = self.device(device) else {
            medium.release(ring);
            self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            return;
        };
        let block_size = entry.io.buffer_block_size();
        let (block, rest) = medium.as_mut_slice().split_at_mut(block_size);
        let zero = block.iter().all(|byte| *byte == 0);
        for piece in rest.chunks_exact_mut(block_size) {
            piece.copy_from_slice(block);
        }
        let blocks = u64::from(same.blocks);
        let cursor = if same.unmap && zero {
            SameCursor::deallocating(
                same.lba,
                blocks,
                entry.io.device().unmap_granularity_blocks(),
                entry.io.capacity_bytes() / block_size as u64,
            )
        } else {
            SameCursor::writes(same.lba, blocks)
        };
        self.install(
            index,
            &admitted,
            LiveStage::Medium(MediumKind::WriteSame {
                device,
                residual,
                cursor,
                block: Some(medium),
                format: false,
            }),
        );
        self.advance_write_same(ring, admitted.task_index);
    }

    /// One step of a WRITE SAME has finished, so its buffers are back. A write
    /// returns the repeated block first, and an unmap holds no guest buffer.
    pub(super) fn finish_same_step(&mut self, ring: &IORing, task_index: usize, buffers: Buffers) {
        if self.command_ref(task_index).is_none() {
            ring.give_back_all(buffers);
            self.free_idle_task(task_index);
            return;
        }
        if let Some(LiveStage::Medium(MediumKind::WriteSame { block, .. })) = self
            .command_mut(task_index)
            .map(|command| &mut command.stage)
            && block.is_none()
        {
            *block = ring.keep_first(buffers).map(IoBuf::from_buffer);
        } else {
            ring.give_back_all(buffers);
        }
        self.advance_write_same(ring, task_index);
    }

    pub(super) fn advance_write_same(&mut self, ring: &IORing, task_index: usize) {
        let Some(command) = self.take_command(task_index) else {
            return;
        };
        let (owner, admitted) = (command.connection, admitted_from(&command));
        let (device, residual, mut cursor, mut block, format) = match command.stage {
            LiveStage::Medium(MediumKind::WriteSame {
                device,
                residual,
                cursor,
                block,
                format,
            }) => (device, residual, cursor, block, format),
            stage => {
                let Some(index) = owner.connection() else {
                    self.release_stage(ring, stage);
                    self.end_background_format(admitted.task_index, &admitted.lun, true);
                    return;
                };
                self.end_without_status(ring, index, admitted, stage);
                self.fault_close(ring, index, CloseCause::Internal(STAGE_MISMATCH));
                return;
            }
        };
        if format && let Some(state) = self.lu_state_mut(&admitted.lun) {
            state.format = FormatState::InProgress {
                progress: cursor.progress(),
            };
        }
        let Some(scheduled) = self.schedule_same_step(ring, device, &mut cursor, &mut block) else {
            release_readback(ring, block);
            if format {
                self.flush_format(ring, owner, admitted, device, residual);
            } else {
                self.respond_as(ring, owner, admitted, good_response(residual), false);
            }
            return;
        };
        match scheduled {
            Scheduled::Started(transfer) => {
                self.arm_medium(
                    ring,
                    owner,
                    &admitted,
                    LiveStage::Medium(MediumKind::WriteSame {
                        device,
                        residual,
                        cursor,
                        block,
                        format,
                    }),
                    OpProgress::WriteSame,
                    transfer,
                );
            }
            Scheduled::Full => {
                release_readback(ring, block);
                let full = task_set_full(admitted.edtl);
                self.respond_as(ring, owner, admitted, full, true);
            }
            Scheduled::Failed => {
                release_readback(ring, block);
                self.medium_error_as(ring, owner, admitted);
            }
        }
    }

    /// Schedule the next step, or `None` when the range is done. A write takes
    /// `block`, and its Ring event gives it back.
    fn schedule_same_step(
        &self,
        ring: &IORing,
        device: DeviceSlot,
        cursor: &mut SameCursor,
        block: &mut Option<IoBuf>,
    ) -> Option<Scheduled> {
        let Some(entry) = self.device(device) else {
            return Some(Scheduled::Failed);
        };
        let slot_blocks = entry.io.buffer_size_blocks() as u64;
        let scheduled = match cursor.next_step(slot_blocks)? {
            SameStep::Unmap { lba, blocks } => entry.io.schedule_unmap(ring, lba, blocks),
            SameStep::Write { lba, blocks } => {
                let Some(medium) = block.take() else {
                    return Some(Scheduled::Failed);
                };
                let bytes = blocks as usize * entry.io.buffer_block_size();
                entry.io.schedule_write(ring, lba, bytes, medium)
            }
        };
        Some(match scheduled {
            Ok(transfer) => Scheduled::Started(transfer),
            Err(riscsi_blockdev::Error::PoolExhausted) => Scheduled::Full,
            Err(error) => {
                super::medium::log_transfer_error(&error);
                Scheduled::Failed
            }
        })
    }
}
