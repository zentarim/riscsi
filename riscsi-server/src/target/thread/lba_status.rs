//! GET LBA STATUS (16) on a thin-provisioned LU: one look at the Block
//! Device's map, whose extents come back in the medium buffer (ADR-0114).

use super::*;

use riscsi_blockdev::{LbaState, LbaStatusAsk, read_lba_status};
use riscsi_scsi::{LbaProvisioning, LbaStatusExtent, LbaStatusFound, lba_status_data};

use crate::target::ffp::{LbaStatusPlan, data_in_response};

impl TargetThreadState {
    #[inline(never)]
    pub(super) fn start_lba_status(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        plan: LbaStatusPlan,
    ) {
        let ask = LbaStatusAsk {
            mapped: plan.report.reports(LbaProvisioning::Mapped),
            deallocated: plan.report.reports(LbaProvisioning::Deallocated),
            unknown: plan.report.reports(LbaProvisioning::Unknown),
            extents: plan.max_descriptors(),
        };
        let scheduled = {
            let entry = self
                .bound_device(&admitted.lun)
                .and_then(|device| self.device(device));
            let Some(entry) = entry else {
                self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
                return;
            };
            entry
                .io
                .checkout(ring)
                .and_then(|buf| entry.io.schedule_lba_status(ring, plan.lba, ask, buf))
        };
        match scheduled {
            Ok(transfer) => self.arm_medium(
                ring,
                index,
                &admitted,
                LiveStage::Medium(MediumKind::LbaStatus(plan)),
                OpProgress::LbaStatus,
                transfer,
            ),
            Err(IoError::PoolExhausted) => {
                self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
            }
            Err(error) => {
                super::medium::log_transfer_error(&error);
                self.emit_check(ring, index, admitted, SenseData::medium_error(), true);
            }
        }
    }

    /// The look has ended: build the parameter data from what it wrote in
    /// `buffer`.
    #[inline(never)]
    pub(super) fn finish_lba_status(&mut self, ring: &IORing, task_index: usize, buffer: Buffer) {
        let scan = read_lba_status(buffer.as_slice());
        ring.give_back(buffer);
        let Some(command) = self.take_command(task_index) else {
            self.free_idle_task(task_index);
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let plan = match &command.stage {
            LiveStage::Medium(MediumKind::LbaStatus(plan)) => Some(*plan),
            _ => None,
        };
        self.release_stage(ring, command.stage);
        let (Some(plan), Ok(scan)) = (plan, scan) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            return;
        };
        let extents: Vec<LbaStatusExtent> = scan
            .extents
            .iter()
            .map(|extent| LbaStatusExtent {
                lba: extent.lba,
                blocks: extent.blocks,
                state: match extent.state {
                    LbaState::Mapped => LbaProvisioning::Mapped,
                    LbaState::Deallocated => LbaProvisioning::Deallocated,
                    LbaState::Unknown => LbaProvisioning::Unknown,
                },
            })
            .collect();
        let found = LbaStatusFound {
            extents: &extents,
            end_lba: scan.end_lba,
            capacity_blocks: plan.capacity_blocks,
        };
        let data = lba_status_data(plan.report, found, plan.max_descriptors());
        let response = data_in_response(data, plan.allocation_length, admitted.edtl);
        self.emit_response(ring, index, admitted, response, false);
    }
}
