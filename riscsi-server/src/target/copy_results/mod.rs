//! What RECEIVE COPY RESULTS reports of the copies that have ended, kept per
//! I_T_L Nexus and list identifier (SPC-3 6.17, ADR-0113).

use riscsi_scsi::{
    CopyManagerStatus, CopyProgress, LunNumber, SenseData, copy_status, failed_segment_details,
};

/// Most ended copies kept for one I_T_L Nexus. A copy that ends past them
/// takes the place of the oldest (SPC-3 6.17.2 d).
pub const KEPT_PER_ITL: usize = 16;

/// How a copy ended with an error: its status, and its sense with CHECK
/// CONDITION.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailedCopy {
    pub status: u8,
    pub sense: Option<SenseData>,
}

/// The results of ended copies, addressed by the TSIH of their Session, in
/// the order they ended.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CopyResults(Vec<Kept>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kept {
    tsih: u16,
    lun: LunNumber,
    list_id: u8,
    /// The COPY STATUS data, until a COPY STATUS takes it.
    status: Option<CopyProgress>,
    /// The FAILED SEGMENT DETAILS data, until it is taken whole. None for a
    /// copy with no failed segment.
    failed: Option<FailedCopy>,
}

impl Kept {
    const fn is_spent(&self) -> bool {
        self.status.is_none() && self.failed.is_none()
    }
}

impl CopyResults {
    /// A copy of `list_id` on this I_T_L has started, and what an earlier
    /// one of that list identifier left goes (SPC-3 6.17.2 b, 6.17.5 c).
    pub fn forget(&mut self, tsih: u16, lun: LunNumber, list_id: u8) {
        self.0
            .retain(|kept| (kept.tsih, kept.lun, kept.list_id) != (tsih, lun, list_id));
    }

    /// A copy of `list_id` on this I_T_L has ended after `segments_processed`
    /// segments and `bytes_written`, with `failed` set if it ended with an
    /// error.
    pub fn keep(
        &mut self,
        (tsih, lun, list_id): (u16, LunNumber, u8),
        segments_processed: u16,
        bytes_written: u64,
        failed: Option<FailedCopy>,
    ) {
        self.forget(tsih, lun, list_id);
        let on_itl = |kept: &&Kept| (kept.tsih, kept.lun) == (tsih, lun);
        if self.0.iter().filter(on_itl).count() >= KEPT_PER_ITL
            && let Some(oldest) = self.0.iter().position(|kept| on_itl(&kept))
        {
            self.0.remove(oldest);
        }
        let status = if failed.is_some() {
            CopyManagerStatus::CompletedWithErrors
        } else {
            CopyManagerStatus::Completed
        };
        self.0.push(Kept {
            tsih,
            lun,
            list_id,
            status: Some(CopyProgress {
                status,
                segments_processed,
                bytes_written,
            }),
            failed,
        });
    }

    /// The COPY STATUS data of the ended copy `list_id`, which this takes
    /// (SPC-3 6.17.2 a).
    pub fn take_status(&mut self, tsih: u16, lun: LunNumber, list_id: u8) -> Option<Vec<u8>> {
        let index = self.find(tsih, lun, list_id)?;
        let progress = self.0[index].status.take()?;
        self.drop_spent(index);
        Some(copy_status(progress))
    }

    /// The FAILED SEGMENT DETAILS data of the ended copy `list_id`, which
    /// goes once `allocation_length` takes all of it, or with an
    /// `allocation_length` of zero (SPC-3 6.17.5 a, b).
    pub fn failed_segment_details(
        &mut self,
        (tsih, lun, list_id): (u16, LunNumber, u8),
        allocation_length: u32,
    ) -> Option<Vec<u8>> {
        let index = self.find(tsih, lun, list_id)?;
        let failed = self.0[index].failed;
        let sense = failed.and_then(|failed| failed.sense.map(SenseData::bytes));
        let data = failed_segment_details(
            failed.map(|failed| (failed.status, sense.as_deref().unwrap_or_default())),
        );
        if allocation_length == 0 || allocation_length as usize >= data.len() {
            self.0[index].failed = None;
            self.drop_spent(index);
        }
        Some(data)
    }

    /// A logical unit reset of `lun`, or `lun` is gone, and every I_T_L
    /// Nexus of it with it (SPC-3 6.17.2 c).
    pub fn forget_lun(&mut self, lun: LunNumber) {
        self.0.retain(|kept| kept.lun != lun);
    }

    /// The Session of `tsih` has ended, which is the I_T nexus loss.
    pub fn forget_session(&mut self, tsih: u16) {
        self.0.retain(|kept| kept.tsih != tsih);
    }

    fn find(&self, tsih: u16, lun: LunNumber, list_id: u8) -> Option<usize> {
        self.0
            .iter()
            .position(|kept| (kept.tsih, kept.lun, kept.list_id) == (tsih, lun, list_id))
    }

    fn drop_spent(&mut self, index: usize) {
        if self.0[index].is_spent() {
            self.0.remove(index);
        }
    }
}

#[cfg(test)]
mod tests;
