//! Writeback errors a Target still owes its I_T_L Nexuses (ADR-0124).
//!
//! Linux reports a writeback error to one fsync of the open file, and every
//! descriptor of a Block Device is a `dup` of one (ADR-0081), so the flush of
//! one I_T_L can take the error for writes of every other. The Block Device
//! counts its failed fsyncs ([`Writeback::errors`]); this record says which
//! I_T_L Nexuses of one binding have not yet been told of a failure counted
//! after they began.

use std::sync::Arc;

use riscsi_blockdev::Writeback;
use riscsi_scsi::LunNumber;

/// One Target's binding of a Block Device: the count it last caught up to,
/// and the I_T_L Nexuses, by TSIH and LUN, that began before a failure it
/// counted and have not reported one since. Every other I_T_L of the binding
/// has seen the count as it was then.
#[derive(Debug)]
pub struct WritebackReports {
    device: Arc<Writeback>,
    seen: u64,
    owed: Vec<(u16, LunNumber)>,
    /// The binding itself, which its last flush reports to the control client
    /// that unbinds it, has not been told.
    binding_owes: bool,
}

impl WritebackReports {
    /// A binding that begins now, owing nothing.
    pub fn new(device: Arc<Writeback>) -> Self {
        let seen = device.errors();
        Self {
            device,
            seen,
            owed: Vec::new(),
            binding_owes: false,
        }
    }

    /// The count has moved since the record last caught up, so
    /// [`Self::catch_up`] has I_T_L Nexuses to mark.
    pub fn behind(&self) -> bool {
        self.device.errors() != self.seen
    }

    /// Whether an I_T_L may owe a report: nearly always not, so a flush asks
    /// this before anything else.
    pub fn may_owe(&self) -> bool {
        !self.owed.is_empty() || self.behind()
    }

    /// Mark `itls`, every I_T_L Nexus of the binding, as owing a report when
    /// the count has moved, and the binding with them.
    pub fn catch_up(&mut self, itls: impl IntoIterator<Item = (u16, LunNumber)>) {
        let count = self.device.errors();
        if count == self.seen {
            return;
        }
        for itl in itls {
            if !self.owed.contains(&itl) {
                self.owed.push(itl);
            }
        }
        self.binding_owes = true;
        self.seen = count;
    }

    /// The I_T_L of `tsih` and `lun` reports now, after a catch-up. Returns
    /// whether it owed a report.
    pub fn take(&mut self, tsih: u16, lun: LunNumber) -> bool {
        let before = self.owed.len();
        self.owed.retain(|itl| *itl != (tsih, lun));
        self.owed.len() != before
    }

    /// Whether the binding owes a report: a failure was counted after it
    /// began, here or on another Target.
    pub fn binding_owes(&self) -> bool {
        self.binding_owes || self.behind()
    }

    /// The Session of `tsih` has ended, and its I_T_L Nexuses with it.
    pub fn forget_session(&mut self, tsih: u16) {
        self.owed.retain(|itl| itl.0 != tsih);
    }

    /// `lun` has left the binding, and every I_T_L Nexus of it with it.
    pub fn forget_lun(&mut self, lun: LunNumber) {
        self.owed.retain(|itl| itl.1 != lun);
    }
}

#[cfg(test)]
mod tests;
