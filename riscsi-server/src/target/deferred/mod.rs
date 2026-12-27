//! Deferred errors pending on the I_T_L Nexuses of a Target (ADR-0085).

use riscsi_scsi::{LunNumber, SenseData};

/// One deferred error per I_T_L Nexus, addressed by the TSIH of its Session.
/// A later failure replaces the one still waiting (SPC-4 4.5.7). Nearly always
/// empty, so a command asks [`Self::is_empty`] before anything else.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DeferredErrors(Vec<Pending>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pending {
    tsih: u16,
    lun: LunNumber,
    sense: SenseData,
}

impl DeferredErrors {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Record `sense` on the I_T_L of `tsih` and `lun`, replacing one that
    /// still waits there.
    pub fn raise(&mut self, tsih: u16, lun: LunNumber, sense: SenseData) {
        match self.find(tsih, lun) {
            Some(pending) => self.0[pending].sense = sense,
            None => self.0.push(Pending { tsih, lun, sense }),
        }
    }

    /// The error waiting on the I_T_L of `tsih` and `lun`.
    pub fn get(&self, tsih: u16, lun: LunNumber) -> Option<SenseData> {
        self.find(tsih, lun).map(|pending| self.0[pending].sense)
    }

    /// The status that reports the error of this I_T_L has gone out.
    pub fn clear(&mut self, tsih: u16, lun: LunNumber) {
        self.0
            .retain(|pending| (pending.tsih, pending.lun) != (tsih, lun));
    }

    /// `lun` is gone, and every I_T_L Nexus of it with it.
    pub fn forget_lun(&mut self, lun: LunNumber) {
        self.0.retain(|pending| pending.lun != lun);
    }

    /// The Session of `tsih` has ended, which ends its I_T_L Nexuses
    /// (SAM-3 5.5 lets the error go with them).
    pub fn forget_session(&mut self, tsih: u16) {
        self.0.retain(|pending| pending.tsih != tsih);
    }

    fn find(&self, tsih: u16, lun: LunNumber) -> Option<usize> {
        self.0
            .iter()
            .position(|pending| pending.tsih == tsih && pending.lun == lun)
    }
}

#[cfg(test)]
mod tests;
