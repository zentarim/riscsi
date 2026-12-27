//! Global SCSI configuration (ADR-0017).

use crate::inquiry::InquiryIdentityDefaults;

/// Default SCSI peripheral device type for administrative LUN 0 (storage array
/// controller) per ADR-0017.
pub const DEFAULT_LUN0_PERIPHERAL_TYPE: u8 = 0x0C;

/// Global daemon SCSI settings applied to every Target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScsiGlobalConfig {
    /// Peripheral device type presented by every Target's LUN 0 (ADR-0017).
    pub lun0_peripheral_type: u8,
    /// INQUIRY identity defaults.
    pub inquiry: InquiryIdentityDefaults,
}

impl Default for ScsiGlobalConfig {
    fn default() -> Self {
        Self {
            lun0_peripheral_type: DEFAULT_LUN0_PERIPHERAL_TYPE,
            inquiry: InquiryIdentityDefaults::default(),
        }
    }
}

#[cfg(test)]
mod tests;
