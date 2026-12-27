//! SCSI LUN number (administrative LUN 0 is ADR-0017).

/// Highest LUN number this target addresses. The one-byte single level LUN
/// format stops here; SAM-3 4.9.3 keeps LUNs of 256 or fewer in this range.
pub const MAX_LUN_NUMBER: u64 = 255;

/// SCSI LUN number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LunNumber(u64);

impl LunNumber {
    /// Administrative LUN 0 (always present, never bindable).
    pub const ADMINISTRATIVE: Self = Self(0);

    /// Construct a LUN number.
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// Raw LUN value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Whether this is the mandatory administrative LUN 0.
    pub const fn is_administrative(self) -> bool {
        self.0 == 0
    }

    /// Whether the iSCSI LUN field can carry this number.
    pub const fn is_addressable(self) -> bool {
        self.0 <= MAX_LUN_NUMBER
    }
}

/// Decode a single-level peripheral LUN from an iSCSI LUN field.
///
/// Byte 0 is 0, the LUN number is byte 1, and the remaining bytes are 0.
/// Any other address format is not a riscsi LUN number.
#[must_use]
pub fn lun_from_iscsi(bytes: &[u8; 8]) -> Option<u64> {
    if bytes[0] != 0 || bytes[2..].iter().any(|byte| *byte != 0) {
        return None;
    }
    Some(u64::from(bytes[1]))
}

/// Encode a LUN number in the format [`lun_from_iscsi`] decodes.
///
/// `None` when the number is not addressable.
#[must_use]
pub fn lun_to_iscsi(number: LunNumber) -> Option<[u8; 8]> {
    if !number.is_addressable() {
        return None;
    }
    let mut bytes = [0u8; 8];
    bytes[1] = number.get() as u8;
    Some(bytes)
}

/// REPORT LUNS parameter data, in ascending LUN order (SPC-4 table 289).
#[must_use]
pub fn report_luns_data(inventory: &[LunNumber]) -> Vec<u8> {
    let mut numbers: Vec<LunNumber> = inventory.to_vec();
    numbers.sort_unstable_by_key(|number| number.get());
    let list: Vec<[u8; 8]> = numbers.into_iter().filter_map(lun_to_iscsi).collect();
    let list_length = u32::try_from(list.len() * 8).unwrap_or(u32::MAX);
    let mut data = Vec::with_capacity(8 + list.len() * 8);
    data.extend_from_slice(&list_length.to_be_bytes());
    data.extend_from_slice(&[0u8; 4]);
    data.extend(list.iter().flatten());
    data
}

#[cfg(test)]
mod tests;
