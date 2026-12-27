//! GET LBA STATUS (16) report types and parameter data (SBC-4 5.5, ADR-0114).

/// Bytes before the first LBA status descriptor.
pub const LBA_STATUS_HEADER_LEN: usize = 8;
/// Bytes of one LBA status descriptor.
pub const LBA_STATUS_DESCRIPTOR_LEN: usize = 16;

/// PROVISIONING STATUS `0h`: mapped, or unknown, for REPORT TYPE `00h`.
const MAPPED_OR_UNKNOWN: u8 = 0x0;
const DEALLOCATED: u8 = 0x1;
/// PROVISIONING STATUS `3h`: mapped, for a non-zero REPORT TYPE.
const MAPPED: u8 = 0x3;
const UNKNOWN: u8 = 0x4;

/// RTP: the REPORT TYPE field was processed.
const RTP: u8 = 0x01;

/// COMPLETION CONDITION values, already shifted into byte 7 (SBC-4 table 51).
const COMPLETION_NONE: u8 = 0b000 << 1;
const COMPLETION_ALLOCATION_LENGTH: u8 = 0b001 << 1;
const COMPLETION_CAPACITY: u8 = 0b011 << 1;

/// The REPORT TYPE field of GET LBA STATUS (16) (SBC-4 table 49).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportType {
    /// `00h`: every LBA.
    All,
    /// `01h`: every LBA, with a non-zero provisioning status.
    NonZero,
    /// `02h`: the mapped LBAs.
    Mapped,
    /// `03h`: the deallocated LBAs.
    Deallocated,
    /// `04h`: the anchored LBAs. riscsi has none (ADR-0061).
    Anchored,
    /// `10h`: the LBAs that may return an unrecovered error. riscsi knows of
    /// none.
    UnrecoveredError,
}

impl ReportType {
    /// The report type of a REPORT TYPE code, or None for a reserved one.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::All),
            0x01 => Some(Self::NonZero),
            0x02 => Some(Self::Mapped),
            0x03 => Some(Self::Deallocated),
            0x04 => Some(Self::Anchored),
            0x10 => Some(Self::UnrecoveredError),
            _ => None,
        }
    }

    /// Whether LBAs in `state` get a descriptor.
    #[must_use]
    pub const fn reports(self, state: LbaProvisioning) -> bool {
        match self {
            Self::All | Self::NonZero => true,
            Self::Mapped => matches!(state, LbaProvisioning::Mapped),
            Self::Deallocated => matches!(state, LbaProvisioning::Deallocated),
            Self::Anchored | Self::UnrecoveredError => false,
        }
    }

    /// The PROVISIONING STATUS of a descriptor of LBAs in `state` (SBC-4
    /// table 53).
    const fn status(self, state: LbaProvisioning) -> u8 {
        match (self, state) {
            (_, LbaProvisioning::Deallocated) => DEALLOCATED,
            (Self::All, _) => MAPPED_OR_UNKNOWN,
            (_, LbaProvisioning::Mapped) => MAPPED,
            (_, LbaProvisioning::Unknown) => UNKNOWN,
        }
    }
}

/// What the LBAs of one extent are, as far as the logical unit knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LbaProvisioning {
    Mapped,
    Deallocated,
    /// The logical unit cannot tell mapped from deallocated.
    Unknown,
}

/// A run of LBAs in one provisioning state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LbaStatusExtent {
    pub lba: u64,
    pub blocks: u64,
    pub state: LbaProvisioning,
}

/// What a look at the logical unit's map found, from the starting LBA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LbaStatusFound<'a> {
    /// The extents of the reported states, in LBA order. An LBA between two
    /// of them is in a state the report type leaves out.
    pub extents: &'a [LbaStatusExtent],
    /// Every LBA below this one was looked at. It is the capacity in blocks
    /// when the look reached the end of the medium.
    pub end_lba: u64,
    pub capacity_blocks: u64,
}

/// The most LBA status descriptors that `allocation_length` holds, and at
/// least one: a device server may return fewer than asked (SBC-4 5.5.1), and
/// the parameter data is then cut to the allocation length.
#[must_use]
pub const fn lba_status_descriptors_for(allocation_length: u32) -> usize {
    let room = (allocation_length as usize).saturating_sub(LBA_STATUS_HEADER_LEN);
    let descriptors = room / LBA_STATUS_DESCRIPTOR_LEN;
    if descriptors == 0 { 1 } else { descriptors }
}

/// GET LBA STATUS parameter data of `report` from what `found` holds, with
/// at most `max_descriptors` descriptors (SBC-4 5.5.2).
///
/// Adjacent extents with one PROVISIONING STATUS make one descriptor, and an
/// extent of more than `u32::MAX` blocks takes several. PARAMETER DATA LENGTH
/// counts the descriptors returned. COMPLETION CONDITION is `011b` when they
/// reach the capacity, `001b` when `max_descriptors` cut them short, and
/// `000b` when the look stopped first.
#[must_use]
pub fn lba_status_data(
    report: ReportType,
    found: LbaStatusFound<'_>,
    max_descriptors: usize,
) -> Vec<u8> {
    let descriptors = merged_descriptors(report, found.extents);
    let reported = descriptors.len().min(max_descriptors);
    let completion = if reported < descriptors.len() {
        COMPLETION_ALLOCATION_LENGTH
    } else if found.end_lba >= found.capacity_blocks {
        COMPLETION_CAPACITY
    } else if reported == max_descriptors {
        COMPLETION_ALLOCATION_LENGTH
    } else {
        COMPLETION_NONE
    };
    let len = LBA_STATUS_HEADER_LEN + reported * LBA_STATUS_DESCRIPTOR_LEN;
    let mut data = Vec::with_capacity(len);
    let parameter_data_length = u32::try_from(len - 4).unwrap_or(u32::MAX);
    data.extend_from_slice(&parameter_data_length.to_be_bytes());
    data.extend_from_slice(&[0, 0, 0, completion | RTP]);
    for &(lba, blocks, status) in &descriptors[..reported] {
        data.extend_from_slice(&lba.to_be_bytes());
        data.extend_from_slice(&blocks.to_be_bytes());
        data.extend_from_slice(&[status, 0, 0, 0]);
    }
    data
}

/// The descriptors of `extents`, as LBA, block count and PROVISIONING
/// STATUS.
fn merged_descriptors(report: ReportType, extents: &[LbaStatusExtent]) -> Vec<(u64, u32, u8)> {
    let mut runs: Vec<(u64, u64, u8)> = Vec::new();
    for extent in extents
        .iter()
        .filter(|extent| extent.blocks > 0 && report.reports(extent.state))
    {
        let status = report.status(extent.state);
        match runs.last_mut() {
            Some((lba, blocks, last)) if *last == status && *lba + *blocks == extent.lba => {
                *blocks += extent.blocks;
            }
            _ => runs.push((extent.lba, extent.blocks, status)),
        }
    }
    let mut descriptors = Vec::with_capacity(runs.len());
    for (mut lba, mut blocks, status) in runs {
        while blocks > 0 {
            let piece = u32::try_from(blocks).unwrap_or(u32::MAX);
            descriptors.push((lba, piece, status));
            lba += u64::from(piece);
            blocks -= u64::from(piece);
        }
    }
    descriptors
}

#[cfg(test)]
mod tests;
