//! The copy manager's parameter data: EXTENDED COPY parameter lists and the
//! RECEIVE COPY RESULTS data of COPY STATUS, OPERATING PARAMETERS and FAILED
//! SEGMENT DETAILS (SPC-3 6.3, 6.17).
//!
//! The copy manager takes identification target descriptors and block to
//! block segment descriptors only, and no inline data.

use crate::sense::SenseData;

/// Most target descriptors one parameter list may hold: a source and a
/// destination.
pub const MAX_TARGET_DESCRIPTORS: usize = 2;

/// Most segment descriptors one parameter list may hold.
pub const MAX_SEGMENT_DESCRIPTORS: usize = 16;

/// Most bytes of target and segment descriptors one parameter list may hold:
/// the most of each.
pub const MAX_DESCRIPTOR_LIST_LENGTH: usize =
    MAX_TARGET_DESCRIPTORS * TARGET_DESCRIPTOR_LEN + MAX_SEGMENT_DESCRIPTORS * BLOCK_SEGMENT_LEN;

/// Most EXTENDED COPY commands one copy manager processes at once.
pub const MAX_CONCURRENT_COPIES: u8 = 16;

/// Bytes of the parameter list header (SPC-3 table 51).
pub const PARAMETER_LIST_HEADER_LEN: usize = 16;

/// Bytes of every target descriptor (SPC-3 6.3.6.1).
pub const TARGET_DESCRIPTOR_LEN: usize = 32;

/// Bytes of a block device to block device segment descriptor (SPC-3 table 66).
pub const BLOCK_SEGMENT_LEN: usize = 28;

/// Descriptor type code of a block device to block device segment descriptor.
pub const BLOCK_TO_BLOCK: u8 = 0x02;

/// Descriptor type code of an identification descriptor target descriptor.
pub const IDENTIFICATION_TARGET: u8 = 0xE4;

/// Longest designator an identification target descriptor holds (SPC-3
/// 6.3.6.2).
pub const MAX_COPY_DESIGNATOR_LEN: usize = 20;

/// Byte of a segment descriptor where its source LBA starts.
pub const SEGMENT_SOURCE_LBA_OFFSET: u16 = 12;

/// Byte of a segment descriptor where its destination LBA starts.
pub const SEGMENT_DESTINATION_LBA_OFFSET: u16 = 20;

/// Byte of a target descriptor where its DISK BLOCK LENGTH starts.
pub const TARGET_DISK_BLOCK_LENGTH_OFFSET: u16 = 29;

/// Parameter list header byte 1: the NRCR bit.
const NRCR: u8 = 0x10;
/// Parameter list header byte 1: STR, NRCR and PRIORITY. The others are
/// reserved.
const HEADER_FLAGS: u8 = 0x20 | NRCR | 0x07;
/// Target descriptor byte 1: the NUL bit.
const NUL: u8 = 0x20;
/// Segment descriptor byte 1: DC and CAT. The others are reserved.
const SEGMENT_FLAGS: u8 = 0x03;
/// DESCRIPTOR LENGTH of a block device to block device segment descriptor.
const BLOCK_SEGMENT_DESCRIPTOR_LENGTH: u16 = (BLOCK_SEGMENT_LEN - 4) as u16;

/// One EXTENDED COPY parameter list, checked as far as it can be before any
/// segment is processed (SPC-3 6.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyList {
    /// LIST IDENTIFIER: names the copy to RECEIVE COPY RESULTS.
    pub list_id: u8,
    /// NRCR: the copy manager may discard data held for RECEIVE DATA.
    pub nrcr: bool,
    pub targets: Vec<CopyTarget>,
    pub segments: Vec<BlockSegment>,
}

/// One identification target descriptor (SPC-3 6.3.6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyTarget {
    /// NUL: the descriptor names no device, and no command may go to it.
    pub null: bool,
    /// PERIPHERAL DEVICE TYPE the application client expects.
    pub peripheral: u8,
    /// The designator to look for, unused when [`Self::null`].
    pub designator: CopyDesignator,
    /// DISK BLOCK LENGTH of the device type specific parameters, which have
    /// this format for every block device type.
    pub disk_block_length: u32,
}

/// The fields of a Device Identification VPD page descriptor that an
/// identification target descriptor matches (SPC-3 7.6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyDesignator {
    pub code_set: u8,
    pub association: u8,
    pub designator_type: u8,
    pub value: Vec<u8>,
}

/// One block device to block device segment descriptor (SPC-3 6.3.7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSegment {
    /// Index of the source in the target descriptor list.
    pub source: u16,
    /// Index of the destination in the target descriptor list.
    pub destination: u16,
    /// BLOCK DEVICE NUMBER OF BLOCKS.
    pub blocks: u16,
    pub source_lba: u64,
    pub destination_lba: u64,
}

/// Check an EXTENDED COPY parameter list of at least one byte.
///
/// Every error found here comes before any segment is processed, so its
/// sense key is ILLEGAL REQUEST (SPC-3 6.3.2). A target descriptor index
/// that names no descriptor, a NUL descriptor, and an LBA out of range are
/// left to segment processing, which ends with COPY ABORTED (SPC-3 6.3.3).
pub fn parse_copy_parameter_list(data: &[u8]) -> Result<CopyList, SenseData> {
    let Some(header) = data.first_chunk::<PARAMETER_LIST_HEADER_LEN>() else {
        return Err(SenseData::parameter_list_length_error());
    };
    if header[1] & !HEADER_FLAGS != 0 || header[4..8].iter().any(|byte| *byte != 0) {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    let target_list_len = usize::from(u16::from_be_bytes(
        header[2..4].try_into().expect("target list length"),
    ));
    let segment_list_len = u32::from_be_bytes(header[8..12].try_into().expect("segment list"));
    let inline_len = u32::from_be_bytes(header[12..16].try_into().expect("inline data length"));
    let segment_list_len = usize::try_from(segment_list_len).unwrap_or(usize::MAX);
    if target_list_len.saturating_add(segment_list_len) > MAX_DESCRIPTOR_LIST_LENGTH {
        return Err(SenseData::parameter_list_length_error());
    }
    // MAXIMUM INLINE DATA LENGTH is zero: no segment descriptor type the
    // copy manager supports uses inline data.
    if inline_len != 0 {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    let descriptors = &data[PARAMETER_LIST_HEADER_LEN..];
    if target_list_len + segment_list_len > descriptors.len()
        || !target_list_len.is_multiple_of(TARGET_DESCRIPTOR_LEN)
    {
        return Err(SenseData::parameter_list_length_error());
    }
    let (target_list, rest) = descriptors.split_at(target_list_len);
    let segment_list = &rest[..segment_list_len];
    let (target_descriptors, _) = target_list.as_chunks::<TARGET_DESCRIPTOR_LEN>();
    if target_descriptors.len() > MAX_TARGET_DESCRIPTORS {
        return Err(SenseData::too_many_target_descriptors());
    }
    let segment_descriptors = split_segments(segment_list)?;
    if segment_descriptors.len() > MAX_SEGMENT_DESCRIPTORS {
        return Err(SenseData::too_many_segment_descriptors());
    }
    let targets = target_descriptors
        .iter()
        .map(parse_target)
        .collect::<Result<_, _>>()?;
    let segments = segment_descriptors
        .into_iter()
        .map(parse_segment)
        .collect::<Result<_, _>>()?;
    Ok(CopyList {
        list_id: header[0],
        nrcr: header[1] & NRCR != 0,
        targets,
        segments,
    })
}

/// The segment descriptors of a list, each as long as its DESCRIPTOR LENGTH
/// says. A list that ends inside a descriptor is cut short.
fn split_segments(mut list: &[u8]) -> Result<Vec<&[u8]>, SenseData> {
    let mut descriptors = Vec::new();
    while !list.is_empty() {
        let Some(head) = list.first_chunk::<4>() else {
            return Err(SenseData::parameter_list_length_error());
        };
        let len = 4 + usize::from(u16::from_be_bytes(head[2..4].try_into().expect("length")));
        if len > list.len() {
            return Err(SenseData::parameter_list_length_error());
        }
        let (descriptor, rest) = list.split_at(len);
        descriptors.push(descriptor);
        list = rest;
    }
    Ok(descriptors)
}

/// An identification target descriptor. LU ID TYPE `00b` is the only one
/// supported, so any other is refused, as SPC-3 6.3.6.1 requires.
fn parse_target(descriptor: &[u8; TARGET_DESCRIPTOR_LEN]) -> Result<CopyTarget, SenseData> {
    if descriptor[0] != IDENTIFICATION_TARGET {
        return Err(SenseData::unsupported_target_descriptor_type_code());
    }
    if descriptor[1] >> 6 != 0 {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    let null = descriptor[1] & NUL != 0;
    let disk_block_length = u32::from_be_bytes([0, descriptor[29], descriptor[30], descriptor[31]]);
    let peripheral = descriptor[1] & 0x1F;
    if null {
        return Ok(CopyTarget {
            null,
            peripheral,
            designator: CopyDesignator {
                code_set: 0,
                association: 0,
                designator_type: 0,
                value: Vec::new(),
            },
            disk_block_length,
        });
    }
    let len = usize::from(descriptor[7]);
    if len > MAX_COPY_DESIGNATOR_LEN {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    Ok(CopyTarget {
        null,
        peripheral,
        designator: CopyDesignator {
            code_set: descriptor[4] & 0x0F,
            association: (descriptor[5] >> 4) & 0x03,
            designator_type: descriptor[5] & 0x0F,
            value: descriptor[8..8 + len].to_vec(),
        },
        disk_block_length,
    })
}

/// A block device to block device segment descriptor. DC and CAT are not
/// kept: they change nothing when source and destination blocks have one
/// length.
fn parse_segment(descriptor: &[u8]) -> Result<BlockSegment, SenseData> {
    if descriptor[0] != BLOCK_TO_BLOCK {
        return Err(SenseData::unsupported_segment_descriptor_type_code());
    }
    let length = u16::from_be_bytes(descriptor[2..4].try_into().expect("descriptor length"));
    if length != BLOCK_SEGMENT_DESCRIPTOR_LENGTH {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    if descriptor[1] & !SEGMENT_FLAGS != 0 || descriptor[8..10].iter().any(|byte| *byte != 0) {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    let be_u16 = |range: std::ops::Range<usize>| {
        u16::from_be_bytes(descriptor[range].try_into().expect("two bytes"))
    };
    let be_u64 = |range: std::ops::Range<usize>| {
        u64::from_be_bytes(descriptor[range].try_into().expect("eight bytes"))
    };
    Ok(BlockSegment {
        source: be_u16(4..6),
        destination: be_u16(6..8),
        blocks: be_u16(10..12),
        source_lba: be_u64(12..20),
        destination_lba: be_u64(20..28),
    })
}

/// RECEIVE COPY RESULTS OPERATING PARAMETERS data (SPC-3 table 140).
///
/// MAXIMUM SEGMENT LENGTH is zero, no limit: a copy moves a segment in pieces
/// no larger than one medium buffer. No inline, held or stream data is
/// supported, so those limits and their granularities are zero.
#[must_use]
pub fn operating_parameters() -> Vec<u8> {
    const IMPLEMENTED: [u8; 2] = [BLOCK_TO_BLOCK, IDENTIFICATION_TARGET];
    let mut data = vec![0u8; 44 + IMPLEMENTED.len()];
    let available = u32::try_from(data.len() - 4).expect("operating parameters fit");
    data[0..4].copy_from_slice(&available.to_be_bytes());
    data[8..10].copy_from_slice(&(MAX_TARGET_DESCRIPTORS as u16).to_be_bytes());
    data[10..12].copy_from_slice(&(MAX_SEGMENT_DESCRIPTORS as u16).to_be_bytes());
    data[12..16].copy_from_slice(&(MAX_DESCRIPTOR_LIST_LENGTH as u32).to_be_bytes());
    data[36] = MAX_CONCURRENT_COPIES;
    data[43] = IMPLEMENTED.len() as u8;
    data[44..].copy_from_slice(&IMPLEMENTED);
    data
}

/// The COPY MANAGER STATUS of a copy (SPC-3 table 137).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyManagerStatus {
    InProgress = 0x00,
    Completed = 0x01,
    CompletedWithErrors = 0x02,
}

/// How far a copy has come, as COPY STATUS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyProgress {
    pub status: CopyManagerStatus,
    /// Segments processed, the one being processed included.
    pub segments_processed: u16,
    /// Bytes written to destinations.
    pub bytes_written: u64,
}

/// The COPY STATUS parameter data of `progress` (SPC-3 table 136). No held
/// data is discarded, since none is held. TRANSFER COUNT is in the smallest
/// unit of table 138 that holds it, rounded down.
#[must_use]
pub fn copy_status(progress: CopyProgress) -> Vec<u8> {
    let mut units = 0u8;
    let mut count = progress.bytes_written;
    while count > u64::from(u32::MAX) {
        count >>= 10;
        units += 1;
    }
    let mut data = vec![0u8; 12];
    data[0..4].copy_from_slice(&8u32.to_be_bytes());
    data[4] = progress.status as u8;
    data[5..7].copy_from_slice(&progress.segments_processed.to_be_bytes());
    data[7] = units;
    data[8..12].copy_from_slice(&(count as u32).to_be_bytes());
    data
}

/// The FAILED SEGMENT DETAILS parameter data of a copy that ended with
/// `status` and `sense` (SPC-3 table 141), or of one with no failed segment,
/// which has none past AVAILABLE DATA.
#[must_use]
pub fn failed_segment_details(failed: Option<(u8, &[u8])>) -> Vec<u8> {
    let Some((status, sense)) = failed else {
        return vec![0u8; 4];
    };
    let mut data = vec![0u8; 60];
    let available = u32::try_from(data.len() - 4 + sense.len()).unwrap_or(u32::MAX);
    data[0..4].copy_from_slice(&available.to_be_bytes());
    data[56] = status;
    let sense_len = u16::try_from(sense.len()).unwrap_or(u16::MAX);
    data[58..60].copy_from_slice(&sense_len.to_be_bytes());
    data.extend_from_slice(sense);
    data
}

#[cfg(test)]
mod tests;
