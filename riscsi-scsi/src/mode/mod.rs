//! Mode parameters of a data LUN. Every value is fixed (ADR-0066).

use crate::sense::SenseData;

/// Read-Write Error Recovery: every field zero, as riscsi retries nothing and
/// reports no recovered error (SBC-4 6.5.10).
const PAGE_READ_WRITE_ERROR_RECOVERY: u8 = 0x01;
const PAGE_CACHING: u8 = 0x08;
const PAGE_CONTROL: u8 = 0x0A;
const PAGE_ALL: u8 = 0x3F;
const SUBPAGE_ALL: u8 = 0xFF;

/// Caching mode page byte 2: writes may complete in a volatile cache.
const WCE: u8 = 0x04;
/// DEVICE-SPECIFIC PARAMETER: the FUA bit is supported.
const DPOFUA: u8 = 0x10;
/// DEVICE-SPECIFIC PARAMETER: the medium is write protected (SBC-4 6.5.1).
const WP: u8 = 0x80;

const SHORT_BLOCK_DESCRIPTOR_LEN: usize = 8;
const LONG_BLOCK_DESCRIPTOR_LEN: usize = 16;

/// Which CDB size carries the mode parameter list, which sets its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeForm {
    Six,
    Ten,
}

/// The PC field of MODE SENSE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageControl {
    Current,
    Changeable,
    Default,
    Saved,
}

impl PageControl {
    /// Decode the two-bit PC field.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Current,
            1 => Self::Changeable,
            2 => Self::Default,
            _ => Self::Saved,
        }
    }
}

/// The fields of one MODE SENSE (6) or (10) CDB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModeSenseAsk {
    pub form: ModeForm,
    pub disable_block_descriptors: bool,
    /// LLBAA: a block descriptor may use the long LBA format.
    pub long_lba: bool,
    pub page_control: PageControl,
    pub page_code: u8,
    pub subpage_code: u8,
    pub allocation_length: u16,
}

/// The medium a block descriptor describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModeDisk {
    pub block_size: u32,
    pub blocks: u64,
    /// The medium is write protected, which the WP bit reports.
    pub write_protected: bool,
}

/// Build the mode parameter list of a data LUN. An unbound LUN has no medium,
/// so `disk` is `None` and the list has no block descriptor.
pub fn build_mode_sense(ask: &ModeSenseAsk, disk: Option<ModeDisk>) -> Result<Vec<u8>, SenseData> {
    if ask.page_control == PageControl::Saved {
        return Err(SenseData::saving_parameters_not_supported());
    }
    let mut pages = Vec::new();
    for code in selected_pages(ask)? {
        pages.extend(page_for(*code, ask.page_control));
    }
    let descriptor = match disk {
        Some(disk) if !ask.disable_block_descriptors => block_descriptor(disk, ask.long_lba),
        _ => Vec::new(),
    };
    let device_specific = if disk.is_some_and(|disk| disk.write_protected) {
        DPOFUA | WP
    } else {
        DPOFUA
    };
    Ok(parameter_list(
        ask.form,
        device_specific,
        &descriptor,
        &pages,
    ))
}

fn selected_pages(ask: &ModeSenseAsk) -> Result<&'static [u8], SenseData> {
    match (ask.page_code, ask.subpage_code) {
        (PAGE_ALL, 0x00 | SUBPAGE_ALL) => {
            Ok(&[PAGE_READ_WRITE_ERROR_RECOVERY, PAGE_CACHING, PAGE_CONTROL])
        }
        (PAGE_READ_WRITE_ERROR_RECOVERY, 0x00 | SUBPAGE_ALL) => {
            Ok(&[PAGE_READ_WRITE_ERROR_RECOVERY])
        }
        (PAGE_CACHING, 0x00 | SUBPAGE_ALL) => Ok(&[PAGE_CACHING]),
        (PAGE_CONTROL, 0x00 | SUBPAGE_ALL) => Ok(&[PAGE_CONTROL]),
        (0x00, 0x00) if ask.page_control == PageControl::Current => Ok(&[]),
        _ => Err(SenseData::invalid_field_in_cdb()),
    }
}

/// One page's bytes. Current and default values are the same, and no value is
/// changeable, so that mask is zero.
fn page_for(code: u8, control: PageControl) -> Vec<u8> {
    let (length, byte2) = match code {
        PAGE_CACHING => (0x12, WCE),
        _ => (0x0A, 0),
    };
    let mut page = vec![0u8; 2 + usize::from(length)];
    page[0] = code;
    page[1] = length;
    if control != PageControl::Changeable {
        page[2] = byte2;
    }
    page
}

fn block_descriptor(disk: ModeDisk, long_lba: bool) -> Vec<u8> {
    let length = disk.block_size.to_be_bytes();
    if long_lba {
        let mut descriptor = vec![0u8; LONG_BLOCK_DESCRIPTOR_LEN];
        descriptor[..8].copy_from_slice(&disk.blocks.to_be_bytes());
        descriptor[12..16].copy_from_slice(&length);
        descriptor
    } else {
        let blocks = u32::try_from(disk.blocks).unwrap_or(u32::MAX);
        let mut descriptor = vec![0u8; SHORT_BLOCK_DESCRIPTOR_LEN];
        descriptor[..4].copy_from_slice(&blocks.to_be_bytes());
        descriptor[5..8].copy_from_slice(&length[1..]);
        descriptor
    }
}

fn parameter_list(form: ModeForm, device_specific: u8, descriptor: &[u8], pages: &[u8]) -> Vec<u8> {
    let body = descriptor.len() + pages.len();
    let mut list = match form {
        ModeForm::Six => {
            let mode_data_length = u8::try_from(3 + body).unwrap_or(u8::MAX);
            let descriptor_length = u8::try_from(descriptor.len()).unwrap_or(u8::MAX);
            vec![mode_data_length, 0, device_specific, descriptor_length]
        }
        ModeForm::Ten => {
            let mode_data_length = u16::try_from(6 + body).unwrap_or(u16::MAX).to_be_bytes();
            let descriptor_length = u16::try_from(descriptor.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes();
            let long_lba = u8::from(descriptor.len() == LONG_BLOCK_DESCRIPTOR_LEN);
            vec![
                mode_data_length[0],
                mode_data_length[1],
                0,
                device_specific,
                long_lba,
                0,
                descriptor_length[0],
                descriptor_length[1],
            ]
        }
    };
    list.extend_from_slice(descriptor);
    list.extend_from_slice(pages);
    list
}

/// Check a MODE SELECT parameter list against the fixed values.
///
/// Repeating the current values is legal and changes nothing. Any other value
/// is not changeable. The block count in a descriptor is ignored, because this
/// target cannot change capacity (SBC-4 6.5.2).
pub fn check_mode_select(list: &[u8], form: ModeForm, disk: ModeDisk) -> Result<(), SenseData> {
    let Header {
        length,
        descriptor_length,
        long_lba,
    } = parse_header(list, form)?;
    let Some(rest) = list.get(length..) else {
        return Err(SenseData::parameter_list_length_error());
    };
    let Some((descriptor, pages)) = rest.split_at_checked(descriptor_length) else {
        return Err(SenseData::parameter_list_length_error());
    };
    check_descriptor(descriptor, long_lba, disk)?;
    check_pages(pages)
}

struct Header {
    length: usize,
    descriptor_length: usize,
    long_lba: bool,
}

/// The MODE DATA LENGTH field is reserved in MODE SELECT, and so are the WP and
/// DPOFUA bits this target reports, so none of them is compared.
fn parse_header(list: &[u8], form: ModeForm) -> Result<Header, SenseData> {
    let (length, medium_type, descriptor_length, long_lba) = match form {
        ModeForm::Six => {
            let Some(header) = list.get(..4) else {
                return Err(SenseData::parameter_list_length_error());
            };
            (4, header[1], usize::from(header[3]), false)
        }
        ModeForm::Ten => {
            let Some(header) = list.get(..8) else {
                return Err(SenseData::parameter_list_length_error());
            };
            if header[4] & !0x01 != 0 || header[5] != 0 {
                return Err(SenseData::invalid_field_in_parameter_list());
            }
            let descriptor_length = u16::from_be_bytes([header[6], header[7]]);
            (
                8,
                header[2],
                usize::from(descriptor_length),
                header[4] & 0x01 != 0,
            )
        }
    };
    if medium_type != 0 {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    Ok(Header {
        length,
        descriptor_length,
        long_lba,
    })
}

fn check_descriptor(descriptor: &[u8], long_lba: bool, disk: ModeDisk) -> Result<(), SenseData> {
    let length = disk.block_size.to_be_bytes();
    let same = match (descriptor.len(), long_lba) {
        (0, _) => true,
        (SHORT_BLOCK_DESCRIPTOR_LEN, false) => {
            descriptor[4] == 0 && descriptor[5..8] == length[1..]
        }
        (LONG_BLOCK_DESCRIPTOR_LEN, true) => {
            descriptor[8..12] == [0; 4] && descriptor[12..16] == length
        }
        _ => false,
    };
    if same {
        Ok(())
    } else {
        Err(SenseData::invalid_field_in_parameter_list())
    }
}

/// The PS bit is reserved in MODE SELECT, so it is masked.
fn check_pages(mut pages: &[u8]) -> Result<(), SenseData> {
    while !pages.is_empty() {
        let Some(header) = pages.get(..2) else {
            return Err(SenseData::parameter_list_length_error());
        };
        let Some((page, rest)) = pages.split_at_checked(2 + usize::from(header[1])) else {
            return Err(SenseData::parameter_list_length_error());
        };
        let code = page[0] & 0x7F;
        if ![PAGE_READ_WRITE_ERROR_RECOVERY, PAGE_CACHING, PAGE_CONTROL].contains(&code) {
            return Err(SenseData::invalid_field_in_parameter_list());
        }
        if page_for(code, PageControl::Current)[1..] != page[1..] {
            return Err(SenseData::invalid_field_in_parameter_list());
        }
        pages = rest;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
