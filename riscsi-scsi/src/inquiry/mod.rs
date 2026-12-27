//! INQUIRY identity defaults.

/// Default INQUIRY vendor identification (8 ASCII bytes, space-padded).
pub const INQUIRY_VENDOR: &str = "RISCSI";

/// Default INQUIRY product identification for data LUNs (16 ASCII bytes, space-padded).
pub const INQUIRY_PRODUCT_BLOCK: &str = "BLOCK";

/// Default INQUIRY product identification for administrative LUN 0 (16 ASCII bytes, space-padded).
pub const INQUIRY_PRODUCT_ADMIN: &str = "ADMIN";

/// Default INQUIRY product revision level (4 ASCII bytes, space-padded).
pub const INQUIRY_REVISION: &str = "0001";

/// Daemon-level INQUIRY identity defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InquiryIdentityDefaults {
    pub vendor: String,
    pub product_block: String,
    pub product_admin: String,
    pub revision: String,
}

impl Default for InquiryIdentityDefaults {
    fn default() -> Self {
        Self {
            vendor: INQUIRY_VENDOR.to_owned(),
            product_block: INQUIRY_PRODUCT_BLOCK.to_owned(),
            product_admin: INQUIRY_PRODUCT_ADMIN.to_owned(),
            revision: INQUIRY_REVISION.to_owned(),
        }
    }
}

impl InquiryIdentityDefaults {
    /// Product identification string for the given LUN number.
    pub fn product_for_lun(&self, lun: u64) -> &str {
        if lun == 0 {
            &self.product_admin
        } else {
            &self.product_block
        }
    }
}

/// Standard INQUIRY data length (bytes): through the last of the eight
/// VERSION DESCRIPTOR fields (SPC-3 6.4.2, ADR-0111).
pub const STANDARD_INQUIRY_LEN: usize = 74;

/// Byte offset of VERSION DESCRIPTOR 1 in standard INQUIRY data.
const VERSION_DESCRIPTORS_OFFSET: usize = 58;

/// Version descriptor: SAM-3 (no version claimed).
const VERSION_DESCRIPTOR_SAM3: u16 = 0x0060;

/// Version descriptor: iSCSI (no version claimed). A Session's descriptor
/// adds its agreed `iSCSIProtocolLevel` to it (RFC 7144 4.2).
const VERSION_DESCRIPTOR_ISCSI_BASE: u16 = 0x0960;

/// Version descriptor: SPC-3 (no version claimed).
const VERSION_DESCRIPTOR_SPC3: u16 = 0x0300;

/// Version descriptor: SBC-3 (no version claimed).
const VERSION_DESCRIPTOR_SBC3: u16 = 0x04C0;

/// Peripheral qualifier `011b` and device type `1Fh`: LUN not supported.
pub const PERIPHERAL_NOT_SUPPORTED: u8 = 0x7F;

/// Direct-access block device (data LUNs).
pub const PERIPHERAL_DIRECT_ACCESS: u8 = 0x00;

/// RFC 7143 logical-unit SCSI name: `{iscsi_name},L,0x` and 16 hex digits.
#[must_use]
pub fn logical_unit_scsi_name(iscsi_name: &str, lun: u64) -> String {
    format!("{iscsi_name},L,0x{lun:016x}")
}

/// RFC 7143 4.4.2 SCSI target port name: `{iscsi_name},t,0x` and the Target
/// Portal Group Tag in four hex digits, which with the terminating null make
/// the seven bytes the RFC counts.
#[must_use]
pub fn target_port_scsi_name(iscsi_name: &str, tpgt: u16) -> String {
    format!("{iscsi_name},t,0x{tpgt:04x}")
}

/// Length of a data LUN's vendor specific designator (ADR-0112).
pub const LU_DESIGNATOR_LEN: usize = 16;

/// The vendor specific designator of a data LUN, identifier type 0h with
/// association to the logical unit (SPC-3 7.6.3.3, ADR-0112): the 128-bit
/// FNV-1a hash of its [`logical_unit_scsi_name`], big-endian. It is short
/// enough for an EXTENDED COPY identification target descriptor, which holds
/// at most 20 bytes (SPC-3 6.3.6.2), and never changes for a given name.
#[must_use]
pub fn logical_unit_designator(iscsi_name: &str, lun: u64) -> [u8; LU_DESIGNATOR_LEN] {
    const FNV_OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const FNV_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013B;
    logical_unit_scsi_name(iscsi_name, lun)
        .bytes()
        .fold(FNV_OFFSET_BASIS, |hash, byte| {
            (hash ^ u128::from(byte)).wrapping_mul(FNV_PRIME)
        })
        .to_be_bytes()
}

/// What INQUIRY reports for a data LUN alone: RMB in the standard data, and
/// VPD pages `0xB0`, `0xB1` and `0xB2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DataLunVpd {
    /// The medium is removable (RMB, ADR-0100).
    pub removable: bool,
    /// The LUN deallocates LBAs.
    pub thin: bool,
    /// OPTIMAL UNMAP GRANULARITY of a thin LUN, from LBA 0, or 0 for none.
    pub unmap_granularity_blocks: u32,
    pub max_write_same_blocks: u32,
    pub max_compare_and_write_blocks: u8,
    /// MAXIMUM TRANSFER LENGTH: the most logical blocks one READ, WRITE,
    /// VERIFY, WRITE AND VERIFY or ORWRITE may name.
    pub max_transfer_blocks: u32,
    /// MEDIUM ROTATION RATE of the Block Device Characteristics page.
    pub rotation_rate: u16,
}

/// Built INQUIRY data, or a CDB field this page set rejects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InquiryData {
    /// Full page. The caller truncates to the allocation length.
    Page(Vec<u8>),
    /// EVPD page is not one this logical unit offers.
    InvalidField,
}

/// Standard INQUIRY or one supported VPD page.
///
/// `peripheral` is the low 5 bits of the device type. When `not_supported` is
/// set, byte 0 is [`PERIPHERAL_NOT_SUPPORTED`] and the page is still returned.
/// `data_lun` is `Some` only for a data LUN. `iscsi_protocol_level` is the
/// level the asking Session agreed, for its iSCSI version descriptor.
#[allow(clippy::too_many_arguments)]
pub fn build_inquiry(
    peripheral: u8,
    not_supported: bool,
    identity: &InquiryIdentityDefaults,
    lun: u64,
    iscsi_name: &str,
    evpd: bool,
    page_code: u8,
    data_lun: Option<DataLunVpd>,
    iscsi_protocol_level: u8,
    tpgt: u16,
) -> InquiryData {
    let byte0 = if not_supported {
        PERIPHERAL_NOT_SUPPORTED
    } else {
        peripheral & 0x1F
    };
    let product = identity.product_for_lun(lun);
    if !evpd {
        let removable = data_lun.is_some_and(|data_lun| data_lun.removable);
        return InquiryData::Page(standard_inquiry(
            byte0,
            removable,
            data_lun.is_some(),
            &identity.vendor,
            product,
            &identity.revision,
            &version_descriptors(data_lun.is_some(), iscsi_protocol_level),
        ));
    }
    let name = logical_unit_scsi_name(iscsi_name, lun);
    match page_code {
        0x00 => InquiryData::Page(supported_pages(byte0, data_lun.is_some())),
        0x80 => InquiryData::Page(unit_serial(byte0, name.as_bytes())),
        0x83 => match device_identification(
            byte0,
            name.as_bytes(),
            data_lun
                .is_some()
                .then(|| logical_unit_designator(iscsi_name, lun)),
            target_port_scsi_name(iscsi_name, tpgt).as_bytes(),
            tpgt,
        ) {
            Some(page) => InquiryData::Page(page),
            None => InquiryData::InvalidField,
        },
        0xB0 => match data_lun {
            Some(data_lun) => InquiryData::Page(block_limits(byte0, data_lun)),
            None => InquiryData::InvalidField,
        },
        0xB1 => match data_lun {
            Some(data_lun) => {
                InquiryData::Page(block_device_characteristics(byte0, data_lun.rotation_rate))
            }
            None => InquiryData::InvalidField,
        },
        0xB2 => match data_lun {
            Some(data_lun) => InquiryData::Page(logical_block_provisioning(byte0, data_lun.thin)),
            None => InquiryData::InvalidField,
        },
        _ => InquiryData::InvalidField,
    }
}

/// The standards a logical unit claims, in the order SPC-3 6.4.2 recommends:
/// architecture model, transport protocol, SPC, then the device type's command
/// set, which only a data LUN has (ADR-0111). The iSCSI one is the base value
/// plus the Session's agreed `iSCSIProtocolLevel` (RFC 7144 4.2).
fn version_descriptors(data_lun: bool, iscsi_protocol_level: u8) -> Vec<u16> {
    let mut descriptors = vec![
        VERSION_DESCRIPTOR_SAM3,
        VERSION_DESCRIPTOR_ISCSI_BASE + u16::from(iscsi_protocol_level),
        VERSION_DESCRIPTOR_SPC3,
    ];
    if data_lun {
        descriptors.push(VERSION_DESCRIPTOR_SBC3);
    }
    descriptors
}

/// `third_party_copy` is 3PC: a data LUN is a copy manager (SPC-3 6.3).
fn standard_inquiry(
    byte0: u8,
    removable: bool,
    third_party_copy: bool,
    vendor: &str,
    product: &str,
    revision: &str,
    descriptors: &[u16],
) -> Vec<u8> {
    const RMB: u8 = 0x80;
    const THREE_PC: u8 = 0x08;
    let mut page = vec![0u8; STANDARD_INQUIRY_LEN];
    page[0] = byte0;
    if removable {
        page[1] = RMB;
    }
    page[2] = 0x05;
    page[3] = 0x02;
    page[4] = (STANDARD_INQUIRY_LEN - 5) as u8;
    if third_party_copy {
        page[5] = THREE_PC;
    }
    page[7] = 0x02;
    write_padded(&mut page[8..16], vendor);
    write_padded(&mut page[16..32], product);
    write_padded(&mut page[32..36], revision);
    let (slots, _) = page[VERSION_DESCRIPTORS_OFFSET..].as_chunks_mut::<2>();
    for (slot, descriptor) in slots.iter_mut().zip(descriptors) {
        *slot = descriptor.to_be_bytes();
    }
    page
}

fn supported_pages(byte0: u8, data_lun: bool) -> Vec<u8> {
    if data_lun {
        vec![byte0, 0x00, 0x00, 0x06, 0x00, 0x80, 0x83, 0xB0, 0xB1, 0xB2]
    } else {
        vec![byte0, 0x00, 0x00, 0x03, 0x00, 0x80, 0x83]
    }
}

/// `WSNZ=1`: WRITE SAME refuses a zero block count (ADR-0073). OPTIMAL
/// TRANSFER LENGTH and its granularity are not reported, and MAXIMUM PREFETCH
/// LENGTH stays zero: PRE-FETCH moves no data, so nothing limits its length.
/// A thin LUN with an unmap granularity reports it with UGAVALID set and an
/// UNMAP GRANULARITY ALIGNMENT of 0, since its ranges start at LBA 0.
fn block_limits(byte0: u8, data_lun: DataLunVpd) -> Vec<u8> {
    const WSNZ: u8 = 0x01;
    const UGAVALID: u8 = 0x80;
    let mut page = vec![0u8; 64];
    page[0] = byte0;
    page[1] = 0xB0;
    page[3] = 0x3C;
    page[4] = WSNZ;
    page[5] = data_lun.max_compare_and_write_blocks;
    page[8..12].copy_from_slice(&data_lun.max_transfer_blocks.to_be_bytes());
    page[36..44].copy_from_slice(&u64::from(data_lun.max_write_same_blocks).to_be_bytes());
    if data_lun.thin {
        page[20..24].copy_from_slice(&u32::MAX.to_be_bytes());
        page[24..28].copy_from_slice(&crate::MAX_UNMAP_BLOCK_DESCRIPTOR_COUNT.to_be_bytes());
        if data_lun.unmap_granularity_blocks > 0 {
            page[28..32].copy_from_slice(&data_lun.unmap_granularity_blocks.to_be_bytes());
            page[32] = UGAVALID;
        }
    }
    page
}

/// `VBULS=1`: VERIFY with a byte check compares an unmapped LBA as the zeros
/// it reads (SBC-4 6.6.2). MEDIUM ROTATION RATE is the Block Device's
/// (ADR-0133). WABEREQ and WACEREQ are zero, since riscsi runs no SANITIZE
/// (ADR-0122). Product type, form factor and the rest are not reported.
fn block_device_characteristics(byte0: u8, rotation_rate: u16) -> Vec<u8> {
    const VBULS: u8 = 0x01;
    let mut page = vec![0u8; 64];
    page[0] = byte0;
    page[1] = 0xB1;
    page[3] = 0x3C;
    page[4..6].copy_from_slice(&rotation_rate.to_be_bytes());
    page[8] = VBULS;
    page
}

/// Logical Block Provisioning byte 5: UNMAP deallocates.
const LBPU: u8 = 0x80;
/// Logical Block Provisioning byte 5: WRITE SAME (16) deallocates.
const LBPWS: u8 = 0x40;
/// Logical Block Provisioning byte 5: WRITE SAME (10) deallocates.
const LBPWS10: u8 = 0x20;
/// Logical Block Provisioning byte 5: LBPRZ `001b`, a deallocated LBA reads zeros.
const LBPRZ_READS_ZEROS: u8 = 0x04;
/// Logical Block Provisioning byte 6: thin provisioned.
const PROVISIONING_TYPE_THIN: u8 = 0x02;

fn logical_block_provisioning(byte0: u8, thin: bool) -> Vec<u8> {
    let mut page = vec![0u8; 8];
    page[0] = byte0;
    page[1] = 0xB2;
    page[3] = 0x04;
    if thin {
        page[5] = LBPU | LBPWS | LBPWS10 | LBPRZ_READS_ZEROS;
        page[6] = PROVISIONING_TYPE_THIN;
    }
    page
}

fn unit_serial(byte0: u8, serial: &[u8]) -> Vec<u8> {
    let serial = &serial[..serial.len().min(255)];
    let mut page = Vec::with_capacity(4 + serial.len());
    page.extend_from_slice(&[byte0, 0x80, 0x00, serial.len() as u8]);
    page.extend_from_slice(serial);
    page
}

/// The designators of the Device Identification page (SPC-3 7.6.3). With
/// association to the logical unit: its SCSI name string, and on a data LUN
/// its vendor specific designator after it (ADR-0112). With association to
/// the target port the command came through: its relative target port
/// identifier, which is its TPGT, and its SCSI name string. A SCSI name
/// string is null-terminated and null-padded to a multiple of four bytes
/// (SPC-3 7.6.3.11).
fn device_identification(
    byte0: u8,
    name: &[u8],
    designator: Option<[u8; LU_DESIGNATOR_LEN]>,
    port_name: &[u8],
    tpgt: u16,
) -> Option<Vec<u8>> {
    /// Protocol identifier 5h, iSCSI, and code set 1h, binary.
    const ISCSI_BINARY: u8 = (5 << 4) | 0x01;
    /// Protocol identifier 5h, iSCSI, and code set 3h, UTF-8.
    const ISCSI_UTF8: u8 = (5 << 4) | 0x03;
    /// Code set 1h, binary, with no protocol identifier.
    const CODE_SET_BINARY: u8 = 0x01;
    /// PIV: the protocol identifier is valid.
    const PIV: u8 = 0x80;
    /// Association 00b, logical unit.
    const LOGICAL_UNIT: u8 = 0x00;
    /// Association 01b, target port.
    const TARGET_PORT: u8 = 0x10;
    /// Identifier type 0h, vendor specific.
    const VENDOR_SPECIFIC: u8 = 0x00;
    /// Identifier type 4h, relative target port identifier.
    const RELATIVE_TARGET_PORT: u8 = 0x04;
    /// Identifier type 8h, SCSI name string.
    const SCSI_NAME_STRING: u8 = 0x08;
    let mut page = vec![byte0, 0x83, 0, 0];
    push_name_string(
        &mut page,
        ISCSI_UTF8,
        PIV | LOGICAL_UNIT | SCSI_NAME_STRING,
        name,
    )?;
    if let Some(designator) = designator {
        push_designator(
            &mut page,
            CODE_SET_BINARY,
            LOGICAL_UNIT | VENDOR_SPECIFIC,
            &designator,
        );
    }
    let [high, low] = tpgt.to_be_bytes();
    push_designator(
        &mut page,
        ISCSI_BINARY,
        PIV | TARGET_PORT | RELATIVE_TARGET_PORT,
        &[0, 0, high, low],
    );
    push_name_string(
        &mut page,
        ISCSI_UTF8,
        PIV | TARGET_PORT | SCSI_NAME_STRING,
        port_name,
    )?;
    let page_len = u16::try_from(page.len() - 4).ok()?;
    page[2..4].copy_from_slice(&page_len.to_be_bytes());
    Some(page)
}

/// One designation descriptor: its two header bytes, a reserved byte, its
/// length and `value`. Every caller's value is shorter than 256 bytes.
fn push_designator(page: &mut Vec<u8>, byte0: u8, byte1: u8, value: &[u8]) {
    page.extend_from_slice(&[byte0, byte1, 0x00, value.len() as u8]);
    page.extend_from_slice(value);
}

/// A SCSI name string designation descriptor for `name`, with a terminating
/// null and nulls to a multiple of four bytes. None when that is more than
/// the length byte holds.
fn push_name_string(page: &mut Vec<u8>, byte0: u8, byte1: u8, name: &[u8]) -> Option<()> {
    let padded_len = (name.len() + 1).next_multiple_of(4);
    let len = u8::try_from(padded_len).ok()?;
    page.extend_from_slice(&[byte0, byte1, 0x00, len]);
    page.extend_from_slice(name);
    page.resize(page.len() + padded_len - name.len(), 0);
    Some(())
}

fn write_padded(dst: &mut [u8], text: &str) {
    dst.fill(b' ');
    let raw = text.as_bytes();
    let count = raw.len().min(dst.len());
    dst[..count].copy_from_slice(&raw[..count]);
}

#[cfg(test)]
mod tests;
