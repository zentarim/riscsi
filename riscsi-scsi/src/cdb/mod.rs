//! CDB parse for the Full Feature Phase commands this target executes.

use crate::lba_status::ReportType;
use crate::mode::{ModeForm, ModeSenseAsk, PageControl};
use crate::opcodes::Reporting;
use crate::persistent_reserve::ReservationType;
use crate::sense::SenseData;

/// Most UNMAP block descriptors one parameter list can carry.
///
/// `8 + 4095 × 16 = 65528`, which fits in the 16-bit PARAMETER LIST LENGTH.
pub const MAX_UNMAP_BLOCK_DESCRIPTOR_COUNT: u32 = 4095;

/// MODE SENSE byte 1: return no block descriptors.
const DBD: u8 = 0x08;
/// MODE SENSE (10) byte 1: a block descriptor may use the long LBA format.
const LLBAA: u8 = 0x10;

/// MODE SELECT byte 1: the list is structured as mode pages. SP, which would
/// save them, is not supported, so this is the only accepted value.
const PF: u8 = 0x10;

/// SERVICE ACTION IN (16) service action of READ CAPACITY (16).
const SERVICE_ACTION_READ_CAPACITY16: u8 = 0x10;
/// SERVICE ACTION IN (16) service action of GET LBA STATUS (16).
const SERVICE_ACTION_GET_LBA_STATUS: u8 = 0x12;
/// MAINTENANCE IN service action of REPORT SUPPORTED OPERATION CODES.
const SERVICE_ACTION_REPORT_SUPPORTED_OPERATION_CODES: u8 = 0x0C;

/// One non-zero UNMAP block descriptor, in list order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnmapRange {
    pub lba: u64,
    pub blocks: u32,
}

/// Direction the CDB transfers, matching the SCSI Command R and W bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataDirection {
    /// No data (TEST UNIT READY).
    None,
    /// Data-In (INQUIRY, READ CAPACITY, READ).
    In,
    /// Data-Out (WRITE).
    Out,
}

/// BYTCHK of VERIFY: what the Data-Out Buffer holds (SBC-4 table 122).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteCheck {
    /// `00b`: nothing. The blocks are only read.
    None,
    /// `01b`: every logical block of the range, compared byte for byte.
    Range,
    /// `11b`: one logical block, compared with each block of the range.
    OneBlock,
}

/// A PERSISTENT RESERVE OUT service action riscsi runs (SPC-3 table 113),
/// with the fields of byte 2 it uses (SPC-3 table 116).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProutAction {
    /// `00h` REGISTER, or `06h` REGISTER AND IGNORE EXISTING KEY when
    /// `ignore_existing`. Both ignore SCOPE and TYPE.
    Register { ignore_existing: bool },
    /// `01h`: create the persistent reservation of this type.
    Reserve(ReservationType),
    /// `02h`: release the persistent reservation of this type.
    Release(ReservationType),
    /// `03h` CLEAR: end every Registration and the persistent
    /// reservation. It ignores SCOPE and TYPE.
    Clear,
    /// `04h` PREEMPT: end the Registrations of a key, and take the
    /// persistent reservation of `kind` when the key is the holder's.
    /// `kind` is None for a SCOPE other than LU_SCOPE or a TYPE that names
    /// none of the six, which matters only if it takes the reservation
    /// (SPC-3 5.6.10.4.4). `05h` PREEMPT AND ABORT, with `abort`, also
    /// aborts the tasks of the preempted ports (SPC-3 5.6.10.5).
    Preempt {
        kind: Option<ReservationType>,
        abort: bool,
    },
}

/// The SERVICE ACTION of a PERSISTENT RESERVE IN (SPC-3 table 102).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrinServiceAction {
    /// `00h`: every Reservation key.
    ReadKeys,
    /// `01h`: the persistent reservation, if any.
    ReadReservation,
    /// `02h`: which persistent reservation features are supported.
    ReportCapabilities,
    /// `03h`: every Registration with its Initiator port.
    ReadFullStatus,
}

/// A parsed CDB for a Full Feature Phase command this target executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cdb {
    TestUnitReady,
    RequestSense {
        allocation_length: u8,
    },
    Inquiry {
        evpd: bool,
        page_code: u8,
        allocation_length: u16,
    },
    ModeSense(ModeSenseAsk),
    /// MODE SELECT (6/10). `PF=0` and `SP=1` are rejected at parse time.
    ModeSelect {
        form: ModeForm,
        parameter_list_length: u16,
    },
    /// READ (6). `blocks` is the expanded count: a CDB transfer length of zero is 256.
    Read6 {
        lba: u32,
        blocks: u16,
    },
    /// WRITE (6). `blocks` is the expanded count: a CDB transfer length of zero is 256.
    Write6 {
        lba: u32,
        blocks: u16,
    },
    Read10 {
        lba: u32,
        blocks: u16,
        fua: bool,
    },
    Write10 {
        lba: u32,
        blocks: u16,
        fua: bool,
    },
    /// READ (12). `blocks` is the CDB transfer length; zero reads nothing.
    Read12 {
        lba: u32,
        blocks: u32,
        fua: bool,
    },
    /// WRITE (12). `blocks` is the CDB transfer length; zero writes nothing.
    Write12 {
        lba: u32,
        blocks: u32,
        fua: bool,
    },
    /// READ (16). `blocks` is the CDB transfer length; zero reads nothing.
    Read16 {
        lba: u64,
        blocks: u32,
        fua: bool,
    },
    /// WRITE (16). `blocks` is the CDB transfer length; zero writes nothing.
    Write16 {
        lba: u64,
        blocks: u32,
        fua: bool,
    },
    ReadCapacity10,
    ReadCapacity16 {
        allocation_length: u32,
    },
    /// GET LBA STATUS (16). A reserved REPORT TYPE is rejected at parse
    /// time.
    GetLbaStatus {
        lba: u64,
        allocation_length: u32,
        report_type: ReportType,
    },
    /// REPORT LUNS. `well_known_only` is SELECT REPORT `01h`.
    ReportLuns {
        well_known_only: bool,
        allocation_length: u32,
    },
    /// SYNCHRONIZE CACHE (10/16). `blocks` of zero runs to the last LBA.
    /// `immed` is IMMED: GOOD before the flush (ADR-0116).
    SynchronizeCache {
        lba: u64,
        blocks: u32,
        immed: bool,
    },
    /// START STOP UNIT with POWER CONDITION zero, the only supported value.
    /// `LOEJ=1` with `START=0` asks to eject and with `START=1` to load. A
    /// fixed medium refuses the eject when the command is planned.
    StartStopUnit {
        immed: bool,
        no_flush: bool,
        loej: bool,
        start: bool,
    },
    /// FORMAT UNIT. `parameter_list` is FMTDATA and `long_list` is LONGLIST.
    /// Protection, a defect list format and fast format are rejected at parse
    /// time.
    FormatUnit {
        parameter_list: bool,
        long_list: bool,
    },
    /// WRITE AND VERIFY (10/12/16). `byte_check` is BYTCHK `01b`.
    WriteAndVerify {
        lba: u64,
        blocks: u32,
        byte_check: bool,
    },
    /// VERIFY (10/12/16). VRPROTECT is rejected at parse time.
    Verify {
        lba: u64,
        blocks: u32,
        byte_check: ByteCheck,
    },
    /// COMPARE AND WRITE. WRPROTECT is rejected at parse time.
    CompareAndWrite {
        lba: u64,
        blocks: u8,
        fua: bool,
    },
    /// ORWRITE (16). ORPROTECT is rejected at parse time.
    OrWrite {
        lba: u64,
        blocks: u32,
        fua: bool,
    },
    /// WRITE SAME (10/16). `no_data_out` is NDOB. `ANCHOR=1`, WRPROTECT and the
    /// obsolete PBDATA and LBDATA are rejected at parse time.
    WriteSame {
        lba: u64,
        blocks: u32,
        unmap: bool,
        no_data_out: bool,
    },
    /// PRE-FETCH (10/16). `blocks` of zero runs to the last LBA. IMMED changes
    /// nothing, because no medium read follows.
    PreFetch {
        lba: u64,
        blocks: u32,
    },
    /// PREVENT ALLOW MEDIUM REMOVAL. The obsolete PREVENT values are rejected
    /// at parse time.
    PreventAllowMediumRemoval {
        prevent: bool,
    },
    /// UNMAP. `ANCHOR=1` is rejected at parse time.
    Unmap {
        parameter_list_length: u16,
    },
    /// EXTENDED COPY, the SPC-3 command of operation code 83h with no
    /// service action.
    ExtendedCopy {
        parameter_list_length: u32,
    },
    /// RECEIVE COPY RESULTS. Which service actions are supported is decided
    /// when it is planned.
    ReceiveCopyResults {
        service_action: u8,
        list_id: u8,
        allocation_length: u32,
    },
    /// PERSISTENT RESERVE IN with one of the four service actions SPC-3
    /// defines.
    PersistentReserveIn {
        service_action: PrinServiceAction,
        allocation_length: u16,
    },
    /// PERSISTENT RESERVE OUT with one of the service actions parsed.
    PersistentReserveOut {
        action: ProutAction,
        parameter_list_length: u32,
    },
    /// REPORT SUPPORTED OPERATION CODES, the one MAINTENANCE IN service
    /// action riscsi runs. `timeouts` is RCTD (SPC-4 6.35).
    ReportSupportedOperationCodes {
        reporting: Reporting,
        timeouts: bool,
        allocation_length: u32,
    },
}

/// Why a CDB was not one of the executed commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdbError {
    /// Opcode is not one of the executed commands.
    UnknownOpcode(u8),
    /// Opcode is known and a field in the CDB is rejected.
    InvalidField,
}

impl Cdb {
    /// BHS read/write bits this CDB requires.
    #[must_use]
    pub const fn direction(self) -> DataDirection {
        match self {
            Self::TestUnitReady
            | Self::SynchronizeCache { .. }
            | Self::PreFetch { .. }
            | Self::StartStopUnit { .. }
            | Self::PreventAllowMediumRemoval { .. }
            | Self::Verify {
                byte_check: ByteCheck::None,
                ..
            }
            | Self::WriteSame {
                no_data_out: true, ..
            }
            | Self::FormatUnit {
                parameter_list: false,
                ..
            } => DataDirection::None,
            Self::RequestSense { .. }
            | Self::Inquiry { .. }
            | Self::ModeSense(_)
            | Self::Read6 { .. }
            | Self::Read10 { .. }
            | Self::Read12 { .. }
            | Self::Read16 { .. }
            | Self::ReadCapacity10
            | Self::ReadCapacity16 { .. }
            | Self::GetLbaStatus { .. }
            | Self::ReportLuns { .. }
            | Self::ReceiveCopyResults { .. }
            | Self::PersistentReserveIn { .. }
            | Self::ReportSupportedOperationCodes { .. } => DataDirection::In,
            Self::Write6 { .. }
            | Self::Write10 { .. }
            | Self::Write12 { .. }
            | Self::Write16 { .. }
            | Self::WriteAndVerify { .. }
            | Self::Verify { .. }
            | Self::CompareAndWrite { .. }
            | Self::OrWrite { .. }
            | Self::WriteSame {
                no_data_out: false, ..
            }
            | Self::FormatUnit {
                parameter_list: true,
                ..
            }
            | Self::Unmap { .. }
            | Self::ExtendedCopy { .. }
            | Self::PersistentReserveOut { .. }
            | Self::ModeSelect { .. } => DataDirection::Out,
        }
    }

    /// A logical block access command: one a logical unit must be ready for.
    #[must_use]
    pub const fn accesses_medium(self) -> bool {
        matches!(
            self,
            Self::Read6 { .. }
                | Self::Read10 { .. }
                | Self::Read12 { .. }
                | Self::Read16 { .. }
                | Self::Write6 { .. }
                | Self::Write10 { .. }
                | Self::Write12 { .. }
                | Self::Write16 { .. }
                | Self::WriteAndVerify { .. }
                | Self::Verify { .. }
                | Self::CompareAndWrite { .. }
                | Self::OrWrite { .. }
                | Self::WriteSame { .. }
                | Self::FormatUnit { .. }
                | Self::SynchronizeCache { .. }
                | Self::PreFetch { .. }
                | Self::Unmap { .. }
                | Self::GetLbaStatus { .. }
                | Self::ExtendedCopy { .. }
        )
    }
}

/// CONTROL byte: set to one, an ACA would be established on CHECK CONDITION.
const NACA: u8 = 0x04;
/// CONTROL byte: set to one, the command is linked to the next one.
const LINK: u8 = 0x01;

/// Parse the 16-byte CDB carried in a SCSI Command BHS.
///
/// riscsi supports neither ACA nor linked commands, so a CDB that sets NACA
/// or LINK in its CONTROL byte is INVALID FIELD IN CDB (SAM-3 5.2, ADR-0107).
/// The other CONTROL bits are ignored.
pub fn parse_cdb(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let parsed = parse_operation(cdb)?;
    if control_byte(cdb).is_some_and(|control| control & (NACA | LINK) != 0) {
        return Err(CdbError::InvalidField);
    }
    Ok(parsed)
}

/// The CONTROL byte, the last byte of a CDB whose length the GROUP CODE
/// sets (SPC-3 4.3.4, table 11). None for the groups of no supported
/// command: reserved, variable length and vendor specific.
fn control_byte(cdb: &[u8; 16]) -> Option<u8> {
    let len = match cdb[0] >> 5 {
        0 => 6,
        1 | 2 => 10,
        4 => 16,
        5 => 12,
        _ => return None,
    };
    Some(cdb[len - 1])
}

fn parse_operation(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    match cdb[0] {
        0x00 => parse_test_unit_ready(cdb),
        0x03 => parse_request_sense(cdb),
        0x04 => parse_format_unit(cdb),
        0x08 => parse_read_write6(cdb, false),
        0x0A => parse_read_write6(cdb, true),
        0x12 => parse_inquiry(cdb),
        0x15 => parse_mode_select6(cdb),
        0x1B => parse_start_stop_unit(cdb),
        0x1E => parse_prevent_allow(cdb),
        0x1A => parse_mode_sense6(cdb),
        0x25 => parse_read_capacity10(cdb),
        0x34 => parse_pre_fetch10(cdb),
        0x35 => parse_synchronize_cache10(cdb),
        0x55 => parse_mode_select10(cdb),
        0x5E => parse_persistent_reserve_in(cdb),
        0x5F => parse_persistent_reserve_out(cdb),
        0x5A => parse_mode_sense10(cdb),
        0x90 => parse_pre_fetch16(cdb),
        0x91 => parse_synchronize_cache16(cdb),
        0x28 => parse_read_write(cdb, true),
        0x2A => parse_read_write(cdb, false),
        0xA8 => parse_read_write12(cdb, true),
        0xAA => parse_read_write12(cdb, false),
        0x88 => parse_read_write16(cdb, true),
        0x8A => parse_read_write16(cdb, false),
        0x2E => parse_write_and_verify10(cdb),
        0xAE => parse_write_and_verify12(cdb),
        0x8E => parse_write_and_verify16(cdb),
        0x2F => parse_verify10(cdb),
        0xAF => parse_verify12(cdb),
        0x8F => parse_verify16(cdb),
        0x89 => parse_compare_and_write(cdb),
        0x8B => parse_orwrite16(cdb),
        0x41 => parse_write_same10(cdb),
        0x93 => parse_write_same16(cdb),
        0x42 => parse_unmap(cdb),
        0x83 => parse_extended_copy(cdb),
        0x84 => parse_receive_copy_results(cdb),
        0x9E => parse_service_action_in(cdb),
        0xA0 => parse_report_luns(cdb),
        0xA3 => parse_maintenance_in(cdb),
        opcode => Err(CdbError::UnknownOpcode(opcode)),
    }
}

/// EXTENDED COPY: bytes 1 to 9 and 14 are reserved (SPC-3 table 50).
fn parse_extended_copy(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1..10].iter().any(|byte| *byte != 0) || cdb[14] != 0 {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::ExtendedCopy {
        parameter_list_length: u32::from_be_bytes(
            cdb[10..14].try_into().expect("parameter list length"),
        ),
    })
}

/// RECEIVE COPY RESULTS: the top three bits of byte 1, bytes 3 to 9 and
/// byte 14 are reserved (SPC-3 table 134).
fn parse_receive_copy_results(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] & 0xE0 != 0 || cdb[3..10].iter().any(|byte| *byte != 0) || cdb[14] != 0 {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::ReceiveCopyResults {
        service_action: cdb[1] & 0x1F,
        list_id: cdb[2],
        allocation_length: u32::from_be_bytes(cdb[10..14].try_into().expect("allocation length")),
    })
}

/// PERSISTENT RESERVE IN: the top three bits of byte 1 and bytes 2 to 6
/// are reserved (SPC-3 table 101), and service actions 04h to 1Fh are
/// reserved (SPC-3 table 102).
fn parse_persistent_reserve_in(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] & 0xE0 != 0 || cdb[2..7].iter().any(|byte| *byte != 0) {
        return Err(CdbError::InvalidField);
    }
    let service_action = match cdb[1] & 0x1F {
        0x00 => PrinServiceAction::ReadKeys,
        0x01 => PrinServiceAction::ReadReservation,
        0x02 => PrinServiceAction::ReportCapabilities,
        0x03 => PrinServiceAction::ReadFullStatus,
        _ => return Err(CdbError::InvalidField),
    };
    Ok(Cdb::PersistentReserveIn {
        service_action,
        allocation_length: u16::from_be_bytes(cdb[7..9].try_into().expect("allocation length")),
    })
}

/// PERSISTENT RESERVE OUT: the top three bits of byte 1 and bytes 3 and 4
/// are reserved (SPC-3 table 112). REGISTER, REGISTER AND IGNORE EXISTING
/// KEY and CLEAR ignore SCOPE and TYPE in byte 2. RESERVE and RELEASE take
/// LU_SCOPE only, the one scope SPC-3 5.6.1 allows, and one of the six
/// types; any other SCOPE or TYPE is INVALID FIELD IN CDB. PREEMPT keeps
/// whether they name one, and is refused for it only once it takes the
/// reservation.
fn parse_persistent_reserve_out(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    const REGISTER: u8 = 0x00;
    const RESERVE: u8 = 0x01;
    const RELEASE: u8 = 0x02;
    const CLEAR: u8 = 0x03;
    const PREEMPT: u8 = 0x04;
    const PREEMPT_AND_ABORT: u8 = 0x05;
    const REGISTER_AND_IGNORE_EXISTING_KEY: u8 = 0x06;
    const LU_SCOPE: u8 = 0x0;
    if cdb[1] & 0xE0 != 0 || cdb[3..5].iter().any(|byte| *byte != 0) {
        return Err(CdbError::InvalidField);
    }
    let reservation = || {
        if cdb[2] >> 4 != LU_SCOPE {
            return Err(CdbError::InvalidField);
        }
        ReservationType::from_code(cdb[2] & 0x0F).ok_or(CdbError::InvalidField)
    };
    let action = match cdb[1] & 0x1F {
        REGISTER => ProutAction::Register {
            ignore_existing: false,
        },
        REGISTER_AND_IGNORE_EXISTING_KEY => ProutAction::Register {
            ignore_existing: true,
        },
        RESERVE => ProutAction::Reserve(reservation()?),
        RELEASE => ProutAction::Release(reservation()?),
        CLEAR => ProutAction::Clear,
        PREEMPT => ProutAction::Preempt {
            kind: reservation().ok(),
            abort: false,
        },
        PREEMPT_AND_ABORT => ProutAction::Preempt {
            kind: reservation().ok(),
            abort: true,
        },
        _ => return Err(CdbError::InvalidField),
    };
    Ok(Cdb::PersistentReserveOut {
        action,
        parameter_list_length: u32::from_be_bytes(
            cdb[5..9].try_into().expect("parameter list length"),
        ),
    })
}

fn parse_test_unit_ready(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1..6].iter().any(|byte| *byte != 0) {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::TestUnitReady)
}

/// `DESC=1` asks for descriptor format sense data, which this target does not
/// return, so it is one of the rejected fields.
fn parse_request_sense(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1..4].iter().any(|byte| *byte != 0) {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::RequestSense {
        allocation_length: cdb[4],
    })
}

fn parse_inquiry(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] & !0x01 != 0 {
        return Err(CdbError::InvalidField);
    }
    let evpd = cdb[1] & 0x01 != 0;
    let page_code = cdb[2];
    if !evpd && page_code != 0 {
        return Err(CdbError::InvalidField);
    }
    let allocation_length = u16::from_be_bytes(
        cdb[3..5]
            .try_into()
            .expect("allocation length is two bytes"),
    );
    Ok(Cdb::Inquiry {
        evpd,
        page_code,
        allocation_length,
    })
}

fn parse_mode_sense6(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] & !DBD != 0 {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::ModeSense(ModeSenseAsk {
        form: ModeForm::Six,
        disable_block_descriptors: cdb[1] & DBD != 0,
        long_lba: false,
        page_control: PageControl::from_bits(cdb[2] >> 6),
        page_code: cdb[2] & 0x3F,
        subpage_code: cdb[3],
        allocation_length: u16::from(cdb[4]),
    }))
}

fn parse_mode_sense10(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] & !(DBD | LLBAA) != 0 || cdb[4..7].iter().any(|byte| *byte != 0) {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::ModeSense(ModeSenseAsk {
        form: ModeForm::Ten,
        disable_block_descriptors: cdb[1] & DBD != 0,
        long_lba: cdb[1] & LLBAA != 0,
        page_control: PageControl::from_bits(cdb[2] >> 6),
        page_code: cdb[2] & 0x3F,
        subpage_code: cdb[3],
        allocation_length: u16::from_be_bytes(
            cdb[7..9]
                .try_into()
                .expect("allocation length is two bytes"),
        ),
    }))
}

fn parse_mode_select6(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] != PF || cdb[2..4].iter().any(|byte| *byte != 0) {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::ModeSelect {
        form: ModeForm::Six,
        parameter_list_length: u16::from(cdb[4]),
    })
}

fn parse_mode_select10(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] != PF || cdb[2..7].iter().any(|byte| *byte != 0) {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::ModeSelect {
        form: ModeForm::Ten,
        parameter_list_length: u16::from_be_bytes(
            cdb[7..9]
                .try_into()
                .expect("parameter list length is two bytes"),
        ),
    })
}

fn parse_read_write6(cdb: &[u8; 16], write: bool) -> Result<Cdb, CdbError> {
    if cdb[1] & 0xE0 != 0 {
        return Err(CdbError::InvalidField);
    }
    let lba_low = u16::from_be_bytes(cdb[2..4].try_into().expect("lba is two bytes"));
    let lba = u32::from(cdb[1] & 0x1F) << 16 | u32::from(lba_low);
    let blocks = match cdb[4] {
        0 => 256,
        length => u16::from(length),
    };
    if write {
        Ok(Cdb::Write6 { lba, blocks })
    } else {
        Ok(Cdb::Read6 { lba, blocks })
    }
}

/// POWER CONDITION is optional and not supported, so a non-zero value or
/// modifier is rejected, along with every reserved bit.
fn parse_start_stop_unit(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    const IMMED: u8 = 0x01;
    const NO_FLUSH: u8 = 0x04;
    const LOEJ: u8 = 0x02;
    const START: u8 = 0x01;
    if cdb[1] & !IMMED != 0 || cdb[2] != 0 || cdb[3] != 0 {
        return Err(CdbError::InvalidField);
    }
    if cdb[4] & !(NO_FLUSH | LOEJ | START) != 0 {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::StartStopUnit {
        immed: cdb[1] & IMMED != 0,
        no_flush: cdb[4] & NO_FLUSH != 0,
        loej: cdb[4] & LOEJ != 0,
        start: cdb[4] & START != 0,
    })
}

fn parse_prevent_allow(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1..4].iter().any(|byte| *byte != 0) {
        return Err(CdbError::InvalidField);
    }
    match cdb[4] {
        0 => Ok(Cdb::PreventAllowMediumRemoval { prevent: false }),
        1 => Ok(Cdb::PreventAllowMediumRemoval { prevent: true }),
        _ => Err(CdbError::InvalidField),
    }
}

/// Byte 2 is vendor specific and ignored. CMPLST needs no check: there is no
/// defect list to keep or replace.
fn parse_format_unit(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    const FMTPINFO: u8 = 0xC0;
    const LONGLIST: u8 = 0x20;
    const FMTDATA: u8 = 0x10;
    const DEFECT_LIST_FORMAT: u8 = 0x07;
    if cdb[1] & (FMTPINFO | DEFECT_LIST_FORMAT) != 0 || cdb[3] != 0 || cdb[4] != 0 {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::FormatUnit {
        parameter_list: cdb[1] & FMTDATA != 0,
        long_list: cdb[1] & LONGLIST != 0,
    })
}

fn parse_read_capacity10(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] != 0 || cdb[6] != 0 || cdb[7] != 0 || cdb[8] & !0x01 != 0 {
        return Err(CdbError::InvalidField);
    }
    let pmi = cdb[8] & 0x01 != 0;
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    if pmi || lba != 0 {
        return Err(CdbError::InvalidField);
    }
    Ok(Cdb::ReadCapacity10)
}

/// SERVICE ACTION IN (16). READ CAPACITY (16) and GET LBA STATUS (16) are
/// the service actions here, so any other one is not a command this target
/// executes.
fn parse_service_action_in(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let allocation_length = u32::from_be_bytes(
        cdb[10..14]
            .try_into()
            .expect("allocation length is four bytes"),
    );
    match cdb[1] & 0x1F {
        SERVICE_ACTION_READ_CAPACITY16 => {
            if cdb[1] & 0xE0 != 0 || cdb[2..10].iter().any(|byte| *byte != 0) || cdb[14] != 0 {
                return Err(CdbError::InvalidField);
            }
            Ok(Cdb::ReadCapacity16 { allocation_length })
        }
        SERVICE_ACTION_GET_LBA_STATUS => {
            let report_type = ReportType::from_code(cdb[14]).ok_or(CdbError::InvalidField)?;
            if cdb[1] & 0xE0 != 0 {
                return Err(CdbError::InvalidField);
            }
            let lba = u64::from_be_bytes(cdb[2..10].try_into().expect("LBA is eight bytes"));
            Ok(Cdb::GetLbaStatus {
                lba,
                allocation_length,
                report_type,
            })
        }
        _ => Err(CdbError::UnknownOpcode(cdb[0])),
    }
}

/// MAINTENANCE IN. Its other service actions are INVALID FIELD IN CDB, as
/// SPC-4 has a command answer a service action it does not support.
#[cold]
#[inline(never)]
fn parse_maintenance_in(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] & 0x1F != SERVICE_ACTION_REPORT_SUPPORTED_OPERATION_CODES {
        return Err(CdbError::InvalidField);
    }
    parse_report_supported_operation_codes(cdb)
}

/// REPORT SUPPORTED OPERATION CODES (SPC-4 table 294): the top three bits of
/// byte 1, bits 6 to 3 of byte 2 and byte 10 are reserved, and so are
/// REPORTING OPTIONS `100b` to `111b`.
fn parse_report_supported_operation_codes(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    const RCTD: u8 = 0x80;
    const REPORTING_OPTIONS: u8 = 0x07;
    if cdb[1] & 0xE0 != 0 || cdb[2] & !(RCTD | REPORTING_OPTIONS) != 0 || cdb[10] != 0 {
        return Err(CdbError::InvalidField);
    }
    let opcode = cdb[3];
    let service_action = u16::from_be_bytes(cdb[4..6].try_into().expect("service action"));
    let reporting = match cdb[2] & REPORTING_OPTIONS {
        0b000 => Reporting::All,
        0b001 => Reporting::OperationCode(opcode),
        0b010 => Reporting::ServiceAction {
            opcode,
            service_action,
        },
        0b011 => Reporting::OperationCodeAndServiceAction {
            opcode,
            service_action,
        },
        _ => return Err(CdbError::InvalidField),
    };
    Ok(Cdb::ReportSupportedOperationCodes {
        reporting,
        timeouts: cdb[2] & RCTD != 0,
        allocation_length: u32::from_be_bytes(cdb[6..10].try_into().expect("allocation length")),
    })
}

fn parse_report_luns(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] != 0 || cdb[3..6].iter().any(|byte| *byte != 0) || cdb[10] != 0 {
        return Err(CdbError::InvalidField);
    }
    let well_known_only = match cdb[2] {
        0x00 | 0x02 => false,
        0x01 => true,
        _ => return Err(CdbError::InvalidField),
    };
    let allocation_length = u32::from_be_bytes(
        cdb[6..10]
            .try_into()
            .expect("allocation length is four bytes"),
    );
    Ok(Cdb::ReportLuns {
        well_known_only,
        allocation_length,
    })
}

fn parse_read_write(cdb: &[u8; 16], read: bool) -> Result<Cdb, CdbError> {
    let protect = cdb[1] & 0xE0;
    if protect != 0 {
        return Err(CdbError::InvalidField);
    }
    let fua = cdb[1] & 0x08 != 0;
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    let blocks = u16::from_be_bytes(cdb[7..9].try_into().expect("transfer length is two bytes"));
    if read {
        Ok(Cdb::Read10 { lba, blocks, fua })
    } else {
        Ok(Cdb::Write10 { lba, blocks, fua })
    }
}

fn parse_read_write12(cdb: &[u8; 16], read: bool) -> Result<Cdb, CdbError> {
    let protect = cdb[1] & 0xE0;
    if protect != 0 {
        return Err(CdbError::InvalidField);
    }
    let fua = cdb[1] & 0x08 != 0;
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    let blocks = u32::from_be_bytes(
        cdb[6..10]
            .try_into()
            .expect("transfer length is four bytes"),
    );
    if read {
        Ok(Cdb::Read12 { lba, blocks, fua })
    } else {
        Ok(Cdb::Write12 { lba, blocks, fua })
    }
}

fn parse_read_write16(cdb: &[u8; 16], read: bool) -> Result<Cdb, CdbError> {
    let protect = cdb[1] & 0xE0;
    if protect != 0 {
        return Err(CdbError::InvalidField);
    }
    let fua = cdb[1] & 0x08 != 0;
    let lba = u64::from_be_bytes(cdb[2..10].try_into().expect("LBA is eight bytes"));
    let blocks = u32::from_be_bytes(
        cdb[10..14]
            .try_into()
            .expect("transfer length is four bytes"),
    );
    if read {
        Ok(Cdb::Read16 { lba, blocks, fua })
    } else {
        Ok(Cdb::Write16 { lba, blocks, fua })
    }
}

/// Byte 1 of WRITE AND VERIFY, returning BYTCHK as a bool. DPO is ignored.
/// WRPROTECT, the reserved bit, and BYTCHK `10b` and `11b` are rejected: both
/// of those values are reserved for this command (SBC-4 5.42).
fn write_and_verify_byte_check(flags: u8) -> Result<bool, CdbError> {
    const WRPROTECT_AND_RESERVED: u8 = 0xE8;
    if flags & WRPROTECT_AND_RESERVED != 0 {
        return Err(CdbError::InvalidField);
    }
    match (flags >> 1) & 0x03 {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(CdbError::InvalidField),
    }
}

fn parse_write_and_verify10(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let byte_check = write_and_verify_byte_check(cdb[1])?;
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    let blocks = u16::from_be_bytes(cdb[7..9].try_into().expect("transfer length is two bytes"));
    Ok(Cdb::WriteAndVerify {
        lba: u64::from(lba),
        blocks: u32::from(blocks),
        byte_check,
    })
}

fn parse_write_and_verify12(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let byte_check = write_and_verify_byte_check(cdb[1])?;
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    let blocks = u32::from_be_bytes(
        cdb[6..10]
            .try_into()
            .expect("transfer length is four bytes"),
    );
    Ok(Cdb::WriteAndVerify {
        lba: u64::from(lba),
        blocks,
        byte_check,
    })
}

fn parse_write_and_verify16(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let byte_check = write_and_verify_byte_check(cdb[1])?;
    let lba = u64::from_be_bytes(cdb[2..10].try_into().expect("LBA is eight bytes"));
    let blocks = u32::from_be_bytes(
        cdb[10..14]
            .try_into()
            .expect("transfer length is four bytes"),
    );
    Ok(Cdb::WriteAndVerify {
        lba,
        blocks,
        byte_check,
    })
}

/// Byte 1 of VERIFY. DPO and the obsolete bit 0 are ignored. VRPROTECT, the
/// reserved bit and the reserved BYTCHK `10b` are rejected (SBC-4 5.34).
fn verify_byte_check(flags: u8) -> Result<ByteCheck, CdbError> {
    const VRPROTECT_AND_RESERVED: u8 = 0xE8;
    if flags & VRPROTECT_AND_RESERVED != 0 {
        return Err(CdbError::InvalidField);
    }
    match (flags >> 1) & 0x03 {
        0 => Ok(ByteCheck::None),
        1 => Ok(ByteCheck::Range),
        3 => Ok(ByteCheck::OneBlock),
        _ => Err(CdbError::InvalidField),
    }
}

fn parse_verify10(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let byte_check = verify_byte_check(cdb[1])?;
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    let blocks = u16::from_be_bytes(
        cdb[7..9]
            .try_into()
            .expect("verification length is two bytes"),
    );
    Ok(Cdb::Verify {
        lba: u64::from(lba),
        blocks: u32::from(blocks),
        byte_check,
    })
}

fn parse_verify12(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let byte_check = verify_byte_check(cdb[1])?;
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    let blocks = u32::from_be_bytes(
        cdb[6..10]
            .try_into()
            .expect("verification length is four bytes"),
    );
    Ok(Cdb::Verify {
        lba: u64::from(lba),
        blocks,
        byte_check,
    })
}

fn parse_verify16(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let byte_check = verify_byte_check(cdb[1])?;
    let lba = u64::from_be_bytes(cdb[2..10].try_into().expect("LBA is eight bytes"));
    let blocks = u32::from_be_bytes(
        cdb[10..14]
            .try_into()
            .expect("verification length is four bytes"),
    );
    Ok(Cdb::Verify {
        lba,
        blocks,
        byte_check,
    })
}

/// Byte 1 of COMPARE AND WRITE and ORWRITE, returning FUA as a bool. There is
/// no protection information, so WRPROTECT and ORPROTECT must be zero. DPO is
/// ignored.
fn sequence_fua(flags: u8) -> Result<bool, CdbError> {
    const PROTECT: u8 = 0xE0;
    const FUA: u8 = 0x08;
    if flags & PROTECT != 0 {
        return Err(CdbError::InvalidField);
    }
    Ok(flags & FUA != 0)
}

fn parse_compare_and_write(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let fua = sequence_fua(cdb[1])?;
    let lba = u64::from_be_bytes(cdb[2..10].try_into().expect("LBA is eight bytes"));
    Ok(Cdb::CompareAndWrite {
        lba,
        blocks: cdb[13],
        fua,
    })
}

fn parse_orwrite16(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let fua = sequence_fua(cdb[1])?;
    let lba = u64::from_be_bytes(cdb[2..10].try_into().expect("LBA is eight bytes"));
    let blocks = u32::from_be_bytes(
        cdb[10..14]
            .try_into()
            .expect("transfer length is four bytes"),
    );
    Ok(Cdb::OrWrite { lba, blocks, fua })
}

/// Byte 1 of WRITE SAME, returning UNMAP as a bool. Anchored LBAs are not
/// supported. PBDATA and LBDATA are obsolete and would change the data, so
/// they are rejected, and bit 0 is left to the caller.
fn write_same_unmap(flags: u8) -> Result<bool, CdbError> {
    const WRPROTECT_ANCHOR_PBDATA_LBDATA: u8 = 0xF6;
    const UNMAP: u8 = 0x08;
    if flags & WRPROTECT_ANCHOR_PBDATA_LBDATA != 0 {
        return Err(CdbError::InvalidField);
    }
    Ok(flags & UNMAP != 0)
}

/// Bit 0 of byte 1 is obsolete and ignored, and GROUP NUMBER is ignored.
fn parse_write_same10(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let unmap = write_same_unmap(cdb[1])?;
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    let blocks = u16::from_be_bytes(cdb[7..9].try_into().expect("block count is two bytes"));
    Ok(Cdb::WriteSame {
        lba: u64::from(lba),
        blocks: u32::from(blocks),
        unmap,
        no_data_out: false,
    })
}

/// GROUP NUMBER is ignored.
fn parse_write_same16(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    const NDOB: u8 = 0x01;
    let unmap = write_same_unmap(cdb[1])?;
    let lba = u64::from_be_bytes(cdb[2..10].try_into().expect("LBA is eight bytes"));
    let blocks = u32::from_be_bytes(cdb[10..14].try_into().expect("block count is four bytes"));
    Ok(Cdb::WriteSame {
        lba,
        blocks,
        unmap,
        no_data_out: cdb[1] & NDOB != 0,
    })
}

fn parse_synchronize_cache10(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let immed = synchronize_cache_immed(cdb[1])?;
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    let blocks = u16::from_be_bytes(cdb[7..9].try_into().expect("block count is two bytes"));
    Ok(Cdb::SynchronizeCache {
        lba: u64::from(lba),
        blocks: u32::from(blocks),
        immed,
    })
}

fn parse_synchronize_cache16(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    let immed = synchronize_cache_immed(cdb[1])?;
    let lba = u64::from_be_bytes(cdb[2..10].try_into().expect("LBA is eight bytes"));
    let blocks = u32::from_be_bytes(cdb[10..14].try_into().expect("block count is four bytes"));
    Ok(Cdb::SynchronizeCache { lba, blocks, immed })
}

/// The IMMED bit. The obsolete bits 0 and 2 are ignored.
fn synchronize_cache_immed(flags: u8) -> Result<bool, CdbError> {
    const IMMED: u8 = 0x02;
    const RESERVED: u8 = 0xF8;
    if flags & RESERVED != 0 {
        return Err(CdbError::InvalidField);
    }
    Ok(flags & IMMED != 0)
}

/// Bit 0 is obsolete and ignored, and GROUP NUMBER is ignored.
fn parse_pre_fetch10(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    const RESERVED: u8 = 0xFC;
    if cdb[1] & RESERVED != 0 {
        return Err(CdbError::InvalidField);
    }
    let lba = u32::from_be_bytes(cdb[2..6].try_into().expect("LBA is four bytes"));
    let blocks = u16::from_be_bytes(cdb[7..9].try_into().expect("length is two bytes"));
    Ok(Cdb::PreFetch {
        lba: u64::from(lba),
        blocks: u32::from(blocks),
    })
}

/// GROUP NUMBER is ignored.
fn parse_pre_fetch16(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    const IMMED: u8 = 0x02;
    if cdb[1] & !IMMED != 0 {
        return Err(CdbError::InvalidField);
    }
    let lba = u64::from_be_bytes(cdb[2..10].try_into().expect("LBA is eight bytes"));
    let blocks = u32::from_be_bytes(cdb[10..14].try_into().expect("length is four bytes"));
    Ok(Cdb::PreFetch { lba, blocks })
}

fn parse_unmap(cdb: &[u8; 16]) -> Result<Cdb, CdbError> {
    if cdb[1] & !0x01 != 0 || cdb[2..6].iter().any(|byte| *byte != 0) || cdb[6] & 0xC0 != 0 {
        return Err(CdbError::InvalidField);
    }
    if cdb[1] & 0x01 != 0 {
        return Err(CdbError::InvalidField);
    }
    let parameter_list_length = u16::from_be_bytes(
        cdb[7..9]
            .try_into()
            .expect("parameter list length is two bytes"),
    );
    Ok(Cdb::Unmap {
        parameter_list_length,
    })
}

/// Bytes in the FORMAT UNIT parameter list header.
#[must_use]
pub const fn format_header_len(long_list: bool) -> usize {
    if long_list { 8 } else { 4 }
}

/// What a FORMAT UNIT parameter list header asks for, once checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatHeader {
    /// `IMMED=1`: GOOD goes out once the header is checked, and the format
    /// runs on after it (SBC-4 5.4.2.2).
    pub immed: bool,
}

/// Check a FORMAT UNIT parameter list header. A format runs only with the
/// defaults, so any other function it asks for is INVALID FIELD IN PARAMETER
/// LIST (SBC-4 5.4.2.2).
pub fn check_format_header(header: &[u8], long_list: bool) -> Result<FormatHeader, SenseData> {
    const FOV: u8 = 0x80;
    const FORMAT_OPTIONS: u8 = 0x70;
    const IP: u8 = 0x08;
    const IMMED: u8 = 0x02;
    if header.len() < format_header_len(long_list) {
        return Err(SenseData::parameter_list_length_error());
    }
    let invalid = SenseData::invalid_field_in_parameter_list;
    let flags = header[1];
    if header[0] != 0 || flags & IP != 0 {
        return Err(invalid());
    }
    if flags & FOV == 0 && flags & FORMAT_OPTIONS != 0 {
        return Err(invalid());
    }
    let defects = if long_list {
        header[2..8].iter().any(|byte| *byte != 0)
    } else {
        header[2..4].iter().any(|byte| *byte != 0)
    };
    if defects {
        return Err(invalid());
    }
    Ok(FormatHeader {
        immed: flags & IMMED != 0,
    })
}

/// The whole LU split for a format, so that its progress can be reported.
///
/// Every range but the last is a multiple of `granularity` blocks, and the
/// last ends at the capacity: a deallocation leaves a part of a cluster alone.
#[must_use]
pub fn format_ranges(capacity_blocks: u64, granularity: u64) -> Vec<UnmapRange> {
    const STEPS: u64 = 256;
    let granularity = granularity.max(1);
    let wanted = capacity_blocks.div_ceil(STEPS).div_ceil(granularity) * granularity;
    let largest = u64::from(u32::MAX) / granularity * granularity;
    let step = wanted.clamp(granularity, largest.max(granularity));
    let mut ranges = Vec::with_capacity(capacity_blocks.div_ceil(step) as usize);
    let mut lba = 0;
    while lba < capacity_blocks {
        let blocks = step.min(capacity_blocks - lba);
        ranges.push(UnmapRange {
            lba,
            blocks: blocks as u32,
        });
        lba += blocks;
    }
    ranges
}

/// Parse an UNMAP parameter list into the ranges to punch, in order.
///
/// A zero-block descriptor is skipped once its LBA is checked against the
/// capacity (SBC-4 5.33.2). The whole list is checked before any range is
/// returned, so the caller punches only after `Ok`.
pub fn parse_unmap_parameter_list(
    data: &[u8],
    capacity_blocks: u64,
) -> Result<Vec<UnmapRange>, SenseData> {
    if data.len() < 8 {
        return Err(SenseData::parameter_list_length_error());
    }
    if data[4..8].iter().any(|byte| *byte != 0) {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    let unmap_data_length = u16::from_be_bytes(data[0..2].try_into().expect("unmap data length"));
    let descriptor_data_length =
        u16::from_be_bytes(data[2..4].try_into().expect("descriptor data length"));
    let from_data_length = usize::from(unmap_data_length).saturating_sub(6);
    let usable = from_data_length
        .min(usize::from(descriptor_data_length))
        .min(data.len().saturating_sub(8));
    let usable = usable - usable % 16;
    let count = usable / 16;
    if count > usize::try_from(MAX_UNMAP_BLOCK_DESCRIPTOR_COUNT).unwrap_or(usize::MAX) {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    let mut total_blocks: u64 = 0;
    let mut ranges = Vec::new();
    for index in 0..count {
        let start = 8 + index * 16;
        let descriptor = &data[start..start + 16];
        if descriptor[12..16].iter().any(|byte| *byte != 0) {
            return Err(SenseData::invalid_field_in_parameter_list());
        }
        let lba = u64::from_be_bytes(
            descriptor[0..8]
                .try_into()
                .expect("unmap lba is eight bytes"),
        );
        let blocks = u32::from_be_bytes(
            descriptor[8..12]
                .try_into()
                .expect("unmap block count is four bytes"),
        );
        let Some(end) = lba.checked_add(u64::from(blocks)) else {
            return Err(SenseData::lba_out_of_range());
        };
        if end > capacity_blocks {
            return Err(SenseData::lba_out_of_range());
        }
        if blocks == 0 {
            continue;
        }
        let next_total = total_blocks.saturating_add(u64::from(blocks));
        if next_total > u64::from(u32::MAX) {
            return Err(SenseData::invalid_field_in_parameter_list());
        }
        total_blocks = next_total;
        ranges.push(UnmapRange { lba, blocks });
    }
    Ok(ranges)
}

#[cfg(test)]
mod tests;
