//! The PERSISTENT RESERVE parameter data riscsi reads and returns (SPC-3
//! 6.11, 6.12, ADR-0117).

use crate::sense::SenseData;

/// Bytes of the basic PERSISTENT RESERVE OUT parameter list, the one every
/// service action but REGISTER AND MOVE sends with `SPEC_I_PT=0` (SPC-3
/// 6.12.1).
pub const BASIC_PARAMETER_LIST_LEN: u32 = 24;

/// Bytes of READ KEYS parameter data before its reservation key list.
pub const READ_KEYS_HEADER_LEN: usize = 8;

/// One of the six persistent reservation types (SPC-3 table 107).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationType {
    /// `1h`: only the holder changes the medium.
    WriteExclusive,
    /// `3h`: only the holder reads or changes the medium.
    ExclusiveAccess,
    /// `5h`: only registered I_T nexuses change the medium.
    WriteExclusiveRegistrantsOnly,
    /// `6h`: only registered I_T nexuses read or change the medium.
    ExclusiveAccessRegistrantsOnly,
    /// `7h`: as `5h`, with every registered I_T nexus a holder.
    WriteExclusiveAllRegistrants,
    /// `8h`: as `6h`, with every registered I_T nexus a holder.
    ExclusiveAccessAllRegistrants,
}

impl ReservationType {
    /// The type of a TYPE field, or None for an obsolete or reserved code.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0x1 => Some(Self::WriteExclusive),
            0x3 => Some(Self::ExclusiveAccess),
            0x5 => Some(Self::WriteExclusiveRegistrantsOnly),
            0x6 => Some(Self::ExclusiveAccessRegistrantsOnly),
            0x7 => Some(Self::WriteExclusiveAllRegistrants),
            0x8 => Some(Self::ExclusiveAccessAllRegistrants),
            _ => None,
        }
    }

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::WriteExclusive => 0x1,
            Self::ExclusiveAccess => 0x3,
            Self::WriteExclusiveRegistrantsOnly => 0x5,
            Self::ExclusiveAccessRegistrantsOnly => 0x6,
            Self::WriteExclusiveAllRegistrants => 0x7,
            Self::ExclusiveAccessAllRegistrants => 0x8,
        }
    }

    /// Every registered I_T nexus holds it (SPC-3 5.6.9).
    #[must_use]
    pub const fn is_all_registrants(self) -> bool {
        matches!(
            self,
            Self::WriteExclusiveAllRegistrants | Self::ExclusiveAccessAllRegistrants
        )
    }

    /// A registered I_T nexus that does not hold it runs as a holder does,
    /// as under an All Registrants type.
    #[must_use]
    pub const fn admits_registrants(self) -> bool {
        !matches!(self, Self::WriteExclusive | Self::ExclusiveAccess)
    }

    /// RESERVATIONS RELEASED goes to the registrants when it is released
    /// (SPC-3 5.6.10.2, 5.6.10.3).
    #[must_use]
    pub const fn is_registrants_only(self) -> bool {
        matches!(
            self,
            Self::WriteExclusiveRegistrantsOnly | Self::ExclusiveAccessRegistrantsOnly
        )
    }

    /// What it keeps from an I_T nexus it restricts.
    #[must_use]
    pub const fn excludes(self) -> Excluded {
        match self {
            Self::WriteExclusive
            | Self::WriteExclusiveRegistrantsOnly
            | Self::WriteExclusiveAllRegistrants => Excluded::Writes,
            Self::ExclusiveAccess
            | Self::ExclusiveAccessRegistrantsOnly
            | Self::ExclusiveAccessAllRegistrants => Excluded::ReadsAndWrites,
        }
    }
}

/// What a persistent reservation keeps from an I_T nexus it restricts: the
/// Write Exclusive or the Exclusive Access columns of SPC-3 table 31 and
/// SBC-3 table 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Excluded {
    Writes,
    ReadsAndWrites,
}

/// How a persistent reservation held by another I_T nexus bears on this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restriction {
    /// None for a registered I_T nexus under a Registrants Only type, which
    /// runs every command but the PERSISTENT RESERVE OUT ones table 32 keeps.
    pub excluded: Option<Excluded>,
    /// The I_T nexus holds a Registration.
    pub registered: bool,
}

/// How a command stands against a persistent reservation, from SPC-3 table
/// 31 and SBC-3 table 5 for the commands riscsi runs.
enum ReservationRow {
    /// Allowed under every type.
    Allowed,
    /// Allowed under the Write Exclusive types, a conflict under the
    /// Exclusive Access ones.
    Reads,
    /// A conflict under every type.
    Conflict,
    /// PERSISTENT RESERVE OUT, from table 32: allowed only from a registered
    /// I_T nexus.
    Registered,
    /// PERSISTENT RESERVE OUT RESERVE, from table 32: allowed only from a
    /// holder.
    Holder,
    /// A command riscsi does not run, which INVALID OPERATION CODE or INVALID
    /// FIELD IN CDB ends instead.
    Unchecked,
}

/// Whether `cdb` conflicts with a persistent reservation held by another
/// I_T nexus (SPC-3 5.6.1). It is read from the bytes, so a command whose
/// CDB is malformed conflicts as that command would.
#[must_use]
pub fn reservation_conflict(cdb: &[u8; 16], restriction: Restriction) -> bool {
    match reservation_row(cdb) {
        ReservationRow::Allowed | ReservationRow::Unchecked => false,
        ReservationRow::Reads => restriction.excluded == Some(Excluded::ReadsAndWrites),
        ReservationRow::Conflict => restriction.excluded.is_some(),
        ReservationRow::Registered => !restriction.registered,
        ReservationRow::Holder => true,
    }
}

fn reservation_row(cdb: &[u8; 16]) -> ReservationRow {
    const SERVICE_ACTION_READ_CAPACITY16: u8 = 0x10;
    const SERVICE_ACTION_GET_LBA_STATUS: u8 = 0x12;
    const SERVICE_ACTION_REPORT_SUPPORTED_OPERATION_CODES: u8 = 0x0C;
    const PROUT_REGISTER: u8 = 0x00;
    const PROUT_RESERVE: u8 = 0x01;
    const PROUT_RELEASE: u8 = 0x02;
    const PROUT_CLEAR: u8 = 0x03;
    const PROUT_PREEMPT: u8 = 0x04;
    const PROUT_PREEMPT_AND_ABORT: u8 = 0x05;
    const PROUT_REGISTER_AND_IGNORE_EXISTING_KEY: u8 = 0x06;
    const START: u8 = 0x01;
    const POWER_CONDITION: u8 = 0xF0;
    const PREVENT: u8 = 0x03;
    match cdb[0] {
        // TEST UNIT READY, REQUEST SENSE, INQUIRY, READ CAPACITY (10),
        // PERSISTENT RESERVE IN and REPORT LUNS.
        0x00 | 0x03 | 0x12 | 0x25 | 0x5E | 0xA0 => ReservationRow::Allowed,
        0x1E if cdb[4] & PREVENT == 0 => ReservationRow::Allowed,
        0x1B if cdb[4] & START != 0 && cdb[4] & POWER_CONDITION == 0 => ReservationRow::Allowed,
        0x9E => match cdb[1] & 0x1F {
            SERVICE_ACTION_READ_CAPACITY16 => ReservationRow::Allowed,
            SERVICE_ACTION_GET_LBA_STATUS => ReservationRow::Reads,
            _ => ReservationRow::Unchecked,
        },
        // READ, VERIFY and PRE-FETCH.
        0x08 | 0x28 | 0xA8 | 0x88 | 0x2F | 0xAF | 0x8F | 0x34 | 0x90 => ReservationRow::Reads,
        // FORMAT UNIT, WRITE, MODE SELECT, MODE SENSE, a START STOP UNIT
        // that stops or changes the power condition, PREVENT, WRITE AND
        // VERIFY, SYNCHRONIZE CACHE, WRITE SAME, UNMAP, COMPARE AND WRITE,
        // ORWRITE, EXTENDED COPY and RECEIVE COPY RESULTS.
        0x04 | 0x0A | 0x2A | 0xAA | 0x8A | 0x15 | 0x55 | 0x1A | 0x5A | 0x1B | 0x1E | 0x2E
        | 0xAE | 0x8E | 0x35 | 0x91 | 0x41 | 0x93 | 0x42 | 0x89 | 0x8B | 0x83 | 0x84 => {
            ReservationRow::Conflict
        }
        // REPORT SUPPORTED OPERATION CODES.
        0xA3 if cdb[1] & 0x1F == SERVICE_ACTION_REPORT_SUPPORTED_OPERATION_CODES => {
            ReservationRow::Conflict
        }
        0x5F => match cdb[1] & 0x1F {
            PROUT_REGISTER | PROUT_REGISTER_AND_IGNORE_EXISTING_KEY => ReservationRow::Allowed,
            PROUT_RELEASE | PROUT_CLEAR | PROUT_PREEMPT | PROUT_PREEMPT_AND_ABORT => {
                ReservationRow::Registered
            }
            PROUT_RESERVE => ReservationRow::Holder,
            _ => ReservationRow::Unchecked,
        },
        _ => ReservationRow::Unchecked,
    }
}

/// What a REGISTER or REGISTER AND IGNORE EXISTING KEY reads from its basic
/// parameter list (SPC-3 table 114).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterList {
    /// RESERVATION KEY: the key the I_T nexus holds, or zero for none.
    pub reservation_key: u64,
    /// SERVICE ACTION RESERVATION KEY: the key to hold, or zero to hold none.
    pub service_action_key: u64,
    /// ALL_TG_PT: the request goes to every target port of the SCSI target
    /// device, as if it came through each (SPC-3 6.12.3).
    pub all_target_ports: bool,
}

/// What a PREEMPT reads from its basic parameter list (SPC-3 table 114).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreemptList {
    /// RESERVATION KEY: the key the I_T nexus holds.
    pub reservation_key: u64,
    /// SERVICE ACTION RESERVATION KEY: the key whose Registrations end, and
    /// whose reservation is taken when it is the holder's.
    pub service_action_key: u64,
}

/// Check the basic parameter list of a PREEMPT and return its two keys.
///
/// SPEC_I_PT, ALL_TG_PT and APTPL are ignored for PREEMPT, and so are the
/// obsolete bytes (SPC-3 table 116). A reserved bit that is set is INVALID
/// FIELD IN PARAMETER LIST.
pub fn parse_preempt_list(list: &[u8]) -> Result<PreemptList, SenseData> {
    let reservation_key = parse_reservation_list(list)?;
    Ok(PreemptList {
        reservation_key,
        service_action_key: u64::from_be_bytes(
            list[8..16]
                .try_into()
                .expect("service action reservation key"),
        ),
    })
}

/// Check the basic parameter list of a RESERVE or RELEASE and return its
/// RESERVATION KEY.
///
/// SPEC_I_PT, ALL_TG_PT and APTPL are ignored for these service actions, and
/// so are SERVICE ACTION RESERVATION KEY and the obsolete bytes (SPC-3 table
/// 116). A reserved bit that is set is INVALID FIELD IN PARAMETER LIST.
pub fn parse_reservation_list(list: &[u8]) -> Result<u64, SenseData> {
    const RESERVED: u8 = 0xF2;
    let Some(list) = list.get(..BASIC_PARAMETER_LIST_LEN as usize) else {
        return Err(SenseData::parameter_list_length_error());
    };
    if list[20] & RESERVED != 0 || list[21] != 0 {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    Ok(u64::from_be_bytes(
        list[0..8].try_into().expect("reservation key"),
    ))
}

/// Check the basic parameter list of a registration.
///
/// `SPEC_I_PT=1`, `APTPL=1` and a reserved bit that is set are INVALID FIELD
/// IN PARAMETER LIST: riscsi registers no other initiator port and keeps
/// nothing through a power loss (SPC-3 6.12.3). `ALL_TG_PT` is read. The
/// obsolete bytes are ignored.
pub fn parse_register_list(list: &[u8]) -> Result<RegisterList, SenseData> {
    const SPEC_I_PT: u8 = 0x08;
    const ALL_TG_PT: u8 = 0x04;
    const APTPL: u8 = 0x01;
    const RESERVED: u8 = 0xF2;
    let Some(list) = list.get(..BASIC_PARAMETER_LIST_LEN as usize) else {
        return Err(SenseData::parameter_list_length_error());
    };
    let flags = list[20];
    if flags & (SPEC_I_PT | APTPL | RESERVED) != 0 || list[21] != 0 {
        return Err(SenseData::invalid_field_in_parameter_list());
    }
    Ok(RegisterList {
        reservation_key: u64::from_be_bytes(list[0..8].try_into().expect("reservation key")),
        service_action_key: u64::from_be_bytes(
            list[8..16]
                .try_into()
                .expect("service action reservation key"),
        ),
        all_target_ports: flags & ALL_TG_PT != 0,
    })
}

/// READ KEYS parameter data: PRGENERATION, ADDITIONAL LENGTH and each key
/// (SPC-3 table 103). ADDITIONAL LENGTH counts every key, however much of
/// the data the allocation length lets through.
#[must_use]
pub fn read_keys_data(generation: u32, keys: impl IntoIterator<Item = u64>) -> Vec<u8> {
    let mut data = vec![0; READ_KEYS_HEADER_LEN];
    data[0..4].copy_from_slice(&generation.to_be_bytes());
    for key in keys {
        data.extend_from_slice(&key.to_be_bytes());
    }
    let additional = u32::try_from(data.len() - READ_KEYS_HEADER_LEN).unwrap_or(u32::MAX);
    data[4..8].copy_from_slice(&additional.to_be_bytes());
    data
}

/// Bytes of the persistent reservation descriptor READ RESERVATION returns
/// after its header (SPC-3 table 105).
const RESERVATION_DESCRIPTOR_LEN: usize = 16;

/// READ RESERVATION parameter data (SPC-3 tables 104 and 105): PRGENERATION
/// and, when a persistent reservation is `held`, the key of its holder with
/// its type. An All Registrants type reports a key of zero (SPC-3 5.6.9),
/// and the scope is always LU_SCOPE.
#[must_use]
pub fn read_reservation_data(generation: u32, held: Option<(u64, ReservationType)>) -> Vec<u8> {
    let mut data = vec![0; READ_KEYS_HEADER_LEN];
    data[0..4].copy_from_slice(&generation.to_be_bytes());
    if let Some((key, kind)) = held {
        let key = if kind.is_all_registrants() { 0 } else { key };
        let additional = RESERVATION_DESCRIPTOR_LEN as u32;
        data[4..8].copy_from_slice(&additional.to_be_bytes());
        data.extend_from_slice(&key.to_be_bytes());
        data.extend_from_slice(&[0; 5]);
        data.push(kind.code());
        data.extend_from_slice(&[0; 2]);
    }
    data
}

/// REPORT CAPABILITIES parameter data (SPC-3 tables 108 and 109).
///
/// ATP_C is set: `ALL_TG_PT=1` is accepted, and with one target port it
/// registers through every one. TMV is set over a type mask of all six
/// types. CRH, SIP_C, PTPL_C and PTPL_A are zero: there is no RESERVE (6),
/// and `SPEC_I_PT=1` and `APTPL=1` are refused (ADR-0117).
#[must_use]
pub fn report_capabilities_data() -> [u8; 8] {
    const ATP_C: u8 = 0x04;
    const TMV: u8 = 0x80;
    const WR_EX_AR: u8 = 0x80;
    const EX_AC_RO: u8 = 0x40;
    const WR_EX_RO: u8 = 0x20;
    const EX_AC: u8 = 0x08;
    const WR_EX: u8 = 0x02;
    const EX_AC_AR: u8 = 0x01;
    [
        0x00,
        0x08,
        ATP_C,
        TMV,
        WR_EX_AR | EX_AC_RO | WR_EX_RO | EX_AC | WR_EX,
        EX_AC_AR,
        0x00,
        0x00,
    ]
}

/// One Registration as READ FULL STATUS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullStatus<'a> {
    pub key: u64,
    /// RELATIVE TARGET PORT IDENTIFIER of the target port of the I_T nexus.
    pub relative_target_port: u16,
    /// InitiatorName of the initiator port.
    pub initiator_name: &'a str,
    /// ISID of the initiator port.
    pub isid: [u8; 6],
    /// The type of the persistent reservation it holds, if it is a holder.
    pub holds: Option<ReservationType>,
}

/// READ FULL STATUS parameter data: PRGENERATION, ADDITIONAL LENGTH and a
/// full status descriptor for each Registration (SPC-3 tables 110 and 111).
///
/// Each descriptor names one I_T nexus (`ALL_TG_PT=0`). A holder of the
/// persistent reservation has `R_HOLDER=1` with LU_SCOPE and the type, and
/// any other has SCOPE and TYPE zero.
#[must_use]
pub fn read_full_status_data<'a>(
    generation: u32,
    registrations: impl IntoIterator<Item = FullStatus<'a>>,
) -> Vec<u8> {
    let mut data = vec![0; READ_KEYS_HEADER_LEN];
    data[0..4].copy_from_slice(&generation.to_be_bytes());
    for registration in registrations {
        let transport_id = iscsi_port_transport_id(registration.initiator_name, registration.isid);
        const R_HOLDER: u8 = 0x01;
        let (holder, kind) = registration
            .holds
            .map_or((0, 0), |kind| (R_HOLDER, kind.code()));
        data.extend_from_slice(&registration.key.to_be_bytes());
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&[holder, kind]);
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&registration.relative_target_port.to_be_bytes());
        let transport_len = u32::try_from(transport_id.len()).unwrap_or(u32::MAX);
        data.extend_from_slice(&transport_len.to_be_bytes());
        data.extend_from_slice(&transport_id);
    }
    let additional = u32::try_from(data.len() - READ_KEYS_HEADER_LEN).unwrap_or(u32::MAX);
    data[4..8].copy_from_slice(&additional.to_be_bytes());
    data
}

/// The iSCSI TransportID of an initiator port, format code 01b (SPC-3 table
/// 290): the iSCSI name, `,i,0x`, and the ISID as twelve hexadecimal digits,
/// then nulls to a multiple of four bytes and to at least twenty after the
/// header.
#[must_use]
pub fn iscsi_port_transport_id(initiator_name: &str, isid: [u8; 6]) -> Vec<u8> {
    /// FORMAT CODE 01b and PROTOCOL IDENTIFIER 5h, iSCSI.
    const ISCSI_PORT: u8 = 0x40 | 0x05;
    const MIN_ADDITIONAL_LEN: usize = 20;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = vec![ISCSI_PORT, 0x00, 0x00, 0x00];
    id.extend_from_slice(initiator_name.as_bytes());
    id.extend_from_slice(b",i,0x");
    for byte in isid {
        id.push(HEX[usize::from(byte >> 4)]);
        id.push(HEX[usize::from(byte & 0x0F)]);
    }
    id.push(0);
    let additional = (id.len() - 4).next_multiple_of(4).max(MIN_ADDITIONAL_LEN);
    id.resize(4 + additional, 0);
    let additional = u16::try_from(additional).unwrap_or(u16::MAX);
    id[2..4].copy_from_slice(&additional.to_be_bytes());
    id
}

#[cfg(test)]
mod tests;
