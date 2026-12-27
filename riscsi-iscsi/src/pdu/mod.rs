//! iSCSI PDU framing types and Login, Text, and Logout BHS encode/decode.

use crate::error::Error;
use crate::session::SessionKind;

/// Length of the fixed Basic Header Segment.
pub const BHS_LENGTH: usize = 48;

/// Reserved Target Transfer Tag (`0xffffffff`).
pub const RESERVED_TTT: u32 = 0xFFFF_FFFF;

/// Why a BHS with an Additional Header Segment is refused. RFC 7143 allows
/// one, and riscsi takes none.
pub const UNSUPPORTED_AHS: &str = "non-zero TotalAHSLength is not supported";

/// Why a BHS with an opcode riscsi does not serve is refused.
pub const UNSUPPORTED_OPCODE: &str = "unsupported PDU opcode";

/// iSCSI protocol version for RFC 7143.
pub const ISCSI_VERSION: u8 = 0x00;

/// Login Response status class: success.
pub const STATUS_CLASS_SUCCESS: u8 = 0x00;

/// Login Response status detail: miscellaneous initiator error.
pub const STATUS_DETAIL_MISC: u8 = 0x00;

/// Login Response status class: initiator error.
pub const STATUS_CLASS_INITIATOR_ERROR: u8 = 0x02;

/// Login Response status detail: authentication failed.
pub const STATUS_DETAIL_AUTH_FAILED: u8 = 0x01;

/// Login Response status detail: the initiator is not allowed access to the
/// target (0202, Authorization failure).
pub const STATUS_DETAIL_AUTHORIZATION_FAILED: u8 = 0x02;

/// Login Response status detail: target not found.
pub const STATUS_DETAIL_TGT_NOT_FOUND: u8 = 0x03;

/// Login Response status detail: version range not supported.
pub const STATUS_DETAIL_VERSION_MISMATCH: u8 = 0x05;

/// Login Response status detail: missing login text fields.
pub const STATUS_DETAIL_MISSING_FIELDS: u8 = 0x07;

/// Login status detail: too many connections on this SSID.
pub const STATUS_DETAIL_TOO_MANY_CONNECTIONS: u8 = 0x06;

/// Login Response status detail: session does not exist (non-zero TSIH).
pub const STATUS_DETAIL_SESSION_DOES_NOT_EXIST: u8 = 0x0A;

/// Login Response status class: target error.
pub const STATUS_CLASS_TARGET_ERROR: u8 = 0x03;

/// Login Response status detail, with the target error class: out of resources.
pub const STATUS_DETAIL_OUT_OF_RESOURCES: u8 = 0x02;

const OPCODE_MASK: u8 = 0x3F;
const FLAG_IMMEDIATE: u8 = 0x40;
const FLAG_FINAL: u8 = 0x80;
const FLAG_CONTINUE: u8 = 0x40;
const FLAG_LOGIN_TRANSIT: u8 = 0x80;
const FLAG_LOGIN_CONTINUE: u8 = 0x40;
const FLAG_LOGIN_CSG_MASK: u8 = 0x0C;
const FLAG_LOGIN_NSG_MASK: u8 = 0x03;

/// iSCSI PDU opcodes riscsi reads or writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PduOpcode {
    /// NOP-Out PDU.
    NopOut = 0x00,
    /// NOP-In PDU.
    NopIn = 0x20,
    /// SCSI Command PDU.
    ScsiCommand = 0x01,
    /// SCSI Task Management request PDU.
    ScsiTaskManagement = 0x02,
    /// SCSI Response PDU.
    ScsiResponse = 0x21,
    /// SCSI Task Management response PDU.
    ScsiTaskManagementResponse = 0x22,
    /// Login Request PDU.
    LoginRequest = 0x03,
    /// Login Response PDU.
    LoginResponse = 0x23,
    /// Text Request PDU.
    TextRequest = 0x04,
    /// Text Response PDU.
    TextResponse = 0x24,
    /// SCSI Data-Out PDU.
    ScsiDataOut = 0x05,
    /// SCSI Data-In PDU.
    ScsiDataIn = 0x25,
    /// Ready To Transfer PDU.
    ReadyToTransfer = 0x31,
    /// Logout Request PDU.
    LogoutRequest = 0x06,
    /// Logout Response PDU.
    LogoutResponse = 0x26,
    /// SNACK Request PDU.
    SnackRequest = 0x10,
    /// Reject PDU.
    Reject = 0x3F,
}

/// Login negotiation stage encoded in CSG/NSG.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LoginStage {
    /// Security negotiation (CSG/NSG = 0).
    SecurityNegotiation = 0,
    /// Operational parameter negotiation (CSG/NSG = 1).
    LoginOperationalNegotiation = 1,
    /// Full Feature Phase (CSG/NSG = 3).
    FullFeaturePhase = 3,
}

impl LoginStage {
    const fn code(self) -> u8 {
        self as u8
    }

    fn from_code(code: u8) -> Result<Self, Error> {
        match code {
            0 => Ok(Self::SecurityNegotiation),
            1 => Ok(Self::LoginOperationalNegotiation),
            3 => Ok(Self::FullFeaturePhase),
            _ => Err(Error::InvalidPdu("reserved login stage code")),
        }
    }
}

/// Login Request BHS fields (RFC 7143 §11.12).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginRequest {
    pub transit: bool,
    pub continue_login: bool,
    pub current_stage: LoginStage,
    pub next_stage: LoginStage,
    pub version_max: u8,
    pub version_min: u8,
    pub isid: [u8; 6],
    pub tsih: u16,
    pub itt: u32,
    pub cid: u16,
    pub cmd_sn: u32,
    pub exp_stat_sn: u32,
    pub data_segment: Vec<u8>,
}

/// Login Response BHS fields (RFC 7143 §11.13).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginResponse {
    pub transit: bool,
    pub continue_login: bool,
    pub current_stage: LoginStage,
    pub next_stage: LoginStage,
    pub version_max: u8,
    pub version_active: u8,
    pub isid: [u8; 6],
    pub tsih: u16,
    pub itt: u32,
    pub stat_sn: u32,
    pub exp_cmd_sn: u32,
    pub max_cmd_sn: u32,
    pub status_class: u8,
    pub status_detail: u8,
    pub data_segment: Vec<u8>,
}

/// Text Request BHS fields (RFC 7143 §11.10).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextRequest {
    pub immediate: bool,
    pub final_bit: bool,
    pub continue_bit: bool,
    pub lun: [u8; 8],
    pub itt: u32,
    pub ttt: u32,
    pub cmd_sn: u32,
    pub exp_stat_sn: u32,
    pub data_segment: Vec<u8>,
}

/// Text Response BHS fields (RFC 7143 §11.11).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextResponse {
    pub final_bit: bool,
    pub continue_bit: bool,
    pub lun: [u8; 8],
    pub itt: u32,
    pub ttt: u32,
    pub stat_sn: u32,
    pub exp_cmd_sn: u32,
    pub max_cmd_sn: u32,
    pub data_segment: Vec<u8>,
}

/// Logout Request BHS fields (RFC 7143 §11.14).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogoutRequest {
    pub immediate: bool,
    pub reason: u8,
    pub itt: u32,
    pub cid: u16,
    pub cmd_sn: u32,
    pub exp_stat_sn: u32,
}

/// Logout Response BHS fields (RFC 7143 §11.15).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogoutResponse {
    pub response: u8,
    pub itt: u32,
    pub stat_sn: u32,
    pub exp_cmd_sn: u32,
    pub max_cmd_sn: u32,
    pub time2wait: u16,
    pub time2retain: u16,
}

fn require_bhs(bytes: &[u8]) {
    debug_assert!(
        bytes.len() >= BHS_LENGTH,
        "BHS accessor requires at least {BHS_LENGTH} bytes"
    );
}

fn expect_opcode(bytes: &[u8], expected: PduOpcode) {
    debug_assert_eq!(
        bhs_opcode(bytes),
        expected as u8,
        "BHS accessor opcode mismatch"
    );
}

/// Opcode (low 6 bits of byte 0).
#[must_use]
pub fn bhs_opcode(bytes: &[u8]) -> u8 {
    require_bhs(bytes);
    bytes[0] & OPCODE_MASK
}

/// Immediate bit (byte 0).
#[must_use]
pub fn bhs_immediate(bytes: &[u8]) -> bool {
    require_bhs(bytes);
    bytes[0] & FLAG_IMMEDIATE != 0
}

/// Final bit (byte 1).
#[must_use]
pub fn bhs_final(bytes: &[u8]) -> bool {
    require_bhs(bytes);
    bytes[1] & FLAG_FINAL != 0
}

/// DataSegmentLength (bytes 5–7), not including pad.
#[must_use]
pub fn bhs_data_segment_length(bytes: &[u8]) -> usize {
    require_bhs(bytes);
    let length = ((bytes[5] as u32) << 16) | ((bytes[6] as u32) << 8) | (bytes[7] as u32);
    length as usize
}

/// LUN (bytes 8–15).
#[must_use]
pub fn bhs_lun(bytes: &[u8]) -> [u8; 8] {
    require_bhs(bytes);
    bytes[8..16].try_into().expect("LUN is eight bytes")
}

/// Initiator Task Tag (bytes 16–19).
#[must_use]
pub fn bhs_itt(bytes: &[u8]) -> u32 {
    require_bhs(bytes);
    read_u32_be(&bytes[16..20])
}

/// CmdSN (bytes 24–27).
#[must_use]
pub fn bhs_cmd_sn(bytes: &[u8]) -> u32 {
    require_bhs(bytes);
    read_u32_be(&bytes[24..28])
}

/// ExpStatSN (bytes 28–31). Every PDU an initiator sends carries it.
#[must_use]
pub fn bhs_exp_stat_sn(bytes: &[u8]) -> u32 {
    require_bhs(bytes);
    read_u32_be(&bytes[28..32])
}

/// SCSI Command Read bit (byte 1).
#[must_use]
pub fn scsi_command_read(bytes: &[u8]) -> bool {
    expect_opcode(bytes, PduOpcode::ScsiCommand);
    bytes[1] & 0x40 != 0
}

/// SCSI Command Write bit (byte 1).
#[must_use]
pub fn scsi_command_write(bytes: &[u8]) -> bool {
    expect_opcode(bytes, PduOpcode::ScsiCommand);
    bytes[1] & 0x20 != 0
}

/// Task attribute of a SCSI Command (RFC 7143 11.3.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskAttribute {
    Untagged,
    Simple,
    Ordered,
    HeadOfQueue,
    Aca,
}

/// SCSI Command ATTR field (byte 1, the three low bits). A reserved value
/// comes back as the error.
pub fn scsi_command_task_attribute(bytes: &[u8]) -> Result<TaskAttribute, u8> {
    expect_opcode(bytes, PduOpcode::ScsiCommand);
    match bytes[1] & 0x07 {
        0 => Ok(TaskAttribute::Untagged),
        1 => Ok(TaskAttribute::Simple),
        2 => Ok(TaskAttribute::Ordered),
        3 => Ok(TaskAttribute::HeadOfQueue),
        4 => Ok(TaskAttribute::Aca),
        reserved => Err(reserved),
    }
}

/// SCSI Command Expected Data Transfer Length (bytes 20–23).
#[must_use]
pub fn scsi_command_expected_data_transfer_length(bytes: &[u8]) -> u32 {
    expect_opcode(bytes, PduOpcode::ScsiCommand);
    read_u32_be(&bytes[20..24])
}

/// SCSI Command CDB (bytes 32–47).
#[must_use]
pub fn scsi_command_cdb(bytes: &[u8]) -> [u8; 16] {
    expect_opcode(bytes, PduOpcode::ScsiCommand);
    bytes[32..48].try_into().expect("CDB is 16 bytes")
}

/// SCSI Data-Out Target Transfer Tag (bytes 20–23).
#[must_use]
pub fn scsi_data_out_ttt(bytes: &[u8]) -> u32 {
    expect_opcode(bytes, PduOpcode::ScsiDataOut);
    read_u32_be(&bytes[20..24])
}

/// SCSI Data-Out DataSN (bytes 36–39).
#[must_use]
pub fn scsi_data_out_data_sn(bytes: &[u8]) -> u32 {
    expect_opcode(bytes, PduOpcode::ScsiDataOut);
    read_u32_be(&bytes[36..40])
}

/// SCSI Data-Out Buffer Offset (bytes 40–43).
#[must_use]
pub fn scsi_data_out_buffer_offset(bytes: &[u8]) -> u32 {
    expect_opcode(bytes, PduOpcode::ScsiDataOut);
    read_u32_be(&bytes[40..44])
}

/// NOP-Out Target Transfer Tag (bytes 20–23).
#[must_use]
pub fn nop_out_ttt(bytes: &[u8]) -> u32 {
    expect_opcode(bytes, PduOpcode::NopOut);
    read_u32_be(&bytes[20..24])
}

/// Underflow or overflow of Expected Data Transfer Length versus SCSI data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Residual {
    /// EDTL equals the SCSI data length.
    Exact,
    /// EDTL is larger than the SCSI data length by this many bytes.
    Underflow(u32),
    /// EDTL is smaller than the SCSI data length by this many bytes.
    Overflow(u32),
}

impl Residual {
    /// Wire byte count and the residual flag for `edtl` versus `scsi_length`.
    #[must_use]
    pub const fn from_lengths(edtl: u32, scsi_length: u32) -> (u32, Self) {
        if edtl > scsi_length {
            (scsi_length, Self::Underflow(edtl - scsi_length))
        } else if edtl < scsi_length {
            (edtl, Self::Overflow(scsi_length - edtl))
        } else {
            (edtl, Self::Exact)
        }
    }

    /// SCSI Response / Data-In flag bits (underflow `0x02`, overflow `0x04`).
    #[must_use]
    pub const fn flag(self) -> u8 {
        match self {
            Self::Exact => 0,
            Self::Underflow(_) => 0x02,
            Self::Overflow(_) => 0x04,
        }
    }

    /// Residual Count field.
    #[must_use]
    pub const fn count(self) -> u32 {
        match self {
            Self::Exact => 0,
            Self::Underflow(count) | Self::Overflow(count) => count,
        }
    }
}

/// Fields shared by a status-bearing SCSI Response or final Data-In.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScsiStatusFields {
    pub itt: u32,
    pub stat_sn: u32,
    pub exp_cmd_sn: u32,
    pub max_cmd_sn: u32,
    /// SCSI status byte.
    pub status: u8,
    pub residual: Residual,
}

/// SCSI Response BHS plus the unpadded sense segment (length prefix included).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScsiResponsePdu {
    pub bhs: [u8; BHS_LENGTH],
    pub sense_segment: Vec<u8>,
}

/// Encode a SCSI Response. `sense` is fixed-format sense without the iSCSI length prefix.
#[must_use]
pub fn encode_scsi_response(fields: ScsiStatusFields, sense: &[u8]) -> ScsiResponsePdu {
    let sense_segment = if sense.is_empty() {
        Vec::new()
    } else {
        let mut segment = Vec::with_capacity(2 + sense.len());
        let sense_len = u16::try_from(sense.len()).unwrap_or(u16::MAX);
        segment.extend_from_slice(&sense_len.to_be_bytes());
        segment.extend_from_slice(&sense[..usize::from(sense_len)]);
        segment
    };
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::ScsiResponse as u8;
    bhs[1] = FLAG_FINAL | fields.residual.flag();
    bhs[2] = 0;
    bhs[3] = fields.status;
    write_data_segment_length(&mut bhs, sense_segment.len());
    write_u32_be(&mut bhs[16..20], fields.itt);
    write_u32_be(&mut bhs[24..28], fields.stat_sn);
    write_u32_be(&mut bhs[28..32], fields.exp_cmd_sn);
    write_u32_be(&mut bhs[32..36], fields.max_cmd_sn);
    write_u32_be(&mut bhs[44..48], fields.residual.count());
    ScsiResponsePdu { bhs, sense_segment }
}

/// Encode a SCSI Data-In BHS. `data_segment_len` is the unpadded payload length.
#[must_use]
pub fn encode_data_in(
    fields: ScsiStatusFields,
    lun: &[u8; 8],
    data_sn: u32,
    buffer_offset: u32,
    data_segment_len: usize,
    final_pdu: bool,
    with_status: bool,
) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::ScsiDataIn as u8;
    let mut flags = 0u8;
    if final_pdu {
        flags |= FLAG_FINAL;
    }
    if with_status {
        flags |= 0x01;
        flags |= fields.residual.flag();
        bhs[3] = fields.status;
        write_u32_be(&mut bhs[24..28], fields.stat_sn);
        write_u32_be(&mut bhs[44..48], fields.residual.count());
    }
    bhs[1] = flags;
    write_data_segment_length(&mut bhs, data_segment_len);
    bhs[8..16].copy_from_slice(lun);
    write_u32_be(&mut bhs[16..20], fields.itt);
    write_u32_be(&mut bhs[20..24], RESERVED_TTT);
    write_u32_be(&mut bhs[28..32], fields.exp_cmd_sn);
    write_u32_be(&mut bhs[32..36], fields.max_cmd_sn);
    write_u32_be(&mut bhs[36..40], data_sn);
    write_u32_be(&mut bhs[40..44], buffer_offset);
    bhs
}

/// Encode a NOP-In BHS.
///
/// A ping uses Initiator Task Tag [`RESERVED_TTT`], a valid `ttt`, LUN 0, and
/// `data_segment_len` 0. A response copies the initiator's Initiator Task Tag,
/// uses [`RESERVED_TTT`] as `ttt`, and sets `data_segment_len` to the echo length.
/// The caller advances StatSN only for a response (RFC 7143 §11.19.2).
#[must_use]
pub fn encode_nop_in(
    itt: u32,
    ttt: u32,
    lun: &[u8; 8],
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    data_segment_len: usize,
) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::NopIn as u8;
    bhs[1] = FLAG_FINAL;
    write_data_segment_length(&mut bhs, data_segment_len);
    bhs[8..16].copy_from_slice(lun);
    write_u32_be(&mut bhs[16..20], itt);
    write_u32_be(&mut bhs[20..24], ttt);
    write_u32_be(&mut bhs[24..28], stat_sn);
    write_u32_be(&mut bhs[28..32], exp_cmd_sn);
    write_u32_be(&mut bhs[32..36], max_cmd_sn);
    bhs
}

/// Task Management Function: ABORT TASK (RFC 7143 section 11.5.1).
pub const TMF_ABORT_TASK: u8 = 1;
/// Task Management Function: ABORT TASK SET (RFC 7143 section 11.5.1).
pub const TMF_ABORT_TASK_SET: u8 = 2;
/// Function code of CLEAR TASK SET (RFC 7143 11.5.1).
pub const TMF_CLEAR_TASK_SET: u8 = 4;
/// Function code of LOGICAL UNIT RESET (RFC 7143 11.5.1).
pub const TMF_LOGICAL_UNIT_RESET: u8 = 5;
/// Function code of TARGET WARM RESET (RFC 7143 11.5.1).
pub const TMF_TARGET_WARM_RESET: u8 = 6;
/// Function code of TARGET COLD RESET (RFC 7143 11.5.1).
pub const TMF_TARGET_COLD_RESET: u8 = 7;
/// Function code of TASK REASSIGN (RFC 7143 11.5.1).
pub const TMF_TASK_REASSIGN: u8 = 8;
/// Task Management Function Response: function complete (RFC 7143 section 11.6.1).
pub const TMF_FUNCTION_COMPLETE: u8 = 0;
/// Task Management Function Response: task does not exist.
pub const TMF_TASK_DOES_NOT_EXIST: u8 = 1;
/// Task Management Function Response: LUN does not exist.
pub const TMF_LUN_DOES_NOT_EXIST: u8 = 2;
/// Task Management Function Response: task allegiance reassignment not supported
/// (RFC 7143 7.2.2).
pub const TMF_REASSIGNMENT_NOT_SUPPORTED: u8 = 4;
/// Task Management Function Response: task management function not supported.
pub const TMF_NOT_SUPPORTED: u8 = 5;
/// Task Management Function Response: function rejected.
pub const TMF_FUNCTION_REJECTED: u8 = 255;

/// Function of a Task Management Function Request BHS.
#[must_use]
pub fn tmf_function(bytes: &[u8]) -> u8 {
    bytes[1] & !FLAG_FINAL
}

/// Referenced Task Tag of a Task Management Function Request BHS.
#[must_use]
pub fn tmf_referenced_task_tag(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[20..24].try_into().expect("tag is four bytes"))
}

/// RefCmdSN of a Task Management Function Request BHS: for ABORT TASK, the
/// CmdSN of the task to abort (RFC 7143 11.5.5).
#[must_use]
pub fn tmf_ref_cmd_sn(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[32..36].try_into().expect("RefCmdSN is four bytes"))
}

/// Encode a Task Management Function Response BHS.
#[must_use]
pub fn encode_task_management_response(
    itt: u32,
    response: u8,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::ScsiTaskManagementResponse as u8;
    bhs[1] = FLAG_FINAL;
    bhs[2] = response;
    write_u32_be(&mut bhs[16..20], itt);
    write_u32_be(&mut bhs[24..28], stat_sn);
    write_u32_be(&mut bhs[28..32], exp_cmd_sn);
    write_u32_be(&mut bhs[32..36], max_cmd_sn);
    bhs
}

/// Reject reason: data (payload) digest error (RFC 7143 section 11.17.1).
pub const REJECT_REASON_DATA_DIGEST: u8 = 0x02;

/// Reject reason: protocol error, such as a request a Discovery Session does
/// not take (RFC 7143 sections 4.3 and 11.17.1).
pub const REJECT_REASON_PROTOCOL_ERROR: u8 = 0x04;

/// Reject reason: command not supported, such as a SNACK Request at
/// ErrorRecoveryLevel 0 (RFC 7143 section 11.17.1, ADR-0151).
pub const REJECT_REASON_COMMAND_NOT_SUPPORTED: u8 = 0x05;

/// Reject reason: too many immediate commands (RFC 7143 section 11.17.1,
/// ADR-0094). The command can come again once another has ended.
pub const REJECT_REASON_TOO_MANY_IMMEDIATE_COMMANDS: u8 = 0x06;

/// Reject reason: invalid PDU field, such as a bad ITT or TTT (RFC 7143
/// section 11.17.1).
pub const REJECT_REASON_INVALID_PDU_FIELD: u8 = 0x09;

/// Why a Session in Full Feature Phase rejects a PDU whose opcode it does not
/// serve (ADR-0151).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnservedOpcode {
    /// A SNACK Request, which riscsi does not take at ErrorRecoveryLevel 0,
    /// or an initiator opcode RFC 7143 reserves or leaves to vendors.
    NotSupported(u8),
    /// An opcode only a target sends.
    TargetOpcode(u8),
    /// A Login Request after the Login Phase.
    LoginInFullFeature,
    /// An opcode a Normal Session takes and a Discovery Session does not
    /// (RFC 7143 4.3).
    NotOnDiscovery(u8),
}

impl UnservedOpcode {
    /// Why a Session of `kind` rejects a PDU of `opcode`, or `None` when it
    /// serves that opcode.
    #[must_use]
    pub const fn of(opcode: u8, kind: SessionKind) -> Option<Self> {
        let opcode = opcode & OPCODE_MASK;
        let served = match kind {
            SessionKind::Normal => matches!(opcode, 0x00..=0x02 | 0x04..=0x06),
            SessionKind::Discovery => matches!(opcode, 0x04 | 0x06),
        };
        if served {
            return None;
        }
        Some(match opcode {
            0x03 => Self::LoginInFullFeature,
            0x00..=0x06 => Self::NotOnDiscovery(opcode),
            0x20.. => Self::TargetOpcode(opcode),
            _ => Self::NotSupported(opcode),
        })
    }

    /// The reason of the Reject that answers the PDU: Command not supported
    /// for a PDU another target may serve, and Protocol Error for one no
    /// target may take there (RFC 7143 11.17.1).
    #[must_use]
    pub const fn reject_reason(self) -> u8 {
        match self {
            Self::NotSupported(_) => REJECT_REASON_COMMAND_NOT_SUPPORTED,
            Self::TargetOpcode(_) | Self::LoginInFullFeature | Self::NotOnDiscovery(_) => {
                REJECT_REASON_PROTOCOL_ERROR
            }
        }
    }

    /// The opcode of the rejected PDU.
    #[must_use]
    pub const fn opcode(self) -> u8 {
        match self {
            Self::NotSupported(opcode)
            | Self::TargetOpcode(opcode)
            | Self::NotOnDiscovery(opcode) => opcode,
            Self::LoginInFullFeature => PduOpcode::LoginRequest as u8,
        }
    }
}

impl std::fmt::Display for UnservedOpcode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let opcode = self.opcode();
        let name = opcode_name(opcode);
        write!(formatter, "opcode 0x{opcode:02x} ({name}) ")?;
        formatter.write_str(match self {
            Self::NotSupported(_) => "not supported",
            Self::TargetOpcode(_) => "is a target opcode",
            Self::LoginInFullFeature => "in Full Feature Phase",
            Self::NotOnDiscovery(_) => "not taken by a Discovery Session",
        })
    }
}

/// The name RFC 7143 11.2.1.2 gives a PDU of `opcode`.
#[must_use]
pub const fn opcode_name(opcode: u8) -> &'static str {
    match opcode & OPCODE_MASK {
        0x00 => "NOP-Out",
        0x01 => "SCSI Command",
        0x02 => "SCSI Task Management Function Request",
        0x03 => "Login Request",
        0x04 => "Text Request",
        0x05 => "SCSI Data-Out",
        0x06 => "Logout Request",
        0x10 => "SNACK Request",
        0x1c..=0x1e | 0x3c..=0x3e => "vendor-specific",
        0x20 => "NOP-In",
        0x21 => "SCSI Response",
        0x22 => "SCSI Task Management Function Response",
        0x23 => "Login Response",
        0x24 => "Text Response",
        0x25 => "SCSI Data-In",
        0x26 => "Logout Response",
        0x31 => "Ready To Transfer",
        0x32 => "Asynchronous Message",
        0x3f => "Reject",
        _ => "reserved",
    }
}

/// Reject BHS. The data segment is the complete header of the bad PDU.
#[must_use]
pub fn encode_reject(
    reason: u8,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    data_segment_len: usize,
) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::Reject as u8;
    bhs[1] = FLAG_FINAL;
    bhs[2] = reason;
    write_data_segment_length(&mut bhs, data_segment_len);
    write_u32_be(&mut bhs[16..20], RESERVED_TTT);
    write_u32_be(&mut bhs[24..28], stat_sn);
    write_u32_be(&mut bhs[28..32], exp_cmd_sn);
    write_u32_be(&mut bhs[32..36], max_cmd_sn);
    bhs
}

/// How many initiator ping-data bytes a NOP-In response echoes.
#[must_use]
pub const fn nop_in_echo_len(ping_len: usize, max_recv_data_segment_length: usize) -> usize {
    if ping_len < max_recv_data_segment_length {
        ping_len
    } else {
        max_recv_data_segment_length
    }
}

/// A NOP-In response advances StatSN. A NOP-In ping does not (RFC 7143 §11.19.2).
#[must_use]
pub const fn nop_in_advances_stat_sn(response: bool) -> bool {
    response
}

/// The Burst one R2T solicits (RFC 7143 11.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2tBurst {
    /// The R2T's number within its command, from 0.
    pub r2t_sn: u32,
    /// Where the Burst starts in the command's data.
    pub buffer_offset: u32,
    /// The Burst's bytes, at most MaxBurstLength.
    pub desired_length: u32,
}

/// Encode the R2T that solicits one Burst of a command's Data-Out.
#[must_use]
#[inline]
pub fn encode_r2t(
    itt: u32,
    lun: &[u8; 8],
    ttt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    burst: R2tBurst,
) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::ReadyToTransfer as u8;
    bhs[1] = FLAG_FINAL;
    bhs[8..16].copy_from_slice(lun);
    write_u32_be(&mut bhs[16..20], itt);
    write_u32_be(&mut bhs[20..24], ttt);
    write_u32_be(&mut bhs[24..28], stat_sn);
    write_u32_be(&mut bhs[28..32], exp_cmd_sn);
    write_u32_be(&mut bhs[32..36], max_cmd_sn);
    write_u32_be(&mut bhs[36..40], burst.r2t_sn);
    write_u32_be(&mut bhs[40..44], burst.buffer_offset);
    write_u32_be(&mut bhs[44..48], burst.desired_length);
    bhs
}

/// Decoded iSCSI PDU.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Pdu {
    /// Login Request (opcode 0x03).
    LoginRequest(LoginRequest),
    /// Login Response (opcode 0x23).
    LoginResponse(LoginResponse),
    /// Text Request (opcode 0x04).
    TextRequest(TextRequest),
    /// Text Response (opcode 0x24).
    TextResponse(TextResponse),
    /// Logout Request (opcode 0x06).
    LogoutRequest(LogoutRequest),
    /// Logout Response (opcode 0x26).
    LogoutResponse(LogoutResponse),
}

/// Encodes a PDU for transmission on a Connection task (ADR-0001).
pub fn encode_pdu(pdu: &Pdu) -> Result<Vec<u8>, Error> {
    match pdu {
        Pdu::LoginRequest(request) => encode_login_request(request),
        Pdu::LoginResponse(response) => encode_login_response(response),
        Pdu::TextRequest(request) => encode_text_request(request),
        Pdu::TextResponse(response) => encode_text_response(response),
        Pdu::LogoutRequest(request) => encode_logout_request(request),
        Pdu::LogoutResponse(response) => encode_logout_response(response),
    }
}

/// Decodes one PDU from a byte buffer (BHS plus any data segment).
pub fn decode_pdu(bytes: &[u8]) -> Result<Pdu, Error> {
    if bytes.len() < BHS_LENGTH {
        return Err(Error::InvalidPdu("PDU shorter than 48-byte BHS"));
    }
    if total_ahs_length(bytes) != 0 {
        return Err(Error::InvalidPdu(UNSUPPORTED_AHS));
    }

    let opcode = bytes[0] & OPCODE_MASK;
    match opcode {
        0x03 => decode_login_request(bytes),
        0x23 => decode_login_response(bytes),
        0x04 => decode_text_request(bytes),
        0x24 => decode_text_response(bytes),
        0x06 => decode_logout_request(bytes),
        0x26 => decode_logout_response(bytes),
        _ => Err(Error::InvalidPdu(UNSUPPORTED_OPCODE)),
    }
}

/// Validates a Full Feature Phase initiator BHS (48 bytes; Data Segment not included).
pub fn validate_ffp_initiator_bhs(bytes: &[u8]) -> Result<PduOpcode, Error> {
    if bytes.len() < BHS_LENGTH {
        return Err(Error::InvalidPdu("PDU shorter than 48-byte BHS"));
    }
    if total_ahs_length(bytes) != 0 {
        return Err(Error::InvalidPdu(UNSUPPORTED_AHS));
    }

    let opcode = bytes[0] & OPCODE_MASK;
    match opcode {
        0x00 => {
            if bytes[1] & FLAG_FINAL == 0 {
                return Err(Error::InvalidPdu("NOP-Out F bit must be set"));
            }
            Ok(PduOpcode::NopOut)
        }
        0x01 => Ok(PduOpcode::ScsiCommand),
        0x02 => {
            if bytes[1] & FLAG_FINAL == 0 {
                return Err(Error::InvalidPdu("task management F bit must be set"));
            }
            Ok(PduOpcode::ScsiTaskManagement)
        }
        0x04 => {
            // RFC 7143 11.10.2: a request with the C bit has the F bit clear.
            if bytes[1] & FLAG_FINAL != 0 && bytes[1] & FLAG_CONTINUE != 0 {
                return Err(Error::InvalidPdu("text request with both F and C bits"));
            }
            Ok(PduOpcode::TextRequest)
        }
        0x05 => Ok(PduOpcode::ScsiDataOut),
        0x06 => {
            if bytes[1] & FLAG_FINAL == 0 {
                return Err(Error::InvalidPdu("logout request F bit must be set"));
            }
            Ok(PduOpcode::LogoutRequest)
        }
        _ => Err(Error::InvalidPdu(UNSUPPORTED_OPCODE)),
    }
}

/// Data-segment length plus 0–3 pad bytes to a 4-byte boundary.
#[must_use]
pub const fn data_segment_padded_len(length: usize) -> usize {
    length.saturating_add((4 - (length % 4)) % 4)
}

/// Reads BHS `TotalAHSLength` (byte 4), in 4-byte words.
#[must_use]
pub fn total_ahs_length(bhs: &[u8]) -> u8 {
    if bhs.len() < 5 {
        return 0;
    }
    bhs[4]
}

fn encode_login_request(request: &LoginRequest) -> Result<Vec<u8>, Error> {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::LoginRequest as u8 | FLAG_IMMEDIATE;
    bhs[1] = pack_login_flags(
        request.transit,
        request.continue_login,
        request.current_stage,
        request.next_stage,
    );
    bhs[2] = request.version_max;
    bhs[3] = request.version_min;
    write_data_segment_length(&mut bhs, request.data_segment.len());
    bhs[8..14].copy_from_slice(&request.isid);
    write_u16_be(&mut bhs[14..16], request.tsih);
    write_u32_be(&mut bhs[16..20], request.itt);
    write_u16_be(&mut bhs[20..22], request.cid);
    write_u32_be(&mut bhs[24..28], request.cmd_sn);
    write_u32_be(&mut bhs[28..32], request.exp_stat_sn);

    Ok(append_data_segment(bhs, &request.data_segment))
}

fn encode_text_request(request: &TextRequest) -> Result<Vec<u8>, Error> {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::TextRequest as u8;
    if request.immediate {
        bhs[0] |= FLAG_IMMEDIATE;
    }
    bhs[1] = pack_text_flags(request.final_bit, request.continue_bit)?;
    write_data_segment_length(&mut bhs, request.data_segment.len());
    bhs[8..16].copy_from_slice(&request.lun);
    write_u32_be(&mut bhs[16..20], request.itt);
    write_u32_be(&mut bhs[20..24], request.ttt);
    write_u32_be(&mut bhs[24..28], request.cmd_sn);
    write_u32_be(&mut bhs[28..32], request.exp_stat_sn);
    Ok(append_data_segment(bhs, &request.data_segment))
}

fn encode_text_response(response: &TextResponse) -> Result<Vec<u8>, Error> {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::TextResponse as u8;
    bhs[1] = pack_text_flags(response.final_bit, response.continue_bit)?;
    write_data_segment_length(&mut bhs, response.data_segment.len());
    bhs[8..16].copy_from_slice(&response.lun);
    write_u32_be(&mut bhs[16..20], response.itt);
    write_u32_be(&mut bhs[20..24], response.ttt);
    write_u32_be(&mut bhs[24..28], response.stat_sn);
    write_u32_be(&mut bhs[28..32], response.exp_cmd_sn);
    write_u32_be(&mut bhs[32..36], response.max_cmd_sn);
    Ok(append_data_segment(bhs, &response.data_segment))
}

fn encode_logout_request(request: &LogoutRequest) -> Result<Vec<u8>, Error> {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::LogoutRequest as u8;
    if request.immediate {
        bhs[0] |= FLAG_IMMEDIATE;
    }
    bhs[1] = FLAG_FINAL | (request.reason & 0x7F);
    write_u32_be(&mut bhs[16..20], request.itt);
    write_u16_be(&mut bhs[20..22], request.cid);
    write_u32_be(&mut bhs[24..28], request.cmd_sn);
    write_u32_be(&mut bhs[28..32], request.exp_stat_sn);
    Ok(bhs.to_vec())
}

fn encode_logout_response(response: &LogoutResponse) -> Result<Vec<u8>, Error> {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::LogoutResponse as u8;
    bhs[1] = FLAG_FINAL;
    bhs[2] = response.response;
    write_u32_be(&mut bhs[16..20], response.itt);
    write_u32_be(&mut bhs[24..28], response.stat_sn);
    write_u32_be(&mut bhs[28..32], response.exp_cmd_sn);
    write_u32_be(&mut bhs[32..36], response.max_cmd_sn);
    write_u16_be(&mut bhs[40..42], response.time2wait);
    write_u16_be(&mut bhs[42..44], response.time2retain);
    Ok(bhs.to_vec())
}

fn encode_login_response(response: &LoginResponse) -> Result<Vec<u8>, Error> {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::LoginResponse as u8;
    bhs[1] = pack_login_flags(
        response.transit,
        response.continue_login,
        response.current_stage,
        response.next_stage,
    );
    bhs[2] = response.version_max;
    bhs[3] = response.version_active;
    write_data_segment_length(&mut bhs, response.data_segment.len());
    bhs[8..14].copy_from_slice(&response.isid);
    write_u16_be(&mut bhs[14..16], response.tsih);
    write_u32_be(&mut bhs[16..20], response.itt);
    write_u32_be(&mut bhs[24..28], response.stat_sn);
    write_u32_be(&mut bhs[28..32], response.exp_cmd_sn);
    write_u32_be(&mut bhs[32..36], response.max_cmd_sn);
    bhs[36] = response.status_class;
    bhs[37] = response.status_detail;

    Ok(append_data_segment(bhs, &response.data_segment))
}

fn decode_login_request(bytes: &[u8]) -> Result<Pdu, Error> {
    if bytes[0] & FLAG_IMMEDIATE == 0 {
        return Err(Error::InvalidPdu("login request must be immediate"));
    }

    let (transit, continue_login, current_stage, next_stage) = unpack_login_flags(bytes[1])?;
    let data_segment_length = read_data_segment_length(bytes)?;
    let data_segment = read_data_segment(bytes, data_segment_length)?;

    Ok(Pdu::LoginRequest(LoginRequest {
        transit,
        continue_login,
        current_stage,
        next_stage,
        version_max: bytes[2],
        version_min: bytes[3],
        isid: bytes[8..14].try_into().expect("ISID is six bytes"),
        tsih: read_u16_be(&bytes[14..16]),
        itt: read_u32_be(&bytes[16..20]),
        cid: read_u16_be(&bytes[20..22]),
        cmd_sn: read_u32_be(&bytes[24..28]),
        exp_stat_sn: read_u32_be(&bytes[28..32]),
        data_segment,
    }))
}

fn decode_login_response(bytes: &[u8]) -> Result<Pdu, Error> {
    let (transit, continue_login, current_stage, next_stage) = unpack_login_flags(bytes[1])?;
    let data_segment_length = read_data_segment_length(bytes)?;
    let data_segment = read_data_segment(bytes, data_segment_length)?;

    Ok(Pdu::LoginResponse(LoginResponse {
        transit,
        continue_login,
        current_stage,
        next_stage,
        version_max: bytes[2],
        version_active: bytes[3],
        isid: bytes[8..14].try_into().expect("ISID is six bytes"),
        tsih: read_u16_be(&bytes[14..16]),
        itt: read_u32_be(&bytes[16..20]),
        stat_sn: read_u32_be(&bytes[24..28]),
        exp_cmd_sn: read_u32_be(&bytes[28..32]),
        max_cmd_sn: read_u32_be(&bytes[32..36]),
        status_class: bytes[36],
        status_detail: bytes[37],
        data_segment,
    }))
}

fn decode_text_request(bytes: &[u8]) -> Result<Pdu, Error> {
    let (final_bit, continue_bit) = unpack_text_flags(bytes[1])?;
    let data_segment_length = read_data_segment_length(bytes)?;
    let data_segment = read_data_segment(bytes, data_segment_length)?;
    Ok(Pdu::TextRequest(TextRequest {
        immediate: bytes[0] & FLAG_IMMEDIATE != 0,
        final_bit,
        continue_bit,
        lun: bytes[8..16].try_into().expect("LUN is eight bytes"),
        itt: read_u32_be(&bytes[16..20]),
        ttt: read_u32_be(&bytes[20..24]),
        cmd_sn: read_u32_be(&bytes[24..28]),
        exp_stat_sn: read_u32_be(&bytes[28..32]),
        data_segment,
    }))
}

fn decode_text_response(bytes: &[u8]) -> Result<Pdu, Error> {
    let (final_bit, continue_bit) = unpack_text_flags(bytes[1])?;
    let data_segment_length = read_data_segment_length(bytes)?;
    let data_segment = read_data_segment(bytes, data_segment_length)?;
    Ok(Pdu::TextResponse(TextResponse {
        final_bit,
        continue_bit,
        lun: bytes[8..16].try_into().expect("LUN is eight bytes"),
        itt: read_u32_be(&bytes[16..20]),
        ttt: read_u32_be(&bytes[20..24]),
        stat_sn: read_u32_be(&bytes[24..28]),
        exp_cmd_sn: read_u32_be(&bytes[28..32]),
        max_cmd_sn: read_u32_be(&bytes[32..36]),
        data_segment,
    }))
}

fn decode_logout_request(bytes: &[u8]) -> Result<Pdu, Error> {
    if bytes[1] & FLAG_FINAL == 0 {
        return Err(Error::InvalidPdu("logout request F bit must be set"));
    }
    Ok(Pdu::LogoutRequest(LogoutRequest {
        immediate: bytes[0] & FLAG_IMMEDIATE != 0,
        reason: bytes[1] & 0x7F,
        itt: read_u32_be(&bytes[16..20]),
        cid: read_u16_be(&bytes[20..22]),
        cmd_sn: read_u32_be(&bytes[24..28]),
        exp_stat_sn: read_u32_be(&bytes[28..32]),
    }))
}

fn decode_logout_response(bytes: &[u8]) -> Result<Pdu, Error> {
    if bytes[1] & FLAG_FINAL == 0 {
        return Err(Error::InvalidPdu("logout response F bit must be set"));
    }
    Ok(Pdu::LogoutResponse(LogoutResponse {
        response: bytes[2],
        itt: read_u32_be(&bytes[16..20]),
        stat_sn: read_u32_be(&bytes[24..28]),
        exp_cmd_sn: read_u32_be(&bytes[28..32]),
        max_cmd_sn: read_u32_be(&bytes[32..36]),
        time2wait: read_u16_be(&bytes[40..42]),
        time2retain: read_u16_be(&bytes[42..44]),
    }))
}

fn pack_text_flags(final_bit: bool, continue_bit: bool) -> Result<u8, Error> {
    if final_bit && continue_bit {
        return Err(Error::InvalidPdu("text F and C bits must not both be set"));
    }
    let mut flags = 0u8;
    if final_bit {
        flags |= FLAG_FINAL;
    }
    if continue_bit {
        flags |= FLAG_CONTINUE;
    }
    Ok(flags)
}

fn unpack_text_flags(flags: u8) -> Result<(bool, bool), Error> {
    let final_bit = flags & FLAG_FINAL != 0;
    let continue_bit = flags & FLAG_CONTINUE != 0;
    if final_bit && continue_bit {
        return Err(Error::InvalidPdu("text F and C bits must not both be set"));
    }
    Ok((final_bit, continue_bit))
}

fn pack_login_flags(
    transit: bool,
    continue_login: bool,
    current_stage: LoginStage,
    next_stage: LoginStage,
) -> u8 {
    let mut flags = 0u8;
    if transit {
        flags |= FLAG_LOGIN_TRANSIT;
    }
    if continue_login {
        flags |= FLAG_LOGIN_CONTINUE;
    }
    flags |= (current_stage.code() << 2) & FLAG_LOGIN_CSG_MASK;
    flags |= next_stage.code() & FLAG_LOGIN_NSG_MASK;
    flags
}

fn unpack_login_flags(flags: u8) -> Result<(bool, bool, LoginStage, LoginStage), Error> {
    let transit = flags & FLAG_LOGIN_TRANSIT != 0;
    let continue_login = flags & FLAG_LOGIN_CONTINUE != 0;
    let current_stage = LoginStage::from_code((flags & FLAG_LOGIN_CSG_MASK) >> 2)?;
    let next_stage = LoginStage::from_code(flags & FLAG_LOGIN_NSG_MASK)?;
    Ok((transit, continue_login, current_stage, next_stage))
}

fn write_data_segment_length(bhs: &mut [u8; BHS_LENGTH], length: usize) {
    let length = u32::try_from(length).expect("data segment length fits in 24 bits");
    bhs[4] = 0;
    bhs[5] = ((length >> 16) & 0xFF) as u8;
    bhs[6] = ((length >> 8) & 0xFF) as u8;
    bhs[7] = (length & 0xFF) as u8;
}

fn read_data_segment_length(bytes: &[u8]) -> Result<usize, Error> {
    let length = ((bytes[5] as u32) << 16) | ((bytes[6] as u32) << 8) | (bytes[7] as u32);
    usize::try_from(length).map_err(|_| Error::InvalidPdu("data segment length overflow"))
}

fn read_data_segment(bytes: &[u8], length: usize) -> Result<Vec<u8>, Error> {
    let end = BHS_LENGTH
        .checked_add(length)
        .ok_or(Error::InvalidPdu("data segment length overflow"))?;
    if bytes.len() < end {
        return Err(Error::InvalidPdu("truncated data segment"));
    }
    Ok(bytes[BHS_LENGTH..end].to_vec())
}

fn append_data_segment(bhs: [u8; BHS_LENGTH], data_segment: &[u8]) -> Vec<u8> {
    let mut out = bhs.to_vec();
    out.extend_from_slice(data_segment);
    let pad = (4 - (data_segment.len() % 4)) % 4;
    out.resize(out.len() + pad, 0);
    out
}

fn write_u16_be(dst: &mut [u8], value: u16) {
    dst[0] = (value >> 8) as u8;
    dst[1] = (value & 0xFF) as u8;
}

fn write_u32_be(dst: &mut [u8], value: u32) {
    dst[0] = (value >> 24) as u8;
    dst[1] = (value >> 16) as u8;
    dst[2] = (value >> 8) as u8;
    dst[3] = (value & 0xFF) as u8;
}

fn read_u16_be(src: &[u8]) -> u16 {
    u16::from_be_bytes(src[0..2].try_into().expect("u16 is two bytes"))
}

fn read_u32_be(src: &[u8]) -> u32 {
    u32::from_be_bytes(src[0..4].try_into().expect("u32 is four bytes"))
}

#[cfg(test)]
mod tests;
