//! iSCSI PDU, login, and session protocol machinery.
//!
//! # Protocol execution topology (ADR-0001)
//!
//! Each Connection's protocol path must not perform blocking Block Device I/O.
//! A guest read, write, flush, or unmap is a task-owned transfer (ADR-0057).
//!
//! ## Threads
//!
//! - **Main runtime**: Tokio `current_thread` runtime owning control accept,
//!   the Main multiplex over Running portals, **short-lived login tasks**, and
//!   **Discovery Sessions** (no Block Device I/O).
//! - **Target thread**: one OS thread per Target. After Normal login succeeds,
//!   an `OwnedFd` is handed off to that Target thread (ADR-0040,
//!   ADR-0001). The Connection slot schedules socket reads and writes there.
//!   A Session on the Target holds its Connections, up to the MaxConnections
//!   its leading login negotiated (ADR-0011, ADR-0090).
//!
//! ## Login handoff
//!
//! 1. Portal accept on the Main runtime yields a TCP socket.
//! 2. Main spawns a short-lived login task for that socket.
//! 3. The Login task returns a Login completion. Main converts a Normal
//!    success `tokio::net::TcpStream` to an `OwnedFd` and enqueues it on
//!    that Target's command channel. The Target schedules socket I/O on its
//!    ring (ADR-0040 / ADR-0001). `AddConnection` adopts the fd and the two
//!    PDU Buffer regions.
//! 4. Discovery Sessions remain on the Main runtime (Main spawns the task).
//! 5. On failure, the Login task closes the socket and returns Failed.
//!
//! Login dispatch takes the Control turn before it looks up a running Target
//! (ADR-0044).

pub mod acl;
pub mod chap;
mod crc32c;
pub mod error;
pub mod keys;
pub mod login;
pub mod name;
pub mod pdu;
pub mod session;
pub mod text;

pub use acl::InitiatorAcl;
pub use chap::{
    CHALLENGE_LEN, ChapAlgorithm, ChapChallenge, ChapCredential, ChapCredentials, ChapDirection,
    ChapScope, ChapSecret, check_distinct, responses_match,
};
pub use crc32c::{crc32c, digest_trailer};
pub use error::Error;
pub use keys::{
    DATA_PDU_IN_ORDER, DATA_SEQUENCE_IN_ORDER, DEFAULT_TARGET_PORTAL_GROUP_TAG, DIGEST_LENGTH,
    Digest, ERROR_RECOVERY_LEVEL, FIRST_BURST_LENGTH, IMMEDIATE_DATA, INITIAL_R2T,
    ISCSI_PROTOCOL_LEVEL, LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH, LoginBool, LoginParameters,
    MAX_BURST_LENGTH, MAX_CONNECTIONS, MAX_RECV_DATA_SEGMENT_LENGTH,
    MAX_RECV_DATA_SEGMENT_LENGTH_RANGE, SUPPORTED_DIGESTS, bhs_buffer_len, data_buffer_len,
    data_segment_read_len, parse_max_recv_data_segment_length,
};
pub use login::{
    LoginChunk, LoginConfigSnapshot, LoginPayloadSplit, LoginPhase, LoginRefusal,
    LoginStateMachine, LoginStep, LoginSuccess,
};
pub use name::{MAX_ISCSI_NAME_LENGTH, check_iscsi_name};
pub use pdu::{
    BHS_LENGTH, ISCSI_VERSION, LoginRequest, LoginResponse, LoginStage, LogoutRequest,
    LogoutResponse, Pdu, PduOpcode, R2tBurst, REJECT_REASON_COMMAND_NOT_SUPPORTED,
    REJECT_REASON_DATA_DIGEST, REJECT_REASON_INVALID_PDU_FIELD, REJECT_REASON_PROTOCOL_ERROR,
    REJECT_REASON_TOO_MANY_IMMEDIATE_COMMANDS, RESERVED_TTT, Residual,
    STATUS_CLASS_INITIATOR_ERROR, STATUS_CLASS_SUCCESS, STATUS_CLASS_TARGET_ERROR,
    STATUS_DETAIL_AUTH_FAILED, STATUS_DETAIL_AUTHORIZATION_FAILED, STATUS_DETAIL_MISC,
    STATUS_DETAIL_MISSING_FIELDS, STATUS_DETAIL_OUT_OF_RESOURCES,
    STATUS_DETAIL_SESSION_DOES_NOT_EXIST, STATUS_DETAIL_TGT_NOT_FOUND,
    STATUS_DETAIL_TOO_MANY_CONNECTIONS, STATUS_DETAIL_VERSION_MISMATCH, ScsiResponsePdu,
    ScsiStatusFields, TMF_ABORT_TASK, TMF_ABORT_TASK_SET, TMF_CLEAR_TASK_SET,
    TMF_FUNCTION_COMPLETE, TMF_FUNCTION_REJECTED, TMF_LOGICAL_UNIT_RESET, TMF_LUN_DOES_NOT_EXIST,
    TMF_NOT_SUPPORTED, TMF_REASSIGNMENT_NOT_SUPPORTED, TMF_TARGET_COLD_RESET,
    TMF_TARGET_WARM_RESET, TMF_TASK_DOES_NOT_EXIST, TMF_TASK_REASSIGN, TaskAttribute, TextRequest,
    TextResponse, UNSUPPORTED_AHS, UNSUPPORTED_OPCODE, UnservedOpcode, bhs_cmd_sn,
    bhs_data_segment_length, bhs_exp_stat_sn, bhs_final, bhs_immediate, bhs_itt, bhs_lun,
    bhs_opcode, data_segment_padded_len, decode_pdu, encode_data_in, encode_nop_in, encode_pdu,
    encode_r2t, encode_reject, encode_scsi_response, encode_task_management_response,
    nop_in_advances_stat_sn, nop_in_echo_len, nop_out_ttt, opcode_name, scsi_command_cdb,
    scsi_command_expected_data_transfer_length, scsi_command_read, scsi_command_task_attribute,
    scsi_command_write, scsi_data_out_buffer_offset, scsi_data_out_data_sn, scsi_data_out_ttt,
    tmf_function, tmf_ref_cmd_sn, tmf_referenced_task_tag, total_ahs_length,
    validate_ffp_initiator_bhs,
};
pub use session::SessionKind;
pub use text::{
    CompleteRequest, ECHOED_MAX_BYTES, Echoed, KeyAnswer, KeyAnswerCause, MAX_REQUEST_TEXT,
    NOT_UNDERSTOOD, REJECT, Received, SequenceCause, SequenceRefusal, TextChunk, TextContinuation,
    TextKey, TextKeys, TextNegotiation, TextPart, TextRequestHeader, not_understood, reject,
    split_preference_list,
};
