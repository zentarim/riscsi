//! iSCSI login key defaults and negotiated parameter types.
//!
//! Compile-time defaults follow ADR-0011, with digests in ADR-0012 and the
//! MaxRecvDataSegmentLength default in ADR-0042.

use std::ops::RangeInclusive;

use crate::text::parse_numerical_in;

/// ErrorRecoveryLevel riscsi negotiates (ADR-0011).
pub const ERROR_RECOVERY_LEVEL: u8 = 0;

/// Admissible `ErrorRecoveryLevel` values (RFC 7143 13.20).
pub const ERROR_RECOVERY_LEVEL_RANGE: RangeInclusive<u8> = 0..=2;

/// Admissible `MaxConnections` and `MaxOutstandingR2T` values (RFC 7143
/// 13.2, 13.17).
pub const CONNECTION_AND_R2T_COUNT_RANGE: RangeInclusive<u16> = 1..=u16::MAX;

/// `MaxConnections` until it is negotiated, the RFC 7143 default, and the
/// limit of a Discovery Session. A Normal Session offers the Target's
/// `max_tcp_connections` (ADR-0011, ADR-0090).
pub const MAX_CONNECTIONS: u16 = 1;

/// `DefaultTime2Wait` riscsi offers, in seconds (ADR-0011).
pub const DEFAULT_TIME2_WAIT: u16 = 2;

/// `DefaultTime2Retain` riscsi offers, in seconds: Session state is discarded
/// with the last Connection (ADR-0011).
pub const DEFAULT_TIME2_RETAIN: u16 = 0;

/// Largest `DefaultTime2Wait` or `DefaultTime2Retain` value (RFC 7143 13.15, 13.16).
pub const MAX_TIME2_SECONDS: u16 = 3600;

/// `InitialR2T` login key default (ADR-0011).
pub const INITIAL_R2T: bool = true;

/// `ImmediateData` until it is negotiated, the RFC 7143 13.11 default, so an
/// initiator that does not send the key has agreed Yes, unless the Target
/// offers No (ADR-0011, ADR-0103, ADR-0126).
pub const IMMEDIATE_DATA: bool = true;

/// `FirstBurstLength` in bytes until it is negotiated, the RFC 7143 13.14
/// default (ADR-0011).
pub const FIRST_BURST_LENGTH: u32 = 65_536;

/// `MaxBurstLength` in bytes until it is negotiated, the most a Discovery
/// login answers, and a Target's `max_burst_length` unless it is set
/// (ADR-0011).
pub const MAX_BURST_LENGTH: u32 = 262_144;

/// Admissible `FirstBurstLength` and `MaxBurstLength` values in bytes
/// (RFC 7143 13.13, 13.14).
pub const BURST_LENGTH_RANGE: RangeInclusive<u32> = 512..=16_777_215;

/// `MaxRecvDataSegmentLength` default in bytes (ADR-0042).
pub const MAX_RECV_DATA_SEGMENT_LENGTH: u32 = 262_144;

/// RFC 7143 default `MaxRecvDataSegmentLength` until the key is negotiated.
pub const LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH: u32 = 8_192;

/// Admissible `MaxRecvDataSegmentLength` values in bytes (RFC 7143 13.12).
pub const MAX_RECV_DATA_SEGMENT_LENGTH_RANGE: RangeInclusive<u32> = 512..=16_777_215;

/// A declared `MaxRecvDataSegmentLength`: a numerical-value (RFC 7143 6.1)
/// in 512 to 2^24 - 1, or `None`.
#[must_use]
pub fn parse_max_recv_data_segment_length(value: &str) -> Option<u32> {
    parse_numerical_in(value, &MAX_RECV_DATA_SEGMENT_LENGTH_RANGE)
}

/// `MaxOutstandingR2T`, the only value riscsi answers: one R2T at a time per
/// command (ADR-0011).
pub const MAX_OUTSTANDING_R2T: u16 = 1;

/// The `TaskReporting` values riscsi answers (RFC 7143 13.23, ADR-0011). It
/// fences every status 4.2.2.3.4 lists whatever value is agreed.
pub const TASK_REPORTING: [&str; 2] = ["RFC3720", "ResponseFence"];

/// `iSCSIProtocolLevel` of an implementation of RFC 7143 alone (RFC 7143
/// 13.24, RFC 7144 7.1.1).
pub const ISCSI_PROTOCOL_LEVEL: u8 = 1;

/// The Target Portal Group Tag of the Portal Group a Target has when it names
/// none, which holds every Running portal (RFC 7143 13.9).
pub const DEFAULT_TARGET_PORTAL_GROUP_TAG: u16 = 1;

/// Largest `iSCSIProtocolLevel` value (RFC 7144 7.1.1).
pub const MAX_ISCSI_PROTOCOL_LEVEL: u8 = 31;

/// Longest `X#NodeArchitecture` value in bytes (RFC 7143 13.26).
pub const MAX_NODE_ARCHITECTURE_LENGTH: usize = 255;

/// `DataPDUInOrder` login key default (ADR-0011).
pub const DATA_PDU_IN_ORDER: bool = true;

/// `DataSequenceInOrder` login key default (ADR-0011).
pub const DATA_SEQUENCE_IN_ORDER: bool = true;

/// Header or data digest negotiation option (ADR-0012).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Digest {
    /// No digest (`None` on the wire).
    None,
    /// CRC32C digest.
    Crc32c,
}

impl Digest {
    /// Wire name used in login key preference lists.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Crc32c => "CRC32C",
        }
    }

    /// Extra bytes after BHS or data segment when this digest is negotiated.
    #[must_use]
    pub const fn trailer_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32c => DIGEST_LENGTH,
        }
    }
}

/// CRC32C digest trailer length in bytes when digests are enabled.
pub const DIGEST_LENGTH: usize = 4;

/// BHS buffer length including Header-Digest when negotiated (no AHS).
#[must_use]
pub const fn bhs_buffer_len(header_digest: Digest) -> usize {
    crate::pdu::BHS_LENGTH + header_digest.trailer_len()
}

/// Data-segment buffer length including Data-Digest when negotiated (padding fits in-buffer).
#[must_use]
pub const fn data_buffer_len(mrdsl: usize, data_digest: Digest) -> usize {
    mrdsl + data_digest.trailer_len()
}

/// Wire length of one Data Segment read: 0 when DSL is 0, else padded DSL plus Data-Digest.
#[must_use]
pub const fn data_segment_read_len(dsl: usize, data_digest: Digest) -> usize {
    if dsl == 0 {
        0
    } else {
        crate::pdu::data_segment_padded_len(dsl) + data_digest.trailer_len()
    }
}

/// Supported digest options for both `HeaderDigest` and `DataDigest`.
pub const SUPPORTED_DIGESTS: &[Digest] = &[Digest::None, Digest::Crc32c];

/// Boolean login keys encoded as `Yes` / `No` on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginBool {
    Yes,
    No,
}

impl LoginBool {
    #[must_use]
    pub const fn from_bool(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }

    /// A Boolean key value: `Yes` or `No` (RFC 7143 5.1).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "Yes" => Some(Self::Yes),
            "No" => Some(Self::No),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yes => "Yes",
            Self::No => "No",
        }
    }
}

/// Target-side login parameters negotiated for a Session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginParameters {
    pub error_recovery_level: u8,
    pub header_digest: Digest,
    pub data_digest: Digest,
    pub max_connections: u16,
    pub default_time2_wait: u16,
    pub default_time2_retain: u16,
    pub initial_r2t: LoginBool,
    pub immediate_data: LoginBool,
    pub first_burst_length: u32,
    pub max_burst_length: u32,
    /// The MaxRecvDataSegmentLength this side declares: what it receives.
    pub max_recv_data_segment_length: u32,
    /// The MaxRecvDataSegmentLength the initiator declared, or the RFC
    /// default: the most this side sends in one data segment (RFC 7143
    /// 13.12).
    pub initiator_max_recv_data_segment_length: u32,
    pub data_pdu_in_order: LoginBool,
    pub data_sequence_in_order: LoginBool,
    /// The agreed `iSCSIProtocolLevel`: the RFC default 1 when the initiator
    /// does not send the key (RFC 7144 7.1.1).
    pub iscsi_protocol_level: u8,
}

impl Default for LoginParameters {
    fn default() -> Self {
        Self {
            error_recovery_level: ERROR_RECOVERY_LEVEL,
            header_digest: Digest::None,
            data_digest: Digest::None,
            max_connections: MAX_CONNECTIONS,
            default_time2_wait: DEFAULT_TIME2_WAIT,
            default_time2_retain: DEFAULT_TIME2_RETAIN,
            initial_r2t: LoginBool::from_bool(INITIAL_R2T),
            immediate_data: LoginBool::from_bool(IMMEDIATE_DATA),
            first_burst_length: FIRST_BURST_LENGTH,
            max_burst_length: MAX_BURST_LENGTH,
            max_recv_data_segment_length: MAX_RECV_DATA_SEGMENT_LENGTH,
            initiator_max_recv_data_segment_length: LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH,
            data_pdu_in_order: LoginBool::from_bool(DATA_PDU_IN_ORDER),
            data_sequence_in_order: LoginBool::from_bool(DATA_SEQUENCE_IN_ORDER),
            iscsi_protocol_level: ISCSI_PROTOCOL_LEVEL,
        }
    }
}

#[cfg(test)]
mod tests;
