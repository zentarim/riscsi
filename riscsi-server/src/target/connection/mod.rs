//! Connection identity handed from Main to a Target after Normal login.

use std::os::fd::OwnedFd;

use riscsi_iscsi::Digest;

use super::nop::NopConfig;

/// How the Target addresses one Connection: that Session's TSIH plus the wire CID.
///
/// The CID is unique within the Session. The same CID may be in use on another
/// Session of this Target. TSIH 0 is never assigned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionAddress {
    pub tsih: u16,
    pub cid: u16,
}

impl std::fmt::Display for ConnectionAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "TSIH {} CID {}", self.tsih, self.cid)
    }
}

/// Payload for adding an authenticated Connection after Normal login.
#[derive(Debug)]
pub struct IncomingConnection {
    /// Wire CID, unique within the Session.
    pub cid: u16,
    /// Target-assigned TSIH for this Session.
    pub tsih: u16,
    pub target_name: String,
    /// InitiatorName of this Session.
    pub initiator_name: String,
    /// ISID of this Session.
    pub isid: [u8; 6],
    /// The Target Portal Group Tag of the Portal Group that accepted the
    /// login: with the Initiator port, it names the I_T nexus.
    pub tpgt: u16,
    /// Migrated TCP socket fd from Main login handoff (ADR-0040).
    pub stream: OwnedFd,
    /// Negotiated HeaderDigest for this Connection.
    pub header_digest: Digest,
    /// Negotiated DataDigest for this Connection.
    pub data_digest: Digest,
    /// The MaxRecvDataSegmentLength this side declared: the smaller of the
    /// Target's and the initiator's.
    pub max_recv_data_segment_length: usize,
    /// The MaxRecvDataSegmentLength the initiator declared: the most this
    /// side sends in one data segment (RFC 7143 13.12).
    pub initiator_max_recv_data_segment_length: usize,
    /// Next StatSN to put on a status PDU.
    pub stat_sn: u32,
    /// The CmdSN of a leading login, which the Session expects next. A
    /// non-leading login takes the Session's instead.
    pub exp_cmd_sn: u32,
    /// The MaxConnections a leading login negotiated for its Session.
    pub max_connections: u16,
    /// The MaxBurstLength a leading login negotiated for its Session. A
    /// non-leading login takes the Session's instead.
    pub max_burst_length: u32,
    /// The ImmediateData a leading login agreed for its Session (ADR-0103).
    /// A non-leading login takes the Session's instead.
    pub immediate_data: bool,
    /// The FirstBurstLength a leading login agreed for its Session. A
    /// non-leading login takes the Session's instead.
    pub first_burst_length: u32,
    /// The `iSCSIProtocolLevel` a leading login agreed for its Session. A
    /// non-leading login takes the Session's instead.
    pub iscsi_protocol_level: u8,
    /// The CHAP name the login authenticated, or `None` for
    /// `AuthMethod=None`. A non-leading login must bring its Session's
    /// (ADR-0130).
    pub chap_name: Option<String>,
    /// The NOP-In settings of the portal that accepted the Connection, as
    /// they were at accept (ADR-0148).
    pub nop: NopConfig,
}

impl IncomingConnection {
    /// The Target address of this Connection.
    #[must_use]
    pub const fn address(&self) -> ConnectionAddress {
        ConnectionAddress {
            tsih: self.tsih,
            cid: self.cid,
        }
    }

    /// Test/helper constructor with digest/MRDSL defaults (`None` digests).
    ///
    /// The TSIH is 1. Callers that add a second Connection must set another TSIH.
    #[cfg(test)]
    #[must_use]
    pub fn with_defaults(cid: u16, target_name: impl Into<String>, stream: OwnedFd) -> Self {
        Self {
            cid,
            tsih: 1,
            target_name: target_name.into(),
            initiator_name: "iqn.example:init".into(),
            isid: [0; 6],
            tpgt: riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG,
            stream,
            header_digest: Digest::None,
            data_digest: Digest::None,
            max_recv_data_segment_length: riscsi_iscsi::MAX_RECV_DATA_SEGMENT_LENGTH as usize,
            initiator_max_recv_data_segment_length: riscsi_iscsi::MAX_RECV_DATA_SEGMENT_LENGTH
                as usize,
            stat_sn: 0,
            exp_cmd_sn: 0,
            max_connections: riscsi_iscsi::MAX_CONNECTIONS,
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            immediate_data: riscsi_iscsi::IMMEDIATE_DATA,
            first_burst_length: riscsi_iscsi::FIRST_BURST_LENGTH,
            iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
            chap_name: None,
            nop: NopConfig::default(),
        }
    }
}
