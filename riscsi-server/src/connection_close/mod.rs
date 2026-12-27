//! What every Session type says when it closes a Connection: how loud the
//! line is, and the header faults that end a Connection wherever they arrive
//! (ADR-0143).

use std::fmt;

/// How loud the line of a close is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseLevel {
    /// No line: the initiator closed the TCP connection or logged out.
    Silent,
    /// The socket failed, as it does when the peer resets the connection.
    Debug,
    /// The initiator provoked the close.
    Warn,
    /// riscsi failed.
    Error,
}

impl CloseLevel {
    /// The log level of the line, or `None` for no line.
    #[must_use]
    pub const fn log_level(self) -> Option<log::Level> {
        match self {
            Self::Silent => None,
            Self::Debug => Some(log::Level::Debug),
            Self::Warn => Some(log::Level::Warn),
            Self::Error => Some(log::Level::Error),
        }
    }
}

/// A PDU header the Connection cannot take (RFC 7143 7.8, 11.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderFault {
    Digest,
    /// A BHS that breaks a rule of RFC 7143 section 11.
    Bhs {
        opcode: u8,
        reason: &'static str,
    },
    /// A BHS that RFC 7143 allows and riscsi does not take: an Additional
    /// Header Segment, or an opcode it does not serve.
    Unsupported {
        opcode: u8,
        reason: &'static str,
    },
    OverLimit {
        length: usize,
        limit: usize,
    },
}

impl fmt::Display for HeaderFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Digest => formatter.write_str("Header-Digest does not match the header"),
            Self::Bhs { opcode, reason } | Self::Unsupported { opcode, reason } => {
                write!(formatter, "invalid PDU (opcode 0x{opcode:02x}): {reason}")
            }
            Self::OverLimit { length, limit } => write!(
                formatter,
                "data segment of {length} bytes exceeds MaxRecvDataSegmentLength {limit}"
            ),
        }
    }
}

impl HeaderFault {
    /// The fault of a BHS that `reason` refuses.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn of_bhs(opcode: u8, reason: &'static str) -> Self {
        if reason == riscsi_iscsi::UNSUPPORTED_AHS || reason == riscsi_iscsi::UNSUPPORTED_OPCODE {
            Self::Unsupported { opcode, reason }
        } else {
            Self::Bhs { opcode, reason }
        }
    }
}

impl std::error::Error for HeaderFault {}

#[cfg(test)]
mod tests;
