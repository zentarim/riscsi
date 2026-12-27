//! Why a Discovery Session closes its Connection, and the level its line is
//! logged at (ADR-0143).

use std::fmt;
use std::io;

use crate::connection_close::{CloseLevel, HeaderFault};

/// Why the Connection of a Discovery Session closes.
#[derive(Debug)]
pub enum DiscoveryClose {
    Header(HeaderFault),
    /// A Text or Logout Request that does not decode.
    Undecodable {
        pdu: &'static str,
        error: String,
    },
    /// The normal end of a Logout that closes the Session.
    LoggedOut,
    PeerClosed,
    Receive(io::Error),
    Send(io::Error),
    /// The socket could not say where the Connection arrived.
    Socket(io::Error),
    Internal(&'static str),
}

impl DiscoveryClose {
    #[must_use]
    pub const fn level(&self) -> CloseLevel {
        match self {
            Self::PeerClosed | Self::LoggedOut => CloseLevel::Silent,
            Self::Receive(_) | Self::Send(_) | Self::Socket(_) => CloseLevel::Debug,
            Self::Internal(_) => CloseLevel::Error,
            Self::Header(_) | Self::Undecodable { .. } => CloseLevel::Warn,
        }
    }
}

impl fmt::Display for DiscoveryClose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(fault) => write!(formatter, "{fault}"),
            Self::Undecodable { pdu, error } => write!(formatter, "{pdu} refused: {error}"),
            Self::LoggedOut => formatter.write_str("the Logout closed it"),
            Self::PeerClosed => formatter.write_str("the initiator closed the TCP connection"),
            Self::Receive(error) => write!(formatter, "receive failed: {error}"),
            Self::Send(error) => write!(formatter, "send failed: {error}"),
            Self::Socket(error) => write!(formatter, "socket address unknown: {error}"),
            Self::Internal(what) => write!(formatter, "internal error: {what}"),
        }
    }
}

#[cfg(test)]
mod tests;
