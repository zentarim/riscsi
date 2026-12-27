//! Why a ring call was refused.

use std::fmt;
use std::io;
use std::os::fd::OwnedFd;

use super::buffer::Buffer;
use super::pending::Held;
use super::region::BufferError;
use super::table::TableError;

/// Region registration or unregistration failed.
#[derive(Debug)]
pub enum RegionError {
    /// The maximum region count is reached.
    TableFull,
    OutOfMemory,
    UnknownRegion,
    /// A buffer of the region is checked out or in flight.
    Busy,
    /// The kernel refused the fixed-buffer update.
    Io(io::Error),
}

impl fmt::Display for RegionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TableFull => write!(formatter, "maximum region count reached"),
            Self::OutOfMemory => write!(formatter, "region memory allocation failed"),
            Self::UnknownRegion => write!(formatter, "unknown region"),
            Self::Busy => write!(formatter, "region has buffers checked out or in flight"),
            Self::Io(err) => write!(formatter, "fixed-buffer registration: {err}"),
        }
    }
}

impl std::error::Error for RegionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<TableError> for RegionError {
    fn from(value: TableError) -> Self {
        match value {
            TableError::Full => Self::TableFull,
            TableError::OutOfMemory => Self::OutOfMemory,
            TableError::UnknownRegion => Self::UnknownRegion,
            TableError::Busy => Self::Busy,
        }
    }
}

/// Checkout failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckoutError {
    UnknownRegion,
    /// Every buffer of the region is checked out or in flight.
    Exhausted,
}

impl fmt::Display for CheckoutError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownRegion => write!(formatter, "unknown region"),
            Self::Exhausted => write!(formatter, "region exhausted"),
        }
    }
}

impl std::error::Error for CheckoutError {}

/// Giving a buffer back failed; the handle is returned so it is not lost.
#[derive(Debug)]
pub struct ReturnError {
    pub(crate) error: BufferError,
    pub buffer: Buffer,
}

impl fmt::Display for ReturnError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "give back {:?}: {}", self.buffer, self.error)
    }
}

impl std::error::Error for ReturnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// A schedule call was refused; nothing was queued and the buffers come back.
#[derive(Debug)]
pub struct ScheduleError {
    /// The submission queue was full and flushing it failed.
    pub error: io::Error,
    /// The operation's buffers.
    pub(crate) held: Held,
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "schedule refused: submit: {}", self.error)
    }
}

impl std::error::Error for ScheduleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// [`super::RingCore::schedule_close`] did not queue the close; the descriptor
/// is still open.
#[derive(Debug)]
pub struct CloseError {
    /// Why the submission queue refused the entry.
    pub kind: io::Error,
    /// The descriptor that was offered. It has not been closed.
    pub fd: OwnedFd,
}

impl fmt::Display for CloseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "schedule close refused: {}", self.kind)
    }
}

impl std::error::Error for CloseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.kind)
    }
}

/// Waiting for the next Ring event failed.
#[derive(Debug)]
pub enum WaitError {
    /// Nothing is queued or in flight; waiting would block forever.
    Idle,
    /// Submitting or waiting on the ring failed.
    Io(io::Error),
}

impl fmt::Display for WaitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle => write!(formatter, "no operation queued or in flight"),
            Self::Io(err) => write!(formatter, "ring wait: {err}"),
        }
    }
}

impl std::error::Error for WaitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Idle => None,
        }
    }
}

/// Aborting an in-flight operation failed.
#[derive(Debug)]
pub enum AbortError {
    /// Not a live in-flight operation (unknown, already delivered, or stale).
    Unknown,
    /// Queuing the abort request failed.
    Io(io::Error),
}

impl fmt::Display for AbortError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => write!(formatter, "operation is not in flight"),
            Self::Io(err) => write!(formatter, "abort submit: {err}"),
        }
    }
}

impl std::error::Error for AbortError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Unknown => None,
        }
    }
}

#[cfg(test)]
mod tests;
