//! Task-owned guest transfer (ADR-0057).
//!
//! One logical-block read, write, flush, or unmap builds at most one ring
//! operation at a time. Its owner polls the transfer first with no
//! completion, then awaits each operation and passes its [`Completion`] back
//! until the transfer finishes. The operation submits on its first poll.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use uring::{Buffer, Buffers, Completion, IORing, Issue, OpFut, Transfer, TransferError};

use crate::error::Error;

/// What a transfer did on one poll.
#[derive(Debug)]
pub enum TransferStep {
    /// One ring operation, not yet submitted. A read or write completes with
    /// its byte count, which may be short, and its buffer; an fsync or
    /// fallocate with `0` and no buffer.
    Pending(OpFut<Completion>),
    /// The logical-block read, write, flush, or unmap is done.
    Finished,
    /// An unmap is done and its range reads zeros, but the host refused to
    /// take back some of the space, for this reason first (ADR-0150).
    Unpunched(io::Error),
}

/// Cursor for one guest read, write, flush, or unmap. The command's task owns
/// it.
pub trait MediumTransfer {
    /// Advance the transfer. `done` is `None` on the first poll and the
    /// completion of the operation it last built on every later one.
    fn poll(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error>;

    /// Buffers still held by the transfer, guest buffer first.
    fn take_all(&mut self) -> Buffers;

    /// The owner stops polling, after the last operation
    /// completed with `last`, so nothing is in flight. The transfer drops any
    /// state it holds on the Block Device, and an fsync of its own that ran
    /// still counts (ADR-0124).
    fn abandon(&mut self, _last: &io::Result<usize>) {}
}

impl std::fmt::Debug for dyn MediumTransfer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MediumTransfer")
    }
}

/// How many bytes of an in-flight range remain after one completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Consumed {
    /// The operation transferred nothing while bytes were still due.
    Failed,
    /// `remaining` bytes arrived.
    Done,
    /// `transferred` bytes arrived; the caller resumes the rest.
    Resume(usize),
}

pub(crate) fn consume(remaining: usize, transferred: usize) -> Consumed {
    if transferred == 0 && remaining > 0 {
        Consumed::Failed
    } else if transferred >= remaining {
        Consumed::Done
    } else {
        Consumed::Resume(transferred)
    }
}

/// The ring transfer a backend built, or an error once its buffer is back
/// on `ring`.
pub(crate) fn map_transfer(
    ring: &IORing,
    result: Result<Transfer, TransferError>,
) -> Result<Transfer, Error> {
    match result {
        Ok(transfer) => Ok(transfer),
        Err(error) => {
            let message = error.to_string();
            ring.give_back(error.buffer);
            Err(Error::InvalidIo(message))
        }
    }
}

/// A read or write of one buffer range at one file position, resumed after a
/// short completion.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Span {
    pub position: u64,
    pub buf_off: usize,
    pub left: usize,
    pub write: bool,
}

impl Span {
    /// Submit the bytes still due from `buffer` to `fd`.
    pub(crate) fn submit(
        &self,
        ring: &IORing,
        fd: RawFd,
        buffer: Buffer,
    ) -> Result<OpFut<Completion>, Error> {
        let transfer = map_transfer(ring, Transfer::new(buffer, self.buf_off, self.left))?;
        let op = if self.write {
            ring.write_at(fd, self.position, Issue::Inline, transfer)
        } else {
            ring.read_at(fd, self.position, Issue::Inline, transfer)
        };
        Ok(op.into_completion())
    }

    /// Count `transferred` bytes. True when no bytes are left.
    pub(crate) fn advance(&mut self, transferred: usize) -> Result<bool, Error> {
        match consume(self.left, transferred) {
            Consumed::Failed => Err(Error::InvalidIo("short transfer made no progress".into())),
            Consumed::Done => {
                self.left = 0;
                Ok(true)
            }
            Consumed::Resume(got) => {
                self.position += got as u64;
                self.buf_off += got;
                self.left -= got;
                Ok(false)
            }
        }
    }
}

/// The Raw File or the QCOW2 Overlay among the Target's descriptors.
pub(crate) fn first_fd(fds: &[OwnedFd]) -> Result<RawFd, Error> {
    fds.first()
        .map(AsRawFd::as_raw_fd)
        .ok_or_else(|| Error::InvalidIo("the Block Device has no descriptor".into()))
}

/// The `fallocate(2)` mode that makes a range of a Raw File or a Host Block
/// Device read zeros: a punch gives its space back to the host, and a
/// zero-range keeps it (ADR-0150).
pub(crate) const fn unmap_mode(punch_holes: bool) -> i32 {
    let how = if punch_holes {
        libc::FALLOC_FL_PUNCH_HOLE
    } else {
        libc::FALLOC_FL_ZERO_RANGE
    };
    how | libc::FALLOC_FL_KEEP_SIZE
}

#[cfg(test)]
mod tests;
