//! What a read or write moves: a range of one buffer, which way, and where on
//! the descriptor.

use std::fmt;

use super::buffer::Buffer;

/// Which way a transfer moves bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    Read,
    Write,
}

/// Where a transfer reads or writes on its descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Offset {
    /// Byte position on a seekable file.
    At(u64),
    /// No position: a stream descriptor.
    Stream,
}

impl Offset {
    /// The SQE `off` field: `-1` tells the kernel to use no explicit position.
    pub(crate) fn wire(self) -> u64 {
        match self {
            Self::At(position) => position,
            Self::Stream => u64::MAX,
        }
    }
}

/// Which thread issues a read or write of a seekable file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Issue {
    /// The thread that enters the ring issues it, inside `io_uring_enter`.
    /// The kernel hands it to an I/O worker only when it would block.
    Inline,
    /// An I/O worker issues it (`IOSQE_ASYNC`), so the ring's thread does not.
    /// Its completion still runs on the ring's thread.
    Worker,
}

/// The bytes of a read or write: a range of one checked-out buffer.
///
/// Built only in a valid shape: a non-zero length that fits the buffer. After a
/// short completion of `k` bytes, rebuild with the same buffer, `offset + k`,
/// and `len - k`.
///
/// The range is kept as `u32`s, which every range of a buffer fits, so that a
/// `Transfer` is 32 bytes.
#[derive(Debug)]
pub struct Transfer {
    pub(super) buffer: Buffer,
    pub(super) offset: u32,
    pub(super) len: u32,
}

impl Transfer {
    /// `len` bytes starting `offset` bytes into `buffer`.
    #[inline]
    pub fn new(buffer: Buffer, offset: usize, len: usize) -> Result<Self, TransferError> {
        match check_range(buffer.len_u32(), offset, len) {
            Ok((offset, len)) => Ok(Self {
                buffer,
                offset,
                len,
            }),
            Err(kind) => Err(TransferError { kind, buffer }),
        }
    }

    /// The whole of one buffer.
    #[must_use]
    pub fn whole(buffer: Buffer) -> Self {
        let len = buffer.len_u32();
        Self {
            buffer,
            offset: 0,
            len,
        }
    }

    /// Take the buffer back without scheduling.
    #[must_use]
    pub fn into_buffer(self) -> Buffer {
        self.buffer
    }

    /// The buffer the range lies in.
    #[must_use]
    pub fn buffer(&self) -> &Buffer {
        &self.buffer
    }

    /// Where the range starts in its buffer.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset as usize
    }

    /// How many bytes the range holds, never zero.
    #[must_use]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// The range, as the kernel reads it from a `msghdr`.
    pub(crate) fn iovec(&self) -> libc::iovec {
        libc::iovec {
            iov_base: self
                .buffer
                .ptr()
                .as_ptr()
                .wrapping_add(self.offset as usize)
                .cast(),
            iov_len: self.len as usize,
        }
    }
}

/// The range as `u32`s: a range that fits a buffer fits them, since a
/// buffer's length is one.
#[inline]
fn check_range(capacity: u32, offset: usize, len: usize) -> Result<(u32, u32), RangeError> {
    if len == 0 {
        return Err(RangeError::ZeroLength);
    }
    if let (Ok(offset), Ok(len)) = (u32::try_from(offset), u32::try_from(len))
        && offset.checked_add(len).is_some_and(|end| end <= capacity)
    {
        return Ok((offset, len));
    }
    Err(RangeError::OutOfRange {
        offset,
        len,
        capacity: capacity as usize,
    })
}

/// A byte range does not fit its buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RangeError {
    ZeroLength,
    OutOfRange {
        offset: usize,
        len: usize,
        capacity: usize,
    },
}

impl fmt::Display for RangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroLength => write!(formatter, "transfer length must be non-zero"),
            Self::OutOfRange {
                offset,
                len,
                capacity,
            } => write!(
                formatter,
                "transfer offset {offset} + len {len} exceeds buffer capacity {capacity}"
            ),
        }
    }
}

impl std::error::Error for RangeError {}

/// A [`Transfer`] was refused; the buffer comes back untouched.
#[derive(Debug)]
pub struct TransferError {
    pub(crate) kind: RangeError,
    /// The offered buffer.
    pub buffer: Buffer,
}

impl fmt::Display for TransferError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid transfer: {}", self.kind)
    }
}

impl std::error::Error for TransferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.kind)
    }
}

#[cfg(test)]
mod tests;
