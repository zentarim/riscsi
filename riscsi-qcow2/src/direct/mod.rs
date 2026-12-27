//! Direct I/O (ADR-0082): the alignment `O_DIRECT` asks of one file, and the
//! blocking reads and writes of an open, rounded out to it.

use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::FileExt;

/// What `O_DIRECT` requires of one file: the alignment of a buffer in memory
/// and of a file offset or length, in bytes. Both are powers of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectIoAlignment {
    pub memory: u32,
    pub offset: u32,
}

impl DirectIoAlignment {
    /// A file opened without `O_DIRECT`, which any buffer and offset suit.
    pub(crate) const BUFFERED: Self = Self {
        memory: 1,
        offset: 1,
    };

    /// Refuse a `size`, named by `name`, that is not a multiple of both
    /// alignments.
    ///
    /// Both alignments are powers of two, so I/O in whole pieces of a size
    /// that both divide, from a buffer aligned to that size, stays aligned.
    pub fn check(self, name: &str, size: u64) -> Result<(), String> {
        self.check_size(size, || format!("{name} {size}"))
    }

    /// As [`Self::check`], with the refusal naming the size as `subject`
    /// says.
    pub(crate) fn check_size(
        self,
        size: u64,
        subject: impl FnOnce() -> String,
    ) -> Result<(), String> {
        for (what, align) in [("offset", self.offset), ("memory", self.memory)] {
            if align != 0 && !size.is_multiple_of(u64::from(align)) {
                return Err(format!(
                    "{} is not a multiple of the direct I/O {what} alignment {align}",
                    subject()
                ));
            }
        }
        Ok(())
    }

    /// The offset alignment, in bytes, with 0 read as no alignment.
    pub(crate) fn offset_bytes(self) -> u64 {
        u64::from(self.offset.max(1))
    }

    fn memory_bytes(self) -> usize {
        self.memory.max(1) as usize
    }
}

/// The direct I/O alignment `statx` reports for `fd`, or `None` when the
/// kernel or the file system reports none.
pub fn direct_io_alignment(fd: &impl AsFd) -> Option<io::Result<DirectIoAlignment>> {
    // SAFETY: `statx` is plain integers, for which all zeroes is a valid value.
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open for the whole call, the empty path with
    // `AT_EMPTY_PATH` names that descriptor, and `stx` is a writable `statx`
    // that outlives the call.
    let status = unsafe {
        libc::statx(
            fd.as_fd().as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_DIOALIGN,
            &raw mut stx,
        )
    };
    if status != 0 {
        return Some(Err(io::Error::last_os_error()));
    }
    if stx.stx_mask & libc::STATX_DIOALIGN == 0 || stx.stx_dio_offset_align == 0 {
        return None;
    }
    Some(Ok(DirectIoAlignment {
        memory: stx.stx_dio_mem_align,
        offset: stx.stx_dio_offset_align,
    }))
}

/// Read `len` bytes at `offset` of a file with `alignment`, through one read
/// of the aligned range around them. Fails as `read_exact_at` does when the
/// file ends first.
pub(crate) fn read_at(
    file: &File,
    alignment: DirectIoAlignment,
    offset: u64,
    len: usize,
) -> io::Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let (start, end) = around(alignment, offset, len)?;
    let mut buf = AlignedBuf::new(span(start, end)?, alignment.memory_bytes())?;
    let skip = span(start, offset)?;
    if fill(file, alignment, start, buf.as_mut_slice())? < skip + len {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "failed to fill whole buffer",
        ));
    }
    Ok(buf.as_slice()[skip..skip + len].to_vec())
}

/// Write `bytes` at `offset` of a file with `alignment`, through one write
/// of the aligned range around them. When they do not fill that range, the
/// range is read first, so the rest of it keeps what the file held; a part
/// past the end of the file is written as zeros.
pub(crate) fn write_at(
    file: &File,
    alignment: DirectIoAlignment,
    offset: u64,
    bytes: &[u8],
) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let (start, end) = around(alignment, offset, bytes.len())?;
    let mut buf = AlignedBuf::new(span(start, end)?, alignment.memory_bytes())?;
    let skip = span(start, offset)?;
    if skip != 0 || buf.as_slice().len() != bytes.len() {
        fill(file, alignment, start, buf.as_mut_slice())?;
    }
    buf.as_mut_slice()[skip..skip + bytes.len()].copy_from_slice(bytes);
    file.write_all_at(buf.as_slice(), start)
}

/// The range of whole alignment units that holds `len` bytes at `offset`.
fn around(alignment: DirectIoAlignment, offset: u64, len: usize) -> io::Result<(u64, u64)> {
    let unit = alignment.offset_bytes();
    let end = u64::try_from(len)
        .ok()
        .and_then(|len| offset.checked_add(len))
        .and_then(|end| end.checked_next_multiple_of(unit))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "I/O range overflows"))?;
    Ok((offset - offset % unit, end))
}

fn span(from: u64, to: u64) -> io::Result<usize> {
    usize::try_from(to - from)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "I/O range is too long"))
}

/// Read into `buf` from `offset` until it is full or the file ends, and
/// return how many bytes came. A direct read comes back short only at the
/// end of the file, and the rest could not be asked for at an unaligned
/// offset or address, so a short read that leaves either unaligned ends it.
fn fill(
    file: &File,
    alignment: DirectIoAlignment,
    offset: u64,
    buf: &mut [u8],
) -> io::Result<usize> {
    let unit = alignment
        .offset_bytes()
        .max(alignment.memory_bytes() as u64);
    let mut got = 0;
    while got < buf.len() {
        match file.read_at(&mut buf[got..], offset + got as u64) {
            Ok(0) => break,
            Ok(read) => {
                got += read;
                if !(got as u64).is_multiple_of(unit) {
                    break;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(got)
}

/// `len` zero bytes at an address `align` divides, inside a heap buffer
/// `align - 1` bytes longer.
struct AlignedBuf {
    bytes: Vec<u8>,
    start: usize,
    len: usize,
}

impl AlignedBuf {
    fn new(len: usize, align: usize) -> io::Result<Self> {
        let too_long = || io::Error::new(ErrorKind::InvalidInput, "I/O buffer is too long");
        let bytes = vec![0_u8; len.checked_add(align - 1).ok_or_else(too_long)?];
        let start = bytes.as_ptr().align_offset(align);
        if start >= align {
            return Err(io::Error::other("no aligned I/O buffer"));
        }
        Ok(Self { bytes, start, len })
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[self.start..self.start + self.len]
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes[self.start..self.start + self.len]
    }
}

#[cfg(test)]
mod tests;
