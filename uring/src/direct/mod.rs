//! [`send_direct`]: a socket send that the calling thread makes itself, beside
//! the ring.

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd};

use crate::ring::{MAX_SEND_RANGES, Transfer};

/// Send `ranges`, in that order, on the stream socket `fd` with one
/// `sendmsg`, which never waits for room.
///
/// Returns how many bytes of all of them together the socket took, which may
/// be short, and is 0 when it had no room at all. The bytes are copied before
/// this returns, so the ranges stay the caller's. `ranges` holds 1 to
/// [`MAX_SEND_RANGES`]; any other count fails with `EINVAL`. A peer that has
/// gone fails it with `EPIPE`, and no signal is raised.
pub fn send_direct(fd: BorrowedFd<'_>, ranges: &[Transfer]) -> io::Result<usize> {
    send_with(fd, ranges, 0)
}

/// [`send_direct`] of bytes that more follows at once: TCP holds back a last
/// segment that is not full, for what follows to fill it.
pub fn send_direct_more(fd: BorrowedFd<'_>, ranges: &[Transfer]) -> io::Result<usize> {
    send_with(fd, ranges, libc::MSG_MORE)
}

fn send_with(fd: BorrowedFd<'_>, ranges: &[Transfer], flags: i32) -> io::Result<usize> {
    if ranges.is_empty() || ranges.len() > MAX_SEND_RANGES {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut iov = [const { MaybeUninit::<libc::iovec>::uninit() }; MAX_SEND_RANGES];
    for (slot, range) in iov.iter_mut().zip(ranges) {
        slot.write(range.iovec());
    }
    // SAFETY: `msghdr` is a plain C struct of integers and raw pointers, for
    // which all-zero bytes are a valid value.
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = iov.as_mut_ptr().cast();
    header.msg_iovlen = ranges.len();
    // SAFETY: `header` names the first `ranges.len()` entries of `iov`, which
    // are written above, and both live past the call. Each iovec lies inside
    // the buffer its `Transfer` owns, and `ranges` is borrowed until the call
    // returns. Without `MSG_ZEROCOPY` the kernel keeps no reference to them.
    let sent = unsafe {
        libc::sendmsg(
            fd.as_raw_fd(),
            &raw const header,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL | flags,
        )
    };
    if let Ok(sent) = usize::try_from(sent) {
        return Ok(sent);
    }
    let error = io::Error::last_os_error();
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(0),
        _ => Err(error),
    }
}

#[cfg(test)]
mod tests;
