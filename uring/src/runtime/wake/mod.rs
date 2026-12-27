//! The inbox eventfd, which lets another thread rouse a parked ring.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

/// The inbox eventfd. [`Send`] and [`Clone`]; any thread may signal the Target
/// thread blocked in `wait_next`.
#[derive(Clone, Debug)]
pub struct Wake {
    fd: Arc<OwnedFd>,
}

impl Wake {
    pub(super) fn open() -> io::Result<Self> {
        let flags = libc::EFD_CLOEXEC | libc::EFD_NONBLOCK;
        // Safety: eventfd flags are the libc constants above.
        let fd = unsafe { libc::eventfd(0, flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // Safety: eventfd just returned this descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self { fd: Arc::new(fd) })
    }

    pub(super) fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Add one to the wake counter.
    ///
    /// `EAGAIN` means the counter cannot take another add. A read is already
    /// going to complete, so this returns `Ok`.
    pub fn signal(&self) -> io::Result<()> {
        let value = 1u64.to_ne_bytes();
        loop {
            // Safety: `fd` is an open eventfd and `value` is eight bytes.
            let written =
                unsafe { libc::write(self.fd.as_raw_fd(), value.as_ptr().cast(), value.len()) };
            if written == 8 {
                return Ok(());
            }
            if written < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.raw_os_error() == Some(libc::EAGAIN) {
                    return Ok(());
                }
                return Err(err);
            }
            return Err(io::Error::other("short eventfd write"));
        }
    }
}

#[cfg(test)]
mod tests;
