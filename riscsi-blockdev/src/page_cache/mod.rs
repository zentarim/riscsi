//! The host page cache under a direct Block Device (ADR-0082).

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use log::warn;

use crate::identity::BlockDeviceName;
use crate::lost::{opened_path, proc_fd_path};

/// Drop what the host page cache holds of the file `fd` is open on, such as
/// the header `qemu-img create` wrote. While any page of a file is cached,
/// Linux ends each direct write to it on a work queue, which slows them all.
///
/// A failure costs only speed, so it is logged and the Block Device opens.
pub(crate) fn drop_cached_pages(name: &BlockDeviceName, fd: &OwnedFd) {
    if let Err(error) = drop_pages(fd) {
        warn!(
            "cached pages of the image were not dropped, so direct writes may be slow: \
             block_device={} path={} error={error}",
            name.as_str(),
            opened_path(fd).display()
        );
    }
}

/// Write the dirty pages back, since only clean ones can be dropped, then
/// drop them all.
fn drop_pages(fd: &OwnedFd) -> io::Result<()> {
    // The kernel reports a writeback error once per open file description.
    // One of its own leaves an earlier error to the first flush of `fd`
    // (ADR-0124).
    let file = File::open(proc_fd_path(fd))?;
    file.sync_data()?;
    // SAFETY: `file` is open for the whole call, and `posix_fadvise` takes
    // plain integers and reads no memory of this process.
    let status = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
