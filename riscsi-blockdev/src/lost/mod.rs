//! Lost medium (ADR-0109): the host storage under a Block Device is gone.
//! A file-backed Block Device finds it by reopening its files.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use log::error;

use crate::identity::BlockDeviceName;

/// Where a process reaches its own descriptors by number.
const PROC_SELF_FD: &str = "/proc/self/fd";

/// Whether a Block Device's medium is lost. Every Target that binds the
/// device shares it, and so does Main. It is never cleared: a lost Block
/// Device stays lost until it is destroyed.
#[derive(Debug, Default)]
pub struct LostFlag(AtomicBool);

impl LostFlag {
    #[must_use]
    pub fn is_set(&self) -> bool {
        // Nothing is published with the flag, so no ordering is needed.
        self.0.load(Ordering::Relaxed)
    }

    /// Mark the medium lost. True only for the call that set it, which
    /// logs the loss.
    pub fn set(&self) -> bool {
        self.0
            .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

/// Probe the files of a Raw File or a QCOW2 Block Device, its Layers in
/// order, and set `flag` when the filesystem under one of them is gone. The
/// call that sets it logs the loss, naming `name` and that file. Returns
/// whether the medium is lost.
pub(crate) fn probe_files(flag: &LostFlag, name: &BlockDeviceName, files: &[OwnedFd]) -> bool {
    if flag.is_set() {
        return true;
    }
    let Some(gone) = files.iter().find(|fd| filesystem_gone(fd)) else {
        return false;
    };
    if flag.set() {
        error!(
            "Block Device lost, the filesystem under its file is gone: block_device={} path={}",
            name.as_str(),
            opened_path(gone).display()
        );
    }
    true
}

/// Whether the filesystem that holds the file `fd` is open on has shut
/// down, because its disk was removed or it shut itself down. A shut-down
/// XFS, ext4 or btrfs fails every open of the file with EIO, while a bad
/// sector fails none, since the inode is in memory.
fn filesystem_gone(fd: &OwnedFd) -> bool {
    reopen_says_gone(File::open(proc_fd_path(fd)))
}

/// Only EIO says the filesystem is gone. Any other failure, such as a
/// missing `/proc`, says nothing.
fn reopen_says_gone(reopened: io::Result<File>) -> bool {
    matches!(reopened, Err(error) if error.raw_os_error() == Some(libc::EIO))
}

/// The path `fd` was opened at, as the kernel still names it, or the path
/// of its `/proc` entry when the kernel names none.
pub(crate) fn opened_path(fd: &OwnedFd) -> PathBuf {
    let entry = proc_fd_path(fd);
    std::fs::read_link(&entry).unwrap_or(entry)
}

pub(crate) fn proc_fd_path(fd: &OwnedFd) -> PathBuf {
    PathBuf::from(PROC_SELF_FD).join(fd.as_raw_fd().to_string())
}

#[cfg(test)]
mod tests;
