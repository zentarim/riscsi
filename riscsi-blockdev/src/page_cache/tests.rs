use super::*;

use std::path::Path;

/// How many pages of the file at `path` the host page cache holds.
pub(crate) fn cached_pages(path: &Path) -> usize {
    let file = File::open(path).unwrap();
    let len = file.metadata().unwrap().len() as usize;
    // SAFETY: `sysconf` takes a plain integer and reads no memory.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    // `mincore` needs no access to the pages. Valgrind reads the start of a
    // file mapped readable, which would cache what is counted here.
    // SAFETY: a new mapping of an open file at an address the kernel picks
    // aliases no Rust memory, and `PROT_NONE` lets nothing read through it.
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_NONE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(
        mapping,
        libc::MAP_FAILED,
        "{}",
        std::io::Error::last_os_error()
    );
    let mut resident = vec![0_u8; len.div_ceil(page_size)];
    // SAFETY: `mapping` is `len` bytes long, and `resident` has the one byte
    // for each of its pages that `mincore` writes.
    let status = unsafe { libc::mincore(mapping, len, resident.as_mut_ptr()) };
    let error = std::io::Error::last_os_error();
    // SAFETY: `mapping` is the whole mapping made above, and nothing refers
    // to it any more.
    let unmapped = unsafe { libc::munmap(mapping, len) };
    assert_eq!(status, 0, "{error}");
    assert_eq!(unmapped, 0, "{}", std::io::Error::last_os_error());
    resident.iter().filter(|page| **page & 1 != 0).count()
}

/// A directory beside the build, or `None` when its file system has no
/// direct I/O, as tmpfs, whose pages have nowhere else to go.
pub(crate) fn direct_io_dir() -> Option<tempfile::TempDir> {
    let build = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    let dir = tempfile::tempdir_in(build).unwrap();
    let probe_path = dir.path().join("probe");
    std::fs::write(&probe_path, [0_u8; 512]).unwrap();
    let probe = File::open(&probe_path).unwrap();
    riscsi_qcow2::direct_io_alignment(&probe).map(|_| dir)
}

#[test]
fn dirty_pages_are_written_back_and_dropped() {
    let Some(dir) = direct_io_dir() else {
        return;
    };
    let path = dir.path().join("disk.raw");
    let bytes = vec![0x5a_u8; 1 << 16];
    std::fs::write(&path, &bytes).unwrap();
    assert!(cached_pages(&path) > 0, "the write is cached");
    let fd = OwnedFd::from(File::open(&path).unwrap());
    drop_pages(&fd).unwrap();
    assert_eq!(cached_pages(&path), 0);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

/// `/dev/null` cannot be synced, which stands for any failure.
#[test]
fn a_failure_is_returned_and_does_not_stop_the_open() {
    let fd = OwnedFd::from(File::open("/dev/null").unwrap());
    assert!(drop_pages(&fd).is_err());
    drop_cached_pages(&BlockDeviceName::new("disk0").unwrap(), &fd);
}
