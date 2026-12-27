use super::*;

use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::test_dir::TempDir;

fn alignment(memory: u32, offset: u32) -> DirectIoAlignment {
    DirectIoAlignment { memory, offset }
}

/// A file of `len` bytes, each its offset modulo 251.
fn patterned(dir: &Path, len: usize) -> File {
    let path = dir.join("file");
    let bytes: Vec<u8> = (0..len).map(|at| (at % 251) as u8).collect();
    std::fs::write(&path, bytes).unwrap();
    File::options().read(true).write(true).open(path).unwrap()
}

fn pattern(range: std::ops::Range<usize>) -> Vec<u8> {
    range.map(|at| (at % 251) as u8).collect()
}

#[test]
fn check_refuses_a_size_either_alignment_does_not_divide() {
    assert_eq!(alignment(512, 4096).check("size", 4096), Ok(()));
    assert_eq!(alignment(4, 512).check("size", 512), Ok(()));
    assert_eq!(alignment(0, 512).check("size", 512), Ok(()));
    let offset = alignment(512, 4096).check("cluster_size", 512).unwrap_err();
    assert_eq!(
        offset,
        "cluster_size 512 is not a multiple of the direct I/O offset alignment 4096"
    );
    let memory = alignment(4096, 512).check("size", 512).unwrap_err();
    assert!(memory.contains("memory alignment 4096"), "{memory}");
}

#[test]
fn around_rounds_out_to_whole_units() {
    assert_eq!(around(alignment(1, 512), 72, 8).unwrap(), (0, 512));
    assert_eq!(around(alignment(1, 512), 512, 512).unwrap(), (512, 1024));
    assert_eq!(around(alignment(1, 512), 1000, 100).unwrap(), (512, 1536));
    assert_eq!(
        around(DirectIoAlignment::BUFFERED, 72, 8).unwrap(),
        (72, 80)
    );
    assert_eq!(around(alignment(0, 0), 72, 8).unwrap(), (72, 80));
    assert!(around(alignment(1, 512), u64::MAX - 4, 8).is_err());
}

#[test]
fn aligned_buf_starts_on_its_alignment() {
    for align in [1, 4, 512, 4096] {
        let mut buf = AlignedBuf::new(1024, align).unwrap();
        assert_eq!(buf.as_slice().as_ptr() as usize % align, 0);
        assert_eq!(buf.as_mut_slice().len(), 1024);
        assert!(buf.as_slice().iter().all(|byte| *byte == 0));
    }
}

/// The rounding does not depend on `O_DIRECT`, so a buffered file shows
/// which bytes come back.
#[test]
fn read_returns_only_the_bytes_asked_for() {
    let dir = TempDir::new("direct");
    let file = patterned(dir.path(), 2048);
    for align in [DirectIoAlignment::BUFFERED, alignment(512, 512)] {
        assert_eq!(read_at(&file, align, 72, 8).unwrap(), pattern(72..80));
        assert_eq!(
            read_at(&file, align, 600, 1000).unwrap(),
            pattern(600..1600)
        );
        assert!(read_at(&file, align, 72, 0).unwrap().is_empty());
    }
}

/// A file that ends inside the last unit still serves the bytes before its
/// end, as an L1 table at the end of an image does, and fails a read past
/// it as `read_exact_at` does.
#[test]
fn read_near_the_end_of_the_file() {
    let dir = TempDir::new("direct");
    let file = patterned(dir.path(), 1100);
    for align in [DirectIoAlignment::BUFFERED, alignment(512, 512)] {
        assert_eq!(
            read_at(&file, align, 1024, 76).unwrap(),
            pattern(1024..1100)
        );
        let past = read_at(&file, align, 1024, 77).unwrap_err();
        assert_eq!(past.kind(), ErrorKind::UnexpectedEof);
    }
}

#[test]
fn write_keeps_the_rest_of_its_unit() {
    let dir = TempDir::new("direct");
    let file = patterned(dir.path(), 2048);
    write_at(&file, alignment(512, 512), 72, &[0xee; 8]).unwrap();
    let mut expected = pattern(0..2048);
    expected[72..80].fill(0xee);
    assert_eq!(
        read_at(&file, DirectIoAlignment::BUFFERED, 0, 2048).unwrap(),
        expected
    );
    write_at(&file, alignment(512, 512), 512, &[0xdd; 512]).unwrap();
    expected[512..1024].fill(0xdd);
    assert_eq!(
        read_at(&file, DirectIoAlignment::BUFFERED, 0, 2048).unwrap(),
        expected
    );
}

/// The part of the unit past the end of the file is written as zeros, so a
/// padded write grows the file to the unit, as QEMU's padded L1 write does.
#[test]
fn write_past_the_end_pads_with_zeros() {
    let dir = TempDir::new("direct");
    let file = patterned(dir.path(), 1100);
    write_at(&file, alignment(512, 512), 1100, &[0xee; 8]).unwrap();
    let bytes = read_at(&file, DirectIoAlignment::BUFFERED, 0, 1536).unwrap();
    assert_eq!(bytes[..1100], pattern(0..1100));
    assert_eq!(bytes[1100..1108], [0xee; 8]);
    assert!(bytes[1108..].iter().all(|byte| *byte == 0));
}

/// Reads and writes on a real `O_DIRECT` descriptor. Runs where the build
/// directory reports a direct I/O alignment; tmpfs reports none.
#[test]
fn direct_descriptor_reads_and_writes_unaligned_ranges() {
    let build = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    let dir = TempDir::new_in(&build, "direct");
    let path = dir.path().join("file");
    std::fs::write(&path, pattern(0..8192 + 100)).unwrap();
    let file = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_DIRECT)
        .open(&path)
        .unwrap();
    let Some(align) = direct_io_alignment(&file) else {
        return;
    };
    let align = align.unwrap();
    assert_eq!(read_at(&file, align, 72, 8).unwrap(), pattern(72..80));
    assert_eq!(
        read_at(&file, align, 8192, 100).unwrap(),
        pattern(8192..8292)
    );
    write_at(&file, align, 72, &[0xee; 8]).unwrap();
    let mut expected = pattern(0..8292);
    expected[72..80].fill(0xee);
    assert_eq!(std::fs::read(&path).unwrap()[..8292], expected);
}
