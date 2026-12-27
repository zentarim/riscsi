use std::io::Write;

use super::*;

#[test]
fn a_flag_starts_clear() {
    assert!(!LostFlag::default().is_set());
}

#[test]
fn only_the_first_set_wins_and_the_flag_stays_set() {
    let flag = LostFlag::default();
    assert!(flag.set());
    assert!(!flag.set());
    assert!(flag.is_set());
}

fn open_file() -> (tempfile::NamedTempFile, OwnedFd) {
    let mut file = tempfile::NamedTempFile::new().expect("temp file");
    file.write_all(&[0; 512]).expect("write");
    let fd = OwnedFd::from(file.reopen().expect("reopen"));
    (file, fd)
}

fn name() -> BlockDeviceName {
    BlockDeviceName::new("disk0").expect("valid name")
}

#[test]
fn only_eio_on_reopen_says_the_filesystem_is_gone() {
    assert!(reopen_says_gone(Err(io::Error::from_raw_os_error(
        libc::EIO
    ))));
    for errno in [libc::ENOENT, libc::EACCES, libc::EMFILE, libc::EROFS] {
        assert!(
            !reopen_says_gone(Err(io::Error::from_raw_os_error(errno))),
            "errno {errno} says nothing"
        );
    }
}

#[test]
fn a_file_that_reopens_is_not_gone() {
    let (_file, fd) = open_file();
    assert!(!filesystem_gone(&fd));
}

#[test]
fn a_probe_of_healthy_files_finds_no_loss() {
    let (_first, first) = open_file();
    let (_second, second) = open_file();
    let flag = LostFlag::default();
    assert!(!probe_files(&flag, &name(), &[first, second]));
    assert!(!flag.is_set());
}

#[test]
fn a_probe_of_a_lost_device_reports_it_without_reopening() {
    let flag = LostFlag::default();
    flag.set();
    assert!(probe_files(&flag, &name(), &[]));
}

#[test]
fn the_opened_path_is_the_path_the_file_was_opened_at() {
    let (file, fd) = open_file();
    let expected = file.path().canonicalize().expect("canonical path");
    assert_eq!(opened_path(&fd), expected);
}
