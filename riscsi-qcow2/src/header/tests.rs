use super::*;
use crate::cluster::{write_u32, write_u64};

fn bare_header() -> Vec<u8> {
    let mut bytes = vec![0_u8; 512];
    bytes[0..4].copy_from_slice(&MAGIC);
    write_u32(&mut bytes, 4, 3);
    write_u32(&mut bytes, 20, 9);
    write_u64(&mut bytes, 24, 512);
    write_u32(&mut bytes, 36, 1);
    write_u32(&mut bytes, 96, 4);
    write_u32(&mut bytes, 100, 104);
    bytes
}

#[test]
fn parses_a_version_3_header_without_backing() {
    let header = parse_header(&bare_header()).unwrap();
    assert_eq!(header.virtual_size, 512);
    assert_eq!(header.refcount_order, 4);
    assert!(header.backing.is_none());
    assert!(!header.dirty());
}

#[test]
fn rejects_version_2() {
    let mut bytes = bare_header();
    write_u32(&mut bytes, 4, 2);
    let error = parse_header(&bytes).unwrap_err();
    assert!(error.to_string().contains("version 2"));
}

#[test]
fn rejects_encryption_snapshots_and_unknown_features() {
    let mut encrypted = bare_header();
    write_u32(&mut encrypted, 32, 1);
    assert!(parse_header(&encrypted).is_err());

    let mut snapshots = bare_header();
    write_u32(&mut snapshots, 60, 1);
    assert!(parse_header(&snapshots).is_err());

    let mut extended = bare_header();
    write_u64(&mut extended, 72, 1_u64 << 4);
    assert!(parse_header(&extended).is_err());
}

#[test]
fn reads_raw_backing_format_and_rejects_urls() {
    let mut bytes = bare_header();
    let name = b"base.raw";
    write_u64(&mut bytes, 8, 256);
    write_u32(&mut bytes, 16, name.len() as u32);
    bytes[256..256 + name.len()].copy_from_slice(name);
    write_u32(&mut bytes, 104, BACKING_FORMAT_MAGIC);
    write_u32(&mut bytes, 108, 3);
    bytes[112..115].copy_from_slice(b"raw");
    let header = parse_header(&bytes).unwrap();
    assert_eq!(
        header.backing,
        Some(("base.raw".into(), Some(BackingKind::Raw)))
    );

    let mut remote = bytes.clone();
    let url = b"nbd://host/disk";
    write_u32(&mut remote, 16, url.len() as u32);
    remote[256..256 + url.len()].copy_from_slice(url);
    let error = parse_header(&remote).unwrap_err();
    assert!(error.to_string().contains("remote"));
}

#[test]
fn keeps_a_backing_file_name_without_a_backing_format() {
    let mut bytes = bare_header();
    let name = b"base.img";
    write_u64(&mut bytes, 8, 256);
    write_u32(&mut bytes, 16, name.len() as u32);
    bytes[256..256 + name.len()].copy_from_slice(name);
    let header = parse_header(&bytes).unwrap();
    assert_eq!(header.backing, Some(("base.img".into(), None)));
}

#[test]
fn rejects_a_backing_format_without_a_backing_file() {
    let mut bytes = bare_header();
    write_u32(&mut bytes, 104, BACKING_FORMAT_MAGIC);
    write_u32(&mut bytes, 108, 3);
    bytes[112..115].copy_from_slice(b"raw");
    let error = parse_header(&bytes).unwrap_err();
    assert!(error.to_string().contains("without a backing file"));
}
