use super::*;
use std::path::PathBuf;

#[test]
fn display_invalid_path() {
    let error = Error::InvalidPath("bad".into());
    assert_eq!(error.to_string(), "invalid image path: bad");
}

#[test]
fn display_not_found() {
    let error = Error::NotFound(PathBuf::from("/missing.qcow2"));
    assert_eq!(error.to_string(), "image not found: /missing.qcow2");
}

#[test]
fn display_invalid_image() {
    let error = Error::InvalidImage("version 2 is not supported".into());
    assert_eq!(
        error.to_string(),
        "invalid qcow2 image: version 2 is not supported"
    );
}
