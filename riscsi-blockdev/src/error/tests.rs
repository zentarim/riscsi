use super::*;

#[test]
fn display_invalid_name() {
    let error = Error::InvalidName("bad".into());
    assert_eq!(error.to_string(), "invalid block device name: bad");
}

#[test]
fn display_invalid_io() {
    let error = Error::InvalidIo("oops".into());
    assert_eq!(error.to_string(), "invalid I/O request: oops");
}

#[test]
fn display_pool_exhausted() {
    assert_eq!(Error::PoolExhausted.to_string(), "buffer pool exhausted");
}

#[test]
fn display_too_long() {
    let error = Error::TooLong {
        len: 1024,
        buffer: 512,
    };
    assert_eq!(
        error.to_string(),
        "transfer of 1024 bytes is longer than its 512-byte buffer"
    );
}
