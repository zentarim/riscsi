use super::*;

#[test]
fn new_accepts_simple_name() {
    let name = BlockDeviceName::new("data0").unwrap();
    assert_eq!(name.as_str(), "data0");
}

#[test]
fn new_rejects_empty_name() {
    let error = BlockDeviceName::new("").unwrap_err();
    assert!(matches!(error, Error::InvalidName(_)));
}

#[test]
fn new_rejects_whitespace() {
    let error = BlockDeviceName::new("bad name").unwrap_err();
    assert!(matches!(error, Error::InvalidName(_)));
}

#[test]
fn display_matches_inner_string() {
    let name = BlockDeviceName::new("pool-a").unwrap();
    assert_eq!(name.to_string(), "pool-a");
}
