use super::*;

#[test]
fn display_authentication_failed() {
    let error = Error::AuthenticationFailed;
    assert_eq!(error.to_string(), "authentication failed");
}

#[test]
fn display_invalid_pdu() {
    let error = Error::InvalidPdu("bad header");
    assert_eq!(error.to_string(), "invalid PDU: bad header");
}
