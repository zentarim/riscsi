use super::*;

#[test]
fn display_stream_closed() {
    let error = Error::StreamClosed;
    assert_eq!(error.to_string(), "control stream closed");
}

#[test]
fn display_unsupported_schema_id() {
    let error = Error::UnsupportedSchemaId("v9".into());
    assert_eq!(error.to_string(), "unsupported schema id: v9");
}
