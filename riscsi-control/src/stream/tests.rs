use super::*;
use crate::protocol::{Command, Hello, SchemaId};

#[test]
fn encode_line_ends_with_one_newline() {
    let line = encode_line(&Hello {
        schema: SchemaId::current(),
    })
    .expect("encode");
    assert_eq!(line, b"{\"schema\":\"riscsi-control/1\"}\n");
}

#[test]
fn hello_line_round_trip() {
    let hello = Hello {
        schema: SchemaId::current(),
    };
    let line = encode_line(&hello).expect("encode");
    let payload = line.strip_suffix(b"\n").expect("newline");
    let decoded: Hello = decode_line(payload).expect("decode");
    assert_eq!(decoded, hello);
}

#[test]
fn sample_command_line_round_trip() {
    let command = Command {
        layer: "daemon".to_owned(),
        op: "show".to_owned(),
        id: "req-1".to_owned(),
        params: serde_json::json!({}),
    };
    let line = encode_line(&command).expect("encode");
    let payload = line.strip_suffix(b"\n").expect("newline");
    let decoded: Command = decode_line(payload).expect("decode");
    assert_eq!(decoded, command);
}

#[test]
fn decode_line_rejects_invalid_json() {
    let error = decode_line::<Command>(b"{not json").expect_err("reject");
    assert!(matches!(error, Error::Json(_)));
}
