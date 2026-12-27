use super::*;
use clap::Parser;

#[test]
fn default_control_socket_when_flag_omitted() {
    let args = Args::try_parse_from(["riscsi-server"]).expect("parse");
    assert_eq!(args.control_sockets, vec![DEFAULT_CONTROL_SOCKET]);
}

#[test]
fn append_preserves_order() {
    let args = Args::try_parse_from([
        "riscsi-server",
        "--control-socket",
        "/tmp/a.sock",
        "--control-socket",
        "-",
        "--control-socket",
        "/tmp/b.sock",
    ])
    .expect("parse");
    assert_eq!(
        args.control_sockets,
        vec!["/tmp/a.sock", "-", "/tmp/b.sock"]
    );
}

#[test]
fn dedupe_preserves_first_occurrence() {
    let input = vec![
        "/tmp/a.sock".to_string(),
        "-".to_string(),
        "/tmp/a.sock".to_string(),
        "-".to_string(),
        "/tmp/b.sock".to_string(),
    ];
    assert_eq!(
        dedupe_control_sockets(input),
        vec!["/tmp/a.sock", "-", "/tmp/b.sock"]
    );
}
