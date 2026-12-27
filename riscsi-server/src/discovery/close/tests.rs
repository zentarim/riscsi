use std::io::ErrorKind;

use super::*;

fn line(cause: &DiscoveryClose) -> (CloseLevel, String) {
    (cause.level(), cause.to_string())
}

#[test]
fn a_header_over_the_limit_warns_with_both_sizes() {
    let cause = DiscoveryClose::Header(HeaderFault::OverLimit {
        length: 8193,
        limit: 8192,
    });
    assert_eq!(
        line(&cause),
        (
            CloseLevel::Warn,
            "data segment of 8193 bytes exceeds MaxRecvDataSegmentLength 8192".to_owned()
        )
    );
}

#[test]
fn an_undecodable_request_warns() {
    let cause = DiscoveryClose::Undecodable {
        pdu: "Logout Request",
        error: "invalid PDU: reserved bits set".to_owned(),
    };
    assert_eq!(
        line(&cause),
        (
            CloseLevel::Warn,
            "Logout Request refused: invalid PDU: reserved bits set".to_owned()
        )
    );
}

#[test]
fn an_end_the_initiator_chose_is_silent() {
    assert_eq!(
        line(&DiscoveryClose::LoggedOut),
        (CloseLevel::Silent, "the Logout closed it".to_owned())
    );
    assert_eq!(
        line(&DiscoveryClose::PeerClosed),
        (
            CloseLevel::Silent,
            "the initiator closed the TCP connection".to_owned()
        )
    );
}

#[test]
fn a_socket_failure_is_debug() {
    let error = || io::Error::new(ErrorKind::ConnectionReset, "reset");
    let cases = [
        (DiscoveryClose::Receive(error()), "receive failed: reset"),
        (DiscoveryClose::Send(error()), "send failed: reset"),
        (
            DiscoveryClose::Socket(error()),
            "socket address unknown: reset",
        ),
    ];
    for (cause, text) in cases {
        assert_eq!(line(&cause), (CloseLevel::Debug, text.to_owned()));
    }
}

#[test]
fn a_fault_inside_riscsi_is_an_error() {
    assert_eq!(
        line(&DiscoveryClose::Internal("a response did not encode")),
        (
            CloseLevel::Error,
            "internal error: a response did not encode".to_owned()
        )
    );
}
