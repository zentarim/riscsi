use std::io;

use super::super::nop::{NopConfig, NopOutClass, NopPing};
use super::*;

fn line(cause: &CloseCause) -> (CloseLevel, String) {
    (cause.level(), cause.to_string())
}

#[test]
fn header_faults_warn_with_their_cause() {
    let cases = [
        (
            HeaderFault::Digest,
            "Header-Digest does not match the header",
        ),
        (
            HeaderFault::Bhs {
                opcode: 0x10,
                reason: "unsupported PDU opcode",
            },
            "invalid PDU (opcode 0x10): unsupported PDU opcode",
        ),
        (
            HeaderFault::OverLimit {
                length: 16_777_215,
                limit: 262_144,
            },
            "data segment of 16777215 bytes exceeds MaxRecvDataSegmentLength 262144",
        ),
    ];
    for (fault, text) in cases {
        assert_eq!(
            line(&CloseCause::Header(fault)),
            (CloseLevel::Warn, text.to_owned())
        );
    }
}

#[test]
fn scsi_command_faults_name_the_itt() {
    let cases = [
        (
            CommandFault::BothDirections,
            "SCSI Command ITT 0x1a with both the R and W bits set",
        ),
        (
            CommandFault::NeitherDirection { edtl: 512 },
            "SCSI Command ITT 0x1a with neither the R nor the W bit set and Expected Data \
             Transfer Length 512",
        ),
    ];
    for (fault, text) in cases {
        let cause = CloseCause::ScsiCommand { itt: 0x1a, fault };
        assert_eq!(line(&cause), (CloseLevel::Warn, text.to_owned()));
    }
    assert_eq!(
        line(&CloseCause::DuplicateItt { itt: 0x1a }),
        (
            CloseLevel::Warn,
            "ITT 0x1a already names a task of the Session".to_owned()
        )
    );
}

#[test]
fn data_out_faults_name_the_value_and_the_one_expected() {
    let cases = [
        (
            DataOutFault::NoTask { ttt: 5 },
            "with TTT 0x5, which names no task awaiting data",
        ),
        (
            DataOutFault::Ttt { got: 5, want: 7 },
            "with TTT 0x5 where 0x7 was expected",
        ),
        (
            DataOutFault::DataSn { got: 7, want: 5 },
            "with DataSN 7 where 5 was expected",
        ),
        (
            DataOutFault::Offset {
                got: 8192,
                want: 4096,
            },
            "with Buffer Offset 8192 where 4096 was expected",
        ),
        (
            DataOutFault::PastBurst {
                end: 9000,
                burst_end: 8192,
            },
            "ending at byte 9000, past the end of its Burst at byte 8192",
        ),
        (
            DataOutFault::FinalEarly { burst_end: 8192 },
            "with the F bit set before the end of its Burst at byte 8192",
        ),
    ];
    for (fault, text) in cases {
        let cause = CloseCause::DataOut { itt: 0x1a, fault };
        assert_eq!(
            line(&cause),
            (CloseLevel::Warn, format!("Data-Out for ITT 0x1a {text}"))
        );
    }
    assert_eq!(
        line(&CloseCause::FencedDataOut { itt: 0x1a }),
        (
            CloseLevel::Warn,
            "Data-Out for ITT 0x1a failed its Data-Digest while a Response Fence drains its task"
                .to_owned()
        )
    );
}

#[test]
fn nop_out_faults_warn() {
    let cases = [
        (
            NopOutFault::ReservedIttNotImmediate,
            "NOP-Out with the reserved ITT and the I bit clear",
        ),
        (
            NopOutFault::TttOnPing { itt: 0x1a, ttt: 5 },
            "NOP-Out with ITT 0x1a and TTT 0x5 where 0xffffffff was expected",
        ),
        (
            NopOutFault::AnswersNoPing { ttt: 5 },
            "NOP-Out with TTT 0x5, which answers no ping",
        ),
    ];
    for (fault, text) in cases {
        assert_eq!(
            line(&CloseCause::NopOut(fault)),
            (CloseLevel::Warn, text.to_owned())
        );
    }
}

/// Every NOP-Out `classify` rejects gets the fault its tags give.
#[test]
fn nop_out_fault_names_each_rejected_nop_out() {
    let ping = NopPing::new(NopConfig::default());
    let cases = [
        (0x1a, 5, NopOutFault::TttOnPing { itt: 0x1a, ttt: 5 }),
        (RESERVED_TTT, 1, NopOutFault::AnswersNoPing { ttt: 1 }),
        (RESERVED_TTT, 9, NopOutFault::AnswersNoPing { ttt: 9 }),
    ];
    for (itt, ttt, fault) in cases {
        assert_eq!(ping.classify(itt, ttt), NopOutClass::Reject);
        assert_eq!(nop_out_fault(itt, ttt), fault);
    }
}

#[test]
fn requests_that_close_name_their_fault() {
    let behind = CloseCause::FunctionBehind {
        function: 5,
        itt: 0x1a,
        cmd_sn: 3,
        exp_cmd_sn: 5,
    };
    let cases = [
        (
            behind,
            "LOGICAL UNIT RESET ITT 0x1a with CmdSN 3 behind ExpCmdSN 5",
        ),
        (
            CloseCause::LogoutUndecodable(
                "invalid PDU: logout request F bit must be set".to_owned(),
            ),
            "Logout Request refused: invalid PDU: logout request F bit must be set",
        ),
        (
            CloseCause::LogoutReservedReason(9),
            "Logout Request with reserved reason code 9",
        ),
    ];
    for (cause, text) in cases {
        assert_eq!(line(&cause), (CloseLevel::Warn, text.to_owned()));
    }
    assert_eq!(
        line(&CloseCause::LoggedOut),
        (CloseLevel::Silent, "the Logout closed it".to_owned())
    );
}

#[test]
fn timeouts_warn_with_what_was_awaited() {
    let cases = [
        (
            CloseCause::PingUnanswered {
                on: QuietOn::Nothing,
                seconds: 30,
            },
            "no answer to a ping within 30 s",
        ),
        (
            CloseCause::PingUnanswered {
                on: QuietOn::Header,
                seconds: 30,
            },
            "no answer to a ping within 30 s, waiting for the rest of a PDU header",
        ),
        (
            CloseCause::PingUnanswered {
                on: QuietOn::DataSegment { opcode: 0x05 },
                seconds: 30,
            },
            "no answer to a ping within 30 s, waiting for the data segment of a PDU with opcode 0x05",
        ),
        (
            CloseCause::PingUnanswered {
                on: QuietOn::DataOut { itt: 0x1a },
                seconds: 30,
            },
            "no answer to a ping within 30 s, waiting for the Data-Out of ITT 0x1a",
        ),
        (
            CloseCause::PingUnanswered {
                on: QuietOn::Send,
                seconds: 30,
            },
            "no answer to a ping within 30 s, waiting for the initiator to take a send",
        ),
        (
            CloseCause::WaitOver {
                awaited: Awaited::CmdSn(41),
                seconds: 30,
            },
            "CmdSN 41 did not arrive within 30 s",
        ),
        (
            CloseCause::WaitOver {
                awaited: Awaited::DataOut { itt: 0x1a },
                seconds: 30,
            },
            "the Data-Out of ITT 0x1a did not end within 30 s",
        ),
        (
            CloseCause::WaitOver {
                awaited: Awaited::StatSn(17),
                seconds: 30,
            },
            "StatSN 17 was not acknowledged within 30 s",
        ),
        (
            CloseCause::WaitOver {
                awaited: Awaited::OtherConnections,
                seconds: 30,
            },
            "another Connection of the Session did not acknowledge its StatSN within 30 s",
        ),
        (
            CloseCause::WaitOver {
                awaited: Awaited::Unknown,
                seconds: 30,
            },
            "the initiator did not answer within 30 s",
        ),
    ];
    for (cause, text) in cases {
        assert_eq!(line(&cause), (CloseLevel::Warn, text.to_owned()));
    }
}

#[test]
fn the_peer_going_away_is_quiet() {
    assert_eq!(
        line(&CloseCause::PeerClosed),
        (
            CloseLevel::Silent,
            "the initiator closed the TCP connection".to_owned()
        )
    );
    let reset = io::Error::from(io::ErrorKind::ConnectionReset);
    assert_eq!(
        line(&CloseCause::Receive(reset)),
        (
            CloseLevel::Debug,
            "receive failed: connection reset".to_owned()
        )
    );
    let zero = io::Error::from(io::ErrorKind::WriteZero);
    assert_eq!(
        line(&CloseCause::Send(zero)),
        (CloseLevel::Debug, "send failed: write zero".to_owned())
    );
}

#[test]
fn an_internal_failure_is_an_error() {
    assert_eq!(
        line(&CloseCause::Internal(RECEIVE_NOT_SCHEDULED)),
        (
            CloseLevel::Error,
            "internal error: a receive could not be scheduled".to_owned()
        )
    );
}

#[test]
fn the_other_connections_warn_with_the_fault_that_ended_the_session() {
    assert_eq!(
        line(&CloseCause::SessionEnded { cid: 1 }),
        (
            CloseLevel::Warn,
            "a fault on cid 1 ended the session".to_owned()
        )
    );
}

/// RFC 7143 7.7: a format error ends the Session. So does a DataSN gap, which
/// 7.9 counts as a digest error and riscsi escalates to session recovery.
#[test]
fn format_errors_and_a_data_sn_gap_end_the_session() {
    let data_out = |fault| CloseCause::DataOut { itt: 0x1a, fault };
    let command = |fault| CloseCause::ScsiCommand { itt: 0x1a, fault };
    let causes = [
        CloseCause::Header(HeaderFault::Bhs {
            opcode: 0x00,
            reason: "NOP-Out F bit must be set",
        }),
        CloseCause::Header(HeaderFault::OverLimit {
            length: 16_384,
            limit: 8192,
        }),
        command(CommandFault::BothDirections),
        command(CommandFault::NeitherDirection { edtl: 512 }),
        CloseCause::DuplicateItt { itt: 0x1a },
        data_out(DataOutFault::NoTask { ttt: 5 }),
        data_out(DataOutFault::Ttt { got: 5, want: 6 }),
        data_out(DataOutFault::DataSn { got: 7, want: 5 }),
        data_out(DataOutFault::Offset { got: 0, want: 512 }),
        data_out(DataOutFault::PastBurst {
            end: 1024,
            burst_end: 512,
        }),
        data_out(DataOutFault::FinalEarly { burst_end: 1024 }),
        CloseCause::NopOut(NopOutFault::ReservedIttNotImmediate),
        CloseCause::NopOut(NopOutFault::TttOnPing { itt: 1, ttt: 5 }),
        CloseCause::NopOut(NopOutFault::AnswersNoPing { ttt: 5 }),
        CloseCause::LogoutUndecodable("invalid PDU".to_owned()),
        CloseCause::LogoutReservedReason(9),
    ];
    for cause in causes {
        assert!(cause.ends_session(), "{cause}");
    }
}

#[test]
fn other_causes_close_only_their_connection() {
    let causes = [
        CloseCause::Header(HeaderFault::Digest),
        CloseCause::Header(HeaderFault::of_bhs(0x10, riscsi_iscsi::UNSUPPORTED_OPCODE)),
        CloseCause::Header(HeaderFault::of_bhs(0x01, riscsi_iscsi::UNSUPPORTED_AHS)),
        CloseCause::FencedDataOut { itt: 0x1a },
        CloseCause::FunctionBehind {
            function: 5,
            itt: 0x1a,
            cmd_sn: 3,
            exp_cmd_sn: 5,
        },
        CloseCause::LoggedOut,
        CloseCause::PingUnanswered {
            on: QuietOn::Nothing,
            seconds: 30,
        },
        CloseCause::WaitOver {
            awaited: Awaited::CmdSn(41),
            seconds: 30,
        },
        CloseCause::PeerClosed,
        CloseCause::Receive(io::Error::from(io::ErrorKind::ConnectionReset)),
        CloseCause::Send(io::Error::from(io::ErrorKind::WriteZero)),
        CloseCause::Internal(RECEIVE_NOT_SCHEDULED),
        CloseCause::SessionEnded { cid: 1 },
    ];
    for cause in causes {
        assert!(!cause.ends_session(), "{cause}");
    }
}
