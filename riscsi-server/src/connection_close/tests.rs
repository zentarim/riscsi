use super::*;

#[test]
fn header_faults_name_their_cause() {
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
                limit: 8192,
            },
            "data segment of 16777215 bytes exceeds MaxRecvDataSegmentLength 8192",
        ),
    ];
    for (fault, text) in cases {
        assert_eq!(fault.to_string(), text);
    }
}

#[test]
fn only_a_silent_close_has_no_line() {
    let cases = [
        (CloseLevel::Silent, None),
        (CloseLevel::Debug, Some(log::Level::Debug)),
        (CloseLevel::Warn, Some(log::Level::Warn)),
        (CloseLevel::Error, Some(log::Level::Error)),
    ];
    for (level, log_level) in cases {
        assert_eq!(level.log_level(), log_level);
    }
}

/// RFC 7143 allows an Additional Header Segment and leaves the Opcode out of
/// format errors, so riscsi refusing either is no fault of the BHS.
#[test]
fn a_bhs_riscsi_does_not_take_is_unsupported() {
    let cases = [
        (riscsi_iscsi::UNSUPPORTED_AHS, true),
        (riscsi_iscsi::UNSUPPORTED_OPCODE, true),
        ("NOP-Out F bit must be set", false),
        ("text request with both F and C bits", false),
    ];
    for (reason, unsupported) in cases {
        let fault = HeaderFault::of_bhs(0x10, reason);
        assert_eq!(
            matches!(fault, HeaderFault::Unsupported { .. }),
            unsupported,
            "{reason}"
        );
        assert_eq!(
            fault.to_string(),
            format!("invalid PDU (opcode 0x10): {reason}")
        );
    }
}
