use super::*;

#[test]
fn round_trip_multi_key() {
    let mut keys = TextKeys::new();
    keys.push("InitiatorName", "iqn.2005-03.com.example:init");
    keys.push("TargetName", "iqn.2005-03.com.example:disk");
    keys.push("SessionType", "Normal");

    let wire = keys.serialize();
    let parsed = TextKeys::parse(&wire).expect("parse round-trip");
    assert_eq!(parsed, keys);
    assert_eq!(
        parsed.lookup("InitiatorName"),
        Some("iqn.2005-03.com.example:init")
    );
    assert_eq!(
        parsed.lookup("TargetName"),
        Some("iqn.2005-03.com.example:disk")
    );
    assert_eq!(parsed.lookup("SessionType"), Some("Normal"));
    assert_eq!(parsed.lookup("Missing"), None);
}

#[test]
fn parse_truncated_buffer_errors() {
    let truncated = b"AuthMethod=None\0PartialKeyWithoutValue";
    let err = TextKeys::parse(truncated).expect_err("truncated buffer");
    assert!(matches!(err, Error::InvalidPdu(_)));

    let invalid_utf8 = b"\xff";
    let err = TextKeys::parse(invalid_utf8).expect_err("invalid utf8");
    assert!(matches!(err, Error::InvalidPdu(_)));
}

#[test]
fn split_preference_list_none_chap() {
    assert_eq!(split_preference_list("None,CHAP"), vec!["None", "CHAP"]);
}

#[test]
fn emit_not_understood_and_reject() {
    assert_eq!(not_understood("Foo"), "Foo=NotUnderstood");
    assert_eq!(reject("AuthMethod"), "AuthMethod=Reject");

    let mut response = TextKeys::new();
    response.push_not_understood("UnknownKey");
    response.push_reject("ImmediateData");
    assert_eq!(response.lookup("UnknownKey"), Some("NotUnderstood"));
    assert_eq!(response.lookup("ImmediateData"), Some("Reject"));
}

#[test]
fn a_key_answer_names_its_cause_with_the_key_and_value_echoed() {
    let answer = |key: &str, value: &str, cause| KeyAnswer {
        key: key.to_owned(),
        value: value.to_owned(),
        cause,
    };
    for (answered, line) in [
        (
            answer("MaxConnections", "0", KeyAnswerCause::NotAdmissible),
            "answered Reject: MaxConnections value \"0\" not admissible",
        ),
        (
            answer("IFMarker", "No", KeyAnswerCause::Obsolete),
            "answered Reject: obsolete key IFMarker value \"No\"",
        ),
        (
            answer("MaxBurstLength", "262144", KeyAnswerCause::NotNegotiable),
            "answered Reject: MaxBurstLength value \"262144\" not negotiable in Full Feature Phase",
        ),
        (
            answer("SendTargets", "All", KeyAnswerCause::NotAlone),
            "answered Reject: SendTargets value \"All\" sent with other keys",
        ),
        (
            answer("X-a\nb", "1\"", KeyAnswerCause::NotUnderstood),
            "answered NotUnderstood: key \"X-a\\nb\" value \"1\\\"\"",
        ),
    ] {
        assert_eq!(answered.to_string(), line);
    }
    assert_eq!(KeyAnswerCause::NotAdmissible.wire_value(), REJECT);
    assert_eq!(KeyAnswerCause::Obsolete.wire_value(), REJECT);
    assert_eq!(KeyAnswerCause::NotNegotiable.wire_value(), REJECT);
    assert_eq!(KeyAnswerCause::NotAlone.wire_value(), REJECT);
    assert_eq!(KeyAnswerCause::NotUnderstood.wire_value(), NOT_UNDERSTOOD);
}

#[test]
fn continuation_fits_in_one_chunk() {
    let payload = b"TargetName=iqn.example:disk\0".to_vec();
    let mut xfer = TextContinuation::begin(payload.clone(), 1, 3);
    let chunk = xfer.take_chunk(256).expect("chunk");
    assert_eq!(chunk.data, payload);
    assert!(chunk.final_bit);
    assert!(!chunk.continue_bit);
    assert_eq!(chunk.ttt, crate::pdu::RESERVED_TTT);
    assert!(xfer.is_finished());
    assert!(xfer.take_chunk(256).is_none());
}

#[test]
fn continuation_splits_and_keeps_ttt() {
    let payload: Vec<u8> = (0u8..10).collect();
    let mut xfer = TextContinuation::begin(payload.clone(), 9, 4);
    let first = xfer.take_chunk(4).expect("first");
    assert_eq!(first.data, payload[..4]);
    assert!(!first.final_bit);
    assert!(first.continue_bit);
    assert_eq!(first.ttt, 4);
    assert_eq!(xfer.itt(), 9);
    assert!(!xfer.is_finished());

    let second = xfer.take_chunk(4).expect("second");
    assert_eq!(second.data, payload[4..8]);
    assert_eq!(second.ttt, 4);

    let last = xfer.take_chunk(4).expect("last");
    assert_eq!(last.data, payload[8..]);
    assert!(last.final_bit);
    assert!(!last.continue_bit);
    assert_eq!(last.ttt, crate::pdu::RESERVED_TTT);
    assert!(xfer.is_finished());
}

#[test]
fn continuation_empty_payload_one_final_chunk() {
    let mut xfer = TextContinuation::begin(Vec::new(), 1, 1);
    let chunk = xfer.take_chunk(32).expect("empty");
    assert!(chunk.data.is_empty());
    assert!(chunk.final_bit);
    assert_eq!(chunk.ttt, crate::pdu::RESERVED_TTT);
}

#[test]
fn continuation_zero_mrdsl_yields_none() {
    let mut xfer = TextContinuation::begin(vec![1, 2, 3], 1, 1);
    assert!(xfer.take_chunk(0).is_none());
    assert!(!xfer.is_finished());
}

#[test]
fn numerical_values_are_decimal_or_hex_constants() {
    assert_eq!(parse_numerical("0"), Some(0));
    assert_eq!(parse_numerical("7"), Some(7));
    assert_eq!(parse_numerical("255"), Some(255));
    assert_eq!(parse_numerical("0x2"), Some(2));
    assert_eq!(parse_numerical("0XfF"), Some(255));
    for value in [
        "",
        "07",
        "0x",
        "x2",
        "+5",
        "5a",
        "0b1",
        "18446744073709551616",
    ] {
        assert_eq!(parse_numerical(value), None, "value {value:?}");
    }
}

#[test]
fn numerical_values_in_a_range_fit_its_type() {
    assert_eq!(
        parse_numerical_in::<u16>("0xffff", &(1..=u16::MAX)),
        Some(65_535)
    );
    assert_eq!(parse_numerical_in::<u16>("512", &(512..=4096)), Some(512));
    for value in ["0", "511", "4097", "65536", "0x10000", "0512", "+512"] {
        assert_eq!(
            parse_numerical_in::<u16>(value, &(512..=4096)),
            None,
            "value {value:?}"
        );
    }
}

#[test]
fn binary_values_are_hex_or_base64_constants() {
    assert_eq!(decode_binary("0x00ff10"), Some(vec![0x00, 0xff, 0x10]));
    assert_eq!(decode_binary("0XABC"), Some(vec![0x0a, 0xbc]));
    assert_eq!(decode_binary("0bAAEC"), Some(vec![0, 1, 2]));
    assert_eq!(decode_binary("0BAAE="), Some(vec![0, 1]));
    assert_eq!(decode_binary("0bAA=="), Some(vec![0]));
    assert_eq!(decode_binary("0b+/+/"), Some(vec![0xfb, 0xff, 0xbf]));
    for value in [
        "", "0x", "0xg0", "0b", "0bAAE", "0bA===", "0bAA=A", "0b=AAA", "123", "abc",
    ] {
        assert_eq!(decode_binary(value), None, "value {value:?}");
    }
}

#[test]
fn binary_values_go_out_as_hex_constants() {
    assert_eq!(encode_hex(&[0x00, 0xab, 0x10]), "0x00ab10");
    assert_eq!(decode_binary(&encode_hex(&[9, 8, 7])), Some(vec![9, 8, 7]));
}

#[test]
fn echoed_text_is_escaped() {
    assert_eq!(
        Echoed("iqn.2026-12.com.example:disk").to_string(),
        "iqn.2026-12.com.example:disk"
    );
    assert_eq!(
        Echoed("disk\nWARN forged\t\u{7}").to_string(),
        "disk\\nWARN forged\\t\\u{7}"
    );
}

#[test]
fn echoed_text_is_cut_at_its_limit() {
    let whole = "a".repeat(ECHOED_MAX_BYTES);
    assert_eq!(Echoed(&whole).to_string(), whole);
    let long = "a".repeat(ECHOED_MAX_BYTES + 1);
    assert_eq!(
        Echoed(&long).to_string(),
        format!("{}...", "a".repeat(ECHOED_MAX_BYTES))
    );
}

#[test]
fn echoed_text_is_cut_on_a_char_boundary() {
    // The two-byte character would end one byte past the limit.
    let text = format!("{}\u{e9}", "a".repeat(ECHOED_MAX_BYTES - 1));
    assert_eq!(
        Echoed(&text).to_string(),
        format!("{}...", "a".repeat(ECHOED_MAX_BYTES - 1))
    );
}
