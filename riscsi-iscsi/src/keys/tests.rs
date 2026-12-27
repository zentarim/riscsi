use super::*;

#[test]
fn error_recovery_level_is_zero() {
    assert_eq!(ERROR_RECOVERY_LEVEL, 0);
}

#[test]
fn max_connections_is_one() {
    assert_eq!(MAX_CONNECTIONS, 1);
}

#[test]
fn time2_keys_match_adr() {
    assert_eq!(DEFAULT_TIME2_WAIT, 2);
    assert_eq!(DEFAULT_TIME2_RETAIN, 0);
}

#[test]
fn initial_r2t_and_immediate_data_default_to_yes() {
    assert_eq!(LoginBool::from_bool(INITIAL_R2T), LoginBool::Yes);
    assert_eq!(LoginBool::from_bool(IMMEDIATE_DATA), LoginBool::Yes);
}

#[test]
fn login_bool_parses_yes_and_no_only() {
    assert_eq!(LoginBool::parse("Yes"), Some(LoginBool::Yes));
    assert_eq!(LoginBool::parse("No"), Some(LoginBool::No));
    assert_eq!(LoginBool::parse("yes"), None);
    assert_eq!(LoginBool::parse(""), None);
}

#[test]
fn burst_lengths_match_adrs() {
    assert_eq!(FIRST_BURST_LENGTH, 65_536);
    assert_eq!(MAX_BURST_LENGTH, 262_144);
}

#[test]
fn mrdsl_matches_adr() {
    assert_eq!(MAX_RECV_DATA_SEGMENT_LENGTH, 262_144);
}

#[test]
fn mrdsl_parses_numerical_values_in_range() {
    for (value, parsed) in [
        ("512", Some(512)),
        ("16777215", Some(16_777_215)),
        ("0x200", Some(512)),
        ("511", None),
        ("16777216", None),
        ("0", None),
        ("+512", None),
        ("0512", None),
        ("4294967808", None),
        ("99999999999999999999", None),
        ("", None),
        ("abc", None),
        ("-600", None),
        ("600 ", None),
    ] {
        assert_eq!(
            parse_max_recv_data_segment_length(value),
            parsed,
            "value {value:?}"
        );
    }
}

#[test]
fn login_mrdsl_default_is_rfc() {
    assert_eq!(LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH, 8_192);
}

#[test]
fn data_in_order_keys_are_yes() {
    assert_eq!(LoginBool::from_bool(DATA_PDU_IN_ORDER), LoginBool::Yes);
    assert_eq!(LoginBool::from_bool(DATA_SEQUENCE_IN_ORDER), LoginBool::Yes);
}

#[test]
fn digest_buffer_lengths() {
    assert_eq!(DIGEST_LENGTH, 4);
    assert_eq!(bhs_buffer_len(Digest::None), 48);
    assert_eq!(bhs_buffer_len(Digest::Crc32c), 52);
    assert_eq!(data_buffer_len(262_144, Digest::None), 262_144);
    assert_eq!(data_buffer_len(262_144, Digest::Crc32c), 262_148);
}

#[test]
fn data_segment_read_len_four_digest_combos() {
    assert_eq!(data_segment_read_len(0, Digest::None), 0);
    assert_eq!(data_segment_read_len(0, Digest::Crc32c), 0);
    assert_eq!(data_segment_read_len(5, Digest::None), 8);
    assert_eq!(data_segment_read_len(5, Digest::Crc32c), 12);
}

#[test]
fn default_login_parameters_match_constants() {
    let params = LoginParameters::default();
    assert_eq!(params.error_recovery_level, ERROR_RECOVERY_LEVEL);
    assert_eq!(params.header_digest, Digest::None);
    assert_eq!(params.data_digest, Digest::None);
    assert_eq!(params.max_connections, MAX_CONNECTIONS);
    assert_eq!(params.initial_r2t, LoginBool::Yes);
    assert_eq!(params.immediate_data, LoginBool::Yes);
    assert_eq!(params.first_burst_length, FIRST_BURST_LENGTH);
    assert_eq!(params.max_burst_length, MAX_BURST_LENGTH);
    assert_eq!(
        params.max_recv_data_segment_length,
        MAX_RECV_DATA_SEGMENT_LENGTH
    );
    assert_eq!(params.data_pdu_in_order, LoginBool::Yes);
    assert_eq!(params.data_sequence_in_order, LoginBool::Yes);
}
