use super::*;
use crate::keys::{
    DATA_PDU_IN_ORDER, DATA_SEQUENCE_IN_ORDER, FIRST_BURST_LENGTH, IMMEDIATE_DATA, INITIAL_R2T,
    LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH, MAX_BURST_LENGTH, MAX_CONNECTIONS,
};
use crate::pdu::{
    ISCSI_VERSION, STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_AUTH_FAILED,
    STATUS_DETAIL_AUTHORIZATION_FAILED, STATUS_DETAIL_MISC, STATUS_DETAIL_MISSING_FIELDS,
    STATUS_DETAIL_SESSION_DOES_NOT_EXIST, STATUS_DETAIL_TGT_NOT_FOUND,
    STATUS_DETAIL_VERSION_MISMATCH,
};
use crate::text::NOT_UNDERSTOOD;

/// The challenge of every login here.
const CHALLENGE: ChapChallenge = ChapChallenge {
    identifier: 7,
    challenge: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
};

fn snapshot_ok() -> LoginConfigSnapshot {
    LoginConfigSnapshot {
        advertised_mrdsl: 262_144,
        target_exists: true,
        initiator_authorized: true,
        session_exists: false,
        max_connections: 4,
        max_burst_length: MAX_BURST_LENGTH,
        immediate_data: true,
        initiator_credential: None,
        target_credential: None,
        portal_group_tag: crate::DEFAULT_TARGET_PORTAL_GROUP_TAG,
    }
}

fn snapshot_missing() -> LoginConfigSnapshot {
    LoginConfigSnapshot {
        advertised_mrdsl: 262_144,
        target_exists: false,
        initiator_authorized: false,
        session_exists: false,
        max_connections: 4,
        max_burst_length: MAX_BURST_LENGTH,
        immediate_data: true,
        initiator_credential: None,
        target_credential: None,
        portal_group_tag: crate::DEFAULT_TARGET_PORTAL_GROUP_TAG,
    }
}

fn keys(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut text = TextKeys::new();
    for (key, value) in pairs {
        text.push(*key, *value);
    }
    text.serialize()
}

/// The Time2 keys libiscsi and open-iscsi send in every leading login, so
/// that it gets no Target offer (ADR-0126).
const TIME2: [(&str, &str); 2] = [("DefaultTime2Wait", "2"), ("DefaultTime2Retain", "0")];

/// [`keys`] of a leading login: `pairs`, then each key of [`TIME2`] that
/// `pairs` leaves out.
fn leading_keys(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut all = pairs.to_vec();
    for time2 in TIME2 {
        if !pairs.iter().any(|(key, _)| *key == time2.0) {
            all.push(time2);
        }
    }
    keys(&all)
}

fn request(
    stage: LoginStage,
    next: LoginStage,
    transit: bool,
    continue_login: bool,
    data: Vec<u8>,
) -> Pdu {
    Pdu::LoginRequest(LoginRequest {
        transit,
        continue_login,
        current_stage: stage,
        next_stage: next,
        version_max: ISCSI_VERSION,
        version_min: ISCSI_VERSION,
        isid: [0x80, 0, 0, 0, 0, 1],
        tsih: 0,
        itt: 1,
        cid: 1,
        cmd_sn: 0,
        exp_stat_sn: 0,
        data_segment: data,
    })
}

fn step_ok(
    sm: &mut LoginStateMachine,
    pdu: &Pdu,
    snapshot: Option<&LoginConfigSnapshot>,
) -> LoginStep {
    sm.step(pdu, snapshot).expect("step")
}

fn first_text(responses: &[LoginResponse]) -> TextKeys {
    TextKeys::parse(&responses[0].data_segment).expect("text")
}

#[test]
fn new_login_sm_starts_in_security_negotiation() {
    let sm = LoginStateMachine::new(CHALLENGE);
    assert_eq!(sm.phase(), LoginPhase::SecurityNegotiation);
}

#[test]
fn new_login_sm_uses_login_default_mrdsl() {
    let sm = LoginStateMachine::new(CHALLENGE);
    let params = sm.parameters();
    assert_eq!(params.max_connections, MAX_CONNECTIONS);
    assert_eq!(
        params.initial_r2t.as_str(),
        if INITIAL_R2T { "Yes" } else { "No" }
    );
    assert_eq!(
        params.immediate_data.as_str(),
        if IMMEDIATE_DATA { "Yes" } else { "No" }
    );
    assert_eq!(params.first_burst_length, FIRST_BURST_LENGTH);
    assert_eq!(params.max_burst_length, MAX_BURST_LENGTH);
    assert_eq!(
        params.max_recv_data_segment_length,
        LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH
    );
    assert_eq!(
        params.data_pdu_in_order.as_str(),
        if DATA_PDU_IN_ORDER { "Yes" } else { "No" }
    );
    assert_eq!(
        params.data_sequence_in_order.as_str(),
        if DATA_SEQUENCE_IN_ORDER { "Yes" } else { "No" }
    );
}

#[test]
fn payload_split_empty_is_one_chunk() {
    let mut split = LoginPayloadSplit::begin(Vec::new());
    let chunk = split.take_chunk(8192).expect("chunk");
    assert!(chunk.data.is_empty());
    assert!(!chunk.continue_login);
    assert!(split.is_finished());
}

#[test]
fn payload_split_across_mrdsl() {
    let payload: Vec<u8> = (0u8..10).collect();
    let mut split = LoginPayloadSplit::begin(payload.clone());
    let first = split.take_chunk(4).expect("first");
    assert_eq!(first.data, payload[..4]);
    assert!(first.continue_login);
    let second = split.take_chunk(4).expect("second");
    assert_eq!(second.data, payload[4..8]);
    let last = split.take_chunk(4).expect("last");
    assert_eq!(last.data, payload[8..]);
    assert!(!last.continue_login);
}

#[test]
fn missing_initiator_name_fails() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        keys(&[("SessionType", "Discovery")]),
    );
    let LoginStep::Fail { response, .. } = step_ok(&mut sm, &pdu, None) else {
        panic!("expected Fail");
    };
    assert_eq!(response.status_class, STATUS_CLASS_INITIATOR_ERROR);
    assert_eq!(response.status_detail, STATUS_DETAIL_MISSING_FIELDS);
}

#[test]
fn a_chap_only_offer_without_an_initiator_credential_fails() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::SecurityNegotiation,
        LoginStage::LoginOperationalNegotiation,
        true,
        false,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("AuthMethod", "CHAP"),
        ]),
    );
    let LoginStep::Fail { response, .. } = step_ok(&mut sm, &pdu, None) else {
        panic!("expected Fail");
    };
    assert_eq!(response.status_detail, STATUS_DETAIL_AUTH_FAILED);
}

fn login_with_tsih(tsih: u16, snapshot: LoginConfigSnapshot) -> (u8, LoginRefusal) {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut pdu = request(
        LoginStage::SecurityNegotiation,
        LoginStage::SecurityNegotiation,
        false,
        false,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("TargetName", "iqn.example:target"),
        ]),
    );
    let Pdu::LoginRequest(ref mut req) = pdu else {
        unreachable!();
    };
    req.tsih = tsih;
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    assert_eq!(sm.tsih(), tsih);
    let LoginStep::Fail { response, refusal } = step_ok(&mut sm, &pdu, Some(&snapshot)) else {
        panic!("expected Fail");
    };
    (response.status_detail, refusal)
}

#[test]
fn unknown_tsih_is_session_does_not_exist() {
    assert_eq!(
        login_with_tsih(7, snapshot_ok()),
        (
            STATUS_DETAIL_SESSION_DOES_NOT_EXIST,
            LoginRefusal::NoSuchSession { tsih: 7 }
        )
    );
}

fn live_session() -> LoginConfigSnapshot {
    LoginConfigSnapshot {
        session_exists: true,
        ..snapshot_ok()
    }
}

/// One Login Request in Operational Negotiation that goes to Full Feature
/// Phase, on TSIH `tsih`, with `extra` keys after the identity.
fn operational_login(tsih: u16, extra: &[(&str, &str)]) -> Pdu {
    let mut pairs = vec![
        ("InitiatorName", "iqn.example:init"),
        ("TargetName", "iqn.example:disk"),
    ];
    pairs.extend_from_slice(extra);
    let mut pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        if tsih == 0 {
            leading_keys(&pairs)
        } else {
            keys(&pairs)
        },
    );
    let Pdu::LoginRequest(ref mut req) = pdu else {
        unreachable!();
    };
    req.tsih = tsih;
    req.cmd_sn = 40;
    pdu
}

#[test]
fn a_live_tsih_joins_its_session() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(
        7,
        &[
            ("HeaderDigest", "CRC32C"),
            ("DataDigest", "None"),
            ("MaxRecvDataSegmentLength", "16384"),
        ],
    );
    let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&live_session()))
    else {
        panic!("expected Complete");
    };
    assert!(!success.leading);
    assert_eq!(success.cmd_sn, 40);
    assert_eq!(success.parameters.header_digest, Digest::Crc32c);
    assert_eq!(success.parameters.max_recv_data_segment_length, 16_384);
    assert!(responses.iter().all(|response| response.tsih == 7));
    let text = first_text(&responses);
    assert_eq!(text.lookup("HeaderDigest"), Some("CRC32C"));
}

/// Each side declares the MaxRecvDataSegmentLength it receives: the Target
/// declares the smaller value, and keeps the initiator's, which bounds what
/// the Target sends (RFC 7143 13.12).
#[test]
fn the_initiator_limit_is_kept_apart_from_the_declared_one() {
    let snapshot = LoginConfigSnapshot {
        advertised_mrdsl: 8192,
        ..live_session()
    };
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(7, &[("MaxRecvDataSegmentLength", "262144")]);
    let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&snapshot)) else {
        panic!("expected Complete");
    };
    assert_eq!(success.parameters.max_recv_data_segment_length, 8192);
    assert_eq!(
        success.parameters.initiator_max_recv_data_segment_length,
        262_144
    );
    let text = first_text(&responses);
    assert_eq!(text.lookup("MaxRecvDataSegmentLength"), Some("8192"));
}

/// An initiator that declares no MaxRecvDataSegmentLength receives at most
/// the RFC default of 8192 bytes (RFC 7143 13.12).
#[test]
fn an_undeclared_initiator_limit_is_the_default() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(7, &[]);
    let LoginStep::Complete { success, .. } = step_ok(&mut sm, &pdu, Some(&live_session())) else {
        panic!("expected Complete");
    };
    assert_eq!(
        success.parameters.initiator_max_recv_data_segment_length,
        8192
    );
}

/// A Target whose daemon value is 4096.
fn receives_4096(snapshot: LoginConfigSnapshot) -> LoginConfigSnapshot {
    LoginConfigSnapshot {
        advertised_mrdsl: 4096,
        ..snapshot
    }
}

/// Every MaxRecvDataSegmentLength value in `responses`.
fn declared_limits(responses: &[LoginResponse]) -> Vec<String> {
    let data: Vec<u8> = responses
        .iter()
        .flat_map(|response| response.data_segment.iter().copied())
        .collect();
    TextKeys::parse(&data)
        .expect("text")
        .pairs()
        .iter()
        .filter(|pair| pair.key == "MaxRecvDataSegmentLength")
        .map(|pair| pair.value.clone())
        .collect()
}

/// The responses and parameters of a login that completes at `pdu`.
fn complete(pdu: &Pdu, snapshot: &LoginConfigSnapshot) -> (Vec<LoginResponse>, LoginParameters) {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let step = step_ok(&mut sm, pdu, Some(snapshot));
    let LoginStep::Complete { responses, success } = step else {
        panic!("expected Complete, got {step:?}");
    };
    (responses, success.parameters)
}

/// An initiator that declares no MaxRecvDataSegmentLength assumes the Target
/// receives 8192 bytes, so a Target that receives less declares it, once, in
/// the final response (RFC 7143 6.3, 13.12, ADR-0042).
#[test]
fn an_undeclared_initiator_limit_gets_the_targets_declared() {
    let (responses, parameters) =
        complete(&operational_login(0, &[]), &receives_4096(snapshot_ok()));
    assert!(responses.last().expect("response").transit);
    assert_eq!(declared_limits(&responses), ["4096"]);
    assert_eq!(parameters.max_recv_data_segment_length, 4096);
    assert_eq!(parameters.initiator_max_recv_data_segment_length, 8192);
}

/// The Target declares its limit on every Connection, since the key is
/// Connection-scoped, and on either Session kind.
#[test]
fn the_targets_limit_is_declared_on_joins_and_discovery() {
    let logins = [
        operational_login(7, &[]),
        discovery_join(7, &[]),
        operational(
            true,
            &[DISCOVERY_IDENTITY.as_slice(), TIME2.as_slice()].concat(),
        ),
    ];
    for pdu in logins {
        let (responses, parameters) = complete(&pdu, &receives_4096(live_session()));
        assert_eq!(declared_limits(&responses), ["4096"], "{pdu:?}");
        assert_eq!(parameters.max_recv_data_segment_length, 4096, "{pdu:?}");
    }
}

/// A Target offer is not the final response, so it does not carry the
/// declaration: the response that ends the login does (ADR-0126).
#[test]
fn the_targets_limit_waits_for_the_answer_to_an_offer() {
    let snapshot = receives_4096(snapshot_ok());
    let (mut sm, offer) = offer_to(&NORMAL_IDENTITY, &[], &snapshot);
    assert_eq!(declared_limits(&[offer]), Vec::<String>::new());
    let step = answer(&mut sm, &TIME2, &snapshot);
    let LoginStep::Complete { responses, .. } = step else {
        panic!("expected Complete, got {step:?}");
    };
    assert_eq!(declared_limits(&responses), ["4096"]);
}

/// The Target does not declare the default the initiator already assumes,
/// and answers an initiator's declaration only once.
#[test]
fn the_targets_limit_is_declared_only_when_it_differs_and_once() {
    let (responses, parameters) = complete(&operational_login(0, &[]), &snapshot_ok());
    assert_eq!(declared_limits(&responses), Vec::<String>::new());
    assert_eq!(parameters.max_recv_data_segment_length, 8192);

    let (responses, _) = complete(
        &operational_login(0, &[("MaxRecvDataSegmentLength", "16384")]),
        &receives_4096(snapshot_ok()),
    );
    assert_eq!(declared_limits(&responses), ["4096"]);
}

/// A declared MaxRecvDataSegmentLength outside 512 to 2^24 - 1, or one that
/// is not a numerical-value, fails the negotiation and ends the login on
/// either Session kind (RFC 7143 6.1, 7.12, 13.12).
#[test]
fn a_declared_limit_out_of_range_ends_the_login() {
    for value in ["511", "16777216", "0", "+512", "0512"] {
        let declared = [("MaxRecvDataSegmentLength", value)];
        let discovery = [
            DISCOVERY_IDENTITY.as_slice(),
            TIME2.as_slice(),
            declared.as_slice(),
        ]
        .concat();
        for pdu in [
            operational_login(0, &declared),
            operational(true, &discovery),
        ] {
            let mut sm = LoginStateMachine::new(CHALLENGE);
            let step = step_ok(&mut sm, &pdu, Some(&snapshot_ok()));
            let LoginStep::Fail { refusal, .. } = &step else {
                panic!("expected the login to fail, got {step:?}");
            };
            assert_eq!(
                *refusal,
                LoginRefusal::ValueNotAdmissible {
                    key: "MaxRecvDataSegmentLength".to_owned(),
                    value: value.to_owned(),
                },
                "{pdu:?}"
            );
            assert_eq!(initiator_error(step), STATUS_DETAIL_MISC, "{pdu:?}");
        }
    }
}

/// A declared MaxRecvDataSegmentLength may be a hex-constant (RFC 7143 6.1).
#[test]
fn a_declared_limit_may_be_hex() {
    let (_, parameters) = complete(
        &operational_login(0, &[("MaxRecvDataSegmentLength", "0x200")]),
        &snapshot_ok(),
    );
    assert_eq!(parameters.initiator_max_recv_data_segment_length, 512);
    assert_eq!(parameters.max_recv_data_segment_length, 512);
}

/// One Login Request that goes to Full Feature Phase on TSIH `tsih` with no
/// TargetName, and `extra` keys after the InitiatorName.
fn discovery_join(tsih: u16, extra: &[(&str, &str)]) -> Pdu {
    let mut pairs = vec![("InitiatorName", "iqn.example:init")];
    pairs.extend_from_slice(extra);
    let mut pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        keys(&pairs),
    );
    let Pdu::LoginRequest(ref mut req) = pdu else {
        unreachable!();
    };
    req.tsih = tsih;
    pdu
}

#[test]
fn a_live_tsih_without_a_target_name_joins_a_discovery_session() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = discovery_join(7, &[("HeaderDigest", "CRC32C")]);
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    assert_eq!(sm.session_kind(), SessionKind::Discovery);
    let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&live_session()))
    else {
        panic!("expected Complete");
    };
    assert_eq!(success.kind, SessionKind::Discovery);
    assert!(!success.leading);
    assert_eq!(success.target_name, None);
    assert_eq!(success.parameters.header_digest, Digest::Crc32c);
    assert!(responses.iter().all(|response| response.tsih == 7));
}

#[test]
fn an_unknown_tsih_without_a_target_name_is_session_does_not_exist() {
    for extra in [&[][..], &[("SessionType", "Discovery")][..]] {
        let mut sm = LoginStateMachine::new(CHALLENGE);
        let pdu = discovery_join(7, extra);
        let LoginStep::Fail { response, .. } = step_ok(&mut sm, &pdu, Some(&snapshot_ok())) else {
            panic!("expected Fail with {extra:?}");
        };
        assert_eq!(
            response.status_detail, STATUS_DETAIL_SESSION_DOES_NOT_EXIST,
            "{extra:?}"
        );
    }
}

#[test]
fn session_type_fails_a_login_on_a_live_discovery_session() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = discovery_join(7, &[("SessionType", "Discovery")]);
    let LoginStep::Fail { response, .. } = step_ok(&mut sm, &pdu, Some(&live_session())) else {
        panic!("a Leading Only key should fail the login");
    };
    assert_eq!(response.status_class, STATUS_CLASS_INITIATOR_ERROR);
    assert_eq!(response.status_detail, STATUS_DETAIL_MISC);
    assert_eq!(response.tsih, 7);
}

#[test]
fn a_leading_login_without_a_target_name_is_not_a_discovery_login() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = discovery_join(0, &[]);
    let LoginStep::Fail { response, .. } = step_ok(&mut sm, &pdu, None) else {
        panic!("a Normal login needs a TargetName");
    };
    assert_eq!(sm.session_kind(), SessionKind::Normal);
    assert_eq!(response.status_detail, STATUS_DETAIL_MISSING_FIELDS);
}

#[test]
fn a_leading_only_key_fails_a_non_leading_login() {
    for key in [
        ("MaxConnections", "2"),
        ("InitialR2T", "Yes"),
        ("ErrorRecoveryLevel", "0"),
        ("DefaultTime2Retain", "0"),
        ("SessionType", "Normal"),
        ("MaxOutstandingR2T", "1"),
        ("TaskReporting", "RFC3720"),
        ("iSCSIProtocolLevel", "1"),
        ("X#NodeArchitecture", "Example/1"),
    ] {
        let mut sm = LoginStateMachine::new(CHALLENGE);
        let pdu = operational_login(7, &[key]);
        let LoginStep::Fail { response, refusal } = step_ok(&mut sm, &pdu, Some(&live_session()))
        else {
            panic!("{key:?} should fail the login");
        };
        assert_eq!(
            refusal,
            LoginRefusal::LeadingOnlyKey {
                key: key.0.to_owned()
            }
        );
        assert_eq!(
            response.status_class, STATUS_CLASS_INITIATOR_ERROR,
            "{key:?}"
        );
        assert_eq!(response.status_detail, STATUS_DETAIL_MISC, "{key:?}");
        assert_eq!(response.tsih, 7);
    }
}

#[test]
fn a_leading_login_is_leading() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(0, &[("MaxConnections", "2")]);
    let LoginStep::Complete { success, .. } = step_ok(&mut sm, &pdu, Some(&snapshot_ok())) else {
        panic!("expected Complete");
    };
    assert!(success.leading);
}

fn negotiate_max_connections(offered: &str) -> (Option<String>, u16) {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(0, &[("MaxConnections", offered)]);
    let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    let answer = first_text(&responses)
        .lookup("MaxConnections")
        .map(str::to_owned);
    (answer, success.parameters.max_connections)
}

#[test]
fn max_connections_is_the_smaller_of_both_sides() {
    assert_eq!(negotiate_max_connections("1"), (Some("1".into()), 1));
    assert_eq!(negotiate_max_connections("2"), (Some("2".into()), 2));
    assert_eq!(negotiate_max_connections("65535"), (Some("4".into()), 4));
}

#[test]
fn max_connections_outside_its_range_is_rejected() {
    for offered in ["0", "65536", "many"] {
        assert_eq!(
            negotiate_max_connections(offered),
            (Some("Reject".into()), MAX_CONNECTIONS),
            "{offered}"
        );
    }
}

fn unauthorized() -> LoginConfigSnapshot {
    LoginConfigSnapshot {
        initiator_authorized: false,
        ..snapshot_ok()
    }
}

#[test]
fn an_unauthorized_initiator_gets_authorization_failure() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(0, &[]);
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    let LoginStep::Fail { response, .. } = step_ok(&mut sm, &pdu, Some(&unauthorized())) else {
        panic!("expected Fail");
    };
    assert_eq!(response.status_class, STATUS_CLASS_INITIATOR_ERROR);
    assert_eq!(response.status_detail, STATUS_DETAIL_AUTHORIZATION_FAILED);
}

#[test]
fn the_acl_comes_before_the_tsih() {
    for snapshot in [
        unauthorized(),
        LoginConfigSnapshot {
            session_exists: true,
            ..unauthorized()
        },
    ] {
        assert_eq!(
            login_with_tsih(7, snapshot),
            (
                STATUS_DETAIL_AUTHORIZATION_FAILED,
                LoginRefusal::NotAuthorized
            )
        );
    }
}

#[test]
fn an_unknown_target_comes_before_the_acl() {
    assert_eq!(
        login_with_tsih(0, snapshot_missing()),
        (STATUS_DETAIL_TGT_NOT_FOUND, LoginRefusal::TargetNotFound)
    );
}

#[test]
fn discovery_ignores_the_acl() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        leading_keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("SessionType", "Discovery"),
        ]),
    );
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    assert!(matches!(
        step_ok(&mut sm, &pdu, Some(&unauthorized())),
        LoginStep::Complete { .. }
    ));
}

#[test]
fn tsih_on_a_missing_target_is_not_found() {
    assert_eq!(
        login_with_tsih(7, snapshot_missing()),
        (STATUS_DETAIL_TGT_NOT_FOUND, LoginRefusal::TargetNotFound)
    );
}

#[test]
fn tsih_must_not_change_during_login() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let body = keys(&[("InitiatorName", "iqn.example:init")]);
    let first = request(
        LoginStage::SecurityNegotiation,
        LoginStage::SecurityNegotiation,
        false,
        true,
        body.clone(),
    );
    assert!(matches!(
        step_ok(&mut sm, &first, None),
        LoginStep::Continue(_)
    ));
    let mut second = request(
        LoginStage::SecurityNegotiation,
        LoginStage::SecurityNegotiation,
        false,
        false,
        body,
    );
    let Pdu::LoginRequest(ref mut req) = second else {
        unreachable!();
    };
    req.tsih = 7;
    assert!(sm.step(&second, None).is_err());
}

#[test]
fn version_mismatch_fails() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut pdu = request(
        LoginStage::SecurityNegotiation,
        LoginStage::SecurityNegotiation,
        false,
        false,
        keys(&[("InitiatorName", "iqn.example:init")]),
    );
    let Pdu::LoginRequest(ref mut req) = pdu else {
        unreachable!();
    };
    req.version_min = 1;
    req.version_max = 1;
    let LoginStep::Fail { response, refusal } = step_ok(&mut sm, &pdu, None) else {
        panic!("expected Fail");
    };
    assert_eq!(response.status_detail, STATUS_DETAIL_VERSION_MISMATCH);
    assert_eq!(refusal, LoginRefusal::VersionUnsupported { min: 1 });
}

#[test]
fn security_then_lon_then_complete_normal() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let first = request(
        LoginStage::SecurityNegotiation,
        LoginStage::LoginOperationalNegotiation,
        true,
        false,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("TargetName", "iqn.example:disk"),
            ("AuthMethod", "None,CHAP"),
        ]),
    );
    assert!(matches!(
        step_ok(&mut sm, &first, None),
        LoginStep::NeedConfig
    ));
    let LoginStep::Continue(responses) = step_ok(&mut sm, &first, Some(&snapshot_ok())) else {
        panic!("expected Continue after snapshot");
    };
    let text = first_text(&responses);
    assert_eq!(text.lookup("AuthMethod"), Some("None"));
    assert_eq!(text.lookup("TargetPortalGroupTag"), Some("1"));
    assert!(responses[0].transit);
    assert_eq!(sm.phase(), LoginPhase::LoginOperationalNegotiation);

    let second = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        leading_keys(&[
            ("HeaderDigest", "CRC32C,None"),
            ("DataDigest", "None"),
            ("ErrorRecoveryLevel", "0"),
            ("MaxRecvDataSegmentLength", "8192"),
        ]),
    );
    let LoginStep::Complete { responses, success } =
        step_ok(&mut sm, &second, Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    assert_eq!(success.kind, SessionKind::Normal);
    assert_eq!(success.initiator_name, "iqn.example:init");
    assert_eq!(success.target_name.as_deref(), Some("iqn.example:disk"));
    assert_eq!(success.parameters.header_digest, Digest::Crc32c);
    assert_eq!(responses[0].tsih, 0);
    assert!(responses[0].transit);
    assert_eq!(responses[0].next_stage, LoginStage::FullFeaturePhase);
}

#[test]
fn lon_first_discovery_ignores_target_name() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        leading_keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("SessionType", "Discovery"),
            ("TargetName", "iqn.example:ignored"),
            ("HeaderDigest", "CRC32C,None"),
            ("DataDigest", "None"),
        ]),
    );
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    let LoginStep::Complete { success, .. } = step_ok(&mut sm, &pdu, Some(&snapshot_ok())) else {
        panic!("expected Complete");
    };
    assert_eq!(success.kind, SessionKind::Discovery);
    assert!(success.target_name.is_none());
    assert_eq!(success.parameters.header_digest, Digest::Crc32c);
}

/// Log in offering `offered` for both digests and return the outcome.
fn select_both(session: (&str, &str), offered: &str) -> (Digest, Digest, Vec<u8>) {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        leading_keys(&[
            ("InitiatorName", "iqn.example:init"),
            session,
            ("HeaderDigest", offered),
            ("DataDigest", offered),
        ]),
    );
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    (
        success.parameters.header_digest,
        success.parameters.data_digest,
        responses[0].data_segment.clone(),
    )
}

const NORMAL: (&str, &str) = ("TargetName", "iqn.example:disk");
const DISCOVERY: (&str, &str) = ("SessionType", "Discovery");

#[test]
fn crc32c_is_selected_on_both_session_kinds() {
    for session in [NORMAL, DISCOVERY] {
        let (header, data, body) = select_both(session, "CRC32C");
        assert_eq!((header, data), (Digest::Crc32c, Digest::Crc32c));
        let text = TextKeys::parse(&body).unwrap();
        assert_eq!(text.lookup("HeaderDigest"), Some("CRC32C"));
        assert_eq!(text.lookup("DataDigest"), Some("CRC32C"));
    }
}

#[test]
fn digest_selection_follows_the_initiator_order() {
    let (header, _, _) = select_both(NORMAL, "CRC32C,None");
    assert_eq!(header, Digest::Crc32c);
    let (header, _, _) = select_both(NORMAL, "None,CRC32C");
    assert_eq!(header, Digest::None);
}

#[test]
fn only_unsupported_digests_are_rejected_by_key() {
    let (header, data, body) = select_both(NORMAL, "X-vendor-digest");
    assert_eq!((header, data), (Digest::None, Digest::None));
    let text = TextKeys::parse(&body).unwrap();
    assert_eq!(text.lookup("HeaderDigest"), Some("Reject"));
    assert_eq!(text.lookup("DataDigest"), Some("Reject"));
}

#[test]
fn unknown_target_fails() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("TargetName", "iqn.example:missing"),
        ]),
    );
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    let LoginStep::Fail { response, .. } = step_ok(&mut sm, &pdu, Some(&snapshot_missing())) else {
        panic!("expected Fail");
    };
    assert_eq!(response.status_detail, STATUS_DETAIL_TGT_NOT_FOUND);
}

#[test]
fn continue_bit_assembles_then_completes() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let part1 = keys(&[("InitiatorName", "iqn.example:init")]);
    let first = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::LoginOperationalNegotiation,
        false,
        true,
        part1,
    );
    let LoginStep::Continue(ack) = step_ok(&mut sm, &first, None) else {
        panic!("expected Continue ack");
    };
    assert!(!ack[0].transit);
    assert!(ack[0].data_segment.is_empty());

    let rest = leading_keys(&[
        ("SessionType", "Discovery"),
        ("HeaderDigest", "None"),
        ("DataDigest", "None"),
    ]);
    let second = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        rest,
    );
    assert!(matches!(
        step_ok(&mut sm, &second, None),
        LoginStep::NeedConfig
    ));
    let LoginStep::Complete { success, .. } = step_ok(&mut sm, &second, Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    assert_eq!(success.kind, SessionKind::Discovery);
}

#[test]
fn transit_sn_to_ffp_is_refused() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::SecurityNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("TargetName", "iqn.example:disk"),
            ("AuthMethod", "None"),
        ]),
    );
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    let LoginStep::Continue(responses) = step_ok(&mut sm, &pdu, Some(&snapshot_ok())) else {
        panic!("expected Continue");
    };
    assert!(!responses[0].transit);
    assert_eq!(sm.phase(), LoginPhase::SecurityNegotiation);
}

#[test]
fn unknown_key_is_not_understood() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        leading_keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("SessionType", "Discovery"),
            ("FancyKey", "1"),
        ]),
    );
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    let LoginStep::Complete { responses, .. } = step_ok(&mut sm, &pdu, Some(&snapshot_ok())) else {
        panic!("expected Complete");
    };
    let text = first_text(&responses);
    assert_eq!(text.lookup("FancyKey"), Some("NotUnderstood"));
}

/// An operational key, which RFC 7143 section 13 does not mark Any-Stage,
/// fails a login that sends it in the Security stage (RFC 7143 6.3, 12).
#[test]
fn an_operational_key_in_the_security_stage_fails_the_login() {
    for pair in [
        ("HeaderDigest", "None"),
        ("MaxBurstLength", "262144"),
        ("DefaultTime2Wait", "2"),
        ("IFMarker", "No"),
        ("MaxRecvDataSegmentLength", "8192"),
        ("iSCSIProtocolLevel", "1"),
        ("X#NodeArchitecture", "Example/1"),
    ] {
        let (response, refusal) = failed_step(&[security_none(&[pair])]);
        assert_eq!(
            (response.status_class, response.status_detail),
            (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_MISC),
            "{pair:?}"
        );
        assert_eq!(
            refusal,
            LoginRefusal::KeyOutsideStage {
                key: pair.0.to_owned(),
                stage: LoginStage::SecurityNegotiation,
            }
        );
    }
}

/// AuthMethod and the keys of an authentication method fail a login that
/// sends them in the Operational stage (RFC 7143 6.3, 12).
#[test]
fn a_security_key_in_the_operational_stage_fails_the_login() {
    for pair in [
        ("AuthMethod", "None"),
        ("CHAP_A", "5"),
        ("CHAP_N", "iqn.example:init"),
        ("SRP_U", "user"),
        ("KRB_AP_REQ", "0x00"),
    ] {
        let mut pairs = NORMAL_IDENTITY.to_vec();
        pairs.push(pair);
        let (response, refusal) = failed_step(&[operational(false, &pairs)]);
        assert_eq!(
            (response.status_class, response.status_detail),
            (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_MISC),
            "{pair:?}"
        );
        assert_eq!(
            refusal,
            LoginRefusal::KeyOutsideStage {
                key: pair.0.to_owned(),
                stage: LoginStage::LoginOperationalNegotiation,
            }
        );
    }
}

/// The Any-Stage keys an initiator sends are accepted in either stage, and
/// get no answer (RFC 7143 13.4, 13.5, 13.7, 13.21).
#[test]
fn any_stage_keys_are_accepted_in_both_stages() {
    let any_stage = [
        ("InitiatorName", "iqn.example:init"),
        ("TargetName", "iqn.example:disk"),
        ("SessionType", "Normal"),
        ("InitiatorAlias", "host"),
    ];

    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut security_keys = any_stage.to_vec();
    security_keys.push(("AuthMethod", "None"));
    let (text, _) = continued(step_ok(
        &mut sm,
        &security(true, &security_keys),
        Some(&snapshot_ok()),
    ));
    for (key, _) in any_stage {
        assert_eq!(text.lookup(key), None, "{key} in the Security stage");
    }
    assert!(matches!(
        step_ok(&mut sm, &operational(true, &TIME2), Some(&snapshot_ok())),
        LoginStep::Complete { .. }
    ));

    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut operational_keys = any_stage.to_vec();
    operational_keys.extend(TIME2);
    let LoginStep::Complete { responses, .. } = step_ok(
        &mut sm,
        &operational(true, &operational_keys),
        Some(&snapshot_ok()),
    ) else {
        panic!("expected Complete");
    };
    for (key, _) in any_stage {
        assert_eq!(first_text(&responses).lookup(key), None, "{key}");
    }
}

/// A key only a target sends fails the login when an initiator sends it, in
/// either stage (RFC 7143 13.6, 13.8, 13.9), and so does SendTargets, which
/// is used in Full Feature Phase only (13.3).
#[test]
fn a_key_an_initiator_may_not_send_fails_the_login() {
    for pair in [
        ("TargetAlias", "disk"),
        ("TargetAddress", "192.0.2.1:3260,1"),
        ("TargetPortalGroupTag", "1"),
        ("SendTargets", "All"),
    ] {
        let mut pairs = NORMAL_IDENTITY.to_vec();
        pairs.push(pair);
        for request in [security_none(&[pair]), operational(false, &pairs)] {
            let response = failed_login(&[request]);
            assert_eq!(
                (response.status_class, response.status_detail),
                (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_MISC),
                "{pair:?}"
            );
        }
    }
}

/// A key neither RFC 7143 nor RFC 7144 defines gets NotUnderstood in the
/// Security stage too, since riscsi cannot tell its stage (RFC 7143 6.2).
#[test]
fn an_unknown_key_in_the_security_stage_is_not_understood() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let (text, _) = continued(step_ok(
        &mut sm,
        &security_none(&[("X-com.example.auth", "1")]),
        Some(&snapshot_ok()),
    ));
    assert_eq!(text.lookup("X-com.example.auth"), Some("NotUnderstood"));
}

/// The keys of KRB5 and SRP, which RFC 7143 12.1.1 and 12.1.2 define, are
/// never NotUnderstood (6.2). riscsi never selects either method, so each
/// is outside its exchange and fails the login with an initiator error.
const UNSELECTED_METHOD_PAIRS: [(&str, &str); 10] = [
    ("KRB_AP_REQ", "0x00"),
    ("KRB_AP_REP", "0x00"),
    ("SRP_U", "user"),
    ("TargetAuth", "Yes"),
    ("SRP_GROUP", "SRP-1536"),
    ("SRP_s", "0x00"),
    ("SRP_A", "0x00"),
    ("SRP_B", "0x00"),
    ("SRP_M", "0x00"),
    ("SRP_HM", "0x00"),
];

#[test]
fn a_key_of_an_unselected_method_in_the_security_stage_fails_the_login() {
    for pair in UNSELECTED_METHOD_PAIRS {
        let (response, refusal) = failed_step(&[security_none(&[pair])]);
        assert_eq!(
            (response.status_class, response.status_detail),
            (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_MISC),
            "{pair:?}"
        );
        assert_eq!(
            refusal,
            LoginRefusal::UnselectedMethodKey {
                key: pair.0.to_owned(),
            }
        );
    }
}

#[test]
fn a_key_of_an_unselected_method_during_chap_fails_the_login() {
    let snapshot = chap_snapshot(false);
    for pair in UNSELECTED_METHOD_PAIRS {
        let mut sm = challenged(&snapshot);
        let alice_r = chap_r(ALICE_SECRET);
        let pairs = [("CHAP_N", ALICE_CHAP), ("CHAP_R", alice_r.as_str()), pair];
        let step = step_ok(&mut sm, &security(true, &pairs), Some(&snapshot));
        let LoginStep::Fail { response, refusal } = step else {
            panic!("expected {pair:?} to fail the login, got {step:?}");
        };
        assert_eq!(
            (response.status_class, response.status_detail),
            (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_MISC),
            "{pair:?}"
        );
        assert_eq!(
            refusal,
            LoginRefusal::UnselectedMethodKey {
                key: pair.0.to_owned(),
            }
        );
    }
}

/// `SRP_N` and `SRP_g` appear only in the examples of RFC 7143 Appendix B,
/// which 12.1.2 does not define, so they stay NotUnderstood.
#[test]
fn srp_keys_only_the_appendix_names_are_not_understood() {
    for key in ["SRP_N", "SRP_g"] {
        let mut sm = LoginStateMachine::new(CHALLENGE);
        let (text, _) = continued(step_ok(
            &mut sm,
            &security_none(&[(key, "0x00")]),
            Some(&snapshot_ok()),
        ));
        assert_eq!(text.lookup(key), Some("NotUnderstood"), "{key}");
    }
}

#[test]
fn t_and_c_together_is_silent_error() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::SecurityNegotiation,
        LoginStage::SecurityNegotiation,
        true,
        true,
        keys(&[("InitiatorName", "iqn.example:init")]),
    );
    let err = sm.step(&pdu, None).expect_err("T+C");
    assert!(matches!(err, Error::InvalidPdu(_)));
}

#[test]
fn normal_transit_without_target_name_fails() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        keys(&[("InitiatorName", "iqn.example:init")]),
    );
    let LoginStep::Fail { response, .. } = step_ok(&mut sm, &pdu, None) else {
        panic!("expected Fail");
    };
    assert_eq!(response.status_detail, STATUS_DETAIL_MISSING_FIELDS);
}

/// Answers longer than the smallest MaxRecvDataSegmentLength an initiator
/// may declare, 512 bytes, go in several responses.
#[test]
fn login_responses_split_when_text_exceeds_initiator_mrdsl() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    // 32 answers of `UnknownKeyNN=NotUnderstood` and a NUL: 864 bytes.
    let unknown: Vec<String> = (0..32).map(|idx| format!("UnknownKey{idx:02}")).collect();
    let mut pairs = vec![
        ("InitiatorName", "iqn.example:init"),
        ("SessionType", "Discovery"),
        ("MaxRecvDataSegmentLength", "512"),
    ];
    pairs.extend(unknown.iter().map(|key| (key.as_str(), "1")));
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        leading_keys(&pairs),
    );
    assert!(matches!(
        step_ok(&mut sm, &pdu, None),
        LoginStep::NeedConfig
    ));
    let LoginStep::Complete { responses, .. } = step_ok(&mut sm, &pdu, Some(&snapshot_ok())) else {
        panic!("expected Complete");
    };
    assert!(
        responses.len() > 1,
        "expected C-split, got {}",
        responses.len()
    );
    assert!(responses[0].continue_login);
    assert!(!responses.last().expect("last").continue_login);
    assert!(responses.last().expect("last").transit);
    assert!(!responses[0].transit);
}

fn negotiate_time2(wait: &str, retain: &str) -> (TextKeys, LoginParameters) {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("TargetName", "iqn.example:disk"),
            ("DefaultTime2Wait", wait),
            ("DefaultTime2Retain", retain),
        ]),
    );
    let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    (first_text(&responses), success.parameters)
}

#[test]
fn time2_wait_takes_the_larger_value() {
    let (text, parameters) = negotiate_time2("0", "20");
    assert_eq!(text.lookup("DefaultTime2Wait"), Some("2"));
    assert_eq!(parameters.default_time2_wait, 2);

    let (text, parameters) = negotiate_time2("3600", "20");
    assert_eq!(text.lookup("DefaultTime2Wait"), Some("3600"));
    assert_eq!(parameters.default_time2_wait, 3600);
}

#[test]
fn time2_retain_is_always_zero() {
    let (text, parameters) = negotiate_time2("2", "20");
    assert_eq!(text.lookup("DefaultTime2Retain"), Some("0"));
    assert_eq!(parameters.default_time2_retain, 0);

    let (text, _) = negotiate_time2("2", "0");
    assert_eq!(text.lookup("DefaultTime2Retain"), Some("0"));
}

/// A Reject leaves the DefaultTime2Wait default of 2, which riscsi keeps.
#[test]
fn a_time2_wait_out_of_range_is_rejected() {
    for offered in ["3601", "x"] {
        let (text, parameters) = negotiate_time2(offered, "0");
        assert_eq!(text.lookup("DefaultTime2Wait"), Some("Reject"), "{offered}");
        assert_eq!(
            parameters.default_time2_wait, DEFAULT_TIME2_WAIT,
            "{offered}"
        );
    }
}

/// A Reject would leave the DefaultTime2Retain default of 20, which riscsi
/// cannot keep, so an inadmissible offer fails a leading login of either
/// Session kind (RFC 7143 6.2.2, 7.12).
#[test]
fn an_inadmissible_time2_retain_fails_the_login() {
    for identity in [NORMAL_IDENTITY, DISCOVERY_IDENTITY] {
        for offered in ["3601", "abc", "-1", "Irrelevant", "Reject"] {
            let mut pairs = identity.to_vec();
            pairs.extend_from_slice(&[("DefaultTime2Wait", "2"), ("DefaultTime2Retain", offered)]);
            let mut sm = LoginStateMachine::new(CHALLENGE);
            let step = step_ok(&mut sm, &operational(true, &pairs), Some(&snapshot_ok()));
            assert_eq!(
                initiator_error(step),
                STATUS_DETAIL_MISC,
                "{identity:?} {offered}"
            );
        }
    }
}

/// The answers to the burst keys `offered` and the parameters agreed.
fn negotiate_bursts(offered: &[(&str, &str)]) -> (TextKeys, LoginParameters) {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(0, offered);
    let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    (first_text(&responses), success.parameters)
}

#[test]
fn max_burst_length_is_the_smaller_of_both_sides() {
    for (offered, agreed) in [
        ("512", 512),
        ("8192", 8192),
        ("262144", 262_144),
        ("16777215", 262_144),
    ] {
        let (text, parameters) = negotiate_bursts(&[("MaxBurstLength", offered)]);
        let expected = agreed.to_string();
        assert_eq!(
            text.lookup("MaxBurstLength"),
            Some(expected.as_str()),
            "{offered}"
        );
        assert_eq!(parameters.max_burst_length, agreed, "{offered}");
    }
}

#[test]
fn max_burst_length_answers_at_most_the_targets_setting() {
    let snapshot = LoginConfigSnapshot {
        max_burst_length: 1_048_576,
        ..snapshot_ok()
    };
    for (offered, agreed) in [
        ("65536", 65_536),
        ("1048576", 1_048_576),
        ("16777215", 1_048_576),
    ] {
        let mut sm = LoginStateMachine::new(CHALLENGE);
        let pdu = operational_login(0, &[("MaxBurstLength", offered)]);
        let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&snapshot))
        else {
            panic!("expected Complete");
        };
        let expected = agreed.to_string();
        assert_eq!(
            first_text(&responses).lookup("MaxBurstLength"),
            Some(expected.as_str()),
            "{offered}"
        );
        assert_eq!(success.parameters.max_burst_length, agreed, "{offered}");
    }
}

/// The result function is And, with the Target's `immediate_data` as
/// riscsi's value (RFC 7143 13.11, ADR-0103).
#[test]
fn immediate_data_answers_the_and_of_the_offer_and_the_targets_setting() {
    for (offered, allowed, answer, agreed) in [
        ("Yes", true, "Yes", LoginBool::Yes),
        ("Yes", false, "No", LoginBool::No),
        ("No", true, "No", LoginBool::No),
        ("No", false, "No", LoginBool::No),
        ("yes", true, "Reject", LoginBool::Yes),
    ] {
        let snapshot = LoginConfigSnapshot {
            immediate_data: allowed,
            ..snapshot_ok()
        };
        let mut sm = LoginStateMachine::new(CHALLENGE);
        let pdu = operational_login(0, &[("ImmediateData", offered)]);
        let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&snapshot))
        else {
            panic!("expected Complete");
        };
        assert_eq!(
            first_text(&responses).lookup("ImmediateData"),
            Some(answer),
            "{offered} {allowed}"
        );
        assert_eq!(
            success.parameters.immediate_data, agreed,
            "{offered} {allowed}"
        );
    }
}

/// An initiator that does not send the key to a Target whose
/// `immediate_data` is true has agreed the RFC 7143 13.11 default of Yes, and
/// gets no Target offer for it (ADR-0126).
#[test]
fn an_immediate_data_left_out_is_yes_where_the_target_allows_it() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(0, &[]);
    let LoginStep::Complete { responses, success } = step_ok(&mut sm, &pdu, Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    assert_eq!(first_text(&responses).lookup("ImmediateData"), None);
    assert_eq!(success.parameters.immediate_data, LoginBool::Yes);
}

/// A Login Request on a new Session that goes to Full Feature Phase when
/// `transit` is set, with only `pairs`.
fn operational(transit: bool, pairs: &[(&str, &str)]) -> Pdu {
    request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        transit,
        false,
        keys(pairs),
    )
}

const NORMAL_IDENTITY: [(&str, &str); 2] = [
    ("InitiatorName", "iqn.example:init"),
    ("TargetName", "iqn.example:disk"),
];

const DISCOVERY_IDENTITY: [(&str, &str); 2] = [
    ("InitiatorName", "iqn.example:init"),
    ("SessionType", "Discovery"),
];

/// A leading login whose request to go to Full Feature Phase carries
/// `identity` and `pairs`, the Target offer it got, and its machine,
/// waiting for the answer.
fn offer_to(
    identity: &[(&str, &str)],
    pairs: &[(&str, &str)],
    snapshot: &LoginConfigSnapshot,
) -> (LoginStateMachine, LoginResponse) {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut all = identity.to_vec();
    all.extend_from_slice(pairs);
    let LoginStep::Continue(mut responses) =
        step_ok(&mut sm, &operational(true, &all), Some(snapshot))
    else {
        panic!("expected a Target offer");
    };
    assert_eq!(responses.len(), 1);
    (sm, responses.remove(0))
}

/// The keys of `response`.
fn text_of(response: &LoginResponse) -> TextKeys {
    TextKeys::parse(&response.data_segment).expect("text")
}

/// The step after the initiator answers with `pairs` in a request that goes
/// to Full Feature Phase.
fn answer(
    sm: &mut LoginStateMachine,
    pairs: &[(&str, &str)],
    snapshot: &LoginConfigSnapshot,
) -> LoginStep {
    step_ok(sm, &operational(true, pairs), Some(snapshot))
}

/// The status detail of the initiator error that `step` fails the login with.
fn initiator_error(step: LoginStep) -> u8 {
    let LoginStep::Fail { response, .. } = step else {
        panic!("expected the login to fail, got {step:?}");
    };
    assert_eq!(response.status_class, STATUS_CLASS_INITIATOR_ERROR);
    response.status_detail
}

/// A leading login that leaves out both Time2 keys is offered
/// DefaultTime2Wait=2 and DefaultTime2Retain=0, with the T bit at 0, on
/// either Session kind (RFC 7143 6.2, 6.3, ADR-0126).
#[test]
fn a_leading_login_that_omits_both_time2_keys_is_offered_them() {
    for identity in [NORMAL_IDENTITY, DISCOVERY_IDENTITY] {
        let (mut sm, offer) = offer_to(&identity, &[], &snapshot_ok());
        assert!(!offer.transit, "{identity:?}");
        assert_eq!(offer.current_stage, LoginStage::LoginOperationalNegotiation);
        assert_eq!(offer.next_stage, LoginStage::LoginOperationalNegotiation);
        let text = text_of(&offer);
        assert_eq!(text.lookup("DefaultTime2Wait"), Some("2"), "{identity:?}");
        assert_eq!(text.lookup("DefaultTime2Retain"), Some("0"), "{identity:?}");
        assert_eq!(text.lookup("ImmediateData"), None, "{identity:?}");

        let step = answer(&mut sm, &TIME2, &snapshot_ok());
        let LoginStep::Complete { responses, success } = step else {
            panic!("expected Complete, got {step:?}");
        };
        let text = first_text(&responses);
        assert_eq!(text.lookup("DefaultTime2Wait"), None, "an answer");
        assert_eq!(text.lookup("DefaultTime2Retain"), None, "an answer");
        assert_eq!(success.parameters.default_time2_wait, 2);
        assert_eq!(success.parameters.default_time2_retain, 0);
    }
}

/// Only the key left out is offered.
#[test]
fn a_leading_login_that_omits_one_time2_key_is_offered_that_one() {
    let (_, offer) = offer_to(
        &NORMAL_IDENTITY,
        &[("DefaultTime2Wait", "5")],
        &snapshot_ok(),
    );
    let text = text_of(&offer);
    assert_eq!(text.lookup("DefaultTime2Wait"), Some("5"), "the answer");
    assert_eq!(text.lookup("DefaultTime2Retain"), Some("0"));
    assert_eq!(
        text.pairs()
            .iter()
            .filter(|pair| pair.key == "DefaultTime2Wait")
            .count(),
        1
    );

    let (_, offer) = offer_to(
        &NORMAL_IDENTITY,
        &[("DefaultTime2Retain", "20")],
        &snapshot_ok(),
    );
    let text = text_of(&offer);
    assert_eq!(text.lookup("DefaultTime2Wait"), Some("2"));
    assert_eq!(
        text.pairs()
            .iter()
            .filter(|pair| pair.key == "DefaultTime2Retain")
            .count(),
        1
    );
}

/// A non-leading login carries no Leading Only key, and is offered none.
#[test]
fn a_non_leading_login_is_offered_nothing() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(7, &[]);
    let step = step_ok(
        &mut sm,
        &pdu,
        Some(&LoginConfigSnapshot {
            immediate_data: false,
            ..live_session()
        }),
    );
    assert!(matches!(step, LoginStep::Complete { .. }), "{step:?}");
}

/// The result function is Maximum, so riscsi takes a larger wait, and a
/// Reject keeps the default of 2 that riscsi offered.
#[test]
fn an_offered_time2_wait_takes_the_answer() {
    for (answered, agreed) in [
        ("2", 2),
        ("10", 10),
        ("0xa", 10),
        ("3600", 3600),
        ("Reject", 2),
    ] {
        let (mut sm, _) = offer_to(&NORMAL_IDENTITY, &[], &snapshot_ok());
        let step = answer(
            &mut sm,
            &[("DefaultTime2Wait", answered), ("DefaultTime2Retain", "0")],
            &snapshot_ok(),
        );
        let LoginStep::Complete { success, .. } = step else {
            panic!("expected Complete for {answered}, got {step:?}");
        };
        assert_eq!(success.parameters.default_time2_wait, agreed, "{answered}");
    }
}

/// An answer that is not admissible, or that would leave a value riscsi
/// cannot keep, fails the login (RFC 7143 6.2.2, 7.12).
#[test]
fn an_inadmissible_answer_to_a_time2_offer_fails_the_login() {
    let answers = [
        ("DefaultTime2Wait", "1"),
        ("DefaultTime2Wait", "3601"),
        ("DefaultTime2Wait", "x"),
        ("DefaultTime2Wait", "Irrelevant"),
        ("DefaultTime2Wait", "NotUnderstood"),
        ("DefaultTime2Retain", "1"),
        ("DefaultTime2Retain", "20"),
        ("DefaultTime2Retain", "Reject"),
        ("DefaultTime2Retain", "Irrelevant"),
        ("DefaultTime2Retain", "NotUnderstood"),
    ];
    for bad in answers {
        let mut pairs = TIME2.to_vec();
        for pair in &mut pairs {
            if pair.0 == bad.0 {
                *pair = bad;
            }
        }
        let (mut sm, _) = offer_to(&NORMAL_IDENTITY, &[], &snapshot_ok());
        let step = answer(&mut sm, &pairs, &snapshot_ok());
        assert_eq!(initiator_error(step), STATUS_DETAIL_MISC, "{bad:?}");
    }
}

/// A request that goes to Full Feature Phase without a required answer fails
/// the login, since an offer made again would negotiate the key twice.
#[test]
fn an_unanswered_time2_offer_fails_the_login() {
    for (pairs, unanswered) in [
        (&[][..], "DefaultTime2Wait"),
        (&[("DefaultTime2Wait", "2")][..], "DefaultTime2Retain"),
        (&[("DefaultTime2Retain", "0")][..], "DefaultTime2Wait"),
    ] {
        let (mut sm, _) = offer_to(&NORMAL_IDENTITY, &[], &snapshot_ok());
        let step = answer(&mut sm, pairs, &snapshot_ok());
        let LoginStep::Fail { refusal, .. } = &step else {
            panic!("expected the login to fail, got {step:?}");
        };
        assert_eq!(
            *refusal,
            LoginRefusal::OfferUnanswered { key: unanswered },
            "{pairs:?}"
        );
        assert_eq!(initiator_error(step), STATUS_DETAIL_MISC, "{pairs:?}");
    }
}

/// An answer may come in a request with the T bit at 0, and the login goes to
/// Full Feature Phase on a later request.
#[test]
fn an_answer_with_the_t_bit_at_0_waits_for_the_transit() {
    let (mut sm, _) = offer_to(&NORMAL_IDENTITY, &[], &snapshot_ok());
    let step = step_ok(&mut sm, &operational(false, &TIME2), Some(&snapshot_ok()));
    let LoginStep::Continue(responses) = step else {
        panic!("expected Continue, got {step:?}");
    };
    assert!(!responses[0].transit);
    assert!(matches!(
        answer(&mut sm, &[], &snapshot_ok()),
        LoginStep::Complete { .. }
    ));
}

fn without_immediate_data() -> LoginConfigSnapshot {
    LoginConfigSnapshot {
        immediate_data: false,
        ..snapshot_ok()
    }
}

/// A Normal login that leaves ImmediateData out to a Target whose
/// `immediate_data` is false is offered ImmediateData=No, whose answer is
/// optional (RFC 7143 6.2.2, 13.11).
#[test]
fn an_immediate_data_left_out_is_offered_no_where_the_target_refuses_it() {
    for answered in [None, Some("No")] {
        let (mut sm, offer) = offer_to(&NORMAL_IDENTITY, &TIME2, &without_immediate_data());
        assert!(!offer.transit);
        let text = text_of(&offer);
        assert_eq!(text.lookup("ImmediateData"), Some("No"));
        assert_eq!(text.lookup("DefaultTime2Retain"), Some("0"), "the answer");

        let pairs: Vec<_> = answered
            .map(|value| ("ImmediateData", value))
            .into_iter()
            .collect();
        let step = answer(&mut sm, &pairs, &without_immediate_data());
        let LoginStep::Complete { responses, success } = step else {
            panic!("expected Complete for {answered:?}, got {step:?}");
        };
        assert_eq!(
            first_text(&responses).lookup("ImmediateData"),
            None,
            "{answered:?}"
        );
        assert_eq!(
            success.parameters.immediate_data,
            LoginBool::No,
            "{answered:?}"
        );
    }
}

#[test]
fn an_inadmissible_answer_to_an_immediate_data_offer_fails_the_login() {
    for answered in ["Yes", "Reject", "Irrelevant", "no"] {
        let (mut sm, _) = offer_to(&NORMAL_IDENTITY, &TIME2, &without_immediate_data());
        let step = answer(
            &mut sm,
            &[("ImmediateData", answered)],
            &without_immediate_data(),
        );
        assert_eq!(initiator_error(step), STATUS_DETAIL_MISC, "{answered}");
    }
}

/// A Reject would leave the ImmediateData default of Yes, which a Target
/// whose `immediate_data` is false cannot keep, so an inadmissible offer fails
/// a Normal login to it (RFC 7143 6.2.2, 7.12). Any other login keeps the
/// Reject, since its And with Yes would agree Yes too.
#[test]
fn an_inadmissible_immediate_data_fails_a_login_only_where_the_target_refuses_it() {
    for offered in ["Maybe", "yes", "Irrelevant"] {
        let mut sm = LoginStateMachine::new(CHALLENGE);
        let pdu = operational_login(0, &[("ImmediateData", offered)]);
        let step = step_ok(&mut sm, &pdu, Some(&without_immediate_data()));
        assert_eq!(initiator_error(step), STATUS_DETAIL_MISC, "{offered}");

        for (identity, snapshot) in [
            (NORMAL_IDENTITY, snapshot_ok()),
            (DISCOVERY_IDENTITY, without_immediate_data()),
        ] {
            let mut pairs = identity.to_vec();
            pairs.extend_from_slice(&TIME2);
            pairs.push(("ImmediateData", offered));
            let mut sm = LoginStateMachine::new(CHALLENGE);
            let step = step_ok(&mut sm, &operational(true, &pairs), Some(&snapshot));
            let LoginStep::Complete { responses, success } = step else {
                panic!("expected Complete for {identity:?} {offered}, got {step:?}");
            };
            assert_eq!(
                first_text(&responses).lookup("ImmediateData"),
                Some("Reject"),
                "{identity:?} {offered}"
            );
            assert_eq!(
                success.parameters.immediate_data,
                LoginBool::Yes,
                "{identity:?} {offered}"
            );
        }
    }
}

/// ImmediateData is Irrelevant on a Discovery Session (RFC 7143 13.11), and
/// a Discovery login answers it with the And of the offer and Yes.
#[test]
fn a_discovery_login_is_not_offered_immediate_data() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut pairs = DISCOVERY_IDENTITY.to_vec();
    pairs.extend_from_slice(&TIME2);
    let step = step_ok(
        &mut sm,
        &operational(true, &pairs),
        Some(&without_immediate_data()),
    );
    let LoginStep::Complete { success, .. } = step else {
        panic!("expected Complete, got {step:?}");
    };
    assert_eq!(success.parameters.immediate_data, LoginBool::Yes);
}

#[test]
fn burst_lengths_outside_their_range_are_rejected() {
    for offered in ["511", "16777216", "0", "big"] {
        let (text, parameters) =
            negotiate_bursts(&[("FirstBurstLength", offered), ("MaxBurstLength", offered)]);
        assert_eq!(text.lookup("FirstBurstLength"), Some("Reject"), "{offered}");
        assert_eq!(text.lookup("MaxBurstLength"), Some("Reject"), "{offered}");
        assert_eq!(
            parameters.first_burst_length, FIRST_BURST_LENGTH,
            "{offered}"
        );
        assert_eq!(parameters.max_burst_length, MAX_BURST_LENGTH, "{offered}");
    }
}

#[test]
fn first_burst_length_is_the_smaller_of_offer_and_max_burst() {
    for (first, max, agreed) in [
        ("4096", None, 4096),
        ("262144", None, 262_144),
        ("1048576", None, 262_144),
        ("262144", Some("262144"), 262_144),
        // MaxBurstLength comes after FirstBurstLength in the request.
        ("262144", Some("8192"), 8192),
        ("4096", Some("8192"), 4096),
    ] {
        let mut offered = vec![("FirstBurstLength", first)];
        offered.extend(max.map(|value| ("MaxBurstLength", value)));
        let (text, parameters) = negotiate_bursts(&offered);
        let expected = agreed.to_string();
        assert_eq!(
            text.lookup("FirstBurstLength"),
            Some(expected.as_str()),
            "{first} {max:?}"
        );
        assert_eq!(parameters.first_burst_length, agreed, "{first} {max:?}");
    }
}

#[test]
fn a_later_max_burst_length_lowers_the_agreed_first_burst_length() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let first = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        false,
        false,
        leading_keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("TargetName", "iqn.example:disk"),
            ("FirstBurstLength", "65536"),
        ]),
    );
    let LoginStep::Continue(responses) = step_ok(&mut sm, &first, Some(&snapshot_ok())) else {
        panic!("expected Continue");
    };
    assert_eq!(
        first_text(&responses).lookup("FirstBurstLength"),
        Some("65536")
    );

    let second = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        keys(&[("MaxBurstLength", "8192")]),
    );
    let LoginStep::Complete { responses, success } =
        step_ok(&mut sm, &second, Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    assert_eq!(
        first_text(&responses).lookup("MaxBurstLength"),
        Some("8192")
    );
    assert_eq!(success.parameters.max_burst_length, 8192);
    assert_eq!(success.parameters.first_burst_length, 8192);
}

/// The keys open-iscsi 2.1.11 sends in a Discovery login with no
/// authentication (`usr/login.c`, `fill_op_params_text`).
const OPEN_ISCSI_DISCOVERY: &[(&str, &str)] = &[
    ("InitiatorName", "iqn.example:init"),
    ("InitiatorAlias", "host"),
    ("SessionType", "Discovery"),
    ("HeaderDigest", "None"),
    ("DataDigest", "None"),
    ("DefaultTime2Wait", "2"),
    ("DefaultTime2Retain", "0"),
    ("IFMarker", "No"),
    ("OFMarker", "No"),
    ("ErrorRecoveryLevel", "0"),
    ("MaxRecvDataSegmentLength", "32768"),
];

/// The keys open-iscsi 2.1.11 adds after the identity in a Normal login
/// (`add_params_normal_session`, `add_params_transport_specific`).
const OPEN_ISCSI_NORMAL: &[(&str, &str)] = &[
    ("InitiatorAlias", "host"),
    ("SessionType", "Normal"),
    ("HeaderDigest", "None"),
    ("DataDigest", "None"),
    ("DefaultTime2Wait", "2"),
    ("DefaultTime2Retain", "0"),
    ("IFMarker", "No"),
    ("OFMarker", "No"),
    ("ErrorRecoveryLevel", "0"),
    ("InitialR2T", "No"),
    ("ImmediateData", "Yes"),
    ("MaxBurstLength", "16776192"),
    ("FirstBurstLength", "262144"),
    ("MaxOutstandingR2T", "1"),
    ("MaxConnections", "1"),
    ("DataPDUInOrder", "Yes"),
    ("DataSequenceInOrder", "Yes"),
    ("MaxRecvDataSegmentLength", "262144"),
];

/// The answers to the login `pdu`, after checking that none is
/// `NotUnderstood`.
fn answers_without_not_understood(pdu: &Pdu) -> TextKeys {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let step = match step_ok(&mut sm, pdu, None) {
        LoginStep::NeedConfig => step_ok(&mut sm, pdu, Some(&snapshot_ok())),
        step => step,
    };
    let LoginStep::Complete { responses, .. } = step else {
        panic!("expected Complete");
    };
    let text = first_text(&responses);
    for pair in text.pairs() {
        assert_ne!(
            pair.value, "NotUnderstood",
            "{} was not understood",
            pair.key
        );
    }
    text
}

#[test]
fn an_open_iscsi_discovery_login_gets_an_answer_it_can_parse() {
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        keys(OPEN_ISCSI_DISCOVERY),
    );
    let text = answers_without_not_understood(&pdu);
    assert_eq!(text.lookup("InitiatorAlias"), None, "a declaration");
    assert_eq!(text.lookup("IFMarker"), Some("Reject"));
    assert_eq!(text.lookup("OFMarker"), Some("Reject"));
}

#[test]
fn an_open_iscsi_normal_login_gets_an_answer_it_can_parse() {
    let text = answers_without_not_understood(&operational_login(0, OPEN_ISCSI_NORMAL));
    assert_eq!(text.lookup("InitiatorAlias"), None, "a declaration");
    assert_eq!(text.lookup("IFMarker"), Some("Reject"));
    assert_eq!(text.lookup("OFMarker"), Some("Reject"));
    assert_eq!(text.lookup("MaxOutstandingR2T"), Some("1"));
}

/// Every key of RFC 7143 section 13 that an initiator may offer in a Login
/// Request gets an answer other than NotUnderstood, or none for a
/// declaration. 13.25 forbids NotUnderstood for the obsolete marker keys.
#[test]
fn no_rfc_7143_login_key_is_not_understood() {
    let offered = [
        ("HeaderDigest", "None"),
        ("DataDigest", "None"),
        ("MaxConnections", "1"),
        ("InitiatorAlias", "host"),
        ("InitialR2T", "Yes"),
        ("ImmediateData", "No"),
        ("MaxRecvDataSegmentLength", "8192"),
        ("MaxBurstLength", "262144"),
        ("FirstBurstLength", "65536"),
        ("DefaultTime2Wait", "2"),
        ("DefaultTime2Retain", "0"),
        ("MaxOutstandingR2T", "1"),
        ("DataPDUInOrder", "Yes"),
        ("DataSequenceInOrder", "Yes"),
        ("ErrorRecoveryLevel", "0"),
        ("SessionType", "Normal"),
        ("IFMarker", "No"),
        ("OFMarker", "No"),
        ("IFMarkInt", "2048~8192"),
        ("OFMarkInt", "2048~8192"),
        ("TaskReporting", "ResponseFence,RFC3720"),
        ("iSCSIProtocolLevel", "1"),
        (
            "X#NodeArchitecture",
            "ExampleOS/v1234,Example_SW_Initiator/1.05a",
        ),
    ];
    let text = answers_without_not_understood(&operational_login(0, &offered));
    for key in ["IFMarker", "OFMarker", "IFMarkInt", "OFMarkInt"] {
        assert_eq!(text.lookup(key), Some("Reject"), "{key}");
    }
}

#[test]
fn max_outstanding_r2t_answers_one_and_rejects_what_is_out_of_range() {
    for (offered, answer) in [
        ("1", "1"),
        ("8", "1"),
        ("65535", "1"),
        ("0", "Reject"),
        ("65536", "Reject"),
        ("many", "Reject"),
    ] {
        let mut sm = LoginStateMachine::new(CHALLENGE);
        let pdu = operational_login(0, &[("MaxOutstandingR2T", offered)]);
        let LoginStep::Complete { responses, .. } = step_ok(&mut sm, &pdu, Some(&snapshot_ok()))
        else {
            panic!("expected Complete for {offered}");
        };
        let text = first_text(&responses);
        assert_eq!(text.lookup("MaxOutstandingR2T"), Some(answer), "{offered}");
    }
}

/// Every numerical key takes a numerical-value (RFC 7143 6.1): a hex-constant
/// is taken, and a sign or a leading zero is not a decimal-constant.
#[test]
fn numerical_offers_are_decimal_or_hex_constants() {
    assert_eq!(parse_count("0x10"), Some(16));
    assert_eq!(parse_time2("0XE10"), Some(3600));
    assert_eq!(parse_burst_length("0x200"), Some(512));
    assert_eq!(parse_protocol_level("0x1"), Some(1));
    assert_eq!(parse_error_recovery_level("0x2"), Some(2));
    for offered in ["+512", "0512", "", " 512", "0x", "0x10000000000000000"] {
        assert_eq!(parse_count(offered), None, "{offered:?}");
        assert_eq!(parse_time2(offered), None, "{offered:?}");
        assert_eq!(parse_burst_length(offered), None, "{offered:?}");
        assert_eq!(parse_protocol_level(offered), None, "{offered:?}");
        assert_eq!(parse_error_recovery_level(offered), None, "{offered:?}");
    }
    assert_eq!(parse_count("0x10000"), None);
    assert_eq!(parse_error_recovery_level("+0"), None);
    assert_eq!(parse_error_recovery_level("00"), None);
}

/// riscsi answers in decimal whatever constant the offer used.
#[test]
fn a_hex_offer_gets_a_decimal_answer() {
    assert_eq!(
        answer_to("MaxBurstLength", "0x10000").as_deref(),
        Some("65536")
    );
    assert_eq!(answer_to("MaxConnections", "0x1").as_deref(), Some("1"));
}

/// The result function is Minimum, so any admissible offer gets 0, and a
/// Reject keeps the default of 0 (RFC 7143 13.20).
#[test]
fn error_recovery_level_answers_zero_and_rejects_what_is_out_of_range() {
    for (offered, answer) in [
        ("0", "0"),
        ("2", "0"),
        ("0x1", "0"),
        ("3", "Reject"),
        ("7", "Reject"),
        ("01", "Reject"),
        ("+1", "Reject"),
        ("", "Reject"),
    ] {
        assert_eq!(
            answer_to("ErrorRecoveryLevel", offered).as_deref(),
            Some(answer),
            "{offered:?}"
        );
    }
}

/// The answer a leading Normal login gets for `key=offered`.
fn answer_to(key: &str, offered: &str) -> Option<String> {
    let text = answers_without_not_understood(&operational_login(0, &[(key, offered)]));
    text.lookup(key).map(str::to_owned)
}

/// The Login Response that fails a login made of `requests`, sent in order.
/// Every request before the last must continue the login.
fn failed_login(requests: &[Pdu]) -> LoginResponse {
    failed_step(requests).0
}

/// The Login Response and refusal that fail a login made of `requests`,
/// as [`failed_login`].
fn failed_step(requests: &[Pdu]) -> (LoginResponse, LoginRefusal) {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let (last, earlier) = requests.split_last().expect("a request");
    for pdu in earlier {
        let step = match step_ok(&mut sm, pdu, None) {
            LoginStep::NeedConfig => step_ok(&mut sm, pdu, Some(&snapshot_ok())),
            step => step,
        };
        assert!(
            matches!(step, LoginStep::Continue(_)),
            "an earlier request should continue the login, got {step:?}"
        );
    }
    let step = match step_ok(&mut sm, last, None) {
        LoginStep::NeedConfig => step_ok(&mut sm, last, Some(&snapshot_ok())),
        step => step,
    };
    let LoginStep::Fail { response, refusal } = step else {
        panic!("expected the last request to fail the login, got {step:?}");
    };
    (response, refusal)
}

#[test]
fn task_reporting_answers_the_first_value_riscsi_supports() {
    for (offered, answer) in [
        ("ResponseFence,RFC3720", "ResponseFence"),
        ("RFC3720,ResponseFence", "RFC3720"),
        ("FastAbort,ResponseFence,RFC3720", "ResponseFence"),
        ("FastAbort,RFC3720,ResponseFence", "RFC3720"),
        ("RFC3720", "RFC3720"),
        ("ResponseFence", "ResponseFence"),
        ("Bogus,ResponseFence", "ResponseFence"),
        ("FastAbort", "Reject"),
        ("Bogus", "Reject"),
    ] {
        assert_eq!(
            answer_to("TaskReporting", offered).as_deref(),
            Some(answer),
            "{offered}"
        );
    }
}

#[test]
fn a_discovery_login_answers_task_reporting_as_a_normal_one() {
    let pdu = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        leading_keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("SessionType", "Discovery"),
            ("TaskReporting", "ResponseFence,RFC3720"),
            ("iSCSIProtocolLevel", "2"),
        ]),
    );
    let text = answers_without_not_understood(&pdu);
    assert_eq!(text.lookup("TaskReporting"), Some("ResponseFence"));
    assert_eq!(text.lookup("iSCSIProtocolLevel"), Some("1"));
}

#[test]
fn iscsi_protocol_level_is_the_smaller_of_both_sides() {
    for (offered, answer) in [
        ("0", "0"),
        ("1", "1"),
        ("2", "1"),
        ("31", "1"),
        ("32", "Reject"),
        ("0x1f", "1"),
        ("+1", "Reject"),
        ("01", "Reject"),
        ("", "Reject"),
        ("x", "Reject"),
    ] {
        assert_eq!(
            answer_to("iSCSIProtocolLevel", offered).as_deref(),
            Some(answer),
            "{offered:?}"
        );
    }
}

fn agreed_protocol_level(offer: &[(&str, &str)]) -> u8 {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let pdu = operational_login(0, offer);
    let LoginStep::Complete { success, .. } = step_ok(&mut sm, &pdu, Some(&snapshot_ok())) else {
        panic!("expected Complete");
    };
    success.parameters.iscsi_protocol_level
}

#[test]
fn the_agreed_iscsi_protocol_level_is_kept() {
    assert_eq!(agreed_protocol_level(&[("iSCSIProtocolLevel", "0")]), 0);
    assert_eq!(agreed_protocol_level(&[("iSCSIProtocolLevel", "5")]), 1);
}

#[test]
fn an_unsent_iscsi_protocol_level_keeps_the_default_of_1() {
    assert_eq!(agreed_protocol_level(&[]), 1);
}

#[test]
fn node_architecture_of_255_bytes_takes_no_answer() {
    let value = "a".repeat(255);
    assert_eq!(answer_to("X#NodeArchitecture", &value), None);
}

#[test]
fn node_architecture_over_255_bytes_fails_the_login() {
    let value = "a".repeat(256);
    let response = failed_login(&[operational_login(0, &[("X#NodeArchitecture", &value)])]);
    assert_eq!(response.status_class, STATUS_CLASS_INITIATOR_ERROR);
    assert_eq!(response.status_detail, STATUS_DETAIL_MISC);
}

/// The status detail of the initiator error that fails a login made of
/// `requests`.
fn repeat_error(requests: &[Pdu]) -> LoginRefusal {
    let (response, refusal) = failed_step(requests);
    assert_eq!(
        (response.status_class, response.status_detail),
        (STATUS_CLASS_INITIATOR_ERROR, STATUS_DETAIL_MISC)
    );
    refusal
}

fn redeclared(key: &str) -> LoginRefusal {
    LoginRefusal::KeyRedeclared {
        key: key.to_owned(),
    }
}

/// A Security Negotiation request of a Normal login that selects
/// AuthMethod=None and goes to Operational Negotiation, with `pairs`.
fn security_none(pairs: &[(&str, &str)]) -> Pdu {
    let mut all = NORMAL_IDENTITY.to_vec();
    all.extend([("SessionType", "Normal"), ("AuthMethod", "None")]);
    all.extend_from_slice(pairs);
    security(true, &all)
}

/// A key declared or negotiated twice in one request fails the login with
/// an initiator error (RFC 7143 6.3).
#[test]
fn a_key_sent_twice_in_one_request_fails_the_login() {
    for pair in [
        ("X#NodeArchitecture", "Example/1"),
        ("MaxBurstLength", "262144"),
        ("HeaderDigest", "None"),
        ("InitiatorAlias", "host"),
        ("IFMarker", "No"),
    ] {
        let refusal = repeat_error(&[operational_login(0, &[pair, pair])]);
        assert_eq!(refusal, redeclared(pair.0), "{pair:?}");
    }
}

/// A key sent again in a later request of the Login Phase fails the login,
/// whether it came first in the Security stage or in the Operational one.
#[test]
fn a_key_sent_again_in_a_later_request_fails_the_login() {
    let alias = ("InitiatorAlias", "host");
    let refusal = repeat_error(&[security_none(&[alias]), operational(true, &[alias])]);
    assert_eq!(refusal, redeclared(alias.0), "{alias:?} across stages");
    for pair in [
        ("X#NodeArchitecture", "Example/1"),
        ("HeaderDigest", "None"),
        ("MaxBurstLength", "262144"),
        alias,
    ] {
        let mut first = NORMAL_IDENTITY.to_vec();
        first.push(pair);
        let refusal = repeat_error(&[operational(false, &first), operational(true, &[pair])]);
        assert_eq!(refusal, redeclared(pair.0), "{pair:?} in Operational");
    }
}

/// A key riscsi answered Reject was negotiated, so it may not come again
/// (RFC 7143 6.2).
#[test]
fn a_rejected_key_sent_again_fails_the_login() {
    for pair in [("IFMarker", "No"), ("MaxConnections", "0")] {
        let mut first = NORMAL_IDENTITY.to_vec();
        first.push(pair);
        let refusal = repeat_error(&[operational(false, &first), operational(true, &[pair])]);
        assert_eq!(refusal, redeclared(pair.0), "{pair:?}");
    }
}

/// The identity keys are declared once too, even with the value they had.
#[test]
fn an_identity_key_declared_again_fails_the_login() {
    for pair in [
        ("InitiatorName", "iqn.example:init"),
        ("InitiatorName", "iqn.example:other"),
        ("TargetName", "iqn.example:disk"),
        ("SessionType", "Normal"),
        ("AuthMethod", "None"),
    ] {
        let refusal = repeat_error(&[security_none(&[]), operational(true, &[pair])]);
        assert_eq!(refusal, redeclared(pair.0), "{pair:?}");
    }
}

/// The initiator's answer to a Target offer ends that negotiation, so the key
/// may not come again (RFC 7143 6.2, 6.3).
#[test]
fn a_key_sent_after_its_answer_to_a_target_offer_fails_the_login() {
    for pair in TIME2 {
        let (mut sm, _) = offer_to(&NORMAL_IDENTITY, &[], &snapshot_ok());
        let step = step_ok(&mut sm, &operational(false, &TIME2), Some(&snapshot_ok()));
        assert!(matches!(step, LoginStep::Continue(_)), "{step:?}");
        let step = answer(&mut sm, &[pair], &snapshot_ok());
        assert_eq!(initiator_error(step), STATUS_DETAIL_MISC, "{pair:?}");
    }
}

/// A key riscsi does not understand may allow a repeat by its own
/// definition, so it is answered NotUnderstood each time.
#[test]
fn a_key_riscsi_does_not_understand_may_come_again() {
    let unknown = ("X-com.example.Key", "1");
    let mut first = NORMAL_IDENTITY.to_vec();
    first.extend([unknown, unknown]);
    first.extend(TIME2);
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let (text, _) = continued(step_ok(
        &mut sm,
        &operational(false, &first),
        Some(&snapshot_ok()),
    ));
    assert_eq!(text.lookup(unknown.0), Some("NotUnderstood"));
    let step = step_ok(
        &mut sm,
        &operational(true, &[unknown]),
        Some(&snapshot_ok()),
    );
    let LoginStep::Complete { responses, .. } = step else {
        panic!("expected Complete, got {step:?}");
    };
    assert_eq!(
        first_text(&responses).lookup(unknown.0),
        Some("NotUnderstood")
    );
}

/// The Target declares TargetPortalGroupTag in its first response alone, in
/// either stage (RFC 7143 6.3, 13.9).
#[test]
fn the_target_declares_its_portal_group_tag_once() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let (text, _) = continued(step_ok(&mut sm, &security_none(&[]), Some(&snapshot_ok())));
    assert_eq!(text.lookup("TargetPortalGroupTag"), Some("1"));
    let LoginStep::Complete { responses, .. } =
        step_ok(&mut sm, &operational(true, &TIME2), Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    assert_eq!(first_text(&responses).lookup("TargetPortalGroupTag"), None);

    let mut sm = LoginStateMachine::new(CHALLENGE);
    let (text, _) = continued(step_ok(
        &mut sm,
        &operational(false, &NORMAL_IDENTITY),
        Some(&snapshot_ok()),
    ));
    assert_eq!(text.lookup("TargetPortalGroupTag"), Some("1"));
    let LoginStep::Complete { responses, .. } =
        step_ok(&mut sm, &operational(true, &TIME2), Some(&snapshot_ok()))
    else {
        panic!("expected Complete");
    };
    assert_eq!(first_text(&responses).lookup("TargetPortalGroupTag"), None);
}

/// The tag declared is that of the Portal Group the login came through, as
/// the snapshot gives it (RFC 7143 13.9, ADR-0138).
#[test]
fn the_target_declares_the_tag_of_the_logins_portal_group() {
    let snapshot = LoginConfigSnapshot {
        portal_group_tag: 0x0102,
        ..snapshot_ok()
    };
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let (text, _) = continued(step_ok(&mut sm, &security_none(&[]), Some(&snapshot)));
    assert_eq!(text.lookup("TargetPortalGroupTag"), Some("258"));
}

/// A CHAP key may not come again either.
#[test]
fn a_chap_key_sent_again_fails_the_login() {
    let snapshot = chap_snapshot(false);
    let mut sm = challenged(&snapshot);
    let step = step_ok(
        &mut sm,
        &security(false, &[("CHAP_A", "5")]),
        Some(&snapshot),
    );
    assert_eq!(initiator_error(step), STATUS_DETAIL_MISC);
}

const ALICE_CHAP: &str = "alice-chap";
const ALICE_SECRET: &str = "alice-secret-1";
const TARGET_CHAP: &str = "disk-chap";
const TARGET_SECRET: &str = "target-secret";

fn chap_credential(name: &str, secret: &str) -> ChapCredential {
    let secret = crate::chap::ChapSecret::new(secret.to_owned()).expect("valid secret");
    ChapCredential::new(name.to_owned(), secret).expect("valid credential")
}

/// A Normal Target where the initiator has a credential, with a Target
/// credential when `mutual`.
fn chap_snapshot(mutual: bool) -> LoginConfigSnapshot {
    LoginConfigSnapshot {
        initiator_credential: Some(chap_credential(ALICE_CHAP, ALICE_SECRET)),
        target_credential: mutual.then(|| chap_credential(TARGET_CHAP, TARGET_SECRET)),
        ..snapshot_ok()
    }
}

fn security(transit: bool, pairs: &[(&str, &str)]) -> Pdu {
    request(
        LoginStage::SecurityNegotiation,
        LoginStage::LoginOperationalNegotiation,
        transit,
        false,
        keys(pairs),
    )
}

/// The keys of the single response that `step` continues with.
fn continued(step: LoginStep) -> (TextKeys, LoginResponse) {
    let LoginStep::Continue(responses) = step else {
        panic!("expected the login to continue, got {step:?}");
    };
    assert_eq!(responses.len(), 1);
    (first_text(&responses), responses[0].clone())
}

/// The right `CHAP_R` for [`CHALLENGE`] and `secret`, hex-encoded.
fn chap_r(secret: &str) -> String {
    encode_hex(&ChapAlgorithm::Md5.response(
        CHALLENGE.identifier,
        secret.as_bytes(),
        &CHALLENGE.challenge,
    ))
}

/// A machine that has offered AuthMethod=CHAP and sent its challenge.
fn challenged(snapshot: &LoginConfigSnapshot) -> LoginStateMachine {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut pairs = NORMAL_IDENTITY.to_vec();
    pairs.push(("AuthMethod", "CHAP,None"));
    let (text, _) = continued(step_ok(&mut sm, &security(false, &pairs), Some(snapshot)));
    assert_eq!(text.lookup("AuthMethod"), Some("CHAP"));
    let (text, response) = continued(step_ok(
        &mut sm,
        &security(false, &[("CHAP_A", "5")]),
        Some(snapshot),
    ));
    assert!(!response.transit);
    assert_eq!(text.lookup("TargetPortalGroupTag"), None, "declared once");
    assert_eq!(text.lookup("CHAP_A"), Some("5"));
    assert_eq!(text.lookup("CHAP_I"), Some("7"));
    assert_eq!(
        text.lookup("CHAP_C"),
        Some("0x000102030405060708090a0b0c0d0e0f")
    );
    sm
}

/// The step after the initiator answers the challenge with `pairs`, asking
/// to go to Operational Negotiation.
fn respond(
    sm: &mut LoginStateMachine,
    pairs: &[(&str, &str)],
    snapshot: &LoginConfigSnapshot,
) -> Result<LoginStep, Error> {
    sm.step(&security(true, pairs), Some(snapshot))
}

#[test]
fn a_chap_login_authenticates_and_names_its_chap_identity() {
    let snapshot = chap_snapshot(false);
    let mut sm = challenged(&snapshot);
    let right = chap_r(ALICE_SECRET);
    let step = respond(
        &mut sm,
        &[("CHAP_N", ALICE_CHAP), ("CHAP_R", right.as_str())],
        &snapshot,
    )
    .expect("step");
    let (text, response) = continued(step);
    assert!(response.transit);
    assert_eq!(response.next_stage, LoginStage::LoginOperationalNegotiation);
    assert_eq!(text.lookup("CHAP_N"), None);
    let LoginStep::Complete { success, .. } =
        step_ok(&mut sm, &operational(true, &TIME2), Some(&snapshot))
    else {
        panic!("expected the login to complete");
    };
    assert_eq!(success.chap_name.as_deref(), Some(ALICE_CHAP));
}

#[test]
fn a_none_login_has_no_chap_identity() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut pairs = NORMAL_IDENTITY.to_vec();
    pairs.push(("AuthMethod", "CHAP,None"));
    let (text, _) = continued(step_ok(
        &mut sm,
        &security(true, &pairs),
        Some(&snapshot_ok()),
    ));
    assert_eq!(text.lookup("AuthMethod"), Some("None"));
    let LoginStep::Complete { success, .. } =
        step_ok(&mut sm, &operational(true, &TIME2), Some(&snapshot_ok()))
    else {
        panic!("expected the login to complete");
    };
    assert_eq!(success.chap_name, None);
}

#[test]
fn chap_a_may_come_with_the_auth_method_offer() {
    let snapshot = chap_snapshot(false);
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut pairs = NORMAL_IDENTITY.to_vec();
    pairs.extend([("AuthMethod", "CHAP"), ("CHAP_A", "7,5")]);
    let (text, _) = continued(step_ok(&mut sm, &security(false, &pairs), Some(&snapshot)));
    assert_eq!(text.lookup("AuthMethod"), Some("CHAP"));
    assert_eq!(text.lookup("CHAP_A"), Some("5"));
}

#[test]
fn a_wrong_response_or_chap_name_fails_authentication() {
    let snapshot = chap_snapshot(false);
    let wrong = chap_r("another-secret");
    let right = chap_r(ALICE_SECRET);
    for pairs in [
        [("CHAP_N", ALICE_CHAP), ("CHAP_R", wrong.as_str())],
        [("CHAP_N", "mallory"), ("CHAP_R", right.as_str())],
        [("CHAP_N", ALICE_CHAP), ("CHAP_R", "0x00")],
    ] {
        let mut sm = challenged(&snapshot);
        let step = respond(&mut sm, &pairs, &snapshot).expect("step");
        assert_eq!(
            initiator_error(step),
            STATUS_DETAIL_AUTH_FAILED,
            "{pairs:?}"
        );
    }
}

#[test]
fn a_base64_response_authenticates() {
    let snapshot = chap_snapshot(false);
    let digest = ChapAlgorithm::Md5.response(
        CHALLENGE.identifier,
        ALICE_SECRET.as_bytes(),
        &CHALLENGE.challenge,
    );
    let base64 = format!("0b{}", base64(&digest));
    let mut sm = challenged(&snapshot);
    let step = respond(
        &mut sm,
        &[("CHAP_N", ALICE_CHAP), ("CHAP_R", base64.as_str())],
        &snapshot,
    )
    .expect("step");
    let (_, response) = continued(step);
    assert!(response.transit);
}

/// RFC 4648 base64 with padding, for the test above.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0_u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for position in 0..4 {
            if position <= chunk.len() {
                let sextet = (bits >> (18 - 6 * position)) & 0x3f;
                text.push(char::from(ALPHABET[sextet as usize]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

#[test]
fn a_missing_chap_n_or_chap_r_is_a_missing_parameter() {
    let snapshot = chap_snapshot(false);
    let right = chap_r(ALICE_SECRET);
    for pairs in [
        vec![("CHAP_N", ALICE_CHAP)],
        vec![("CHAP_R", right.as_str())],
        vec![
            ("CHAP_N", ALICE_CHAP),
            ("CHAP_R", right.as_str()),
            ("CHAP_I", "3"),
        ],
    ] {
        let mut sm = challenged(&snapshot);
        let step = respond(&mut sm, &pairs, &snapshot).expect("step");
        assert_eq!(
            initiator_error(step),
            STATUS_DETAIL_MISSING_FIELDS,
            "{pairs:?}"
        );
    }
}

#[test]
fn chap_a_without_md5_fails_authentication() {
    let snapshot = chap_snapshot(false);
    for offered in ["6,7,8", "56", ""] {
        let mut sm = LoginStateMachine::new(CHALLENGE);
        let mut pairs = NORMAL_IDENTITY.to_vec();
        pairs.push(("AuthMethod", "CHAP"));
        continued(step_ok(&mut sm, &security(false, &pairs), Some(&snapshot)));
        let step = step_ok(
            &mut sm,
            &security(false, &[("CHAP_A", offered)]),
            Some(&snapshot),
        );
        assert_eq!(
            initiator_error(step),
            STATUS_DETAIL_AUTH_FAILED,
            "{offered:?}"
        );
    }
}

#[test]
fn a_request_without_chap_a_after_chap_is_a_missing_parameter() {
    let snapshot = chap_snapshot(false);
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut pairs = NORMAL_IDENTITY.to_vec();
    pairs.push(("AuthMethod", "CHAP"));
    continued(step_ok(&mut sm, &security(false, &pairs), Some(&snapshot)));
    let step = step_ok(
        &mut sm,
        &security(false, &[("PREFIX_CHAP_A", "5")]),
        Some(&snapshot),
    );
    assert_eq!(initiator_error(step), STATUS_DETAIL_MISSING_FIELDS);
}

#[test]
fn an_initiator_credential_refuses_auth_method_none() {
    let snapshot = chap_snapshot(false);
    for offer in [Some("None"), None] {
        let mut sm = LoginStateMachine::new(CHALLENGE);
        let mut pairs = NORMAL_IDENTITY.to_vec();
        if let Some(offer) = offer {
            pairs.push(("AuthMethod", offer));
        }
        let step = step_ok(&mut sm, &security(true, &pairs), Some(&snapshot));
        assert_eq!(
            initiator_error(step),
            STATUS_DETAIL_AUTH_FAILED,
            "{offer:?}"
        );
    }
}

#[test]
fn an_initiator_credential_refuses_a_login_that_skips_security() {
    let snapshot = chap_snapshot(false);
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut pairs = NORMAL_IDENTITY.to_vec();
    pairs.extend(TIME2);
    let step = step_ok(&mut sm, &operational(true, &pairs), Some(&snapshot));
    assert_eq!(initiator_error(step), STATUS_DETAIL_AUTH_FAILED);
}

#[test]
fn a_login_cannot_leave_security_before_chap_ends() {
    let snapshot = chap_snapshot(false);
    let mut sm = challenged(&snapshot);
    let step = step_ok(&mut sm, &operational(true, &TIME2), Some(&snapshot));
    assert_eq!(initiator_error(step), STATUS_DETAIL_AUTH_FAILED);
}

#[test]
fn target_authentication_answers_the_initiator_challenge() {
    let snapshot = chap_snapshot(true);
    let mut sm = challenged(&snapshot);
    let right = chap_r(ALICE_SECRET);
    let step = respond(
        &mut sm,
        &[
            ("CHAP_N", ALICE_CHAP),
            ("CHAP_R", right.as_str()),
            ("CHAP_I", "0x3"),
            ("CHAP_C", "0xaabbccdd"),
        ],
        &snapshot,
    )
    .expect("step");
    let (text, response) = continued(step);
    assert!(response.transit);
    assert_eq!(text.lookup("CHAP_N"), Some(TARGET_CHAP));
    let expected =
        ChapAlgorithm::Md5.response(3, TARGET_SECRET.as_bytes(), &[0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(text.lookup("CHAP_R"), Some(encode_hex(&expected).as_str()));
}

#[test]
fn target_authentication_without_a_target_credential_fails() {
    let snapshot = chap_snapshot(false);
    let mut sm = challenged(&snapshot);
    let right = chap_r(ALICE_SECRET);
    let step = respond(
        &mut sm,
        &[
            ("CHAP_N", ALICE_CHAP),
            ("CHAP_R", right.as_str()),
            ("CHAP_I", "3"),
            ("CHAP_C", "0xaabbccdd"),
        ],
        &snapshot,
    )
    .expect("step");
    assert_eq!(initiator_error(step), STATUS_DETAIL_AUTH_FAILED);
}

#[test]
fn an_initiator_that_sends_back_the_target_challenge_is_dropped() {
    let snapshot = chap_snapshot(true);
    let mut sm = challenged(&snapshot);
    let right = chap_r(ALICE_SECRET);
    let ours = encode_hex(&CHALLENGE.challenge);
    let result = respond(
        &mut sm,
        &[
            ("CHAP_N", ALICE_CHAP),
            ("CHAP_R", right.as_str()),
            ("CHAP_I", "7"),
            ("CHAP_C", ours.as_str()),
        ],
        &snapshot,
    );
    assert!(
        matches!(result, Err(Error::AuthenticationFailed)),
        "{result:?}"
    );
}

#[test]
fn a_response_made_with_the_target_secret_is_dropped() {
    let snapshot = chap_snapshot(true);
    let mut sm = challenged(&snapshot);
    let reflected = chap_r(TARGET_SECRET);
    let result = respond(
        &mut sm,
        &[("CHAP_N", ALICE_CHAP), ("CHAP_R", reflected.as_str())],
        &snapshot,
    );
    assert!(
        matches!(result, Err(Error::AuthenticationFailed)),
        "{result:?}"
    );
}

#[test]
fn chap_keys_outside_a_chap_exchange_are_an_initiator_error() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let mut pairs = NORMAL_IDENTITY.to_vec();
    pairs.extend([("AuthMethod", "None"), ("CHAP_A", "5")]);
    let step = step_ok(&mut sm, &security(false, &pairs), Some(&snapshot_ok()));
    assert_eq!(initiator_error(step), STATUS_DETAIL_MISC);
}

/// Runs the login `pdu` to its end with [`snapshot_ok`], and gives its last
/// step and the key answers that step recorded.
fn step_with_answers(pdu: &Pdu) -> (LoginStep, Vec<KeyAnswer>) {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let step = match step_ok(&mut sm, pdu, None) {
        LoginStep::NeedConfig => step_ok(&mut sm, pdu, Some(&snapshot_ok())),
        step => step,
    };
    let answers = sm.take_key_answers();
    assert!(sm.take_key_answers().is_empty(), "taken once");
    (step, answers)
}

/// Every key a login answers `Reject` or `NotUnderstood` is recorded with
/// the value the initiator sent, in the order of the response (ADR-0143).
#[test]
fn every_rejected_or_not_understood_login_key_is_recorded() {
    let offered = [
        ("HeaderDigest", "MD5"),
        ("DataDigest", "MD5"),
        ("MaxConnections", "0"),
        ("ImmediateData", "Maybe"),
        ("MaxBurstLength", "0"),
        ("FirstBurstLength", "0"),
        ("DefaultTime2Wait", "abc"),
        ("MaxOutstandingR2T", "0"),
        ("ErrorRecoveryLevel", "3"),
        ("IFMarker", "No"),
        ("OFMarker", "No"),
        ("IFMarkInt", "2048~8192"),
        ("OFMarkInt", "2048~8192"),
        ("TaskReporting", "FastAbort"),
        ("iSCSIProtocolLevel", "x"),
        ("X-com.example.Foo", "1"),
    ];
    let (step, answers) = step_with_answers(&operational_login(0, &offered));
    let LoginStep::Complete { responses, .. } = step else {
        panic!("expected Complete");
    };
    let answered: Vec<(String, &str)> = first_text(&responses)
        .pairs()
        .iter()
        .filter(|pair| pair.value == REJECT || pair.value == NOT_UNDERSTOOD)
        .map(|pair| {
            (
                pair.key.clone(),
                if pair.value == REJECT { "R" } else { "N" },
            )
        })
        .collect();
    assert_eq!(answered.len(), offered.len(), "{answered:?}");
    let recorded: Vec<(String, &str)> = answers
        .iter()
        .map(|answer| (answer.key.clone(), answer.cause.wire_value()))
        .map(|(key, wire)| (key, if wire == REJECT { "R" } else { "N" }))
        .collect();
    assert_eq!(recorded, answered);
    for answer in &answers {
        let sent = offered
            .iter()
            .find(|(key, _)| *key == answer.key)
            .expect("offered");
        assert_eq!(answer.value, sent.1, "{}", answer.key);
        let obsolete = answer.key.contains("Mark");
        let expected = match answer.key.as_str() {
            _ if obsolete => KeyAnswerCause::Obsolete,
            "X-com.example.Foo" => KeyAnswerCause::NotUnderstood,
            _ => KeyAnswerCause::NotAdmissible,
        };
        assert_eq!(answer.cause, expected, "{}", answer.key);
    }
}

/// A login that answers every key records none.
#[test]
fn an_accepted_login_records_no_key_answer() {
    let (step, answers) = step_with_answers(&operational_login(0, &[("MaxConnections", "2")]));
    assert!(matches!(step, LoginStep::Complete { .. }));
    assert_eq!(answers, Vec::new());
}

/// A refused login sends no answered key, so it records none, though a key
/// before the refused one was answered `Reject`.
#[test]
fn a_refused_login_records_no_key_answer() {
    let pdu = operational_login(0, &[("MaxConnections", "0"), ("DefaultTime2Retain", "abc")]);
    let (step, answers) = step_with_answers(&pdu);
    assert!(matches!(step, LoginStep::Fail { .. }));
    assert_eq!(answers, Vec::new());
}

/// Each step records only the keys of its own response.
#[test]
fn each_step_records_its_own_key_answers() {
    let mut sm = LoginStateMachine::new(CHALLENGE);
    let first = request(
        LoginStage::SecurityNegotiation,
        LoginStage::LoginOperationalNegotiation,
        true,
        false,
        keys(&[
            ("InitiatorName", "iqn.example:init"),
            ("TargetName", "iqn.example:disk"),
            ("AuthMethod", "None"),
            ("X-com.example.Foo", "1"),
        ]),
    );
    assert!(matches!(
        step_ok(&mut sm, &first, None),
        LoginStep::NeedConfig
    ));
    assert!(sm.take_key_answers().is_empty(), "nothing sent yet");
    let step = step_ok(&mut sm, &first, Some(&snapshot_ok()));
    assert!(matches!(step, LoginStep::Continue(_)), "{step:?}");
    let answers = sm.take_key_answers();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].key, "X-com.example.Foo");
    assert_eq!(answers[0].cause, KeyAnswerCause::NotUnderstood);
    let second = request(
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
        true,
        false,
        leading_keys(&[("IFMarker", "No")]),
    );
    let step = step_ok(&mut sm, &second, Some(&snapshot_ok()));
    assert!(matches!(step, LoginStep::Complete { .. }), "{step:?}");
    let answers = sm.take_key_answers();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].key, "IFMarker");
    assert_eq!(answers[0].cause, KeyAnswerCause::Obsolete);
}
