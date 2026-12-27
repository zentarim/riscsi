use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::portal::InterfaceName;
use crate::runtime::{GroupPortal, NetworkPortal, PortalGroups, PortalKey};

const NAME: &str = "iqn.2026-01.com.example:data";
const OTHER: &str = "iqn.2026-01.com.example:other";
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

/// Two unbound portals, and a third bound to `lo` (ADR-0129), all in the one
/// Portal Group of tag 1.
fn portals() -> Vec<GroupPortal> {
    PortalGroups::All.reach(&network_portals())
}

fn network_portals() -> Vec<NetworkPortal> {
    let portal = |address: &str, port, interface: Option<&str>| NetworkPortal {
        key: PortalKey::new(address.parse().unwrap(), port),
        interface: interface.map(|name| InterfaceName::parse(name).expect("interface name")),
    };
    vec![
        portal("127.0.0.1", 3260, None),
        portal("0.0.0.0", 3261, None),
        portal("0.0.0.0", 3262, Some("lo")),
    ]
}

fn answer_of(request: &[u8]) -> (String, Option<usize>) {
    answer_on(request, None)
}

/// The answer on a Normal Session's Connection that arrived on `interface`.
fn answer_on(request: &[u8], interface: Option<&str>) -> (String, Option<usize>) {
    answer_with(request, Listing::OwnTarget(NAME), interface)
}

/// The answer on a Discovery Session that may list `NAME` and `OTHER`.
fn discovery_answer_of(request: &[u8]) -> (String, Option<usize>) {
    let reach: Arc<[GroupPortal]> = portals().into();
    let targets = [NAME, OTHER].map(|name| ListedTarget {
        name: name.to_string(),
        portals: Arc::clone(&reach),
    });
    answer_with(request, Listing::Catalog(&targets), None)
}

fn answer_with(
    request: &[u8],
    listing: Listing<'_>,
    interface: Option<&str>,
) -> (String, Option<usize>) {
    let answer = whole_answer(request, listing, interface);
    (
        String::from_utf8(answer.text).expect("utf-8"),
        answer.send_limit,
    )
}

/// The keys a Normal Session answers `Reject` or `NotUnderstood`.
fn key_answers_of(request: &[u8]) -> Vec<KeyAnswer> {
    whole_answer(request, Listing::OwnTarget(NAME), None).key_answers
}

/// The keys a Discovery Session answers `Reject` or `NotUnderstood`.
fn discovery_key_answers_of(request: &[u8]) -> Vec<KeyAnswer> {
    let targets = [ListedTarget {
        name: NAME.to_string(),
        portals: portals().into(),
    }];
    whole_answer(request, Listing::Catalog(&targets), None).key_answers
}

fn key_answer(key: &str, value: &str, cause: KeyAnswerCause) -> KeyAnswer {
    KeyAnswer {
        key: key.to_owned(),
        value: value.to_owned(),
        cause,
    }
}

fn whole_answer(request: &[u8], listing: Listing<'_>, interface: Option<&str>) -> Answer {
    let keys = TextKeys::parse(request).expect("request keys");
    let portals = portals();
    answer(
        &keys,
        &Context {
            listing,
            portals: &portals,
            arrival: Arrival {
                local_ip: LOCAL,
                interface: interface.map(|name| InterfaceName::parse(name).expect("interface")),
            },
            own_limit: 4096,
        },
    )
}

#[test]
fn every_key_of_the_rfc_has_a_class() {
    for key in [
        "HeaderDigest",
        "DataDigest",
        "MaxConnections",
        "TargetName",
        "InitiatorName",
        "TargetAlias",
        "TargetAddress",
        "TargetPortalGroupTag",
        "InitialR2T",
        "ImmediateData",
        "MaxBurstLength",
        "FirstBurstLength",
        "DefaultTime2Wait",
        "DefaultTime2Retain",
        "MaxOutstandingR2T",
        "DataPDUInOrder",
        "DataSequenceInOrder",
        "ErrorRecoveryLevel",
        "SessionType",
        "TaskReporting",
        "iSCSIProtocolLevel",
        "X#NodeArchitecture",
        "AuthMethod",
        "CHAP_A",
        "CHAP_N",
        "SRP_U",
        "KRB_AP_REQ",
        "TargetAuth",
    ] {
        assert_eq!(classify(key), KeyClass::Refused, "{key}");
    }
    for key in ["IFMarker", "OFMarker", "IFMarkInt", "OFMarkInt"] {
        assert_eq!(classify(key), KeyClass::Obsolete, "{key}");
    }
    assert_eq!(classify("SendTargets"), KeyClass::SendTargets);
    assert_eq!(
        classify("MaxRecvDataSegmentLength"),
        KeyClass::MaxRecvDataSegmentLength
    );
    assert_eq!(classify("InitiatorAlias"), KeyClass::Ignored);
    assert_eq!(classify("X-com.example.thing"), KeyClass::Unknown);
    assert_eq!(classify("Bogus"), KeyClass::Unknown);
}

#[test]
fn the_obsolete_markers_are_rejected_and_never_not_understood() {
    for key in ["IFMarker", "OFMarker", "IFMarkInt", "OFMarkInt"] {
        let (text, _) = answer_of(format!("{key}=Yes\0").as_bytes());
        assert_eq!(text, format!("{key}=Reject\0"));
    }
}

#[test]
fn refused_and_unknown_keys_are_answered_one_by_one() {
    let (text, limit) = answer_of(b"InitialR2T=No\0Bogus=1\0iSCSIProtocolLevel=1\0");
    assert_eq!(
        text,
        "InitialR2T=Reject\0Bogus=NotUnderstood\0iSCSIProtocolLevel=Reject\0"
    );
    assert_eq!(limit, None);
}

/// Every key answered `Reject` or `NotUnderstood` is recorded with the value
/// sent and its cause, in request order (ADR-0143).
#[test]
fn each_key_answered_reject_or_not_understood_is_recorded() {
    let request = b"MaxBurstLength=262144\0IFMarker=No\0Bogus=1\0\
        MaxRecvDataSegmentLength=0\0InitiatorAlias=box\0CHAP_A=5\0";
    assert_eq!(
        key_answers_of(request),
        [
            key_answer("MaxBurstLength", "262144", KeyAnswerCause::NotNegotiable),
            key_answer("IFMarker", "No", KeyAnswerCause::Obsolete),
            key_answer("Bogus", "1", KeyAnswerCause::NotUnderstood),
            key_answer(
                "MaxRecvDataSegmentLength",
                "0",
                KeyAnswerCause::NotAdmissible
            ),
            key_answer("CHAP_A", "5", KeyAnswerCause::NotNegotiable),
        ]
    );
}

#[test]
fn an_answered_request_records_no_key() {
    assert_eq!(
        key_answers_of(b"MaxRecvDataSegmentLength=1024\0InitiatorAlias=box\0"),
        []
    );
    assert_eq!(key_answers_of(b"SendTargets=\0"), []);
    assert_eq!(discovery_key_answers_of(b"SendTargets=All\0"), []);
}

#[test]
fn send_targets_all_on_a_normal_session_is_recorded_not_admissible() {
    assert_eq!(
        key_answers_of(b"SendTargets=All\0"),
        [key_answer(
            "SendTargets",
            "All",
            KeyAnswerCause::NotAdmissible
        )]
    );
}

#[test]
fn send_targets_with_other_keys_is_recorded_not_alone() {
    let expected = [
        key_answer("SendTargets", "All", KeyAnswerCause::NotAlone),
        key_answer("X-com.example.Foo", "1", KeyAnswerCause::NotUnderstood),
    ];
    let request = b"SendTargets=All\0X-com.example.Foo=1\0";
    assert_eq!(key_answers_of(request), expected);
    assert_eq!(discovery_key_answers_of(request), expected);
}

#[test]
fn an_initiator_alias_is_accepted_without_an_answer() {
    assert_eq!(answer_of(b"InitiatorAlias=box\0"), (String::new(), None));
}

#[test]
fn a_valid_limit_is_applied_and_the_own_one_declared_back() {
    let (text, limit) = answer_of(b"MaxRecvDataSegmentLength=1024\0");
    assert_eq!(
        (text.as_str(), limit),
        ("MaxRecvDataSegmentLength=4096\0", Some(1024))
    );
    let (text, limit) = answer_of(b"MaxRecvDataSegmentLength=65536\0");
    assert_eq!(
        (text.as_str(), limit),
        ("MaxRecvDataSegmentLength=4096\0", Some(65536)),
        "each side declares what it receives (RFC 7143 13.12)"
    );
}

#[test]
fn a_limit_outside_the_range_is_rejected_and_not_applied() {
    for value in ["511", "16777216", "lots", "+600", "0600"] {
        let (text, limit) = answer_of(format!("MaxRecvDataSegmentLength={value}\0").as_bytes());
        assert_eq!(text, "MaxRecvDataSegmentLength=Reject\0", "{value}");
        assert_eq!(limit, None, "{value}");
    }
}

/// The limit is a numerical-value, so a hex-constant is taken (RFC 7143
/// 6.1).
#[test]
fn a_hex_limit_is_applied() {
    let (text, limit) = answer_of(b"MaxRecvDataSegmentLength=0x400\0");
    assert_eq!(
        (text.as_str(), limit),
        ("MaxRecvDataSegmentLength=4096\0", Some(1024))
    );
}

fn repeated(request: &[u8]) -> Option<String> {
    repeated_key(&TextKeys::parse(request).expect("keys")).map(str::to_owned)
}

/// A key declared twice in one request is found, whatever its values, so the
/// request gets a Reject PDU (RFC 7143 6.4).
#[test]
fn a_known_key_declared_twice_is_found() {
    for request in [
        &b"MaxRecvDataSegmentLength=1024\0MaxRecvDataSegmentLength=2048\0"[..],
        b"MaxRecvDataSegmentLength=1024\0MaxRecvDataSegmentLength=1024\0",
        b"MaxRecvDataSegmentLength=0\0Bogus=1\0MaxRecvDataSegmentLength=1024\0",
    ] {
        assert_eq!(
            repeated(request).as_deref(),
            Some("MaxRecvDataSegmentLength")
        );
    }
    assert_eq!(
        repeated(format!("SendTargets={NAME}\0SendTargets={OTHER}\0").as_bytes()).as_deref(),
        Some("SendTargets")
    );
    // Every class riscsi knows counts: a key it ignores, refuses, or answers
    // as obsolete, and a key only a target sends.
    for key in [
        "InitiatorAlias",
        "MaxBurstLength",
        "CHAP_A",
        "IFMarker",
        "TargetAddress",
    ] {
        let request = format!("{key}=1\0MaxRecvDataSegmentLength=1024\0{key}=2\0");
        assert_eq!(repeated(request.as_bytes()).as_deref(), Some(key));
    }
}

/// The first key to come a second time is the one named.
#[test]
fn the_first_repeat_is_named() {
    assert_eq!(
        repeated(b"IFMarker=No\0MaxBurstLength=1\0MaxBurstLength=2\0IFMarker=No\0").as_deref(),
        Some("MaxBurstLength")
    );
}

/// A key riscsi does not know may allow a repeat by its own definition, and
/// keys differ by case.
#[test]
fn an_unknown_key_or_another_case_is_no_repeat() {
    assert_eq!(
        repeated(b"X-com.example.Foo=1\0X-com.example.Foo=2\0"),
        None
    );
    assert_eq!(
        repeated(b"MaxRecvDataSegmentLength=1024\0maxrecvdatasegmentlength=1024\0"),
        None
    );
    assert_eq!(
        repeated(b"SendTargets=All\0MaxRecvDataSegmentLength=1024\0"),
        None
    );
    assert_eq!(repeated(b""), None);
}

#[test]
fn a_repeat_warns_with_the_key_echoed() {
    assert_eq!(
        TextWarning::Rejected(&TextRefusal::Repeated(
            "MaxRecvDataSegmentLength".to_owned()
        ))
        .to_string(),
        "text request rejected: key MaxRecvDataSegmentLength declared twice"
    );
    assert_eq!(
        TextWarning::Rejected(&TextRefusal::Repeated("IF\nMarker".to_owned())).to_string(),
        "text request rejected: key IF\\nMarker declared twice"
    );
    let answer = key_answer("Bogus", "1", KeyAnswerCause::NotUnderstood);
    assert_eq!(
        TextWarning::KeyAnswer(&answer).to_string(),
        "text key answered NotUnderstood: key \"Bogus\" value \"1\""
    );
}

#[test]
fn send_targets_with_no_value_or_the_own_name_lists_this_target() {
    let expected = format!(
        "TargetName={NAME}\0TargetAddress=127.0.0.1:3260,1\0TargetAddress=192.0.2.7:3261,1\0"
    );
    assert_eq!(answer_of(b"SendTargets=\0").0, expected);
    assert_eq!(
        answer_of(format!("SendTargets={NAME}\0").as_bytes()).0,
        expected
    );
}

/// The portal bound to `lo` is listed only on a Connection that arrived on
/// `lo` (ADR-0129).
#[test]
fn send_targets_lists_a_bound_portal_only_on_its_interface() {
    assert_eq!(
        answer_on(b"SendTargets=\0", Some("lo")).0,
        format!(
            "TargetName={NAME}\0TargetAddress=127.0.0.1:3260,1\0\
             TargetAddress=192.0.2.7:3261,1\0TargetAddress=192.0.2.7:3262,1\0"
        )
    );
    assert!(
        !answer_on(b"SendTargets=\0", Some("eth0"))
            .0
            .contains(":3262,")
    );
}

/// A Normal Session whose Target has no portal its Connection can reach
/// answers SendTargets with no record.
#[test]
fn send_targets_with_no_reachable_portal_has_no_record() {
    let keys = TextKeys::parse(b"SendTargets=\0").expect("request keys");
    let portals = [GroupPortal {
        portal: NetworkPortal {
            key: PortalKey::new("0.0.0.0".parse().unwrap(), 3262),
            interface: Some(InterfaceName::parse("lo").expect("interface name")),
        },
        tag: 1,
    }];
    let answer = answer(
        &keys,
        &Context {
            listing: Listing::OwnTarget(NAME),
            portals: &portals,
            arrival: Arrival {
                local_ip: LOCAL,
                interface: None,
            },
            own_limit: 4096,
        },
    );
    assert_eq!(answer.text, b"");
}

#[test]
fn send_targets_all_is_rejected() {
    assert_eq!(answer_of(b"SendTargets=All\0").0, "SendTargets=Reject\0");
}

#[test]
fn send_targets_for_another_name_has_no_record() {
    assert_eq!(
        answer_of(b"SendTargets=iqn.2026-01.com.example:other\0"),
        (String::new(), None)
    );
}

#[test]
fn send_targets_with_a_value_that_is_no_name_has_no_record() {
    assert_eq!(answer_of(b"SendTargets=Alle\0"), (String::new(), None));
}

#[test]
fn a_key_name_in_another_case_is_not_understood() {
    // Key names are case sensitive (RFC 7143 6.1).
    assert_eq!(
        answer_of(b"sENDtARGETS=aLL\0").0,
        "sENDtARGETS=NotUnderstood\0"
    );
}

#[test]
fn send_targets_with_other_keys_gets_no_record() {
    let (text, _) = answer_of(b"SendTargets=\0Bogus=1\0");
    assert_eq!(text, "SendTargets=Reject\0Bogus=NotUnderstood\0");
}

/// The records `SendTargets=All` gives on a Discovery Session.
fn both_records() -> String {
    let addresses = "TargetAddress=127.0.0.1:3260,1\0TargetAddress=192.0.2.7:3261,1\0";
    format!("TargetName={NAME}\0{addresses}TargetName={OTHER}\0{addresses}")
}

#[test]
fn discovery_send_targets_all_lists_every_listed_target() {
    assert_eq!(
        discovery_answer_of(b"SendTargets=All\0"),
        (both_records(), None)
    );
}

#[test]
fn discovery_send_targets_for_a_name_lists_that_target_only() {
    assert_eq!(
        discovery_answer_of(format!("SendTargets={OTHER}\0").as_bytes()).0,
        format!(
            "TargetName={OTHER}\0TargetAddress=127.0.0.1:3260,1\0\
             TargetAddress=192.0.2.7:3261,1\0"
        )
    );
    assert_eq!(
        discovery_answer_of(b"SendTargets=iqn.2026-01.com.example:missing\0"),
        (String::new(), None)
    );
}

/// `SendTargets=` names the Session's Target, and a Discovery Session has
/// none (RFC 7143 Appendix C).
#[test]
fn discovery_send_targets_with_no_value_has_no_record() {
    assert_eq!(
        discovery_answer_of(b"SendTargets=\0"),
        (String::new(), None)
    );
}

#[test]
fn discovery_markers_are_rejected_and_never_not_understood() {
    for key in ["IFMarker", "OFMarker", "IFMarkInt", "OFMarkInt"] {
        let request = format!("SendTargets=All\0{key}=Yes\0");
        assert_eq!(
            discovery_answer_of(request.as_bytes()).0,
            format!("SendTargets=Reject\0{key}=Reject\0")
        );
    }
}

#[test]
fn discovery_answers_refused_unknown_and_declared_keys_as_a_normal_session() {
    let request = b"SendTargets=All\0MaxConnections=2\0Bogus=1\0InitiatorAlias=box\0";
    assert_eq!(
        discovery_answer_of(request),
        (
            "SendTargets=Reject\0MaxConnections=Reject\0Bogus=NotUnderstood\0".to_string(),
            None
        )
    );
    assert_eq!(discovery_answer_of(request), answer_of(request));
}

#[test]
fn discovery_takes_a_declared_limit() {
    assert_eq!(
        discovery_answer_of(b"SendTargets=All\0MaxRecvDataSegmentLength=1024\0"),
        (
            "SendTargets=Reject\0MaxRecvDataSegmentLength=4096\0".to_string(),
            Some(1024)
        )
    );
}

#[test]
fn only_a_send_targets_key_asks_for_send_targets() {
    let asks = |request: &[u8]| asks_for_send_targets(&TextKeys::parse(request).expect("keys"));
    assert!(asks(b"SendTargets=All\0"));
    assert!(asks(b"Bogus=1\0SendTargets=\0"));
    assert!(!asks(b"IFMarker=No\0"));
    assert!(!asks(b"sENDtARGETS=All\0"));
    assert!(!asks_for_send_targets(&TextKeys::new()));
}

/// A Discovery Session lists each Target with the portals that reach it,
/// each address with the tag of its Portal Group, and leaves out a Target
/// that no portal reaches (ADR-0138).
#[test]
fn discovery_send_targets_lists_each_target_with_its_own_portal_groups() {
    let all = network_portals();
    let groups = PortalGroups::named(vec![
        crate::runtime::PortalGroup {
            tag: 9,
            portals: vec![all[1].key],
        },
        crate::runtime::PortalGroup {
            tag: 4,
            portals: vec![all[0].key],
        },
    ])
    .expect("groups");
    let targets = [
        ListedTarget {
            name: NAME.to_string(),
            portals: groups.reach(&all).into(),
        },
        ListedTarget {
            name: OTHER.to_string(),
            portals: Arc::from([]),
        },
    ];
    assert_eq!(
        answer_with(b"SendTargets=All\0", Listing::Catalog(&targets), None).0,
        format!(
            "TargetName={NAME}\0TargetAddress=127.0.0.1:3260,4\0\
             TargetAddress=192.0.2.7:3261,9\0"
        )
    );
}

#[test]
fn a_refusal_names_its_cause_and_picks_its_reject_reason() {
    use riscsi_iscsi::{
        REJECT_REASON_INVALID_PDU_FIELD, REJECT_REASON_PROTOCOL_ERROR, SequenceCause,
        SequenceRefusal,
    };

    let cases = [
        (
            TextRefusal::Sequence(SequenceRefusal {
                itt: 0x1a,
                cause: SequenceCause::Ttt { got: 5, want: 3 },
            }),
            "text request rejected: ITT 0x1a with TTT 0x5 where 0x3 was expected",
            REJECT_REASON_INVALID_PDU_FIELD,
        ),
        (
            TextRefusal::TaskItt(0x1a),
            "text request rejected: ITT 0x1a, which names a task",
            REJECT_REASON_INVALID_PDU_FIELD,
        ),
        (
            TextRefusal::Unparsable {
                itt: 0x1a,
                error: "invalid PDU: empty text key name".to_owned(),
            },
            "text request rejected: ITT 0x1a with text that does not parse: \
             invalid PDU: empty text key name",
            REJECT_REASON_INVALID_PDU_FIELD,
        ),
        (
            TextRefusal::WithoutSendTargets(0x1a),
            "text request rejected: ITT 0x1a without SendTargets",
            REJECT_REASON_PROTOCOL_ERROR,
        ),
        (
            TextRefusal::Repeated("SendTargets".to_owned()),
            "text request rejected: key SendTargets declared twice",
            REJECT_REASON_PROTOCOL_ERROR,
        ),
    ];
    for (refusal, line, reason) in cases {
        assert_eq!(TextWarning::Rejected(&refusal).to_string(), line);
        assert_eq!(refusal.reject_reason(), reason, "{line}");
    }
}
