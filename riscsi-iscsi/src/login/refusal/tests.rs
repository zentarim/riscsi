use super::*;

fn key(name: &str) -> String {
    name.to_owned()
}

/// Every refusal, with the status detail and the cause it gives.
fn every_refusal() -> Vec<(LoginRefusal, u8, &'static str)> {
    vec![
        (
            LoginRefusal::KeyRedeclared {
                key: key("MaxBurstLength"),
            },
            STATUS_DETAIL_MISC,
            "key MaxBurstLength declared twice",
        ),
        (
            LoginRefusal::KeyOutsideStage {
                key: key("HeaderDigest"),
                stage: LoginStage::SecurityNegotiation,
            },
            STATUS_DETAIL_MISC,
            "key HeaderDigest sent in the Security stage",
        ),
        (
            LoginRefusal::KeyOutsideStage {
                key: key("CHAP_A"),
                stage: LoginStage::LoginOperationalNegotiation,
            },
            STATUS_DETAIL_MISC,
            "key CHAP_A sent in the Operational stage",
        ),
        (
            LoginRefusal::KeyNotForInitiatorLogin {
                key: key("TargetAlias"),
            },
            STATUS_DETAIL_MISC,
            "key TargetAlias is not one an initiator sends in a login",
        ),
        (
            LoginRefusal::LeadingOnlyKey {
                key: key("MaxConnections"),
            },
            STATUS_DETAIL_MISC,
            "leading only key MaxConnections on a login that joins a Session",
        ),
        (
            LoginRefusal::ValueNotAdmissible {
                key: key("DefaultTime2Retain"),
                value: "20".to_owned(),
            },
            STATUS_DETAIL_MISC,
            "DefaultTime2Retain value \"20\" not admissible",
        ),
        (
            LoginRefusal::OfferUnanswered {
                key: "DefaultTime2Wait",
            },
            STATUS_DETAIL_MISC,
            "the Target's offer of DefaultTime2Wait left unanswered",
        ),
        (
            LoginRefusal::ChapKeysOutsideExchange,
            STATUS_DETAIL_MISC,
            "CHAP keys outside the CHAP exchange",
        ),
        (
            LoginRefusal::UnselectedMethodKey { key: key("SRP_U") },
            STATUS_DETAIL_MISC,
            "key SRP_U belongs to an authentication method riscsi does not select",
        ),
        (
            LoginRefusal::ChapValueMalformed { key: "CHAP_R" },
            STATUS_DETAIL_MISC,
            "CHAP_R value malformed",
        ),
        (
            LoginRefusal::MissingKey {
                key: "InitiatorName",
            },
            STATUS_DETAIL_MISSING_FIELDS,
            "InitiatorName missing",
        ),
        (
            LoginRefusal::SessionTypeUnknown {
                value: "Other".to_owned(),
            },
            STATUS_DETAIL_MISSING_FIELDS,
            "SessionType value \"Other\" unknown",
        ),
        (
            LoginRefusal::TargetNotFound,
            STATUS_DETAIL_TGT_NOT_FOUND,
            "no such target",
        ),
        (
            LoginRefusal::NotAuthorized,
            STATUS_DETAIL_AUTHORIZATION_FAILED,
            "not in its Initiator ACL",
        ),
        (
            LoginRefusal::NoSuchSession { tsih: 5 },
            STATUS_DETAIL_SESSION_DOES_NOT_EXIST,
            "no Session with TSIH 0x0005",
        ),
        (
            LoginRefusal::VersionUnsupported { min: 3 },
            STATUS_DETAIL_VERSION_MISMATCH,
            "version 3 unsupported",
        ),
        (
            LoginRefusal::AuthMethodRefused { wanted: "CHAP" },
            STATUS_DETAIL_AUTH_FAILED,
            "authentication failed: AuthMethod list lacks CHAP",
        ),
        (
            LoginRefusal::AuthMethodMissing,
            STATUS_DETAIL_AUTH_FAILED,
            "authentication failed: CHAP required, no AuthMethod sent",
        ),
        (
            LoginRefusal::OperationalBeforeChap,
            STATUS_DETAIL_AUTH_FAILED,
            "authentication failed: Operational stage before CHAP authenticated",
        ),
        (
            LoginRefusal::ChapAlgorithmUnsupported {
                offered: "6".to_owned(),
            },
            STATUS_DETAIL_AUTH_FAILED,
            "authentication failed: no supported algorithm in CHAP_A \"6\"",
        ),
        (
            LoginRefusal::ChapWithoutCredential,
            STATUS_DETAIL_AUTH_FAILED,
            "authentication failed: CHAP response without an Initiator credential",
        ),
        (
            LoginRefusal::ChapNameUnknown {
                name: "user".to_owned(),
            },
            STATUS_DETAIL_AUTH_FAILED,
            "authentication failed: CHAP_N \"user\" unknown",
        ),
        (
            LoginRefusal::ChapResponseWrong,
            STATUS_DETAIL_AUTH_FAILED,
            "authentication failed: CHAP_R does not match the secret",
        ),
        (
            LoginRefusal::ChapTargetWithoutCredential,
            STATUS_DETAIL_AUTH_FAILED,
            "authentication failed: CHAP challenge to a Target without a credential",
        ),
    ]
}

#[test]
fn each_refusal_gives_its_status_detail() {
    for (refusal, detail, _) in every_refusal() {
        assert_eq!(refusal.status_detail(), detail, "{refusal:?}");
    }
}

#[test]
fn each_refusal_names_its_cause() {
    for (refusal, _, cause) in every_refusal() {
        assert_eq!(refusal.to_string(), cause, "{refusal:?}");
    }
}

/// What the initiator sent prints escaped, so it cannot forge a log line.
#[test]
fn an_echoed_value_is_escaped() {
    let refusal = LoginRefusal::ValueNotAdmissible {
        key: key("ImmediateData"),
        value: "Yes\nforged".to_owned(),
    };
    assert_eq!(
        refusal.to_string(),
        "ImmediateData value \"Yes\\nforged\" not admissible"
    );
}
