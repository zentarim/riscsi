use super::*;

const ALICE: &str = "iqn.2026-12.com.example:alice";
const BOB: &str = "iqn.2026-12.com.example:bob";
const TARGET_A: &str = "iqn.2026-12.com.example:a";
const TARGET_B: &str = "iqn.2026-12.com.example:b";

fn secret(text: &str) -> ChapSecret {
    ChapSecret::new(text.to_owned()).expect("valid secret")
}

fn credential(name: &str, text: &str) -> ChapCredential {
    ChapCredential::new(name.to_owned(), secret(text)).expect("valid credential")
}

fn acl(names: &[&str]) -> InitiatorAcl {
    InitiatorAcl::from_names(names.iter().map(|name| (*name).to_owned())).expect("valid ACL")
}

#[test]
fn a_secret_is_12_to_255_printable_bytes() {
    assert!(ChapSecret::new("a".repeat(12)).is_ok());
    assert!(ChapSecret::new("~".repeat(255)).is_ok());
    for bad in [
        "a".repeat(11),
        "a".repeat(256),
        "twelve bytes".to_owned(),
        "tab\tinside-x".to_owned(),
        "caf\u{e9}-secret-xx".to_owned(),
    ] {
        assert!(ChapSecret::new(bad.clone()).is_err(), "secret {bad:?}");
    }
}

#[test]
fn debug_never_shows_a_secret() {
    let shown = format!("{:?}", credential(ALICE, "hidden-secret-1"));
    assert!(!shown.contains("hidden-secret-1"), "{shown}");
    assert!(shown.contains(ALICE), "{shown}");
}

#[test]
fn a_chap_name_is_1_to_255_bytes_without_control_characters() {
    assert!(ChapCredential::new("x".repeat(255), secret("secret-of-12")).is_ok());
    for bad in [String::new(), "x".repeat(256), "line\nbreak".to_owned()] {
        assert!(
            ChapCredential::new(bad.clone(), secret("secret-of-12")).is_err(),
            "name {bad:?}"
        );
    }
}

#[test]
fn an_initiator_credential_keeps_its_own_chap_name() {
    let mut credentials = ChapCredentials::default();
    assert!(credentials.set_initiator(ALICE, credential("alice", "alice-secret-1")));
    assert_eq!(
        credentials.initiator(ALICE).map(ChapCredential::name),
        Some("alice")
    );
}

#[test]
fn setting_the_same_credential_changes_nothing() {
    let mut credentials = ChapCredentials::default();
    assert!(credentials.set_initiator(ALICE, credential(ALICE, "alice-secret-1")));
    assert!(!credentials.set_initiator(ALICE, credential(ALICE, "alice-secret-1")));
    assert!(credentials.set_initiator(ALICE, credential(ALICE, "alice-secret-2")));
    assert!(credentials.set_target(credential("t", "target-secret")));
    assert!(!credentials.set_target(credential("t", "target-secret")));
}

fn with_initiator(initiator_name: &str, text: &str) -> ChapCredentials {
    let mut credentials = ChapCredentials::default();
    credentials.set_initiator(initiator_name, credential(initiator_name, text));
    credentials
}

fn with_target(text: &str) -> ChapCredentials {
    let mut credentials = ChapCredentials::default();
    credentials.set_target(credential("t", text));
    credentials
}

#[test]
fn a_target_secret_may_not_be_an_initiator_secret_of_its_own_target() {
    let mut credentials = with_initiator(ALICE, "shared-secret");
    credentials.set_target(credential("t", "target-secret"));
    let sets = [(ChapScope::Target(TARGET_A), &credentials)];
    assert_eq!(
        check_distinct(sets, ChapDirection::Target, &secret("shared-secret")),
        Err(format!(
            "an Initiator secret and a Target secret must differ: the Initiator \
             credential of {ALICE} on target {TARGET_A} holds it"
        ))
    );
    assert_eq!(
        check_distinct(sets, ChapDirection::Initiator, &secret("target-secret")),
        Err(format!(
            "an Initiator secret and a Target secret must differ: the Target \
             credential of target {TARGET_A} holds it"
        ))
    );
}

#[test]
fn secrets_clash_across_two_targets() {
    let initiators = with_initiator(ALICE, "shared-secret");
    let target = with_target("target-secret");
    let sets = [
        (ChapScope::Target(TARGET_A), &initiators),
        (ChapScope::Target(TARGET_B), &target),
    ];
    let error = check_distinct(sets, ChapDirection::Target, &secret("shared-secret"))
        .expect_err("an Initiator secret on target A");
    assert!(
        error.ends_with(&format!("of {ALICE} on target {TARGET_A} holds it")),
        "{error}"
    );
    let error = check_distinct(sets, ChapDirection::Initiator, &secret("target-secret"))
        .expect_err("the Target secret of target B");
    assert!(
        error.ends_with(&format!("of target {TARGET_B} holds it")),
        "{error}"
    );
}

#[test]
fn secrets_clash_between_a_target_and_discovery() {
    let discovery_initiators = with_initiator(ALICE, "shared-secret");
    let target = with_target("target-secret");
    let sets = [
        (ChapScope::Target(TARGET_A), &target),
        (ChapScope::Discovery, &discovery_initiators),
    ];
    let error = check_distinct(sets, ChapDirection::Target, &secret("shared-secret"))
        .expect_err("a Discovery credential");
    assert!(
        error.ends_with(&format!("the Discovery credential of {ALICE} holds it")),
        "{error}"
    );

    let discovery_target = with_target("portal-secret");
    let initiators = with_initiator(BOB, "bob-secret-001");
    let sets = [
        (ChapScope::Target(TARGET_A), &initiators),
        (ChapScope::Discovery, &discovery_target),
    ];
    let error = check_distinct(sets, ChapDirection::Initiator, &secret("portal-secret"))
        .expect_err("the Discovery Target credential");
    assert!(
        error.ends_with("the Discovery Target credential holds it"),
        "{error}"
    );
    let error = check_distinct(sets, ChapDirection::Target, &secret("bob-secret-001"))
        .expect_err("an Initiator secret on target A");
    assert!(
        error.ends_with(&format!("of {BOB} on target {TARGET_A} holds it")),
        "{error}"
    );
}

#[test]
fn one_direction_may_share_a_secret_across_sets() {
    let initiators = with_initiator(ALICE, "alice-secret-1");
    let target = with_target("target-secret");
    let sets = [
        (ChapScope::Target(TARGET_A), &initiators),
        (ChapScope::Target(TARGET_B), &target),
        (ChapScope::Discovery, &initiators),
    ];
    assert_eq!(
        check_distinct(sets, ChapDirection::Initiator, &secret("alice-secret-1")),
        Ok(())
    );
    assert_eq!(
        check_distinct(sets, ChapDirection::Target, &secret("target-secret")),
        Ok(())
    );
    assert_eq!(
        check_distinct(sets, ChapDirection::Target, &secret("unheld-secret")),
        Ok(())
    );
}

#[test]
fn a_clash_never_quotes_the_secret() {
    let initiators = with_initiator(ALICE, "hidden-secret-1");
    let sets = [(ChapScope::Discovery, &initiators)];
    let error = check_distinct(sets, ChapDirection::Target, &secret("hidden-secret-1"))
        .expect_err("a clash");
    assert!(!error.contains("hidden-secret-1"), "{error}");
}

#[test]
fn clearing_reports_whether_there_was_a_credential() {
    let mut credentials = ChapCredentials::default();
    credentials.set_initiator(ALICE, credential(ALICE, "alice-secret-1"));
    credentials.set_target(credential("t", "target-secret"));
    assert!(credentials.clear_initiator(ALICE));
    assert!(!credentials.clear_initiator(ALICE));
    assert!(credentials.clear_target());
    assert!(!credentials.clear_target());
    assert_eq!(credentials, ChapCredentials::default());
}

#[test]
fn a_new_acl_drops_the_credentials_of_names_it_leaves_out() {
    let mut credentials = ChapCredentials::default();
    credentials.set_initiator(ALICE, credential(ALICE, "alice-secret-1"));
    credentials.set_initiator(BOB, credential(BOB, "bob-secret-001"));
    credentials.set_target(credential("t", "target-secret"));

    assert_eq!(credentials.follow_acl(&acl(&[BOB])), vec![ALICE.to_owned()]);
    assert_eq!(credentials.initiator(ALICE), None);
    assert!(credentials.initiator(BOB).is_some());
    assert!(credentials.target().is_some());

    assert_eq!(
        credentials.follow_acl(&InitiatorAcl::Any),
        vec![BOB.to_owned()]
    );
    assert_eq!(credentials.initiators().count(), 0);
    assert!(credentials.target().is_some());
}
