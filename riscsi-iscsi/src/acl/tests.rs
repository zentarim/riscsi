use super::*;

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn any_authorizes_every_name() {
    assert_eq!(InitiatorAcl::default(), InitiatorAcl::Any);
    assert!(InitiatorAcl::Any.authorizes("iqn.2026-11.com.example:a"));
    assert!(InitiatorAcl::Any.authorizes("not an iSCSI name"));
}

#[test]
fn a_set_authorizes_only_its_names() {
    let acl = InitiatorAcl::from_names(names(&[
        "iqn.2026-11.com.example:a",
        "eui.02004567a425678d",
    ]))
    .expect("valid names");
    assert!(acl.authorizes("iqn.2026-11.com.example:a"));
    assert!(acl.authorizes("eui.02004567a425678d"));
    assert!(!acl.authorizes("iqn.2026-11.com.example:b"));
}

#[test]
fn names_compare_byte_for_byte() {
    let acl = InitiatorAcl::from_names(names(&["eui.02004567a425678d"])).expect("valid name");
    assert!(!acl.authorizes("eui.02004567A425678D"));
    assert!(!acl.authorizes("eui.02004567a425678d "));
}

#[test]
fn an_empty_set_authorizes_nobody() {
    let acl = InitiatorAcl::from_names(Vec::new()).expect("empty set");
    assert_eq!(acl, InitiatorAcl::Names(BTreeSet::new()));
    assert!(!acl.authorizes("iqn.2026-11.com.example:a"));
}

#[test]
fn refuses_an_invalid_name() {
    let error =
        InitiatorAcl::from_names(names(&["iqn.2026-11.com.example:a", "Host-B"])).unwrap_err();
    assert_eq!(error, "initiator name \"Host-B\" has uppercase letters");
}

#[test]
fn refuses_a_repeated_name() {
    let error = InitiatorAcl::from_names(names(&[
        "iqn.2026-11.com.example:a",
        "iqn.2026-11.com.example:a",
    ]))
    .unwrap_err();
    assert_eq!(
        error,
        "initiator name \"iqn.2026-11.com.example:a\" is listed twice"
    );
}

#[test]
fn only_a_listed_name_holds_a_credential() {
    let alice = "iqn.2026-12.com.example:alice";
    let bob = "iqn.2026-12.com.example:bob";
    assert!(InitiatorAcl::Any.admits_credential(alice).is_err());
    let acl = InitiatorAcl::from_names(names(&[bob])).expect("valid ACL");
    assert!(acl.admits_credential(alice).is_err());
    assert_eq!(acl.admits_credential(bob), Ok(()));
}
