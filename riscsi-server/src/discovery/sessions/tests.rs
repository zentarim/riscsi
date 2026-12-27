use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::time::timeout;

use super::*;
use crate::target::CommandWindow;

fn address(last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), port)
}

fn key() -> DiscoveryKey {
    DiscoveryKey::new("iqn.example:init", [1; 6], address(1, 3260))
}

#[test]
fn a_new_session_gets_a_tsih_and_reinstates_nothing() {
    let sessions = DiscoverySessions::new();
    let first = sessions.open(key(), 1, 0, None);
    assert_eq!(first.tsih, 1);
    assert!(first.replaced.is_none());
    assert_eq!(sessions.len(), 1);
}

#[test]
fn dropping_the_link_removes_the_session() {
    let sessions = DiscoverySessions::new();
    let opened = sessions.open(key(), 1, 0, None);
    drop(opened);
    assert_eq!(sessions.len(), 0);
}

#[test]
fn another_name_isid_or_address_is_another_session() {
    let sessions = DiscoverySessions::new();
    let others = [
        DiscoveryKey::new("iqn.example:other", [1; 6], address(1, 3260)),
        DiscoveryKey::new("iqn.example:init", [2; 6], address(1, 3260)),
        DiscoveryKey::new("iqn.example:init", [1; 6], address(2, 3260)),
        DiscoveryKey::new("iqn.example:init", [1; 6], address(1, 3261)),
    ];
    let first = sessions.open(key(), 1, 0, None);
    let opened: Vec<Opened> = others
        .into_iter()
        .map(|key| sessions.open(key, 1, 0, None))
        .collect();
    assert!(opened.iter().all(|other| other.replaced.is_none()));
    assert_eq!(sessions.len(), 5);
    drop(first);
    assert_eq!(sessions.len(), 4);
}

#[test]
fn an_ipv4_mapped_address_is_the_ipv4_address() {
    let mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()),
        3260,
    );
    assert_eq!(DiscoveryKey::new("iqn.example:init", [1; 6], mapped), key());
    let loopback = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3260);
    assert_ne!(
        DiscoveryKey::new("iqn.example:init", [1; 6], loopback),
        key()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_same_key_reinstates_and_waits_for_the_old_link() {
    let sessions = DiscoverySessions::new();
    let mut old = sessions.open(key(), 1, 0, None);
    let new = sessions.open(key(), 1, 0, None);
    assert_ne!(new.tsih, old.tsih);
    assert_eq!(sessions.len(), 1);

    let reinstated = new.replaced.expect("the old Session is reinstated");
    let mut ending = Box::pin(reinstated.end());
    assert!(
        timeout(Duration::from_millis(50), &mut ending)
            .await
            .is_err(),
        "the old Connection is still open"
    );
    timeout(Duration::from_secs(2), old.link.end_requested())
        .await
        .expect("the old Session is told to end");
    drop(old);
    timeout(Duration::from_secs(2), ending)
        .await
        .expect("the old Connection has closed");
    assert_eq!(sessions.len(), 1, "the old link leaves the new Session");
    drop(new.link);
    assert_eq!(sessions.len(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn ending_a_session_whose_link_is_gone_returns() {
    let sessions = DiscoverySessions::new();
    let old = sessions.open(key(), 1, 0, None);
    let new = sessions.open(key(), 1, 0, None);
    drop(old);
    let reinstated = new.replaced.expect("the old Session is reinstated");
    timeout(Duration::from_secs(2), reinstated.end())
        .await
        .expect("nothing to wait for");
}

#[test]
fn the_latest_of_three_logins_holds_the_session() {
    let sessions = DiscoverySessions::new();
    let first = sessions.open(key(), 1, 0, None);
    let second = sessions.open(key(), 1, 0, None);
    let third = sessions.open(key(), 1, 0, None);
    drop(first);
    drop(second);
    assert_eq!(sessions.len(), 1);
    drop(third);
    assert_eq!(sessions.len(), 0);
}

#[test]
fn a_live_tsih_has_the_sessions_window() {
    let sessions = DiscoverySessions::new();
    let opened = sessions.open(key(), 1, 40, None);
    let window = CommandWindow {
        exp_cmd_sn: 40,
        max_cmd_sn: 40,
    };
    assert_eq!(sessions.window(&key(), opened.tsih), Some(window));
    assert_eq!(sessions.window(&key(), opened.tsih + 1), None);
    let elsewhere = DiscoveryKey::new("iqn.example:init", [1; 6], address(2, 3260));
    assert_eq!(sessions.window(&elsewhere, opened.tsih), None);

    opened.link.exp_cmd_sn().set(41);
    let advanced = sessions.window(&key(), opened.tsih).expect("live");
    assert_eq!((advanced.exp_cmd_sn, advanced.max_cmd_sn), (41, 41));
    drop(opened);
    assert_eq!(sessions.window(&key(), 1), None);
}

#[test]
fn a_login_on_no_session_or_another_cid_is_refused() {
    let sessions = DiscoverySessions::new();
    let refusal = |key: DiscoveryKey, tsih: u16, cid: u16| {
        sessions
            .reinstate_connection(key, tsih, cid, None)
            .map(|_rejoined| ())
            .expect_err("refused")
    };
    assert_eq!(refusal(key(), 1, 1), RejoinRefusal::NoSession);

    let opened = sessions.open(key(), 1, 0, None);
    assert_eq!(
        refusal(key(), opened.tsih + 1, 1),
        RejoinRefusal::NoSession,
        "another TSIH"
    );
    let elsewhere = DiscoveryKey::new("iqn.example:init", [1; 6], address(2, 3260));
    assert_eq!(
        refusal(elsewhere, opened.tsih, 1),
        RejoinRefusal::NoSession,
        "another TargetAddress"
    );
    assert_eq!(
        refusal(key(), opened.tsih, 2),
        RejoinRefusal::TooManyConnections,
        "a Discovery Session has one Connection"
    );
    assert_eq!(sessions.len(), 1, "a refusal leaves the Session");
}

#[test]
fn a_connection_must_authenticate_as_its_session_did() {
    let sessions = DiscoverySessions::new();
    let refusal = |tsih: u16, chap_name: Option<&str>| {
        sessions
            .reinstate_connection(key(), tsih, 1, chap_name)
            .map(|_rejoined| ())
            .expect_err("refused")
    };
    let opened = sessions.open(key(), 1, 0, Some("alice".into()));
    assert_eq!(
        refusal(opened.tsih, Some("bob")),
        RejoinRefusal::OtherChapName,
        "another CHAP name"
    );
    assert_eq!(
        refusal(opened.tsih, None),
        RejoinRefusal::OtherChapName,
        "None against CHAP"
    );
    drop(opened);

    let opened = sessions.open(key(), 1, 0, None);
    assert_eq!(
        refusal(opened.tsih, Some("alice")),
        RejoinRefusal::OtherChapName,
        "CHAP against None"
    );
    assert_eq!(sessions.len(), 1, "a refusal leaves the Session");
    let rejoined = sessions.reinstate_connection(key(), opened.tsih, 1, None);
    assert!(rejoined.is_ok(), "None joins None");
}

#[tokio::test(flavor = "current_thread")]
async fn a_live_cid_reinstates_the_connection_and_keeps_the_session() {
    let sessions = DiscoverySessions::new();
    let mut old = sessions.open(key(), 1, 40, None);
    let Rejoined { link, replaced } = sessions
        .reinstate_connection(key(), old.tsih, 1, None)
        .expect("the live CID is reinstated");
    assert_eq!(sessions.len(), 1);

    // The old Connection still counts commands until it is told to end.
    old.link.exp_cmd_sn().set(41);
    let mut ending = Box::pin(replaced.end());
    assert!(
        timeout(Duration::from_millis(50), &mut ending)
            .await
            .is_err(),
        "the old Connection is still open"
    );
    timeout(Duration::from_secs(2), old.link.end_requested())
        .await
        .expect("the old Connection is told to end");
    drop(old.link);
    timeout(Duration::from_secs(2), ending)
        .await
        .expect("the old Connection has closed");
    assert_eq!(sessions.len(), 1, "the Session outlives its old Connection");
    assert_eq!(link.exp_cmd_sn().get(), 41, "ExpCmdSN is the Session's");
    assert!(sessions.window(&key(), old.tsih).is_some(), "the same TSIH");

    drop(link);
    assert_eq!(sessions.len(), 0, "the Session ends with its Connection");
}
