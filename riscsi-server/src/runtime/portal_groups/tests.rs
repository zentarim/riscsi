use std::net::IpAddr;

use super::*;
use crate::portal::InterfaceName;

fn key(address: &str, port: u16) -> PortalKey {
    PortalKey::new(address.parse::<IpAddr>().expect("address"), port)
}

fn group(tag: u16, portals: &[(&str, u16)]) -> PortalGroup {
    PortalGroup {
        tag,
        portals: portals
            .iter()
            .map(|(address, port)| key(address, *port))
            .collect(),
    }
}

fn running(address: &str, port: u16) -> NetworkPortal {
    NetworkPortal {
        key: key(address, port),
        interface: None,
    }
}

/// With no group named, every portal reaches the Target in the one group of
/// tag 1, which is its one Target port.
#[test]
fn all_puts_every_portal_in_tag_one() {
    let all = PortalGroups::All;
    assert_eq!(all.tag_of(&key("192.0.2.1", 3260)), Some(1));
    assert_eq!(all.tags(), [1]);
    let portals = [running("192.0.2.1", 3260), running("0.0.0.0", 3261)];
    assert_eq!(
        all.reach(&portals),
        portals
            .iter()
            .map(|portal| GroupPortal {
                portal: portal.clone(),
                tag: 1,
            })
            .collect::<Vec<_>>()
    );
}

/// A named group reaches the Target through its own portals only, each with
/// its group's tag; the groups come sorted by tag, and a group's portal that
/// is not running gives no address.
#[test]
fn named_groups_reach_through_their_own_portals() {
    let groups = PortalGroups::named(vec![
        group(7, &[("192.0.2.2", 3260)]),
        group(2, &[("192.0.2.9", 3260), ("192.0.2.1", 3260)]),
    ])
    .expect("groups");
    assert_eq!(groups.tag_of(&key("192.0.2.1", 3260)), Some(2));
    assert_eq!(groups.tag_of(&key("192.0.2.2", 3260)), Some(7));
    assert_eq!(groups.tag_of(&key("192.0.2.3", 3260)), None);
    assert_eq!(
        groups.tag_of(&key("0.0.0.0", 3260)),
        None,
        "no wildcard match"
    );
    assert_eq!(groups.tags(), [2, 7]);
    let portals = [
        running("192.0.2.1", 3260),
        running("192.0.2.2", 3260),
        running("192.0.2.3", 3260),
    ];
    let reached: Vec<_> = groups
        .reach(&portals)
        .into_iter()
        .map(|reached| (reached.portal.key, reached.tag))
        .collect();
    assert_eq!(
        reached,
        [(key("192.0.2.1", 3260), 2), (key("192.0.2.2", 3260), 7)]
    );
}

/// An empty list of groups reaches the Target through no portal, and has no
/// Target port.
#[test]
fn no_group_reaches_through_no_portal() {
    let none = PortalGroups::named(Vec::new()).expect("empty");
    assert_eq!(none.tag_of(&key("192.0.2.1", 3260)), None);
    assert_eq!(none.tags(), Vec::<u16>::new());
    assert!(none.reach(&[running("192.0.2.1", 3260)]).is_empty());
}

/// A reach keeps the Portal interface of the Running portal (ADR-0129).
#[test]
fn reach_keeps_the_portal_interface() {
    let groups = PortalGroups::named(vec![group(3, &[("0.0.0.0", 3260)])]).expect("groups");
    let bound = NetworkPortal {
        key: key("0.0.0.0", 3260),
        interface: Some(InterfaceName::parse("eth1").expect("interface")),
    };
    assert_eq!(
        groups.reach(std::slice::from_ref(&bound)),
        [GroupPortal {
            portal: bound,
            tag: 3,
        }]
    );
}

#[test]
fn named_refuses_what_rfc_7143_and_spc_3_forbid() {
    for (groups, message) in [
        (vec![group(0, &[("192.0.2.1", 3260)])], "tag 0 is reserved"),
        (
            vec![
                group(2, &[("192.0.2.1", 3260)]),
                group(2, &[("192.0.2.2", 3260)]),
            ],
            "tag 2 is named twice",
        ),
        (vec![group(2, &[])], "group 2 names no portal"),
        (vec![group(2, &[("192.0.2.1", 0)])], "has port 0"),
        (
            vec![
                group(2, &[("192.0.2.1", 3260)]),
                group(3, &[("192.0.2.1", 3260)]),
            ],
            "named twice in the portal groups",
        ),
        (
            vec![group(2, &[("192.0.2.1", 3260), ("192.0.2.1", 3260)])],
            "named twice in the portal groups",
        ),
    ] {
        let error = PortalGroups::named(groups).expect_err(message);
        assert!(error.contains(message), "{error}");
    }
}
