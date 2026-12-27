use super::*;
use riscsi_scsi::Excluded;

const LUN: LunNumber = LunNumber::new(1);

/// The one Target port the tests that name no other go through.
const TPGT: u16 = 1;
/// The Target ports of a Target with only that one.
const PORTS: &[u16] = &[TPGT];

/// The I_T nexus of Initiator port `isid` through Target port [`TPGT`].
fn port(isid: u8) -> Nexus<'static> {
    through(isid, TPGT)
}

/// The I_T nexus of Initiator port `isid` through the Target port `tpgt`.
fn through(isid: u8, tpgt: u16) -> Nexus<'static> {
    Nexus {
        port: InitiatorPort {
            name: "iqn.2026-11.test:initiator",
            isid: [0x40, 0, 0, 0, 0, isid],
        },
        tpgt,
    }
}

fn list(reservation_key: u64, service_action_key: u64) -> RegisterList {
    RegisterList {
        reservation_key,
        service_action_key,
        all_target_ports: false,
    }
}

/// PRGENERATION and the keys, as READ KEYS reports them.
fn keys(registrations: &Registrations, lun: LunNumber) -> (u32, Vec<u64>) {
    let data = registrations.read_keys(lun);
    let generation = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let keys = data[8..]
        .chunks(8)
        .map(|key| u64::from_be_bytes(key.try_into().unwrap()))
        .collect();
    (generation, keys)
}

#[test]
fn an_lu_with_no_registration_reports_none() {
    assert_eq!(keys(&Registrations::default(), LUN), (0, vec![]));
}

/// SPC-3 table 33: register, change the key, and unregister.
#[test]
fn register_holds_changes_and_ends_a_key() {
    let mut registrations = Registrations::default();
    let outcome = registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    assert_eq!(outcome, ProutOutcome::GOOD);
    assert_eq!(keys(&registrations, LUN), (1, vec![5]));
    let outcome = registrations.register(LUN, port(1), list(5, 6), false, PORTS);
    assert_eq!(outcome, ProutOutcome::GOOD);
    assert_eq!(keys(&registrations, LUN), (2, vec![6]));
    let outcome = registrations.register(LUN, port(1), list(6, 0), false, PORTS);
    assert_eq!(outcome, ProutOutcome::GOOD);
    assert_eq!(keys(&registrations, LUN), (3, vec![]));
}

/// SPC-3 table 33: a key that is not the one held conflicts, and changes
/// nothing, PRGENERATION included.
#[test]
fn register_with_the_wrong_key_conflicts() {
    let mut registrations = Registrations::default();
    let outcome = registrations.register(LUN, port(1), list(7, 5), false, PORTS);
    assert_eq!(outcome, ProutOutcome::Conflict);
    registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    let outcome = registrations.register(LUN, port(1), list(4, 6), false, PORTS);
    assert_eq!(outcome, ProutOutcome::Conflict);
    let outcome = registrations.register(LUN, port(1), list(0, 6), false, PORTS);
    assert_eq!(outcome, ProutOutcome::Conflict);
    assert_eq!(keys(&registrations, LUN), (1, vec![5]));
}

/// SPC-3 table 34: RESERVATION KEY is ignored.
#[test]
fn register_and_ignore_replaces_any_key() {
    let mut registrations = Registrations::default();
    registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    let outcome = registrations.register(LUN, port(1), list(9, 6), true, PORTS);
    assert_eq!(outcome, ProutOutcome::GOOD);
    assert_eq!(keys(&registrations, LUN), (2, vec![6]));
    let outcome = registrations.register(LUN, port(1), list(9, 0), true, PORTS);
    assert_eq!(outcome, ProutOutcome::GOOD);
    assert_eq!(keys(&registrations, LUN), (3, vec![]));
}

/// SPC-3 tables 33 and 34: zero from a port that holds none does nothing,
/// and returns GOOD, which PRGENERATION counts (SPC-3 6.11.2).
#[test]
fn unregistering_with_no_key_does_nothing() {
    let mut registrations = Registrations::default();
    for ignore_existing in [false, true] {
        let outcome = registrations.register(LUN, port(1), list(0, 0), ignore_existing, PORTS);
        assert_eq!(outcome, ProutOutcome::GOOD);
    }
    assert_eq!(keys(&registrations, LUN), (2, vec![]));
}

/// SPC-3 5.6.6: each Initiator port holds its own key, a shared key is
/// listed once per port, and one port's change leaves the others alone.
#[test]
fn each_initiator_port_holds_its_own_key() {
    let mut registrations = Registrations::default();
    registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    registrations.register(LUN, port(2), list(0, 5), false, PORTS);
    let other_name = Nexus {
        port: InitiatorPort {
            name: "iqn.2026-11.test:other",
            ..port(1).port
        },
        tpgt: TPGT,
    };
    registrations.register(LUN, other_name, list(0, 8), false, PORTS);
    assert_eq!(keys(&registrations, LUN), (3, vec![5, 5, 8]));
    registrations.register(LUN, port(1), list(5, 0), false, PORTS);
    assert_eq!(keys(&registrations, LUN), (4, vec![5, 8]));
}

#[test]
fn each_lun_holds_its_own_registrations() {
    let mut registrations = Registrations::default();
    registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    let other = LunNumber::new(2);
    assert_eq!(keys(&registrations, other), (0, vec![]));
    registrations.register(other, port(1), list(0, 6), false, PORTS);
    assert_eq!(keys(&registrations, LUN), (1, vec![5]));
    assert_eq!(keys(&registrations, other), (1, vec![6]));
}

/// SPC-3 5.6.6: a new port past the cap is refused, and a port that holds a
/// key still changes it or ends it.
#[test]
fn registrations_past_the_cap_are_refused() {
    let mut registrations = Registrations::default();
    for isid in 0..MAX_REGISTRATIONS_PER_LUN {
        let outcome = registrations.register(LUN, port(isid as u8), list(0, 5), false, PORTS);
        assert_eq!(outcome, ProutOutcome::GOOD);
    }
    let extra = Nexus {
        port: InitiatorPort {
            name: "iqn.2026-11.test:extra",
            ..port(0).port
        },
        tpgt: TPGT,
    };
    assert_eq!(
        registrations.register(LUN, extra, list(0, 5), false, PORTS),
        ProutOutcome::Refused(SenseData::insufficient_registration_resources())
    );
    let outcome = registrations.register(LUN, port(0), list(5, 6), false, PORTS);
    assert_eq!(outcome, ProutOutcome::GOOD);
    registrations.register(LUN, port(0), list(6, 0), false, PORTS);
    let outcome = registrations.register(LUN, extra, list(0, 5), false, PORTS);
    assert_eq!(outcome, ProutOutcome::GOOD);
    let (generation, held) = keys(&registrations, LUN);
    assert_eq!(generation, MAX_REGISTRATIONS_PER_LUN as u32 + 3);
    assert_eq!(held.len(), MAX_REGISTRATIONS_PER_LUN);
}

#[test]
fn forgetting_a_lun_drops_its_registrations_and_generation() {
    let mut registrations = Registrations::default();
    registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    let other = LunNumber::new(2);
    registrations.register(other, port(1), list(0, 6), false, PORTS);
    registrations.forget_lun(LUN);
    assert_eq!(keys(&registrations, LUN), (0, vec![]));
    assert_eq!(keys(&registrations, other), (1, vec![6]));
}

#[test]
fn clearing_drops_every_registration_and_generation() {
    let mut registrations = Registrations::default();
    registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    registrations.register(LunNumber::new(2), port(1), list(0, 6), false, PORTS);
    registrations.clear();
    assert_eq!(keys(&registrations, LUN), (0, vec![]));
    assert_eq!(keys(&registrations, LunNumber::new(2)), (0, vec![]));
}

/// SPC-3 table 104: no reservation is held, and PRGENERATION is the LU's.
#[test]
fn read_reservation_reports_the_generation_and_no_reservation_held() {
    let mut registrations = Registrations::default();
    assert_eq!(registrations.read_reservation(LUN), [0; 8]);
    registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    registrations.register(LUN, port(2), list(0, 6), false, PORTS);
    assert_eq!(
        registrations.read_reservation(LUN),
        [0, 0, 0, 2, 0, 0, 0, 0]
    );
}

/// SPC-3 table 111: one descriptor per Initiator port, in the order the
/// Registrations were made, on relative port 1.
#[test]
fn read_full_status_lists_each_initiator_port() {
    let mut registrations = Registrations::default();
    assert_eq!(registrations.read_full_status(LUN), [0; 8]);
    registrations.register(LUN, port(2), list(0, 6), false, PORTS);
    registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    let expected = read_full_status_data(
        2,
        [(port(2), 6), (port(1), 5)].map(|(nexus, key)| FullStatus {
            key,
            relative_target_port: TPGT,
            initiator_name: nexus.port.name,
            isid: nexus.port.isid,
            holds: None,
        }),
    );
    assert_eq!(registrations.read_full_status(LUN), expected);
    assert_eq!(
        registrations.read_full_status(LunNumber::new(2)),
        [0; 8],
        "another LUN"
    );
}

use ReservationType::*;

fn name(nexus: Nexus<'_>) -> NexusName {
    nexus.to_name()
}

/// Ports 1 and 2 registered with keys 5 and 6.
fn two_registered() -> Registrations {
    let mut registrations = Registrations::default();
    registrations.register(LUN, port(1), list(0, 5), false, PORTS);
    registrations.register(LUN, port(2), list(0, 6), false, PORTS);
    registrations
}

/// The key and the type READ RESERVATION reports, if any.
fn held(registrations: &Registrations) -> Option<(u64, u8)> {
    let data = registrations.read_reservation(LUN);
    (data.len() > 8).then(|| {
        (
            u64::from_be_bytes(data[8..16].try_into().unwrap()),
            data[21],
        )
    })
}

/// SPC-3 5.6.8: a registered port reserves with its key, and PRGENERATION
/// does not count it (SPC-3 6.11.2).
#[test]
fn a_registered_port_reserves_with_its_key() {
    let mut registrations = two_registered();
    assert_eq!(
        registrations.reserve(LUN, port(1), 5, ExclusiveAccess),
        ProutOutcome::GOOD
    );
    assert!(registrations.is_reserved(LUN));
    assert_eq!(held(&registrations), Some((5, 0x03)));
    assert_eq!(keys(&registrations, LUN).0, 2);
}

/// SPC-3 5.6.8 and table 32: an unregistered port, a wrong key, another
/// port, and the holder with another type all conflict, and change nothing.
#[test]
fn reserve_conflicts_unless_the_holder_asks_for_its_type() {
    let mut registrations = two_registered();
    let unregistered = port(3);
    assert_eq!(
        registrations.reserve(LUN, unregistered, 0, WriteExclusive),
        ProutOutcome::Conflict
    );
    assert_eq!(
        registrations.reserve(LUN, port(1), 6, WriteExclusive),
        ProutOutcome::Conflict
    );
    assert_eq!(held(&registrations), None);
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    assert_eq!(
        registrations.reserve(LUN, port(2), 6, WriteExclusive),
        ProutOutcome::Conflict
    );
    assert_eq!(
        registrations.reserve(LUN, port(1), 5, ExclusiveAccess),
        ProutOutcome::Conflict
    );
    assert_eq!(
        registrations.reserve(LUN, port(1), 5, WriteExclusive),
        ProutOutcome::GOOD
    );
    assert_eq!(held(&registrations), Some((5, 0x01)));
    assert_eq!(
        Registrations::default().reserve(LUN, port(1), 5, WriteExclusive),
        ProutOutcome::Conflict,
        "no Registration on the LU at all"
    );
}

/// SPC-3 5.6.9: every registrant holds an All Registrants reservation, and
/// READ RESERVATION reports key zero.
#[test]
fn every_registrant_holds_an_all_registrants_reservation() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, ExclusiveAccessAllRegistrants);
    assert_eq!(held(&registrations), Some((0, 0x08)));
    assert_eq!(
        registrations.reserve(LUN, port(2), 6, ExclusiveAccessAllRegistrants),
        ProutOutcome::GOOD
    );
    assert_eq!(registrations.restriction(LUN, port(2)), None);
    assert_eq!(
        registrations.restriction(LUN, port(3)),
        Some(Restriction {
            excluded: Some(Excluded::ReadsAndWrites),
            registered: false,
        })
    );
}

/// SPC-3 5.6.10.2: RELEASE from the holder ends it. A Write Exclusive or
/// Exclusive Access release tells nobody.
#[test]
fn the_holder_releases_and_tells_nobody_of_a_plain_type() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    assert_eq!(
        registrations.release(LUN, port(1), 5, WriteExclusive),
        ProutOutcome::GOOD
    );
    assert!(!registrations.is_reserved(LUN));
    assert_eq!(held(&registrations), None);
    assert_eq!(keys(&registrations, LUN), (2, vec![5, 6]), "keys stay");
}

/// SPC-3 5.6.10.2 c: a Registrants Only or All Registrants release tells
/// every other registered port.
#[test]
fn a_registrants_release_tells_the_other_registrants() {
    for kind in [
        WriteExclusiveRegistrantsOnly,
        ExclusiveAccessRegistrantsOnly,
        WriteExclusiveAllRegistrants,
        ExclusiveAccessAllRegistrants,
    ] {
        let mut registrations = two_registered();
        registrations.register(LUN, port(3), list(0, 7), false, PORTS);
        registrations.reserve(LUN, port(1), 5, kind);
        assert_eq!(
            registrations.release(LUN, port(1), 5, kind),
            ProutOutcome::Good {
                released: vec![name(port(2)), name(port(3))],
            },
            "{kind:?}"
        );
    }
}

/// SPC-3 5.6.10.2: a registrant that does not hold it, or a RELEASE with
/// nothing held, returns GOOD and changes nothing. The holder naming
/// another type is INVALID RELEASE OF PERSISTENT RESERVATION. A wrong key or
/// an unregistered port conflicts.
#[test]
fn release_rules_for_non_holders_and_wrong_types() {
    let mut registrations = two_registered();
    assert_eq!(
        registrations.release(LUN, port(1), 5, WriteExclusive),
        ProutOutcome::GOOD
    );
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    assert_eq!(
        registrations.release(LUN, port(2), 6, WriteExclusive),
        ProutOutcome::GOOD
    );
    assert_eq!(
        registrations.release(LUN, port(1), 5, ExclusiveAccess),
        ProutOutcome::Refused(SenseData::invalid_release_of_persistent_reservation())
    );
    assert_eq!(
        registrations.release(LUN, port(1), 6, WriteExclusive),
        ProutOutcome::Conflict
    );
    assert_eq!(
        registrations.release(LUN, port(3), 0, WriteExclusive),
        ProutOutcome::Conflict
    );
    assert_eq!(held(&registrations), Some((5, 0x01)));
}

/// SPC-3 5.6.10.3: a holder that unregisters releases a Write Exclusive or
/// Exclusive Access reservation and tells nobody.
#[test]
fn the_holder_unregistering_releases_a_plain_type() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, ExclusiveAccess);
    assert_eq!(
        registrations.register(LUN, port(1), list(5, 0), false, PORTS),
        ProutOutcome::GOOD
    );
    assert!(!registrations.is_reserved(LUN));
}

/// SPC-3 5.6.10.3: a holder that unregisters releases a Registrants Only
/// reservation and tells every port still registered.
#[test]
fn the_holder_unregistering_tells_the_registrants_of_registrants_only() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusiveRegistrantsOnly);
    assert_eq!(
        registrations.register(LUN, port(1), list(5, 0), false, PORTS),
        ProutOutcome::Good {
            released: vec![name(port(2))],
        }
    );
    assert!(!registrations.is_reserved(LUN));
}

/// SPC-3 5.6.9: an All Registrants reservation lasts until the last
/// registrant goes, and the release tells nobody (SPC-3 5.6.10.1.3).
#[test]
fn an_all_registrants_reservation_ends_with_its_last_registrant() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusiveAllRegistrants);
    registrations.register(LUN, port(1), list(5, 0), false, PORTS);
    assert!(registrations.is_reserved(LUN));
    assert_eq!(held(&registrations), Some((0, 0x07)));
    assert_eq!(
        registrations.register(LUN, port(2), list(6, 0), false, PORTS),
        ProutOutcome::GOOD
    );
    assert!(!registrations.is_reserved(LUN));
}

/// A holder that changes its key keeps the reservation under the new key.
#[test]
fn a_holder_that_changes_its_key_keeps_the_reservation() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    registrations.register(LUN, port(1), list(5, 9), false, PORTS);
    assert_eq!(held(&registrations), Some((9, 0x01)));
    assert_eq!(registrations.restriction(LUN, port(1)), None);
}

/// SPC-3 table 31: the holder runs everything, a registrant under a
/// Registrants Only type runs everything but RESERVE, and the rest are
/// kept from what the type excludes.
#[test]
fn restrictions_follow_the_type_and_the_registration() {
    let mut registrations = two_registered();
    assert_eq!(
        registrations.restriction(LUN, port(2)),
        None,
        "no reservation"
    );
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    assert_eq!(registrations.restriction(LUN, port(1)), None);
    assert_eq!(
        registrations.restriction(LUN, port(2)),
        Some(Restriction {
            excluded: Some(Excluded::Writes),
            registered: true,
        })
    );
    registrations.release(LUN, port(1), 5, WriteExclusive);
    registrations.reserve(LUN, port(1), 5, ExclusiveAccessRegistrantsOnly);
    assert_eq!(
        registrations.restriction(LUN, port(2)),
        Some(Restriction {
            excluded: None,
            registered: true,
        })
    );
    assert_eq!(
        registrations.restriction(LUN, port(3)),
        Some(Restriction {
            excluded: Some(Excluded::ReadsAndWrites),
            registered: false,
        })
    );
    assert_eq!(
        registrations.restriction(LunNumber::new(2), port(3)),
        None,
        "another LUN"
    );
}

/// SPC-3 table 111: the holder has R_HOLDER and the type, and every
/// registrant of an All Registrants type does.
#[test]
fn read_full_status_marks_the_holders() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(2), 6, ExclusiveAccess);
    let descriptors = |registrations: &Registrations| {
        let data = registrations.read_full_status(LUN);
        let mut flags = Vec::new();
        let mut at = 8;
        while at < data.len() {
            flags.push((data[at + 12], data[at + 13]));
            let len = u32::from_be_bytes(data[at + 20..at + 24].try_into().unwrap());
            at += 24 + len as usize;
        }
        flags
    };
    assert_eq!(descriptors(&registrations), [(0, 0), (1, 0x03)]);
    registrations.release(LUN, port(2), 6, ExclusiveAccess);
    registrations.reserve(LUN, port(2), 6, WriteExclusiveAllRegistrants);
    assert_eq!(descriptors(&registrations), [(1, 0x07), (1, 0x07)]);
}

/// A power-on and `lun destroy` end the reservation with the Registrations.
#[test]
fn clearing_and_forgetting_end_the_reservation() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    registrations.clear();
    assert!(!registrations.is_reserved(LUN));
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    registrations.forget_lun(LUN);
    assert!(!registrations.is_reserved(LUN));
}

/// SPC-3 5.6.10.6: CLEAR from any registrant, the holder or not, drops
/// every Registration and the reservation, tells every other registered
/// port, and counts once in PRGENERATION.
#[test]
fn clear_ends_every_registration_and_the_reservation() {
    let mut registrations = two_registered();
    registrations.register(LUN, port(3), list(0, 7), false, PORTS);
    registrations.reserve(LUN, port(1), 5, ExclusiveAccess);
    assert_eq!(
        registrations.clear_lun(LUN, port(2), 6),
        ProutOutcome::Cleared {
            preempted: vec![name(port(1)), name(port(3))],
        }
    );
    assert!(!registrations.is_reserved(LUN));
    assert_eq!(held(&registrations), None);
    assert_eq!(keys(&registrations, LUN), (4, Vec::new()));
    assert_eq!(registrations.restriction(LUN, port(4)), None);
}

/// SPC-3 5.6.10.6 and table 32: CLEAR needs a registered port with its
/// key, and with no reservation it still drops the Registrations.
#[test]
fn clear_needs_the_key_of_a_registered_port() {
    let mut registrations = Registrations::default();
    assert_eq!(
        registrations.clear_lun(LUN, port(1), 0),
        ProutOutcome::Conflict
    );
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    for (port, key) in [(port(3), 0), (port(3), 5), (port(1), 6), (port(2), 0)] {
        assert_eq!(
            registrations.clear_lun(LUN, port, key),
            ProutOutcome::Conflict
        );
    }
    assert_eq!(held(&registrations), Some((5, 0x01)));
    assert_eq!(keys(&registrations, LUN), (2, vec![5, 6]));
    registrations.release(LUN, port(1), 5, WriteExclusive);
    assert_eq!(
        registrations.clear_lun(LUN, port(1), 5),
        ProutOutcome::Cleared {
            preempted: vec![name(port(2))],
        }
    );
    assert_eq!(keys(&registrations, LUN), (3, Vec::new()));
}

fn preempt_list(reservation_key: u64, service_action_key: u64) -> PreemptList {
    PreemptList {
        reservation_key,
        service_action_key,
    }
}

fn preempted(ports: &[Nexus<'_>], released: &[Nexus<'_>]) -> ProutOutcome {
    ProutOutcome::Preempted {
        preempted: ports.iter().copied().map(name).collect(),
        released: released.iter().copied().map(name).collect(),
    }
}

/// SPC-3 5.6.10.4.4: with no reservation, PREEMPT ends the Registration
/// its key names, ignores TYPE, tells that port, and counts once.
#[test]
fn preempt_with_no_reservation_ends_the_registration_of_a_key() {
    let mut registrations = two_registered();
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 5), Some(ExclusiveAccess)),
        preempted(&[port(1)], &[])
    );
    assert_eq!(keys(&registrations, LUN), (3, vec![6]));
    assert!(!registrations.is_reserved(LUN));
    let mut registrations = two_registered();
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 5), None),
        preempted(&[port(1)], &[]),
        "a TYPE that names no reservation"
    );
}

/// SPC-3 5.6.10.4.4: every Registration with the key ends, and the port's
/// own does too when it names its key, though that port hears nothing.
#[test]
fn preempt_ends_every_registration_with_the_key() {
    let mut registrations = two_registered();
    registrations.register(LUN, port(3), list(0, 5), false, PORTS);
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 5), Some(WriteExclusive)),
        preempted(&[port(1), port(3)], &[])
    );
    assert_eq!(keys(&registrations, LUN), (4, vec![6]));
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 6), Some(WriteExclusive)),
        preempted(&[], &[])
    );
    assert_eq!(keys(&registrations, LUN), (5, vec![]));
}

/// SPC-3 5.6.10.4.4 and table 32: a port that is not registered, a wrong
/// RESERVATION KEY and a SERVICE ACTION RESERVATION KEY no port holds all
/// conflict and change nothing.
#[test]
fn preempt_conflicts_without_a_registration_or_a_known_key() {
    let mut registrations = Registrations::default();
    assert_eq!(
        registrations.preempt(LUN, port(1), preempt_list(0, 5), Some(WriteExclusive)),
        ProutOutcome::Conflict
    );
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    for (port, list) in [
        (port(3), preempt_list(0, 5)),
        (port(3), preempt_list(5, 6)),
        (port(2), preempt_list(5, 5)),
        (port(2), preempt_list(6, 7)),
    ] {
        assert_eq!(
            registrations.preempt(LUN, port, list, Some(ExclusiveAccess)),
            ProutOutcome::Conflict,
            "{list:?}"
        );
    }
    assert_eq!(keys(&registrations, LUN), (2, vec![5, 6]));
    assert_eq!(held(&registrations), Some((5, 0x01)));
}

/// SPC-3 table 38 and figure 3: a SERVICE ACTION RESERVATION KEY of zero
/// is INVALID FIELD IN PARAMETER LIST with no reservation or one that is
/// not All Registrants.
#[test]
fn preempt_of_key_zero_needs_an_all_registrants_reservation() {
    let mut registrations = two_registered();
    let refused = ProutOutcome::Refused(SenseData::invalid_field_in_parameter_list());
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 0), Some(WriteExclusive)),
        refused
    );
    for kind in [WriteExclusive, ExclusiveAccessRegistrantsOnly] {
        registrations.reserve(LUN, port(1), 5, kind);
        assert_eq!(
            registrations.preempt(LUN, port(2), preempt_list(6, 0), Some(WriteExclusive)),
            refused,
            "{kind:?}"
        );
        registrations.release(LUN, port(1), 5, kind);
    }
    assert_eq!(keys(&registrations, LUN), (2, vec![5, 6]));
}

/// SPC-3 5.6.10.4.3: the holder's key preempts the reservation. The holder
/// loses its Registration and the reservation, and the port that
/// preempted holds one of the new type.
#[test]
fn preempting_the_holder_takes_the_reservation() {
    let mut registrations = two_registered();
    registrations.register(LUN, port(3), list(0, 7), false, PORTS);
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 5), Some(ExclusiveAccess)),
        preempted(&[port(1)], &[])
    );
    assert_eq!(held(&registrations), Some((6, 0x03)));
    assert_eq!(keys(&registrations, LUN), (4, vec![6, 7]));
    assert_eq!(registrations.restriction(LUN, port(2)), None);
    assert_eq!(
        registrations.restriction(LUN, port(3)),
        Some(Restriction {
            excluded: Some(Excluded::ReadsAndWrites),
            registered: true,
        })
    );
}

/// SPC-3 5.6.10.4.3: a holder that names its own key changes the type and
/// keeps its Registration. Another port with that key loses its own.
#[test]
fn the_holder_preempting_itself_keeps_its_registration() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    assert_eq!(
        registrations.preempt(LUN, port(1), preempt_list(5, 5), Some(ExclusiveAccess)),
        preempted(&[], &[])
    );
    assert_eq!(held(&registrations), Some((5, 0x03)));
    assert_eq!(keys(&registrations, LUN), (3, vec![5, 6]));
    registrations.register(LUN, port(3), list(0, 5), false, PORTS);
    assert_eq!(
        registrations.preempt(LUN, port(1), preempt_list(5, 5), Some(ExclusiveAccess)),
        preempted(&[port(3)], &[])
    );
    assert_eq!(keys(&registrations, LUN), (5, vec![5, 6]));
}

/// SPC-3 5.6.10.4.3: a TYPE that names none of the six is refused only
/// once the PREEMPT would take the reservation, and changes nothing.
#[test]
fn preempting_the_holder_needs_a_type() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 5), None),
        ProutOutcome::Refused(SenseData::invalid_field_in_cdb())
    );
    assert_eq!(held(&registrations), Some((5, 0x01)));
    assert_eq!(keys(&registrations, LUN), (2, vec![5, 6]));
}

/// SPC-3 table 38: under an All Registrants type, zero preempts the
/// reservation and ends every other Registration.
#[test]
fn preempting_all_registrants_with_zero_ends_every_other_registration() {
    let mut registrations = two_registered();
    registrations.register(LUN, port(3), list(0, 7), false, PORTS);
    registrations.reserve(LUN, port(1), 5, WriteExclusiveAllRegistrants);
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 0), Some(WriteExclusive)),
        preempted(&[port(1), port(3)], &[])
    );
    assert_eq!(held(&registrations), Some((6, 0x01)));
    assert_eq!(keys(&registrations, LUN), (4, vec![6]));
}

/// SPC-3 table 38 and 5.6.10.1.3: under an All Registrants type another
/// key ends only its Registrations, and the reservation ends with its last
/// registrant.
#[test]
fn preempting_a_key_of_all_registrants_leaves_the_reservation() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, ExclusiveAccessAllRegistrants);
    assert_eq!(
        registrations.preempt(LUN, port(1), preempt_list(5, 6), Some(WriteExclusive)),
        preempted(&[port(2)], &[])
    );
    assert_eq!(held(&registrations), Some((0, 0x08)));
    assert_eq!(
        registrations.preempt(LUN, port(1), preempt_list(5, 5), Some(WriteExclusive)),
        preempted(&[], &[])
    );
    assert!(!registrations.is_reserved(LUN));
    assert_eq!(keys(&registrations, LUN), (4, vec![]));
}

/// SPC-3 5.6.10.4.4: a key that is not the holder's leaves the
/// reservation alone.
#[test]
fn preempting_a_registrant_leaves_the_holder() {
    let mut registrations = two_registered();
    registrations.register(LUN, port(3), list(0, 7), false, PORTS);
    registrations.reserve(LUN, port(1), 5, ExclusiveAccess);
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 7), Some(WriteExclusive)),
        preempted(&[port(3)], &[])
    );
    assert_eq!(held(&registrations), Some((5, 0x03)));
    assert_eq!(keys(&registrations, LUN), (4, vec![5, 6]));
}

/// SPC-3 5.6.10.1.2: preempting a Registrants Only holder with another
/// type tells every other port still registered of the release, and the
/// same type tells nobody.
#[test]
fn preempting_registrants_only_with_another_type_tells_the_registrants() {
    let three = || {
        let mut registrations = two_registered();
        registrations.register(LUN, port(3), list(0, 7), false, PORTS);
        registrations.reserve(LUN, port(1), 5, WriteExclusiveRegistrantsOnly);
        registrations
    };
    let mut registrations = three();
    assert_eq!(
        registrations.preempt(
            LUN,
            port(2),
            preempt_list(6, 5),
            Some(WriteExclusiveRegistrantsOnly)
        ),
        preempted(&[port(1)], &[])
    );
    assert_eq!(held(&registrations), Some((6, 0x05)));
    let mut registrations = three();
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 5), Some(ExclusiveAccess)),
        preempted(&[port(1)], &[port(3)])
    );
    let mut registrations = two_registered();
    registrations.register(LUN, port(3), list(0, 7), false, PORTS);
    registrations.reserve(LUN, port(1), 5, WriteExclusive);
    assert_eq!(
        registrations.preempt(LUN, port(2), preempt_list(6, 5), Some(ExclusiveAccess)),
        preempted(&[port(1)], &[]),
        "a plain type tells nobody"
    );
}

fn names(ports: &[Nexus<'_>]) -> Vec<NexusName> {
    ports.iter().copied().map(name).collect()
}

/// SPC-3 5.6.10.5: PREEMPT AND ABORT aborts the tasks of every port
/// registered with the key, the holder or not, the issuer included when it
/// holds the key.
#[test]
fn the_ports_keyed_are_every_port_with_the_key() {
    let mut registrations = two_registered();
    registrations.register(LUN, port(3), list(0, 6), false, PORTS);
    registrations.reserve(LUN, port(2), 6, WriteExclusive);
    assert_eq!(
        registrations.nexuses_keyed(LUN, 6),
        names(&[port(2), port(3)])
    );
    assert_eq!(registrations.nexuses_keyed(LUN, 5), names(&[port(1)]));
    assert_eq!(registrations.nexuses_keyed(LUN, 9), Vec::new());
    assert_eq!(
        registrations.nexuses_keyed(LunNumber::new(2), 5),
        Vec::new(),
        "a LUN with no Registration"
    );
}

/// SPC-3 5.6.10.5: zero under an All Registrants reservation aborts the
/// tasks of every registered port.
#[test]
fn the_ports_keyed_by_zero_are_every_registered_port() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, ExclusiveAccessAllRegistrants);
    assert_eq!(
        registrations.nexuses_keyed(LUN, 0),
        names(&[port(1), port(2)])
    );
}

/// What `lun show` reports: PRGENERATION, the type, and each Registration in
/// the order it was made, with the one that reserved as the holder.
#[test]
fn status_reports_each_registration_and_the_holder() {
    assert_eq!(
        Registrations::default().status(LUN),
        PersistentReservationStatus::default()
    );
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(2), 6, WriteExclusive);
    let registration = |isid, key, holder| RegistrationStatus {
        port: name(port(isid)).port,
        tpgt: TPGT,
        key,
        holder,
    };
    assert_eq!(
        registrations.status(LUN),
        PersistentReservationStatus {
            generation: 2,
            reservation: Some(WriteExclusive),
            registrations: vec![registration(1, 5, false), registration(2, 6, true)],
        }
    );
    assert_eq!(
        registrations.status(LunNumber::new(2)),
        PersistentReservationStatus::default(),
        "another LUN"
    );
}

/// Under an All Registrants type every registrant is a holder.
#[test]
fn status_names_every_registrant_a_holder_of_all_registrants() {
    let mut registrations = two_registered();
    registrations.reserve(LUN, port(1), 5, ExclusiveAccessAllRegistrants);
    let status = registrations.status(LUN);
    assert_eq!(status.reservation, Some(ExclusiveAccessAllRegistrants));
    assert!(status.registrations.iter().all(|held| held.holder));
}

/// A port is named as its TransportID names it.
#[test]
fn a_port_name_shows_its_isid_in_lowercase_hexadecimal() {
    let shown = PortName {
        name: "iqn.2026-11.test:initiator".to_owned(),
        isid: [0x80, 0xAB, 0, 0x0C, 0, 0x01],
    };
    assert_eq!(
        shown.to_string(),
        "iqn.2026-11.test:initiator,i,0x80ab000c0001"
    );
}

/// Two Target ports, with TPGTs 1 and 2.
const TWO_PORTS: &[u16] = &[TPGT, 2];

fn all_ports(reservation_key: u64, service_action_key: u64) -> RegisterList {
    RegisterList {
        all_target_ports: true,
        ..list(reservation_key, service_action_key)
    }
}

/// The (relative target port, key) of each READ FULL STATUS descriptor.
fn full_status(registrations: &Registrations) -> Vec<(u16, u64)> {
    let data = registrations.read_full_status(LUN);
    let mut found = Vec::new();
    let mut offset = 8;
    while offset + 24 <= data.len() {
        let key = u64::from_be_bytes(data[offset..offset + 8].try_into().unwrap());
        let port = u16::from_be_bytes([data[offset + 18], data[offset + 19]]);
        let transport_len =
            u32::from_be_bytes(data[offset + 20..offset + 24].try_into().unwrap()) as usize;
        found.push((port, key));
        offset += 24 + transport_len;
    }
    found
}

/// SPC-3 5.6.4: one Initiator port through two Target ports is two I_T
/// nexuses, each with its own key, and one's change leaves the other alone.
#[test]
fn each_target_port_of_an_initiator_port_holds_its_own_key() {
    let mut registrations = Registrations::default();
    registrations.register(LUN, through(1, 1), list(0, 5), false, TWO_PORTS);
    registrations.register(LUN, through(1, 2), list(0, 6), false, TWO_PORTS);
    assert_eq!(full_status(&registrations), [(1, 5), (2, 6)]);
    assert_eq!(
        registrations.register(LUN, through(1, 2), list(5, 7), false, TWO_PORTS),
        ProutOutcome::Conflict,
        "the key of the other nexus"
    );
    registrations.register(LUN, through(1, 1), list(5, 0), false, TWO_PORTS);
    assert_eq!(full_status(&registrations), [(2, 6)]);
}

/// SPC-3 6.12.3: ALL_TG_PT registers through every Target port, as if the
/// request came through each, and counts once in PRGENERATION. Without it,
/// only the port the command came through is registered.
#[test]
fn all_target_ports_registers_through_every_target_port() {
    let mut registrations = Registrations::default();
    assert_eq!(
        registrations.register(LUN, through(1, 2), all_ports(0, 5), false, TWO_PORTS),
        ProutOutcome::GOOD
    );
    assert_eq!(full_status(&registrations), [(2, 5), (1, 5)]);
    assert_eq!(keys(&registrations, LUN), (1, vec![5, 5]));
    registrations.register(LUN, through(3, 1), list(0, 9), false, TWO_PORTS);
    assert_eq!(full_status(&registrations), [(2, 5), (1, 5), (1, 9)]);
}

/// Through a port where the same request would conflict, ALL_TG_PT changes
/// nothing, and the status is that of the port it came through. REGISTER
/// AND IGNORE EXISTING KEY conflicts nowhere.
#[test]
fn all_target_ports_leaves_a_port_where_it_would_conflict() {
    let mut registrations = Registrations::default();
    registrations.register(LUN, through(1, 2), list(0, 6), false, TWO_PORTS);
    assert_eq!(
        registrations.register(LUN, through(1, 1), all_ports(0, 5), false, TWO_PORTS),
        ProutOutcome::GOOD
    );
    assert_eq!(full_status(&registrations), [(2, 6), (1, 5)]);
    registrations.register(LUN, through(1, 1), all_ports(0, 7), true, TWO_PORTS);
    assert_eq!(full_status(&registrations), [(2, 7), (1, 7)]);
    registrations.register(LUN, through(1, 2), all_ports(7, 0), false, TWO_PORTS);
    assert_eq!(full_status(&registrations), []);
}

/// A reservation is held by an I_T nexus: the same Initiator port through
/// another Target port is restricted like any other registrant.
#[test]
fn a_reservation_belongs_to_the_nexus_that_reserved() {
    let mut registrations = Registrations::default();
    registrations.register(LUN, through(1, 1), all_ports(0, 5), false, TWO_PORTS);
    registrations.reserve(LUN, through(1, 1), 5, ExclusiveAccess);
    assert_eq!(registrations.restriction(LUN, through(1, 1)), None);
    assert_eq!(
        registrations.restriction(LUN, through(1, 2)),
        Some(Restriction {
            excluded: Some(Excluded::ReadsAndWrites),
            registered: true,
        })
    );
}
