use super::*;

const LUN_0: LunNumber = LunNumber::new(0);
const LUN_1: LunNumber = LunNumber::new(1);

fn medium() -> SenseData {
    SenseData::medium_error().deferred()
}

#[test]
fn a_new_store_is_empty() {
    let pending = DeferredErrors::default();
    assert!(pending.is_empty());
    assert_eq!(pending.get(1, LUN_0), None);
}

#[test]
fn a_later_failure_replaces_the_one_still_waiting() {
    let mut pending = DeferredErrors::default();
    pending.raise(1, LUN_1, medium());
    let replaced = SenseData::medium_format_corrupted().deferred();
    pending.raise(1, LUN_1, replaced);
    assert_eq!(pending.get(1, LUN_1), Some(replaced));
    pending.clear(1, LUN_1);
    assert!(pending.is_empty(), "one entry per I_T_L");
}

#[test]
fn an_error_belongs_to_one_session_and_one_lun() {
    let mut pending = DeferredErrors::default();
    pending.raise(1, LUN_1, medium());
    assert_eq!(pending.get(1, LUN_1), Some(medium()));
    assert_eq!(pending.get(2, LUN_1), None, "another Session");
    assert_eq!(pending.get(1, LUN_0), None, "another LUN");
}

#[test]
fn clearing_one_i_t_l_leaves_the_others() {
    let mut pending = DeferredErrors::default();
    pending.raise(1, LUN_0, medium());
    pending.raise(1, LUN_1, medium());
    pending.raise(2, LUN_1, medium());
    pending.clear(1, LUN_0);
    assert_eq!(pending.get(1, LUN_0), None);
    assert_eq!(pending.get(1, LUN_1), Some(medium()));
    assert_eq!(pending.get(2, LUN_1), Some(medium()));
}

#[test]
fn a_destroyed_lun_drops_its_errors_on_every_session() {
    let mut pending = DeferredErrors::default();
    pending.raise(1, LUN_1, medium());
    pending.raise(2, LUN_1, medium());
    pending.raise(2, LUN_0, medium());
    pending.forget_lun(LUN_1);
    assert_eq!(pending.get(1, LUN_1), None);
    assert_eq!(pending.get(2, LUN_1), None);
    assert_eq!(pending.get(2, LUN_0), Some(medium()));
}

#[test]
fn an_ended_session_drops_only_its_own_errors() {
    let mut pending = DeferredErrors::default();
    pending.raise(1, LUN_1, medium());
    pending.raise(2, LUN_1, medium());
    pending.forget_session(1);
    assert_eq!(pending.get(1, LUN_1), None);
    assert_eq!(pending.get(2, LUN_1), Some(medium()));
}
