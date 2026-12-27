use super::*;

const LUN_1: LunNumber = LunNumber::new(1);
const LUN_2: LunNumber = LunNumber::new(2);

/// Count one failed fsync on `device`, as any Target's flush would.
fn fail_one(device: &Arc<Writeback>) {
    let mut hold = device.hold_gate();
    hold.fail();
}

#[test]
fn a_new_binding_owes_nothing_for_an_earlier_failure() {
    let device = Arc::new(Writeback::default());
    fail_one(&device);
    let mut reports = WritebackReports::new(Arc::clone(&device));
    assert!(!reports.may_owe());
    reports.catch_up([(1, LUN_1)]);
    assert!(!reports.take(1, LUN_1));
    assert!(!reports.binding_owes());
}

#[test]
fn a_failure_is_owed_once_by_every_itl_and_the_binding() {
    let device = Arc::new(Writeback::default());
    let mut reports = WritebackReports::new(Arc::clone(&device));
    fail_one(&device);
    assert!(reports.may_owe());
    reports.catch_up([(1, LUN_1), (2, LUN_1), (1, LUN_2)]);
    assert!(reports.take(1, LUN_1));
    assert!(!reports.take(1, LUN_1), "told once");
    assert!(reports.take(2, LUN_1));
    assert!(reports.take(1, LUN_2));
    assert!(!reports.may_owe());
    assert!(reports.binding_owes(), "the binding reports on its own");
}

#[test]
fn the_binding_owes_a_failure_it_has_not_caught_up_to() {
    let device = Arc::new(Writeback::default());
    let reports = WritebackReports::new(Arc::clone(&device));
    fail_one(&device);
    assert!(reports.binding_owes());
}

#[test]
fn an_itl_that_begins_after_a_catch_up_owes_nothing() {
    let device = Arc::new(Writeback::default());
    let mut reports = WritebackReports::new(Arc::clone(&device));
    fail_one(&device);
    // A login catches up with the I_T_L Nexuses already there, then adds its own.
    reports.catch_up([(1, LUN_1)]);
    reports.catch_up([(1, LUN_1), (2, LUN_1)]);
    assert!(!reports.take(2, LUN_1));
    assert!(reports.take(1, LUN_1));
}

#[test]
fn two_failures_before_a_flush_are_one_report() {
    let device = Arc::new(Writeback::default());
    let mut reports = WritebackReports::new(Arc::clone(&device));
    fail_one(&device);
    fail_one(&device);
    reports.catch_up([(1, LUN_1)]);
    assert!(reports.take(1, LUN_1));
    reports.catch_up([(1, LUN_1)]);
    assert!(!reports.take(1, LUN_1));
}

#[test]
fn a_later_failure_is_owed_again() {
    let device = Arc::new(Writeback::default());
    let mut reports = WritebackReports::new(Arc::clone(&device));
    fail_one(&device);
    reports.catch_up([(1, LUN_1)]);
    assert!(reports.take(1, LUN_1));
    fail_one(&device);
    reports.catch_up([(1, LUN_1)]);
    assert!(reports.take(1, LUN_1));
}

#[test]
fn an_ended_session_or_a_lun_that_left_owes_nothing() {
    let device = Arc::new(Writeback::default());
    let mut reports = WritebackReports::new(Arc::clone(&device));
    fail_one(&device);
    reports.catch_up([(1, LUN_1), (2, LUN_1), (2, LUN_2)]);
    reports.forget_session(1);
    reports.forget_lun(LUN_2);
    assert!(!reports.take(1, LUN_1));
    assert!(!reports.take(2, LUN_2));
    assert!(reports.take(2, LUN_1));
}
