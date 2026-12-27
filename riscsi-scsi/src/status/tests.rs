use super::*;

#[test]
fn task_set_full_is_0x28() {
    assert_eq!(STATUS_TASK_SET_FULL, 0x28);
    assert_ne!(STATUS_GOOD, STATUS_TASK_SET_FULL);
    assert_eq!(STATUS_CHECK_CONDITION, 0x02);
}

#[test]
fn reservation_conflict_is_0x18() {
    assert_eq!(STATUS_RESERVATION_CONFLICT, 0x18);
}
