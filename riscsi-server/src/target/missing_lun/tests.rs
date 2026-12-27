use super::*;

fn lun(number: u8) -> [u8; 8] {
    [0, number, 0, 0, 0, 0, 0, 0]
}

#[test]
fn a_missing_lun_warns_once_per_session() {
    let mut warnings = MissingLunWarnings::new(2);
    assert_eq!(warnings.note(0, lun(1)), MissingLunNote::First);
    assert_eq!(warnings.note(0, lun(1)), MissingLunNote::Repeated);
    assert_eq!(warnings.note(0, lun(2)), MissingLunNote::First);
}

#[test]
fn sessions_warn_apart() {
    let mut warnings = MissingLunWarnings::new(2);
    assert_eq!(warnings.note(0, lun(1)), MissingLunNote::First);
    assert_eq!(warnings.note(1, lun(1)), MissingLunNote::First);
}

#[test]
fn a_new_session_in_the_slot_warns_again() {
    let mut warnings = MissingLunWarnings::new(1);
    assert_eq!(warnings.note(0, lun(1)), MissingLunNote::First);
    warnings.open_session(0);
    assert_eq!(warnings.note(0, lun(1)), MissingLunNote::First);
}

#[test]
fn warnings_stop_past_the_limit() {
    let mut warnings = MissingLunWarnings::new(1);
    let luns: Vec<[u8; 8]> = (0..=MAX_MISSING_LUN_WARNINGS + 1)
        .map(|number| u64::try_from(number).expect("small").to_be_bytes())
        .collect();
    for &field in &luns[..MAX_MISSING_LUN_WARNINGS] {
        assert_eq!(warnings.note(0, field), MissingLunNote::First);
    }
    assert_eq!(
        warnings.note(0, luns[MAX_MISSING_LUN_WARNINGS]),
        MissingLunNote::Last
    );
    assert_eq!(
        warnings.note(0, luns[MAX_MISSING_LUN_WARNINGS + 1]),
        MissingLunNote::Beyond
    );
    assert_eq!(warnings.note(0, luns[0]), MissingLunNote::Repeated);
}

#[test]
fn a_slot_out_of_range_never_warns() {
    let mut warnings = MissingLunWarnings::new(1);
    assert_eq!(warnings.note(1, lun(1)), MissingLunNote::Beyond);
}
