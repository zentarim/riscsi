use super::CopyReport;

#[test]
fn a_note_reaches_every_clone_of_the_report() {
    let report = CopyReport::default();
    let clone = report.clone();
    assert!(!report.copied());
    clone.note_copied();
    assert!(report.copied());
}
