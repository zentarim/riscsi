use super::{TargetThreadWindow, allocations, begin_thread_step};

#[test]
fn a_thread_step_counts_only_inside_a_window() {
    assert!(begin_thread_step().is_none());

    let _window = TargetThreadWindow::enter();
    let before = allocations();
    let quiet = Vec::<u8>::with_capacity(128);
    assert_eq!(quiet.capacity(), 128);
    assert_eq!(allocations(), before);

    let step = begin_thread_step();
    assert!(step.is_some());
    let counted = Vec::<u8>::with_capacity(128);
    assert_eq!(counted.capacity(), 128);
    assert_eq!(allocations(), before + 1);
}
