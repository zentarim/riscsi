use std::panic::resume_unwind;
use std::time::Duration;

use super::{TrackGuard, allocations, reset};
use crate::test_thread::join_within;

#[test]
fn counts_one_vec_only_while_this_thread_is_tracking() {
    let before = allocations();
    let quiet = Vec::<u8>::with_capacity(128);
    assert_eq!(quiet.capacity(), 128);
    assert_eq!(allocations(), before);

    reset();
    let mine = {
        let _guard = TrackGuard::enter();
        let buffer = Vec::<u8>::with_capacity(128);
        let allocations = allocations();
        assert_eq!(buffer.capacity(), 128);
        allocations
    };
    assert_eq!(mine, 1);

    let other = join_within(
        std::thread::spawn(|| {
            reset();
            let _guard = TrackGuard::enter();
            let buffer = Vec::<u8>::with_capacity(128);
            let allocations = allocations();
            assert_eq!(buffer.capacity(), 128);
            allocations
        }),
        Duration::from_secs(2),
        "other thread",
    )
    .unwrap_or_else(|payload| resume_unwind(payload));
    assert_eq!(other, 1);
    assert_eq!(allocations(), mine);
}
