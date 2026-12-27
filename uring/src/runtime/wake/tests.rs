use std::time::Duration;

use crate::runtime::tests::{await_within, test_ring};
use crate::test_thread::join_within;

#[test]
fn eventfd_wakes_a_parked_ring() {
    let ring = test_ring();
    let wake = ring.wake();
    let signaled = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        wake.signal().expect("signal");
    });
    ring.block_on(async {
        let woken = await_within(
            &ring,
            Duration::from_secs(2),
            "wake",
            ring.wait_wake().expect("arm"),
        )
        .await;
        assert!(woken.value.is_ok());
        ring.give_back(woken.buffer);
    });
    join_within(signaled, Duration::from_secs(2), "signal thread").expect("signal thread");
}

#[test]
fn a_wake_still_signals_after_its_ring_is_dropped() {
    let ring = test_ring();
    let wake = ring.wake();
    drop(ring);
    wake.signal().expect("signal");
}
