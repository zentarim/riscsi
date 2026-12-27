use std::thread;
use std::time::Duration;

use super::join_within;

const LIMIT: Duration = Duration::from_secs(2);

#[test]
fn returns_the_value_of_the_thread() {
    let handle = thread::spawn(|| {
        thread::sleep(Duration::from_millis(20));
        7
    });
    assert_eq!(join_within(handle, LIMIT, "worker").expect("no panic"), 7);
}

#[test]
fn hands_back_a_panic_of_the_thread() {
    let handle = thread::spawn(|| -> u8 { panic!("worker failed") });
    let payload = join_within(handle, LIMIT, "worker").expect_err("the thread panicked");
    let message = payload.downcast_ref::<&str>().expect("panic message");
    assert_eq!(*message, "worker failed");
}
