//! Thread helpers for unit tests.

use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How often [`join_within`] checks whether the thread has finished.
const POLL: Duration = Duration::from_millis(1);

/// Joins `handle` once its thread has finished, or panics naming `what` after
/// `limit`.
///
/// A test joins every thread it spawns: a thread still exiting when the test
/// process ends leaves its thread-local storage allocated, which
/// `cargo valgrind` reports as a leak. A timeout leaves the thread running,
/// since the test is failing anyway.
pub(crate) fn join_within<T>(
    handle: JoinHandle<T>,
    limit: Duration,
    what: &str,
) -> thread::Result<T> {
    let deadline = Instant::now() + limit;
    while !handle.is_finished() {
        assert!(
            Instant::now() < deadline,
            "{what} timed out after {limit:?}"
        );
        thread::sleep(POLL);
    }
    handle.join()
}

mod tests;
