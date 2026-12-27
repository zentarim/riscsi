//! Test-only allocation windows on top of [`uring::alloc_count`].
//!
//! [`track_this_thread`] covers the Target thread. [`TargetThreadWindow`]
//! covers unit tests that run it on the calling thread: only thread
//! steps are counted, not the test hook.

use std::cell::Cell;

pub(crate) use uring::alloc_count::allocations;
use uring::alloc_count::set_tracking;

thread_local! {
    static WINDOW: Cell<bool> = const { Cell::new(false) };
}

/// Count every heap allocation on the Target thread.
pub(crate) fn track_this_thread() {
    set_tracking(true);
}

/// Enables thread-step counting until dropped.
#[must_use = "the window stops tracking when dropped"]
pub(crate) struct TargetThreadWindow;

impl TargetThreadWindow {
    pub(crate) fn enter() -> Self {
        let _ = WINDOW.try_with(|window| window.set(true));
        Self
    }
}

impl Drop for TargetThreadWindow {
    fn drop(&mut self) {
        let _ = WINDOW.try_with(|window| window.set(false));
        set_tracking(false);
    }
}

/// Counts allocations until dropped. Returned only while a [`TargetThreadWindow`] is open.
#[must_use = "the step stops tracking when dropped"]
pub(crate) struct TrackingGuard;

pub(crate) fn begin_thread_step() -> Option<TrackingGuard> {
    let armed = WINDOW.try_with(Cell::get).unwrap_or(false);
    if !armed {
        return None;
    }
    set_tracking(true);
    Some(TrackingGuard)
}

impl Drop for TrackingGuard {
    fn drop(&mut self) {
        set_tracking(false);
    }
}

#[cfg(test)]
mod tests;
