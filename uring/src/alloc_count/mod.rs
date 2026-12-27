//! Test-only heap allocation counter.
//!
//! Per-thread, and quiet until the thread opts in, so parallel tests do not
//! disturb each other.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct CountingAllocator;

#[global_allocator]
static COUNTING_ALLOCATOR: CountingAllocator = CountingAllocator;

thread_local! {
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
    static NESTED: Cell<bool> = const { Cell::new(false) };
}

/// Forwards to the system allocator and, when this thread is tracking, counts
/// each successful allocation call.
///
/// # Safety
///
/// Every method forwards to [`System`], which upholds the [`GlobalAlloc`]
/// contract. The counter does not retain pointers.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            note();
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            note();
        }
        pointer
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let resized = unsafe { System.realloc(pointer, layout, new_size) };
        if !resized.is_null() {
            note();
        }
        resized
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

fn note() {
    let nested = NESTED.try_with(|flag| {
        if flag.get() {
            return true;
        }
        flag.set(true);
        false
    });
    if nested.unwrap_or(true) {
        return;
    }
    if TRACKING.try_with(Cell::get).unwrap_or(false) {
        let _ = ALLOCATIONS.try_with(|allocations| {
            allocations.set(allocations.get().saturating_add(1));
        });
    }
    let _ = NESTED.try_with(|flag| flag.set(false));
}

pub fn allocations() -> u64 {
    ALLOCATIONS.try_with(Cell::get).unwrap_or(0)
}

pub fn reset() {
    let _ = ALLOCATIONS.try_with(|allocations| allocations.set(0));
}

/// Turns counting on or off for this thread.
pub fn set_tracking(enabled: bool) {
    let _ = TRACKING.try_with(|tracking| tracking.set(enabled));
}

/// Counts allocations until dropped.
#[must_use = "tracking stops when dropped"]
pub struct TrackGuard;

impl TrackGuard {
    pub fn enter() -> Self {
        set_tracking(true);
        Self
    }
}

impl Drop for TrackGuard {
    fn drop(&mut self) {
        set_tracking(false);
    }
}

#[cfg(test)]
mod tests;
