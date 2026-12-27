use std::future::poll_fn;
use std::os::fd::{FromRawFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Poll, Waker};
use std::time::Duration;

use super::{IORing, futex_wake_all};
use crate::{Buffer, Buffers, RegionSpec};

pub(super) fn test_ring() -> IORing {
    IORing::new(8, 1).expect("loop")
}

pub(super) fn spec() -> RegionSpec {
    RegionSpec::new(4096, 4, 4096).expect("spec")
}

pub(super) async fn await_within<T>(
    ring: &IORing,
    limit: Duration,
    what: &str,
    operation: impl std::future::Future<Output = T>,
) -> T {
    let mut operation = std::pin::pin!(operation);
    let mut deadline = std::pin::pin!(ring.sleep(limit));
    let output = poll_fn(|context| {
        if deadline.as_mut().poll(context).is_ready() {
            panic!("{what} timed out after {limit:?}");
        }
        operation.as_mut().poll(context)
    })
    .await;
    if deadline.as_mut().get_mut().cancel() {
        let _ = poll_fn(|context| deadline.as_mut().poll(context)).await;
    }
    output
}

pub(super) fn read_fd() -> (OwnedFd, OwnedFd) {
    let mut pipes = [0; 2];
    // Safety: pipe writes two descriptors into `pipes`.
    let rc = unsafe { libc::pipe(pipes.as_mut_ptr()) };
    assert_eq!(rc, 0);
    // Safety: pipe just returned these descriptors.
    let read_side = unsafe { OwnedFd::from_raw_fd(pipes[0]) };
    let write_side = unsafe { OwnedFd::from_raw_fd(pipes[1]) };
    (read_side, write_side)
}

/// Pending once, after waking itself through `wake`.
pub(super) async fn yield_after(wake: impl Fn(&Waker)) {
    let mut woken = false;
    poll_fn(|cx| {
        if woken {
            return Poll::Ready(());
        }
        woken = true;
        wake(cx.waker());
        Poll::Pending
    })
    .await;
}

#[test]
fn a_panic_in_block_on_leaves_the_thread_able_to_drive() {
    let ring = test_ring();
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        ring.block_on(async { panic!("root panics") });
    }));
    assert!(unwound.is_err());
    test_ring().block_on(async {
        yield_after(Waker::wake_by_ref).await;
    });
}

#[test]
#[should_panic(expected = "called reentrantly")]
fn a_nested_block_on_panics() {
    let ring = test_ring();
    ring.block_on(async {
        test_ring().block_on(async {});
    });
}

#[test]
fn give_back_forgets_a_buffer_of_another_ring() {
    let owner = test_ring();
    let other = test_ring();
    let region = owner.register_region(spec()).expect("owner region");
    let other_region = other.register_region(spec()).expect("other region");
    let free = other.free_buffers(other_region).expect("free");
    let buffer = owner.checkout(region).expect("checkout");
    let given = catch_unwind(AssertUnwindSafe(|| other.give_back(buffer)));
    assert_eq!(given.is_err(), cfg!(debug_assertions));
    assert_eq!(other.free_buffers(other_region).expect("free"), free);
    assert_eq!(owner.free_buffers(region).expect("free"), free - 1);
}

#[test]
fn give_back_all_returns_every_buffer_of_a_list() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("register");
    let free = ring.free_buffers(region).expect("free");
    for count in 0..=3 {
        let buffers: Buffers = (0..count)
            .map(|_| ring.checkout(region).expect("checkout"))
            .collect();
        ring.give_back_all(buffers);
        let left = ring.free_buffers(region).expect("free");
        assert_eq!(left, free, "after a list of {count}");
    }
}

#[test]
fn keep_first_returns_every_buffer_but_the_first() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("register");
    let free = ring.free_buffers(region).expect("free");
    assert!(ring.keep_first(Buffers::new()).is_none());
    for count in 1..=3 {
        let buffers: Vec<Buffer> = (0..count)
            .map(|_| ring.checkout(region).expect("checkout"))
            .collect();
        let first_index = buffers[0].index();
        let first = ring.keep_first(buffers.into()).expect("first");
        assert_eq!(first.index(), first_index, "from a list of {count}");
        let left = ring.free_buffers(region).expect("free");
        assert_eq!(left, free - 1, "from a list of {count}");
        ring.give_back(first);
    }
}

#[test]
fn a_wakeable_sleep_woken_before_submission_ends_at_once() {
    let ring = test_ring();
    let started = std::time::Instant::now();
    let result = ring.block_on({
        let ring = ring.clone();
        async move {
            let (sleep, waker) = ring.wakeable_sleep(Duration::from_secs(5));
            waker.wake();
            sleep.await
        }
    });
    assert!(result.is_ok(), "{result:?}");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_wakeable_sleep_woken_in_flight_ends_with_ecanceled() {
    let ring = test_ring();
    let started = std::time::Instant::now();
    let result = ring.block_on({
        let ring = ring.clone();
        async move {
            let (sleep, waker) = ring.wakeable_sleep(Duration::from_secs(5));
            let sleeper = ring.spawn_local(sleep);
            ring.sleep(Duration::from_millis(5)).await.unwrap();
            waker.wake_by_ref();
            sleeper.await
        }
    });
    let error = result.unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ECANCELED));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_futex_wait_on_a_moved_word_ends_at_once() {
    let ring = test_ring();
    let word = Arc::new(AtomicU32::new(1));
    let result = ring.block_on({
        let ring = ring.clone();
        async move {
            let wait = ring.futex_wait(word, 0);
            await_within(&ring, Duration::from_secs(2), "futex wait", wait).await
        }
    });
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn a_futex_wait_ends_when_another_thread_wakes_it() {
    let ring = test_ring();
    let word = Arc::new(AtomicU32::new(0));
    let waker = std::thread::spawn({
        let word = Arc::clone(&word);
        move || {
            std::thread::sleep(Duration::from_millis(20));
            word.fetch_add(1, Ordering::Release);
            futex_wake_all(&word);
        }
    });
    let result = ring.block_on({
        let ring = ring.clone();
        let word = Arc::clone(&word);
        async move {
            let wait = ring.futex_wait(word, 0);
            await_within(&ring, Duration::from_secs(2), "futex wait", wait).await
        }
    });
    waker.join().expect("waking thread");
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(word.load(Ordering::Acquire), 1);
}

#[test]
fn an_aborted_futex_wait_ends_with_ecanceled() {
    let ring = test_ring();
    let word = Arc::new(AtomicU32::new(0));
    let result = ring.block_on({
        let ring = ring.clone();
        async move {
            let waiter = ring.spawn_local(ring.futex_wait(word, 0));
            ring.sleep(Duration::from_millis(5)).await.unwrap();
            waiter.abort();
            await_within(&ring, Duration::from_secs(2), "aborted futex wait", waiter).await
        }
    });
    let error = result.unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ECANCELED));
}

/// A buffer of a retired region still out when its ring is dropped keeps
/// its memory, as one of a registered region does.
#[test]
fn buffer_of_a_retired_region_outlives_ring() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("register");
    let mut buffer = ring.checkout(region).expect("checkout");
    ring.retire_region(region).expect("retire");
    assert_eq!(ring.retired_regions(), 1);
    drop(ring);
    buffer.as_mut_slice()[0] = 0xA5;
    assert_eq!(buffer.as_slice()[0], 0xA5);
    // No ring is left to take it back, and dropping it panics.
    std::mem::forget(buffer);
}

/// A buffer still checked out when its ring is dropped keeps its memory: the
/// ring leaks that region instead of freeing it.
#[test]
fn buffer_outlives_ring_stays_readable() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("register");
    let mut buffer = ring.checkout(region).expect("checkout");
    drop(ring);
    buffer.as_mut_slice()[0] = 0xA5;
    assert_eq!(buffer.as_slice()[0], 0xA5);
    // No ring is left to take it back, and dropping it panics.
    std::mem::forget(buffer);
}

/// The hook runs once before each wait, after every ready task, and not
/// between two completions that came together.
#[test]
fn before_wait_runs_only_when_the_ring_is_about_to_wait() {
    let ring = test_ring();
    let polls = std::cell::Cell::new(0);
    let calls = std::cell::RefCell::new(Vec::new());
    let sleeps = async {
        // Both are over at once, so one wait harvests both.
        let mut first = std::pin::pin!(ring.sleep(Duration::ZERO));
        let mut second = std::pin::pin!(ring.sleep(Duration::ZERO));
        let mut done = (false, false);
        poll_fn(|context| {
            polls.set(polls.get() + 1);
            done.0 = done.0 || first.as_mut().poll(context).is_ready();
            done.1 = done.1 || second.as_mut().poll(context).is_ready();
            if done == (true, true) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    };
    ring.block_on_with(sleeps, || calls.borrow_mut().push(polls.get()));
    let calls = calls.into_inner();
    assert_eq!(calls.first(), Some(&1), "after the task was polled");
    assert!(
        calls.len() <= 2,
        "at most one call for each wait: {calls:?}"
    );
}

/// A task the hook wakes runs before the ring waits.
#[test]
fn a_task_that_before_wait_wakes_runs_without_a_wait() {
    let ring = test_ring();
    let waker = std::cell::RefCell::new(None::<Waker>);
    let woken = std::cell::Cell::new(false);
    // Nothing is in flight, so a wait would panic.
    ring.block_on_with(
        poll_fn(|context| {
            if woken.get() {
                return Poll::Ready(());
            }
            *waker.borrow_mut() = Some(context.waker().clone());
            Poll::Pending
        }),
        || {
            woken.set(true);
            if let Some(waker) = waker.borrow_mut().take() {
                waker.wake();
            }
        },
    );
}

/// A hook that wakes a task every time does not keep a completion from
/// another task.
#[test]
fn completions_come_in_while_before_wait_keeps_waking_a_task() {
    let ring = test_ring();
    let waker = std::cell::RefCell::new(None::<Waker>);
    let slept = std::rc::Rc::new(std::cell::Cell::new(false));
    let sleeper = ring.spawn_local({
        let (ring, slept) = (ring.clone(), std::rc::Rc::clone(&slept));
        async move {
            ring.sleep(Duration::ZERO).await.expect("sleep");
            slept.set(true);
        }
    });
    let mut calls = 0;
    ring.block_on_with(
        async {
            poll_fn(|context| {
                if slept.get() {
                    return Poll::Ready(());
                }
                *waker.borrow_mut() = Some(context.waker().clone());
                Poll::Pending
            })
            .await;
            sleeper.await;
        },
        || {
            calls += 1;
            assert!(calls < 1_000_000, "the sleep was never handed out");
            if let Some(waker) = waker.borrow_mut().take() {
                waker.wake();
            }
        },
    );
}
