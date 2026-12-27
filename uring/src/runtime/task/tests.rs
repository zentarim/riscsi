use std::future::poll_fn;
use std::os::fd::AsRawFd;
use std::task::{Poll, Waker};
use std::thread;
use std::time::Duration;

use crate::Transfer;
use crate::runtime::tests::{await_within, read_fd, spec, test_ring, yield_after};
use crate::test_thread::join_within;

#[test]
fn two_spawned_tasks_both_finish() {
    let ring = test_ring();
    ring.block_on(async {
        let first_ring = ring.clone();
        let second_ring = ring.clone();
        let first =
            ring.spawn_local(async move { first_ring.sleep(Duration::from_millis(10)).await });
        let second =
            ring.spawn_local(async move { second_ring.sleep(Duration::from_millis(10)).await });
        assert!(
            await_within(&ring, Duration::from_secs(2), "first task", first)
                .await
                .is_ok()
        );
        assert!(
            await_within(&ring, Duration::from_secs(2), "second task", second)
                .await
                .is_ok()
        );
    });
}

#[test]
fn abort_resumes_with_canceled_and_the_buffer() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let (read_side, _write_side) = read_fd();
    let fd = read_side.as_raw_fd();
    ring.block_on(async {
        let task_ring = ring.clone();
        let handle = ring.spawn_local(async move {
            let buffer = task_ring.checkout(region).expect("checkout");
            task_ring.read(fd, Transfer::whole(buffer)).await
        });
        ring.sleep(Duration::from_millis(20)).await.expect("pause");
        handle.abort();
        let result = await_within(&ring, Duration::from_secs(2), "aborted read", handle).await;
        assert_eq!(
            result.value.unwrap_err().raw_os_error(),
            Some(libc::ECANCELED)
        );
        ring.give_back(result.buffer);
    });
}

/// The waker of the task that polls this, kept past the poll.
async fn current_waker() -> Waker {
    poll_fn(|cx| Poll::Ready(cx.waker().clone())).await
}

/// Takes the path of [`Waker::wake`], which consumes the waker.
fn wake_owned(waker: &Waker) {
    let owned = waker.clone();
    owned.wake();
}

#[test]
fn a_task_woken_by_each_waker_path_runs_again() {
    let ring = test_ring();
    ring.block_on(async {
        let task_ring = ring.clone();
        let task = ring.spawn_local(async move {
            await_within(
                &task_ring,
                Duration::from_secs(2),
                "wake by ref",
                yield_after(Waker::wake_by_ref),
            )
            .await;
            await_within(
                &task_ring,
                Duration::from_secs(2),
                "owned wake",
                yield_after(wake_owned),
            )
            .await;
            7
        });
        await_within(
            &ring,
            Duration::from_secs(2),
            "root wake by ref",
            yield_after(Waker::wake_by_ref),
        )
        .await;
        await_within(
            &ring,
            Duration::from_secs(2),
            "root owned wake",
            yield_after(wake_owned),
        )
        .await;
        assert_eq!(
            await_within(&ring, Duration::from_secs(2), "woken task", task).await,
            7
        );
    });
}

#[test]
fn a_joined_task_wakes_the_task_that_waits_for_it() {
    let ring = test_ring();
    ring.block_on(async {
        let task_ring = ring.clone();
        let task = ring
            .spawn_local(async move { task_ring.sleep(Duration::from_millis(5)).await.is_ok() });
        assert!(await_within(&ring, Duration::from_secs(2), "joined task", task).await);
    });
}

#[test]
fn a_waker_clones_and_drops_on_another_thread() {
    let ring = test_ring();
    let waker = ring.block_on(current_waker());
    let copy = waker.clone();
    assert!(waker.will_wake(&copy));
    let handle = thread::spawn(move || {
        let another = copy.clone();
        drop(copy);
        drop(another);
    });
    join_within(handle, Duration::from_secs(2), "waker clone").expect("no wake happened");
}

#[test]
fn a_wake_from_another_thread_panics() {
    let ring = test_ring();
    ring.block_on(async {
        let waker = current_waker().await;
        let handle = thread::spawn(move || waker.wake());
        let payload = join_within(handle, Duration::from_secs(2), "wake")
            .expect_err("no ring is driving on that thread");
        let message = payload.downcast_ref::<String>().expect("panic message");
        assert!(message.contains("no IORing driving"), "{message}");
    });
}

#[test]
#[should_panic(expected = "no IORing driving")]
fn a_wake_after_block_on_panics() {
    let ring = test_ring();
    let waker = ring.block_on(current_waker());
    waker.wake();
}
