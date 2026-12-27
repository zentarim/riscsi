use std::collections::VecDeque;
use std::io::Write;
use std::os::fd::{AsRawFd, IntoRawFd};
use std::ptr::NonNull;
use std::time::{Duration, Instant};

use io_uring::squeue;
use io_uring::types::Timespec;

use super::{
    Entry, RawRing, cancel_sqe, close_sqe, fallocate_sqe, fsync_sqe, recv_sqe, timeout_sqe,
    transfer_sqe,
};
use crate::ring::transfer::{Direction, Issue, Offset};

struct RawCompletion {
    user_data: u64,
    result: i32,
}

fn wait_one(ring: &mut RawRing, queued: &mut VecDeque<RawCompletion>) -> RawCompletion {
    const LIMIT: Duration = Duration::from_secs(2);
    let started = Instant::now();
    loop {
        if let Some(completion) = queued.pop_front() {
            return completion;
        }
        let remaining = LIMIT.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            panic!("timed out waiting for a completion after {LIMIT:?}");
        }
        match ring.enter_and_harvest_timeout(1, remaining, &mut |user_data, result, _flags| {
            queued.push_back(RawCompletion { user_data, result });
        }) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(libc::ETIME) => {
                if let Some(completion) = queued.pop_front() {
                    return completion;
                }
                panic!("timed out waiting for a completion after {LIMIT:?}");
            }
            Err(err) => panic!("wait: {err}"),
        }
    }
}

fn ignore(_user_data: u64, _result: i32, _flags: u32) {}

/// Queue `sqe` on a ring that has room for it.
///
/// # Safety
///
/// As [`RawRing::try_push`].
unsafe fn queue(ring: &mut RawRing, sqe: &Entry) {
    // SAFETY: the caller upholds the contract of `try_push`.
    let queued = unsafe { ring.try_push(sqe) };
    assert!(queued, "the submission queue has room");
}

#[test]
fn enter_timeout_fails_when_nothing_completes() {
    let mut ring = RawRing::open(8, 2).expect("RawRing::open");
    let started = Instant::now();
    let err = ring
        .enter_and_harvest_timeout(1, Duration::from_millis(200), &mut ignore)
        .expect_err("timeout");
    assert_eq!(err.raw_os_error(), Some(libc::ETIME));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "wait ran too long"
    );
}

#[test]
fn open_maps_and_clears_a_sparse_slot() {
    let mut ring = RawRing::open(8, 2).expect("RawRing::open");
    let mut storage = vec![0u8; 4096];
    let base = NonNull::new(storage.as_mut_ptr()).expect("non-null");
    ring.map_slot(0, base, storage.len()).expect("map");
    ring.clear_slot(0).expect("clear");
}

#[test]
fn timeout_completes_and_a_second_wait_uses_the_queue() {
    let mut ring = RawRing::open(8, 2).expect("RawRing::open");
    let mut queued = VecDeque::new();
    let first_ts = Timespec::from(Duration::from_millis(1));
    let second_ts = Timespec::from(Duration::from_millis(1));
    // SAFETY: both timespecs outlive the waits below.
    unsafe {
        queue(&mut ring, &timeout_sqe(&first_ts).user_data(1));
        queue(&mut ring, &timeout_sqe(&second_ts).user_data(2));
    }
    let first = wait_one(&mut ring, &mut queued);
    let second = wait_one(&mut ring, &mut queued);
    let mut seen = [first.user_data, second.user_data];
    seen.sort_unstable();
    assert_eq!(seen, [1, 2]);
}

#[test]
fn only_a_worker_transfer_carries_iosqe_async() {
    let mut storage = [0u8; 64];
    let start = storage.as_mut_ptr();
    let flags = |issue| {
        let sqe = transfer_sqe(Direction::Write, 0, Offset::At(0), issue, 0, start, 64);
        format!("{sqe:?}")
    };
    let async_bit = format!("flags: {}", squeue::Flags::ASYNC.bits());
    assert!(
        flags(Issue::Worker).contains(&async_bit),
        "{}",
        flags(Issue::Worker)
    );
    assert!(
        flags(Issue::Inline).contains("flags: 0"),
        "{}",
        flags(Issue::Inline)
    );
}

#[test]
fn read_fixed_on_an_empty_file_returns_zero() {
    let mut ring = RawRing::open(8, 2).expect("RawRing::open");
    let mut storage = vec![0u8; 4096];
    let base = NonNull::new(storage.as_mut_ptr()).expect("non-null");
    ring.map_slot(0, base, storage.len()).expect("map");
    let file = tempfile::tempfile().expect("tempfile");
    let mut queued = VecDeque::new();
    let sqe = transfer_sqe(
        Direction::Read,
        file.as_raw_fd(),
        Offset::At(0),
        Issue::Inline,
        0,
        base.as_ptr(),
        64,
    )
    .user_data(7);
    // SAFETY: `storage` outlives the wait below.
    unsafe { queue(&mut ring, &sqe) };
    let completion = wait_one(&mut ring, &mut queued);
    assert_eq!(completion.user_data, 7);
    assert_eq!(completion.result, 0);
    ring.clear_slot(0).expect("clear");
}

#[test]
fn a_receive_waits_for_all_its_bytes_and_completes_short_at_close() {
    let mut ring = RawRing::open(8, 2).expect("RawRing::open");
    let (mut peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let mut storage = [0u8; 64];
    let mut queued = VecDeque::new();
    peer.write_all(&[1u8; 32]).expect("first half");
    let sqe = recv_sqe(socket.as_raw_fd(), storage.as_mut_ptr(), 64).user_data(21);
    // SAFETY: `storage` outlives every wait below.
    unsafe { queue(&mut ring, &sqe) };
    // The enter also submits the receive, so it may report that, not ETIME.
    let waited = ring.enter_and_harvest_timeout(
        1,
        Duration::from_millis(100),
        &mut |user_data, result, _flags| {
            queued.push_back(RawCompletion { user_data, result });
        },
    );
    if let Err(error) = waited {
        assert_eq!(error.raw_os_error(), Some(libc::ETIME), "wait: {error}");
    }
    assert!(queued.is_empty(), "a receive of half its bytes completed");
    peer.write_all(&[2u8; 32]).expect("second half");
    let whole = wait_one(&mut ring, &mut queued);
    assert_eq!((whole.user_data, whole.result), (21, 64));
    assert_eq!(storage[..32], [1u8; 32]);
    assert_eq!(storage[32..], [2u8; 32]);

    peer.write_all(&[3u8; 16]).expect("part");
    let sqe = recv_sqe(socket.as_raw_fd(), storage.as_mut_ptr(), 64).user_data(22);
    // SAFETY: as above.
    unsafe { queue(&mut ring, &sqe) };
    drop(peer);
    let short = wait_one(&mut ring, &mut queued);
    assert_eq!((short.user_data, short.result), (22, 16));
}

#[test]
fn fsync_fallocate_and_close_complete_without_a_payload() {
    let mut ring = RawRing::open(8, 2).expect("RawRing::open");
    let mut file = tempfile::tempfile().expect("tempfile");
    file.write_all(&[1u8; 4096]).expect("write");
    let raw = file.as_raw_fd();
    let mut queued = VecDeque::new();
    // SAFETY: an fsync SQE points at no memory.
    unsafe { queue(&mut ring, &fsync_sqe(raw).user_data(11)) };
    let fsync = wait_one(&mut ring, &mut queued);
    assert_eq!(fsync.user_data, 11);
    assert_eq!(fsync.result, 0);

    let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    let sqe = fallocate_sqe(raw, 0, 4096, mode).user_data(12);
    // SAFETY: a fallocate SQE points at no memory.
    unsafe { queue(&mut ring, &sqe) };
    let fallocate = wait_one(&mut ring, &mut queued);
    assert_eq!(fallocate.user_data, 12);
    assert_eq!(fallocate.result, 0);

    let raw = file.into_raw_fd();
    // SAFETY: a close SQE points at no memory.
    unsafe { queue(&mut ring, &close_sqe(raw).user_data(13)) };
    let close = wait_one(&mut ring, &mut queued);
    assert_eq!(close.user_data, 13);
    assert_eq!(close.result, 0);
}

#[test]
fn abort_cqe_is_dropped_inside_harvest() {
    let mut ring = RawRing::open(8, 2).expect("RawRing::open");
    let timespec = Timespec::from(Duration::from_secs(30));
    let mut queued = VecDeque::new();
    // SAFETY: `timespec` outlives the wait below, and a cancel SQE points at
    // no memory.
    unsafe {
        queue(&mut ring, &timeout_sqe(&timespec).user_data(4));
        queue(&mut ring, &cancel_sqe(4));
    }
    let completion = wait_one(&mut ring, &mut queued);
    assert_eq!(completion.user_data, 4);
    assert_ne!(completion.user_data, super::ABORT_USER_DATA);
    assert!(queued.is_empty());
}

#[test]
fn try_push_refuses_a_full_queue_until_a_flush_empties_it() {
    let mut ring = RawRing::open(2, 2).expect("RawRing::open");
    let sqe = cancel_sqe(99);
    // SAFETY: a cancel SQE points at no memory.
    unsafe {
        queue(&mut ring, &sqe);
        queue(&mut ring, &sqe);
        assert!(!ring.try_push(&sqe), "the queue holds two entries");
    }
    ring.flush(&mut ignore).expect("flush");
    assert_eq!(ring.queued_sqes(), 0);
    // SAFETY: a cancel SQE points at no memory.
    unsafe { queue(&mut ring, &sqe) };
}
