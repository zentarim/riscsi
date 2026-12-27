use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use super::{Carried, OpFut, SendResult};
use crate::runtime::IORing;
use crate::runtime::tests::{await_within, read_fd, spec, test_ring};
use crate::test_thread::join_within;
use crate::{Issue, Transfer};

#[test]
fn write_at_then_read_at_round_trips() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let file = tempfile::tempfile().expect("tempfile");
    let fd = file.as_raw_fd();
    for issue in [Issue::Inline, Issue::Worker] {
        ring.block_on(async {
            let mut buffer = ring.checkout(region).expect("checkout");
            buffer.as_mut_slice()[..4].copy_from_slice(b"abcd");
            let transfer = Transfer::new(buffer, 0, 4).expect("transfer");
            let written = ring.write_at(fd, 0, issue, transfer).await;
            assert!(matches!(written.value, Ok(4)));
            ring.give_back(written.buffer);

            let buffer = ring.checkout(region).expect("checkout");
            let transfer = Transfer::new(buffer, 0, 4).expect("transfer");
            let read = ring.read_at(fd, 0, issue, transfer).await;
            assert!(matches!(read.value, Ok(4)));
            assert_eq!(&read.buffer.as_slice()[..4], b"abcd");
            ring.give_back(read.buffer);
        });
    }
}

#[test]
fn short_read_returns_the_bytes_present() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let mut file = tempfile::tempfile().expect("tempfile");
    file.write_all(b"z").expect("write");
    let fd = file.as_raw_fd();
    ring.block_on(async {
        let buffer = ring.checkout(region).expect("checkout");
        let transfer = Transfer::whole(buffer);
        let read = ring.read_at(fd, 0, Issue::Inline, transfer).await;
        assert!(matches!(read.value, Ok(1)));
        assert_eq!(read.buffer.as_slice()[0], b'z');
        ring.give_back(read.buffer);
    });
}

#[test]
fn fallocate_punch_hole() {
    let ring = test_ring();
    let mut file = tempfile::tempfile().expect("tempfile");
    file.write_all(&[0xABu8; 4096]).expect("write");
    let fd = file.as_raw_fd();
    let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    ring.block_on(async {
        ring.fallocate(fd, 0, 4096, mode).await.expect("punch");
    });
    file.seek(SeekFrom::Start(0)).expect("seek");
    let mut got = [0xFFu8; 4096];
    file.read_exact(&mut got).expect("read");
    assert_eq!(got, [0u8; 4096]);
}

#[test]
fn unpolled_drop_returns_the_buffer() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let file = tempfile::tempfile().expect("tempfile");
    let buffer = ring.checkout(region).expect("checkout");
    let transfer = Transfer::whole(buffer);
    let future: OpFut<usize> = ring.read_at(file.as_raw_fd(), 0, Issue::Inline, transfer);
    drop(future);
    assert_eq!(ring.free_buffers(region).expect("free"), 4);
}

#[test]
#[should_panic(expected = "dropped in-flight OpFut")]
fn in_flight_drop_panics() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let (read_side, _write_side) = read_fd();
    let fd = read_side.as_raw_fd();
    ring.block_on(async {
        let buffer = ring.checkout(region).expect("checkout");
        let future = ring.read(fd, Transfer::whole(buffer));
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| {
            let _ = future.as_mut().poll(cx);
            std::task::Poll::Ready(())
        })
        .await;
    });
}

/// Once the first read has sized the ring's queues, a read allocates nothing.
#[test]
fn the_worker_cap_reads_back() {
    let ring = test_ring();
    let cap = std::num::NonZeroU32::new(2).expect("non-zero");
    ring.set_max_io_workers(cap).expect("set");
    assert_eq!(ring.max_io_workers().expect("read"), 2);
}

#[test]
fn a_warmed_up_read_at_allocates_nothing() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let mut file = tempfile::tempfile().expect("tempfile");
    let pattern = [0x5Au8; 4096];
    file.write_all(&pattern).expect("seed");
    let fd = file.as_raw_fd();
    ring.block_on(async {
        let buffer = ring.checkout(region).expect("warm-up checkout");
        let warmed = ring
            .read_at(fd, 0, Issue::Inline, Transfer::whole(buffer))
            .await;
        ring.give_back(warmed.buffer);

        let buffer = ring.checkout(region).expect("checkout");
        crate::alloc_count::reset();
        let guard = crate::alloc_count::TrackGuard::enter();
        let read = ring
            .read_at(fd, 0, Issue::Inline, Transfer::whole(buffer))
            .await;
        let allocations = crate::alloc_count::allocations();
        drop(guard);
        assert!(matches!(read.value, Ok(got) if got == pattern.len()));
        assert_eq!(read.buffer.as_slice(), &pattern);
        ring.give_back(read.buffer);
        assert_eq!(allocations, 0);
    });
}

/// A connection re-arms its ping timer as it goes idle, so a sleep in a slot
/// that has held one allocates nothing.
#[test]
fn a_warmed_up_sleep_allocates_nothing() {
    const NAP: Duration = Duration::from_millis(1);
    let ring = test_ring();
    ring.block_on(async {
        ring.sleep(NAP).await.expect("warm-up sleep");

        crate::alloc_count::reset();
        let guard = crate::alloc_count::TrackGuard::enter();
        let slept = ring.sleep(NAP).await;
        let allocations = crate::alloc_count::allocations();
        drop(guard);
        slept.expect("sleep");
        assert_eq!(allocations, 0);
    });
}

/// One more idle read than the submission queue has slots. Queuing the last
/// one has to make room, which must not wait for a read to complete: the
/// bystander is already runnable and shares this thread. If it does wait, only
/// the write `RELEASE_AFTER` from now ends it.
#[test]
fn a_full_submission_queue_does_not_park_the_thread() {
    const SQ_ENTRIES: u32 = 2;
    const RELEASE_AFTER: Duration = Duration::from_secs(2);
    const LIMIT: Duration = Duration::from_secs(5);
    let ring = IORing::new(SQ_ENTRIES, 1).expect("loop");
    let region = ring.register_region(spec()).expect("region");
    let mut pipes: Vec<_> = (0..=SQ_ENTRIES)
        .map(|_| std::io::pipe().expect("pipe"))
        .collect();
    let mut release = pipes[0].1.try_clone().expect("clone writer");
    let (finished, wait_for_finish) = mpsc::channel::<()>();
    let releaser = thread::spawn(move || {
        if let Err(RecvTimeoutError::Timeout) = wait_for_finish.recv_timeout(RELEASE_AFTER) {
            release.write_all(&[1]).expect("release a read");
        }
    });
    let waited = ring.block_on(async {
        let mut reads = Vec::new();
        for (reader, _writer) in &pipes {
            let fd = reader.as_raw_fd();
            let buffer = ring.checkout(region).expect("checkout");
            let task_ring = ring.clone();
            reads.push(ring.spawn_local(async move {
                let transfer = Transfer::new(buffer, 0, 1).expect("transfer");
                let done = task_ring.read(fd, transfer).await;
                task_ring.give_back(done.buffer);
            }));
        }
        let started = Instant::now();
        let waited = ring.spawn_local(async move { started.elapsed() }).await;
        for (_reader, writer) in &mut pipes {
            writer.write_all(&[1]).expect("finish a read");
        }
        for read in reads {
            await_within(&ring, LIMIT, "an idle read", read).await;
        }
        waited
    });
    drop(finished);
    join_within(releaser, LIMIT, "the releasing thread").expect("releaser");
    assert!(
        waited < RELEASE_AFTER,
        "a runnable task waited {waited:?} behind a full submission queue"
    );
}

#[test]
fn completion_carries_a_transfer_buffer_and_none_for_fsync() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let file = tempfile::tempfile().expect("tempfile");
    let fd = file.as_raw_fd();
    ring.block_on(async {
        let mut buffer = ring.checkout(region).expect("checkout");
        buffer.as_mut_slice()[..4].copy_from_slice(b"abcd");
        let transfer = Transfer::new(buffer, 0, 4).expect("transfer");
        let written = ring
            .write_at(fd, 0, Issue::Inline, transfer)
            .into_completion()
            .await;
        assert!(matches!(written.value, Ok(4)));
        ring.give_back(written.buffer.expect("a transfer holds its buffer"));

        let synced = ring.fsync(fd).into_completion().await;
        assert!(matches!(synced.value, Ok(0)));
        assert!(synced.buffer.is_none());
    });
}

#[test]
fn unpolled_completion_drop_returns_the_buffer() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let file = tempfile::tempfile().expect("tempfile");
    let buffer = ring.checkout(region).expect("checkout");
    let future = ring
        .read_at(file.as_raw_fd(), 0, Issue::Inline, Transfer::whole(buffer))
        .into_completion();
    drop(future);
    assert_eq!(ring.free_buffers(region).expect("free"), 4);
}

/// Two ranges of `region`, filled with `first` and `second`.
fn two_ranges(
    ring: &IORing,
    region: crate::BufferRegionId,
    first: &[u8],
    second: &[u8],
) -> Vec<Transfer> {
    [first, second]
        .into_iter()
        .map(|bytes| {
            let mut buffer = ring.checkout(region).expect("buffer");
            buffer.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
            Transfer::new(buffer, 0, bytes.len()).expect("range")
        })
        .collect()
}

#[test]
fn a_send_completes_with_its_ranges_in_order() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let (mut peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    ring.block_on(async {
        let ranges = two_ranges(&ring, region, b"bhs", b"data");
        let mut sent = ring.send(socket.as_raw_fd(), ranges).await;
        assert!(matches!(sent.value, Ok(7)));
        let lengths: Vec<_> = sent.ranges.iter().map(Transfer::len).collect();
        assert_eq!(lengths, [3, 4]);
        ring.give_back_ranges(&mut sent.ranges);
        assert!(sent.ranges.is_empty());
    });
    let mut got = [0u8; 7];
    peer.read_exact(&mut got).expect("read peer");
    assert_eq!(&got, b"bhsdata");
    assert_eq!(ring.free_buffers(region).expect("free"), 4);
}

/// A write and a send kept as one future type tell what they held apart by
/// [`Carried`].
#[test]
fn a_write_and_a_send_complete_as_transferred() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let (mut peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let fd = socket.as_raw_fd();
    ring.block_on(async {
        let mut one = ring.checkout(region).expect("one");
        one.as_mut_slice()[..2].copy_from_slice(b"w1");
        let written = ring
            .write(fd, Transfer::new(one, 0, 2).expect("one"))
            .into_transferred()
            .await;
        assert!(matches!(written.value, Ok(2)));
        let Carried::Buffer(buffer) = written.carried else {
            panic!("a write holds one buffer");
        };
        ring.give_back(buffer);

        let ranges = two_ranges(&ring, region, b"bhs", b"data");
        let sent = ring.send(fd, ranges).into_transferred().await;
        assert!(matches!(sent.value, Ok(7)));
        let Carried::Ranges(mut ranges) = sent.carried else {
            panic!("a send holds its ranges");
        };
        assert_eq!(ranges.len(), 2);
        ring.give_back_ranges(&mut ranges);
    });
    let mut got = [0u8; 9];
    peer.read_exact(&mut got).expect("read peer");
    assert_eq!(&got, b"w1bhsdata");
}

/// A receive fills its range of the buffer and completes as a
/// [`Carried::Buffer`], as a read does.
#[test]
fn a_receive_fills_its_range_and_completes_as_transferred() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let (mut peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    peer.write_all(b"payload").expect("write peer");
    let fd = socket.as_raw_fd();
    ring.block_on(async {
        let buffer = ring.checkout(region).expect("checkout");
        let range = Transfer::new(buffer, 2, 7).expect("range");
        let received = ring.receive(fd, range).into_transferred().await;
        assert!(matches!(received.value, Ok(7)));
        let Carried::Buffer(buffer) = received.carried else {
            panic!("a receive holds one buffer");
        };
        assert_eq!(&buffer.as_slice()[2..9], b"payload");
        ring.give_back(buffer);
    });
}

#[test]
fn unpolled_transferred_send_drop_returns_every_buffer() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let (_peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let ranges = two_ranges(&ring, region, b"a", b"b");
    drop(ring.send(socket.as_raw_fd(), ranges).into_transferred());
    assert_eq!(ring.free_buffers(region).expect("free"), 4);
}

#[test]
fn unpolled_send_drop_returns_every_buffer() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let (_peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let ranges = two_ranges(&ring, region, b"a", b"b");
    let future: OpFut<SendResult> = ring.send(socket.as_raw_fd(), ranges);
    drop(future);
    assert_eq!(ring.free_buffers(region).expect("free"), 4);
}

/// A send of no ranges fails at once, with the `Vec` it was given.
#[test]
fn a_send_of_no_ranges_fails_with_einval() {
    let ring = test_ring();
    let (_peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    ring.block_on(async {
        let sent = ring.send(socket.as_raw_fd(), Vec::with_capacity(4)).await;
        let err = sent.value.expect_err("no ranges");
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        assert!(sent.ranges.is_empty());
        assert_eq!(sent.ranges.capacity(), 4);
    });
}

/// A Connection sends on every PDU, so a send in a slot that has held one,
/// given back the `Vec` of the send before, allocates nothing.
#[test]
fn a_warmed_up_send_allocates_nothing() {
    let ring = test_ring();
    let region = ring.register_region(spec()).expect("region");
    let (mut peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let fd = socket.as_raw_fd();
    ring.block_on(async {
        let mut ranges = Vec::with_capacity(crate::MAX_SEND_RANGES);
        ranges.push(Transfer::new(ring.checkout(region).expect("first"), 0, 48).expect("first"));
        ranges.push(Transfer::new(ring.checkout(region).expect("second"), 0, 512).expect("second"));
        let mut warmed = ring.send(fd, ranges).await;
        ring.give_back_ranges(&mut warmed.ranges);

        let mut ranges = warmed.ranges;
        ranges.push(Transfer::new(ring.checkout(region).expect("first"), 0, 48).expect("first"));
        ranges.push(Transfer::new(ring.checkout(region).expect("second"), 0, 512).expect("second"));
        crate::alloc_count::reset();
        let guard = crate::alloc_count::TrackGuard::enter();
        let mut sent = ring.send(fd, ranges).await;
        let allocations = crate::alloc_count::allocations();
        drop(guard);
        assert!(matches!(sent.value, Ok(560)));
        ring.give_back_ranges(&mut sent.ranges);
        assert_eq!(allocations, 0);
    });
    let mut got = vec![0u8; 1120];
    peer.read_exact(&mut got).expect("read peer");
}

/// Every operation's future carries its pending submission, so the largest
/// submission sets the size of all of them, and callers move these futures on
/// every turn. A send keeps its ranges in a `Vec`, so that a read or write
/// sets the size. A two-buffer send that held both ranges in place made them
/// 112 bytes and cost the Target thread about 9% more instructions per
/// command, in `memmove`.
#[test]
fn an_operation_future_stays_64_bytes() {
    assert_eq!(std::mem::size_of::<crate::Buffer>(), 24);
    assert_eq!(std::mem::size_of::<Transfer>(), 32);
    assert_eq!(std::mem::size_of::<OpFut<usize>>(), 64);
    assert_eq!(std::mem::size_of::<OpFut<SendResult>>(), 64);
    assert_eq!(std::mem::size_of::<OpFut<super::Transferred>>(), 64);
}
