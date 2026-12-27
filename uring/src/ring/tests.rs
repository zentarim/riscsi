use std::io::{self, PipeReader, Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, OwnedFd};
use std::thread;
use std::time::{Duration, Instant};

use super::buffer::{Buffer, BufferRegionId};
use super::{
    AbortError, CheckoutError, CopyReport, Direction, Held, Issue, MAX_SEND_RANGES, Offset, OpId,
    RegionError, RegionSpec, RingCore, Transfer, WaitError,
};
use crate::test_thread::join_within;

/// Tests here do not tell waiters apart unless they say so.
const WAITER: usize = 0;

#[test]
fn config_rejects_zero_sq_entries() {
    let err = RingCore::new(0, 1).expect_err("invalid");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("sq_entries"));
}

#[test]
fn config_rejects_non_power_of_two_sq_entries() {
    for sq_entries in [3, 6, 7, 12] {
        let err = RingCore::new(sq_entries, 1).expect_err("invalid");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("power of two"));
    }
}

#[test]
fn config_rejects_region_counts_outside_the_kernel_table() {
    for max_regions in [0, crate::IORING_MAX_REG_BUFFERS as u32 + 1] {
        let err = RingCore::new(8, max_regions).expect_err("invalid");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("max_regions"));
    }
}

#[test]
fn op_ids_compare_by_index_and_generation() {
    let first = OpId::from_parts(0, 0);
    let same = OpId::from_parts(0, 0);
    assert_eq!(first, same);
    assert_ne!(first, OpId::from_parts(0, 1));
    assert_ne!(first, OpId::from_parts(1, 0));
}

#[test]
fn op_ids_round_trip_through_user_data() {
    let id = OpId::from_parts(7, 3);
    assert_eq!(id.user_data(), 3 << 32 | 7);
    assert_eq!(OpId::from_user_data(id.user_data()), id);
    let highest = OpId::from_parts(u32::MAX - 1, u32::MAX);
    assert_eq!(OpId::from_user_data(highest.user_data()), highest);
    assert_ne!(highest.user_data(), super::raw::ABORT_USER_DATA);
}

fn test_ring() -> RingCore {
    RingCore::new(8, 4).expect("RingCore::new")
}

fn test_spec() -> RegionSpec {
    RegionSpec::new(4096, 4, 4096).expect("spec")
}

fn wait_for(ring: &mut RingCore) -> (io::Result<usize>, Option<Buffer>) {
    let ready = wait_next_for(ring, "ring event");
    let (outcome, held) = ring.take_result(ready.op_id).expect("stored result");
    (outcome, held.single())
}

fn wait_for_transfer(ring: &mut RingCore) -> (io::Result<usize>, Buffer) {
    let (outcome, buffer) = wait_for(ring);
    (outcome, buffer.expect("a transfer holds its buffer"))
}

fn wait_for_send(ring: &mut RingCore) -> (io::Result<usize>, Vec<Buffer>) {
    let ready = wait_next_for(ring, "send");
    let (outcome, held) = ring.take_result(ready.op_id).expect("stored result");
    let Held::Ranges(ranges) = held else {
        panic!("a send holds its ranges");
    };
    (
        outcome,
        ranges.into_iter().map(Transfer::into_buffer).collect(),
    )
}

fn wait_next_for(ring: &mut RingCore, what: &str) -> super::ReadyOp {
    const LIMIT: Duration = Duration::from_secs(2);
    match ring.wait_next_within(LIMIT) {
        Ok(ready) => ready,
        Err(WaitError::Io(err)) if err.raw_os_error() == Some(libc::ETIME) => {
            panic!("timed out waiting for {what} after {LIMIT:?}");
        }
        Err(err) => panic!("{what}: {err}"),
    }
}

#[test]
fn wait_next_within_times_out_while_a_longer_sleep_is_in_flight() {
    let mut ring = test_ring();
    ring.schedule_sleep(Duration::from_secs(30), WAITER)
        .expect("sleep");
    let started = Instant::now();
    let err = ring
        .wait_next_within(Duration::from_millis(200))
        .expect_err("timeout");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "wait ran too long"
    );
    let WaitError::Io(io_err) = err else {
        panic!("expected a timeout, got {err}");
    };
    assert_eq!(io_err.raw_os_error(), Some(libc::ETIME));
}

#[test]
fn wait_next_is_idle_when_nothing_is_in_flight() {
    let mut ring = test_ring();
    assert!(matches!(ring.wait_next(), Err(WaitError::Idle)));
}

#[test]
fn register_checkout_give_back_and_unregister_a_region() {
    let mut ring = test_ring();
    let id = ring.register_region(test_spec()).expect("register");
    assert_eq!(ring.free_buffers(id).expect("free"), 4);
    let buffer = ring.checkout(id).expect("checkout");
    assert_eq!(ring.free_buffers(id).expect("free"), 3);
    ring.give_back(buffer).expect("give_back");
    assert_eq!(ring.free_buffers(id).expect("free"), 4);
    ring.unregister_region(id).expect("unregister");
    assert_eq!(
        ring.checkout(id).expect_err("unregistered"),
        CheckoutError::UnknownRegion
    );
}

/// A read of `buffer`'s whole length on `ring`, which does not own it.
fn read_refused_with_efault(ring: &mut RingCore, buffer: Buffer) -> Buffer {
    let file = tempfile::tempfile().expect("tempfile");
    file.set_len(4096).expect("set_len");
    ring.schedule_transfer(
        Direction::Read,
        file.as_raw_fd(),
        Offset::At(0),
        Issue::Inline,
        Transfer::whole(buffer),
        WAITER,
    )
    .expect("read");
    let (outcome, buffer) = wait_for_transfer(ring);
    let err = outcome.expect_err("the kernel refuses it");
    assert_eq!(err.raw_os_error(), Some(libc::EFAULT));
    buffer
}

/// A buffer's type does not tie it to one ring, so this slot holds other
/// memory. The kernel is what keeps the transfer out of it.
#[test]
fn a_buffer_of_another_ring_gets_efault_over_a_registered_slot() {
    let mut owner = test_ring();
    let region = owner.register_region(test_spec()).expect("register");
    let mut ring = test_ring();
    ring.register_region(test_spec()).expect("register");
    let buffer = owner.checkout(region).expect("checkout");
    let buffer = read_refused_with_efault(&mut ring, buffer);
    owner.give_back(buffer).expect("give_back");
}

#[test]
fn a_buffer_of_another_ring_gets_efault_over_an_empty_slot() {
    let mut owner = test_ring();
    let region = owner.register_region(test_spec()).expect("register");
    let mut ring = test_ring();
    let buffer = owner.checkout(region).expect("checkout");
    let buffer = read_refused_with_efault(&mut ring, buffer);
    owner.give_back(buffer).expect("give_back");
}

/// What the kernel reaches stays registered for as long as a transfer holds a
/// buffer of it.
#[test]
fn a_region_with_a_buffer_in_flight_stays_registered() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    let (reader, writer) = io::pipe().expect("pipe");
    let buffer = ring.checkout(region).expect("checkout");
    ring.schedule_transfer(
        Direction::Read,
        reader.as_raw_fd(),
        Offset::Stream,
        Issue::Inline,
        Transfer::whole(buffer),
        WAITER,
    )
    .expect("read");
    assert!(matches!(
        ring.unregister_region(region),
        Err(RegionError::Busy)
    ));
    drop(writer);
    let (outcome, buffer) = wait_for_transfer(&mut ring);
    assert!(matches!(outcome, Ok(0)));
    ring.give_back(buffer).expect("give_back");
    ring.unregister_region(region).expect("idle region");
}

/// A read in flight holds its region in its slot: a kernel that looks the
/// slot up again on a retry would fail it.
#[test]
fn retire_region_refuses_a_fixed_read_in_flight() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    let (reader, mut writer) = io::pipe().expect("pipe");
    let buffer = ring.checkout(region).expect("checkout");
    ring.schedule_transfer(
        Direction::Read,
        reader.as_raw_fd(),
        Offset::Stream,
        Issue::Inline,
        Transfer::whole(buffer),
        WAITER,
    )
    .expect("read");
    assert!(matches!(ring.retire_region(region), Err(RegionError::Busy)));
    writer.write_all(b"retired").expect("write");
    let (outcome, buffer) = wait_for_transfer(&mut ring);
    assert_eq!(outcome.expect("read"), 7);
    // Done in the kernel, so the region retires while the buffer is out.
    ring.retire_region(region).expect("retire");
    assert_eq!(ring.retired_regions(), 1);
    assert_eq!(
        ring.checkout(region).expect_err("retired"),
        CheckoutError::UnknownRegion
    );
    let reused = ring.register_region(test_spec()).expect("slot reused");
    assert_eq!(reused.slot, region.slot);
    assert_eq!(&buffer.as_slice()[..7], b"retired");
    ring.give_back(buffer).expect("give_back");
    assert_eq!(ring.retired_regions(), 0);
    ring.unregister_region(reused)
        .expect("the new region is idle");
}

/// Write zeros to `socket` until its send buffer is full, and return how
/// many went.
fn fill_send_buffer(socket: &std::os::unix::net::UnixStream) -> usize {
    socket.set_nonblocking(true).expect("nonblocking");
    let chunk = [0u8; 4096];
    let mut filled = 0;
    loop {
        match (&*socket).write(&chunk) {
            Ok(written) => filled += written,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill the send buffer: {error}"),
        }
    }
    socket.set_nonblocking(false).expect("blocking");
    filled
}

/// Read `skip` bytes from `peer` and then `len` more, which come back.
fn drain_after(peer: &mut std::os::unix::net::UnixStream, skip: usize, len: usize) -> Vec<u8> {
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut bytes = vec![0u8; skip + len];
    peer.read_exact(&mut bytes)
        .expect("the peer reads the filler and the send within 5 s");
    bytes.split_off(skip)
}

/// A send reaches its buffers by address, so their region may retire under
/// it and its slot take another region.
#[test]
fn a_send_in_flight_outlives_its_retired_region() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    let (mut peer, local) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let filled = fill_send_buffer(&local);
    let mut buffer = ring.checkout(region).expect("checkout");
    buffer.as_mut_slice()[..4].copy_from_slice(b"tail");
    let range = Transfer::new(buffer, 0, 4).expect("range");
    ring.schedule_send(local.as_raw_fd(), vec![range], WAITER)
        .expect("send");
    ring.retire_region(region).expect("retire under a send");
    let reused = ring.register_region(test_spec()).expect("slot reused");
    let mut other = ring.checkout(reused).expect("checkout");
    other.as_mut_slice()[..4].copy_from_slice(b"XXXX");
    let reader = thread::spawn(move || drain_after(&mut peer, filled, 4));
    let (outcome, buffers) = wait_for_send(&mut ring);
    let tail = join_within(reader, Duration::from_secs(5), "the peer's reader")
        .expect("the reader did not panic");
    assert_eq!(
        &tail, b"tail",
        "the send carried the retired region's bytes"
    );
    assert_eq!(outcome.expect("send"), 4);
    for buffer in buffers {
        ring.give_back(buffer).expect("give_back");
    }
    assert_eq!(ring.retired_regions(), 0);
    ring.give_back(other).expect("give_back");
}

/// A receive reaches its buffer by address, as a send does, so its region
/// may retire under it and its slot take another region.
#[test]
fn a_receive_in_flight_outlives_its_retired_region() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    let (mut peer, local) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let buffer = ring.checkout(region).expect("checkout");
    let range = Transfer::new(buffer, 3, 8).expect("range");
    ring.schedule_receive(local.as_raw_fd(), range, WAITER)
        .expect("receive");
    ring.retire_region(region).expect("retire under a receive");
    let reused = ring.register_region(test_spec()).expect("slot reused");
    assert_eq!(reused.slot, region.slot);
    peer.write_all(b"received").expect("write");
    let (outcome, buffer) = wait_for_transfer(&mut ring);
    assert_eq!(outcome.expect("receive"), 8);
    assert_eq!(&buffer.as_slice()[3..11], b"received");
    assert_eq!(ring.retired_regions(), 1);
    ring.give_back(buffer).expect("give_back");
    assert_eq!(ring.retired_regions(), 0);
    ring.unregister_region(reused)
        .expect("the new region is idle");
}

/// A receive waits for all its bytes, so it completes short only when the
/// peer closes, with what the peer sent.
#[test]
fn a_receive_completes_short_when_the_peer_closes() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    let (mut peer, local) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    peer.write_all(b"part").expect("write");
    drop(peer);
    let buffer = ring.checkout(region).expect("checkout");
    ring.schedule_receive(local.as_raw_fd(), Transfer::whole(buffer), WAITER)
        .expect("receive");
    let (outcome, buffer) = wait_for_transfer(&mut ring);
    assert_eq!(outcome.expect("receive"), 4);
    assert_eq!(&buffer.as_slice()[..4], b"part");
    ring.give_back(buffer).expect("give_back");
}

#[test]
fn retire_region_frees_an_idle_region_at_once() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    ring.retire_region(region).expect("retire");
    assert_eq!(ring.retired_regions(), 0);
    assert!(matches!(
        ring.retire_region(region),
        Err(RegionError::UnknownRegion)
    ));
}

#[test]
fn write_at_then_read_at_round_trips_file_bytes() {
    let mut ring = test_ring();
    let id = ring.register_region(test_spec()).expect("register");
    for issue in [Issue::Inline, Issue::Worker] {
        let file = tempfile::tempfile().expect("tempfile");
        let mut buffer = ring.checkout(id).expect("checkout");
        buffer.as_mut_slice()[..5].copy_from_slice(b"hello");
        let transfer = Transfer::new(buffer, 0, 5).expect("transfer");
        ring.schedule_transfer(
            Direction::Write,
            file.as_raw_fd(),
            Offset::At(0),
            issue,
            transfer,
            WAITER,
        )
        .expect("write");
        let (outcome, buffer) = wait_for_transfer(&mut ring);
        assert!(matches!(outcome, Ok(5)));
        ring.give_back(buffer).expect("give_back");

        let buffer = ring.checkout(id).expect("checkout");
        let transfer = Transfer::new(buffer, 0, 5).expect("transfer");
        ring.schedule_transfer(
            Direction::Read,
            file.as_raw_fd(),
            Offset::At(0),
            issue,
            transfer,
            WAITER,
        )
        .expect("read");
        let (outcome, buffer) = wait_for_transfer(&mut ring);
        assert!(matches!(outcome, Ok(5)));
        assert_eq!(&buffer.as_slice()[..5], b"hello");
        ring.give_back(buffer).expect("give_back");
    }
}

#[test]
fn stream_write_then_read_on_a_pipe() {
    let mut ring = test_ring();
    let id = ring.register_region(test_spec()).expect("register");
    let (mut reader, writer) = io::pipe().expect("pipe");
    let mut buffer = ring.checkout(id).expect("checkout");
    buffer.as_mut_slice()[..4].copy_from_slice(b"ping");
    let transfer = Transfer::new(buffer, 0, 4).expect("transfer");
    ring.schedule_transfer(
        Direction::Write,
        writer.as_raw_fd(),
        Offset::Stream,
        Issue::Inline,
        transfer,
        WAITER,
    )
    .expect("write");
    let (outcome, buffer) = wait_for_transfer(&mut ring);
    assert!(matches!(outcome, Ok(4)));
    ring.give_back(buffer).expect("give_back");

    let mut got = [0u8; 4];
    reader.read_exact(&mut got).expect("read pipe");
    assert_eq!(&got, b"ping");
}

/// The range of a transfer starts inside a buffer that is not the first of its
/// region, as a resumed short transfer does.
#[test]
fn a_transfer_moves_bytes_at_its_offset_into_the_buffer() {
    let mut ring = test_ring();
    let id = ring.register_region(test_spec()).expect("register");
    let file = tempfile::tempfile().expect("tempfile");
    let first = ring.checkout(id).expect("first");
    let mut buffer = ring.checkout(id).expect("second");
    assert_ne!(buffer.index(), 0, "the region hands out other buffers too");
    buffer.as_mut_slice()[..9].copy_from_slice(b"xxxhelloy");
    let transfer = Transfer::new(buffer, 3, 5).expect("transfer");
    ring.schedule_transfer(
        Direction::Write,
        file.as_raw_fd(),
        Offset::At(0),
        Issue::Inline,
        transfer,
        WAITER,
    )
    .expect("write");
    let (outcome, mut buffer) = wait_for_transfer(&mut ring);
    assert!(matches!(outcome, Ok(5)));
    assert_eq!(file.metadata().expect("metadata").len(), 5);

    buffer.as_mut_slice()[..9].fill(0);
    let transfer = Transfer::new(buffer, 2, 5).expect("transfer");
    ring.schedule_transfer(
        Direction::Read,
        file.as_raw_fd(),
        Offset::At(0),
        Issue::Inline,
        transfer,
        WAITER,
    )
    .expect("read");
    let (outcome, buffer) = wait_for_transfer(&mut ring);
    assert!(matches!(outcome, Ok(5)));
    assert_eq!(&buffer.as_slice()[..9], b"\0\0hello\0\0");
    ring.give_back(buffer).expect("give_back");
    ring.give_back(first).expect("give_back");
}

/// Headers and data come from regions of their own, and each range may start
/// inside its buffer, as a resumed send's does.
#[test]
fn a_send_writes_its_ranges_in_order() {
    let mut ring = test_ring();
    let headers = ring
        .register_region(RegionSpec::new(48, 2, 16).expect("spec"))
        .expect("headers");
    let data = ring.register_region(test_spec()).expect("data");
    let (mut peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let mut header = ring.checkout(headers).expect("header");
    header.as_mut_slice()[..6].copy_from_slice(b"xhead:");
    let mut payload = ring.checkout(data).expect("payload");
    payload.as_mut_slice()[..7].copy_from_slice(b"payload");
    let mut next = ring.checkout(headers).expect("next header");
    next.as_mut_slice()[..5].copy_from_slice(b":next");
    let ranges = vec![
        Transfer::new(header, 1, 5).expect("first"),
        Transfer::new(payload, 0, 7).expect("second"),
        Transfer::new(next, 0, 5).expect("third"),
    ];
    ring.schedule_send(socket.as_raw_fd(), ranges, WAITER)
        .expect("send");
    let (outcome, buffers) = wait_for_send(&mut ring);
    assert!(matches!(outcome, Ok(17)));
    let regions: Vec<_> = buffers.iter().map(Buffer::region).collect();
    assert_eq!(regions, [headers, data, headers]);
    for buffer in buffers {
        ring.give_back(buffer).expect("give_back");
    }
    let mut got = [0u8; 17];
    peer.read_exact(&mut got).expect("read peer");
    assert_eq!(&got, b"head:payload:next");
}

#[test]
fn a_send_to_a_closed_peer_fails_and_returns_every_buffer() {
    let mut ring = test_ring();
    let id = ring.register_region(test_spec()).expect("register");
    let (peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    drop(peer);
    let ranges = (0..3)
        .map(|_| Transfer::new(ring.checkout(id).expect("buffer"), 0, 1).expect("range"))
        .collect();
    ring.schedule_send(socket.as_raw_fd(), ranges, WAITER)
        .expect("send");
    let (outcome, buffers) = wait_for_send(&mut ring);
    let err = outcome.expect_err("the peer is gone");
    assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
    assert_eq!(buffers.len(), 3);
    for buffer in buffers {
        ring.give_back(buffer).expect("give_back");
    }
    assert_eq!(ring.free_buffers(id).expect("free"), 4);
}

#[test]
fn a_send_of_no_ranges_or_too_many_is_refused_with_its_ranges() {
    let mut ring = test_ring();
    let (_peer, socket) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let refused = ring
        .schedule_send(socket.as_raw_fd(), Vec::new(), WAITER)
        .expect_err("no ranges");
    assert_eq!(refused.error.raw_os_error(), Some(libc::EINVAL));
    assert!(matches!(refused.held, Held::Ranges(ref ranges) if ranges.is_empty()));
    let id = ring
        .register_region(RegionSpec::new(1, MAX_SEND_RANGES + 1, 1).expect("spec"))
        .expect("register");
    let ranges = (0..=MAX_SEND_RANGES)
        .map(|_| Transfer::whole(ring.checkout(id).expect("buffer")))
        .collect();
    let refused = ring
        .schedule_send(socket.as_raw_fd(), ranges, WAITER)
        .expect_err("too many ranges");
    assert_eq!(refused.error.raw_os_error(), Some(libc::EINVAL));
    let Held::Ranges(ranges) = refused.held else {
        panic!("a refused send gives its ranges back");
    };
    assert_eq!(ranges.len(), MAX_SEND_RANGES + 1);
    for range in ranges {
        ring.give_back(range.into_buffer()).expect("give_back");
    }
    assert_eq!(ring.free_buffers(id).expect("free"), MAX_SEND_RANGES + 1);
}

#[test]
fn pipe_read_can_complete_short() {
    let mut ring = test_ring();
    let id = ring.register_region(test_spec()).expect("register");
    let (reader, mut writer) = io::pipe().expect("pipe");
    writer.write_all(b"abcd").expect("write");
    drop(writer);
    let buffer = ring.checkout(id).expect("checkout");
    let transfer = Transfer::new(buffer, 0, 16).expect("transfer");
    ring.schedule_transfer(
        Direction::Read,
        reader.as_raw_fd(),
        Offset::Stream,
        Issue::Inline,
        transfer,
        WAITER,
    )
    .expect("read");
    let (outcome, buffer) = wait_for_transfer(&mut ring);
    assert!(matches!(outcome, Ok(4)));
    assert_eq!(&buffer.as_slice()[..4], b"abcd");
    ring.give_back(buffer).expect("give_back");
}

#[test]
fn fsync_event_is_success_with_no_buffers() {
    let mut ring = test_ring();
    let file = tempfile::tempfile().expect("tempfile");
    ring.schedule_fsync(file.as_raw_fd(), WAITER)
        .expect("fsync");
    let (outcome, buffer) = wait_for(&mut ring);
    assert!(matches!(outcome, Ok(0)));
    assert!(buffer.is_none());
}

#[test]
fn fallocate_punch_hole_event_is_success_with_no_buffers() {
    let mut ring = test_ring();
    let mut file = tempfile::tempfile().expect("tempfile");
    file.write_all(&[0xABu8; 4096]).expect("write");
    let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    ring.schedule_fallocate(file.as_raw_fd(), 0, 4096, mode, WAITER)
        .expect("fallocate");
    let (outcome, buffer) = wait_for(&mut ring);
    assert!(matches!(outcome, Ok(0)));
    assert!(buffer.is_none());
    file.seek(SeekFrom::Start(0)).expect("seek");
    let mut got = [0xFFu8; 4096];
    file.read_exact(&mut got).expect("read");
    assert_eq!(got, [0u8; 4096]);
}

#[test]
fn close_event_is_success_and_carries_no_descriptor() {
    let mut ring = test_ring();
    let owned = OwnedFd::from(tempfile::tempfile().expect("tempfile"));
    ring.schedule_close(owned, WAITER).expect("close");
    let (outcome, buffer) = wait_for(&mut ring);
    assert!(matches!(outcome, Ok(0)));
    assert!(buffer.is_none());
}

#[test]
fn abort_fsync_delivers_one_event_and_no_buffers() {
    let mut ring = test_ring();
    let file = tempfile::tempfile().expect("tempfile");
    let op_id = ring
        .schedule_fsync(file.as_raw_fd(), WAITER)
        .expect("fsync");
    ring.abort(op_id).expect("abort");
    let (outcome, buffer) = wait_for(&mut ring);
    match outcome {
        Ok(0) => {}
        Err(err) => assert_canceled(&err),
        other => panic!("expected fsync outcome, got {other:?}"),
    }
    assert!(buffer.is_none());
}

#[test]
fn abort_fallocate_delivers_one_event_and_no_buffers() {
    let mut ring = test_ring();
    let file = tempfile::tempfile().expect("tempfile");
    let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    let op_id = ring
        .schedule_fallocate(file.as_raw_fd(), 0, 4096, mode, WAITER)
        .expect("fallocate");
    ring.abort(op_id).expect("abort");
    let (outcome, buffer) = wait_for(&mut ring);
    match outcome {
        Ok(0) => {}
        Err(err) => assert_canceled(&err),
        other => panic!("expected fallocate outcome, got {other:?}"),
    }
    assert!(buffer.is_none());
}

#[test]
fn sleep_event_arrives_after_the_duration() {
    let mut ring = test_ring();
    ring.schedule_sleep(Duration::from_millis(1), WAITER)
        .expect("sleep");
    let (outcome, buffer) = wait_for(&mut ring);
    assert!(matches!(outcome, Ok(0)));
    assert!(buffer.is_none());
}

#[test]
fn failed_write_still_returns_its_buffers() {
    let mut ring = test_ring();
    let id = ring.register_region(test_spec()).expect("register");
    let path = tempfile::NamedTempFile::new().expect("named");
    let read_only = std::fs::File::open(path.path()).expect("read-only");
    let mut buffer = ring.checkout(id).expect("checkout");
    buffer.as_mut_slice()[0] = 1;
    let transfer = Transfer::new(buffer, 0, 1).expect("transfer");
    ring.schedule_transfer(
        Direction::Write,
        read_only.as_raw_fd(),
        Offset::At(0),
        Issue::Inline,
        transfer,
        WAITER,
    )
    .expect("schedule");
    let (outcome, buffer) = wait_for_transfer(&mut ring);
    assert!(outcome.is_err());
    ring.give_back(buffer).expect("give_back");
}

#[test]
fn drop_drains_in_flight_sleep_without_panic() {
    let mut ring = test_ring();
    ring.schedule_sleep(Duration::from_millis(20), WAITER)
        .expect("sleep");
    drop(ring);
}

fn assert_canceled(err: &io::Error) {
    assert_eq!(err.raw_os_error(), Some(libc::ECANCELED));
}

#[test]
fn abort_sleep_before_it_expires() {
    let mut ring = test_ring();
    let op_id = ring
        .schedule_sleep(Duration::from_secs(30), WAITER)
        .expect("sleep");
    ring.abort(op_id).expect("abort");
    let started = Instant::now();
    let (outcome, buffer) = wait_for(&mut ring);
    assert!(started.elapsed() < Duration::from_secs(5));
    match outcome {
        Err(err) => assert_canceled(&err),
        other => panic!("expected ECANCELED sleep, got {other:?}"),
    }
    assert!(buffer.is_none());
}

#[test]
fn abort_blocking_pipe_read_returns_buffers() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    let (reader, _writer) = io::pipe().expect("pipe");
    let buffer = ring.checkout(region).expect("checkout");
    let transfer = Transfer::new(buffer, 0, 16).expect("transfer");
    let op_id = ring
        .schedule_transfer(
            Direction::Read,
            reader.as_raw_fd(),
            Offset::Stream,
            Issue::Inline,
            transfer,
            WAITER,
        )
        .expect("read");
    ring.abort(op_id).expect("abort");
    let (outcome, buffer) = wait_for_transfer(&mut ring);
    match outcome {
        Err(err) => assert_canceled(&err),
        other => panic!("expected ECANCELED read, got {other:?}"),
    }
    ring.give_back(buffer).expect("give_back");
}

#[test]
fn abort_file_write_still_returns_buffers() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    for issue in [Issue::Inline, Issue::Worker] {
        let file = tempfile::tempfile().expect("tempfile");
        let mut buffer = ring.checkout(region).expect("checkout");
        buffer.as_mut_slice()[..4].copy_from_slice(b"abcd");
        let transfer = Transfer::new(buffer, 0, 4).expect("transfer");
        let op_id = ring
            .schedule_transfer(
                Direction::Write,
                file.as_raw_fd(),
                Offset::At(0),
                issue,
                transfer,
                WAITER,
            )
            .expect("write");
        ring.abort(op_id).expect("abort");
        let (outcome, buffer) = wait_for_transfer(&mut ring);
        match &outcome {
            Ok(_) => {}
            Err(err) => assert_canceled(err),
        }
        ring.give_back(buffer).expect("give_back");
    }
}

#[test]
fn the_worker_cap_reads_back_and_returns_the_cap_before() {
    let mut ring = test_ring();
    let three = NonZeroU32::new(3).expect("non-zero");
    let five = NonZeroU32::new(5).expect("non-zero");
    ring.set_max_workers(three).expect("set 3");
    assert_eq!(ring.max_workers().expect("read"), 3);
    assert_eq!(ring.set_max_workers(five).expect("set 5"), 3);
    assert_eq!(ring.max_workers().expect("read"), 5);
}

#[test]
fn abort_stale_opid_errors() {
    let mut ring = test_ring();
    assert!(matches!(
        ring.abort(OpId::from_parts(0, 0)),
        Err(AbortError::Unknown)
    ));
    let first = ring
        .schedule_sleep(Duration::from_millis(1), WAITER)
        .expect("first");
    let _ = wait_for(&mut ring);
    assert!(matches!(ring.abort(first), Err(AbortError::Unknown)));

    let _second = ring
        .schedule_sleep(Duration::from_millis(1), WAITER)
        .expect("second");
    assert!(matches!(ring.abort(first), Err(AbortError::Unknown)));
    let (outcome, _) = wait_for(&mut ring);
    assert!(matches!(outcome, Ok(0)));
}

#[test]
fn abort_one_of_two_sleeps() {
    let mut ring = test_ring();
    let first = ring
        .schedule_sleep(Duration::from_secs(30), WAITER)
        .expect("first");
    let _second = ring
        .schedule_sleep(Duration::from_millis(1), WAITER)
        .expect("second");
    ring.abort(first).expect("abort first");
    let mut saw_canceled = false;
    let mut saw_ok = false;
    for _ in 0..2 {
        let (outcome, _) = wait_for(&mut ring);
        match outcome {
            Ok(0) => saw_ok = true,
            Err(err) => {
                assert_canceled(&err);
                saw_canceled = true;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(saw_canceled && saw_ok);
}

#[test]
fn drop_after_abort_without_wait_next_does_not_panic() {
    let mut ring = test_ring();
    let op_id = ring
        .schedule_sleep(Duration::from_millis(50), WAITER)
        .expect("sleep");
    ring.abort(op_id).expect("abort");
    drop(ring);
}

/// Submit a read of `reader` that stays in flight while the pipe is empty.
///
/// Submits at once: pushing into a full queue waits for a completion, and
/// these reads never complete on their own.
fn submit_blocked_read(ring: &mut RingCore, region: BufferRegionId, reader: &PipeReader) {
    let buffer = ring.checkout(region).expect("checkout");
    let transfer = Transfer::new(buffer, 0, 16).expect("transfer");
    ring.schedule_transfer(
        Direction::Read,
        reader.as_raw_fd(),
        Offset::Stream,
        Issue::Inline,
        transfer,
        WAITER,
    )
    .expect("read");
    ring.enter(0).expect("submit");
}

#[test]
fn drop_drains_in_flight_transfer_without_panic() {
    const LIMIT: Duration = Duration::from_secs(5);
    let worker = thread::spawn(|| {
        let mut ring = test_ring();
        let region = ring.register_region(test_spec()).expect("register");
        let (reader, _writer) = io::pipe().expect("pipe");
        submit_blocked_read(&mut ring, region, &reader);
        drop(ring);
    });
    join_within(worker, LIMIT, "ring drop").expect("ring drop panicked");
}

#[test]
fn drop_after_failed_enter_leaks_without_panic() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    let (reader, _writer) = io::pipe().expect("pipe");
    submit_blocked_read(&mut ring, region, &reader);
    ring.raw.fail_enter = true;
    drop(ring);
}

/// One more in-flight read than the queue has slots, so the last abort has
/// to enter, and that enter fails.
#[test]
fn drop_after_failed_abort_leaks_without_panic() {
    const SQ_ENTRIES: u32 = 2;
    let mut ring = RingCore::new(SQ_ENTRIES, 1).expect("RingCore::new");
    let region = ring.register_region(test_spec()).expect("register");
    let (reader, _writer) = io::pipe().expect("pipe");
    for _ in 0..=SQ_ENTRIES {
        submit_blocked_read(&mut ring, region, &reader);
    }
    ring.raw.fail_enter = true;
    drop(ring);
}

#[test]
fn second_abort_of_live_opid_is_ok() {
    let mut ring = test_ring();
    let op_id = ring
        .schedule_sleep(Duration::from_secs(30), WAITER)
        .expect("sleep");
    ring.abort(op_id).expect("first");
    ring.abort(op_id).expect("second");
    let (outcome, _) = wait_for(&mut ring);
    match outcome {
        Err(err) => assert_canceled(&err),
        other => panic!("expected ECANCELED, got {other:?}"),
    }
}

/// More sleeps than the slab's first allocation, with no wait between them.
/// Each sleep's SQE points at a `Timespec`, and the kernel reads none of them
/// until the slab has grown, so growing must leave them in place.
#[test]
fn sleeps_queued_across_slab_growth_all_complete() {
    const COUNT: usize = 32;
    let mut ring = RingCore::new(COUNT as u32, 1).expect("RingCore::new");
    for _ in 0..COUNT {
        ring.schedule_sleep(Duration::from_millis(1), WAITER)
            .expect("sleep");
    }
    assert_eq!(ring.raw.queued_sqes(), COUNT);
    for _ in 0..COUNT {
        let (outcome, buffer) = wait_for(&mut ring);
        assert!(matches!(outcome, Ok(0)));
        assert!(buffer.is_none());
    }
}

/// Growing the slab moves each read's handle, not the memory its SQE names.
#[test]
fn pipe_reads_past_initial_slab_capacity_all_complete() {
    let mut ring = test_ring();
    let spec = RegionSpec::new(64, 32, 64).expect("spec");
    let id = ring.register_region(spec).expect("register");
    let (reader, mut writer) = io::pipe().expect("pipe");
    const COUNT: usize = 32;
    let payload: Vec<u8> = (0..COUNT).map(|index| index as u8).collect();
    writer.write_all(&payload).expect("fill");
    drop(writer);
    for _ in 0..COUNT {
        let buffer = ring.checkout(id).expect("checkout");
        let transfer = Transfer::new(buffer, 0, 1).expect("transfer");
        ring.schedule_transfer(
            Direction::Read,
            reader.as_raw_fd(),
            Offset::Stream,
            Issue::Inline,
            transfer,
            WAITER,
        )
        .expect("read");
    }
    let mut got = Vec::new();
    for _ in 0..COUNT {
        let (outcome, buffer) = wait_for_transfer(&mut ring);
        assert!(
            matches!(outcome, Ok(1)),
            "expected one byte, got {outcome:?}"
        );
        got.push(buffer.as_slice()[0]);
        ring.give_back(buffer).expect("give_back");
    }
    assert_eq!(got, payload);
}

#[test]
fn abort_for_waiter_cancels_only_that_waiter() {
    let mut ring = test_ring();
    let held = ring
        .schedule_sleep(Duration::from_secs(30), 3)
        .expect("held");
    let other = ring
        .schedule_sleep(Duration::from_millis(1), 8)
        .expect("other");
    ring.abort_for_waiter(3);
    ring.abort(held).expect("second abort is ok");
    let mut saw_held = false;
    let mut saw_other = false;
    for _ in 0..2 {
        let ready = wait_next_for(&mut ring, "event");
        let (outcome, _) = ring.take_result(ready.op_id).expect("result");
        if ready.op_id == held {
            saw_held = true;
            match outcome {
                Err(err) => assert_canceled(&err),
                other => panic!("expected cancel, got {other:?}"),
            }
        } else {
            assert_eq!(ready.op_id, other);
            saw_other = true;
            assert!(matches!(outcome, Ok(0)));
        }
    }
    assert!(saw_held && saw_other);
    assert!(matches!(ring.abort(held), Err(AbortError::Unknown)));
}

/// An abort that finds the submission queue full only has to make room. The
/// queued reads are idle, so waiting for a completion would never return.
#[test]
fn abort_on_a_full_queue_does_not_wait_for_a_completion() {
    const SQ_ENTRIES: u32 = 2;
    const LIMIT: Duration = Duration::from_secs(5);
    let worker = thread::spawn(|| {
        let mut ring = RingCore::new(SQ_ENTRIES, 1).expect("RingCore::new");
        let region = ring.register_region(test_spec()).expect("register");
        let (reader, _writer) = io::pipe().expect("pipe");
        let mut op_ids = Vec::new();
        for _ in 0..SQ_ENTRIES {
            let buffer = ring.checkout(region).expect("checkout");
            let transfer = Transfer::new(buffer, 0, 16).expect("transfer");
            let op_id = ring
                .schedule_transfer(
                    Direction::Read,
                    reader.as_raw_fd(),
                    Offset::Stream,
                    Issue::Inline,
                    transfer,
                    WAITER,
                )
                .expect("read");
            op_ids.push(op_id);
        }
        ring.abort(op_ids[0]).expect("abort");
        drop(ring);
    });
    join_within(worker, LIMIT, "abort").expect("abort panicked");
}

/// The kernel stops a batch at an entry it rejects while preparing it. The
/// entries behind that one must still be consumed by the same flush.
#[test]
fn a_rejected_entry_leaves_nothing_queued_after_a_flush() {
    const READS: usize = 3;
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    let file = tempfile::tempfile().expect("tempfile");
    file.set_len(4096).expect("set_len");
    // `Duration::MAX` is a negative `tv_sec` to the kernel, which refuses it.
    ring.schedule_sleep(Duration::MAX, WAITER).expect("sleep");
    for _ in 0..READS {
        let buffer = ring.checkout(region).expect("checkout");
        ring.schedule_transfer(
            Direction::Read,
            file.as_raw_fd(),
            Offset::At(0),
            Issue::Inline,
            Transfer::whole(buffer),
            WAITER,
        )
        .expect("read");
    }
    assert_eq!(ring.raw.queued_sqes(), READS + 1);
    ring.flush().expect("flush");
    assert_eq!(ring.raw.queued_sqes(), 0);
    for _ in 0..=READS {
        if let (_outcome, Some(buffer)) = wait_for(&mut ring) {
            ring.give_back(buffer).expect("give_back");
        }
    }
}

#[test]
fn drop_leaks_a_region_with_a_buffer_out() {
    let mut ring = test_ring();
    let region = ring.register_region(test_spec()).expect("register");
    let mut buffer = ring.checkout(region).expect("checkout");
    drop(ring);
    let len = buffer.len();
    buffer.as_mut_slice()[len - 1] = 0x5A;
    assert_eq!(buffer.as_slice()[len - 1], 0x5A);
    // No ring is left to take it back, and dropping it panics.
    std::mem::forget(buffer);
}

const LIMIT: Duration = Duration::from_secs(10);

fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let near = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let (far, _) = listener.accept().expect("accept");
    far.set_read_timeout(Some(LIMIT)).expect("read timeout");
    (near, far)
}

/// Let `near` take a whole region at once, while `far` takes little unread.
fn take_much_send_little(near: &TcpStream, far: &TcpStream) {
    for (socket, option, bytes) in [
        (near, libc::SO_SNDBUF, 4 * ZERO_COPY_REGION as libc::c_int),
        (far, libc::SO_RCVBUF, 64 * 1024),
    ] {
        // SAFETY: the option takes one `c_int`, which outlives the call.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const bytes).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
    }
}

const ZERO_COPY_REGION: usize = 256 * 1024;

/// A ring with one region of one buffer.
fn zero_copy_ring() -> (RingCore, BufferRegionId) {
    let mut ring = RingCore::new(8, 2).expect("ring");
    let region = ring
        .register_region(RegionSpec::aligned(ZERO_COPY_REGION, 1).expect("spec"))
        .expect("region");
    (ring, region)
}

/// Send the region's one buffer, filled with `byte`, and take the result.
fn send_whole(
    ring: &mut RingCore,
    region: BufferRegionId,
    socket: &TcpStream,
    byte: u8,
    report: &CopyReport,
) -> io::Result<usize> {
    let mut buffer = ring.checkout(region).expect("checkout");
    buffer.as_mut_slice().fill(byte);
    let transfer = Transfer::whole(buffer);
    ring.note_zero_copy(&transfer);
    let id = ring
        .schedule_zero_copy(socket.as_raw_fd(), transfer, report.clone(), 7)
        .expect("schedule");
    let ready = ring.wait_next_within(LIMIT).expect("the send's result");
    assert_eq!(ready.op_id, id);
    let (value, held) = ring.take_result(id).expect("result");
    ring.return_held(held);
    value
}

fn wait_for_buffer(ring: &mut RingCore, region: BufferRegionId) {
    let deadline = Instant::now() + LIMIT;
    while ring.free_buffers(region).expect("region") == 0 {
        assert!(Instant::now() < deadline, "no notification came");
        ring.submit_and_harvest().expect("harvest");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_zero_copy_send_keeps_its_buffer_until_the_kernel_is_done_with_it() {
    let (mut ring, region) = zero_copy_ring();
    let (near, mut far) = tcp_pair();
    take_much_send_little(&near, &far);
    let report = CopyReport::default();
    for byte in 1..=3 {
        let sent = send_whole(&mut ring, region, &near, byte, &report);
        assert_eq!(sent.expect("sent"), ZERO_COPY_REGION);
        // The peer has not read, so most of the bytes still wait to be sent.
        thread::sleep(Duration::from_millis(20));
        ring.submit_and_harvest().expect("harvest");
        assert_eq!(ring.checkout(region).err(), Some(CheckoutError::Exhausted));
        assert_eq!(ring.zero_copy_buffers(region).expect("region"), 1);
        assert!(
            matches!(ring.wait_next(), Err(WaitError::Idle)),
            "no result is due"
        );
        let mut bytes = vec![0; ZERO_COPY_REGION];
        far.read_exact(&mut bytes).expect("read");
        assert!(bytes.iter().all(|read| *read == byte));
        wait_for_buffer(&mut ring, region);
        assert_eq!(ring.zero_copy_buffers(region).expect("region"), 0);
    }
    assert!(report.copied(), "loopback copies");
}

#[test]
fn a_failed_zero_copy_send_leaves_no_buffer_out() {
    let (mut ring, region) = zero_copy_ring();
    let (near, _far) = tcp_pair();
    near.shutdown(Shutdown::Write).expect("shutdown");
    let sent = send_whole(&mut ring, region, &near, 1, &CopyReport::default());
    assert_eq!(sent.expect_err("shut").raw_os_error(), Some(libc::EPIPE));
    wait_for_buffer(&mut ring, region);
    assert_eq!(ring.zero_copy_buffers(region).expect("region"), 0);
}

#[test]
fn a_retired_region_waits_for_its_zero_copy_send() {
    let (mut ring, region) = zero_copy_ring();
    let (near, mut far) = tcp_pair();
    take_much_send_little(&near, &far);
    send_whole(&mut ring, region, &near, 9, &CopyReport::default()).expect("sent");
    ring.retire_region(region).expect("retire");
    assert_eq!(ring.retired_regions(), 1);
    let mut bytes = vec![0; ZERO_COPY_REGION];
    far.read_exact(&mut bytes).expect("read");
    assert!(bytes.iter().all(|read| *read == 9));
    let deadline = Instant::now() + LIMIT;
    while ring.retired_regions() > 0 {
        assert!(Instant::now() < deadline, "no notification came");
        ring.submit_and_harvest().expect("harvest");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_dropped_ring_waits_for_no_peer_and_its_bytes_still_arrive() {
    let (near, mut far) = tcp_pair();
    take_much_send_little(&near, &far);
    let socket = near.try_clone().expect("clone");
    // The peer reads only once this has ended.
    let owner = thread::spawn(move || {
        let (mut ring, region) = zero_copy_ring();
        send_whole(&mut ring, region, &socket, 5, &CopyReport::default()).expect("sent");
    });
    join_within(owner, LIMIT, "the ring's drop").expect("owner");
    let mut bytes = vec![0; ZERO_COPY_REGION];
    far.read_exact(&mut bytes).expect("read");
    assert!(bytes.iter().all(|read| *read == 5));
}
