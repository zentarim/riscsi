use std::io;
use std::ptr::NonNull;
use std::time::Duration;

use io_uring::types::Timespec;

use super::{Held, MAX_SEND_RANGES, OpKind, PendingTable, outcome};
use crate::ring::OpId;
use crate::ring::buffer::{Buffer, BufferRegionId};
use crate::ring::transfer::Transfer;

/// Tests here do not tell waiters apart unless they say so.
const WAITER: usize = 0;

fn buffer(index: u32) -> Buffer {
    Buffer::new(BufferRegionId::new(0, 1), index, NonNull::dangling(), 16)
}

/// The index of `buffer`, which never came from a real region.
fn index_of(held: Held) -> u32 {
    let buffer = held.single().expect("a transfer holds its buffer");
    let index = buffer.index();
    std::mem::forget(buffer);
    index
}

#[test]
fn insert_and_take_return_the_buffer_and_outcome() {
    let mut table = PendingTable::new();
    assert!(table.is_empty());
    let op_id = table.insert_transfer(buffer(3), 7);
    assert_eq!(table.len(), 1);
    table.store_result(op_id.user_data(), 512);
    let ready = table.pop_ready().expect("ready");
    assert_eq!(ready.op_id, op_id);
    assert_eq!(ready.waiter, 7);
    let (outcome, held) = table.take_result(op_id).expect("stored");
    assert!(matches!(outcome, Ok(512)));
    assert_eq!(index_of(held), 3);
    assert!(table.is_empty());
    assert!(table.pop_ready().is_none());
}

#[test]
fn two_ops_are_kept_apart_by_user_data() {
    let mut table = PendingTable::new();
    let first = table.insert_transfer(buffer(0), 1);
    let (second, _) = table.insert_sleep(Timespec::from(Duration::from_millis(1)), 1);
    assert_ne!(first, second);
    table.store_result(second.user_data(), -libc::ETIME);
    let ready = table.pop_ready().expect("sleep ready");
    assert_eq!(ready.op_id, second);
    let (outcome, held) = table.take_result(second).expect("sleep");
    assert!(matches!(outcome, Ok(0)));
    assert!(matches!(held, Held::Nothing));
    table.store_result(first.user_data(), 16);
    let (outcome, held) = table.take_result(first).expect("write");
    assert!(matches!(outcome, Ok(16)));
    assert_eq!(index_of(held), 0);
}

#[test]
fn slots_are_reused_after_the_result_is_taken() {
    let mut table = PendingTable::new();
    let first = table.insert_plain(OpKind::Sleep, WAITER);
    table.store_result(first.user_data(), 0);
    let (outcome, _) = table.take_result(first).expect("first");
    assert!(outcome.is_ok());
    let second = table.insert_plain(OpKind::Sleep, WAITER);
    assert_eq!(first.index(), second.index());
    assert_ne!(first.user_data(), second.user_data());
    assert_eq!(table.len(), 1);
}

/// A late CQE of a slot's old record must not complete the record there now.
#[test]
fn a_stale_result_leaves_the_reused_slot_in_flight() {
    let mut table = PendingTable::new();
    let first = table.insert_plain(OpKind::Sleep, WAITER);
    table.store_result(first.user_data(), 0);
    let (outcome, _) = table.take_result(first).expect("first");
    assert!(outcome.is_ok());
    let second = table.insert_plain(OpKind::Sleep, WAITER);
    table.store_result(first.user_data(), 7);
    assert!(table.is_live(second));
    assert!(table.pop_ready().is_none());
    assert!(table.take_result(second).is_none());
}

#[test]
fn unknown_or_repeated_results_are_ignored() {
    let mut table = PendingTable::new();
    table.store_result(5, 0);
    table.store_result(u64::MAX, 0);
    assert!(table.pop_ready().is_none());
    let op_id = table.insert_transfer(buffer(2), WAITER);
    let user_data = op_id.user_data();
    table.store_result(user_data, 1);
    table.store_result(user_data, 99);
    let (outcome, held) = table.take_result(op_id).expect("first delivery");
    assert!(matches!(outcome, Ok(1)));
    assert_eq!(index_of(held), 2);
    assert!(table.take_result(op_id).is_none());
    assert!(table.is_empty());
}

#[test]
fn take_unsubmitted_returns_the_buffer_without_a_result() {
    let mut table = PendingTable::new();
    let op_id = table.insert_transfer(buffer(4), WAITER);
    let held = table.take_unsubmitted(op_id).expect("unsubmitted");
    assert_eq!(index_of(held), 4);
    assert!(table.is_empty());
    assert!(table.take_unsubmitted(op_id).is_none());
    table.store_result(op_id.user_data(), 1);
    assert!(table.pop_ready().is_none());
}

#[test]
fn negative_results_become_errno_errors() {
    let err = outcome(OpKind::Transfer, -libc::EIO).expect_err("read error");
    assert_eq!(err.raw_os_error(), Some(libc::EIO));

    let err = outcome(OpKind::Transfer, -libc::EPIPE).expect_err("write error");
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

    let err = outcome(OpKind::Sleep, -libc::ECANCELED).expect_err("sleep error");
    assert_eq!(err.raw_os_error(), Some(libc::ECANCELED));
}

#[test]
fn short_and_zero_transfers_are_successes() {
    assert!(matches!(outcome(OpKind::Transfer, 0), Ok(0)));
    assert!(matches!(outcome(OpKind::Transfer, 7), Ok(7)));
}

#[test]
fn only_a_sleep_treats_etime_as_success() {
    for kind in [
        OpKind::Transfer,
        OpKind::Fsync,
        OpKind::Fallocate,
        OpKind::Close,
        OpKind::FutexWait,
    ] {
        assert!(outcome(kind, 0).is_ok(), "{kind:?}");
        let expired = outcome(kind, -libc::ETIME).expect_err("expired");
        assert_eq!(expired.raw_os_error(), Some(libc::ETIME), "{kind:?}");
    }
}

#[test]
fn sleep_expiry_and_zero_are_successes() {
    assert!(matches!(outcome(OpKind::Sleep, -libc::ETIME), Ok(0)));
    assert!(matches!(outcome(OpKind::Sleep, 0), Ok(0)));
}

#[test]
fn only_a_futex_wait_treats_eagain_as_success() {
    assert!(matches!(outcome(OpKind::FutexWait, -libc::EAGAIN), Ok(0)));
    let canceled = outcome(OpKind::FutexWait, -libc::ECANCELED).expect_err("canceled");
    assert_eq!(canceled.raw_os_error(), Some(libc::ECANCELED));
    let fsync = outcome(OpKind::Fsync, -libc::EAGAIN).expect_err("fsync");
    assert_eq!(fsync.raw_os_error(), Some(libc::EAGAIN));
}

#[test]
fn a_futex_wait_slot_holds_its_word_past_its_cqe() {
    let mut table = PendingTable::new();
    let word = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let op_id = table.insert_futex_wait(std::sync::Arc::clone(&word), WAITER);
    assert_eq!(std::sync::Arc::strong_count(&word), 2);
    table.store_result(op_id.user_data(), 0);
    let (outcome, held) = table.take_result(op_id).expect("stored");
    assert!(outcome.is_ok());
    assert!(matches!(held, Held::Nothing));
    assert_eq!(std::sync::Arc::strong_count(&word), 2, "kept past the CQE");
    let next = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let again = table.insert_futex_wait(std::sync::Arc::clone(&next), WAITER);
    assert_eq!(again.index(), op_id.index(), "the slot is reused");
    assert_eq!(
        std::sync::Arc::strong_count(&word),
        1,
        "the next wait drops it"
    );
    assert_eq!(std::sync::Arc::strong_count(&next), 2);
}

#[test]
fn forget_all_leaks_a_futex_wait_word() {
    let mut table = PendingTable::new();
    let word = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    table.insert_futex_wait(std::sync::Arc::clone(&word), WAITER);
    table.forget_all();
    drop(table);
    assert_eq!(std::sync::Arc::strong_count(&word), 2);
    // SAFETY: the table forgot one clone of `word`, which still owns the
    // strong count released here, and nothing else will release it.
    unsafe { std::sync::Arc::decrement_strong_count(std::sync::Arc::as_ptr(&word)) };
}

#[test]
fn reused_slot_is_live_only_for_the_new_generation() {
    let mut table = PendingTable::new();
    let first = table.insert_plain(OpKind::Sleep, WAITER);
    assert!(table.is_live(first));
    table.store_result(first.user_data(), 0);
    assert!(!table.is_live(first));
    let (outcome, _) = table.take_result(first).expect("first");
    assert!(outcome.is_ok());
    assert!(!table.is_live(first));
    let second = table.insert_plain(OpKind::Sleep, WAITER);
    assert!(!table.is_live(first));
    assert!(table.is_live(second));
    assert!(!table.is_live(OpId::from_parts(0, 99)));
    assert!(!table.is_live(OpId::from_parts(5, 0)));
}

#[test]
fn abort_requested_is_set_only_on_a_live_slot() {
    let mut table = PendingTable::new();
    let id = table.insert_plain(OpKind::Sleep, 3);
    assert!(!table.abort_requested(id));
    table.mark_abort_requested(id);
    assert!(table.abort_requested(id));
    table.mark_abort_requested(id);
    assert!(table.abort_requested(id));
    assert!(table.is_live(id));
    table.store_result(id.user_data(), 0);
    assert!(!table.abort_requested(id));
    table.mark_abort_requested(id);
    assert!(!table.abort_requested(id));
}

#[test]
fn in_flight_ids_for_waiter_skips_other_tasks_and_stored_results() {
    let mut table = PendingTable::new();
    let first = table.insert_plain(OpKind::Sleep, 4);
    let second = table.insert_transfer(buffer(1), 4);
    let _other = table.insert_plain(OpKind::Sleep, 9);
    let _none = table.insert_plain(OpKind::Sleep, WAITER);
    table.store_result(first.user_data(), 0);
    let ids = table.in_flight_ids_for(4);
    assert_eq!(ids, vec![second]);
    assert_eq!(table.in_flight_ids().len(), 3);
    table.forget_all();
}

#[test]
fn a_timespec_stays_in_place_when_the_table_grows() {
    const INSERTS: usize = 64;
    let mut table = PendingTable::new();
    let (sleep, timespec) = table.insert_sleep(Timespec::new(), WAITER);
    let capacity = table.slots.capacity();
    for _ in 0..INSERTS {
        table.insert_plain(OpKind::Fsync, WAITER);
    }
    assert!(table.slots.capacity() > capacity, "the table did not grow");
    let held = table.slots[sleep.index() as usize].timespec.as_deref();
    assert_eq!(held.map(std::ptr::from_ref), Some(timespec));
}

#[test]
fn a_reused_slot_keeps_its_timespec_box() {
    let mut table = PendingTable::new();
    let (first, timespec) = table.insert_sleep(Timespec::new(), WAITER);
    table.store_result(first.user_data(), -libc::ETIME);
    let (outcome, _) = table.take_result(first).expect("stored");
    assert!(matches!(outcome, Ok(0)));
    let (second, reused) = table.insert_sleep(Timespec::new(), WAITER);
    assert_eq!(second.index(), first.index());
    assert_eq!(reused, timespec);
}

#[test]
fn completed_id_names_a_stored_record() {
    let mut table = PendingTable::new();
    let op_id = table.insert_transfer(buffer(8), 1);
    assert!(table.completed_id().is_none());
    table.store_result(op_id.user_data(), 3);
    assert_eq!(table.completed_id(), Some(op_id));
    let (_outcome, held) = table.take_result(op_id).expect("stored");
    assert_eq!(index_of(held), 8);
    assert!(table.is_empty());
    assert!(table.pop_ready().is_none());
}

#[test]
fn forget_all_keeps_live_records_and_disarms_their_buffers() {
    let mut table = PendingTable::new();
    let op_id = table.insert_transfer(buffer(2), 1);
    table.forget_all();
    assert!(table.is_live(op_id));
    assert_eq!(table.len(), 1);
    drop(table);
}

/// A range of a buffer that never came from a real region.
fn range(index: u32, offset: usize, len: usize) -> Transfer {
    Transfer::new(buffer(index), offset, len).expect("range")
}

/// The indices of a send's buffers, which never came from a real region.
fn range_indices(held: Held) -> Vec<u32> {
    let Held::Ranges(ranges) = held else {
        panic!("a send holds its ranges");
    };
    ranges
        .into_iter()
        .map(|range| {
            let buffer = range.into_buffer();
            let index = buffer.index();
            std::mem::forget(buffer);
            index
        })
        .collect()
}

/// The iovecs the `msghdr` of a live send names, as offsets from the
/// dangling base of the test buffers, and lengths.
///
/// # Safety
///
/// The record that `msg` belongs to is live.
unsafe fn named(msg: *const libc::msghdr) -> Vec<(usize, usize)> {
    let base = NonNull::<u8>::dangling().as_ptr().addr();
    // SAFETY: the caller keeps the record live, so the msghdr and its
    // iovecs are in place.
    let header = unsafe { &*msg };
    // SAFETY: as above.
    let iov = unsafe { std::slice::from_raw_parts(header.msg_iov, header.msg_iovlen) };
    iov.iter()
        .map(|entry| (entry.iov_base.addr() - base, entry.iov_len))
        .collect()
}

#[test]
fn a_send_names_its_ranges_in_order_and_returns_them() {
    let mut table = PendingTable::new();
    let ranges = vec![range(5, 1, 10), range(6, 0, 16), range(7, 4, 2)];
    let (op_id, msg) = table.insert_send(ranges, 9);
    // SAFETY: the record is live until it is taken below.
    assert_eq!(unsafe { named(msg) }, [(1, 10), (0, 16), (4, 2)]);
    // SAFETY: as above.
    let header = unsafe { &*msg };
    assert!(header.msg_name.is_null());
    assert!(header.msg_control.is_null());
    assert_eq!(header.msg_flags, 0);
    table.store_result(op_id.user_data(), 28);
    let ready = table.pop_ready().expect("ready");
    assert_eq!(ready.waiter, 9);
    let (outcome, held) = table.take_result(op_id).expect("stored");
    assert!(matches!(outcome, Ok(28)));
    assert_eq!(range_indices(held), [5, 6, 7]);
    assert!(table.is_empty());
}

#[test]
fn a_send_takes_up_to_its_bound_of_ranges() {
    let mut table = PendingTable::new();
    let ranges = (0..MAX_SEND_RANGES as u32)
        .map(|index| range(index, 0, 1))
        .collect();
    let (op_id, msg) = table.insert_send(ranges, WAITER);
    // SAFETY: the record is live until it is taken below.
    assert_eq!(unsafe { named(msg) }.len(), MAX_SEND_RANGES);
    let held = table.take_unsubmitted(op_id).expect("unsubmitted");
    assert_eq!(range_indices(held).len(), MAX_SEND_RANGES);
}

#[test]
fn a_reused_slot_keeps_its_msghdr_box() {
    let mut table = PendingTable::new();
    let (first, msg) = table.insert_send(vec![range(0, 0, 1), range(1, 0, 1)], WAITER);
    table.store_result(first.user_data(), 2);
    let (_outcome, held) = table.take_result(first).expect("stored");
    range_indices(held);
    let (second, reused) = table.insert_send(vec![range(2, 0, 2), range(3, 5, 3)], WAITER);
    assert_eq!(second.index(), first.index());
    assert_eq!(reused, msg);
    // SAFETY: the record of `second` is live, so its msghdr is in place.
    assert_eq!(unsafe { named(reused) }, [(0, 2), (5, 3)]);
    let held = table.take_unsubmitted(second).expect("unsubmitted");
    assert_eq!(range_indices(held), [2, 3]);
}

#[test]
#[should_panic(expected = "completes only with its ranges")]
fn a_send_is_not_a_single_buffer() {
    let ranges = vec![range(0, 0, 1)];
    let held = Held::Ranges(ranges);
    let _ = held.single();
}
