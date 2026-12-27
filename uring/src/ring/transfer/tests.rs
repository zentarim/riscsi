use std::error::Error as _;
use std::ptr::NonNull;

use super::{Offset, RangeError, Transfer};
use crate::ring::buffer::{Buffer, BufferRegionId};

fn buffer_over(storage: &mut [u8], index: u32) -> Buffer {
    let ptr = NonNull::new(storage.as_mut_ptr()).expect("non-null");
    Buffer::new(
        BufferRegionId::new(0, 1),
        index,
        ptr,
        u32::try_from(storage.len()).expect("test storage fits u32"),
    )
}

#[test]
fn transfer_whole_covers_one_buffer() {
    let mut storage = [0u8; 32];
    let transfer = Transfer::whole(buffer_over(&mut storage, 3));
    assert_eq!(transfer.offset, 0);
    assert_eq!(transfer.len, 32);
    std::mem::forget(transfer.into_buffer());
}

#[test]
fn transfer_new_takes_a_range_inside_the_buffer() {
    let mut storage = [0u8; 8];
    let transfer = Transfer::new(buffer_over(&mut storage, 4), 5, 3).expect("fits");
    assert_eq!(transfer.offset, 5);
    assert_eq!(transfer.len, 3);
    std::mem::forget(transfer.into_buffer());
}

#[test]
fn transfer_new_rejects_bad_ranges_and_returns_the_buffer() {
    let mut storage = [0u8; 8];
    let err = Transfer::new(buffer_over(&mut storage, 2), 0, 0).expect_err("zero");
    assert_eq!(err.kind, RangeError::ZeroLength);
    let err = Transfer::new(err.buffer, 4, 5).expect_err("too long");
    assert_eq!(
        err.kind,
        RangeError::OutOfRange {
            offset: 4,
            len: 5,
            capacity: 8
        }
    );
    assert_eq!(
        err.to_string(),
        "invalid transfer: transfer offset 4 + len 5 exceeds buffer capacity 8"
    );
    let err = Transfer::new(err.buffer, usize::MAX, 1).expect_err("overflow");
    assert_eq!(
        err.kind,
        RangeError::OutOfRange {
            offset: usize::MAX,
            len: 1,
            capacity: 8
        }
    );
    assert_eq!(err.buffer.index(), 2);
    std::mem::forget(err.buffer);
}

#[test]
fn a_refused_transfer_chains_its_range_error() {
    let mut storage = [0u8; 4];
    let err = Transfer::new(buffer_over(&mut storage, 1), 0, 0).expect_err("zero");
    assert_eq!(
        err.to_string(),
        "invalid transfer: transfer length must be non-zero"
    );
    assert!(err.source().is_some());
    std::mem::forget(err.buffer);
}

#[test]
fn offset_wire_value_is_minus_one_for_streams() {
    assert_eq!(Offset::At(0).wire(), 0);
    assert_eq!(Offset::At(4096).wire(), 4096);
    assert_eq!(Offset::Stream.wire(), u64::MAX);
    assert_eq!(Offset::Stream.wire() as i64, -1);
}
