use std::ptr::NonNull;

use super::{Buffer, BufferRegionId, Buffers};

fn buffer_over(storage: &mut [u8]) -> Buffer {
    let ptr = NonNull::new(storage.as_mut_ptr()).expect("non-null");
    Buffer::new(
        BufferRegionId::new(3, 1),
        7,
        ptr,
        u32::try_from(storage.len()).expect("test storage fits u32"),
    )
}

#[test]
fn accessors_report_what_the_buffer_was_built_with() {
    let mut storage = [0u8; 16];
    let start = storage.as_mut_ptr();
    let buffer = buffer_over(&mut storage);
    assert_eq!(buffer.region(), BufferRegionId::new(3, 1));
    assert_eq!(buffer.index(), 7);
    assert_eq!(buffer.len(), 16);
    assert!(!buffer.is_empty());
    assert_eq!(buffer.ptr().as_ptr(), start);
    std::mem::forget(buffer);
}

#[test]
fn slices_view_the_underlying_storage() {
    let mut storage = [0u8; 8];
    let mut buffer = buffer_over(&mut storage);
    buffer.as_mut_slice().copy_from_slice(b"ringbuff");
    assert_eq!(buffer.as_slice(), b"ringbuff");
    std::mem::forget(buffer);
    assert_eq!(&storage, b"ringbuff");
}

#[test]
#[should_panic(expected = "dropped IORing Buffer")]
fn dropping_a_checked_out_buffer_panics() {
    let mut storage = [0u8; 4];
    let buffer = buffer_over(&mut storage);
    drop(buffer);
}

#[test]
fn debug_omits_the_pointer() {
    let mut storage = [0u8; 4];
    let buffer = buffer_over(&mut storage);
    let rendered = format!("{buffer:?}");
    assert!(rendered.contains("index: 7"));
    assert!(!rendered.contains("ptr"));
    std::mem::forget(buffer);
}

/// A buffer whose index tells it apart; it views no storage, so only its
/// index is read.
fn numbered(index: u32) -> Buffer {
    Buffer::new(BufferRegionId::new(0, 0), index, NonNull::dangling(), 0)
}

fn indices(buffers: Buffers) -> Vec<u32> {
    buffers
        .into_iter()
        .map(|buffer| {
            let index = buffer.index();
            std::mem::forget(buffer);
            index
        })
        .collect()
}

#[test]
fn buffers_keep_the_order_they_were_pushed_in() {
    for count in 0..5 {
        let buffers: Buffers = (0..count).map(numbered).collect();
        assert_eq!(buffers.is_empty(), count == 0);
        assert_eq!(indices(buffers), (0..count).collect::<Vec<_>>());
    }
}

#[test]
fn one_or_two_buffers_allocate_nothing() {
    let mut buffers = Buffers::new();
    buffers.push(numbered(0));
    buffers.push(numbered(1));
    assert_eq!(buffers.tail.capacity(), 0);
    buffers.push(numbered(2));
    assert!(buffers.tail.capacity() > 0);
    assert_eq!(indices(buffers), vec![0, 1, 2]);
}

#[test]
fn parts_hold_the_first_two_inline_and_the_rest_spilled() {
    let ([first, second], spilled) = (0..4).map(numbered).collect::<Buffers>().into_parts();
    let inline: Buffers = first.into_iter().chain(second).collect();
    assert_eq!(indices(inline), vec![0, 1]);
    assert_eq!(indices(spilled.into()), vec![2, 3]);
    let ([first, second], spilled) = Buffers::from(Some(numbered(5))).into_parts();
    assert_eq!(first.as_ref().map(Buffer::index), Some(5));
    std::mem::forget(first);
    assert!(second.is_none());
    assert!(spilled.is_empty());
}

#[test]
fn buffers_from_a_vec_keep_its_order() {
    let buffers = Buffers::from((0..3).map(numbered).collect::<Vec<_>>());
    assert_eq!(indices(buffers), vec![0, 1, 2]);
}

#[test]
fn buffers_from_an_option_hold_it_alone() {
    assert!(Buffers::from(None).is_empty());
    assert_eq!(indices(Buffers::from(Some(numbered(5)))), vec![5]);
}
