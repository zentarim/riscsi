use super::*;

#[test]
fn consume_classifies_a_short_completion() {
    assert_eq!(consume(8, 0), Consumed::Failed);
    assert_eq!(consume(8, 8), Consumed::Done);
    assert_eq!(consume(8, 3), Consumed::Resume(3));
    assert_eq!(consume(0, 0), Consumed::Done);
}

#[test]
fn map_transfer_returns_a_refused_buffer() {
    let ring = IORing::new(4, 1).expect("loop");
    let region = ring
        .register_region(uring::RegionSpec::aligned(512, 1).expect("spec"))
        .expect("region");
    let buffer = ring.checkout(region).expect("buffer");
    let refused = map_transfer(&ring, Transfer::new(buffer, 256, 512));
    assert!(matches!(refused, Err(Error::InvalidIo(_))));
    let buffer = ring.checkout(region).expect("the refused buffer is back");
    let transfer = map_transfer(&ring, Transfer::new(buffer, 0, 512)).expect("in range");
    ring.give_back(transfer.into_buffer());
    ring.unregister_region(region).expect("idle region");
}

#[test]
fn span_advances_past_a_short_completion() {
    let mut span = Span {
        position: 4096,
        buf_off: 0,
        left: 512,
        write: true,
    };
    assert!(!span.advance(200).unwrap());
    assert_eq!((span.position, span.buf_off, span.left), (4296, 200, 312));
    assert!(span.advance(312).unwrap());
    assert_eq!(span.left, 0);
    assert!(span.advance(0).unwrap());
}

#[test]
fn span_refuses_a_completion_with_no_progress() {
    let mut span = Span {
        position: 0,
        buf_off: 0,
        left: 8,
        write: false,
    };
    assert!(span.advance(0).is_err());
}

#[test]
fn the_first_descriptor_is_required() {
    assert!(first_fd(&[]).is_err());
}

#[test]
fn an_unmap_keeps_the_file_length_whether_it_punches_or_zeroes() {
    let keep = libc::FALLOC_FL_KEEP_SIZE;
    assert_eq!(unmap_mode(true), libc::FALLOC_FL_PUNCH_HOLE | keep);
    assert_eq!(unmap_mode(false), libc::FALLOC_FL_ZERO_RANGE | keep);
}
