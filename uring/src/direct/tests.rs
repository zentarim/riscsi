use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use super::send_direct;
use crate::{IORing, MAX_SEND_RANGES, RegionSpec, Transfer};

fn ring() -> IORing {
    IORing::new(8, 1).expect("ring")
}

/// One range of `len` bytes from `offset` for each byte of `fills`, each in a
/// buffer of its own that is filled with that byte.
fn ranges(ring: &IORing, fills: &[u8], offset: usize, len: usize) -> Vec<Transfer> {
    let spec = RegionSpec::new(4096, fills.len(), 4096).expect("spec");
    let region = ring.register_region(spec).expect("register");
    fills
        .iter()
        .map(|&fill| {
            let mut buffer = ring.checkout(region).expect("checkout");
            buffer.as_mut_slice().fill(fill);
            Transfer::new(buffer, offset, len).expect("range")
        })
        .collect()
}

fn read_back(peer: &mut UnixStream, len: usize) -> Vec<u8> {
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut bytes = vec![0u8; len];
    peer.read_exact(&mut bytes)
        .expect("the peer reads the send within 5 s");
    bytes
}

#[test]
fn ranges_go_out_in_order_and_stay_with_the_caller() {
    let ring = ring();
    let (local, mut peer) = UnixStream::pair().expect("socketpair");
    let mut ranges = ranges(&ring, b"abc", 8, 5);
    let sent = send_direct(local.as_fd(), &ranges).expect("send");
    assert_eq!(sent, 15);
    assert_eq!(read_back(&mut peer, 15), b"aaaaabbbbbccccc");
    ring.give_back_ranges(&mut ranges);
}

#[test]
fn a_full_socket_takes_nothing_and_does_not_wait() {
    let ring = ring();
    let (local, _peer) = UnixStream::pair().expect("socketpair");
    let mut ranges = ranges(&ring, b"a", 0, 4096);
    // `local` is a blocking socket, so only the call's own flag keeps it from
    // waiting here.
    let mut calls = 0;
    while send_direct(local.as_fd(), &ranges).expect("send") > 0 {
        calls += 1;
        assert!(calls < 100_000, "the socket never filled");
    }
    assert!(calls > 0);
    ring.give_back_ranges(&mut ranges);
}

#[test]
fn a_peer_that_has_gone_is_an_error_and_no_signal() {
    let ring = ring();
    let (local, peer) = UnixStream::pair().expect("socketpair");
    drop(peer);
    let mut ranges = ranges(&ring, b"a", 0, 4);
    let error = send_direct(local.as_fd(), &ranges).expect_err("the peer has gone");
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    ring.give_back_ranges(&mut ranges);
}

#[test]
fn a_send_of_no_ranges_or_too_many_is_refused() {
    let ring = ring();
    let (mut local, mut peer) = UnixStream::pair().expect("socketpair");
    let error = send_direct(local.as_fd(), &[]).expect_err("no ranges");
    assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
    let mut ranges = ranges(&ring, &[7; MAX_SEND_RANGES + 1], 0, 1);
    let error = send_direct(local.as_fd(), &ranges).expect_err("too many");
    assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
    let sent = send_direct(local.as_fd(), &ranges[..MAX_SEND_RANGES]).expect("the most");
    assert_eq!(sent, MAX_SEND_RANGES);
    local.write_all(b"end").expect("write");
    let got = read_back(&mut peer, MAX_SEND_RANGES + 3);
    assert_eq!(&got[MAX_SEND_RANGES..], b"end");
    ring.give_back_ranges(&mut ranges);
}
