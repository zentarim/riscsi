use std::sync::mpsc;
use std::time::Duration;

use super::*;

fn test_ring() -> IORing {
    IORing::new(8, 1).expect("ring")
}

fn open_file() -> (tempfile::NamedTempFile, Vec<OwnedFd>) {
    let file = tempfile::NamedTempFile::new().expect("temp file");
    let fd = OwnedFd::from(file.reopen().expect("reopen"));
    (file, vec![fd])
}

fn ok() -> Completion {
    Completion {
        value: Ok(0),
        buffer: None,
    }
}

fn failed(errno: i32) -> Completion {
    Completion {
        value: Err(io::Error::from_raw_os_error(errno)),
        buffer: None,
    }
}

/// Advance `flush` with `done`, expecting a Ring operation, which is dropped
/// unsubmitted: these tests feed each completion by hand.
fn expect_pending(
    flush: &mut GatedFsync,
    ring: &IORing,
    fds: &[OwnedFd],
    done: Option<Completion>,
) {
    match flush.advance(ring, fds, done) {
        Ok(GateStep::Pending(op)) => drop(op),
        Ok(GateStep::Done) => panic!("expected a Ring operation, the flush is done"),
        Err(error) => panic!("expected a Ring operation: {error}"),
    }
}

fn expect_done(flush: &mut GatedFsync, ring: &IORing, fds: &[OwnedFd], done: Option<Completion>) {
    match flush.advance(ring, fds, done) {
        Ok(GateStep::Done) => {}
        Ok(GateStep::Pending(op)) => {
            drop(op);
            panic!("expected the flush to be done");
        }
        Err(error) => panic!("expected the flush to be done: {error}"),
    }
}

#[test]
fn a_lone_flush_runs_one_fsync() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut flush = writeback.arrive();
    expect_pending(&mut flush, &ring, &fds, None);
    assert_eq!(flush.state, State::Syncing(1));
    expect_done(&mut flush, &ring, &fds, Some(ok()));
    assert_eq!(writeback.errors(), 0);
    let gate = writeback.lock();
    assert!(!gate.busy);
    assert_eq!(gate.completed, 1);
}

#[test]
fn a_failed_fsync_is_counted_before_the_gate_opens() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut flush = writeback.arrive();
    expect_pending(&mut flush, &ring, &fds, None);
    let error = match flush.advance(&ring, &fds, Some(failed(libc::EIO))) {
        Err(Error::Io(error)) => error,
        Err(other) => panic!("expected the fsync error, got {other}"),
        Ok(_) => panic!("expected the fsync error"),
    };
    assert_eq!(error.raw_os_error(), Some(libc::EIO));
    assert_eq!(writeback.errors(), 1);
    assert!(!writeback.lock().busy);
}

#[test]
fn every_errno_but_ecanceled_counts_as_a_failure() {
    for errno in [libc::EIO, libc::ENOSPC, libc::EDQUOT] {
        let ring = test_ring();
        let (_file, fds) = open_file();
        let writeback = Arc::new(Writeback::default());
        let mut flush = writeback.arrive();
        expect_pending(&mut flush, &ring, &fds, None);
        assert!(flush.advance(&ring, &fds, Some(failed(errno))).is_err());
        assert_eq!(writeback.errors(), 1, "errno {errno}");
    }
}

#[test]
fn a_flush_that_arrives_during_an_fsync_waits_for_the_gate() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut first = writeback.arrive();
    expect_pending(&mut first, &ring, &fds, None);
    let mut second = writeback.arrive();
    expect_pending(&mut second, &ring, &fds, None);
    assert_eq!(second.state, State::Waiting);
    assert_eq!(writeback.lock().started, 1, "only one fsync started");
    expect_done(&mut first, &ring, &fds, Some(ok()));
    // The fsync in flight when it arrived does not cover it: it runs its own.
    expect_pending(&mut second, &ring, &fds, Some(ok()));
    assert_eq!(second.state, State::Syncing(2));
    expect_done(&mut second, &ring, &fds, Some(ok()));
}

#[test]
fn waiters_share_the_next_fsync() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut running = writeback.arrive();
    expect_pending(&mut running, &ring, &fds, None);
    let mut second = writeback.arrive();
    let mut third = writeback.arrive();
    expect_pending(&mut second, &ring, &fds, None);
    expect_pending(&mut third, &ring, &fds, None);
    expect_done(&mut running, &ring, &fds, Some(ok()));
    expect_pending(&mut second, &ring, &fds, Some(ok()));
    assert_eq!(second.state, State::Syncing(2));
    expect_pending(&mut third, &ring, &fds, Some(ok()));
    assert_eq!(third.state, State::Waiting, "the gate is busy again");
    expect_done(&mut second, &ring, &fds, Some(ok()));
    expect_done(&mut third, &ring, &fds, Some(ok()));
    assert_eq!(writeback.lock().started, 2, "three flushes, two fsyncs");
}

#[test]
fn a_waiter_done_by_a_failed_fsync_sees_the_count() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut running = writeback.arrive();
    expect_pending(&mut running, &ring, &fds, None);
    let mut syncing = writeback.arrive();
    let mut waiting = writeback.arrive();
    expect_pending(&mut syncing, &ring, &fds, None);
    expect_pending(&mut waiting, &ring, &fds, None);
    expect_done(&mut running, &ring, &fds, Some(ok()));
    expect_pending(&mut syncing, &ring, &fds, Some(ok()));
    expect_pending(&mut waiting, &ring, &fds, Some(ok()));
    assert!(
        syncing
            .advance(&ring, &fds, Some(failed(libc::EIO)))
            .is_err()
    );
    // Its own fsync never ran, so only the count tells it.
    expect_done(&mut waiting, &ring, &fds, Some(ok()));
    assert_eq!(writeback.errors(), 1);
}

#[test]
fn a_cancelled_fsync_completes_no_waiter() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut cancelled = writeback.arrive();
    expect_pending(&mut cancelled, &ring, &fds, None);
    let mut waiting = writeback.arrive();
    expect_pending(&mut waiting, &ring, &fds, None);
    assert!(
        cancelled
            .advance(&ring, &fds, Some(failed(libc::ECANCELED)))
            .is_err()
    );
    assert_eq!(writeback.errors(), 0, "a cancelled fsync is no failure");
    expect_pending(&mut waiting, &ring, &fds, Some(ok()));
    assert_eq!(waiting.state, State::Syncing(2));
    expect_done(&mut waiting, &ring, &fds, Some(ok()));
}

#[test]
fn abandon_counts_a_failed_fsync_and_opens_the_gate() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut flush = writeback.arrive();
    expect_pending(&mut flush, &ring, &fds, None);
    flush.abandon(&Err(io::Error::from_raw_os_error(libc::EIO)));
    assert_eq!(writeback.errors(), 1);
    assert!(!writeback.lock().busy);
    drop(flush);
    assert!(!writeback.lock().busy);
}

#[test]
fn abandon_of_a_waiter_leaves_the_gate_alone() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut running = writeback.arrive();
    expect_pending(&mut running, &ring, &fds, None);
    let mut waiting = writeback.arrive();
    expect_pending(&mut waiting, &ring, &fds, None);
    waiting.abandon(&Err(io::Error::from_raw_os_error(libc::ECANCELED)));
    assert!(
        writeback.lock().busy,
        "the running fsync still holds the gate"
    );
    expect_done(&mut running, &ring, &fds, Some(ok()));
}

#[test]
fn dropping_a_flush_whose_fsync_was_not_seen_opens_the_gate() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut flush = writeback.arrive();
    expect_pending(&mut flush, &ring, &fds, None);
    drop(flush);
    let gate = writeback.lock();
    assert!(!gate.busy);
    assert_eq!(
        gate.completed, 0,
        "an fsync not seen to end completes no one"
    );
}

#[test]
fn advancing_a_done_flush_is_refused() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut flush = writeback.arrive();
    expect_pending(&mut flush, &ring, &fds, None);
    expect_done(&mut flush, &ring, &fds, Some(ok()));
    assert!(matches!(
        flush.advance(&ring, &fds, None),
        Err(Error::InvalidIo(_))
    ));
}

/// A flush on one thread waits while another thread holds the gate, is woken
/// when it opens, and then runs a real fsync on its own ring.
#[test]
fn a_waiter_on_another_thread_is_woken_when_the_gate_opens() {
    let (file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let ring = test_ring();
    let mut holder = writeback.arrive();
    expect_pending(&mut holder, &ring, &fds, None);

    let (armed_tx, armed_rx) = mpsc::channel();
    let waiter = std::thread::spawn({
        let writeback = Arc::clone(&writeback);
        let path = file.path().to_path_buf();
        move || {
            let fds = vec![OwnedFd::from(std::fs::File::open(path).expect("open"))];
            let ring = test_ring();
            let mut flush = writeback.arrive();
            ring.block_on({
                let ring = ring.clone();
                async move {
                    let mut done = None;
                    let mut fsyncs = 0;
                    loop {
                        match flush.advance(&ring, &fds, done.take()) {
                            Ok(GateStep::Pending(op)) => {
                                if flush.state == State::Waiting {
                                    let _ = armed_tx.send(());
                                } else {
                                    fsyncs += 1;
                                }
                                done = Some(op.await);
                            }
                            Ok(GateStep::Done) => return Ok(fsyncs),
                            Err(error) => return Err(error.to_string()),
                        }
                    }
                }
            })
        }
    });
    armed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the waiter waits for the gate");
    std::thread::sleep(Duration::from_millis(20));
    expect_done(&mut holder, &ring, &fds, Some(ok()));

    let (joined_tx, joined_rx) = mpsc::channel();
    let joiner = std::thread::spawn(move || {
        let _ = joined_tx.send(waiter.join());
    });
    let result = joined_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the waiter ends after the gate opens");
    joiner.join().expect("joining thread");
    let fsyncs = result.expect("waiter thread").expect("waiter flush");
    assert_eq!(fsyncs, 1, "the waiter ran its own fsync");
    assert_eq!(writeback.errors(), 0);
}

#[test]
fn a_failed_hold_counts_when_dropped_and_completes_waiters() {
    let ring = test_ring();
    let (_file, fds) = open_file();
    let writeback = Arc::new(Writeback::default());
    let mut hold = writeback.hold_gate();
    let mut waiting = writeback.arrive();
    expect_pending(&mut waiting, &ring, &fds, None);
    assert_eq!(waiting.state, State::Waiting);
    hold.fail();
    drop(hold);
    assert_eq!(writeback.errors(), 1);
    expect_pending(&mut waiting, &ring, &fds, Some(ok()));
    assert_eq!(
        waiting.state,
        State::Syncing(2),
        "it arrived during the held fsync"
    );
    expect_done(&mut waiting, &ring, &fds, Some(ok()));
}
