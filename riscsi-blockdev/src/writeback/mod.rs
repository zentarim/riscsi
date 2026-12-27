//! Writeback errors (ADR-0124): a failed fsync on a Block Device reaches
//! every I_T_L Nexus that binds it, not only the command whose fsync failed.
//!
//! Linux records a writeback error per inode and reports it to one fsync per
//! open file description, the first that gets there. Every descriptor of a
//! Block Device, Main's and each Target's, is a `dup` of one open file
//! (ADR-0081), so the whole process hears of the error once. The device
//! therefore counts its failed fsyncs, and each reporting point compares the
//! count with the one it last reported.
//!
//! The count alone leaves a gap: an fsync that overlaps the failing one can
//! return 0 before the failure is counted. So a Block Device runs one fsync
//! at a time, across every Target, and counts a failure before the next
//! starts. A flush that waits behind the running fsync is done by any fsync
//! that started after it arrived, whichever Target ran it, so waiting costs
//! no extra fsync.

use std::io;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use uring::{Completion, IORing, OpFut, futex_wake_all};

use crate::error::Error;
use crate::transfer::first_fd;

/// The writeback state of one Block Device, shared by every Target that binds
/// it and by Main.
#[derive(Debug, Default)]
pub struct Writeback {
    errors: ErrorCount,
    gate: Mutex<Gate>,
    /// Bumped each time the gate opens. A flush waiting for the gate waits on
    /// it as a futex, so the wake is a Ring event on the waiter's thread.
    word: Arc<AtomicU32>,
}

/// The failed fsyncs of a Block Device since it was opened. Only a failure
/// writes it, and it has a cache line of its own, so reading it on every flush
/// moves no line between Target threads.
#[derive(Debug, Default)]
#[repr(align(64))]
struct ErrorCount(AtomicU64);

/// Which fsyncs have started and ended. They run one at a time, so they end in
/// the order they started.
#[derive(Debug, Default)]
struct Gate {
    /// The fsyncs started, which numbers the next one.
    started: u64,
    /// The number of the last fsync that ran to its end, failed or not. One the
    /// kernel cancelled before it ran does not count.
    completed: u64,
    /// An fsync is in flight.
    busy: bool,
}

impl Writeback {
    /// The failed fsyncs counted so far. A reporting point compares it with the
    /// value it last reported.
    #[must_use]
    pub fn errors(&self) -> u64 {
        self.errors.0.load(Ordering::Acquire)
    }

    /// Start a flush that waits for an fsync started from now on.
    pub(crate) fn arrive(self: &Arc<Self>) -> GatedFsync {
        let ticket = self.lock().started;
        GatedFsync {
            writeback: Arc::clone(self),
            ticket,
            state: State::Idle,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Gate> {
        // The gate's fields stay consistent across a panic: each change is a
        // single assignment.
        self.gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// End fsync `number`. A failure is counted before the gate opens, so a
    /// flush that starts after this sees it.
    fn end(&self, number: u64, ended: Ended) {
        if matches!(ended, Ended::Failed) {
            self.errors.0.fetch_add(1, Ordering::Release);
        }
        {
            let mut gate = self.lock();
            gate.busy = false;
            if !matches!(ended, Ended::NotRun) {
                gate.completed = number;
            }
            self.word.fetch_add(1, Ordering::Release);
        }
        futex_wake_all(&self.word);
    }
}

/// How an fsync ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    Succeeded,
    Failed,
    /// Cancelled before it ran, or its outcome never seen.
    NotRun,
}

impl Ended {
    fn of(value: &io::Result<usize>) -> Self {
        match value {
            Ok(_) => Self::Succeeded,
            Err(error) if error.raw_os_error() == Some(libc::ECANCELED) => Self::NotRun,
            Err(_) => Self::Failed,
        }
    }
}

/// One flush's wait for an fsync of its Block Device.
#[derive(Debug)]
pub(crate) struct GatedFsync {
    writeback: Arc<Writeback>,
    /// The fsyncs started when the flush arrived. Any with a higher number
    /// started after it.
    ticket: u64,
    state: State,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Nothing in flight.
    Idle,
    /// A futex wait for the gate is in flight.
    Waiting,
    /// This flush's fsync, with its number, is in flight.
    Syncing(u64),
    Done,
}

/// What a [`GatedFsync`] does next.
pub(crate) enum GateStep {
    /// One Ring operation, not yet submitted: a wait for the gate or the fsync.
    Pending(OpFut<Completion>),
    /// An fsync that started after the flush arrived has ended. It may have
    /// failed on another flush: [`Writeback::errors`] says so.
    Done,
}

impl GatedFsync {
    /// Advance the flush. `done` is `None` on the first call, and the
    /// completion of the operation the last call returned on every later one.
    /// Fails with the fsync's error when this flush's own fsync fails.
    pub(crate) fn advance(
        &mut self,
        ring: &IORing,
        fds: &[OwnedFd],
        done: Option<Completion>,
    ) -> Result<GateStep, Error> {
        match (self.state, done) {
            (State::Syncing(number), Some(done)) => {
                self.state = State::Done;
                self.writeback.end(number, Ended::of(&done.value));
                done.value.map_err(Error::Io)?;
                return Ok(GateStep::Done);
            }
            // Woken, or the gate moved before the wait was armed: look again.
            (State::Waiting, Some(_)) | (State::Idle, None) => self.state = State::Idle,
            (state, done) => {
                return Err(Error::InvalidIo(format!(
                    "gated fsync advanced in state {state:?} with completion {}",
                    done.is_some()
                )));
            }
        }
        let fd = first_fd(fds)?;
        let mut gate = self.writeback.lock();
        if gate.completed > self.ticket {
            self.state = State::Done;
            return Ok(GateStep::Done);
        }
        if !gate.busy {
            gate.busy = true;
            gate.started += 1;
            let number = gate.started;
            drop(gate);
            self.state = State::Syncing(number);
            return Ok(GateStep::Pending(ring.fsync(fd).into_completion()));
        }
        // Read under the lock: the gate opens only under it, so a later change
        // makes the wait end at once.
        let expected = self.writeback.word.load(Ordering::Acquire);
        drop(gate);
        self.state = State::Waiting;
        let wait = ring.futex_wait(Arc::clone(&self.writeback.word), expected);
        Ok(GateStep::Pending(wait.into_completion()))
    }

    /// The task ends after the operation last returned completed with `last`,
    /// without advancing again. An fsync of this flush that ran still counts,
    /// so a failure is not lost with the aborted command.
    pub(crate) fn abandon(&mut self, last: &io::Result<usize>) {
        if let State::Syncing(number) = self.state {
            self.writeback.end(number, Ended::of(last));
        }
        self.state = State::Done;
    }
}

/// The gate held as by an fsync in flight, for tests of what waits behind it.
/// Dropping it ends that fsync: as a success, or as a failure after
/// [`GateHold::fail`].
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
pub struct GateHold {
    writeback: Arc<Writeback>,
    number: u64,
    ended: Ended,
}

#[cfg(any(test, feature = "test-util"))]
impl Writeback {
    /// Hold the gate.
    ///
    /// # Panics
    ///
    /// When an fsync is in flight.
    #[must_use]
    pub fn hold_gate(self: &Arc<Self>) -> GateHold {
        let mut gate = self.lock();
        assert!(!gate.busy, "the gate is already held");
        gate.busy = true;
        gate.started += 1;
        GateHold {
            writeback: Arc::clone(self),
            number: gate.started,
            ended: Ended::Succeeded,
        }
    }

    /// The fsyncs started so far, a held gate counting as one.
    #[must_use]
    pub fn fsyncs_started(&self) -> u64 {
        self.lock().started
    }
}

#[cfg(any(test, feature = "test-util"))]
impl GateHold {
    /// End the held fsync as failed when this is dropped.
    pub fn fail(&mut self) {
        self.ended = Ended::Failed;
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Drop for GateHold {
    fn drop(&mut self) {
        self.writeback.end(self.number, self.ended);
    }
}

impl Drop for GatedFsync {
    /// Open the gate if this flush's fsync was never seen to end, so no other
    /// flush waits forever. Every path that ends a transfer calls
    /// [`GatedFsync::advance`] or [`GatedFsync::abandon`] first.
    fn drop(&mut self) {
        if let State::Syncing(number) = self.state {
            self.writeback.end(number, Ended::NotRun);
        }
    }
}

#[cfg(test)]
mod tests;
