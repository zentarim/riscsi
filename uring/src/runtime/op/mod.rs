//! [`OpFut`]: one ring operation as a future.

use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::os::fd::{OwnedFd, RawFd};
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll, Wake};
use std::time::Duration;

use super::{CURRENT_TASK, Shared};
use crate::ring::{
    Buffer, CloseError, CopyReport, Direction, Held, Issue, Offset, OpId, RingCore, ScheduleError,
    Transfer,
};

/// Outcome of one read or write. `value` is the byte count, which may be short,
/// and `buffer` comes back even when `value` is an error.
#[derive(Debug)]
pub struct IoResult {
    pub value: io::Result<usize>,
    pub buffer: Buffer,
}

/// Outcome of any operation, for a caller that awaits reads, writes, fsyncs
/// and fallocates alike. `value` is the byte count of a transfer and `0` for
/// an operation that moves no bytes. Only a transfer holds a buffer, and it
/// comes back even when `value` is an error.
#[derive(Debug)]
pub struct Completion {
    pub value: io::Result<usize>,
    pub buffer: Option<Buffer>,
}

/// Outcome of one send. `value` is the byte count of all its ranges
/// together, which may be short, and the ranges come back, in wire order and
/// in the `Vec` the send was given, even when it is an error.
#[derive(Debug)]
pub struct SendResult {
    pub value: io::Result<usize>,
    pub ranges: Vec<Transfer>,
}

/// Outcome of a read, a write or a send, for a caller that keeps them in one
/// place. What the operation held comes back even when `value` is an error.
#[derive(Debug)]
pub struct Transferred {
    pub value: io::Result<usize>,
    pub carried: Carried,
}

/// What a read, a write or a send held.
#[derive(Debug)]
pub enum Carried {
    /// The buffer of a read or write.
    Buffer(Buffer),
    /// The ranges of a send, as [`SendResult::ranges`].
    Ranges(Vec<Transfer>),
}

/// What the ring gave back for one operation.
type Settled = (io::Result<usize>, Held);

/// One ring operation. Implements [`Future`]; `.await` polls it until the
/// matching completion is stored in the slab record.
///
/// The first poll submits, and panics if the ring is gone. The waiting state
/// holds only the [`OpId`]. Dropping it before that poll returns its buffer to
/// the region. Dropping it while the operation is in flight panics. If that drop
/// runs during an existing panic, the record stays until the ring is dropped,
/// which disposes of the buffer.
pub struct OpFut<T> {
    core: OpCore,
    _marker: PhantomData<fn() -> T>,
}

impl<T> std::fmt::Debug for OpFut<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OpFut")
    }
}

struct OpCore {
    shared: Weak<Shared>,
    state: OpState,
}

enum OpState {
    Idle(Submit),
    Waiting(OpId),
    Empty,
}

pub(super) enum Submit {
    Transfer {
        direction: Direction,
        fd: RawFd,
        offset: Offset,
        issue: Issue,
        transfer: Transfer,
    },
    Receive {
        fd: RawFd,
        transfer: Transfer,
    },
    Send {
        fd: RawFd,
        ranges: Vec<Transfer>,
    },
    ZeroCopy {
        fd: RawFd,
        transfer: Transfer,
        report: CopyReport,
    },
    Fsync {
        fd: RawFd,
    },
    Fallocate {
        fd: RawFd,
        offset: u64,
        len: u64,
        mode: i32,
    },
    Close {
        fd: OwnedFd,
    },
    Sleep {
        duration: Duration,
        /// Set for [`IORing::wakeable_sleep`](super::IORing::wakeable_sleep).
        early: Option<Arc<EarlyWake>>,
    },
    FutexWait {
        word: Arc<AtomicU32>,
        expected: u32,
    },
}

/// The waker side of a wakeable sleep: once woken, it aborts the sleep if
/// it is in flight, and makes it end at once if it is not submitted yet.
#[derive(Default)]
pub(super) struct EarlyWake {
    woken: AtomicBool,
    submitted: AtomicBool,
    op: AtomicU64,
}

impl Wake for EarlyWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.woken.swap(true, Ordering::AcqRel) || !self.submitted.load(Ordering::Acquire) {
            return;
        }
        super::abort_on_driving_ring(OpId::from_user_data(self.op.load(Ordering::Acquire)));
    }
}

impl Submit {
    fn into_held(self) -> Held {
        match self {
            Self::Transfer { transfer, .. }
            | Self::Receive { transfer, .. }
            | Self::ZeroCopy { transfer, .. } => Held::One(transfer.into_buffer()),
            Self::Send { ranges, .. } => Held::Ranges(ranges),
            Self::Fsync { .. }
            | Self::Fallocate { .. }
            | Self::Sleep { .. }
            | Self::FutexWait { .. }
            | Self::Close { .. } => Held::Nothing,
        }
    }
}

impl Future for OpFut<usize> {
    type Output = IoResult;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut()
            .core
            .poll_core()
            .map(|(value, held)| IoResult {
                value,
                buffer: held.single().expect("a transfer holds its buffer"),
            })
    }
}

impl Future for OpFut<SendResult> {
    type Output = SendResult;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().core.poll_core().map(|(value, held)| {
            let Held::Ranges(ranges) = held else {
                panic!("a send holds its ranges");
            };
            SendResult { value, ranges }
        })
    }
}

impl Future for OpFut<Transferred> {
    type Output = Transferred;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut()
            .core
            .poll_core()
            .map(|(value, held)| Transferred {
                value,
                carried: match held {
                    Held::One(buffer) => Carried::Buffer(buffer),
                    Held::Ranges(ranges) => Carried::Ranges(ranges),
                    // The ring keeps the buffer of a zero-copy send.
                    Held::Nothing => Carried::Ranges(Vec::new()),
                },
            })
    }
}

impl Future for OpFut<()> {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut()
            .core
            .poll_core()
            .map(|(value, _nothing)| value.map(|_| ()))
    }
}

impl Future for OpFut<Completion> {
    type Output = Completion;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut()
            .core
            .poll_core()
            .map(|(value, held)| Completion {
                value,
                buffer: held.single(),
            })
    }
}

impl OpFut<usize> {
    /// The same read or write, completing as a [`Completion`].
    pub fn into_completion(self) -> OpFut<Completion> {
        self.retype()
    }

    /// The same read or write, completing as a [`Transferred`].
    pub fn into_transferred(self) -> OpFut<Transferred> {
        self.retype()
    }
}

impl OpFut<SendResult> {
    /// The same send, completing as a [`Transferred`].
    pub fn into_transferred(self) -> OpFut<Transferred> {
        self.retype()
    }
}

impl OpFut<()> {
    /// The same operation, completing as a [`Completion`].
    pub fn into_completion(self) -> OpFut<Completion> {
        self.retype()
    }
}

impl<T> OpFut<T> {
    fn retype<U>(self) -> OpFut<U> {
        OpFut {
            core: self.core,
            _marker: PhantomData,
        }
    }

    pub(super) fn new(shared: &Rc<Shared>, submit: Submit) -> Self {
        Self {
            core: OpCore {
                shared: Rc::downgrade(shared),
                state: OpState::Idle(submit),
            },
            _marker: PhantomData,
        }
    }

    /// Abort this operation if it has been submitted.
    ///
    /// An unpolled future is left idle so dropping it returns its buffer.
    /// A submitted future still completes, including with `ECANCELED`.
    pub fn cancel(&mut self) -> bool {
        self.core.cancel()
    }
}

impl OpCore {
    fn cancel(&mut self) -> bool {
        let OpState::Waiting(op_id) = self.state else {
            return false;
        };
        let Some(shared) = self.shared.upgrade() else {
            return false;
        };
        let _ = shared.inner.borrow_mut().ring.abort(op_id);
        true
    }

    fn poll_core(&mut self) -> Poll<Settled> {
        match std::mem::replace(&mut self.state, OpState::Empty) {
            OpState::Idle(submit) => self.poll_idle(submit),
            OpState::Waiting(op_id) => self.poll_waiting(op_id),
            OpState::Empty => panic!("OpFut polled after completion"),
        }
    }

    fn poll_idle(&mut self, submit: Submit) -> Poll<Settled> {
        let shared = self.shared.upgrade().expect("OpFut outlived its IORing");
        let task_id = CURRENT_TASK.get().expect("OpFut polled outside IORing");
        let mut inner = shared.inner.borrow_mut();
        let aborted = inner.tasks.get(task_id).is_some_and(|task| task.aborted);
        if aborted {
            return Poll::Ready(canceled(submit.into_held()));
        }
        match schedule(&mut inner.ring, task_id, submit) {
            Ok(op_id) => {
                self.state = OpState::Waiting(op_id);
                Poll::Pending
            }
            Err((err, held)) => Poll::Ready((Err(err), held)),
        }
    }

    fn poll_waiting(&mut self, op_id: OpId) -> Poll<Settled> {
        let Some(shared) = self.shared.upgrade() else {
            self.state = OpState::Waiting(op_id);
            return Poll::Pending;
        };
        let mut inner = shared.inner.borrow_mut();
        let Some(settled) = inner.ring.take_result(op_id) else {
            self.state = OpState::Waiting(op_id);
            return Poll::Pending;
        };
        Poll::Ready(settled)
    }
}

impl Drop for OpCore {
    fn drop(&mut self) {
        // A future is dropped once it completed, so the other states take a
        // call out of line.
        if !matches!(self.state, OpState::Empty) {
            self.drop_unfinished();
        }
    }
}

impl OpCore {
    #[cold]
    #[inline(never)]
    fn drop_unfinished(&mut self) {
        if std::thread::panicking() {
            if let OpState::Idle(submit) = std::mem::replace(&mut self.state, OpState::Empty) {
                std::mem::forget(submit.into_held());
            }
            return;
        }
        match std::mem::replace(&mut self.state, OpState::Empty) {
            OpState::Idle(submit) => {
                let held = submit.into_held();
                let Some(shared) = self.shared.upgrade() else {
                    std::mem::forget(held);
                    return;
                };
                match held {
                    Held::Nothing => {}
                    Held::One(buffer) => shared.give_back(buffer),
                    Held::Ranges(ranges) => {
                        for range in ranges {
                            shared.give_back(range.into_buffer());
                        }
                    }
                }
            }
            OpState::Waiting(_) => panic!("dropped in-flight OpFut"),
            OpState::Empty => {}
        }
    }
}

fn canceled(held: Held) -> Settled {
    (Err(io::Error::from_raw_os_error(libc::ECANCELED)), held)
}

fn schedule(ring: &mut RingCore, waiter: usize, submit: Submit) -> Result<OpId, (io::Error, Held)> {
    match submit {
        Submit::Transfer {
            direction,
            fd,
            offset,
            issue,
            transfer,
        } => map_schedule(ring.schedule_transfer(direction, fd, offset, issue, transfer, waiter)),
        Submit::Receive { fd, transfer } => {
            map_schedule(ring.schedule_receive(fd, transfer, waiter))
        }
        Submit::Send { fd, ranges } => map_schedule(ring.schedule_send(fd, ranges, waiter)),
        Submit::ZeroCopy {
            fd,
            transfer,
            report,
        } => map_schedule(ring.schedule_zero_copy(fd, transfer, report, waiter)),
        Submit::Fsync { fd } => map_schedule(ring.schedule_fsync(fd, waiter)),
        Submit::Fallocate {
            fd,
            offset,
            len,
            mode,
        } => map_schedule(ring.schedule_fallocate(fd, offset, len, mode, waiter)),
        Submit::Sleep {
            duration,
            early: None,
        } => map_schedule(ring.schedule_sleep(duration, waiter)),
        Submit::Sleep {
            duration,
            early: Some(early),
        } => {
            // A wake before submission ends the sleep at once.
            let duration = if early.woken.load(Ordering::Acquire) {
                Duration::ZERO
            } else {
                duration
            };
            let scheduled = map_schedule(ring.schedule_sleep(duration, waiter));
            if let Ok(op_id) = &scheduled {
                early.op.store(op_id.user_data(), Ordering::Release);
                early.submitted.store(true, Ordering::Release);
            }
            scheduled
        }
        Submit::FutexWait { word, expected } => {
            map_schedule(ring.schedule_futex_wait(word, expected, waiter))
        }
        Submit::Close { fd } => {
            ring.schedule_close(fd, waiter)
                .map_err(|CloseError { kind, fd }| {
                    drop(fd);
                    (kind, Held::Nothing)
                })
        }
    }
}

fn map_schedule(result: Result<OpId, ScheduleError>) -> Result<OpId, (io::Error, Held)> {
    result.map_err(|ScheduleError { error, held }| (error, held))
}

#[cfg(test)]
mod tests;
