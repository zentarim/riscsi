//! [`IORing`] owns one io_uring and runs `!Send` tasks on the thread that
//! created it. [`OpFut`] is in `op`, [`JoinHandle`] and the waker in `task`,
//! and [`Wake`] in `wake`.
//!
//! `block_on` polls ready tasks. When every task is parked it parks in
//! [`RingCore::wait_next`]. That call is the only wait. [`Future::poll`] never
//! blocks. Each I/O method returns an [`OpFut`] that submits on its first poll
//! and becomes ready when that one operation completes.
//!
//! The future's waiting state holds only the [`OpId`](crate::ring::OpId). The
//! slab record on the ring holds the buffer, this task's id, and the result.
//! `wait_next` returns that id so the ring can enqueue the task. The next poll
//! takes the result out of the record and frees the slot. Abort of a task walks
//! the slab for records whose waiter is that task.
//!
//! Only the thread that created the ring touches the ready queue, so it takes
//! no lock. A [`Waker`](std::task::Waker) holds just its Ring task's id and
//! finds the queue through the thread-local [`DRIVING`]. Waking one on a thread
//! where no ring is driving panics; see ADR-0076.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{OwnedFd, RawFd};
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use slab::Slab;

use crate::ring::{
    Buffer, BufferRegionId, Buffers, CheckoutError, CopyReport, Direction, Issue, Offset,
    RegionError, RegionSpec, RingCore, Transfer, WaitError,
};

mod op;
mod task;
mod wake;

pub use op::{Carried, Completion, IoResult, OpFut, SendResult, Transferred};

use op::EarlyWake;
pub use task::JoinHandle;
pub use wake::Wake;

use op::Submit;
use task::{Task, task_waker};

/// Ids of the Ring tasks that are ready to poll, oldest first.
type ReadyQueue = RefCell<VecDeque<usize>>;

thread_local! {
    static CURRENT_TASK: Cell<Option<usize>> = const { Cell::new(None) };
    /// Ready queue of the ring inside `block_on` on this thread.
    static DRIVING: RefCell<Option<Rc<ReadyQueue>>> = const { RefCell::new(None) };
    /// The ring inside `block_on` on this thread, for a waker that ends a
    /// sleep early.
    static DRIVING_RING: RefCell<Option<Weak<Shared>>> = const { RefCell::new(None) };
}

struct Inner {
    ring: RingCore,
    tasks: Slab<Task>,
    wake_region: BufferRegionId,
}

struct Shared {
    ready: Rc<ReadyQueue>,
    inner: RefCell<Inner>,
}

/// One per Target thread. Owns one io_uring and parks in `wait_next`.
/// `!Send`: the ring stays on the thread that created it.
#[derive(Clone)]
pub struct IORing {
    shared: Rc<Shared>,
    wake: Wake,
}

impl IORing {
    /// Open a ring whose caller-visible region budget is `max_regions`.
    ///
    /// One extra slot is registered for the inbox wake buffer and is not part
    /// of that budget. `sq_entries` must be a non-zero power of two.
    pub fn new(sq_entries: u32, max_regions: u32) -> io::Result<Self> {
        let slots = max_regions.checked_add(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_regions leaves no room for the inbox wake",
            )
        })?;
        if slots as usize > crate::IORING_MAX_REG_BUFFERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "max_regions must be at most {}",
                    crate::IORING_MAX_REG_BUFFERS - 1
                ),
            ));
        }
        let mut ring = RingCore::new(sq_entries, slots)?;
        let wake = Wake::open()?;
        let spec = RegionSpec::new(8, 1, 8).expect("8-byte inbox region is a valid spec");
        let wake_region = ring
            .register_region(spec)
            .map_err(|err| io::Error::other(format!("inbox wake region: {err}")))?;
        let ready = Rc::new(RefCell::new(VecDeque::new()));
        Ok(Self {
            wake,
            shared: Rc::new(Shared {
                ready,
                inner: RefCell::new(Inner {
                    ring,
                    tasks: Slab::new(),
                    wake_region,
                }),
            }),
        })
    }

    /// Handle to the inbox eventfd. Signaling it completes the inbox read.
    #[must_use]
    pub fn wake(&self) -> Wake {
        self.wake.clone()
    }

    /// Whether the task currently being polled has been [`JoinHandle::abort`]ed.
    #[must_use]
    pub fn is_aborted(&self) -> bool {
        let Some(task_id) = CURRENT_TASK.get() else {
            return false;
        };
        self.shared
            .inner
            .borrow()
            .tasks
            .get(task_id)
            .is_some_and(|task| task.aborted)
    }

    /// Read the inbox eventfd into its private buffer.
    ///
    /// The caller returns the buffer from the result and calls this again to
    /// re-arm the wake.
    pub fn wait_wake(&self) -> io::Result<OpFut<usize>> {
        let mut inner = self.shared.inner.borrow_mut();
        let wake_region = inner.wake_region;
        let buffer = inner
            .ring
            .checkout(wake_region)
            .map_err(|err| io::Error::other(format!("inbox wake checkout: {err}")))?;
        drop(inner);
        Ok(self.read(self.wake.raw_fd(), Transfer::whole(buffer)))
    }

    /// Poll `future` and every task it spawns until `future` finishes.
    ///
    /// The root future is polled on this stack, so it may borrow `self`.
    /// Panics if called reentrantly, if a spawned task is still running when
    /// `future` finishes, or if the ring is idle while work is parked.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.block_on_with(future, || {})
    }

    /// [`Self::block_on`], which also calls `before_wait` each time no task is
    /// ready and no completion is left to hand out, just before the ring waits.
    ///
    /// It is not a task, so it costs no turn and may not poll an operation. A
    /// task it wakes runs before the ring waits, and it is then called again,
    /// once the tasks of what completed meanwhile have run too.
    pub fn block_on_with<F: Future>(&self, future: F, mut before_wait: impl FnMut()) -> F::Output {
        if DRIVING.with_borrow(Option::is_some) {
            panic!("IORing::block_on called reentrantly");
        }
        let driving = DrivingGuard::enter(&self.shared);
        let root_id = {
            let mut inner = self.shared.inner.borrow_mut();
            inner.tasks.insert(Task::root())
        };
        let mut future = std::pin::pin!(future);
        let output = self.drive(root_id, future.as_mut(), &mut before_wait);
        drop(driving);
        self.shared.inner.borrow_mut().tasks.remove(root_id);
        let remaining = self.shared.inner.borrow().tasks.len();
        if remaining > 0 {
            panic!("block_on finished while {remaining} spawned tasks are still running");
        }
        output
    }

    /// Queue `future` to run on this loop. The task is not polled inside this call.
    pub fn spawn_local<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        JoinHandle::spawn(&self.shared, future)
    }

    /// Cap the I/O workers that issue this ring's file and block device
    /// operations at `bounded`, and return the cap before. The cap belongs to
    /// this thread, which owns the ring.
    pub fn set_max_io_workers(&self, bounded: NonZeroU32) -> io::Result<u32> {
        self.shared.inner.borrow_mut().ring.set_max_workers(bounded)
    }

    /// The cap [`Self::set_max_io_workers`] sets.
    pub fn max_io_workers(&self) -> io::Result<u32> {
        self.shared.inner.borrow_mut().ring.max_workers()
    }

    pub fn register_region(&self, spec: RegionSpec) -> Result<BufferRegionId, RegionError> {
        self.shared.inner.borrow_mut().ring.register_region(spec)
    }

    pub fn unregister_region(&self, id: BufferRegionId) -> Result<(), RegionError> {
        self.shared.inner.borrow_mut().ring.unregister_region(id)
    }

    /// Unregister `id` even while some of its buffers are out. Its memory
    /// goes when the last of them comes back to [`Self::give_back`]. See
    /// `RingCore::retire_region`.
    pub fn retire_region(&self, id: BufferRegionId) -> Result<(), RegionError> {
        self.shared.inner.borrow_mut().ring.retire_region(id)
    }

    /// Retired regions that still wait for a buffer.
    pub fn retired_regions(&self) -> usize {
        self.shared.inner.borrow().ring.retired_regions()
    }

    pub fn checkout(&self, id: BufferRegionId) -> Result<Buffer, CheckoutError> {
        self.shared.inner.borrow_mut().ring.checkout(id)
    }

    /// Return `buffer` to its region.
    ///
    /// A buffer this ring cannot take back is forgotten, because dropping one
    /// panics. It is never reused, so that is a leak and nothing worse. Only
    /// a caller bug gets here, such as a buffer of another ring, so debug
    /// builds panic after forgetting it.
    pub fn give_back(&self, buffer: Buffer) {
        self.shared.give_back(buffer);
    }

    /// Return every buffer, as [`Self::give_back`].
    ///
    /// The slots are given back one by one rather than through an iterator,
    /// whose building and dropping cost more than the give-back itself on
    /// the usual list, which by now holds nothing.
    pub fn give_back_all(&self, buffers: impl Into<Buffers>) {
        let ([first, second], spilled) = buffers.into().into_parts();
        if let Some(first) = first {
            self.give_back(first);
        }
        self.give_back_rest(second, spilled);
    }

    /// Keep the first buffer, if there is one, and return the rest, as
    /// [`Self::give_back`].
    #[must_use]
    pub fn keep_first(&self, buffers: Buffers) -> Option<Buffer> {
        let ([first, second], spilled) = buffers.into_parts();
        self.give_back_rest(second, spilled);
        first
    }

    fn give_back_rest(&self, second: Option<Buffer>, spilled: Vec<Buffer>) {
        if let Some(second) = second {
            self.give_back(second);
        }
        if !spilled.is_empty() {
            self.give_back_spilled(spilled);
        }
    }

    /// Only a list of three or more spills, so this stays off the hot path.
    #[cold]
    #[inline(never)]
    fn give_back_spilled(&self, spilled: Vec<Buffer>) {
        for buffer in spilled {
            self.give_back(buffer);
        }
    }

    pub fn free_buffers(&self, id: BufferRegionId) -> Result<usize, RegionError> {
        self.shared.inner.borrow().ring.free_buffers(id)
    }

    pub fn buffer_size(&self, id: BufferRegionId) -> Result<usize, RegionError> {
        self.shared.inner.borrow().ring.buffer_size(id)
    }

    /// Read `transfer` from a seekable `fd` at `position`, issued as `issue`
    /// says. May complete short.
    pub fn read_at(
        &self,
        fd: RawFd,
        position: u64,
        issue: Issue,
        transfer: Transfer,
    ) -> OpFut<usize> {
        self.transfer(Direction::Read, fd, Offset::At(position), issue, transfer)
    }

    /// Write `transfer` to a seekable `fd` at `position`, issued as `issue`
    /// says. May complete short.
    pub fn write_at(
        &self,
        fd: RawFd,
        position: u64,
        issue: Issue,
        transfer: Transfer,
    ) -> OpFut<usize> {
        self.transfer(Direction::Write, fd, Offset::At(position), issue, transfer)
    }

    /// Read `transfer` from a stream `fd` (socket, pipe, eventfd).
    pub fn read(&self, fd: RawFd, transfer: Transfer) -> OpFut<usize> {
        self.transfer(Direction::Read, fd, Offset::Stream, Issue::Inline, transfer)
    }

    /// Receive into `transfer` from a stream socket `fd`, by address rather
    /// than through the fixed-buffer table, so the buffer's region may retire
    /// while it is in flight. It waits for every byte of `transfer`
    /// (`MSG_WAITALL`), and completes short only when the socket fails or the
    /// peer closes.
    pub fn receive(&self, fd: RawFd, transfer: Transfer) -> OpFut<usize> {
        self.op(Submit::Receive { fd, transfer })
    }

    /// Write `transfer` to a stream `fd` (socket, pipe).
    pub fn write(&self, fd: RawFd, transfer: Transfer) -> OpFut<usize> {
        self.transfer(
            Direction::Write,
            fd,
            Offset::Stream,
            Issue::Inline,
            transfer,
        )
    }

    /// One `SENDMSG` of `ranges`, in that order, on a stream socket `fd`.
    ///
    /// Completes with the byte count of all of them together, which may be
    /// short, and the ranges, in the same `Vec`. They may come from different
    /// Buffer regions. `ranges` holds 1 to [`crate::MAX_SEND_RANGES`]; any
    /// other count fails with `EINVAL`.
    pub fn send(&self, fd: RawFd, ranges: Vec<Transfer>) -> OpFut<SendResult> {
        self.op(Submit::Send { fd, ranges })
    }

    /// Send `transfer` on a stream socket `fd` without copying it. The kernel
    /// goes on after a short send by itself, so a short count means that the
    /// socket has failed.
    ///
    /// Completes with the byte count and, in place of the buffer, no ranges:
    /// the ring gives the buffer back once the kernel no longer reads it,
    /// which is when the peer has acknowledged the bytes. The buffer comes
    /// back here only when the kernel never took it. `report` tells
    /// afterwards whether the kernel copied the bytes after all.
    pub fn send_zero_copy(
        &self,
        fd: RawFd,
        transfer: Transfer,
        report: CopyReport,
    ) -> OpFut<Transferred> {
        self.shared
            .inner
            .borrow_mut()
            .ring
            .note_zero_copy(&transfer);
        self.op(Submit::ZeroCopy {
            fd,
            transfer,
            report,
        })
    }

    /// Buffers of `id` that are out in a zero-copy send, from when it is made
    /// until the kernel no longer reads them.
    pub fn zero_copy_buffers(&self, id: BufferRegionId) -> Result<usize, RegionError> {
        self.shared.inner.borrow().ring.zero_copy_buffers(id)
    }

    /// Whether every page of the region is a huge one. `false` also when the
    /// kernel does not tell, and for a region that asks for none.
    pub fn is_on_huge_pages(&self, id: BufferRegionId) -> Result<bool, RegionError> {
        self.shared.inner.borrow().ring.is_on_huge_pages(id)
    }

    /// Return the buffer of every range in `ranges`, which keeps its
    /// capacity for the next send.
    pub fn give_back_ranges(&self, ranges: &mut Vec<Transfer>) {
        for range in ranges.drain(..) {
            self.give_back(range.into_buffer());
        }
    }

    /// `fsync` of `fd` (data and metadata).
    pub fn fsync(&self, fd: RawFd) -> OpFut<()> {
        self.op(Submit::Fsync { fd })
    }

    /// `fallocate(2)` with the given mode flags.
    pub fn fallocate(&self, fd: RawFd, offset: u64, len: u64, mode: i32) -> OpFut<()> {
        self.op(Submit::Fallocate {
            fd,
            offset,
            len,
            mode,
        })
    }

    /// Close `fd` through the ring. The descriptor is consumed at submit.
    pub fn close(&self, fd: OwnedFd) -> OpFut<()> {
        self.op(Submit::Close { fd })
    }

    /// Wait until another thread wakes the private futex `word` with
    /// [`futex_wake_all`]. It completes at once if `word` no longer holds
    /// `expected` when the kernel arms it, so a change made and woken before
    /// that is never missed. An abort ends it with `ECANCELED`.
    ///
    /// The wake is a Ring event, so a Ring task can wait for another thread
    /// this way (ADR-0076).
    pub fn futex_wait(&self, word: Arc<AtomicU32>, expected: u32) -> OpFut<()> {
        self.op(Submit::FutexWait { word, expected })
    }

    /// Sleep until `duration` elapses, or until the sleep is aborted.
    pub fn sleep(&self, duration: Duration) -> OpFut<()> {
        self.op(Submit::Sleep {
            duration,
            early: None,
        })
    }

    /// Sleep like [`Self::sleep`], or until the returned waker is woken on
    /// this ring's thread. An early end completes with `ECANCELED`, or at
    /// once if the waker was woken before the sleep was submitted.
    pub fn wakeable_sleep(&self, duration: Duration) -> (OpFut<()>, Waker) {
        let early = Arc::new(EarlyWake::default());
        let waker = Waker::from(Arc::clone(&early));
        let op = self.op(Submit::Sleep {
            duration,
            early: Some(early),
        });
        (op, waker)
    }

    fn transfer(
        &self,
        direction: Direction,
        fd: RawFd,
        offset: Offset,
        issue: Issue,
        transfer: Transfer,
    ) -> OpFut<usize> {
        self.op(Submit::Transfer {
            direction,
            fd,
            offset,
            issue,
            transfer,
        })
    }

    fn op<T>(&self, submit: Submit) -> OpFut<T> {
        OpFut::new(&self.shared, submit)
    }

    fn drive<F: Future>(
        &self,
        root_id: usize,
        mut root: Pin<&mut F>,
        before_wait: &mut impl FnMut(),
    ) -> F::Output {
        let mut root_ready = true;
        loop {
            if root_ready {
                root_ready = false;
                let waker = task_waker(root_id);
                let mut context = Context::from_waker(&waker);
                let _guard = CurrentGuard::enter(root_id);
                match root.as_mut().poll(&mut context) {
                    Poll::Ready(value) => return value,
                    Poll::Pending => {}
                }
            }
            let task_id = self.shared.ready.borrow_mut().pop_front();
            match task_id {
                Some(task_id) if task_id == root_id => root_ready = true,
                Some(task_id) => self.poll_task(task_id),
                None => self.wait_one(before_wait),
            }
        }
    }

    /// Make the waiter of the next completion ready. `before_wait` runs only
    /// when that takes a wait, which a task it wakes puts off. The ring is
    /// then entered without waiting, so that a hook that keeps waking tasks
    /// does not hold completions back from the others.
    fn wait_one(&self, before_wait: &mut impl FnMut()) {
        let ready = self.shared.inner.borrow_mut().ring.next_ready();
        if let Some(ready) = ready {
            enqueue(&self.shared.ready, ready.waiter);
            return;
        }
        before_wait();
        if !self.shared.ready.borrow().is_empty() {
            // The next wait meets the same failure and reports it.
            let _ = self.shared.inner.borrow_mut().ring.submit_and_harvest();
            return;
        }
        let ready = {
            let mut inner = self.shared.inner.borrow_mut();
            match inner.ring.wait_next() {
                Ok(ready) => ready,
                Err(WaitError::Idle) => {
                    panic!("event loop idle while tasks are parked and nothing is in flight")
                }
                Err(WaitError::Io(err)) => panic!("event loop wait: {err}"),
            }
        };
        enqueue(&self.shared.ready, ready.waiter);
    }

    fn poll_task(&self, task_id: usize) {
        let future = {
            let mut inner = self.shared.inner.borrow_mut();
            let Some(task) = inner.tasks.get_mut(task_id) else {
                return;
            };
            task.future.take()
        };
        let Some(mut future) = future else {
            return;
        };
        let waker = task_waker(task_id);
        let mut context = Context::from_waker(&waker);
        let _guard = CurrentGuard::enter(task_id);
        let polled = future.as_mut().poll(&mut context);
        drop(_guard);
        let mut inner = self.shared.inner.borrow_mut();
        match polled {
            Poll::Pending => {
                if let Some(task) = inner.tasks.get_mut(task_id) {
                    task.future = Some(future);
                }
            }
            Poll::Ready(()) => {
                inner.tasks.remove(task_id);
            }
        }
    }
}

impl Shared {
    fn give_back(&self, buffer: Buffer) {
        let refused = self.inner.borrow_mut().ring.give_back(buffer).err();
        let reason = refused.map(|error| {
            std::mem::forget(error.buffer);
            error.error
        });
        debug_assert!(
            reason.is_none(),
            "gave back a buffer this ring cannot take back: {reason:?}"
        );
    }
}

/// Names this thread's ready queue for its wakers, until dropped.
struct DrivingGuard;

impl DrivingGuard {
    fn enter(shared: &Rc<Shared>) -> Self {
        DRIVING.set(Some(Rc::clone(&shared.ready)));
        DRIVING_RING.set(Some(Rc::downgrade(shared)));
        Self
    }
}

impl Drop for DrivingGuard {
    fn drop(&mut self) {
        DRIVING.set(None);
        DRIVING_RING.set(None);
    }
}

/// Abort operation `id` on the ring this thread drives. Nothing happens
/// off that thread, or while the ring is borrowed; the sleep then ends on
/// its own timer.
fn abort_on_driving_ring(id: crate::ring::OpId) {
    DRIVING_RING.with_borrow(|ring| {
        let Some(shared) = ring.as_ref().and_then(Weak::upgrade) else {
            return;
        };
        if let Ok(mut inner) = shared.inner.try_borrow_mut() {
            let _ = inner.ring.abort(id);
        }
    });
}

struct CurrentGuard;

impl CurrentGuard {
    fn enter(task_id: usize) -> Self {
        CURRENT_TASK.set(Some(task_id));
        Self
    }
}

impl Drop for CurrentGuard {
    fn drop(&mut self) {
        CURRENT_TASK.set(None);
    }
}

fn enqueue(ready: &ReadyQueue, task_id: usize) {
    ready.borrow_mut().push_back(task_id);
}

/// Wake every waiter of the private futex `word`, from any thread. Change
/// `word` first: a wait armed after the change then ends at once.
pub fn futex_wake_all(word: &AtomicU32) {
    // SAFETY: FUTEX_WAKE reads no memory; the kernel only hashes the address,
    // and `word` is a live `AtomicU32`, which has the layout of a `u32`.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            i32::MAX,
        );
    }
}

#[cfg(test)]
mod tests;
