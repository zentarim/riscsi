//! [`RingCore`]: one io_uring owned and driven by the thread that created it,
//! with no Tokio underneath (ADR-0050).
//!
//! The owner registers Buffer regions, checks buffers out, and schedules
//! reads, writes, socket receives, vectored sends, sleeps, fsyncs, fallocates,
//! and closes.
//! Each in-flight operation is one slab record keyed by the kernel
//! `user_data`. The record holds the buffers, an opaque waiter, and the
//! result once the CQE is stored.
//! Schedule returns an [`OpId`] used to [`RingCore::abort`] that operation;
//! abort is a request, not a Ring event. [`RingCore::wait_next`] returns the
//! [`OpId`] and waiter of a record whose result is stored. The caller takes
//! the result with [`RingCore::take_result`], which frees the slot.
//!
//! A completed record whose future is gone stays occupied until this ring is
//! dropped. That happens only on a panic path: dropping an in-flight future
//! panics, and while already panicking the drop leaves the record in place.
//! Drop aborts anything still live, then takes every stored result and
//! gives its buffers back. It frees the memory of every idle region and
//! leaks a region with a buffer still checked out, so that handle stays
//! valid. A CQE whose `user_data` is unknown, stale, or already stored
//! is ignored. Its buffer, if any, is still in the live record or was already
//! returned; there is nothing further to give back.
//!
//! Every operation runs to completion and returns its buffers, including on
//! failure (none when the operation held none). A read or write may complete
//! short; looping to an exact length is the caller's job, and the same path
//! serves seekable files (with a position) and stream descriptors (without).
//! [`RingCore::schedule_close`] takes the descriptor. The other schedules take
//! its number, which must stay open until the result is taken.
//!
//! Kernel access is confined to the private `raw` module.

mod buffer;
mod error;
mod pending;
mod raw;
mod region;
mod report;
mod table;
mod transfer;

use std::fmt;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

use io_uring::cqueue;
use io_uring::types::Timespec;

pub use buffer::{Buffer, BufferRegionId, Buffers};
pub use error::{
    AbortError, CheckoutError, CloseError, RegionError, ReturnError, ScheduleError, WaitError,
};
pub use region::{RegionSpec, SpecError};
pub use report::CopyReport;
pub use table::IORING_MAX_REG_BUFFERS;
pub use transfer::{Issue, Transfer, TransferError};

pub use pending::MAX_SEND_RANGES;
pub(crate) use pending::{Held, ReadyOp};
pub(crate) use transfer::{Direction, Offset};

use pending::{OpKind, PendingTable};
use raw::{Entry, RawRing};
use table::RegionTable;

/// Ring identity of one in-flight operation, issued by a schedule call.
///
/// The kernel `user_data` holds both fields, so the generation rejects a stale
/// id or CQE after the slot is reused, and an abort reaches this operation
/// alone. Used to [`RingCore::abort`] that operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct OpId {
    index: u32,
    generation: u32,
}

impl OpId {
    pub(crate) fn from_parts(index: u32, generation: u32) -> Self {
        Self { index, generation }
    }

    pub(crate) fn index(self) -> u32 {
        self.index
    }

    pub(crate) fn generation(self) -> u32 {
        self.generation
    }

    /// Kernel `user_data`: the generation above the index.
    pub(crate) fn user_data(self) -> u64 {
        u64::from(self.generation) << 32 | u64::from(self.index)
    }

    pub(crate) fn from_user_data(user_data: u64) -> Self {
        Self {
            index: user_data as u32,
            generation: (user_data >> 32) as u32,
        }
    }
}

/// One io_uring instance owned and driven by the thread that created it.
///
/// `!Send`: the ring, its regions, and every [`Buffer`] stay on that thread.
pub(crate) struct RingCore {
    raw: RawRing,
    regions: RegionTable,
    pending: PendingTable,
    sq_entries: u32,
    max_regions: u32,
}

/// Fold one CQE. Only a zero-copy send posts two: its result, and later a
/// notification that the kernel no longer reads the buffer, which then goes
/// back to its region.
fn store(
    pending: &mut PendingTable,
    regions: &mut RegionTable,
    (user_data, result, flags): (u64, i32, u32),
) {
    if flags == 0 {
        pending.store_result(user_data, result);
    } else {
        store_flagged(pending, regions, (user_data, result, flags));
    }
}

#[cold]
#[inline(never)]
fn store_flagged(
    pending: &mut PendingTable,
    regions: &mut RegionTable,
    (user_data, result, flags): (u64, i32, u32),
) {
    if cqueue::notif(flags) {
        let copied = result.cast_unsigned() & raw::ZC_COPIED != 0;
        if let Some(buffer) = pending.end_zero_copy(user_data, copied) {
            return_to(regions, buffer);
        }
    } else if cqueue::more(flags) {
        pending.store_lent(user_data, result);
    } else {
        pending.store_result(user_data, result);
    }
}

fn return_to(regions: &mut RegionTable, buffer: Buffer) {
    if let Err((_error, buffer)) = regions.give_back(buffer) {
        std::mem::forget(buffer);
    }
}

impl RingCore {
    /// Create the ring with `sq_entries` submission slots and an empty
    /// fixed-buffer table for up to `max_regions` Buffer regions
    /// (`1..=IORING_MAX_REG_BUFFERS`).
    ///
    /// `sq_entries` must be a non-zero power of two so the requested depth
    /// matches the kernel. Open fails with [`io::ErrorKind::Unsupported`]
    /// unless the kernel provides `READ_FIXED`, `WRITE_FIXED`, `SENDMSG`,
    /// `TIMEOUT`, `ASYNC_CANCEL`, `FSYNC`, `FALLOCATE`, and `CLOSE`.
    /// `IORING_SETUP_DEFER_TASKRUN` needs Linux 6.1.
    pub fn new(sq_entries: u32, max_regions: u32) -> io::Result<Self> {
        if sq_entries == 0 || !sq_entries.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RingCore sq_entries must be a non-zero power of two",
            ));
        }
        if max_regions == 0 || max_regions as usize > IORING_MAX_REG_BUFFERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("RingCore max_regions must be in 1..={IORING_MAX_REG_BUFFERS}"),
            ));
        }
        let raw = RawRing::open(sq_entries, max_regions)?;
        Ok(Self {
            raw,
            regions: RegionTable::new(max_regions),
            pending: PendingTable::new(),
            sq_entries,
            max_regions,
        })
    }

    /// Allocate and register a Buffer region.
    pub fn register_region(&mut self, spec: RegionSpec) -> Result<BufferRegionId, RegionError> {
        let region = self.regions.register(spec)?;
        let id = region.id();
        let base = region.base();
        let len = region.len();
        if let Err(err) = self.raw.map_slot(id.slot, base, len) {
            drop(self.regions.abandon(id));
            return Err(RegionError::Io(err));
        }
        Ok(id)
    }

    /// Unregister and free an idle region (no buffer checked out or in flight).
    pub fn unregister_region(&mut self, id: BufferRegionId) -> Result<(), RegionError> {
        let region = self.regions.unregister(id)?;
        match self.raw.clear_slot(id.slot) {
            Ok(()) => {
                drop(region);
                Ok(())
            }
            Err(err) => {
                // The kernel may still map this memory; never hand it back to
                // the allocator.
                region.leak();
                Err(RegionError::Io(err))
            }
        }
    }

    /// Unregister `id` even while some of its buffers are out.
    ///
    /// Its fixed-buffer slot is cleared now and can take a new region. The
    /// memory goes now if no buffer is out, and otherwise when the last one
    /// comes back to [`Self::give_back`]. Until then a buffer still out
    /// stays valid, and a send may hold it, but nothing more can be checked
    /// out of `id`.
    ///
    /// Refused with [`RegionError::Busy`] while a fixed-buffer read or write
    /// of the region is in flight: a kernel may look the slot up again when
    /// it retries one, and then fails it with `EFAULT`. When the kernel
    /// refuses to clear the slot, the region stays registered as it was.
    pub fn retire_region(&mut self, id: BufferRegionId) -> Result<(), RegionError> {
        self.regions.get(id)?;
        if self.pending.fixed_in_flight(id) {
            return Err(RegionError::Busy);
        }
        self.raw.clear_slot(id.slot).map_err(RegionError::Io)?;
        self.regions.retire(id)?;
        Ok(())
    }

    /// Retired regions that still wait for a buffer.
    pub fn retired_regions(&self) -> usize {
        self.regions.retired_len()
    }

    /// Buffer size of a registered region.
    pub fn buffer_size(&self, id: BufferRegionId) -> Result<usize, RegionError> {
        Ok(self.regions.get(id)?.buffer_size())
    }

    /// Buffers of `id` not checked out or in flight.
    pub fn free_buffers(&self, id: BufferRegionId) -> Result<usize, RegionError> {
        Ok(self.regions.get(id)?.free_count())
    }

    /// Buffers of `id` that are out in a zero-copy send.
    pub fn zero_copy_buffers(&self, id: BufferRegionId) -> Result<usize, RegionError> {
        Ok(self.regions.get(id)?.zero_copy_count())
    }

    /// Whether every page of `id` is a huge one.
    pub fn is_on_huge_pages(&self, id: BufferRegionId) -> Result<bool, RegionError> {
        Ok(self.regions.get(id)?.is_on_huge_pages())
    }

    /// Count `transfer`'s buffer as out in a zero-copy send, until it comes
    /// back.
    pub fn note_zero_copy(&mut self, transfer: &Transfer) {
        self.regions.note_zero_copy(transfer.buffer());
    }

    /// Check out any free buffer of `id`.
    pub fn checkout(&mut self, id: BufferRegionId) -> Result<Buffer, CheckoutError> {
        match self.regions.checkout(id) {
            Ok(Some(buffer)) => Ok(buffer),
            Ok(None) => Err(CheckoutError::Exhausted),
            Err(_) => Err(CheckoutError::UnknownRegion),
        }
    }

    /// Return a checked-out buffer to its region.
    pub fn give_back(&mut self, buffer: Buffer) -> Result<(), ReturnError> {
        self.regions
            .give_back(buffer)
            .map_err(|(error, buffer)| ReturnError { error, buffer })
    }

    /// Cap the I/O workers that issue this ring's file and block device
    /// operations at `bounded` per NUMA node, and return the cap before.
    ///
    /// The cap belongs to the calling thread, which owns this ring.
    pub fn set_max_workers(&mut self, bounded: NonZeroU32) -> io::Result<u32> {
        self.raw.exchange_max_workers(bounded.get())
    }

    /// The cap [`Self::set_max_workers`] sets.
    pub fn max_workers(&mut self) -> io::Result<u32> {
        self.raw.exchange_max_workers(0)
    }

    /// Schedule a read or write of `transfer` on `fd`.
    ///
    /// [`Offset::At`] addresses a seekable file: after a short completion of
    /// `k` bytes, resume at `position + k`. [`Offset::Stream`] is for a stream
    /// descriptor (socket, pipe), which has no position; on a seekable file it
    /// uses, and advances, the descriptor's own file position. `issue` says
    /// which thread issues it.
    ///
    /// `fd` must stay open until this operation's result has been taken.
    /// `waiter` is an opaque task id stored on the record; the ring does not
    /// interpret it.
    pub fn schedule_transfer(
        &mut self,
        direction: Direction,
        fd: RawFd,
        offset: Offset,
        issue: Issue,
        transfer: Transfer,
        waiter: usize,
    ) -> Result<OpId, ScheduleError> {
        let Transfer {
            buffer,
            offset: start,
            len,
        } = transfer;
        let slot = buffer.region().slot;
        let start = buffer.ptr().as_ptr().wrapping_add(start as usize);
        let op_id = self.pending.insert_transfer(buffer, waiter);
        let sqe = raw::transfer_sqe(direction, fd, offset, issue, slot, start, len)
            .user_data(op_id.user_data());
        // SAFETY: a fixed transfer reaches only memory registered at `slot`,
        // and the kernel fails it with `EFAULT` when the range lies outside,
        // which is what a buffer of another ring gets. The record owns the
        // buffer until its CQE is stored, and a region with a buffer out stays
        // registered.
        if let Err(error) = unsafe { self.push(&sqe) } {
            let held = self
                .pending
                .take_unsubmitted(op_id)
                .expect("just inserted with its buffer");
            return Err(ScheduleError { error, held });
        }
        Ok(op_id)
    }

    /// Schedule one `RECV` into `transfer` on the stream socket `fd`, with
    /// `MSG_WAITALL`. It completes short only when the socket fails or the
    /// peer closes after some bytes; after `k` bytes, resume at
    /// `offset + k`.
    ///
    /// The receive reaches its buffer by address, not through the
    /// fixed-buffer table, as a send does. So the buffer's region may retire
    /// while it is in flight, and its memory stays until the buffer comes
    /// back.
    ///
    /// `fd` must stay open until this operation's result has been taken.
    pub fn schedule_receive(
        &mut self,
        fd: RawFd,
        transfer: Transfer,
        waiter: usize,
    ) -> Result<OpId, ScheduleError> {
        let Transfer {
            buffer,
            offset: start,
            len,
        } = transfer;
        let start = buffer.ptr().as_ptr().wrapping_add(start as usize);
        let op_id = self.pending.insert_receive(buffer, waiter);
        let sqe = raw::recv_sqe(fd, start, len).user_data(op_id.user_data());
        // SAFETY: the range lies inside the buffer, as `Transfer` guarantees,
        // and the record owns the buffer until its CQE is stored. A region
        // with a buffer out keeps its memory, retired or not, until the
        // buffer comes back.
        if let Err(error) = unsafe { self.push(&sqe) } {
            let held = self
                .pending
                .take_unsubmitted(op_id)
                .expect("just inserted with its buffer");
            return Err(ScheduleError { error, held });
        }
        Ok(op_id)
    }

    /// Schedule one `SENDMSG` of `ranges`, in that order, on the stream
    /// socket `fd`, with `MSG_NOSIGNAL`.
    ///
    /// The result is the byte count of all of them together, which may be
    /// short; on a short completion of `k` bytes, the first `k` bytes in
    /// wire order have gone. The buffers need not share a region: this send
    /// does not use the fixed-buffer table, and the kernel copies from each.
    /// `ranges` holds 1 to [`MAX_SEND_RANGES`]; any other count fails with
    /// `EINVAL` and gives `ranges` back.
    ///
    /// `fd` must stay open until this operation's result has been taken.
    pub fn schedule_send(
        &mut self,
        fd: RawFd,
        ranges: Vec<Transfer>,
        waiter: usize,
    ) -> Result<OpId, ScheduleError> {
        if !(1..=MAX_SEND_RANGES).contains(&ranges.len()) {
            return Err(ScheduleError {
                error: io::Error::from_raw_os_error(libc::EINVAL),
                held: Held::Ranges(ranges),
            });
        }
        let (op_id, msg) = self.pending.insert_send(ranges, waiter);
        let sqe = raw::send_msg_sqe(fd, msg).user_data(op_id.user_data());
        // SAFETY: `insert_send` keeps the `msghdr` and the iovecs it names
        // valid and in place until the record is taken, which needs the CQE.
        // Each iovec lies inside its buffer, as `Transfer` guarantees, and the
        // record owns every buffer until then. A region with a buffer out
        // stays registered, so their memory stays live.
        if let Err(error) = unsafe { self.push(&sqe) } {
            let held = self
                .pending
                .take_unsubmitted(op_id)
                .expect("just inserted with its buffers");
            return Err(ScheduleError { error, held });
        }
        Ok(op_id)
    }

    /// Schedule a zero-copy send of `transfer` on the stream socket `fd`.
    ///
    /// The result is the byte count, short only when the send failed after
    /// some bytes. It comes without the buffer, which goes back to its region
    /// by itself once the kernel no longer reads it. TCP may have to send the
    /// bytes again, so that is when the peer has acknowledged them, however
    /// long that takes.
    ///
    /// `fd` must stay open until this operation's result has been taken.
    pub fn schedule_zero_copy(
        &mut self,
        fd: RawFd,
        transfer: Transfer,
        report: CopyReport,
        waiter: usize,
    ) -> Result<OpId, ScheduleError> {
        let Transfer {
            buffer,
            offset,
            len,
        } = transfer;
        let start = buffer.ptr().as_ptr().wrapping_add(offset as usize);
        let op_id = self.pending.insert_zero_copy(buffer, report, waiter);
        let sqe = raw::send_zc_sqe(fd, start.cast_const(), len).user_data(op_id.user_data());
        // SAFETY: the range lies inside the buffer, as `Transfer` guarantees.
        // The slot owns the buffer until the kernel's notification, and a
        // region with a buffer out keeps its memory, retired or not. A ring
        // that is dropped before that unmaps the memory, and the kernel then
        // still holds the pages it reads.
        if let Err(error) = unsafe { self.push(&sqe) } {
            let held = self
                .pending
                .take_unsubmitted(op_id)
                .expect("just inserted with its buffer");
            return Err(ScheduleError { error, held });
        }
        Ok(op_id)
    }

    /// Schedule a sleep. The result is stored once `duration` has elapsed, or
    /// sooner if the sleep is aborted.
    pub fn schedule_sleep(
        &mut self,
        duration: Duration,
        waiter: usize,
    ) -> Result<OpId, ScheduleError> {
        let (op_id, timespec) = self.pending.insert_sleep(Timespec::from(duration), waiter);
        let sqe = raw::timeout_sqe(timespec).user_data(op_id.user_data());
        // SAFETY: `insert_sleep` keeps `timespec` valid and in place until the
        // record is taken, which needs the CQE.
        if let Err(err) = unsafe { self.push(&sqe) } {
            self.pending.take_unsubmitted(op_id);
            return Err(io_schedule(err));
        }
        Ok(op_id)
    }

    /// Schedule an `fsync` of `fd` (data and metadata; not `fdatasync`).
    ///
    /// `fd` must stay open until this operation's result has been taken.
    pub fn schedule_fsync(&mut self, fd: RawFd, waiter: usize) -> Result<OpId, ScheduleError> {
        let sqe = raw::fsync_sqe(fd);
        // SAFETY: an fsync SQE points at no memory.
        unsafe { self.push_plain(OpKind::Fsync, sqe, waiter) }.map_err(io_schedule)
    }

    /// Schedule a wait on the private futex `word`, which ends when another
    /// thread wakes it, at once if `word` no longer holds `expected`, or when
    /// the wait is aborted.
    pub fn schedule_futex_wait(
        &mut self,
        word: Arc<AtomicU32>,
        expected: u32,
        waiter: usize,
    ) -> Result<OpId, ScheduleError> {
        let sqe = raw::futex_wait_sqe(word.as_ptr().cast_const(), expected);
        let op_id = self.pending.insert_futex_wait(word, waiter);
        let sqe = sqe.user_data(op_id.user_data());
        // SAFETY: the record holds `word` until its result is taken, which
        // needs the CQE, and teardown leaks it, so the word the SQE points
        // at outlives the kernel's use of it.
        if let Err(err) = unsafe { self.push(&sqe) } {
            self.pending.take_unsubmitted(op_id);
            return Err(io_schedule(err));
        }
        Ok(op_id)
    }

    /// Schedule `fallocate` on `fd` for `len` bytes at `offset`.
    ///
    /// `mode` is passed through to the kernel (`fallocate(2)` flags). `len`
    /// of zero has the kernel's meaning for that mode. `fd` must stay open
    /// until this operation's result has been taken.
    pub fn schedule_fallocate(
        &mut self,
        fd: RawFd,
        offset: u64,
        len: u64,
        mode: i32,
        waiter: usize,
    ) -> Result<OpId, ScheduleError> {
        let sqe = raw::fallocate_sqe(fd, offset, len, mode);
        // SAFETY: a fallocate SQE points at no memory.
        unsafe { self.push_plain(OpKind::Fallocate, sqe, waiter) }.map_err(io_schedule)
    }

    /// Schedule `close` of `fd`.
    ///
    /// Takes ownership. If the submission queue refuses the entry, [`CloseError`]
    /// returns the descriptor and nothing was closed. Once this returns
    /// [`Ok`], the descriptor is gone: the result does not carry it, on
    /// success, on failure, or after [`Self::abort`].
    pub fn schedule_close(&mut self, fd: OwnedFd, waiter: usize) -> Result<OpId, CloseError> {
        let sqe = raw::close_sqe(fd.as_raw_fd());
        // SAFETY: a close SQE points at no memory.
        match unsafe { self.push_plain(OpKind::Close, sqe, waiter) } {
            Ok(op_id) => {
                // The kernel now owns the descriptor number. Forgetting the
                // wrapper must not close it a second time.
                let _forgotten = fd.into_raw_fd();
                Ok(op_id)
            }
            Err(err) => Err(CloseError { kind: err, fd }),
        }
    }

    /// Request to stop one in-flight operation. The result is still that
    /// operation's outcome (typically `ECANCELED`, or a normal success if the
    /// kernel could not abort), with the buffer it held.
    ///
    /// The request is queued; with `IORING_SETUP_DEFER_TASKRUN` it normally
    /// runs at the next [`Self::wait_next`]. A full submission queue is
    /// flushed first, same as schedule. Unknown, already-completed, or stale
    /// [`OpId`] values return [`AbortError::Unknown`]. A second abort of a
    /// still-live operation is `Ok` and does not queue another request.
    pub fn abort(&mut self, id: OpId) -> Result<(), AbortError> {
        loop {
            if !self.pending.is_live(id) {
                return Err(AbortError::Unknown);
            }
            if self.pending.abort_requested(id) {
                return Ok(());
            }
            let sqe = raw::cancel_sqe(id.user_data());
            // SAFETY: a cancel SQE points at no memory.
            if unsafe { self.raw.try_push(&sqe) } {
                self.pending.mark_abort_requested(id);
                return Ok(());
            }
            self.flush().map_err(AbortError::Io)?;
        }
    }

    /// Request abort of every live record whose waiter is `waiter`.
    pub fn abort_for_waiter(&mut self, waiter: usize) {
        let ids = self.pending.in_flight_ids_for(waiter);
        for id in ids {
            let _ = self.abort(id);
        }
    }

    /// Submit everything scheduled and block until the next stored result.
    ///
    /// Returns the record's [`OpId`] and waiter. The result stays in the
    /// record until [`Self::take_result`]. Returns [`WaitError::Idle`] instead
    /// of blocking when nothing is in flight; a bounded wait is expressed by
    /// scheduling a sleep.
    pub fn wait_next(&mut self) -> Result<ReadyOp, WaitError> {
        if self.pending.is_empty() {
            return Err(WaitError::Idle);
        }
        loop {
            if let Some(ready) = self.pending.pop_ready() {
                return Ok(ready);
            }
            self.enter(1).map_err(WaitError::Io)?;
        }
    }

    /// A record whose result is stored, as [`Self::wait_next`], if one is here
    /// without entering the kernel.
    pub fn next_ready(&mut self) -> Option<ReadyOp> {
        self.pending.pop_ready()
    }

    /// Submit everything scheduled and store what has completed, without
    /// waiting.
    pub fn submit_and_harvest(&mut self) -> io::Result<()> {
        self.flush()
    }

    /// [`Self::wait_next`] bounded by `timeout`.
    ///
    /// [`libc::ETIME`] means the wait ended with nothing new. A completion
    /// that lands as the wait expires is still returned.
    #[cfg(test)]
    fn wait_next_within(&mut self, timeout: Duration) -> Result<ReadyOp, WaitError> {
        if self.pending.is_empty() {
            return Err(WaitError::Idle);
        }
        let started = Instant::now();
        loop {
            if let Some(ready) = self.pending.pop_ready() {
                return Ok(ready);
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(WaitError::Io(io::Error::from_raw_os_error(libc::ETIME)));
            }
            match self.enter_within(1, remaining) {
                Ok(()) => {}
                Err(err) if err.raw_os_error() == Some(libc::ETIME) => {
                    if let Some(ready) = self.pending.pop_ready() {
                        return Ok(ready);
                    }
                    return Err(WaitError::Io(err));
                }
                Err(err) => return Err(WaitError::Io(err)),
            }
        }
    }

    /// Take a stored result and free the slot. The buffers come back with it.
    ///
    /// A read, write or send returns its byte count, which may be short, and
    /// `0` is end of stream or end of file. Every other operation returns `0`.
    pub fn take_result(&mut self, id: OpId) -> Option<(io::Result<usize>, Held)> {
        self.pending.take_result(id)
    }

    /// Submit everything queued without waiting for a completion.
    fn flush(&mut self) -> io::Result<()> {
        let RingCore {
            raw,
            pending,
            regions,
            ..
        } = self;
        raw.flush(&mut |user_data, result, flags| {
            store(pending, regions, (user_data, result, flags));
        })
    }

    fn enter(&mut self, want: usize) -> io::Result<()> {
        let RingCore {
            raw,
            pending,
            regions,
            ..
        } = self;
        raw.enter_and_harvest(want, &mut |user_data, result, flags| {
            store(pending, regions, (user_data, result, flags));
        })
    }

    #[cfg(test)]
    fn enter_within(&mut self, want: usize, timeout: Duration) -> io::Result<()> {
        let RingCore {
            raw,
            pending,
            regions,
            ..
        } = self;
        raw.enter_and_harvest_timeout(want, timeout, &mut |user_data, result, flags| {
            store(pending, regions, (user_data, result, flags));
        })
    }

    /// Queue `sqe`, flushing whenever the submission queue is full.
    ///
    /// # Safety
    ///
    /// As [`RawRing::try_push`].
    unsafe fn push(&mut self, sqe: &Entry) -> io::Result<()> {
        loop {
            // SAFETY: the caller upholds the contract of `try_push`.
            if unsafe { self.raw.try_push(sqe) } {
                return Ok(());
            }
            self.flush()?;
        }
    }

    /// Insert a record that holds no memory and queue its `sqe`.
    ///
    /// # Safety
    ///
    /// `sqe` must point at no memory.
    unsafe fn push_plain(&mut self, kind: OpKind, sqe: Entry, waiter: usize) -> io::Result<OpId> {
        let op_id = self.pending.insert_plain(kind, waiter);
        let sqe = sqe.user_data(op_id.user_data());
        // SAFETY: the caller promises `sqe` points at no memory.
        if let Err(err) = unsafe { self.push(&sqe) } {
            self.pending.take_unsubmitted(op_id);
            return Err(err);
        }
        Ok(op_id)
    }

    /// Return the buffers of a drained operation to their regions during
    /// teardown. A buffer no region of this ring takes is forgotten, as
    /// dropping one panics.
    fn return_held(&mut self, held: Held) {
        match held {
            Held::Nothing => {}
            Held::One(buffer) => self.return_buffer(buffer),
            Held::Ranges(ranges) => {
                for range in ranges {
                    self.return_buffer(range.into_buffer());
                }
            }
        }
    }

    fn return_buffer(&mut self, buffer: Buffer) {
        return_to(&mut self.regions, buffer);
    }

    /// Give up on every region's memory during teardown. Records still hold
    /// buffers of those regions, and those handles must never be returned.
    fn abandon_memory(&mut self) {
        self.pending.forget_all();
        self.regions.leak_all();
    }
}

fn io_schedule(error: io::Error) -> ScheduleError {
    ScheduleError {
        error,
        held: Held::Nothing,
    }
}

impl fmt::Debug for RingCore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RingCore")
            .field("sq_entries", &self.sq_entries)
            .field("max_regions", &self.max_regions)
            .field("regions", &self.regions.len())
            .field("in_flight", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl Drop for RingCore {
    fn drop(&mut self) {
        // Abort first. A blocked read or a long sleep would otherwise pin
        // this drain forever (the in-flight-drop panic path closes the
        // descriptor before the ring is dropped, and under load that
        // descriptor number can be reused by a call that never completes).
        // Abort completions are discarded in harvest; the original operation
        // still completes and its buffer is forgotten below.
        let ids = self.pending.in_flight_ids();
        for id in ids {
            if let Err(AbortError::Io(_)) = self.abort(id) {
                self.abandon_memory();
                return;
            }
        }
        loop {
            if let Some(id) = self.pending.completed_id() {
                if let Some((_outcome, held)) = self.take_result(id) {
                    self.return_held(held);
                }
                continue;
            }
            if self.pending.is_empty() {
                // The kernel may still read the buffers of zero-copy sends,
                // for as long as the peer does not acknowledge the bytes. It
                // holds the pages itself, so their memory can be unmapped.
                while let Some(buffer) = self.pending.take_lent() {
                    self.return_buffer(buffer);
                }
                // A caller may still hold a buffer of a busy region; freeing
                // that memory would leave the handle dangling.
                self.regions.leak_busy();
                return;
            }
            if self.enter(1).is_err() {
                // Cannot prove the kernel is done with the memory.
                self.abandon_memory();
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests;
