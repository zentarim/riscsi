//! Kernel boundary of [`super::RingCore`].
//!
//! Everything that touches io_uring lives here. The rest of the `ring`
//! module is independent of these bodies. What an SQE points at is owned by
//! the pending table, not here.

use std::io;
use std::marker::PhantomData;
use std::os::fd::RawFd;
use std::ptr::NonNull;
use std::time::Duration;

use io_uring::types::Timespec;
use io_uring::{IoUring, Probe, opcode, squeue, types};

use super::transfer::{Direction, Issue, Offset};

pub(super) use io_uring::squeue::Entry;

/// `user_data` on abort SQEs. The pending slab never issues this value, which
/// would take slot index `u32::MAX`.
pub(crate) const ABORT_USER_DATA: u64 = u64::MAX;

/// One io_uring instance plus its sparse fixed-buffer table.
pub(crate) struct RawRing {
    uring: IoUring,
    /// Make every enter fail, as a broken ring would. A healthy kernel never
    /// does, so this is how tests reach teardown's leak paths.
    #[cfg(test)]
    pub(super) fail_enter: bool,
    /// The ring belongs to the thread that created it.
    _thread_bound: PhantomData<*const ()>,
}

impl RawRing {
    /// Create the ring with `sq_entries` submission slots and register an
    /// empty sparse fixed-buffer table of `max_regions` slots.
    pub(crate) fn open(sq_entries: u32, max_regions: u32) -> io::Result<Self> {
        let uring = IoUring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .build(sq_entries)?;
        let mut probe = Probe::new();
        uring.submitter().register_probe(&mut probe)?;
        require_opcode(&probe, opcode::ReadFixed::CODE, "READ_FIXED")?;
        require_opcode(&probe, opcode::WriteFixed::CODE, "WRITE_FIXED")?;
        require_opcode(&probe, opcode::SendMsg::CODE, "SENDMSG")?;
        require_opcode(&probe, opcode::SendZc::CODE, "SEND_ZC")?;
        require_opcode(&probe, opcode::Recv::CODE, "RECV")?;
        require_opcode(&probe, opcode::Timeout::CODE, "TIMEOUT")?;
        require_opcode(&probe, opcode::AsyncCancel::CODE, "ASYNC_CANCEL")?;
        require_opcode(&probe, opcode::Fsync::CODE, "FSYNC")?;
        require_opcode(&probe, opcode::Fallocate::CODE, "FALLOCATE")?;
        require_opcode(&probe, opcode::Close::CODE, "CLOSE")?;
        require_opcode(&probe, opcode::FutexWait::CODE, "FUTEX_WAIT")?;
        uring.submitter().register_buffers_sparse(max_regions)?;
        Ok(Self {
            uring,
            #[cfg(test)]
            fail_enter: false,
            _thread_bound: PhantomData,
        })
    }

    /// Map region memory into fixed-buffer slot `slot` (`IORING_REGISTER_BUFFERS_UPDATE`).
    pub(crate) fn map_slot(&mut self, slot: u32, base: NonNull<u8>, len: usize) -> io::Result<()> {
        let iov = libc::iovec {
            iov_base: base.as_ptr().cast(),
            iov_len: len,
        };
        // Safety: `base`/`len` is region memory that stays registered until
        // `clear_slot` or the ring is dropped.
        unsafe {
            self.uring
                .submitter()
                .register_buffers_update(slot, &[iov], None)
        }
    }

    /// Unmap fixed-buffer slot `slot` (update with an empty iovec).
    pub(crate) fn clear_slot(&mut self, slot: u32) -> io::Result<()> {
        let iov = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        };
        // Safety: an empty iovec unregisters the sparse slot. Callers must
        // not have fixed-buffer work in flight against it, and must keep
        // the memory while any other operation still reaches it.
        unsafe {
            self.uring
                .submitter()
                .register_buffers_update(slot, &[iov], None)
        }
    }

    /// Cap the bounded I/O workers of this thread's io-wq at `bounded` per
    /// NUMA node and return the cap before. `0` changes nothing.
    ///
    /// Bounded workers issue file and block device operations. The unbounded
    /// cap is left alone.
    pub(crate) fn exchange_max_workers(&mut self, bounded: u32) -> io::Result<u32> {
        let mut max = [bounded, 0];
        self.uring.submitter().register_iowq_max_workers(&mut max)?;
        Ok(max[0])
    }

    /// Queue `sqe`, or return `false` when the submission queue is full.
    ///
    /// Never submits: flushing a full queue is the caller's job.
    ///
    /// # Safety
    ///
    /// Memory `sqe` points at must stay valid and in place until its CQE is
    /// delivered.
    pub(crate) unsafe fn try_push(&mut self, sqe: &Entry) -> bool {
        let mut submission = self.uring.submission();
        // SAFETY: the caller keeps what `sqe` points at valid for as long as
        // the kernel can read it.
        unsafe { submission.push(sqe) }.is_ok()
    }

    /// Submit every queued SQE and fold any CQEs that are already waiting.
    ///
    /// Never waits for a completion. `IORING_ENTER_GETEVENTS` with
    /// `min_complete` 0 runs deferred task work (`IORING_SETUP_DEFER_TASKRUN`).
    /// The kernel can consume part of a batch, for example when it rejects an
    /// entry, so this enters until the queue is empty.
    pub(crate) fn flush(&mut self, on_cqe: &mut dyn FnMut(u64, i32, u32)) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_enter {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        loop {
            let queued = u32::try_from(self.uring.submission().len()).expect("SQ fits u32");
            // SAFETY: no signal set is passed and `min_complete` 0 does not
            // wait. `queued` entries are published and valid, per `try_push`.
            let entered = unsafe {
                self.uring.submitter().enter::<libc::sigset_t>(
                    queued,
                    0,
                    io_uring::EnterFlags::GETEVENTS.bits(),
                    None,
                )
            };
            let submitted = match entered {
                Ok(submitted) => submitted,
                Err(err) if matches!(err.raw_os_error(), Some(libc::EINTR | libc::EBUSY)) => 0,
                Err(err) => return Err(err),
            };
            let delivered = self.harvest_into(on_cqe);
            if self.uring.submission().is_empty() {
                return Ok(());
            }
            if submitted == 0 && delivered == 0 {
                return Err(io::Error::from_raw_os_error(libc::EAGAIN));
            }
        }
    }

    /// Submit, wait for `want` completions, and harvest (DEFER_TASKRUN).
    pub(crate) fn enter_and_harvest(
        &mut self,
        want: usize,
        on_cqe: &mut dyn FnMut(u64, i32, u32),
    ) -> io::Result<()> {
        self.enter_once(want, None, on_cqe)
    }

    /// As [`Self::enter_and_harvest`], but the kernel wait is limited to
    /// `timeout`. [`libc::ETIME`] means the wait ended with nothing new.
    #[cfg(test)]
    pub(super) fn enter_and_harvest_timeout(
        &mut self,
        want: usize,
        timeout: Duration,
        on_cqe: &mut dyn FnMut(u64, i32, u32),
    ) -> io::Result<()> {
        self.enter_once(want, Some(timeout), on_cqe)
    }

    fn enter_once(
        &mut self,
        want: usize,
        timeout: Option<Duration>,
        on_cqe: &mut dyn FnMut(u64, i32, u32),
    ) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_enter {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let timespec = timeout.map(Timespec::from);
        let args = timespec
            .as_ref()
            .map(|timespec| types::SubmitArgs::new().timespec(timespec));
        loop {
            let entered = match &args {
                Some(args) => self.uring.submitter().submit_with_args(want, args),
                None => self.uring.submit_and_wait(want),
            };
            match entered {
                Ok(_) => {
                    self.harvest_into(on_cqe);
                    return Ok(());
                }
                Err(err) if err.raw_os_error() == Some(libc::EINTR) => continue,
                Err(err) if err.raw_os_error() == Some(libc::ETIME) => {
                    self.harvest_into(on_cqe);
                    return Err(err);
                }
                Err(err) if err.raw_os_error() == Some(libc::EBUSY) => {
                    let delivered = self.harvest_into(on_cqe);
                    if want == 0 || delivered > 0 {
                        return Ok(());
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Read CQEs straight into `on_cqe`. Abort CQEs are dropped here.
    ///
    /// Returns how many non-abort CQEs were delivered.
    fn harvest_into(&mut self, on_cqe: &mut dyn FnMut(u64, i32, u32)) -> usize {
        let mut delivered = 0;
        let mut completion = self.uring.completion();
        completion.sync();
        for cqe in completion {
            let user_data = cqe.user_data();
            if user_data == ABORT_USER_DATA {
                continue;
            }
            let result = cqe.result();
            on_cqe(user_data, result, cqe.flags());
            delivered += 1;
        }
        delivered
    }

    /// Entries queued and not yet consumed by the kernel.
    #[cfg(test)]
    pub(super) fn queued_sqes(&mut self) -> usize {
        self.uring.submission().len()
    }
}

/// A `READ_FIXED` or `WRITE_FIXED` of `len` bytes at `start`, which must lie
/// inside fixed-buffer slot `slot`.
///
/// The SQE `off` field is [`Offset::wire`]: a byte position, or `-1` for stream
/// descriptors. [`Issue::Worker`] sets `IOSQE_ASYNC`.
pub(crate) fn transfer_sqe(
    direction: Direction,
    fd: RawFd,
    offset: Offset,
    issue: Issue,
    slot: u32,
    start: *mut u8,
    len: u32,
) -> Entry {
    let buf_index = u16::try_from(slot).expect("region slot fits u16");
    let sqe = match direction {
        Direction::Read => opcode::ReadFixed::new(types::Fd(fd), start, len, buf_index)
            .offset(offset.wire())
            .build(),
        Direction::Write => {
            opcode::WriteFixed::new(types::Fd(fd), start.cast_const(), len, buf_index)
                .offset(offset.wire())
                .build()
        }
    };
    match issue {
        Issue::Inline => sqe,
        Issue::Worker => sqe.flags(squeue::Flags::ASYNC),
    }
}

/// An `IORING_OP_SENDMSG` of the `msghdr` at `msg`, with `MSG_NOSIGNAL`: a
/// peer that has gone fails the send with `EPIPE` instead of raising
/// `SIGPIPE`.
pub(crate) fn send_msg_sqe(fd: RawFd, msg: *const libc::msghdr) -> Entry {
    let flags = u32::try_from(libc::MSG_NOSIGNAL).expect("MSG_NOSIGNAL is positive");
    opcode::SendMsg::new(types::Fd(fd), msg)
        .flags(flags)
        .build()
}

/// `IORING_NOTIF_USAGE_ZC_COPIED`, in the result of a notification.
pub(crate) const ZC_COPIED: u32 = 1 << 31;

/// An `IORING_OP_SEND_ZC` of `len` bytes at `start`, by address. With
/// `MSG_WAITALL` the kernel goes on after a short send by itself.
/// `MSG_EOR` keeps the next send out of its last packet buffer: the kernel
/// links the notifications of sends that share one, and gives them together.
pub(crate) fn send_zc_sqe(fd: RawFd, start: *const u8, len: u32) -> Entry {
    /// `IORING_SEND_ZC_REPORT_USAGE`.
    const REPORT_USAGE: u16 = 1 << 3;
    opcode::SendZc::new(types::Fd(fd), start, len)
        .flags(libc::MSG_NOSIGNAL | libc::MSG_WAITALL | libc::MSG_EOR)
        .zc_flags(REPORT_USAGE)
        .build()
}

/// An `IORING_OP_RECV` of `len` bytes into `start`, on a stream socket, with
/// `MSG_WAITALL`: the kernel waits for all `len` bytes, so the receive
/// completes short only when the socket fails or the peer closes after some
/// of them. It names its memory by address, not through the fixed-buffer
/// table.
pub(crate) fn recv_sqe(fd: RawFd, start: *mut u8, len: u32) -> Entry {
    opcode::Recv::new(types::Fd(fd), start, len)
        .flags(libc::MSG_WAITALL)
        .build()
}

/// An `IORING_OP_TIMEOUT`. `timespec` is the sleep's duration.
pub(crate) fn timeout_sqe(timespec: *const Timespec) -> Entry {
    // count=0 without MULTISHOT is a pure timer: other CQEs cannot retire it.
    opcode::Timeout::new(timespec).count(0).build()
}

/// An `IORING_OP_FSYNC` (data and metadata; no `FSYNC_DATASYNC`).
pub(crate) fn fsync_sqe(fd: RawFd) -> Entry {
    opcode::Fsync::new(types::Fd(fd)).build()
}

/// `FUTEX2_SIZE_U32` from `include/uapi/linux/futex.h`, which `libc` lacks.
const FUTEX2_SIZE_U32: u32 = 0x02;

/// `FUTEX2_PRIVATE` from `include/uapi/linux/futex.h`: the waiters and the
/// waker share one address space.
const FUTEX2_PRIVATE: u32 = libc::FUTEX_PRIVATE_FLAG as u32;

/// An `IORING_OP_FUTEX_WAIT` on the 32-bit private futex at `word`, which
/// completes at once with `EAGAIN` unless it still holds `expected`.
pub(crate) fn futex_wait_sqe(word: *const u32, expected: u32) -> Entry {
    opcode::FutexWait::new(
        word,
        u64::from(expected),
        u64::from(u32::MAX),
        FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
    )
    .build()
}

/// An `IORING_OP_FALLOCATE`. `mode` is the `fallocate(2)` flag word.
pub(crate) fn fallocate_sqe(fd: RawFd, offset: u64, len: u64, mode: i32) -> Entry {
    opcode::Fallocate::new(types::Fd(fd), len)
        .offset(offset)
        .mode(mode)
        .build()
}

/// An `IORING_OP_CLOSE`. The caller must not close `fd` again once it is queued.
pub(crate) fn close_sqe(fd: RawFd) -> Entry {
    opcode::Close::new(types::Fd(fd)).build()
}

/// An `IORING_OP_ASYNC_CANCEL` targeting `target_user_data`.
///
/// It carries [`ABORT_USER_DATA`], so its CQE is dropped in
/// [`RawRing::harvest_into`] and never reaches the caller.
pub(crate) fn cancel_sqe(target_user_data: u64) -> Entry {
    opcode::AsyncCancel::new(target_user_data)
        .build()
        .user_data(ABORT_USER_DATA)
}

fn require_opcode(probe: &Probe, code: u8, name: &str) -> io::Result<()> {
    if probe.is_supported(code) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("io_uring opcode {name} is not supported"),
        ))
    }
}

#[cfg(test)]
mod tests;
