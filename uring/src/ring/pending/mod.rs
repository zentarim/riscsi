//! One in-flight operation per slab slot. The kernel `user_data` is the
//! record's [`OpId`].
//!
//! The record holds the buffers, the opaque waiter, and the completion result
//! once it is stored. A sleep's [`Timespec`] and a send's `msghdr` live in
//! boxes the slot keeps, so re-arming a timer or sending again does not
//! allocate.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use io_uring::types::Timespec;

use super::OpId;
use super::buffer::{Buffer, BufferRegionId};
use super::report::CopyReport;
use super::transfer::Transfer;

/// Which operation was scheduled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpKind {
    /// A `READ_FIXED` or `WRITE_FIXED`.
    Transfer,
    /// A `RECV`, which reaches its buffer by address.
    Receive,
    /// A `SEND_ZC`, whose buffer the kernel may read after its result.
    ZeroCopy,
    Sleep,
    Fsync,
    Fallocate,
    Close,
    FutexWait,
}

/// The buffers one record holds until its result is taken.
#[derive(Debug)]
pub(crate) enum Held {
    /// The operation holds no memory.
    Nothing,
    /// A read or write.
    One(Buffer),
    /// A send of ranges, in the order they go on the wire, in the `Vec` the
    /// send was given.
    Ranges(Vec<Transfer>),
}

impl Held {
    /// The buffer of an operation that holds at most one.
    ///
    /// # Panics
    ///
    /// On [`Held::Ranges`]: a send completes only with its ranges.
    pub(crate) fn single(self) -> Option<Buffer> {
        match self {
            Self::Nothing => None,
            Self::One(buffer) => Some(buffer),
            Self::Ranges(mut ranges) => {
                // The buffers stay out of their region; the `Vec` itself goes.
                ranges.drain(..).for_each(std::mem::forget);
                panic!("a send completes only with its ranges")
            }
        }
    }
}

/// The most ranges one send takes.
pub const MAX_SEND_RANGES: usize = 32;

/// What a send's SQE points at: one `msghdr` and the iovecs it names.
struct SendMsg {
    header: libc::msghdr,
    iov: [libc::iovec; MAX_SEND_RANGES],
}

impl SendMsg {
    fn empty() -> Box<Self> {
        // SAFETY: `msghdr` and `iovec` are plain C structs of integers and
        // raw pointers, for which all-zero bytes are a valid value.
        Box::new(unsafe { std::mem::zeroed() })
    }
}

struct Record {
    kind: OpKind,
    held: Held,
    abort_requested: bool,
    /// Opaque task id set by the runtime. The ring does not interpret it.
    waiter: usize,
    /// `None` until the CQE is stored. The slot stays occupied until the
    /// result is taken.
    result: Option<i32>,
}

struct Slot {
    generation: u32,
    record: Option<Record>,
    /// Where a zero-copy send tells its caller that the kernel copied the
    /// bytes after all.
    report: Option<CopyReport>,
    /// The buffer of a zero-copy send that has its result, until the kernel
    /// no longer reads it. The slot stays taken while it is here.
    lent: Option<Buffer>,
    /// What a sleep's SQE points at. Boxed so it stays put when the slab grows,
    /// and kept across records. Allocated by the first sleep in this slot.
    timespec: Option<Box<Timespec>>,
    /// What a send's SQE points at, boxed and kept for the same reasons.
    /// Allocated by the first send in this slot.
    msg: Option<Box<SendMsg>>,
    /// The word of the last futex wait in this slot, kept past its CQE and
    /// leaked at teardown, so the kernel never sees it freed.
    word: Option<Arc<AtomicU32>>,
}

/// One completed record, ready for the runtime to enqueue `waiter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadyOp {
    pub(crate) op_id: OpId,
    pub(crate) waiter: usize,
}

/// Slab of in-flight operations.
///
/// Backed by a `Vec`, which moves its slots when it grows. An SQE never points
/// into a slot: a timespec and a send's `msghdr` are boxed, and a buffer's
/// memory is in its region.
#[derive(Default)]
pub(crate) struct PendingTable {
    slots: Vec<Slot>,
    free: Vec<usize>,
    /// OpIds whose result is stored and not yet taken.
    ready: VecDeque<OpId>,
    /// Slots that hold nothing but a lent buffer. No result is due from them.
    lent_only: usize,
}

impl PendingTable {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Operations whose result has not been taken.
    pub(crate) fn len(&self) -> usize {
        self.slots.len() - self.free.len() - self.lent_only
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn insert_transfer(&mut self, buffer: Buffer, waiter: usize) -> OpId {
        self.insert_one(OpKind::Transfer, buffer, waiter)
    }

    pub(crate) fn insert_receive(&mut self, buffer: Buffer, waiter: usize) -> OpId {
        self.insert_one(OpKind::Receive, buffer, waiter)
    }

    pub(crate) fn insert_zero_copy(
        &mut self,
        buffer: Buffer,
        report: CopyReport,
        waiter: usize,
    ) -> OpId {
        let id = self.insert_one(OpKind::ZeroCopy, buffer, waiter);
        self.slots[id.index() as usize].report = Some(report);
        id
    }

    fn insert_one(&mut self, kind: OpKind, buffer: Buffer, waiter: usize) -> OpId {
        self.insert(Record {
            kind,
            held: Held::One(buffer),
            abort_requested: false,
            waiter,
            result: None,
        })
    }

    /// Insert a send of `ranges`, in that order, and store their iovecs in
    /// its slot.
    ///
    /// The `msghdr` names those iovecs and nothing else. It and they stay
    /// valid and in place until the record is taken, as a sleep's timespec
    /// does.
    ///
    /// # Panics
    ///
    /// When `ranges` is empty or holds more than [`MAX_SEND_RANGES`]: the
    /// caller checks first.
    pub(crate) fn insert_send(
        &mut self,
        ranges: Vec<Transfer>,
        waiter: usize,
    ) -> (OpId, *const libc::msghdr) {
        assert!(
            (1..=MAX_SEND_RANGES).contains(&ranges.len()),
            "a send takes 1 to {MAX_SEND_RANGES} ranges"
        );
        let count = ranges.len();
        let op_id = self.insert(Record {
            kind: OpKind::Transfer,
            held: Held::Ranges(ranges),
            abort_requested: false,
            waiter,
            result: None,
        });
        let slot = &mut self.slots[op_id.index() as usize];
        let msg = slot.msg.get_or_insert_with(SendMsg::empty);
        if let Some(Record {
            held: Held::Ranges(ranges),
            ..
        }) = slot.record.as_ref()
        {
            for (iov, range) in msg.iov.iter_mut().zip(ranges) {
                *iov = range.iovec();
            }
        }
        msg.header.msg_iov = msg.iov.as_mut_ptr();
        msg.header.msg_iovlen = count;
        (op_id, &raw const msg.header)
    }

    /// Insert a sleep and store `duration` in its slot.
    ///
    /// The pointer stays valid and in place until the record is taken. A slot
    /// is reused only after that, so the kernel is done with the old value
    /// when this overwrites it.
    pub(crate) fn insert_sleep(
        &mut self,
        duration: Timespec,
        waiter: usize,
    ) -> (OpId, *const Timespec) {
        let op_id = self.insert(Record {
            kind: OpKind::Sleep,
            held: Held::Nothing,
            abort_requested: false,
            waiter,
            result: None,
        });
        let timespec = self.slots[op_id.index() as usize]
            .timespec
            .get_or_insert_default();
        **timespec = duration;
        (op_id, &raw const **timespec)
    }

    /// Insert a futex wait. Its slot keeps `word` until another futex wait
    /// takes the slot or the table goes, so the word outlives its CQE.
    pub(crate) fn insert_futex_wait(&mut self, word: Arc<AtomicU32>, waiter: usize) -> OpId {
        let op_id = self.insert_plain(OpKind::FutexWait, waiter);
        self.slots[op_id.index() as usize].word = Some(word);
        op_id
    }

    pub(crate) fn insert_plain(&mut self, kind: OpKind, waiter: usize) -> OpId {
        self.insert(Record {
            kind,
            held: Held::Nothing,
            abort_requested: false,
            waiter,
            result: None,
        })
    }

    fn insert(&mut self, record: Record) -> OpId {
        match self.free.pop() {
            Some(index) => {
                let slot = &mut self.slots[index];
                slot.generation = slot.generation.wrapping_add(1);
                slot.record = Some(record);
                OpId::from_parts(
                    u32::try_from(index).expect("pending slot fits u32"),
                    slot.generation,
                )
            }
            None => {
                let index = self.slots.len();
                self.slots.push(Slot {
                    generation: 0,
                    record: Some(record),
                    report: None,
                    lent: None,
                    timespec: None,
                    msg: None,
                    word: None,
                });
                OpId::from_parts(u32::try_from(index).expect("pending slot fits u32"), 0)
            }
        }
    }

    /// Matching generation, record present, result not stored yet.
    pub(crate) fn is_live(&self, id: OpId) -> bool {
        self.live(id).is_some()
    }

    pub(crate) fn abort_requested(&self, id: OpId) -> bool {
        self.live(id).is_some_and(|record| record.abort_requested)
    }

    pub(crate) fn mark_abort_requested(&mut self, id: OpId) {
        if let Some(record) = self.live_mut(id) {
            record.abort_requested = true;
        }
    }

    /// Live records whose waiter is `waiter`. Snapshot; safe to abort afterwards.
    pub(crate) fn in_flight_ids_for(&self, waiter: usize) -> Vec<OpId> {
        self.matching_ids(|record| record.result.is_none() && record.waiter == waiter)
    }

    /// Whether a fixed-buffer read or write that holds a buffer of `region`
    /// has not completed. A send or a receive uses no fixed buffer.
    pub(crate) fn fixed_in_flight(&self, region: BufferRegionId) -> bool {
        self.slots
            .iter()
            .filter_map(|slot| slot.record.as_ref())
            .any(|record| {
                record.result.is_none()
                    && record.kind == OpKind::Transfer
                    && matches!(&record.held, Held::One(buffer) if buffer.region() == region)
            })
    }

    /// Every live record. Snapshot for teardown abort.
    pub(crate) fn in_flight_ids(&self) -> Vec<OpId> {
        self.matching_ids(|record| record.result.is_none())
    }

    fn matching_ids(&self, mut keep: impl FnMut(&Record) -> bool) -> Vec<OpId> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| {
                let record = slot.record.as_ref()?;
                if !keep(record) {
                    return None;
                }
                Some(OpId::from_parts(
                    u32::try_from(index).expect("pending slot fits u32"),
                    slot.generation,
                ))
            })
            .collect()
    }

    /// Store a CQE. Unknown, stale, or duplicate `user_data` is ignored.
    ///
    /// A duplicate has no buffer to give back: the first store still owns it.
    /// A stale one names an older record of a reused slot. Abort CQEs are not
    /// passed here.
    pub(crate) fn store_result(&mut self, user_data: u64, result: i32) {
        let op_id = OpId::from_user_data(user_data);
        let Some(record) = self.live_mut(op_id) else {
            return;
        };
        record.result = Some(result);
        self.ready.push_back(op_id);
    }

    /// Store the result of a zero-copy send whose buffer the kernel still
    /// reads. The slot keeps the buffer until [`Self::end_zero_copy`].
    #[cold]
    pub(crate) fn store_lent(&mut self, user_data: u64, result: i32) {
        let id = OpId::from_user_data(user_data);
        let Some(record) = self.live_mut(id) else {
            return;
        };
        if let Held::One(buffer) = std::mem::replace(&mut record.held, Held::Nothing) {
            self.slots[id.index() as usize].lent = Some(buffer);
        }
        self.store_result(user_data, result);
    }

    /// The kernel no longer reads the buffer of a zero-copy send, which it
    /// may have `copied` after all.
    #[cold]
    pub(crate) fn end_zero_copy(&mut self, user_data: u64, copied: bool) -> Option<Buffer> {
        let id = OpId::from_user_data(user_data);
        let slot = self.slots.get_mut(id.index() as usize)?;
        if slot.generation != id.generation() {
            return None;
        }
        let buffer = slot.lent.take()?;
        if let Some(report) = slot.report.take()
            && copied
        {
            report.note_copied();
        }
        if slot.record.is_none() {
            self.lent_only -= 1;
            self.free.push(id.index() as usize);
        }
        Some(buffer)
    }

    /// Any buffer the kernel still reads after a zero-copy send, for a ring
    /// that goes before the kernel is done with it.
    pub(crate) fn take_lent(&mut self) -> Option<Buffer> {
        self.slots.iter_mut().find_map(|slot| slot.lent.take())
    }

    pub(crate) fn pop_ready(&mut self) -> Option<ReadyOp> {
        while let Some(op_id) = self.ready.pop_front() {
            let Some(slot) = self.slots.get(op_id.index() as usize) else {
                continue;
            };
            if slot.generation != op_id.generation() {
                continue;
            }
            let Some(record) = slot.record.as_ref() else {
                continue;
            };
            if record.result.is_none() {
                continue;
            }
            return Some(ReadyOp {
                op_id,
                waiter: record.waiter,
            });
        }
        None
    }

    /// Take a stored result and free the slot. `None` if it is still in flight,
    /// unknown, or already taken.
    pub(crate) fn take_result(&mut self, id: OpId) -> Option<(io::Result<usize>, Held)> {
        let slot = self.slots.get_mut(id.index() as usize)?;
        if slot.generation != id.generation() {
            return None;
        }
        let record = slot.record.as_ref()?;
        let result = record.result?;
        let record = slot.record.take()?;
        if slot.lent.is_some() {
            self.lent_only += 1;
        } else {
            self.free.push(id.index() as usize);
        }
        Some((outcome(record.kind, result), record.held))
    }

    /// One record whose result is stored, for teardown. The ready queue may
    /// still name it; [`Self::pop_ready`] skips a freed slot.
    pub(crate) fn completed_id(&self) -> Option<OpId> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            let record = slot.record.as_ref()?;
            record.result?;
            Some(OpId::from_parts(
                u32::try_from(index).expect("pending slot fits u32"),
                slot.generation,
            ))
        })
    }

    /// Forget every record's buffers when teardown leaks their memory.
    pub(crate) fn forget_all(&mut self) {
        let records = self
            .slots
            .iter_mut()
            .filter_map(|slot| slot.record.as_mut());
        for record in records {
            std::mem::forget(std::mem::replace(&mut record.held, Held::Nothing));
        }
        for slot in &mut self.slots {
            std::mem::forget(slot.word.take());
            std::mem::forget(slot.lent.take());
        }
    }

    /// Remove a record whose SQE was never queued. No CQE will arrive.
    pub(crate) fn take_unsubmitted(&mut self, id: OpId) -> Option<Held> {
        let slot = self.slots.get_mut(id.index() as usize)?;
        if slot.generation != id.generation() {
            return None;
        }
        let record = slot.record.as_ref()?;
        if record.result.is_some() {
            return None;
        }
        let record = slot.record.take()?;
        self.free.push(id.index() as usize);
        Some(record.held)
    }

    fn slot(&self, id: OpId) -> Option<&Slot> {
        self.slots.get(id.index() as usize)
    }

    fn live(&self, id: OpId) -> Option<&Record> {
        let slot = self.slot(id)?;
        if slot.generation != id.generation() {
            return None;
        }
        let record = slot.record.as_ref()?;
        if record.result.is_some() {
            return None;
        }
        Some(record)
    }

    fn live_mut(&mut self, id: OpId) -> Option<&mut Record> {
        let slot = self.slots.get_mut(id.index() as usize)?;
        if slot.generation != id.generation() {
            return None;
        }
        let record = slot.record.as_mut()?;
        if record.result.is_some() {
            return None;
        }
        Some(record)
    }
}

/// Map a raw `res` to the outcome of `kind`: the count it returned, or its
/// errno.
///
/// A sleep that expired reports `-ETIME`, which is its success. For every other
/// kind `-ETIME` is a failure like any other errno. A futex wait whose word had
/// already moved reports `-EAGAIN`, which is a wake like any other.
pub(crate) fn outcome(kind: OpKind, result: i32) -> io::Result<usize> {
    match usize::try_from(result) {
        Ok(value) => Ok(value),
        Err(_) => match (kind, -result) {
            (OpKind::Sleep, libc::ETIME) | (OpKind::FutexWait, libc::EAGAIN) => Ok(0),
            (_, errno) => Err(io::Error::from_raw_os_error(errno)),
        },
    }
}

#[cfg(test)]
mod tests;
