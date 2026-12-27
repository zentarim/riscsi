//! iSCSI task-set slots on a Target thread.

use riscsi_scsi::LunNumber;

use super::connection::ConnectionAddress;

/// One in-flight SCSI command in the Target task set after CDB accept.
#[derive(Debug)]
pub struct ScsiTask {
    pub lun: LunNumber,
    /// Target address of the Connection that submitted this task. `None` once
    /// it runs on the Background turn, which no Connection owns (ADR-0099).
    pub address: Option<ConnectionAddress>,
    /// Initiator Task Tag. Unique among outstanding tasks of one Connection.
    pub itt: u32,
    pub(crate) inflight: Option<InFlight>,
    /// Its Task attribute (SAM-3 8.6).
    pub(crate) attribute: Attribute,
    /// Tasks are admitted in this order, on every LU of the Target. The task
    /// with the lower value is the older one.
    pub(crate) order: u64,
    /// It no longer counts for ordering: its status is queued, or it never
    /// entered a Task Set.
    pub(crate) ended: bool,
    /// The LBAs this command claims, from its admission until it ends.
    pub(crate) reach: Option<Reach>,
    /// CLEAR TASK SET from another Session took this task (ADR-0078). It ends
    /// in its own Connection's turn.
    pub(crate) cleared: bool,
    /// A function issued on another Connection waits for this Ring operation.
    pub(crate) awaited: bool,
    /// Its LUN was destroyed while it collected Data-Out, so no LU holds it
    /// (ADR-0089).
    pub(crate) detached: bool,
    /// Its status has gone out, and only what follows it is left: the flush
    /// of an `IMMED=1` stop or SYNCHRONIZE CACHE, or a format with `IMMED=1`
    /// (ADR-0099). The
    /// initiator may already reuse its tag, so no lookup by tag finds it.
    pub(crate) answered: bool,
}

/// The Task attributes a command runs with (SAM-3 8.6). An untagged command
/// is a SIMPLE one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribute {
    Simple,
    Ordered,
    HeadOfQueue,
}

/// What a command does on the LBAs it claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    /// An Uninterrupted sequence (ADR-0071), which also writes. FORMAT UNIT
    /// claims the whole LU this way.
    Sequence,
    /// SYNCHRONIZE CACHE. It waits for older writes and holds off nothing.
    Flush,
    /// A write whose LBAs are not known yet: UNMAP before its parameter list.
    /// It holds off as a write to the whole LU, and waits for nothing.
    Unknown,
}

impl Access {
    const fn writes(self) -> bool {
        matches!(self, Self::Write | Self::Sequence | Self::Unknown)
    }

    const fn knows_its_lbas(self) -> bool {
        matches!(self, Self::Read | Self::Write | Self::Sequence)
    }
}

/// How far the command that claims LBAs has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachStage {
    /// Admitted, and still collecting Data-Out. Only its own Session sees
    /// the claim, so a slow initiator pins no range of another (ADR-0071).
    Claimed,
    /// It needs no more Data-Out, and waits. Every Session sees the claim.
    Collected,
    /// Its medium work has started.
    Running,
}

/// The LBAs one medium command claims (ADR-0071, ADR-0092).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reach {
    pub lba: u64,
    pub end: u64,
    pub access: Access,
    pub stage: ReachStage,
}

impl Reach {
    /// A claim on `blocks` from `lba`, or none for no blocks.
    #[must_use]
    pub fn new(lba: u64, blocks: u64, access: Access) -> Option<Self> {
        (blocks > 0).then(|| Self {
            lba,
            end: lba.saturating_add(blocks),
            access,
            stage: ReachStage::Claimed,
        })
    }

    /// A claim on every LBA of the LU.
    #[must_use]
    pub const fn whole_lu(access: Access) -> Self {
        Self {
            lba: 0,
            end: u64::MAX,
            access,
            stage: ReachStage::Claimed,
        }
    }

    const fn overlaps(&self, other: &Self) -> bool {
        self.lba < other.end && other.lba < self.end
    }

    /// One of the two is an Uninterrupted sequence, and the other reaches
    /// LBAs it knows.
    const fn excludes(&self, other: &Self) -> bool {
        (matches!(self.access, Access::Sequence) && other.access.knows_its_lbas())
            || (matches!(other.access, Access::Sequence) && self.access.knows_its_lbas())
    }

    /// Restricted reordering: whether `later` must find the medium as this
    /// older command of its Session leaves it.
    const fn orders(&self, later: &Self) -> bool {
        match (self.access, later.access) {
            (Access::Flush, _) | (_, Access::Unknown) => false,
            (older, later) => older.writes() || later.writes(),
        }
    }
}

/// Medium work a task slot has handed to a SCSI task.
#[derive(Debug)]
pub(crate) struct InFlight {
    pub aborted: bool,
}

/// How to finish the slot when its SCSI task returns.
#[derive(Debug, Clone)]
pub(crate) enum OpProgress {
    Read,
    /// The read of a VERIFY without a byte check, which sends nothing.
    DiscardRead,
    Write {
        fua: bool,
    },
    Flush,
    Unmap,
    /// The read back of a WRITE AND VERIFY with `BYTCHK=1`.
    VerifyRead,
    /// One step of a WRITE SAME.
    WriteSame,
    /// The read of a COMPARE AND WRITE or an ORWRITE.
    SequenceRead,
    /// The read of a VERIFY with a byte check.
    CompareRead,
    /// The read of one piece of an EXTENDED COPY.
    CopyRead,
    /// The write of one piece of an EXTENDED COPY.
    CopyWrite,
    /// The look at the map of a GET LBA STATUS (16).
    LbaStatus,
}

impl ScsiTask {
    /// Create a task that occupies a slot until it completes or is aborted.
    pub fn new(lun: LunNumber, address: Option<ConnectionAddress>, itt: u32) -> Self {
        Self {
            lun,
            address,
            itt,
            inflight: None,
            attribute: Attribute::Simple,
            order: 0,
            ended: false,
            reach: None,
            cleared: false,
            awaited: false,
            detached: false,
            answered: false,
        }
    }

    /// The task is in the Task Set of LUN `number`. One whose LUN was
    /// destroyed is in none, not even that of a LUN added under its number.
    pub fn on_lun(&self, number: LunNumber) -> bool {
        !self.detached && self.lun == number
    }

    fn same_session(&self, other: &Self) -> bool {
        self.address
            .zip(other.address)
            .is_some_and(|(mine, theirs)| mine.tsih == theirs.tsih)
    }

    /// Whether `waiter`, another task, must wait for this one before it
    /// starts its medium work or ends (ADR-0092).
    ///
    /// Every wait is for an older task, or for one whose medium work has
    /// started and so waits for nothing. No two tasks wait for each other.
    pub(crate) fn holds_off(&self, waiter: &Self) -> bool {
        if self.ended || waiter.ended || waiter.detached || !self.on_lun(waiter.lun) {
            return false;
        }
        let older = self.order < waiter.order;
        // SAM-3 8.6.2 and 8.6.3.
        let dormant = match waiter.attribute {
            Attribute::Ordered => true,
            Attribute::Simple => self.attribute != Attribute::Simple,
            Attribute::HeadOfQueue => false,
        };
        if older && dormant {
            return true;
        }
        let (Some(mine), Some(theirs)) = (self.reach, waiter.reach) else {
            return false;
        };
        if !mine.overlaps(&theirs) {
            return false;
        }
        let same_session = self.same_session(waiter);
        if mine.excludes(&theirs) {
            return mine.stage == ReachStage::Running
                || (older && (same_session || mine.stage != ReachStage::Claimed));
        }
        older && same_session && waiter.attribute != Attribute::HeadOfQueue && mine.orders(&theirs)
    }
}

/// A new command reuses the Initiator Task Tag of a task of its Session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateTag;

/// The task-set table: `task_queue_length` slots. A task takes the lowest
/// free slot, so the tasks gather at the front, and a scan stops after the
/// last slot that holds one (ADR-0055).
#[derive(Debug)]
pub struct TaskSlots {
    slots: Vec<Option<ScsiTask>>,
    /// One past the highest slot that holds a task. Every slot from here on
    /// is empty.
    end: usize,
    /// The number of slots that hold a task.
    occupied: usize,
}

impl TaskSlots {
    /// A table of `slot_count` empty slots.
    pub fn new(slot_count: usize) -> Self {
        Self {
            slots: (0..slot_count).map(|_| None).collect(),
            end: 0,
            occupied: 0,
        }
    }

    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// The number of slots that hold a task.
    pub fn occupied_count(&self) -> usize {
        self.occupied
    }

    pub fn get(&self, index: usize) -> Option<&ScsiTask> {
        self.slots.get(index)?.as_ref()
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut ScsiTask> {
        self.slots.get_mut(index)?.as_mut()
    }

    /// Put `task` in slot `index`, or empty the slot with `None`. An index
    /// past the table changes nothing.
    pub fn set(&mut self, index: usize, task: Option<ScsiTask>) {
        let Some(slot) = self.slots.get_mut(index) else {
            return;
        };
        let filled = task.is_some();
        match (slot.is_some(), filled) {
            (false, true) => self.occupied += 1,
            (true, false) => self.occupied -= 1,
            _ => {}
        }
        *slot = task;
        if filled {
            self.end = self.end.max(index + 1);
        } else if index + 1 == self.end {
            self.end = self.live()[..index]
                .iter()
                .rposition(Option::is_some)
                .map_or(0, |last| last + 1);
        }
    }

    /// Empty slot `index`.
    pub fn free(&mut self, index: usize) {
        self.set(index, None);
    }

    /// Empty every slot.
    pub fn clear(&mut self) {
        self.slots.iter_mut().for_each(|slot| *slot = None);
        self.end = 0;
        self.occupied = 0;
    }

    /// The tasks with their slot indices, lowest index first.
    pub fn iter(&self) -> impl Iterator<Item = (usize, &ScsiTask)> {
        self.live()
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| Some((index, slot.as_ref()?)))
    }

    /// The tasks, lowest slot index first.
    pub fn tasks(&self) -> impl Iterator<Item = &ScsiTask> {
        self.live().iter().flatten()
    }

    /// The slots up to the last one that holds a task.
    fn live(&self) -> &[Option<ScsiTask>] {
        self.slots.get(..self.end).unwrap_or_default()
    }

    /// The slot for a new command of Session `tsih` with tag `itt`, found
    /// in one scan: the lowest free slot, or `None` when every slot holds a
    /// task. An Initiator Task Tag is unique within a Session (RFC 7143
    /// 11.2.1.8), so a task of the Session that holds the tag, on any of its
    /// Connections, is a [`DuplicateTag`]. A task whose status has gone out
    /// holds no tag.
    pub fn admission_slot(&self, tsih: u16, itt: u32) -> Result<Option<usize>, DuplicateTag> {
        let mut free = None;
        for (index, slot) in self.live().iter().enumerate() {
            match slot {
                None => {
                    if free.is_none() {
                        free = Some(index);
                    }
                }
                Some(task) => {
                    if task.itt == itt
                        && !task.answered
                        && task.address.is_some_and(|address| address.tsih == tsih)
                    {
                        return Err(DuplicateTag);
                    }
                }
            }
        }
        Ok(free.or_else(|| (self.end < self.slots.len()).then_some(self.end)))
    }

    /// Whether some other task holds off the task in slot `task_index`
    /// (ADR-0092).
    ///
    /// Only a task that is not SIMPLE, or whose claim overlaps, can hold off
    /// a SIMPLE task that claims LBAs. The scan looks for those two first,
    /// and asks [`ScsiTask::holds_off`] about such a task alone (ADR-0055).
    pub fn must_wait(&self, task_index: usize) -> bool {
        if self.occupied <= 1 {
            return false;
        }
        let Some(task) = self.get(task_index) else {
            return false;
        };
        let (Attribute::Simple, Some(reach)) = (task.attribute, task.reach) else {
            return self
                .iter()
                .any(|(other_index, other)| other_index != task_index && other.holds_off(task));
        };
        // A plain loop: as a closure the body is called, not inlined.
        for (other_index, other) in self.iter() {
            let may_hold_off = other.attribute != Attribute::Simple
                || other.reach.is_some_and(|claim| claim.overlaps(&reach));
            if may_hold_off && other_index != task_index && other.holds_off(task) {
                return true;
            }
        }
        false
    }

    /// Add an empty slot at the end, for a test that needs one more.
    #[cfg(test)]
    pub fn push(&mut self, task: Option<ScsiTask>) {
        self.slots.push(None);
        self.set(self.slots.len() - 1, task);
    }

    /// Take back the last slot [`TaskSlots::push`] added.
    #[cfg(test)]
    pub fn pop(&mut self) -> Option<Option<ScsiTask>> {
        let index = self.slots.len().checked_sub(1)?;
        let task = self.slots.get_mut(index)?.take();
        if task.is_some() {
            self.occupied -= 1;
        }
        self.set(index, None);
        self.slots.pop();
        Some(task)
    }
}

/// Scan for the I_T_L_Q identified by this Connection and Initiator Task Tag.
/// A task whose status has gone out is not found.
pub fn find_task(slots: &TaskSlots, address: ConnectionAddress, itt: u32) -> Option<usize> {
    slots
        .iter()
        .find(|(_, task)| !task.answered && task.address == Some(address) && task.itt == itt)
        .map(|(index, _)| index)
}

#[cfg(test)]
mod tests;
