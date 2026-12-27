use super::*;

fn address(tsih: u16, cid: u16) -> ConnectionAddress {
    ConnectionAddress { tsih, cid }
}

/// Arm `task` in the slot a new command of its Session takes.
fn arm_task(slots: &mut TaskSlots, task: ScsiTask) -> Option<usize> {
    let tsih = task.address.map_or(0, |address| address.tsih);
    let index = slots
        .admission_slot(tsih, task.itt)
        .expect("no task of the Session holds the tag")?;
    slots.set(index, Some(task));
    Some(index)
}

#[test]
fn arm_task_fills_first_free_slot() {
    let mut slots = TaskSlots::new(2);
    let index = arm_task(&mut slots, ScsiTask::new(LunNumber::new(1), None, 1)).unwrap();
    assert_eq!(index, 0);
    assert!(slots.get(0).is_some());
    let index = arm_task(
        &mut slots,
        ScsiTask::new(LunNumber::new(2), Some(address(1, 9)), 2),
    )
    .unwrap();
    assert_eq!(index, 1);
    let full = arm_task(&mut slots, ScsiTask::new(LunNumber::new(3), None, 3));
    assert_eq!(full, None, "every slot is occupied");
}

/// A task on LUN 1 with tag `itt`, from no Connection.
fn plain(itt: u32) -> ScsiTask {
    ScsiTask::new(LunNumber::new(1), None, itt)
}

fn indices(slots: &TaskSlots) -> Vec<usize> {
    slots.iter().map(|(index, _)| index).collect()
}

#[test]
fn a_scan_visits_only_the_tasks_lowest_slot_first() {
    let mut slots = TaskSlots::new(130);
    for index in [129, 0, 64, 63, 65] {
        slots.set(index, Some(plain(index as u32)));
    }
    assert_eq!(indices(&slots), [0, 63, 64, 65, 129]);
    let tags: Vec<u32> = slots.tasks().map(|task| task.itt).collect();
    assert_eq!(tags, [0, 63, 64, 65, 129], "each index with its own task");
    assert_eq!(slots.occupied_count(), 5);
    slots.free(64);
    assert_eq!(indices(&slots), [0, 63, 65, 129]);
    assert!(slots.get(64).is_none());
}

#[test]
fn arm_task_reuses_the_lowest_freed_slot() {
    let mut slots = TaskSlots::new(70);
    for expected in 0..70 {
        assert_eq!(arm_task(&mut slots, plain(expected as u32)), Some(expected));
    }
    assert_eq!(arm_task(&mut slots, plain(70)), None, "past the last slot");
    slots.free(66);
    slots.free(3);
    assert_eq!(arm_task(&mut slots, plain(71)), Some(3));
    assert_eq!(arm_task(&mut slots, plain(72)), Some(66));
    assert_eq!(slots.occupied_count(), 70);
}

#[test]
fn freeing_the_last_task_shortens_the_scan_to_the_one_before() {
    let mut slots = TaskSlots::new(10);
    slots.set(0, Some(plain(0)));
    slots.set(5, Some(plain(5)));
    slots.set(7, Some(plain(7)));
    slots.free(5);
    assert_eq!(indices(&slots), [0, 7], "a gap below the last task stays");
    slots.free(7);
    assert_eq!(indices(&slots), [0]);
    assert_eq!(arm_task(&mut slots, plain(1)), Some(1), "past the old last");
    slots.free(1);
    slots.free(0);
    assert_eq!(slots.occupied_count(), 0);
    assert_eq!(arm_task(&mut slots, plain(2)), Some(0));
}

#[test]
fn refilling_a_slot_keeps_the_count() {
    let mut slots = TaskSlots::new(2);
    slots.set(1, Some(plain(1)));
    slots.set(1, Some(plain(2)));
    assert_eq!(slots.occupied_count(), 1);
    assert_eq!(slots.get(1).map(|task| task.itt), Some(2));
    slots.free(0);
    assert_eq!(slots.occupied_count(), 1, "an empty slot freed again");
}

#[test]
fn clear_empties_every_slot_and_keeps_the_table() {
    let mut slots = TaskSlots::new(3);
    slots.set(0, Some(plain(1)));
    slots.set(2, Some(plain(2)));
    slots.clear();
    assert_eq!(slots.occupied_count(), 0);
    assert_eq!(indices(&slots), [0usize; 0]);
    assert_eq!(slots.slot_count(), 3);
    assert_eq!(arm_task(&mut slots, plain(3)), Some(0));
}

#[test]
fn a_slot_past_the_table_is_never_set() {
    let mut slots = TaskSlots::new(2);
    slots.set(2, Some(plain(1)));
    slots.free(70);
    assert_eq!(slots.occupied_count(), 0);
    assert!(slots.get(2).is_none());
}

#[test]
fn push_and_pop_grow_and_shrink_the_table() {
    let mut slots = TaskSlots::new(64);
    slots.push(Some(plain(9)));
    assert_eq!(indices(&slots), [64]);
    assert_eq!(slots.pop().flatten().map(|task| task.itt), Some(9));
    assert_eq!(slots.occupied_count(), 0);
    assert_eq!(slots.slot_count(), 64);
}

#[test]
fn find_task_matches_connection_and_itt() {
    let mut slots = TaskSlots::new(3);
    arm_task(
        &mut slots,
        ScsiTask::new(LunNumber::new(1), Some(address(1, 0)), 7),
    )
    .unwrap();
    arm_task(
        &mut slots,
        ScsiTask::new(LunNumber::new(2), Some(address(2, 0)), 7),
    )
    .unwrap();
    assert_eq!(find_task(&slots, address(1, 0), 7), Some(0));
    assert_eq!(find_task(&slots, address(2, 0), 7), Some(1));
    assert_eq!(find_task(&slots, address(1, 0), 8), None);
    assert_eq!(find_task(&slots, address(1, 1), 7), None);
}

#[test]
fn a_detached_task_is_on_no_lun() {
    let mut task = ScsiTask::new(LunNumber::new(1), None, 7);
    assert!(task.on_lun(LunNumber::new(1)));
    assert!(!task.on_lun(LunNumber::new(2)));
    task.detached = true;
    assert!(!task.on_lun(LunNumber::new(1)));
}

#[test]
fn admission_finds_the_tag_on_any_connection_of_the_session() {
    let mut slots = TaskSlots::new(3);
    arm_task(
        &mut slots,
        ScsiTask::new(LunNumber::new(1), Some(address(1, 0)), 7),
    )
    .unwrap();
    arm_task(
        &mut slots,
        ScsiTask::new(LunNumber::new(1), Some(address(2, 0)), 8),
    )
    .unwrap();
    assert_eq!(
        slots.admission_slot(1, 7),
        Err(DuplicateTag),
        "CID 0 of the Session"
    );
    assert_eq!(slots.admission_slot(2, 7), Ok(Some(2)), "another Session");
    assert_eq!(slots.admission_slot(2, 8), Err(DuplicateTag));
}

#[test]
fn an_answered_task_frees_its_tag_but_keeps_its_slot() {
    let mut slots = TaskSlots::new(2);
    arm_task(
        &mut slots,
        ScsiTask::new(LunNumber::new(1), Some(address(1, 0)), 7),
    )
    .unwrap();
    slots.get_mut(0).unwrap().answered = true;
    assert_eq!(find_task(&slots, address(1, 0), 7), None);
    assert_eq!(slots.admission_slot(1, 7), Ok(Some(1)));
    let reused = arm_task(
        &mut slots,
        ScsiTask::new(LunNumber::new(1), Some(address(1, 0)), 7),
    );
    assert_eq!(reused, Some(1), "the tag is free again, the slot is not");
}

const LUN: LunNumber = LunNumber::new(1);

/// A task of Session `tsih` on LUN 1, admitted as number `order`.
fn task(tsih: u16, order: u64, attribute: Attribute) -> ScsiTask {
    let mut task = ScsiTask::new(LUN, Some(address(tsih, 0)), order as u32);
    task.order = order;
    task.attribute = attribute;
    task
}

/// [`task`] with a claim on `blocks` from `lba`.
fn reaching(
    tsih: u16,
    order: u64,
    access: Access,
    stage: ReachStage,
    (lba, blocks): (u64, u64),
) -> ScsiTask {
    let mut task = task(tsih, order, Attribute::Simple);
    task.reach = Reach::new(lba, blocks, access).map(|reach| Reach { stage, ..reach });
    task
}

#[test]
fn a_reach_of_no_blocks_claims_nothing() {
    assert_eq!(Reach::new(5, 0, Access::Write), None);
    let reach = Reach::new(u64::MAX - 1, 8, Access::Read).expect("reach");
    assert_eq!(reach.end, u64::MAX, "the end does not wrap");
}

/// SAM-3 8.6.2 to 8.6.4, for every pair of attributes.
#[test]
fn a_task_attribute_makes_a_task_wait_for_older_ones() {
    use Attribute::{HeadOfQueue, Ordered, Simple};
    let waits = [
        (Simple, Simple, false),
        (Ordered, Simple, true),
        (HeadOfQueue, Simple, true),
        (Simple, Ordered, true),
        (Ordered, Ordered, true),
        (HeadOfQueue, Ordered, true),
        (Simple, HeadOfQueue, false),
        (Ordered, HeadOfQueue, false),
        (HeadOfQueue, HeadOfQueue, false),
    ];
    for (older, newer, expected) in waits {
        // The Task Set is one per LU, whatever the Session.
        let first = task(1, 1, older);
        let second = task(2, 2, newer);
        assert_eq!(
            first.holds_off(&second),
            expected,
            "{newer:?} behind {older:?}"
        );
        assert!(
            !second.holds_off(&first),
            "{older:?} never waits for a newer {newer:?}"
        );
    }
}

#[test]
fn only_a_task_in_the_same_task_set_is_waited_for() {
    let older = task(1, 1, Attribute::Simple);
    let ordered = task(1, 2, Attribute::Ordered);
    assert!(older.holds_off(&ordered));

    let mut ended = task(1, 1, Attribute::Simple);
    ended.ended = true;
    assert!(!ended.holds_off(&ordered), "its status is queued");

    let mut elsewhere = task(1, 1, Attribute::Simple);
    elsewhere.lun = LunNumber::new(2);
    assert!(!elsewhere.holds_off(&ordered), "another LU");

    let mut detached = task(1, 1, Attribute::Simple);
    detached.detached = true;
    assert!(!detached.holds_off(&ordered), "its LUN was destroyed");

    let mut outside = task(1, 2, Attribute::Ordered);
    outside.ended = true;
    assert!(!older.holds_off(&outside), "it entered no Task Set");
}

/// Restricted reordering: an older command of the same Session, with a
/// write on either side.
#[test]
fn a_command_waits_for_an_older_overlapping_one_of_its_session_when_either_writes() {
    use Access::{Flush, Read, Sequence, Unknown, Write};
    let waits = [
        (Read, Read, false),
        (Read, Write, true),
        (Write, Read, true),
        (Write, Write, true),
        (Sequence, Read, true),
        (Read, Sequence, true),
        (Write, Flush, true),
        (Sequence, Flush, true),
        (Read, Flush, false),
        (Flush, Read, false),
        (Flush, Write, false),
        (Flush, Sequence, false),
        (Unknown, Read, true),
        (Unknown, Write, true),
        (Unknown, Flush, true),
        (Read, Unknown, false),
        (Write, Unknown, false),
    ];
    for (older, newer, expected) in waits {
        let first = reaching(1, 1, older, ReachStage::Claimed, (0, 8));
        let second = reaching(1, 2, newer, ReachStage::Collected, (4, 8));
        assert_eq!(
            first.holds_off(&second),
            expected,
            "{newer:?} behind {older:?}"
        );
        assert!(
            !second.holds_off(&first),
            "{older:?} does not wait for a newer {newer:?}"
        );
    }
}

#[test]
fn restricted_reordering_is_for_overlapping_commands_of_one_session() {
    let write = reaching(1, 1, Access::Write, ReachStage::Running, (0, 8));
    let apart = reaching(1, 2, Access::Read, ReachStage::Collected, (8, 8));
    assert!(!write.holds_off(&apart), "no LBA in common");
    let other_session = reaching(2, 2, Access::Read, ReachStage::Collected, (0, 8));
    assert!(!write.holds_off(&other_session));
    let mut no_session = reaching(1, 2, Access::Read, ReachStage::Collected, (0, 8));
    no_session.address = None;
    assert!(!write.holds_off(&no_session));
}

#[test]
fn head_of_queue_skips_restricted_reordering_and_not_a_sequence() {
    let write = reaching(1, 1, Access::Write, ReachStage::Claimed, (0, 8));
    let sequence = reaching(1, 1, Access::Sequence, ReachStage::Claimed, (0, 8));
    let mut read = reaching(1, 2, Access::Read, ReachStage::Collected, (0, 8));
    read.attribute = Attribute::HeadOfQueue;
    assert!(!write.holds_off(&read));
    assert!(sequence.holds_off(&read));
}

/// ADR-0071: a claim that still collects Data-Out is seen by its own Session
/// only, so a slow initiator pins no range of another.
#[test]
fn a_sequence_and_a_command_of_another_session_wait_once_data_out_is_in() {
    for (older, newer) in [
        (Access::Sequence, Access::Read),
        (Access::Sequence, Access::Write),
        (Access::Read, Access::Sequence),
        (Access::Write, Access::Sequence),
        (Access::Sequence, Access::Sequence),
    ] {
        let waiter = reaching(2, 2, newer, ReachStage::Collected, (0, 8));
        let collecting = reaching(1, 1, older, ReachStage::Claimed, (0, 8));
        assert!(!collecting.holds_off(&waiter), "{older:?} still collects");
        let collected = reaching(1, 1, older, ReachStage::Collected, (0, 8));
        assert!(collected.holds_off(&waiter), "{newer:?} behind {older:?}");
        let running = reaching(1, 1, older, ReachStage::Running, (0, 8));
        assert!(running.holds_off(&waiter), "{newer:?} behind {older:?}");
    }
    let read = reaching(1, 1, Access::Read, ReachStage::Running, (0, 8));
    let write = reaching(2, 2, Access::Write, ReachStage::Collected, (0, 8));
    assert!(!read.holds_off(&write), "no sequence, so no wait");
}

/// A newer command of another Session got to the medium while the older one
/// collected. The older one waits for it, and for no newer one that waits.
#[test]
fn an_older_command_waits_for_a_newer_one_that_runs_only_over_a_sequence() {
    let sequence = reaching(1, 1, Access::Sequence, ReachStage::Collected, (0, 8));
    let running = reaching(2, 2, Access::Write, ReachStage::Running, (0, 8));
    assert!(running.holds_off(&sequence));
    let waiting = reaching(2, 2, Access::Write, ReachStage::Collected, (0, 8));
    assert!(!waiting.holds_off(&sequence));
    assert!(sequence.holds_off(&waiting), "so the two never deadlock");

    // No sequence: a SYNCHRONIZE CACHE is not held by the writes behind it.
    let flush = reaching(1, 1, Access::Flush, ReachStage::Collected, (0, 8));
    let newer = reaching(1, 2, Access::Write, ReachStage::Running, (0, 8));
    assert!(!newer.holds_off(&flush));
}

#[test]
fn a_flush_or_an_unmap_without_its_list_is_outside_a_sequence() {
    let sequence = reaching(1, 1, Access::Sequence, ReachStage::Running, (0, 8));
    let flush = reaching(2, 2, Access::Flush, ReachStage::Collected, (0, 8));
    let unknown = reaching(2, 2, Access::Unknown, ReachStage::Collected, (0, 8));
    assert!(!sequence.holds_off(&flush));
    assert!(!sequence.holds_off(&unknown));
    let whole = Reach::whole_lu(Access::Sequence);
    assert!((whole.lba, whole.end) == (0, u64::MAX));
}

/// The default `task_queue_length`, the depth at which every slot is taken.
const FULL: usize = 32;

/// A full table of SIMPLE reads of Session 1, with no LBA in common. The
/// task in slot `n` is admitted as number `n + 10` and holds tag `n + 10`.
fn full_of_reads() -> TaskSlots {
    let mut slots = TaskSlots::new(FULL);
    for index in 0..FULL {
        let lba = index as u64 * 100;
        let read = reaching(
            1,
            index as u64 + 10,
            Access::Read,
            ReachStage::Collected,
            (lba, 8),
        );
        slots.set(index, Some(read));
    }
    slots
}

#[test]
fn admission_finds_a_duplicate_tag_in_any_slot_of_a_full_table() {
    let mut slots = full_of_reads();
    assert_eq!(slots.admission_slot(1, 10), Err(DuplicateTag), "first slot");
    assert_eq!(slots.admission_slot(1, 41), Err(DuplicateTag), "last slot");
    assert_eq!(slots.admission_slot(1, 42), Ok(None), "Task Set Full");
    assert_eq!(slots.admission_slot(2, 41), Ok(None), "another Session");
    slots.free(5);
    assert_eq!(
        slots.admission_slot(1, 41),
        Err(DuplicateTag),
        "the scan goes on past the free slot"
    );
    assert_eq!(slots.admission_slot(1, 42), Ok(Some(5)));
    slots.get_mut(FULL - 1).expect("task").answered = true;
    assert_eq!(slots.admission_slot(1, 41), Ok(Some(5)), "answered");
}

#[test]
fn task_attributes_order_a_full_table() {
    let mut slots = full_of_reads();
    assert!(
        (0..FULL).all(|index| !slots.must_wait(index)),
        "SIMPLE reads that do not overlap wait for none"
    );
    // The oldest task sits in the last slot, the newest in the first.
    let last = FULL - 1;
    slots.set(last, Some(task(1, 1, Attribute::Ordered)));
    assert!(slots.must_wait(0), "SIMPLE behind an older ORDERED");
    assert!(!slots.must_wait(last), "the oldest waits for none");
    slots.set(last, Some(task(2, 1, Attribute::HeadOfQueue)));
    assert!(slots.must_wait(0), "SIMPLE behind an older HEAD OF QUEUE");
    slots.get_mut(0).expect("task").attribute = Attribute::HeadOfQueue;
    assert!(!slots.must_wait(0), "HEAD OF QUEUE waits for none");

    let mut slots = full_of_reads();
    let newest = slots.get_mut(0).expect("task");
    newest.order = 100;
    newest.attribute = Attribute::Ordered;
    assert!(slots.must_wait(0), "ORDERED behind older SIMPLE tasks");
    for index in 1..FULL {
        slots.get_mut(index).expect("task").ended = true;
    }
    assert!(!slots.must_wait(0), "every older task has ended");
}

#[test]
fn a_sequence_in_the_last_slot_holds_off_a_full_table() {
    let mut slots = full_of_reads();
    let last = FULL - 1;
    let running = reaching(2, 50, Access::Sequence, ReachStage::Running, (0, 8));
    slots.set(last, Some(running));
    assert!(slots.must_wait(0), "a running sequence, older or not");
    let collecting = reaching(2, 1, Access::Sequence, ReachStage::Claimed, (0, 8));
    slots.set(last, Some(collecting));
    assert!(!slots.must_wait(0), "another Session still collects");
    let collected = reaching(2, 1, Access::Sequence, ReachStage::Collected, (0, 8));
    slots.set(last, Some(collected));
    assert!(slots.must_wait(0), "an older sequence with its Data-Out");
    assert!(
        (1..last).all(|index| !slots.must_wait(index)),
        "no other read reaches its LBAs"
    );
}

#[test]
fn overlapping_writes_of_one_session_order_a_full_table() {
    let mut slots = full_of_reads();
    let last = FULL - 1;
    slots.set(
        0,
        Some(reaching(
            1,
            40,
            Access::Write,
            ReachStage::Collected,
            (0, 8),
        )),
    );
    let older = reaching(1, 1, Access::Write, ReachStage::Running, (4, 8));
    slots.set(last, Some(older));
    assert!(
        slots.must_wait(0),
        "a write behind an older overlapping write"
    );
    let other_session = reaching(2, 1, Access::Write, ReachStage::Running, (4, 8));
    slots.set(last, Some(other_session));
    assert!(!slots.must_wait(0), "another Session");
    let apart = reaching(1, 1, Access::Write, ReachStage::Running, (8, 8));
    slots.set(last, Some(apart));
    assert!(!slots.must_wait(0), "no LBA in common");
    let older_read = reaching(1, 1, Access::Read, ReachStage::Running, (4, 8));
    slots.set(last, Some(older_read));
    assert!(
        slots.must_wait(0),
        "a write behind an older overlapping read"
    );
}

#[test]
fn a_task_alone_in_the_table_never_waits() {
    for attribute in [
        Attribute::Simple,
        Attribute::Ordered,
        Attribute::HeadOfQueue,
    ] {
        let mut slots = TaskSlots::new(FULL);
        let mut alone = reaching(1, 1, Access::Write, ReachStage::Collected, (0, 8));
        alone.attribute = attribute;
        slots.set(FULL - 1, Some(alone));
        assert!(!slots.must_wait(FULL - 1), "{attribute:?}");
        assert!(!slots.must_wait(0), "an empty slot");
    }
}

/// What [`TaskSlots::must_wait`] and [`ScsiTask::holds_off`] read of a task.
#[derive(Debug, Clone, Copy)]
struct Shape {
    attribute: Attribute,
    access: Option<Access>,
    stage: ReachStage,
    lba: u64,
    tsih: u16,
    order: u64,
    ended: bool,
}

impl Shape {
    fn build(self) -> ScsiTask {
        let mut built = task(self.tsih, self.order, self.attribute);
        built.reach = self
            .access
            .and_then(|access| Reach::new(self.lba, 8, access));
        if let Some(reach) = built.reach.as_mut() {
            reach.stage = self.stage;
        }
        built.ended = self.ended;
        built
    }

    /// Every attribute, access and stage, of two Sessions, of the given
    /// orders, and with LBAs that overlap some of the others.
    fn all(orders: &[u64]) -> Vec<Self> {
        let accesses = [
            None,
            Some(Access::Read),
            Some(Access::Write),
            Some(Access::Sequence),
            Some(Access::Flush),
            Some(Access::Unknown),
        ];
        let stages = [
            ReachStage::Claimed,
            ReachStage::Collected,
            ReachStage::Running,
        ];
        let mut shapes = Vec::new();
        for attribute in [
            Attribute::Simple,
            Attribute::Ordered,
            Attribute::HeadOfQueue,
        ] {
            for (access, stage) in accesses
                .into_iter()
                .flat_map(|access| stages.map(|stage| (access, stage)))
            {
                for (lba, tsih) in [(0, 1), (0, 2), (4, 1), (4, 2), (8, 1), (8, 2)] {
                    for &order in orders {
                        shapes.extend([false, true].map(|ended| Self {
                            attribute,
                            access,
                            stage,
                            lba,
                            tsih,
                            order,
                            ended,
                        }));
                    }
                }
            }
        }
        shapes
    }
}

/// The search asks only some tasks whether they hold the waiter off. It must
/// skip none that does.
#[test]
fn the_search_agrees_with_holds_off_for_every_pair_of_tasks() {
    let mut slots = TaskSlots::new(2);
    let mut waits = 0;
    for waiter in Shape::all(&[2]) {
        slots.set(0, Some(waiter.build()));
        for other in Shape::all(&[1, 3]) {
            let holder = other.build();
            let expected = holder.holds_off(slots.get(0).expect("the waiter"));
            slots.set(1, Some(holder));
            assert_eq!(slots.must_wait(0), expected, "{waiter:?} behind {other:?}");
            waits += usize::from(expected);
        }
    }
    assert!(waits > 0, "some pair waits");
}
