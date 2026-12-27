use super::*;

fn steps(mut cursor: SameCursor, slot_blocks: u64) -> Vec<SameStep> {
    std::iter::from_fn(|| cursor.next_step(slot_blocks)).collect()
}

fn write(lba: u64, blocks: u64) -> SameStep {
    SameStep::Write { lba, blocks }
}

fn unmap(lba: u64, blocks: u64) -> SameStep {
    SameStep::Unmap { lba, blocks }
}

#[test]
fn the_limit_is_one_gibibyte_of_blocks() {
    assert_eq!(max_write_same_blocks(512), 2_097_152);
    assert_eq!(max_write_same_blocks(4096), 262_144);
    assert_eq!(max_write_same_blocks(0), 0);
}

#[test]
fn writes_come_in_slot_sized_pieces() {
    assert_eq!(
        steps(SameCursor::writes(10, 7), 3),
        [write(10, 3), write(13, 3), write(16, 1)]
    );
}

#[test]
fn a_whole_unit_range_only_deallocates() {
    assert_eq!(
        steps(SameCursor::deallocating(8, 16, 8, 1024), 4),
        [unmap(8, 16)]
    );
}

#[test]
fn unaligned_edges_are_written_around_the_deallocated_middle() {
    assert_eq!(
        steps(SameCursor::deallocating(5, 20, 8, 1024), 2),
        [write(5, 2), write(7, 1), unmap(8, 16), write(24, 1),]
    );
}

#[test]
fn a_range_inside_one_unit_is_only_written() {
    assert_eq!(
        steps(SameCursor::deallocating(1, 3, 8, 1024), 8),
        [write(1, 3)]
    );
}

#[test]
fn a_range_to_the_capacity_takes_the_partial_last_unit() {
    assert_eq!(
        steps(SameCursor::deallocating(8, 12, 8, 20), 8),
        [unmap(8, 12)]
    );
}

#[test]
fn a_range_inside_the_partial_last_unit_is_only_written() {
    assert_eq!(
        steps(SameCursor::deallocating(17, 3, 8, 20), 8),
        [write(17, 3)]
    );
}

#[test]
fn a_byte_granular_disk_deallocates_everything() {
    assert_eq!(
        steps(SameCursor::deallocating(3, 5, 1, 1024), 2),
        [unmap(3, 5)]
    );
}

#[test]
fn the_cursor_reports_how_far_it_has_got() {
    let mut cursor = SameCursor::writes(0, 4);
    assert_eq!(cursor.progress(), 0);
    cursor.next_step(2);
    assert_eq!(cursor.progress(), u16::MAX / 2);
    cursor.next_step(2);
    assert_eq!(cursor.progress(), u16::MAX);
}

#[test]
fn progress_does_not_overflow_on_a_huge_range() {
    let mut cursor = SameCursor::writes(0, 1 << 62);
    cursor.next_step(1 << 61);
    assert_eq!(cursor.progress(), u16::MAX / 2);
}
