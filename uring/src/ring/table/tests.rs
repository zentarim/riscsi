use super::{RegionTable, TableError};
use crate::ring::buffer::{Buffer, BufferRegionId};
use crate::ring::region::{BufferError, RegionSpec};

fn spec(buffer_size: usize, buffer_count: usize) -> RegionSpec {
    RegionSpec::new(buffer_size, buffer_count, 4).expect("valid spec")
}

fn table_with(regions: &[RegionSpec]) -> (RegionTable, Vec<BufferRegionId>) {
    let mut table = RegionTable::new(regions.len() as u32 + 1);
    let ids = regions
        .iter()
        .map(|spec| table.register(*spec).expect("register").id())
        .collect();
    (table, ids)
}

fn checkout(table: &mut RegionTable, id: BufferRegionId) -> Buffer {
    table
        .checkout(id)
        .expect("known region")
        .expect("free buffer")
}

#[test]
fn register_assigns_slots_and_generations() {
    let mut table = RegionTable::new(2);
    assert_eq!(table.len(), 0);
    let first = table.register(spec(64, 2)).expect("first").id();
    let second = table.register(spec(128, 1)).expect("second").id();
    assert_eq!(table.len(), 2);
    assert_ne!(first.slot, second.slot);
    assert_ne!(first.generation, second.generation);
    assert_eq!(table.register(spec(8, 1)).err(), Some(TableError::Full));
    assert_eq!(table.get(first).expect("first").buffer_size(), 64);
    assert_eq!(table.get(second).expect("second").buffer_size(), 128);
}

#[test]
fn unregister_frees_the_slot_and_stales_the_id() {
    let mut table = RegionTable::new(1);
    let id = table.register(spec(8, 1)).expect("register").id();
    let region = table.unregister(id).expect("idle region");
    assert_eq!(region.id(), id);
    drop(region);
    assert_eq!(table.len(), 0);
    assert_eq!(table.get(id).err(), Some(TableError::UnknownRegion));
    assert_eq!(table.unregister(id).err(), Some(TableError::UnknownRegion));
    let reused = table.register(spec(8, 1)).expect("slot reused").id();
    assert_eq!(reused.slot, id.slot);
    assert_ne!(reused, id, "generation distinguishes the new region");
    assert_eq!(table.checkout(id).err(), Some(TableError::UnknownRegion));
}

#[test]
fn unregister_refuses_while_buffers_are_out() {
    let (mut table, ids) = table_with(&[spec(8, 2)]);
    let buffer = checkout(&mut table, ids[0]);
    assert_eq!(table.unregister(ids[0]).err(), Some(TableError::Busy));
    table.give_back(buffer).expect("give back");
    table.unregister(ids[0]).expect("idle now");
}

#[test]
fn abandon_removes_a_region_regardless_of_generation_check() {
    let mut table = RegionTable::new(1);
    let id = table.register(spec(8, 1)).expect("register").id();
    assert!(table.abandon(id).is_some());
    assert!(table.abandon(id).is_none());
    assert_eq!(table.len(), 0);
}

#[test]
fn checkout_and_give_back_round_trip() {
    let (mut table, ids) = table_with(&[spec(16, 1)]);
    let buffer = checkout(&mut table, ids[0]);
    assert_eq!(buffer.len(), 16);
    assert!(table.checkout(ids[0]).expect("known").is_none());
    table.give_back(buffer).expect("returned");
    let again = checkout(&mut table, ids[0]);
    table.give_back(again).expect("returned again");
}

#[test]
fn give_back_hands_the_buffer_back_on_error() {
    let (mut table, ids) = table_with(&[spec(16, 1)]);
    let buffer = checkout(&mut table, ids[0]);
    let region = table.unregister(ids[0]);
    assert_eq!(region.err(), Some(TableError::Busy));
    let mut other = RegionTable::new(1);
    let (err, buffer) = other.give_back(buffer).expect_err("foreign table");
    assert_eq!(err, BufferError::UnknownRegion);
    table.give_back(buffer).expect("home table accepts it");
}

#[test]
fn leak_all_empties_the_table_without_freeing() {
    let (mut table, ids) = table_with(&[spec(8, 1)]);
    let buffer = checkout(&mut table, ids[0]);
    table.leak_all();
    assert_eq!(table.len(), 0);
    assert_eq!(table.get(ids[0]).err(), Some(TableError::UnknownRegion));
    // Leaked memory stays mapped.
    assert_eq!(buffer.as_slice()[0], 0);
    std::mem::forget(buffer);
    table.register(spec(8, 1)).expect("slots are free again");
}

#[test]
fn leak_busy_leaks_only_regions_with_a_buffer_out() {
    let (mut table, ids) = table_with(&[spec(8, 2), spec(8, 1)]);
    let buffer = checkout(&mut table, ids[0]);
    table.leak_busy();
    assert_eq!(table.len(), 1);
    assert_eq!(table.get(ids[0]).err(), Some(TableError::UnknownRegion));
    assert!(table.get(ids[1]).is_ok(), "an idle region stays");
    // Leaked memory stays mapped.
    assert_eq!(buffer.as_slice()[0], 0);
    std::mem::forget(buffer);
    table
        .register(spec(8, 1))
        .expect("the leaked slot is free again");
}

#[test]
fn retire_frees_an_idle_region_and_its_slot() {
    let mut table = RegionTable::new(1);
    let id = table.register(spec(8, 1)).expect("register").id();
    table.retire(id).expect("retire");
    assert_eq!(table.len(), 0);
    assert_eq!(table.retired_len(), 0, "an idle region goes at once");
    assert_eq!(table.get(id).err(), Some(TableError::UnknownRegion));
    assert_eq!(table.retire(id).err(), Some(TableError::UnknownRegion));
    table.register(spec(8, 1)).expect("the slot is free again");
}

#[test]
fn a_retired_region_goes_with_its_last_buffer() {
    let mut table = RegionTable::new(1);
    let id = table.register(spec(8, 3)).expect("register").id();
    let first = checkout(&mut table, id);
    let second = checkout(&mut table, id);
    table.retire(id).expect("retire with buffers out");
    assert_eq!(table.retired_len(), 1);
    assert_eq!(table.checkout(id).err(), Some(TableError::UnknownRegion));
    // The slot takes a new region while the old one still waits.
    let reused = table.register(spec(8, 1)).expect("slot reused").id();
    assert_eq!(reused.slot, id.slot);
    assert_eq!(second.as_slice()[0], 0, "a buffer still out stays valid");
    table.give_back(first).expect("first back");
    assert_eq!(table.retired_len(), 1);
    table.give_back(second).expect("last back");
    assert_eq!(table.retired_len(), 0);
    assert!(table.get(reused).is_ok(), "the new region is untouched");
}

/// Another table's first region has the same id, but not the same memory.
#[test]
fn a_retired_region_checks_what_comes_back() {
    let (mut table, ids) = table_with(&[spec(8, 1)]);
    let held = checkout(&mut table, ids[0]);
    table.retire(ids[0]).expect("retire");
    let mut other = RegionTable::new(1);
    let other_id = other.register(spec(8, 1)).expect("register").id();
    assert_eq!(other_id, ids[0]);
    let foreign = checkout(&mut other, other_id);
    let (err, foreign) = table.give_back(foreign).expect_err("not this table's");
    assert_eq!(err, BufferError::Foreign);
    assert_eq!(table.retired_len(), 1);
    other.give_back(foreign).expect("home table accepts it");
    table
        .give_back(held)
        .expect("retired region accepts its own");
    assert_eq!(table.retired_len(), 0);
}

#[test]
fn leak_busy_leaks_retired_regions() {
    let (mut table, ids) = table_with(&[spec(8, 1)]);
    let buffer = checkout(&mut table, ids[0]);
    table.retire(ids[0]).expect("retire");
    table.leak_busy();
    assert_eq!(table.retired_len(), 0);
    // Leaked memory stays mapped.
    assert_eq!(buffer.as_slice()[0], 0);
    std::mem::forget(buffer);
}

#[test]
fn leak_all_leaks_retired_regions() {
    let (mut table, ids) = table_with(&[spec(8, 1)]);
    let buffer = checkout(&mut table, ids[0]);
    table.retire(ids[0]).expect("retire");
    table.leak_all();
    assert_eq!(table.retired_len(), 0);
    // Leaked memory stays mapped.
    assert_eq!(buffer.as_slice()[0], 0);
    std::mem::forget(buffer);
}
