use super::*;

const TABLE: usize = 4;

fn cache_of(tables: u64) -> L2Cache {
    let mut cache = L2Cache::new();
    cache.limit_tables(tables * TABLE as u64 * 8, tables as usize);
    cache
}

fn insert(cache: &mut L2Cache, host: u64, dirty: Dirty) {
    cache.insert(
        key(0, host),
        host..host + 1,
        Source::Empty(TABLE * 8),
        dirty,
        |_| false,
    );
}

fn dirty_hosts(cache: &L2Cache) -> Vec<(u64, u64)> {
    let mut hosts: Vec<_> = cache
        .dirty_overlay()
        .map(|(host, generation, _)| (host, generation))
        .collect();
    hosts.sort_unstable();
    hosts
}

#[test]
fn acks_in_any_order_leave_only_tables_changed_since() {
    let mut cache = cache_of(4);
    insert(&mut cache, 0x1000, Some(1));
    insert(&mut cache, 0x2000, Some(2));
    insert(&mut cache, 0x3000, Some(3));
    cache.set(key(0, 0x2000), 0, 7, Some(4)).unwrap();
    cache.ack(key(0, 0x1000), 1);
    cache.ack(key(0, 0x2000), 2);
    assert_eq!(dirty_hosts(&cache), [(0x2000, 4), (0x3000, 3)]);
    cache.ack(key(0, 0x3000), 3);
    assert_eq!(dirty_hosts(&cache), [(0x2000, 4)]);
    cache.ack(key(0, 0x2000), 4);
    assert!(!cache.is_dirty());
    cache.set(key(0, 0x3000), 1, 9, Some(5)).unwrap();
    assert_eq!(dirty_hosts(&cache), [(0x3000, 5)]);
    assert_eq!(cache.get(key(0, 0x3000)).unwrap()[1], 9);
}

#[test]
fn the_clock_evicts_a_table_unused_since_its_last_pass() {
    let mut cache = cache_of(2);
    insert(&mut cache, 0x1000, None);
    insert(&mut cache, 0x2000, None);
    cache.get(key(0, 0x1000)).unwrap();
    insert(&mut cache, 0x3000, None);
    assert!(cache.contains(key(0, 0x1000)));
    assert!(!cache.contains(key(0, 0x2000)));
    cache.get(key(0, 0x3000)).unwrap();
    insert(&mut cache, 0x4000, None);
    assert!(!cache.contains(key(0, 0x1000)), "its reference was spent");
    assert!(cache.contains(key(0, 0x3000)));
    assert_eq!(cache.bytes(), 2 * TABLE as u64 * 8);
}

#[test]
fn a_dirty_table_is_never_the_victim() {
    let mut cache = cache_of(2);
    insert(&mut cache, 0x1000, Some(1));
    insert(&mut cache, 0x2000, Some(2));
    insert(&mut cache, 0x3000, None);
    assert_eq!(cache.bytes(), 3 * TABLE as u64 * 8);
    assert!(cache.overfull());
    cache.ack(key(0, 0x1000), 1);
    cache.shrink(|_| false);
    assert_eq!(cache.bytes(), 2 * TABLE as u64 * 8);
    assert!(cache.contains(key(0, 0x2000)));
    assert!(!cache.overfull());
}

const BLOCK: usize = 16;

fn blocks_of(blocks: u64) -> BlockCache {
    let mut cache = BlockCache::new();
    cache.limit(blocks * BLOCK as u64, blocks as usize);
    cache
}

#[test]
fn a_block_keeps_its_bytes_and_a_change_dirties_it() {
    let mut cache = blocks_of(4);
    let mut disk = vec![0_u8; BLOCK];
    disk[3] = 7;
    cache.insert(9, Source::Bytes(&disk), None, |_| false);
    assert_eq!(cache.get(9).unwrap()[3], 7);
    assert!(cache.get(8).is_none() && cache.get(10).is_none());
    assert!(!cache.is_dirty());
    cache.get_mut(9, Some(4)).unwrap()[3] = 8;
    assert_eq!(
        cache
            .dirty_block(9)
            .map(|(generation, bytes)| (generation, bytes[3])),
        Some((4, 8))
    );
    let dirty: Vec<_> = cache
        .dirty_blocks()
        .map(|(block, generation, _)| (block, generation))
        .collect();
    assert_eq!(dirty, [(9, 4)]);
    cache.ack(9, 4);
    assert!(cache.dirty_block(9).is_none());
    assert_eq!(cache.get(9).unwrap()[3], 8);
}

#[test]
fn a_held_block_stays_and_the_cache_grows_past_its_cap() {
    let mut cache = blocks_of(1);
    cache.insert(0, Source::Empty(BLOCK), None, |_| false);
    cache.insert(1, Source::Empty(BLOCK), None, |block| block == 0);
    assert!(cache.contains(0) && cache.contains(1));
    assert_eq!(cache.bytes(), 2 * BLOCK as u64);
    assert!(
        !cache.overfull(),
        "no dirty block, so a flush frees nothing"
    );
    cache.shrink(|block| block == 1);
    assert!(!cache.contains(0) && cache.contains(1));
    assert_eq!(cache.bytes(), BLOCK as u64);
}
