//! The metadata caches of one Block Device, each up to a cap in bytes
//! (ADR-0084): the L2 tables of every Layer, and the Overlay's refcount
//! blocks.

use std::cell::Cell;
use std::collections::HashMap;
use std::ops::Range;

use super::Dirty;

/// A QCOW2 host offset fits in 56 bits, so the Layer goes above them.
const LAYER_SHIFT: u32 = 56;

/// The key of the L2 table at `host` in Layer `layer`.
pub(super) fn key(layer: usize, host: u64) -> u64 {
    host | (layer as u64) << LAYER_SHIFT
}

/// Where a cache finds the slot that holds a key.
pub(super) trait Index {
    fn find(&self, key: u64) -> Option<usize>;
    fn put(&mut self, key: u64, at: usize);
    fn remove(&mut self, key: u64);
}

impl Index for HashMap<u64, usize> {
    fn find(&self, key: u64) -> Option<usize> {
        self.get(&key).copied()
    }

    fn put(&mut self, key: u64, at: usize) {
        self.insert(key, at);
    }

    fn remove(&mut self, key: u64) {
        HashMap::remove(self, &key);
    }
}

/// Slots by key for small dense keys, such as refcount block numbers.
#[derive(Default)]
pub(super) struct Dense(Vec<u32>);

const NO_SLOT: u32 = u32::MAX;

impl Index for Dense {
    fn find(&self, key: u64) -> Option<usize> {
        let at = *self.0.get(usize::try_from(key).ok()?)?;
        (at != NO_SLOT).then_some(at as usize)
    }

    fn put(&mut self, key: u64, at: usize) {
        let key = key as usize;
        if key >= self.0.len() {
            self.0.resize(key + 1, NO_SLOT);
        }
        self.0[key] = at as u32;
    }

    fn remove(&mut self, key: u64) {
        if let Some(at) = self.0.get_mut(key as usize) {
            *at = NO_SLOT;
        }
    }
}

/// What one cache entry holds.
pub(super) trait Value: Default {
    /// The bytes the entry counts against the cap.
    fn bytes(&self) -> u64;

    /// Whether the entry's buffers already hold `bytes` without growing.
    fn holds(&self, bytes: u64) -> bool;
}

struct Slot<V> {
    /// `None` while the slot is vacant; its value stays for the next entry.
    key: Option<u64>,
    value: V,
    dirty: Dirty,
    /// Whether the entry was used since the clock hand last passed it.
    referenced: Cell<bool>,
    /// Where the slot is in the dirty list while its entry is dirty.
    listed: usize,
}

/// Metadata by key. A clean entry that `evictable` allows is evicted by the
/// clock algorithm, which approximates least recently used, to stay within
/// the cap. When none can be, the cache grows past the cap, and
/// [`Self::overfull`] asks for the flush that makes its dirty entries clean.
pub(super) struct Cache<V, I> {
    cap: u64,
    bytes: u64,
    slots: Vec<Slot<V>>,
    index: I,
    /// The slots whose entry is dirty, in no order.
    dirty: Vec<usize>,
    /// The next slot the clock considers for eviction.
    hand: usize,
}

impl<V: Value, I: Index> Cache<V, I> {
    /// A cache with no cap, until [`Self::limit`].
    fn with_index(index: I) -> Self {
        Self {
            cap: u64::MAX,
            bytes: 0,
            slots: Vec::new(),
            index,
            dirty: Vec::new(),
            hand: 0,
        }
    }

    /// Cap the cache at `cap` bytes, with room set aside for `entries`.
    pub(super) fn limit(&mut self, cap: u64, entries: usize) {
        self.cap = cap;
        self.slots.reserve(entries);
        self.dirty.reserve(entries);
    }

    pub(super) fn bytes(&self) -> u64 {
        self.bytes
    }

    pub(super) fn contains(&self, key: u64) -> bool {
        self.index.find(key).is_some()
    }

    /// The entry `key`, marked as used.
    fn value(&self, key: u64) -> Option<&V> {
        let slot = &self.slots[self.index.find(key)?];
        slot.referenced.set(true);
        Some(&slot.value)
    }

    /// The entry `key` for a change made at `dirty`.
    fn change(&mut self, key: u64, dirty: Dirty) -> Option<&mut V> {
        let at = self.index.find(key)?;
        self.slots[at].referenced.set(true);
        self.mark(at, dirty);
        Some(&mut self.slots[at].value)
    }

    /// The entry `key` reached disk as it was at `generation`. It is clean
    /// unless it changed since.
    pub(super) fn ack(&mut self, key: u64, generation: u64) {
        let Some(at) = self.index.find(key) else {
            return;
        };
        if self.slots[at].dirty == Some(generation) {
            self.mark(at, None);
        }
    }

    /// Cache the entry `key`, of `bytes`, which `fill` writes into a value
    /// that may hold an evicted entry. To make room it evicts clean entries
    /// that `evictable` allows.
    fn place(
        &mut self,
        key: u64,
        bytes: u64,
        dirty: Dirty,
        fill: impl FnOnce(&mut V),
        evictable: impl Fn(u64, &V) -> bool,
    ) {
        while self.bytes.saturating_add(bytes) > self.cap {
            let Some(victim) = self.victim(&evictable) else {
                break;
            };
            self.vacate(victim);
        }
        let at = self.vacant(bytes).unwrap_or_else(|| {
            self.slots.push(Slot {
                key: None,
                value: V::default(),
                dirty: None,
                referenced: Cell::new(false),
                listed: 0,
            });
            self.slots.len() - 1
        });
        let slot = &mut self.slots[at];
        fill(&mut slot.value);
        slot.key = Some(key);
        slot.referenced.set(false);
        self.mark(at, dirty);
        self.index.put(key, at);
        self.bytes += bytes;
    }

    /// Evict clean entries that `evictable` allows until the cache is within
    /// its cap.
    fn evict_to_cap(&mut self, evictable: impl Fn(u64, &V) -> bool) {
        while self.bytes > self.cap {
            let Some(victim) = self.victim(&evictable) else {
                return;
            };
            self.vacate(victim);
        }
    }

    /// Whether the cache is past its cap and holds a dirty entry, which only
    /// a flush lets it evict.
    pub(super) fn overfull(&self) -> bool {
        self.bytes > self.cap && self.is_dirty()
    }

    pub(super) fn is_dirty(&self) -> bool {
        !self.dirty.is_empty()
    }

    /// The dirty entries: key, generation and value.
    fn dirty_values(&self) -> impl Iterator<Item = (u64, u64, &V)> {
        self.dirty.iter().filter_map(|&at| {
            let slot = &self.slots[at];
            Some((slot.key?, slot.dirty?, &slot.value))
        })
    }

    /// The generation and value of the entry `key` while it is dirty.
    fn dirty_value(&self, key: u64) -> Option<(u64, &V)> {
        let slot = &self.slots[self.index.find(key)?];
        Some((slot.dirty?, &slot.value))
    }

    /// Set the slot's entry dirty at `dirty`, or clean, and keep the dirty
    /// list in step.
    fn mark(&mut self, at: usize, dirty: Dirty) {
        let was = std::mem::replace(&mut self.slots[at].dirty, dirty);
        match (was.is_some(), dirty.is_some()) {
            (false, true) => {
                self.slots[at].listed = self.dirty.len();
                self.dirty.push(at);
            }
            (true, false) => {
                let listed = self.slots[at].listed;
                self.dirty.swap_remove(listed);
                if let Some(&moved) = self.dirty.get(listed) {
                    self.slots[moved].listed = listed;
                }
            }
            _ => {}
        }
    }

    /// The first clean entry `evictable` allows that the clock hand finds
    /// unreferenced. The hand clears each reference it passes, so two turns
    /// find one if there is one.
    fn victim(&mut self, evictable: &impl Fn(u64, &V) -> bool) -> Option<usize> {
        let len = self.slots.len();
        for _ in 0..2 * len {
            let at = self.hand;
            self.hand = (at + 1) % len;
            let slot = &self.slots[at];
            let Some(key) = slot.key else {
                continue;
            };
            if slot.dirty.is_some() || !evictable(key, &slot.value) {
                continue;
            }
            if !slot.referenced.replace(false) {
                return Some(at);
            }
        }
        None
    }

    fn vacate(&mut self, at: usize) {
        let slot = &mut self.slots[at];
        if let Some(key) = slot.key.take() {
            self.index.remove(key);
            self.bytes -= slot.value.bytes();
        }
    }

    /// A vacant slot, one whose value already holds `bytes` if there is one.
    fn vacant(&self, bytes: u64) -> Option<usize> {
        let mut any = None;
        for (at, slot) in self.slots.iter().enumerate() {
            if slot.key.is_some() {
                continue;
            }
            if slot.value.holds(bytes) {
                return Some(at);
            }
            any.get_or_insert(at);
        }
        any
    }
}

/// Where a table's entries or a block's bytes come from.
pub(super) enum Source<'a> {
    /// Read from disk.
    Bytes(&'a [u8]),
    /// New, of this many bytes, all zero.
    Empty(usize),
}

impl Source<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Empty(len) => *len,
        }
    }
}

/// One decoded L2 table and the guest bytes it maps.
#[derive(Default)]
pub(super) struct L2Table {
    entries: Vec<u64>,
    guest: Range<u64>,
}

impl Value for L2Table {
    fn bytes(&self) -> u64 {
        self.entries.len() as u64 * 8
    }

    fn holds(&self, bytes: u64) -> bool {
        self.entries.capacity() as u64 * 8 >= bytes
    }
}

/// L2 tables by Layer and host offset ([`key`]).
pub(super) type L2Cache = Cache<L2Table, HashMap<u64, usize>>;

impl L2Cache {
    pub(super) fn new() -> Self {
        Self::with_index(HashMap::new())
    }

    /// Cap the cache at `cap` bytes, with room set aside for `tables`.
    pub(super) fn limit_tables(&mut self, cap: u64, tables: usize) {
        self.limit(cap, tables);
        self.index.reserve(tables);
    }

    /// The entries of the table `key`.
    pub(super) fn get(&self, key: u64) -> Option<&[u64]> {
        self.value(key).map(|table| table.entries.as_slice())
    }

    /// Set entry `at` of the table `key`, a change made at `dirty`.
    pub(super) fn set(&mut self, key: u64, at: usize, entry: u64, dirty: Dirty) -> Option<()> {
        let table = self.change(key, dirty)?;
        *table.entries.get_mut(at)? = entry;
        Some(())
    }

    /// Cache the table `key` for the guest bytes `guest`. To make room it
    /// evicts clean tables whose guest bytes `in_use` does not claim.
    pub(super) fn insert(
        &mut self,
        key: u64,
        guest: Range<u64>,
        source: Source<'_>,
        dirty: Dirty,
        in_use: impl Fn(&Range<u64>) -> bool,
    ) {
        let bytes = source.len() as u64;
        let fill = |table: &mut L2Table| {
            table.entries.clear();
            match source {
                Source::Bytes(bytes) => table.entries.extend(
                    bytes
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|word| u64::from_be_bytes(*word)),
                ),
                Source::Empty(len) => table.entries.resize(len / 8, 0),
            }
            table.guest = guest;
        };
        self.place(key, bytes, dirty, fill, |_, table| !in_use(&table.guest));
    }

    /// Evict clean tables outside `in_use` until the cache is within its cap.
    pub(super) fn shrink(&mut self, in_use: impl Fn(&Range<u64>) -> bool) {
        self.evict_to_cap(|_, table| !in_use(&table.guest));
    }

    /// The dirty tables of Layer 0: host offset, generation and entries.
    pub(super) fn dirty_overlay(&self) -> impl Iterator<Item = (u64, u64, &[u64])> {
        self.dirty_values().filter_map(|(key, generation, table)| {
            (key >> LAYER_SHIFT == 0).then_some((key, generation, table.entries.as_slice()))
        })
    }
}

/// One refcount block, in its on-disk encoding.
#[derive(Default)]
pub(super) struct Block(Vec<u8>);

impl Value for Block {
    fn bytes(&self) -> u64 {
        self.0.len() as u64
    }

    fn holds(&self, bytes: u64) -> bool {
        self.0.capacity() as u64 >= bytes
    }
}

/// The Overlay's refcount blocks, by their number in the refcount table.
pub(super) type BlockCache = Cache<Block, Dense>;

impl BlockCache {
    pub(super) fn new() -> Self {
        Self::with_index(Dense::default())
    }

    /// Cap the cache at `cap` bytes, with room set aside for `blocks` of
    /// `block_bytes` each among the `table` blocks of the refcount table,
    /// and the buffer of the first block already allocated, so the first
    /// miss allocates nothing.
    pub(super) fn limit_blocks(
        &mut self,
        cap: u64,
        blocks: usize,
        table: usize,
        block_bytes: usize,
    ) {
        self.limit(cap, blocks);
        if self.index.0.len() < table {
            self.index.0.resize(table, NO_SLOT);
        }
        if self.slots.is_empty() {
            self.slots.push(Slot {
                key: None,
                value: Block(Vec::with_capacity(block_bytes)),
                dirty: None,
                referenced: Cell::new(false),
                listed: 0,
            });
        }
    }

    /// The bytes of block `block`.
    pub(super) fn get(&self, block: usize) -> Option<&[u8]> {
        self.value(block as u64).map(|block| block.0.as_slice())
    }

    /// The bytes of block `block`, for a change made at `dirty`.
    pub(super) fn get_mut(&mut self, block: usize, dirty: Dirty) -> Option<&mut [u8]> {
        self.change(block as u64, dirty)
            .map(|block| block.0.as_mut_slice())
    }

    /// Cache block `block`. To make room it evicts clean blocks that
    /// `in_use` does not hold.
    pub(super) fn insert(
        &mut self,
        block: usize,
        source: Source<'_>,
        dirty: Dirty,
        in_use: impl Fn(usize) -> bool,
    ) {
        let bytes = source.len() as u64;
        let fill = |value: &mut Block| {
            value.0.clear();
            match source {
                Source::Bytes(bytes) => value.0.extend_from_slice(bytes),
                Source::Empty(len) => value.0.resize(len, 0),
            }
        };
        self.place(block as u64, bytes, dirty, fill, |key, _| {
            !in_use(key as usize)
        });
    }

    /// Evict clean blocks outside `in_use` until the cache is within its cap.
    pub(super) fn shrink(&mut self, in_use: impl Fn(usize) -> bool) {
        self.evict_to_cap(|key, _| !in_use(key as usize));
    }

    /// The dirty blocks: number, generation and bytes.
    pub(super) fn dirty_blocks(&self) -> impl Iterator<Item = (usize, u64, &[u8])> {
        self.dirty_values()
            .map(|(key, generation, block)| (key as usize, generation, block.0.as_slice()))
    }

    /// The generation and bytes of block `block` while it is dirty.
    pub(super) fn dirty_block(&self, block: usize) -> Option<(u64, &[u8])> {
        self.dirty_value(block as u64)
            .map(|(generation, value)| (generation, value.0.as_slice()))
    }
}

#[cfg(test)]
mod tests;
