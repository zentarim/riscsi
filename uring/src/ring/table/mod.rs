//! Bookkeeping for every Buffer region on one ring: slot assignment,
//! checkouts, and returns.

use super::buffer::{Buffer, BufferRegionId};
use super::region::{BufferError, Region, RegionSpec};

/// Kernel maximum registered buffers per io_uring instance (`IORING_MAX_REG_BUFFERS`).
pub const IORING_MAX_REG_BUFFERS: usize = 1 << 14;

/// Why a region could not be registered or unregistered.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TableError {
    /// Every fixed-buffer slot is taken (maximum region count reached).
    Full,
    /// The allocator refused the region's memory.
    OutOfMemory,
    UnknownRegion,
    /// A buffer of the region is checked out or in flight.
    Busy,
}

/// Fixed-size table of regions indexed by registered slot.
pub(crate) struct RegionTable {
    slots: Vec<Option<Region>>,
    free_slots: Vec<u32>,
    next_generation: u32,
    /// Regions retired while a buffer of theirs was out. They hold no slot,
    /// and each goes when its last buffer comes back.
    retired: Vec<Region>,
}

impl RegionTable {
    pub(crate) fn new(max_regions: u32) -> Self {
        Self {
            slots: (0..max_regions).map(|_| None).collect(),
            free_slots: (0..max_regions).rev().collect(),
            next_generation: 1,
            retired: Vec::new(),
        }
    }

    /// Regions in a slot, retired ones not counted.
    pub(crate) fn len(&self) -> usize {
        self.slots.len() - self.free_slots.len()
    }

    /// Retired regions that still wait for a buffer.
    pub(crate) fn retired_len(&self) -> usize {
        self.retired.len()
    }

    /// Allocate memory for `spec` in a free slot; nothing is registered yet.
    pub(crate) fn register(&mut self, spec: RegionSpec) -> Result<&Region, TableError> {
        let slot = self.free_slots.pop().ok_or(TableError::Full)?;
        let id = BufferRegionId::new(slot, self.next_generation);
        let Some(region) = Region::allocate(spec, id) else {
            self.free_slots.push(slot);
            return Err(TableError::OutOfMemory);
        };
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        let entry = &mut self.slots[slot as usize];
        *entry = Some(region);
        Ok(entry.as_ref().expect("just stored"))
    }

    pub(crate) fn get(&self, id: BufferRegionId) -> Result<&Region, TableError> {
        self.slots
            .get(id.slot as usize)
            .and_then(Option::as_ref)
            .filter(|region| region.id() == id)
            .ok_or(TableError::UnknownRegion)
    }

    fn get_mut(&mut self, id: BufferRegionId) -> Result<&mut Region, TableError> {
        self.slots
            .get_mut(id.slot as usize)
            .and_then(Option::as_mut)
            .filter(|region| region.id() == id)
            .ok_or(TableError::UnknownRegion)
    }

    /// Remove an idle region and hand its memory to the caller (to free
    /// after the kernel slot is cleared).
    pub(crate) fn unregister(&mut self, id: BufferRegionId) -> Result<Region, TableError> {
        if !self.get(id)?.is_idle() {
            return Err(TableError::Busy);
        }
        let region = self.slots[id.slot as usize].take().expect("checked by get");
        self.free_slots.push(id.slot);
        Ok(region)
    }

    /// Take a region out of its slot, which frees the slot, whether or not a
    /// buffer of it is out. An idle region's memory goes now. A busy one
    /// keeps its memory until its last buffer comes back.
    pub(crate) fn retire(&mut self, id: BufferRegionId) -> Result<(), TableError> {
        self.get(id)?;
        let region = self.slots[id.slot as usize].take().expect("checked by get");
        self.free_slots.push(id.slot);
        if !region.is_idle() {
            self.retired.push(region);
        }
        Ok(())
    }

    /// Take back a region whose kernel registration failed, freeing its slot.
    pub(crate) fn abandon(&mut self, id: BufferRegionId) -> Option<Region> {
        let region = self.slots.get_mut(id.slot as usize)?.take()?;
        self.free_slots.push(id.slot);
        Some(region)
    }

    /// Note that `buffer` goes out in a zero-copy send. A retired region
    /// keeps no count, because nothing more is checked out of it.
    pub(crate) fn note_zero_copy(&mut self, buffer: &Buffer) {
        if let Ok(region) = self.get_mut(buffer.region()) {
            region.note_zero_copy(buffer);
        }
    }

    /// Any free buffer of `id`, or `None` when the region is exhausted.
    pub(crate) fn checkout(&mut self, id: BufferRegionId) -> Result<Option<Buffer>, TableError> {
        Ok(self.get_mut(id)?.checkout())
    }

    /// Return a checked-out buffer; on error the handle is given back untouched.
    pub(crate) fn give_back(&mut self, buffer: Buffer) -> Result<(), (BufferError, Buffer)> {
        match self.get_mut(buffer.region()) {
            Ok(region) => region.give_back(buffer),
            Err(_) => self.give_back_retired(buffer),
        }
    }

    /// Return a buffer of a retired region, and free that region's memory
    /// once it is the last.
    #[cold]
    fn give_back_retired(&mut self, buffer: Buffer) -> Result<(), (BufferError, Buffer)> {
        let found = self
            .retired
            .iter()
            .position(|region| region.id() == buffer.region());
        let Some(position) = found else {
            return Err((BufferError::UnknownRegion, buffer));
        };
        self.retired[position].give_back(buffer)?;
        if self.retired[position].is_idle() {
            drop(self.retired.swap_remove(position));
        }
        Ok(())
    }

    /// Forget every region's memory (kernel may still reference it).
    pub(crate) fn leak_all(&mut self) {
        for slot in &mut self.slots {
            if let Some(region) = slot.take() {
                region.leak();
            }
        }
        self.leak_retired();
        self.free_slots = (0..self.slots.len() as u32).rev().collect();
    }

    /// Forget the memory of every region with a buffer out, because a caller
    /// may still hold a [`Buffer`] that points into it. Idle regions stay.
    pub(crate) fn leak_busy(&mut self) {
        for (slot, entry) in self.slots.iter_mut().enumerate() {
            if entry.as_ref().is_some_and(|region| !region.is_idle()) {
                entry.take().expect("checked above").leak();
                self.free_slots.push(slot as u32);
            }
        }
        self.leak_retired();
    }

    /// Forget the memory of every retired region, each of which has a
    /// buffer out.
    fn leak_retired(&mut self) {
        while let Some(region) = self.retired.pop() {
            region.leak();
        }
    }
}

#[cfg(test)]
mod tests;
