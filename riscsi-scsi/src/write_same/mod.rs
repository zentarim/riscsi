//! WRITE SAME limits and the walk over its range (ADR-0073).

/// Bytes one WRITE SAME may cover, written or unmapped.
const MAX_WRITE_SAME_BYTES: u32 = 1 << 30;

/// MAXIMUM WRITE SAME LENGTH for a logical block of `block_size` bytes.
#[must_use]
pub const fn max_write_same_blocks(block_size: u32) -> u32 {
    match MAX_WRITE_SAME_BYTES.checked_div(block_size) {
        Some(blocks) => blocks,
        None => 0,
    }
}

/// One medium operation of a WRITE SAME.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameStep {
    Write { lba: u64, blocks: u64 },
    Unmap { lba: u64, blocks: u64 },
}

/// Where a WRITE SAME has got to in its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SameCursor {
    next: u64,
    end: u64,
    unmap_start: u64,
    unmap_end: u64,
}

impl SameCursor {
    /// Write every block of the range.
    #[must_use]
    pub const fn writes(lba: u64, blocks: u64) -> Self {
        let end = lba + blocks;
        Self {
            next: lba,
            end,
            unmap_start: end,
            unmap_end: end,
        }
    }

    /// Deallocate the whole `granularity` units of the range and write the
    /// rest. An unmap leaves part of a unit alone, and every block of the
    /// range must read as written. A range that ends at the capacity may
    /// deallocate a partial last unit.
    #[must_use]
    pub fn deallocating(lba: u64, blocks: u64, granularity: u64, capacity_blocks: u64) -> Self {
        let granularity = granularity.max(1);
        let end = lba + blocks;
        let unmap_start = lba.div_ceil(granularity) * granularity;
        let unmap_end = if end == capacity_blocks {
            end
        } else {
            end / granularity * granularity
        };
        if unmap_start >= unmap_end {
            return Self::writes(lba, blocks);
        }
        Self {
            next: lba,
            end,
            unmap_start,
            unmap_end,
        }
    }

    /// How far a range that starts at LBA 0 has got, as a numerator over 65536.
    #[must_use]
    pub const fn progress(&self) -> u16 {
        if self.end == 0 {
            return 0;
        }
        (self.next as u128 * u16::MAX as u128 / self.end as u128) as u16
    }

    /// The step to run now, with writes of at most `slot_blocks`.
    pub fn next_step(&mut self, slot_blocks: u64) -> Option<SameStep> {
        if self.next >= self.end {
            return None;
        }
        if self.next == self.unmap_start && self.unmap_start < self.unmap_end {
            self.next = self.unmap_end;
            return Some(SameStep::Unmap {
                lba: self.unmap_start,
                blocks: self.unmap_end - self.unmap_start,
            });
        }
        let stop = if self.next < self.unmap_start {
            self.unmap_start
        } else {
            self.end
        };
        let lba = self.next;
        let blocks = (stop - lba).min(slot_blocks.max(1));
        self.next = lba + blocks;
        Some(SameStep::Write { lba, blocks })
    }
}

#[cfg(test)]
mod tests;
