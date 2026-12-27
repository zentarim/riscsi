//! Checked-out buffer handle of a Buffer region.
//!
//! A [`Buffer`] moves region → caller → ring (in flight) → caller → region.
//! It is move-only, `!Send`, and panics if dropped before it is back in its
//! region: the caller must hand it back with [`crate::IORing::give_back`].
//! Only teardown, and a give-back its ring refuses, forget one, and a region
//! with a forgotten buffer is never freed.

use std::fmt;
use std::ptr::NonNull;

/// Identity of a registered Buffer region on one [`crate::IORing`].
///
/// The generation distinguishes a region from a later one reusing its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferRegionId {
    /// Fixed-buffer slot this region occupies in the ring's registered table.
    pub(crate) slot: u32,
    pub(crate) generation: u32,
}

impl BufferRegionId {
    pub(crate) fn new(slot: u32, generation: u32) -> Self {
        Self { slot, generation }
    }
}

/// One buffer checked out from a Buffer region.
///
/// Dropping a `Buffer` is a bug: hand it back with
/// [`crate::IORing::give_back`] or move it into a scheduled transfer.
pub struct Buffer {
    region: BufferRegionId,
    index: u32,
    /// A `u32`, so that a `Buffer` is 24 bytes: a region holds at most 1 GiB
    /// (`MAX_REGION_BYTES`), and every operation's future carries buffers.
    len: u32,
    ptr: NonNull<u8>,
}

impl Buffer {
    pub(crate) fn new(region: BufferRegionId, index: u32, ptr: NonNull<u8>, len: u32) -> Self {
        Self {
            region,
            index,
            len,
            ptr,
        }
    }

    /// [`Self::len`] as the ring keeps it.
    pub(crate) fn len_u32(&self) -> u32 {
        self.len
    }

    pub(crate) fn ptr(&self) -> NonNull<u8> {
        self.ptr
    }

    /// Region this buffer belongs to.
    #[must_use]
    pub fn region(&self) -> BufferRegionId {
        self.region
    }

    /// Index of this buffer within its region.
    #[must_use]
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Size of one buffer in this region.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len as usize
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        // Safety: this memory stays live while the handle exists, because
        // `unregister_region` refuses a region with a buffer out,
        // `retire_region` keeps it until its last buffer comes back, and ring
        // drop leaks such a region instead of freeing it. The handle is the
        // exclusive view of that slice.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len as usize) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // Safety: as above; `&mut self` gives exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len as usize) }
    }
}

impl fmt::Debug for Buffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Buffer")
            .field("region", &self.region)
            .field("index", &self.index)
            .field("len", &self.len)
            .finish()
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        panic!(
            "dropped IORing Buffer {:?} while checked out; give it back to its region",
            self
        );
    }
}

/// The buffers an owner hands back together, first one first. Up to two
/// are kept inline, so a list of one or two allocates nothing; only a third
/// moves them to the heap.
#[derive(Debug, Default)]
pub struct Buffers {
    /// Filled in order: the second only once the first is set.
    head: [Option<Buffer>; 2],
    /// The third and later, once both of `head` are set.
    tail: Vec<Buffer>,
}

impl Buffers {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            head: [None, None],
            tail: Vec::new(),
        }
    }

    pub fn push(&mut self, buffer: Buffer) {
        if self.head[0].is_none() {
            self.head[0] = Some(buffer);
        } else if self.head[1].is_none() {
            self.head[1] = Some(buffer);
        } else {
            self.tail.push(buffer);
        }
    }

    /// The inline buffers, first one first, and the spilled ones.
    pub(crate) fn into_parts(self) -> ([Option<Buffer>; 2], Vec<Buffer>) {
        (self.head, self.tail)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.head[0].is_none()
    }
}

impl From<Option<Buffer>> for Buffers {
    fn from(buffer: Option<Buffer>) -> Self {
        Self {
            head: [buffer, None],
            tail: Vec::new(),
        }
    }
}

impl From<Vec<Buffer>> for Buffers {
    fn from(buffers: Vec<Buffer>) -> Self {
        buffers.into_iter().collect()
    }
}

impl Extend<Buffer> for Buffers {
    fn extend<I: IntoIterator<Item = Buffer>>(&mut self, buffers: I) {
        for buffer in buffers {
            self.push(buffer);
        }
    }
}

impl FromIterator<Buffer> for Buffers {
    fn from_iter<I: IntoIterator<Item = Buffer>>(buffers: I) -> Self {
        let mut all = Self::new();
        all.extend(buffers);
        all
    }
}

impl IntoIterator for Buffers {
    type Item = Buffer;
    type IntoIter = std::iter::Chain<
        std::iter::Flatten<std::array::IntoIter<Option<Buffer>, 2>>,
        std::vec::IntoIter<Buffer>,
    >;

    fn into_iter(self) -> Self::IntoIter {
        self.head.into_iter().flatten().chain(self.tail)
    }
}

#[cfg(test)]
mod tests;
