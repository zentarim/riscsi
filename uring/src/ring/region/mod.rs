//! One Buffer region: a contiguous aligned allocation holding equal-sized
//! buffers, registered with the ring as a single fixed-buffer slot (ADR-0050).

use std::fmt;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;

use super::buffer::{Buffer, BufferRegionId};

/// Kernel limit on one registered buffer (`io_buffer_validate`, 1 GiB).
pub(crate) const MAX_REGION_BYTES: usize = 1 << 30;

/// The size and alignment of a huge page. A region at least this long asks for
/// them, so that a transfer names few physical ranges to a device.
const HUGE_PAGE_BYTES: usize = 2 << 20;

/// `PAGEMAP_SCAN`, `_IOWR('f', 16, struct pm_scan_arg)`.
const PAGEMAP_SCAN: libc::Ioctl = 0xc060_6610_u32 as libc::Ioctl;

/// `PAGE_IS_HUGE`: a huge page mapped as one.
const PAGE_IS_HUGE: u64 = 1 << 6;

/// `struct page_region`.
#[repr(C)]
#[derive(Default)]
struct PageRegion {
    start: u64,
    end: u64,
    categories: u64,
}

/// `struct pm_scan_arg`.
#[repr(C)]
#[derive(Default)]
struct PageScan {
    size: u64,
    flags: u64,
    start: u64,
    end: u64,
    walk_end: u64,
    vec: u64,
    vec_len: u64,
    max_pages: u64,
    category_inverted: u64,
    category_mask: u64,
    category_anyof_mask: u64,
    return_mask: u64,
}

/// Parameters for registering a Buffer region; only valid specs exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionSpec {
    buffer_size: usize,
    buffer_count: usize,
    alignment: usize,
}

impl RegionSpec {
    /// `buffer_count` buffers of `buffer_size` bytes, each starting on an
    /// `alignment`-byte boundary.
    ///
    /// Rejects zero sizes or counts, a non-power-of-two alignment, a size
    /// that is not a multiple of the alignment, more buffers than a `u32`
    /// indexes, and a total above [`MAX_REGION_BYTES`].
    pub fn new(
        buffer_size: usize,
        buffer_count: usize,
        alignment: usize,
    ) -> Result<Self, SpecError> {
        if buffer_size == 0 {
            return Err(SpecError::ZeroBufferSize);
        }
        if buffer_count == 0 {
            return Err(SpecError::ZeroBufferCount);
        }
        if u32::try_from(buffer_count).is_err() {
            return Err(SpecError::TooManyBuffers);
        }
        if !alignment.is_power_of_two() {
            return Err(SpecError::AlignmentNotPowerOfTwo);
        }
        if !buffer_size.is_multiple_of(alignment) {
            return Err(SpecError::SizeNotMultipleOfAlignment);
        }
        match buffer_size.checked_mul(buffer_count) {
            Some(total) if total <= MAX_REGION_BYTES => Ok(Self {
                buffer_size,
                buffer_count,
                alignment,
            }),
            _ => Err(SpecError::TooLarge),
        }
    }

    /// `buffer_count` buffers of `buffer_size` bytes, each starting on the
    /// greatest power of two that divides `buffer_size`.
    ///
    /// That power of two is `buffer_size`'s lowest set bit. The same checks
    /// as [`RegionSpec::new`] apply.
    pub fn aligned(buffer_size: usize, buffer_count: usize) -> Result<Self, SpecError> {
        // Lowest set bit: the greatest power of two that divides `buffer_size`.
        Self::new(buffer_size, buffer_count, buffer_size.isolate_lowest_one())
    }

    /// As many more buffers as fit in the memory the region takes anyway,
    /// when that is rounded up to whole huge pages.
    #[must_use]
    pub fn filling_huge_pages(self) -> Self {
        if self.total_bytes() < HUGE_PAGE_BYTES {
            return self;
        }
        let taken = self.total_bytes().next_multiple_of(HUGE_PAGE_BYTES);
        Self::new(self.buffer_size, taken / self.buffer_size, self.alignment).unwrap_or(self)
    }

    /// As many buffers as fit in one huge page, or one buffer that is longer.
    pub fn one_huge_page(buffer_size: usize) -> Result<Self, SpecError> {
        let count = HUGE_PAGE_BYTES.checked_div(buffer_size).unwrap_or(0);
        Self::aligned(buffer_size, count.max(1))
    }

    /// Size of every buffer in bytes.
    #[must_use]
    pub fn buffer_size(&self) -> usize {
        self.buffer_size
    }

    /// Number of buffers in the region.
    #[must_use]
    pub fn buffer_count(&self) -> usize {
        self.buffer_count
    }

    /// Alignment of every buffer start in bytes.
    #[must_use]
    pub fn alignment(&self) -> usize {
        self.alignment
    }

    /// Total bytes of the region.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.buffer_size * self.buffer_count
    }
}

/// Why a [`RegionSpec`] was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecError {
    ZeroBufferSize,
    ZeroBufferCount,
    /// More buffers than a region index (`u32`) can address.
    TooManyBuffers,
    AlignmentNotPowerOfTwo,
    SizeNotMultipleOfAlignment,
    /// Total bytes exceed [`MAX_REGION_BYTES`] (or overflow).
    TooLarge,
}

impl fmt::Display for SpecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroBufferSize => write!(formatter, "buffer size must be non-zero"),
            Self::ZeroBufferCount => write!(formatter, "buffer count must be non-zero"),
            Self::TooManyBuffers => write!(formatter, "buffer count exceeds u32::MAX"),
            Self::AlignmentNotPowerOfTwo => write!(formatter, "alignment must be a power of two"),
            Self::SizeNotMultipleOfAlignment => {
                write!(formatter, "buffer size must be a multiple of the alignment")
            }
            Self::TooLarge => write!(
                formatter,
                "region exceeds the kernel limit of {MAX_REGION_BYTES} bytes"
            ),
        }
    }
}

impl std::error::Error for SpecError {}

/// A buffer handle did not match its region's bookkeeping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BufferError {
    /// The handle names a region this ring does not hold (or no longer holds).
    UnknownRegion,
    /// The handle's address or size does not belong to that region.
    Foreign,
}

impl fmt::Display for BufferError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownRegion => write!(formatter, "buffer names an unknown region"),
            Self::Foreign => write!(formatter, "buffer does not belong to its region"),
        }
    }
}

impl std::error::Error for BufferError {}

/// Owned region memory plus its free list.
pub(crate) struct Region {
    id: BufferRegionId,
    /// The buffers start at its base.
    mapping: Mapping,
    /// A `u32`, as a [`Buffer`] keeps it, so that a checkout needs no check.
    buffer_size: u32,
    buffer_count: usize,
    free: Vec<u32>,
    /// The buffers in a zero-copy send, by index, from when the send is made
    /// until the kernel no longer reads them.
    zero_copy: Vec<u32>,
}

impl Region {
    /// Allocate zeroed memory for `spec`; `None` when the kernel refuses.
    pub(crate) fn allocate(spec: RegionSpec, id: BufferRegionId) -> Option<Self> {
        let mapping = Mapping::new(spec.total_bytes(), spec.alignment())?;
        let count = spec.buffer_count() as u32;
        Some(Self {
            id,
            mapping,
            buffer_size: u32::try_from(spec.buffer_size())
                .expect("a valid spec's buffer is at most MAX_REGION_BYTES"),
            buffer_count: spec.buffer_count(),
            free: (0..count).rev().collect(),
            zero_copy: Vec::new(),
        })
    }

    pub(crate) fn id(&self) -> BufferRegionId {
        self.id
    }

    pub(crate) fn base(&self) -> NonNull<u8> {
        self.mapping.base
    }

    /// Total bytes of the region.
    pub(crate) fn len(&self) -> usize {
        self.buffer_size() * self.buffer_count
    }

    pub(crate) fn buffer_size(&self) -> usize {
        self.buffer_size as usize
    }

    pub(crate) fn free_count(&self) -> usize {
        self.free.len()
    }

    /// True when every buffer is free (nothing checked out or in flight).
    pub(crate) fn is_idle(&self) -> bool {
        self.free.len() == self.buffer_count
    }

    /// Note that `buffer` goes out in a zero-copy send, until it comes back.
    pub(crate) fn note_zero_copy(&mut self, buffer: &Buffer) {
        self.zero_copy.push(buffer.index());
    }

    /// How many buffers are out in a zero-copy send.
    pub(crate) fn zero_copy_count(&self) -> usize {
        self.zero_copy.len()
    }

    /// Whether every page of the region is a huge one. It says no when the
    /// kernel does not tell. The memory must be registered, which is what
    /// gives it its pages.
    pub(crate) fn is_on_huge_pages(&self) -> bool {
        self.mapping.is_on_huge_pages()
    }

    /// Check out any free buffer.
    pub(crate) fn checkout(&mut self) -> Option<Buffer> {
        let index = self.free.pop()?;
        // Safety: index < count, so the offset stays inside the allocation.
        let ptr = unsafe { self.mapping.base.add(index as usize * self.buffer_size()) };
        Some(Buffer::new(self.id, index, ptr, self.buffer_size))
    }

    fn verify(&self, buffer: &Buffer) -> Result<(), BufferError> {
        if buffer.region() != self.id {
            return Err(BufferError::UnknownRegion);
        }
        let index = buffer.index() as usize;
        if index >= self.buffer_count || buffer.len_u32() != self.buffer_size {
            return Err(BufferError::Foreign);
        }
        let expected = self
            .mapping
            .base
            .as_ptr()
            .wrapping_add(index * self.buffer_size());
        if buffer.ptr().as_ptr() != expected {
            return Err(BufferError::Foreign);
        }
        Ok(())
    }

    /// Return a checked-out buffer to the free list.
    ///
    /// On error the handle comes back untouched.
    pub(crate) fn give_back(&mut self, buffer: Buffer) -> Result<(), (BufferError, Buffer)> {
        if let Err(err) = self.verify(&buffer) {
            return Err((err, buffer));
        }
        if !self.zero_copy.is_empty() {
            self.zero_copy.retain(|index| *index != buffer.index());
        }
        self.free.push(buffer.index());
        std::mem::forget(buffer);
        Ok(())
    }

    /// Forget the allocation so the memory is never freed (kernel may still hold it).
    pub(crate) fn leak(self) {
        std::mem::forget(self);
    }
}

impl fmt::Debug for Region {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Region")
            .field("id", &self.id)
            .field("buffer_size", &self.buffer_size)
            .field("buffer_count", &self.buffer_count)
            .field("free", &self.free.len())
            .finish_non_exhaustive()
    }
}

/// Anonymous zeroed memory whose start is aligned.
struct Mapping {
    /// The first byte with the alignment asked for.
    base: NonNull<u8>,
    start: NonNull<u8>,
    len: usize,
    /// The bytes from `base` that were asked for as huge pages.
    huge: usize,
}

impl Mapping {
    /// `None` when the kernel refuses the memory. Whether it gives huge pages
    /// is up to the host, and ordinary ones serve as well.
    fn new(total: usize, alignment: usize) -> Option<Self> {
        let huge = total >= HUGE_PAGE_BYTES;
        let page = page_size();
        let unit = if huge { HUGE_PAGE_BYTES } else { page };
        let align = alignment.max(unit);
        // The last huge page is whole too: the kernel joins the pages of a
        // registered buffer into ranges only when all are of one size.
        let used = total.next_multiple_of(unit);
        let len = used + (align - page);
        // SAFETY: a new anonymous mapping at an address the kernel picks
        // touches no memory of this process.
        let start = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if start == libc::MAP_FAILED {
            return None;
        }
        let start = NonNull::new(start.cast::<u8>())?;
        // SAFETY: the start is a multiple of the page size, so the step to the
        // next multiple of `align` is at most `align - page`, and `used` bytes
        // follow it inside the mapping.
        let base = unsafe { start.add(start.align_offset(align)) };
        if huge {
            // SAFETY: the range lies inside the mapping made above. The advice
            // changes no contents, and a refusal leaves ordinary pages.
            unsafe { libc::madvise(base.as_ptr().cast(), used, libc::MADV_HUGEPAGE) };
        }
        Some(Self {
            base,
            start,
            len,
            huge: if huge { used } else { 0 },
        })
    }

    fn is_on_huge_pages(&self) -> bool {
        if self.huge == 0 {
            return false;
        }
        let Ok(pagemap) = File::open("/proc/self/pagemap") else {
            return false;
        };
        let start = self.base.as_ptr() as u64;
        let end = start + self.huge as u64;
        let mut found = PageRegion::default();
        let mut scan = PageScan {
            size: size_of::<PageScan>() as u64,
            start,
            end,
            vec: (&raw mut found) as u64,
            vec_len: 1,
            category_mask: PAGE_IS_HUGE,
            return_mask: PAGE_IS_HUGE,
            ..PageScan::default()
        };
        // SAFETY: `scan` is the argument this request takes, and it names one
        // `PageRegion` that outlives the call. The scan changes no page.
        let result = unsafe { libc::ioctl(pagemap.as_raw_fd(), PAGEMAP_SCAN, &raw mut scan) };
        // Neighbouring huge pages are reported as one range.
        result == 1 && found.start == start && found.end == end
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `start` and `len` are those of the mapping `new` made, which
        // is unmapped once. Its owner hands out no buffer any more.
        unsafe { libc::munmap(self.start.as_ptr().cast(), self.len) };
    }
}

fn page_size() -> usize {
    // Safety: sysconf has no preconditions.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).unwrap_or(4096)
}

#[cfg(test)]
mod tests;
