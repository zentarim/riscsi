//! Target-local Block Device I/O facade (ADR-0048, ADR-0081).
//!
//! One medium Buffer region per bound Block Device on a Target, and the
//! Target's duplicates of that device's layer descriptors. [`IoBuf`] is a
//! checkout of one of that region's buffers.

use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::Arc;

use uring::{Buffer, BufferRegionId, CheckoutError, IORing, RegionSpec};

use crate::block_device_api::{BlockDevice, duplicate_layer_fds};
use crate::error::Error;
use crate::lba_status::LbaStatusAsk;
use crate::transfer::MediumTransfer;

/// Checkout of one medium-region buffer.
///
/// Dropping a checkout is a bug: release it with [`IoBuf::release`] or move
/// it into a scheduled operation.
pub struct IoBuf {
    buffer: Buffer,
}

impl IoBuf {
    /// Take back a buffer of this region that a Ring event returned.
    #[must_use]
    pub fn from_buffer(buffer: Buffer) -> Self {
        Self { buffer }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.buffer.as_slice()
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buffer.as_mut_slice()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// The medium region this buffer belongs to, which tells the bindings of
    /// one Block Device apart, since each has a region of its own.
    #[must_use]
    pub fn region(&self) -> BufferRegionId {
        self.buffer.region()
    }

    /// The buffer, for an operation that holds it, such as a send of its
    /// bytes. [`IoBuf::from_buffer`] takes it back.
    #[must_use]
    pub fn into_buffer(self) -> Buffer {
        self.buffer
    }

    /// Return the buffer to its region.
    pub fn release(self, ring: &IORing) {
        ring.give_back(self.buffer);
    }
}

/// Whether an IoBuf may go out in a zero-copy send, which keeps it until the
/// initiator has acknowledged its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZeroCopy {
    Allowed,
    /// Every spare IoBuf is out, and [`BufferedIO::add_spares`] can add more.
    NoSpare,
    Refused,
}

/// Per-Block-Device-on-Target I/O facade: the shared device, the Target's
/// layer descriptors, and one medium region.
pub struct BufferedIO {
    device: Arc<dyn BlockDevice>,
    /// Duplicated once at register and shared with every transfer, which keeps
    /// them open until it is dropped (ADR-0081).
    fds: Rc<[OwnedFd]>,
    region: BufferRegionId,
    /// More IoBufs, all of them spare, each region on one huge page unless
    /// an IoBuf is longer. They stay until this is unregistered.
    spare_regions: Vec<BufferRegionId>,
    /// The IoBufs that commands need.
    slots: usize,
    /// The IoBufs past `slots`, in every region. Zero-copy sends hold at most
    /// this many, so they never take one a command needs.
    spares: usize,
    /// The medium region is on huge pages. Without them no IoBuf goes out in
    /// a zero-copy send.
    on_huge_pages: bool,
    /// The kernel has not refused a spare region yet.
    may_grow: bool,
    scratch: Option<BufferRegionId>,
    buffer_block_size: usize,
    count: usize,
    /// The capacity this binding serves: the device's at register, and then
    /// what a rescan sets (ADR-0131). Every range is checked against it.
    capacity_bytes: u64,
}

impl BufferedIO {
    /// Duplicate the layer descriptors of `device` and register its medium
    /// region on `ring`.
    ///
    /// Every buffer is `logical_block_size * buffer_size_blocks` bytes, and
    /// there are at least `slots` of them, registered up front. The memory
    /// that is rounded up to whole huge pages holds more, which are spare.
    pub fn register(
        device: Arc<dyn BlockDevice>,
        ring: &IORing,
        slots: usize,
        buffer_size_blocks: usize,
    ) -> Result<Self, Error> {
        if slots == 0 {
            return Err(Error::InvalidIo("slots must be non-zero".into()));
        }
        if buffer_size_blocks == 0 {
            return Err(Error::InvalidIo(
                "buffer_size_blocks must be non-zero".into(),
            ));
        }
        let block_size = usize::from(device.logical_block_size());
        let fds = duplicate_layer_fds(&*device)?;
        let bytes = block_size
            .checked_mul(buffer_size_blocks)
            .ok_or_else(|| Error::InvalidIo("buffer size overflow".into()))?;
        let spec = RegionSpec::aligned(bytes, slots)
            .map_err(|err| Error::InvalidIo(err.to_string()))?
            .filling_huge_pages();
        let region = ring
            .register_region(spec)
            .map_err(|err| Error::InvalidIo(err.to_string()))?;
        let scratch = if let Some(bytes) = device.scratch_bytes() {
            let spec = RegionSpec::aligned(bytes, slots)
                .map_err(|err| Error::InvalidIo(err.to_string()))?;
            Some(
                ring.register_region(spec)
                    .map_err(|err| Error::InvalidIo(err.to_string()))?,
            )
        } else {
            None
        };
        let capacity_bytes = device.capacity_bytes();
        Ok(Self {
            device,
            fds,
            region,
            spare_regions: Vec::new(),
            slots,
            spares: spec.buffer_count() - slots,
            on_huge_pages: ring.is_on_huge_pages(region).unwrap_or(false),
            may_grow: true,
            scratch,
            buffer_block_size: block_size,
            count: buffer_size_blocks,
            capacity_bytes,
        })
    }

    #[must_use]
    pub fn device(&self) -> &dyn BlockDevice {
        &*self.device
    }

    /// The capacity this binding serves, in bytes.
    #[must_use]
    pub fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    /// Serve `bytes` from now on: every later range is checked against it
    /// (ADR-0131).
    pub fn set_capacity_bytes(&mut self, bytes: u64) {
        self.capacity_bytes = bytes;
    }

    #[must_use]
    pub fn buffer_block_size(&self) -> usize {
        self.buffer_block_size
    }

    #[must_use]
    pub fn buffer_size_blocks(&self) -> usize {
        self.count
    }

    #[must_use]
    pub fn region(&self) -> BufferRegionId {
        self.region
    }

    /// The scratch region, when the backend needs one.
    #[must_use]
    pub fn scratch_region(&self) -> Option<BufferRegionId> {
        self.scratch
    }

    /// Whether the IoBufs of `region` are this binding's.
    #[must_use]
    pub fn has_region(&self, region: BufferRegionId) -> bool {
        region == self.region || self.spare_regions.contains(&region)
    }

    /// Regions added for spare IoBufs alone.
    #[must_use]
    pub fn spare_regions(&self) -> usize {
        self.spare_regions.len()
    }

    /// Whether one more IoBuf may go out in a zero-copy send.
    #[must_use]
    pub fn zero_copy(&self, ring: &IORing) -> ZeroCopy {
        if !self.on_huge_pages {
            return ZeroCopy::Refused;
        }
        let out: usize = std::iter::once(&self.region)
            .chain(&self.spare_regions)
            .map(|region| ring.zero_copy_buffers(*region).unwrap_or(0))
            .sum();
        if out < self.spares {
            ZeroCopy::Allowed
        } else if self.may_grow && self.next_spares().is_some() {
            ZeroCopy::NoSpare
        } else {
            ZeroCopy::Refused
        }
    }

    /// The next region of spare IoBufs, unless there would then be more of
    /// them than tasks. One slot is not for a task but for a second IoBuf.
    fn next_spares(&self) -> Option<RegionSpec> {
        let spec = RegionSpec::one_huge_page(self.buffer_block_size * self.count).ok()?;
        (self.spares + spec.buffer_count() < self.slots).then_some(spec)
    }

    /// Register one more region of spare IoBufs. When the kernel refuses it,
    /// or gives it no huge page, the binding stays with what it has for good.
    pub fn add_spares(&mut self, ring: &IORing) {
        let Some(spec) = self.next_spares() else {
            return;
        };
        let Ok(region) = ring.register_region(spec) else {
            self.may_grow = false;
            return;
        };
        if ring.is_on_huge_pages(region).unwrap_or(false) {
            self.spares += spec.buffer_count();
            self.spare_regions.push(region);
        } else {
            self.may_grow = false;
            // It is idle, so only the kernel can refuse, and then the ring
            // keeps the memory.
            let _ = ring.unregister_region(region);
        }
    }

    /// Check out one buffer. Fails with [`Error::PoolExhausted`] when none are free.
    pub fn checkout(&self, ring: &IORing) -> Result<IoBuf, Error> {
        match ring.checkout(self.region) {
            Ok(buffer) => Ok(IoBuf::from_buffer(buffer)),
            Err(CheckoutError::Exhausted) => self.checkout_spare(ring),
            Err(CheckoutError::UnknownRegion) => {
                Err(Error::InvalidIo("medium region is gone".into()))
            }
        }
    }

    #[cold]
    fn checkout_spare(&self, ring: &IORing) -> Result<IoBuf, Error> {
        self.spare_regions
            .iter()
            .find_map(|region| ring.checkout(*region).ok())
            .map(IoBuf::from_buffer)
            .ok_or(Error::PoolExhausted)
    }

    /// Retire the medium region, its spares and the scratch region. No medium transfer
    /// may still be in flight, but an IoBuf may still be out: its region
    /// then stays, an Orphaned medium region, until it comes back (ADR-0087).
    ///
    /// The Target's layer descriptors close when this returns, or when the
    /// last transfer that still shares them is dropped (ADR-0081).
    pub fn unregister(self, ring: &IORing) -> Result<(), Error> {
        if let Some(scratch) = self.scratch {
            ring.retire_region(scratch)
                .map_err(|err| Error::InvalidIo(err.to_string()))?;
        }
        let mut result = Ok(());
        for region in std::iter::once(self.region).chain(self.spare_regions) {
            if let Err(error) = ring.retire_region(region) {
                result = Err(Error::InvalidIo(error.to_string()));
            }
        }
        result
    }

    /// Read `len` bytes at `lba` into `buf`, a checkout the caller holds. The
    /// buffer returns on the Ring event, or now on an error. `len` must be a
    /// non-zero multiple of the logical block size, no longer than `buf`.
    pub fn schedule_read(
        &self,
        ring: &IORing,
        lba: u64,
        len: usize,
        buf: IoBuf,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        let (offset, buffer) = self.buffer_range(ring, lba, len, buf)?;
        let (buffer, scratch) = self.pair_scratch(ring, buffer)?;
        self.device
            .begin_read(ring, &self.fds, offset, buffer, len, scratch)
    }

    /// Write the first `len` bytes of `buf`, a checkout the caller filled, at
    /// `lba`. The buffer returns on the Ring event, or now on an error. `len`
    /// is bound as for [`Self::schedule_read`].
    pub fn schedule_write(
        &self,
        ring: &IORing,
        lba: u64,
        len: usize,
        buf: IoBuf,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        let (offset, buffer) = self.buffer_range(ring, lba, len, buf)?;
        let (buffer, scratch) = self.pair_scratch(ring, buffer)?;
        self.device
            .begin_write(ring, &self.fds, offset, buffer, len, scratch)
    }

    pub fn schedule_flush(&self, ring: &IORing) -> Result<Box<dyn MediumTransfer>, Error> {
        let scratch = self.scratch_only(ring)?;
        self.device.begin_flush(ring, &self.fds, scratch)
    }

    /// Deallocate `block_count` logical blocks at `lba`. `block_count` must
    /// not be zero.
    pub fn schedule_unmap(
        &self,
        ring: &IORing,
        lba: u64,
        block_count: u64,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        let len = block_count
            .checked_mul(self.buffer_block_size as u64)
            .ok_or_else(|| Error::OutOfRange(format!("{block_count} blocks overflow")))?;
        let offset = self.byte_range(lba, len)?;
        let scratch = self.scratch_only(ring)?;
        self.device
            .begin_unmap(ring, &self.fds, offset, len, scratch)
    }

    /// Look at the map from `lba` to the capacity, writing the extents of
    /// the states `ask` names into `buf`, a checkout the caller holds
    /// (ADR-0114). Read them with [`crate::read_lba_status`] once the
    /// transfer has finished. `lba` must be below the capacity.
    pub fn schedule_lba_status(
        &self,
        ring: &IORing,
        lba: u64,
        ask: LbaStatusAsk,
        buf: IoBuf,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        let (offset, buffer) = self.buffer_range(ring, lba, self.buffer_block_size, buf)?;
        let (buffer, scratch) = self.pair_scratch(ring, buffer)?;
        self.device.begin_lba_status(
            ring,
            &self.fds,
            offset,
            self.capacity_bytes,
            ask,
            buffer,
            scratch,
        )
    }

    /// [`Self::byte_range`] of a transfer into or out of `buf`, which returns
    /// to its region when the range is refused.
    fn buffer_range(
        &self,
        ring: &IORing,
        lba: u64,
        len: usize,
        buf: IoBuf,
    ) -> Result<(u64, Buffer), Error> {
        debug_assert!(
            self.has_region(buf.region()),
            "the IoBuf is of another binding"
        );
        let checked = if len > buf.len() {
            Err(Error::TooLong {
                len,
                buffer: buf.len(),
            })
        } else {
            self.byte_range(lba, len as u64)
        };
        match checked {
            Ok(offset) => Ok((offset, buf.into_buffer())),
            Err(err) => {
                buf.release(ring);
                Err(err)
            }
        }
    }

    /// Byte offset of `len` bytes at `lba`: a non-empty run of whole logical
    /// blocks inside the device. This is the only check of a range, and every
    /// backend takes the offset as checked.
    fn byte_range(&self, lba: u64, len: u64) -> Result<u64, Error> {
        let block_size = self.buffer_block_size as u64;
        if len == 0 {
            return Err(Error::InvalidIo("empty transfer".into()));
        }
        if !len.is_multiple_of(block_size) {
            return Err(Error::InvalidIo(format!(
                "length {len} is not a multiple of logical_block_size {block_size}"
            )));
        }
        let end = lba
            .checked_mul(block_size)
            .and_then(|offset| Some((offset, offset.checked_add(len)?)));
        match end {
            Some((offset, end)) if end <= self.capacity_bytes => Ok(offset),
            _ => Err(Error::OutOfRange(format!(
                "{len} bytes at LBA {lba} exceed capacity {}",
                self.capacity_bytes
            ))),
        }
    }

    fn pair_scratch(
        &self,
        ring: &IORing,
        guest: Buffer,
    ) -> Result<(Buffer, Option<Buffer>), Error> {
        let Some(region) = self.scratch else {
            return Ok((guest, None));
        };
        match ring.checkout(region) {
            Ok(scratch) => Ok((guest, Some(scratch))),
            Err(CheckoutError::Exhausted) => {
                ring.give_back(guest);
                Err(Error::PoolExhausted)
            }
            Err(CheckoutError::UnknownRegion) => {
                ring.give_back(guest);
                Err(scratch_region_gone())
            }
        }
    }

    fn scratch_only(&self, ring: &IORing) -> Result<Option<Buffer>, Error> {
        let Some(region) = self.scratch else {
            return Ok(None);
        };
        match ring.checkout(region) {
            Ok(scratch) => Ok(Some(scratch)),
            Err(CheckoutError::Exhausted) => Err(Error::PoolExhausted),
            Err(CheckoutError::UnknownRegion) => Err(scratch_region_gone()),
        }
    }
}

fn scratch_region_gone() -> Error {
    Error::InvalidIo("scratch region is gone".into())
}

#[cfg(test)]
mod tests;
