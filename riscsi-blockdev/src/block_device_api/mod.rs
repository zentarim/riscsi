//! Block Device trait (ADR-0057).
//!
//! `begin_read`, `begin_write`, `begin_flush`, `begin_unmap` and
//! `begin_lba_status` check a request and return its task-owned transfer, which has scheduled nothing.
//! The owner polls it first with no completion. Each poll schedules at most
//! one Ring operation, and the owner passes each completion back until the
//! transfer finishes.

use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use uring::{Buffer, IORing};

use crate::error::Error;
use crate::identity::BlockDeviceName;
use crate::lba_status::{AnsweredScan, ExtentLog, LbaState, LbaStatusAsk};
use crate::lost::LostFlag;
use crate::qcow2::MetadataCacheSizes;
use crate::transfer::MediumTransfer;
use crate::writeback::Writeback;

/// SCSI logical block size in bytes. It is never zero, so a Block Device and
/// its `BufferedIO` take it without checking it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogicalBlockSize(NonZeroU32);

impl LogicalBlockSize {
    /// The size of a data Block Device that names none.
    pub const DEFAULT: Self = Self(NonZeroU32::new(512).expect("512 is not zero"));

    /// Refuse a zero size.
    pub fn new(bytes: u32) -> Result<Self, Error> {
        NonZeroU32::new(bytes)
            .map(Self)
            .ok_or_else(|| Error::InvalidIo("logical_block_size must be non-zero".into()))
    }

    #[must_use]
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl From<LogicalBlockSize> for u64 {
    fn from(size: LogicalBlockSize) -> Self {
        u64::from(size.get())
    }
}

impl From<LogicalBlockSize> for usize {
    fn from(size: LogicalBlockSize) -> Self {
        size.get() as usize
    }
}

/// MEDIUM ROTATION RATE of the Block Device Characteristics VPD page
/// (SBC-4 6.6.2, ADR-0133).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RotationRate(u16);

impl RotationRate {
    /// The rate is not reported.
    pub const NOT_REPORTED: Self = Self(0);
    /// A medium that does not rotate, such as flash.
    pub const NON_ROTATING: Self = Self(1);

    /// Refuse a reserved code: 0002h to 0400h and FFFFh.
    pub fn new(code: u16) -> Result<Self, Error> {
        match code {
            0 | 1 | 0x0401..=0xFFFE => Ok(Self(code)),
            _ => Err(Error::InvalidOption(format!(
                "rotation_rate {code} is reserved; use 0 (not reported), 1 (non-rotating) \
                 or 1025 to 65534 rpm"
            ))),
        }
    }

    #[must_use]
    pub fn get(self) -> u16 {
        self.0
    }
}

/// The largest LOGICAL BLOCKS PER PHYSICAL BLOCK EXPONENT, a 4-bit field of
/// READ CAPACITY (16) (SBC-4 5.20.2).
const MAX_PHYSICAL_BLOCK_EXPONENT: u32 = 15;

/// `k` when `physical` bytes are `logical` times 2^k, with `k` no more than
/// [`MAX_PHYSICAL_BLOCK_EXPONENT`].
fn exact_physical_block_exponent(logical: LogicalBlockSize, physical: u64) -> Option<u8> {
    let logical = u64::from(logical);
    if physical == 0 || !physical.is_multiple_of(logical) {
        return None;
    }
    let ratio = physical / logical;
    let exponent = ratio.trailing_zeros();
    (ratio.is_power_of_two() && exponent <= MAX_PHYSICAL_BLOCK_EXPONENT).then_some(exponent as u8)
}

/// The exponent of the `physical_block_size` an operator named, or why it is
/// refused (ADR-0132).
pub(crate) fn named_physical_block_exponent(
    logical: LogicalBlockSize,
    physical: u64,
) -> Result<u8, Error> {
    exact_physical_block_exponent(logical, physical).ok_or_else(|| {
        Error::InvalidOption(format!(
            "physical_block_size {physical} is not logical_block_size {} times a power of two \
             up to 2^{MAX_PHYSICAL_BLOCK_EXPONENT}",
            logical.get()
        ))
    })
}

/// The exponent of a physical block size read from the host: 0 unless it is
/// `logical` times a power of two up to 2^15 (ADR-0132).
pub(crate) fn probed_physical_block_exponent(logical: LogicalBlockSize, physical: u64) -> u8 {
    exact_physical_block_exponent(logical, physical).unwrap_or(0)
}

/// The Target's own duplicate of every layer descriptor of `device`, in
/// [`BlockDevice::layer_fds`] order (ADR-0081).
pub(crate) fn duplicate_layer_fds<D: BlockDevice + ?Sized>(
    device: &D,
) -> Result<Rc<[OwnedFd]>, Error> {
    device
        .layer_fds()
        .iter()
        .map(|fd| fd.try_clone().map_err(Error::Io))
        .collect()
}

/// Backend kind for a Block Device instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDeviceBackendKind {
    /// Raw File (regular host file).
    RawFile,
    /// QCOW2 image (one file per Block Device; ADR-0010).
    Qcow2,
    /// Host block special file, held exclusively (ADR-0098).
    HostBlockDevice,
}

/// Whether the LUNs of a Block Device deallocate LBAs (ADR-0072).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Provisioning {
    /// Deallocates LBAs, and says so to initiators.
    #[default]
    Thin,
    /// Keeps every LBA mapped (SBC-4 4.7.2).
    Full,
}

impl Provisioning {
    /// The value of the `provisioning` option, when `text` names one.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "thin" => Some(Self::Thin),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    /// The value of the `provisioning` option.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Thin => "thin",
            Self::Full => "full",
        }
    }
}

/// The `punch_holes` a Block Device serves with (ADR-0150): `named`, or true
/// when nothing is named, and `None` for a fully provisioned one, which
/// deallocates nothing. Naming it there is refused, with `remedy` saying what
/// the operator can do.
pub(crate) fn served_punch_holes(
    provisioning: Provisioning,
    named: Option<bool>,
    remedy: &str,
) -> Result<Option<bool>, Error> {
    match (provisioning, named) {
        (Provisioning::Thin, _) => Ok(Some(named.unwrap_or(true))),
        (Provisioning::Full, None) => Ok(None),
        (Provisioning::Full, Some(_)) => Err(Error::InvalidOption(format!(
            "punch_holes needs provisioning thin; {remedy}"
        ))),
    }
}

/// Block Device medium I/O scheduled on the Target's IORing (ADR-0057).
///
/// Each `begin_*` takes the Target's duplicates of [`Self::layer_fds`], one
/// per layer in the same order (ADR-0081). A transfer keeps them open until
/// it is dropped, so they outlive every operation it scheduled.
pub trait BlockDevice: Send + Sync {
    /// Control-plane name for this Block Device.
    fn name(&self) -> &BlockDeviceName;

    /// SCSI logical block size in bytes for this Block Device.
    fn logical_block_size(&self) -> LogicalBlockSize;

    /// LOGICAL BLOCKS PER PHYSICAL BLOCK EXPONENT: the Physical block size
    /// is the logical block size times 2 to this power (ADR-0132).
    fn physical_block_exponent(&self) -> u8 {
        0
    }

    /// MEDIUM ROTATION RATE that every LUN binding the device reports
    /// (ADR-0133).
    fn rotation_rate(&self) -> RotationRate {
        RotationRate::NOT_REPORTED
    }

    /// Capacity in bytes: the size read at open, or by the last
    /// [`Self::rescan_capacity`] that succeeded.
    fn capacity_bytes(&self) -> u64;

    /// Read the size of the host storage again, after it was grown or
    /// shrunk, and keep it as the capacity (ADR-0131). A size of zero, or one
    /// that is not a whole number of logical blocks, is refused and the
    /// capacity stays. A backend whose capacity is fixed refuses every
    /// rescan.
    fn rescan_capacity(&self) -> Result<u64, Error> {
        Err(Error::InvalidOption(format!(
            "block device {} keeps the capacity it opened with",
            self.name().as_str()
        )))
    }

    /// Host path of the opened file: the overlay of a QCOW2 image, or the
    /// block special file of a Host Block Device.
    fn path(&self) -> &Path;

    /// Canonical descriptor of each layer, the opened file first. A QCOW2
    /// image lists its backing files after it.
    fn layer_fds(&self) -> &[OwnedFd];

    /// Cluster size when this backend needs a scratch region.
    fn scratch_bytes(&self) -> Option<usize> {
        None
    }

    /// Backend kind for this Block Device.
    fn backend_kind(&self) -> BlockDeviceBackendKind;

    /// Whether the LUNs of this Block Device deallocate LBAs.
    fn provisioning(&self) -> Provisioning;

    /// Whether an unmap gives the space of its range back to the host
    /// (ADR-0150); `None` when no LUN deallocates.
    fn punch_holes(&self) -> Option<bool> {
        None
    }

    /// Whether the medium is opened for direct I/O, bypassing the host page
    /// cache.
    fn direct(&self) -> bool {
        false
    }

    /// Whether this is a Read-only Block Device: its files are opened for
    /// reading only, and every LUN that binds it is write protected.
    fn read_only(&self) -> bool {
        false
    }

    /// Whether this Block Device holds changes that only a flush puts on
    /// disk, so a detach must flush before its descriptors close.
    fn needs_flush(&self) -> bool {
        false
    }

    /// Whether a Layer that records no Backing format has one guessed from
    /// the Backing file's name (ADR-0145), for a backend that has Layers.
    fn guess_backing_format(&self) -> Option<bool> {
        None
    }

    /// How much QCOW2 metadata this Block Device caches, for a backend that
    /// has any.
    fn metadata_cache(&self) -> Option<MetadataCacheSizes> {
        None
    }

    /// Logical blocks in the smallest range an unmap deallocates whole.
    fn unmap_granularity_blocks(&self) -> u64 {
        1
    }

    /// The OPTIMAL UNMAP GRANULARITY that Block Limits reports for this
    /// Block Device, in logical blocks from LBA 0, or 0 for none. Only a
    /// backend that leaves a partly covered range unchanged reports one.
    fn reported_unmap_granularity_blocks(&self) -> u32 {
        0
    }

    /// The flag that says the medium is lost, for a backend that can find a
    /// loss. A Target keeps a clone, so it reads the flag without a call.
    fn lost_flag(&self) -> Option<&Arc<LostFlag>> {
        None
    }

    /// The device's writeback state, shared by every Target that binds it
    /// (ADR-0124), for a backend that fsyncs.
    fn writeback(&self) -> Option<&Arc<Writeback>> {
        None
    }

    /// Whether the medium is lost: its host storage is gone (ADR-0109).
    fn is_lost(&self) -> bool {
        self.lost_flag().is_some_and(|flag| flag.is_set())
    }

    /// Check whether the host storage is still there, after a failed
    /// transfer or for a TEST UNIT READY, and return [`Self::is_lost`].
    /// The check that finds the loss logs it, once per Block Device. A
    /// backend that cannot tell never reports one.
    fn probe_lost(&self) -> bool {
        self.is_lost()
    }

    /// Start a read of `len` bytes at byte `offset` into the prefix of `buf`.
    ///
    /// The range is checked by `BufferedIO`: `len` is a non-zero multiple of
    /// the logical block size, no longer than `buf`, and the range ends within
    /// the capacity. The returned transfer has not been polled, and builds at
    /// most one ring operation per poll.
    #[allow(clippy::too_many_arguments)]
    fn begin_read(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        buf: Buffer,
        len: usize,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error>;

    /// Start a write of `len` bytes at byte `offset` from the prefix of `buf`,
    /// a range checked as for [`Self::begin_read`].
    #[allow(clippy::too_many_arguments)]
    fn begin_write(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        buf: Buffer,
        len: usize,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error>;

    /// Start a flush. QCOW2 writes dirty metadata and then fsyncs the overlay.
    fn begin_flush(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error>;

    /// Start an UNMAP of `len` bytes at byte `offset`, a non-empty run of
    /// whole logical blocks within the capacity, checked by `BufferedIO`.
    ///
    /// The transfer builds at most one ring operation per poll, and finishes
    /// on its first poll when the range covers nothing the backend
    /// deallocates. A Raw File transfer is one punch-hole.
    fn begin_unmap(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        len: u64,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error>;

    /// Start a look at the map from byte `offset`, a logical block below
    /// `capacity_bytes` checked by `BufferedIO`, that writes the extents of
    /// the states `ask` names into `buf` (ADR-0114). The look ends at
    /// `capacity_bytes`, the capacity the caller serves (ADR-0131).
    ///
    /// The default knows nothing of the map, as on a Host Block Device: every
    /// LBA to the capacity is unknown, and the transfer finishes on its first
    /// poll.
    #[allow(clippy::too_many_arguments)]
    fn begin_lba_status(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        capacity_bytes: u64,
        ask: LbaStatusAsk,
        buf: Buffer,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        let _ = (ring, fds);
        let mut transfer = AnsweredScan::new(buf, scratch);
        let block_size = u64::from(self.logical_block_size());
        let buffer = transfer.buffer_mut();
        let mut log = ExtentLog::new(ask, block_size, offset, buffer.len());
        let rest = capacity_bytes.saturating_sub(offset);
        log.add(buffer, rest, LbaState::Unknown);
        log.finish(buffer);
        Ok(Box::new(transfer))
    }
}

/// `bytes` as the capacity of `name`, a Block Device of `block_size`-byte
/// logical blocks, read again by a rescan: refused when it is zero or not a
/// whole number of blocks (ADR-0131).
pub(crate) fn rescanned_capacity(
    name: &BlockDeviceName,
    bytes: u64,
    block_size: LogicalBlockSize,
) -> Result<u64, Error> {
    let block_size = u64::from(block_size);
    if bytes == 0 {
        return Err(Error::InvalidIo(format!(
            "block device {} has a size of 0 bytes; the capacity stays",
            name.as_str()
        )));
    }
    if !bytes.is_multiple_of(block_size) {
        return Err(Error::InvalidIo(format!(
            "block device {} has a size of {bytes} bytes, not a multiple of \
             logical_block_size {block_size}; the capacity stays",
            name.as_str()
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
