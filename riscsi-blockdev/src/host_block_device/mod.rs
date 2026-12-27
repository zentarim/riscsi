//! Host Block Device backend (ADR-0098).
//!
//! The medium is a host block special file: a disk, a partition, an NVMe
//! namespace or a device-mapper volume. The server holds it with `O_EXCL`
//! while the Block Device exists, so a mounted device, one held by
//! device-mapper or md, and a disk with a claimed partition are refused.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use log::{debug, error, warn};

use uring::{Buffer, Buffers, Completion, IORing};

use crate::block_device_api::{
    BlockDevice, BlockDeviceBackendKind, LogicalBlockSize, Provisioning, RotationRate,
    named_physical_block_exponent, probed_physical_block_exponent, rescanned_capacity,
    served_punch_holes,
};
use crate::error::Error;
use crate::identity::BlockDeviceName;
use crate::lost::LostFlag;
use crate::transfer::{MediumTransfer, Span, TransferStep, first_fd, unmap_mode};
use crate::writeback::{GateStep, GatedFsync, Writeback};

/// Where the kernel lists every block device by `major:minor`.
const SYSFS_DEV_BLOCK: &str = "/sys/dev/block";

/// `BLKGETDISKSEQ`, `_IOR(0x12, 128, __u64)` in `linux/fs.h` (Linux 5.15),
/// which `libc` does not define. The encoding is the generic one that x86
/// and arm64 use.
const BLKGETDISKSEQ: libc::Ioctl = 0x8008_1280;

/// Configuration for a Host Block Device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBlockDeviceConfig {
    pub path: PathBuf,
    /// SCSI logical block size; `None` takes the device's logical sector
    /// size.
    pub logical_block_size: Option<LogicalBlockSize>,
    /// Physical block size in bytes; `None` takes the device's physical
    /// sector size when it fits the logical block size (ADR-0132).
    pub physical_block_size: Option<u64>,
    /// MEDIUM ROTATION RATE; `None` reports a device that sysfs says does
    /// not rotate as non-rotating, and any other as not reported (ADR-0133).
    pub rotation_rate: Option<RotationRate>,
    /// Open with `O_DIRECT` when true; the default is buffered (`false`).
    pub direct: bool,
    /// Defaults to full: `thin` needs a device that writes zeroes.
    pub provisioning: Provisioning,
    /// Let the device release the space an unmap frees, which it may not
    /// follow; `None` does (ADR-0150).
    pub punch_holes: Option<bool>,
    /// Open the device for reading only, so nothing alters it. A device the
    /// kernel marks read-only is admitted only so.
    pub read_only: bool,
}

impl HostBlockDeviceConfig {
    /// Build config with the device's block size, buffered I/O and full
    /// provisioning.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            logical_block_size: None,
            physical_block_size: None,
            rotation_rate: None,
            direct: false,
            provisioning: Provisioning::Full,
            punch_holes: None,
            read_only: false,
        }
    }

    /// Override the logical block size.
    pub fn with_logical_block_size(mut self, size: LogicalBlockSize) -> Self {
        self.logical_block_size = Some(size);
        self
    }

    /// Name the physical block size in bytes instead of the device's.
    pub fn with_physical_block_size(mut self, bytes: u64) -> Self {
        self.physical_block_size = Some(bytes);
        self
    }

    /// Name the MEDIUM ROTATION RATE instead of the device's.
    pub fn with_rotation_rate(mut self, rate: RotationRate) -> Self {
        self.rotation_rate = Some(rate);
        self
    }

    /// Choose whether the LUNs of this Block Device deallocate LBAs.
    pub fn with_provisioning(mut self, provisioning: Provisioning) -> Self {
        self.provisioning = provisioning;
        self
    }

    /// Choose whether an unmap lets the device release its space.
    pub fn with_punch_holes(mut self, punch_holes: bool) -> Self {
        self.punch_holes = Some(punch_holes);
        self
    }

    /// Enable or disable `O_DIRECT`.
    pub fn with_direct(mut self, direct: bool) -> Self {
        self.direct = direct;
        self
    }

    /// Choose whether the device is opened for reading only.
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }
}

/// What the kernel reports about one opened host block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeviceFacts {
    /// Logical sector size in bytes.
    sector_size: u32,
    /// Physical sector size in bytes; `None` when sysfs did not say.
    physical_sector_size: Option<u64>,
    /// Whether the device rotates; `None` when sysfs did not say.
    rotational: Option<bool>,
    capacity_bytes: u64,
    read_only: bool,
    /// The largest write-zeroes request the device takes; 0 when it takes
    /// none, so a punch-hole fails.
    write_zeroes_max_bytes: u64,
}

/// Server-owned Host Block Device (canonical fd; ADR-0034).
///
/// Opened at Block Device apply. Holds no ring. Each Target duplicates the
/// descriptor when it binds the device (ADR-0081).
#[derive(Debug)]
pub struct HostBlockDevice {
    name: BlockDeviceName,
    path: PathBuf,
    logical_block_size: LogicalBlockSize,
    physical_block_exponent: u8,
    rotation_rate: RotationRate,
    direct: bool,
    provisioning: Provisioning,
    punch_holes: Option<bool>,
    read_only: bool,
    /// The size at open, or at the last rescan that succeeded (ADR-0131).
    capacity_bytes: AtomicU64,
    fd: OwnedFd,
    /// How to tell that the disk is gone; `None` when sysfs and the
    /// descriptor did not agree at open, so no loss is ever reported.
    presence: Option<Presence>,
    lost: Arc<LostFlag>,
    writeback: Arc<Writeback>,
}

/// The disk a Host Block Device opened, as the kernel numbers it. A disk that
/// is removed loses its sysfs directory, and one that takes its place, even
/// under the same `major:minor`, gets a new sequence number (ADR-0109).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Presence {
    /// `diskseq` of the disk, reached through the `/sys/dev/block` entry of
    /// the opened device, so a partition reads its disk's.
    diskseq_path: PathBuf,
    /// The disk's sequence number when it was opened.
    diskseq: u64,
}

impl Presence {
    /// Whether the opened disk is still there. Only a missing entry or a
    /// different sequence number says it is gone; any other failure to read
    /// says nothing, and keeps it.
    fn gone(&self) -> bool {
        match std::fs::read_to_string(&self.diskseq_path) {
            Ok(text) => text
                .trim()
                .parse::<u64>()
                .is_ok_and(|now| now != self.diskseq),
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        }
    }
}

impl HostBlockDevice {
    /// Claim the device exclusively and check it against `config`.
    pub fn open(name: BlockDeviceName, config: HostBlockDeviceConfig) -> Result<Self, Error> {
        Self::open_in(name, config, Path::new(SYSFS_DEV_BLOCK))
    }

    /// As [`Self::open`], reading the device's sysfs attributes under
    /// `sysfs_dev_block`.
    fn open_in(
        name: BlockDeviceName,
        config: HostBlockDeviceConfig,
        sysfs_dev_block: &Path,
    ) -> Result<Self, Error> {
        check_block_device_path(&config.path)?;
        let fd = open_exclusive(&config.path, config.direct, config.read_only)?;
        let device_dir = device_dir(&fd, sysfs_dev_block)?;
        let facts = probe(&fd, &device_dir)?;
        let logical_block_size = admit(&config, &facts)?;
        let punch_holes = admit_punch_holes(&config, &facts)?;
        let physical_block_exponent = physical_block_exponent(&config, &facts, logical_block_size)?;
        let rotation_rate = config
            .rotation_rate
            .unwrap_or_else(|| probed_rotation_rate(&facts));
        if config.direct {
            let alignment = riscsi_qcow2::direct_io_alignment(&fd)
                .ok_or_else(|| {
                    Error::InvalidPath(format!(
                        "{} reports no direct I/O alignment",
                        config.path.display()
                    ))
                })?
                .map_err(Error::Io)?;
            crate::raw_file::check_direct_alignment(logical_block_size, alignment).map_err(
                |message| Error::InvalidIo(format!("{}: {message}", config.path.display())),
            )?;
        }
        debug!(
            "Host Block Device opened: block_device={} path={} capacity_bytes={} \
             logical_block_size={} physical_block_exponent={} rotation_rate={} direct={} \
             read_only={}",
            name.as_str(),
            config.path.display(),
            facts.capacity_bytes,
            logical_block_size.get(),
            physical_block_exponent,
            rotation_rate.get(),
            config.direct,
            config.read_only
        );
        let presence = presence(&fd, &device_dir);
        if presence.is_none() {
            warn!(
                "Host Block Device has no disk sequence number, so its removal will show \
                 only as medium errors: block_device={} path={}",
                name.as_str(),
                config.path.display()
            );
        }
        Ok(Self {
            name,
            path: config.path,
            logical_block_size,
            physical_block_exponent,
            rotation_rate,
            direct: config.direct,
            provisioning: config.provisioning,
            punch_holes,
            read_only: config.read_only,
            capacity_bytes: AtomicU64::new(facts.capacity_bytes),
            fd,
            presence,
            lost: Arc::default(),
            writeback: Arc::default(),
        })
    }

    /// Canonical opened fd (server-owned).
    pub fn fd(&self) -> &OwnedFd {
        &self.fd
    }
}

/// Refuse a path that does not name a block special file, pointing a regular
/// file at the Raw File backend.
fn check_block_device_path(path: &Path) -> Result<(), Error> {
    if path.as_os_str().is_empty() {
        return Err(Error::InvalidPath("empty path".into()));
    }
    let metadata = std::fs::metadata(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => Error::NotFound(path.display().to_string()),
        _ => Error::Io(error),
    })?;
    if metadata.file_type().is_block_device() {
        return Ok(());
    }
    let hint = if metadata.is_file() {
        "; use backend raw_file"
    } else {
        ""
    };
    Err(Error::InvalidPath(format!(
        "not a block device: {}{hint}",
        path.display()
    )))
}

/// Open `path` with the kernel's exclusive claim, read-write unless
/// `read_only`. The claim does not depend on the access mode.
fn open_exclusive(path: &Path, direct: bool, read_only: bool) -> Result<OwnedFd, Error> {
    let mut flags = libc::O_EXCL;
    if direct {
        flags |= libc::O_DIRECT;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(!read_only)
        .custom_flags(flags)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            Some(libc::EBUSY) => Error::Busy(format!(
                "{} is held by another user: mounted, part of a device-mapper or md \
                 device, a disk with a claimed partition, or opened exclusively",
                path.display()
            )),
            Some(libc::EROFS | libc::EACCES | libc::EPERM) => Error::InvalidPath(format!(
                "{} cannot be opened for writing: {error}",
                path.display()
            )),
            _ => Error::Io(error),
        })?;
    Ok(OwnedFd::from(file))
}

/// The sysfs directory of the opened device, by its `major:minor` under
/// `sysfs_dev_block`.
fn device_dir(fd: &OwnedFd, sysfs_dev_block: &Path) -> Result<PathBuf, Error> {
    let metadata = std::fs::File::from(fd.try_clone().map_err(Error::Io)?)
        .metadata()
        .map_err(Error::Io)?;
    let rdev = metadata.rdev();
    Ok(sysfs_dev_block.join(format!("{}:{}", libc::major(rdev), libc::minor(rdev))))
}

/// Read the device's sector sizes, rotation, size, read-only flag and
/// write-zeroes limit. The size comes from the descriptor; the rest from the
/// device's sysfs directory, whose `queue` a partition takes from its disk.
/// Only the logical sector size and the read-only flag must be there.
fn probe(fd: &OwnedFd, device_dir: &Path) -> Result<DeviceFacts, Error> {
    let queue = disk_dir(device_dir).join("queue");
    let sector_size = read_sysfs_number(&queue.join("logical_block_size"))?;
    let sector_size = u32::try_from(sector_size).map_err(|_| {
        Error::InvalidIo(format!(
            "{} reports logical_block_size {sector_size}",
            device_dir.display()
        ))
    })?;
    let physical_sector_size = read_sysfs_number(&queue.join("physical_block_size")).ok();
    let rotational = read_sysfs_number(&queue.join("rotational"))
        .ok()
        .map(|flag| flag != 0);
    let read_only = read_sysfs_number(&device_dir.join("ro"))? != 0;
    let write_zeroes_max_bytes =
        read_sysfs_number(&queue.join("write_zeroes_max_bytes")).unwrap_or(0);
    Ok(DeviceFacts {
        sector_size,
        physical_sector_size,
        rotational,
        capacity_bytes: device_size(fd)?,
        read_only,
        write_zeroes_max_bytes,
    })
}

/// The size of the device `fd` holds, which follows a resize of the device
/// while it is open.
fn device_size(fd: &OwnedFd) -> Result<u64, Error> {
    // SAFETY: `fd` is open for the whole call; `lseek` reads no memory.
    let end = unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_END) };
    if end < 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(end as u64)
}

/// The disk of the device at `device_dir`: itself for a disk, the directory
/// above it for a partition, which has no `queue` of its own.
fn disk_dir(device_dir: &Path) -> PathBuf {
    if device_dir.join("queue").is_dir() {
        device_dir.to_path_buf()
    } else {
        device_dir.join("..")
    }
}

/// How to tell that the opened disk is gone, when the descriptor's sequence
/// number matches the one sysfs shows for it.
fn presence(fd: &OwnedFd, device_dir: &Path) -> Option<Presence> {
    let mut diskseq: u64 = 0;
    // SAFETY: `fd` is open for the whole call, and `BLKGETDISKSEQ` writes one
    // `u64` through the pointer, which points at `diskseq`.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), BLKGETDISKSEQ, &raw mut diskseq) };
    if result < 0 {
        return None;
    }
    let diskseq_path = disk_dir(device_dir).join("diskseq");
    (read_sysfs_number(&diskseq_path).ok()? == diskseq).then_some(Presence {
        diskseq_path,
        diskseq,
    })
}

fn read_sysfs_number(path: &Path) -> Result<u64, Error> {
    let text = std::fs::read_to_string(path).map_err(Error::Io)?;
    text.trim().parse().map_err(|_| {
        Error::InvalidIo(format!(
            "{} holds {:?}, not a number",
            path.display(),
            text.trim()
        ))
    })
}

/// The logical block size the device serves under `config`, or why it
/// cannot serve.
fn admit(config: &HostBlockDeviceConfig, facts: &DeviceFacts) -> Result<LogicalBlockSize, Error> {
    let path = config.path.display();
    if facts.read_only && !config.read_only {
        return Err(Error::InvalidPath(format!(
            "{path} is read-only; use read_only true"
        )));
    }
    let size = match config.logical_block_size {
        Some(size) => size,
        None => LogicalBlockSize::new(facts.sector_size)?,
    };
    if !size.get().is_multiple_of(facts.sector_size) {
        return Err(Error::InvalidOption(format!(
            "logical_block_size {} is not a multiple of the {} logical sector size {}",
            size.get(),
            path,
            facts.sector_size
        )));
    }
    if facts.capacity_bytes == 0 {
        return Err(Error::InvalidOption(format!(
            "{path} has a size of 0 bytes; it needs at least one logical block"
        )));
    }
    let lbs = u64::from(size);
    if !facts.capacity_bytes.is_multiple_of(lbs) {
        return Err(Error::InvalidOption(format!(
            "{path} size {} is not a multiple of logical_block_size {lbs}",
            facts.capacity_bytes
        )));
    }
    // A read-only device writes no zeroes, so it needs none.
    if config.provisioning == Provisioning::Thin
        && !config.read_only
        && facts.write_zeroes_max_bytes == 0
    {
        return Err(Error::InvalidOption(format!(
            "provisioning thin needs a device that writes zeroes, and {path} reports \
             write_zeroes_max_bytes 0; use provisioning full"
        )));
    }
    Ok(size)
}

/// The `punch_holes` the device serves with. A device that cannot write
/// zeroes cannot be thin either, so its refusal does not suggest that.
fn admit_punch_holes(
    config: &HostBlockDeviceConfig,
    facts: &DeviceFacts,
) -> Result<Option<bool>, Error> {
    let remedy = if facts.write_zeroes_max_bytes == 0 && !config.read_only {
        format!(
            "{} cannot deallocate, since it reports write_zeroes_max_bytes 0",
            config.path.display()
        )
    } else {
        "use provisioning thin".to_owned()
    };
    served_punch_holes(config.provisioning, config.punch_holes, &remedy)
}

/// The exponent of the Physical block size: the one `config` names, or else
/// the device's physical sector size when it is `logical` times a power of
/// two, or else 0 (ADR-0132).
fn physical_block_exponent(
    config: &HostBlockDeviceConfig,
    facts: &DeviceFacts,
    logical: LogicalBlockSize,
) -> Result<u8, Error> {
    match config.physical_block_size {
        Some(bytes) => named_physical_block_exponent(logical, bytes),
        None => Ok(facts
            .physical_sector_size
            .map_or(0, |bytes| probed_physical_block_exponent(logical, bytes))),
    }
}

/// The rate of a device whose `rotation_rate` is not named: non-rotating
/// when sysfs says it does not rotate. A rotating disk gives no speed, so it
/// is not reported (ADR-0133).
fn probed_rotation_rate(facts: &DeviceFacts) -> RotationRate {
    match facts.rotational {
        Some(false) => RotationRate::NON_ROTATING,
        Some(true) | None => RotationRate::NOT_REPORTED,
    }
}

impl BlockDevice for HostBlockDevice {
    fn name(&self) -> &BlockDeviceName {
        &self.name
    }

    fn logical_block_size(&self) -> LogicalBlockSize {
        self.logical_block_size
    }

    fn physical_block_exponent(&self) -> u8 {
        self.physical_block_exponent
    }

    fn rotation_rate(&self) -> RotationRate {
        self.rotation_rate
    }

    fn layer_fds(&self) -> &[OwnedFd] {
        std::slice::from_ref(&self.fd)
    }

    fn backend_kind(&self) -> BlockDeviceBackendKind {
        BlockDeviceBackendKind::HostBlockDevice
    }

    fn provisioning(&self) -> Provisioning {
        self.provisioning
    }

    fn punch_holes(&self) -> Option<bool> {
        self.punch_holes
    }

    fn direct(&self) -> bool {
        self.direct
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes.load(Ordering::Relaxed)
    }

    /// The size of the device the descriptor holds (ADR-0131).
    fn rescan_capacity(&self) -> Result<u64, Error> {
        let bytes = device_size(&self.fd)?;
        let bytes = rescanned_capacity(&self.name, bytes, self.logical_block_size)?;
        self.capacity_bytes.store(bytes, Ordering::Relaxed);
        Ok(bytes)
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn lost_flag(&self) -> Option<&Arc<LostFlag>> {
        Some(&self.lost)
    }

    fn writeback(&self) -> Option<&Arc<Writeback>> {
        Some(&self.writeback)
    }

    fn probe_lost(&self) -> bool {
        if self.lost.is_set() {
            return true;
        }
        if !self.presence.as_ref().is_some_and(Presence::gone) {
            return false;
        }
        if self.lost.set() {
            error!(
                "Block Device lost, its host device is gone: block_device={} path={}",
                self.name.as_str(),
                self.path.display()
            );
        }
        true
    }

    fn begin_read(
        &self,
        _ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        buf: Buffer,
        len: usize,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        debug_assert!(
            scratch.is_none(),
            "a Host Block Device has no scratch region"
        );
        Ok(device_transfer(fds, offset, buf, len, false))
    }

    fn begin_write(
        &self,
        _ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        buf: Buffer,
        len: usize,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        debug_assert!(
            scratch.is_none(),
            "a Host Block Device has no scratch region"
        );
        Ok(device_transfer(fds, offset, buf, len, true))
    }

    fn begin_flush(
        &self,
        _ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        debug_assert!(
            scratch.is_none(),
            "a Host Block Device has no scratch region"
        );
        Ok(Box::new(DeviceFlush {
            fds: Rc::clone(fds),
            fsync: self.writeback.arrive(),
        }))
    }

    fn begin_unmap(
        &self,
        _ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        len: u64,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        debug_assert!(
            scratch.is_none(),
            "a Host Block Device has no scratch region"
        );
        Ok(Box::new(DeviceUnmap {
            fds: Rc::clone(fds),
            offset,
            len,
            mode: unmap_mode(self.punch_holes.unwrap_or(true)),
            armed: false,
        }))
    }
}

/// A read or write of a range `BufferedIO` checked.
fn device_transfer(
    fds: &Rc<[OwnedFd]>,
    offset: u64,
    buf: Buffer,
    len: usize,
    write: bool,
) -> Box<dyn MediumTransfer> {
    debug_assert!(len > 0 && len <= buf.len(), "BufferedIO checks the length");
    Box::new(DeviceTransfer {
        fds: Rc::clone(fds),
        span: Span {
            position: offset,
            buf_off: 0,
            left: len,
            write,
        },
        buffer: Some(buf),
    })
}

/// One flush of the device: an fsync, which flushes its volatile cache, run
/// behind the device's gate (ADR-0124).
struct DeviceFlush {
    fds: Rc<[OwnedFd]>,
    fsync: GatedFsync,
}

impl MediumTransfer for DeviceFlush {
    fn poll(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        match self.fsync.advance(ring, &self.fds, done)? {
            GateStep::Pending(op) => Ok(TransferStep::Pending(op)),
            GateStep::Done => Ok(TransferStep::Finished),
        }
    }

    fn take_all(&mut self) -> Buffers {
        Buffers::new()
    }

    fn abandon(&mut self, last: &io::Result<usize>) {
        self.fsync.abandon(last);
    }
}

/// One punch-hole or zero-range of the device, after which the range reads
/// zeros. On a block device the kernel turns a punch into a write-zeroes
/// request that may deallocate and never falls back to writing, and a
/// zero-range into one that must not deallocate, or into writes of zeros.
struct DeviceUnmap {
    fds: Rc<[OwnedFd]>,
    offset: u64,
    len: u64,
    /// The `fallocate` mode.
    mode: i32,
    armed: bool,
}

impl MediumTransfer for DeviceUnmap {
    fn poll(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        if let Some(done) = done {
            done.value.map_err(Error::Io)?;
            return Ok(TransferStep::Finished);
        }
        if self.armed {
            return Err(Error::InvalidIo(
                "Host Block Device unmap was already submitted".into(),
            ));
        }
        self.armed = true;
        let fd = first_fd(&self.fds)?;
        let op = ring.fallocate(fd, self.offset, self.len, self.mode);
        Ok(TransferStep::Pending(op.into_completion()))
    }

    fn take_all(&mut self) -> Buffers {
        Buffers::new()
    }
}

/// A read or write of the guest buffer's prefix, resumed after a short
/// completion.
struct DeviceTransfer {
    fds: Rc<[OwnedFd]>,
    span: Span,
    buffer: Option<Buffer>,
}

impl MediumTransfer for DeviceTransfer {
    fn poll(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        if let Some(done) = done {
            let Completion { value, buffer } = done;
            if buffer.is_some() {
                self.buffer = buffer;
            }
            let transferred = value.map_err(Error::Io)?;
            if self.span.advance(transferred)? {
                return Ok(TransferStep::Finished);
            }
        }
        let fd = first_fd(&self.fds)?;
        let Some(buffer) = self.buffer.take() else {
            return Err(Error::InvalidIo(
                "Host Block Device transfer is missing its buffer".into(),
            ));
        };
        Ok(TransferStep::Pending(self.span.submit(ring, fd, buffer)?))
    }

    fn take_all(&mut self) -> Buffers {
        self.buffer.take().into()
    }
}

#[cfg(test)]
mod tests;
