//! Raw File Block Device backend.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use log::{debug, warn};
use riscsi_qcow2::{DirectIoAlignment, direct_io_alignment};

use uring::{Buffer, Buffers, Completion, IORing};

use crate::block_device_api::{
    BlockDevice, BlockDeviceBackendKind, LogicalBlockSize, Provisioning, RotationRate,
    named_physical_block_exponent, rescanned_capacity, served_punch_holes,
};
use crate::error::Error;
use crate::identity::BlockDeviceName;
use crate::lba_status::{ExtentLog, LbaState, LbaStatusAsk};
use crate::lost::{LostFlag, probe_files};
use crate::page_cache::drop_cached_pages;
use crate::transfer::{MediumTransfer, Span, TransferStep, first_fd, unmap_mode};
use crate::writeback::{GateStep, GatedFsync, Writeback};

/// Configuration for a Raw File Block Device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFileBlockDeviceConfig {
    pub path: PathBuf,
    /// SCSI logical block size; defaults to 512.
    pub logical_block_size: LogicalBlockSize,
    /// Physical block size in bytes; `None` reports the logical block size
    /// (ADR-0132).
    pub physical_block_size: Option<u64>,
    /// MEDIUM ROTATION RATE; defaults to not reported (ADR-0133).
    pub rotation_rate: RotationRate,
    /// Open with `O_DIRECT` when true; the default is buffered (`false`). The
    /// logical block size must then suit the file's direct I/O alignment.
    pub direct: bool,
    pub provisioning: Provisioning,
    /// Give the host back the space an unmap frees; `None` does (ADR-0150).
    pub punch_holes: Option<bool>,
    /// Open the file for reading only, so nothing alters it.
    pub read_only: bool,
}

impl RawFileBlockDeviceConfig {
    /// Build config with the default logical block size and buffered I/O.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            logical_block_size: LogicalBlockSize::DEFAULT,
            physical_block_size: None,
            rotation_rate: RotationRate::NOT_REPORTED,
            direct: false,
            provisioning: Provisioning::default(),
            punch_holes: None,
            read_only: false,
        }
    }

    /// Override the logical block size.
    pub fn with_logical_block_size(mut self, size: LogicalBlockSize) -> Self {
        self.logical_block_size = size;
        self
    }

    /// Name the physical block size in bytes.
    pub fn with_physical_block_size(mut self, bytes: u64) -> Self {
        self.physical_block_size = Some(bytes);
        self
    }

    /// Name the MEDIUM ROTATION RATE.
    pub fn with_rotation_rate(mut self, rate: RotationRate) -> Self {
        self.rotation_rate = rate;
        self
    }

    /// Choose whether the LUNs of this Block Device deallocate LBAs.
    pub fn with_provisioning(mut self, provisioning: Provisioning) -> Self {
        self.provisioning = provisioning;
        self
    }

    /// Choose whether an unmap gives its space back to the host.
    pub fn with_punch_holes(mut self, punch_holes: bool) -> Self {
        self.punch_holes = Some(punch_holes);
        self
    }

    /// Enable or disable `O_DIRECT` open plumbing.
    pub fn with_direct(mut self, direct: bool) -> Self {
        self.direct = direct;
        self
    }

    /// Choose whether the file is opened for reading only.
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }
}

/// Server-owned Raw File Block Device (canonical fd; ADR-0034).
///
/// Opened at Block Device apply. Holds no ring. Each Target duplicates the
/// descriptor when it binds the device (ADR-0081).
#[derive(Debug)]
pub struct RawFileBlockDevice {
    name: BlockDeviceName,
    config: RawFileBlockDeviceConfig,
    /// The size at open, or at the last rescan that succeeded (ADR-0131).
    capacity_bytes: AtomicU64,
    physical_block_exponent: u8,
    punch_holes: Option<bool>,
    fd: OwnedFd,
    /// Set once the filesystem under the file is found gone (ADR-0109).
    lost: Arc<LostFlag>,
    writeback: Arc<Writeback>,
}

impl RawFileBlockDevice {
    /// Validate the image and open the canonical fd (no Target runtime required).
    pub fn open(name: BlockDeviceName, config: RawFileBlockDeviceConfig) -> Result<Self, Error> {
        validate_raw_file_path(&config.path)?;
        let capacity_bytes = std::fs::metadata(&config.path).map_err(Error::Io)?.len();
        if capacity_bytes == 0 {
            return Err(Error::InvalidPath(format!(
                "{} is empty; a Raw File needs at least one logical block",
                config.path.display()
            )));
        }
        let lbs = u64::from(config.logical_block_size);
        if !capacity_bytes.is_multiple_of(lbs) {
            let max_correct_size = (capacity_bytes / lbs) * lbs;
            warn!(
                "Raw File size {} is not a multiple of logical_block_size {}; max aligned size {}",
                capacity_bytes, lbs, max_correct_size
            );
            return Err(Error::InvalidPath(format!(
                "file size {capacity_bytes} is not a multiple of logical_block_size {lbs}; max correct size {max_correct_size}"
            )));
        }
        let physical_block_exponent = match config.physical_block_size {
            Some(bytes) => named_physical_block_exponent(config.logical_block_size, bytes)?,
            None => 0,
        };
        let punch_holes = served_punch_holes(
            config.provisioning,
            config.punch_holes,
            "use provisioning thin",
        )?;

        let options = raw_file_open_options(config.direct, config.read_only);
        let file = options.open(&config.path).map_err(Error::Io)?;
        let fd = OwnedFd::from(file);
        if config.direct {
            let alignment = direct_io_alignment(&fd)
                .ok_or_else(|| {
                    Error::InvalidPath(format!(
                        "{} reports no direct I/O alignment",
                        config.path.display()
                    ))
                })?
                .map_err(Error::Io)?;
            check_direct_alignment(config.logical_block_size, alignment).map_err(|message| {
                Error::InvalidIo(format!("{}: {message}", config.path.display()))
            })?;
            if !config.read_only {
                drop_cached_pages(&name, &fd);
            }
        }

        debug!(
            "Raw File opened: block_device={} path={} capacity_bytes={} direct={} read_only={}",
            name.as_str(),
            config.path.display(),
            capacity_bytes,
            config.direct,
            config.read_only
        );
        Ok(Self {
            name,
            config,
            capacity_bytes: AtomicU64::new(capacity_bytes),
            physical_block_exponent,
            punch_holes,
            fd,
            lost: Arc::default(),
            writeback: Arc::default(),
        })
    }

    /// Canonical opened fd (server-owned).
    pub fn fd(&self) -> &OwnedFd {
        &self.fd
    }
}

impl BlockDevice for RawFileBlockDevice {
    fn name(&self) -> &BlockDeviceName {
        &self.name
    }

    fn logical_block_size(&self) -> LogicalBlockSize {
        self.config.logical_block_size
    }

    fn physical_block_exponent(&self) -> u8 {
        self.physical_block_exponent
    }

    fn rotation_rate(&self) -> RotationRate {
        self.config.rotation_rate
    }

    fn layer_fds(&self) -> &[OwnedFd] {
        std::slice::from_ref(&self.fd)
    }

    fn backend_kind(&self) -> BlockDeviceBackendKind {
        BlockDeviceBackendKind::RawFile
    }

    fn provisioning(&self) -> Provisioning {
        self.config.provisioning
    }

    fn punch_holes(&self) -> Option<bool> {
        self.punch_holes
    }

    fn direct(&self) -> bool {
        self.config.direct
    }

    fn read_only(&self) -> bool {
        self.config.read_only
    }

    fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes.load(Ordering::Relaxed)
    }

    /// The size of the file the descriptor holds, not of the path, which
    /// may name another file by now (ADR-0131).
    fn rescan_capacity(&self) -> Result<u64, Error> {
        let file = std::fs::File::from(self.fd.try_clone().map_err(Error::Io)?);
        let bytes = file.metadata().map_err(Error::Io)?.len();
        let bytes = rescanned_capacity(&self.name, bytes, self.config.logical_block_size)?;
        self.capacity_bytes.store(bytes, Ordering::Relaxed);
        Ok(bytes)
    }

    fn path(&self) -> &Path {
        &self.config.path
    }

    fn lost_flag(&self) -> Option<&Arc<LostFlag>> {
        Some(&self.lost)
    }

    fn writeback(&self) -> Option<&Arc<Writeback>> {
        Some(&self.writeback)
    }

    fn probe_lost(&self) -> bool {
        probe_files(&self.lost, &self.name, self.layer_fds())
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
        debug_assert!(scratch.is_none(), "Raw File has no scratch region");
        Ok(raw_file_transfer(fds, offset, buf, len, false))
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
        debug_assert!(scratch.is_none(), "Raw File has no scratch region");
        Ok(raw_file_transfer(fds, offset, buf, len, true))
    }

    fn begin_flush(
        &self,
        _ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        debug_assert!(scratch.is_none(), "Raw File has no scratch region");
        let transfer = RawFileFlush {
            fds: Rc::clone(fds),
            fsync: self.writeback.arrive(),
        };
        Ok(Box::new(transfer))
    }

    fn begin_unmap(
        &self,
        _ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        len: u64,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        debug_assert!(scratch.is_none(), "Raw File has no scratch region");
        let transfer = RawFileUnmap {
            fds: Rc::clone(fds),
            offset,
            len,
            mode: unmap_mode(self.punch_holes.unwrap_or(true)),
            armed: false,
        };
        Ok(Box::new(transfer))
    }

    /// A Raw File asks its filesystem where the holes are (ADR-0114).
    #[allow(clippy::too_many_arguments)]
    fn begin_lba_status(
        &self,
        _ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        capacity_bytes: u64,
        ask: LbaStatusAsk,
        buf: Buffer,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        debug_assert!(scratch.is_none(), "Raw File has no scratch region");
        Ok(Box::new(RawFileLbaStatus {
            fds: Rc::clone(fds),
            offset,
            capacity: capacity_bytes,
            block_size: u64::from(self.config.logical_block_size),
            ask,
            buffer: Some(buf),
        }))
    }
}

/// A look at the Raw File's holes with `lseek`, which has no ring operation,
/// so it runs on the first poll.
struct RawFileLbaStatus {
    fds: Rc<[OwnedFd]>,
    offset: u64,
    capacity: u64,
    block_size: u64,
    ask: LbaStatusAsk,
    buffer: Option<Buffer>,
}

impl MediumTransfer for RawFileLbaStatus {
    fn poll(&mut self, _ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        if done.is_some() {
            return Err(Error::InvalidIo(
                "a Raw File LBA status scan has no operation".into(),
            ));
        }
        let fd = first_fd(&self.fds)?;
        let buffer = self
            .buffer
            .as_mut()
            .ok_or_else(|| Error::InvalidIo("Raw File LBA status scan has no buffer".into()))?
            .as_mut_slice();
        let mut log = ExtentLog::new(self.ask, self.block_size, self.offset, buffer.len());
        let end = self.capacity;
        let mut at = self.offset;
        while at < end && !log.is_full() {
            // No data at or after `at` is a hole to the end of the file.
            let data = seek(fd, at, libc::SEEK_DATA)?.unwrap_or(end).min(end);
            if data > at {
                log.add(buffer, data - at, LbaState::Deallocated);
                at = data;
                continue;
            }
            let hole = seek(fd, at, libc::SEEK_HOLE)?.unwrap_or(end).min(end);
            // `at` holds data, so the next hole is past it.
            let hole = if hole > at { hole } else { end };
            log.add(buffer, hole - at, LbaState::Mapped);
            at = hole;
        }
        log.finish(buffer);
        Ok(TransferStep::Finished)
    }

    fn take_all(&mut self) -> Buffers {
        self.buffer.take().into()
    }
}

/// `lseek` of `fd` to the next data or hole at or after `offset`, or None
/// when `ENXIO` says there is none.
fn seek(fd: std::os::fd::RawFd, offset: u64, whence: libc::c_int) -> Result<Option<u64>, Error> {
    let at = libc::off_t::try_from(offset)
        .map_err(|_| Error::InvalidIo(format!("offset {offset} does not fit in off_t")))?;
    // SAFETY: `fd` is open for the whole call, since the transfer holds the
    // Target's duplicate; `lseek` takes plain integers and reads no memory.
    let found = unsafe { libc::lseek(fd, at, whence) };
    if found >= 0 {
        return Ok(Some(found as u64));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENXIO) {
        return Ok(None);
    }
    Err(Error::Io(error))
}

/// A read or write of a range `BufferedIO` checked.
fn raw_file_transfer(
    fds: &Rc<[OwnedFd]>,
    offset: u64,
    buf: Buffer,
    len: usize,
    write: bool,
) -> Box<dyn MediumTransfer> {
    debug_assert!(len > 0 && len <= buf.len(), "BufferedIO checks the length");
    Box::new(RawFileTransfer {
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

/// One flush of the Raw File: an fsync of it, run behind the device's gate
/// (ADR-0124).
struct RawFileFlush {
    fds: Rc<[OwnedFd]>,
    fsync: GatedFsync,
}

impl MediumTransfer for RawFileFlush {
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

/// One punch-hole or zero-range of the Raw File.
struct RawFileUnmap {
    fds: Rc<[OwnedFd]>,
    offset: u64,
    len: u64,
    /// The `fallocate` mode.
    mode: i32,
    armed: bool,
}

impl MediumTransfer for RawFileUnmap {
    fn poll(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        if let Some(done) = done {
            done.value.map_err(Error::Io)?;
            return Ok(TransferStep::Finished);
        }
        if self.armed {
            return Err(Error::InvalidIo(
                "Raw File unmap was already submitted".into(),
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
struct RawFileTransfer {
    fds: Rc<[OwnedFd]>,
    span: Span,
    buffer: Option<Buffer>,
}

impl MediumTransfer for RawFileTransfer {
    fn poll(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        if let Some(done) = done {
            self.absorb(done)?;
            if self.span.left == 0 {
                return Ok(TransferStep::Finished);
            }
        }
        let fd = first_fd(&self.fds)?;
        let Some(buffer) = self.buffer.take() else {
            return Err(Error::InvalidIo(
                "Raw File transfer is missing its buffer".into(),
            ));
        };
        Ok(TransferStep::Pending(self.span.submit(ring, fd, buffer)?))
    }

    fn take_all(&mut self) -> Buffers {
        self.buffer.take().into()
    }
}

impl RawFileTransfer {
    fn absorb(&mut self, done: Completion) -> Result<(), Error> {
        let Completion { value, buffer } = done;
        if buffer.is_some() {
            self.buffer = buffer;
        }
        let transferred = value.map_err(Error::Io)?;
        self.span.advance(transferred)?;
        Ok(())
    }
}

/// The same path check, and messages, as a QCOW2 Overlay gets.
fn validate_raw_file_path(path: &Path) -> Result<(), Error> {
    match riscsi_qcow2::check_image_path(path) {
        Ok(_) => Ok(()),
        Err(riscsi_qcow2::Error::NotFound(path)) => {
            Err(Error::NotFound(path.display().to_string()))
        }
        Err(riscsi_qcow2::Error::InvalidPath(message)) if is_block_device(path) => Err(
            Error::InvalidPath(format!("{message}; use backend host_block_device")),
        ),
        Err(riscsi_qcow2::Error::InvalidPath(message)) => Err(Error::InvalidPath(message)),
        Err(riscsi_qcow2::Error::Io(error)) => Err(Error::Io(error)),
        Err(error) => Err(Error::Qcow2(error)),
    }
}

/// Whether `path` names a block special file, which the Host Block Device
/// backend serves.
fn is_block_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;

    std::fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_block_device())
}

/// Refuse a logical block size that is not a multiple of both alignments.
///
/// Every transfer starts on a logical block and is whole blocks long, and a
/// medium buffer is aligned to the greatest power of two that divides its
/// size, a multiple of the block size. Both alignments are powers of two, so
/// a block size that both divide keeps every transfer aligned.
pub(crate) fn check_direct_alignment(
    size: LogicalBlockSize,
    alignment: DirectIoAlignment,
) -> Result<(), String> {
    alignment.check("logical_block_size", u64::from(size.get()))
}

fn raw_file_open_options(direct: bool, read_only: bool) -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true).write(!read_only);
    if direct {
        options.custom_flags(libc::O_DIRECT);
    }
    options
}

#[cfg(test)]
mod tests;
