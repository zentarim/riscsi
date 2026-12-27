//! QCOW2 Block Device backend.

use std::io;
use std::ops::Range;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Waker;
use std::time::Duration;

use log::{debug, warn};
use riscsi_qcow2::{
    ClusterView, Discard, FlushWrite, Freed, Hold, LayerFormat, MetaId, OpenOptions, Qcow2Image,
    Release, Reservation, Reserve, SpanView,
};
use uring::{Buffer, Buffers, Completion, IORing, OpFut};

use crate::block_device_api::{
    BlockDevice, BlockDeviceBackendKind, LogicalBlockSize, Provisioning, RotationRate,
    named_physical_block_exponent, served_punch_holes,
};
use crate::error::Error;
use crate::identity::BlockDeviceName;
use crate::lba_status::{ExtentLog, LbaState, LbaStatusAsk};
use crate::lost::{LostFlag, probe_files};
use crate::page_cache::drop_cached_pages;
use crate::transfer::{MediumTransfer, Span, TransferStep, first_fd, unmap_mode};
use crate::writeback::{GateStep, GatedFsync, Writeback};

/// The longest a transfer sleeps on a claimed guest cluster, or on freed
/// clusters that are not free to reuse yet. The end of what it waits for
/// wakes it sooner; this only bounds a wake that never comes.
const WAIT_FALLBACK: Duration = Duration::from_millis(10);

/// The largest default L2 cache, QEMU's `DEFAULT_L2_CACHE_MAX_SIZE` on Linux
/// (ADR-0084).
pub const DEFAULT_L2_CACHE_MAX: u64 = 32 * 1024 * 1024;

/// The fewest L2 tables the cache holds, QEMU's `MIN_L2_CACHE_SIZE`.
const MIN_L2_TABLES: u64 = 2;

/// The fewest refcount blocks the cache holds, QEMU's
/// `MIN_REFCOUNT_CACHE_SIZE`, which is also the default.
const MIN_REFCOUNT_BLOCKS: u64 = 4;

/// Configuration for a QCOW2 Block Device (one image file per Block Device; ADR-0010).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qcow2BlockDeviceConfig {
    pub path: PathBuf,
    /// SCSI logical block size; defaults to 512.
    pub logical_block_size: LogicalBlockSize,
    /// Physical block size in bytes; `None` reports the logical block size,
    /// whatever the Cluster size (ADR-0132).
    pub physical_block_size: Option<u64>,
    /// MEDIUM ROTATION RATE; defaults to not reported (ADR-0133).
    pub rotation_rate: RotationRate,
    pub provisioning: Provisioning,
    /// Punch the clusters an unmap frees out of the Overlay file; `None`
    /// does (ADR-0150).
    pub punch_holes: Option<bool>,
    /// Bytes of L2 tables cached across all Layers; `None` takes the default.
    pub l2_cache_size: Option<u64>,
    /// Bytes of Overlay refcount blocks cached; `None` takes the default.
    pub refcount_cache_size: Option<u64>,
    /// Open the Overlay read-only too, so nothing alters the image.
    pub read_only: bool,
    /// Open every file of the chain with `O_DIRECT`; the default is
    /// buffered (`false`). Each file's direct I/O alignment must then suit
    /// the logical block size and the clusters of the Layers above it.
    pub direct: bool,
    /// Guess the Backing format of a Layer that records none from the
    /// extension of the Backing file's name; the default is to refuse such
    /// a Layer (`false`, ADR-0145).
    pub guess_backing_format: bool,
}

impl Qcow2BlockDeviceConfig {
    /// Build config with the default logical block size.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            logical_block_size: LogicalBlockSize::DEFAULT,
            physical_block_size: None,
            rotation_rate: RotationRate::NOT_REPORTED,
            provisioning: Provisioning::default(),
            punch_holes: None,
            l2_cache_size: None,
            refcount_cache_size: None,
            read_only: false,
            direct: false,
            guess_backing_format: false,
        }
    }

    /// Cap the L2 tables cached across all Layers, in bytes.
    pub fn with_l2_cache_size(mut self, bytes: u64) -> Self {
        self.l2_cache_size = Some(bytes);
        self
    }

    /// Cap the Overlay refcount blocks cached, in bytes.
    pub fn with_refcount_cache_size(mut self, bytes: u64) -> Self {
        self.refcount_cache_size = Some(bytes);
        self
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

    /// Choose whether an unmap punches the clusters it frees.
    pub fn with_punch_holes(mut self, punch_holes: bool) -> Self {
        self.punch_holes = Some(punch_holes);
        self
    }

    /// Choose whether the Overlay is opened read-only.
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Choose whether every file of the chain is opened for direct I/O.
    pub fn with_direct(mut self, direct: bool) -> Self {
        self.direct = direct;
        self
    }

    /// Choose whether a Layer that records no Backing format has one
    /// guessed from the Backing file's name.
    pub fn with_guess_backing_format(mut self, guess: bool) -> Self {
        self.guess_backing_format = guess;
        self
    }
}

/// QCOW2-backed Block Device.
/// How many bytes of QCOW2 metadata a Block Device caches (ADR-0084).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataCacheSizes {
    /// L2 tables of every Layer.
    pub l2: u64,
    /// Refcount blocks of the Overlay.
    pub refcount: u64,
}

impl MetadataCacheSizes {
    /// Apply `config` to `image`, taking QEMU's default for an option left
    /// out and refusing one below QEMU's minimum.
    fn resolve(image: &Qcow2Image, config: &Qcow2BlockDeviceConfig) -> Result<Self, Error> {
        let min_l2 = MIN_L2_TABLES * image.largest_cluster_size();
        let min_refcount = MIN_REFCOUNT_BLOCKS * image.cluster_size();
        let l2 = match config.l2_cache_size {
            Some(bytes) if bytes < min_l2 => {
                return Err(Error::InvalidOption(format!(
                    "l2_cache_size {bytes} is below {MIN_L2_TABLES} L2 tables, {min_l2} bytes"
                )));
            }
            Some(bytes) => bytes,
            None => {
                let mut clusters = Vec::new();
                for layer in 0..image.layer_count() {
                    if let LayerFormat::Qcow2 { cluster_size } = image.layer_format(layer)? {
                        clusters.push(cluster_size);
                    }
                }
                default_l2_cache(full_l2_coverage(image.virtual_size(), &clusters), min_l2)
            }
        };
        let refcount = match config.refcount_cache_size {
            Some(bytes) if bytes < min_refcount => {
                return Err(Error::InvalidOption(format!(
                    "refcount_cache_size {bytes} is below {MIN_REFCOUNT_BLOCKS} refcount \
                     blocks, {min_refcount} bytes"
                )));
            }
            Some(bytes) => bytes,
            None => min_refcount,
        };
        Ok(Self { l2, refcount })
    }
}

/// Bytes of L2 tables that map `virtual_size` bytes in QCOW2 Layers with
/// these cluster sizes, each Layer's tables rounded up to whole clusters as
/// QEMU's `read_cache_sizes` does.
fn full_l2_coverage(virtual_size: u64, cluster_sizes: &[u64]) -> u64 {
    cluster_sizes
        .iter()
        .map(|&cluster_size| {
            (virtual_size.div_ceil(cluster_size) * 8).next_multiple_of(cluster_size)
        })
        .fold(0, u64::saturating_add)
}

/// QEMU's default L2 cache: the whole disk up to [`DEFAULT_L2_CACHE_MAX`],
/// and never below the minimum.
fn default_l2_cache(coverage: u64, min_l2: u64) -> u64 {
    coverage.min(DEFAULT_L2_CACHE_MAX).max(min_l2)
}

#[derive(Debug)]
pub struct Qcow2BlockDevice {
    name: BlockDeviceName,
    logical_block_size: LogicalBlockSize,
    physical_block_exponent: u8,
    rotation_rate: RotationRate,
    provisioning: Provisioning,
    punch_holes: Option<bool>,
    /// Set while unmaps punch: cleared once the Overlay's filesystem turns
    /// out not to support it.
    punching: Arc<AtomicBool>,
    read_only: bool,
    direct: bool,
    guess_backing_format: bool,
    cache: MetadataCacheSizes,
    image: Arc<Qcow2Image>,
    layers: Vec<OwnedFd>,
    /// Set once the filesystem under one Layer is found gone (ADR-0109).
    lost: Arc<LostFlag>,
    writeback: Arc<Writeback>,
}

impl Qcow2BlockDevice {
    /// Open a QCOW2 image and every Layer below it, repairing a dirty one
    /// unless it is opened read-only.
    pub fn open(name: BlockDeviceName, config: Qcow2BlockDeviceConfig) -> Result<Self, Error> {
        debug!(
            "opening qcow2 block device: block_device={} path={} direct={} read_only={} \
             guess_backing_format={}",
            name.as_str(),
            config.path.display(),
            config.direct,
            config.read_only,
            config.guess_backing_format
        );
        let physical_block_exponent = match config.physical_block_size {
            Some(bytes) => named_physical_block_exponent(config.logical_block_size, bytes)?,
            None => 0,
        };
        let punch_holes = served_punch_holes(
            config.provisioning,
            config.punch_holes,
            "use provisioning thin",
        )?;
        let options = OpenOptions {
            write: !config.read_only,
            direct: config.direct,
            logical_block_size: u64::from(config.logical_block_size),
            guess_backing_format: config.guess_backing_format,
        };
        let (image, files, guesses) = Qcow2Image::open_with_guesses(&config.path, options)?;
        for guess in guesses {
            warn!(
                "guessed a backing format: block_device={} layer={} backing_file={} format={}; \
                 record it with `qemu-img rebase -u -F {}`",
                name.as_str(),
                guess.layer,
                guess.name,
                guess.format.as_str(),
                guess.format.as_str()
            );
        }
        let cache = MetadataCacheSizes::resolve(&image, &config)?;
        image.limit_l2_cache(cache.l2);
        image.limit_refcount_cache(cache.refcount);
        let layers: Vec<OwnedFd> = files.into_iter().map(OwnedFd::from).collect();
        // Nothing writes a Backing file, so only the Overlay's pages matter.
        if config.direct
            && !config.read_only
            && let Some(overlay) = layers.first()
        {
            drop_cached_pages(&name, overlay);
        }
        Ok(Self {
            name,
            logical_block_size: config.logical_block_size,
            physical_block_exponent,
            rotation_rate: config.rotation_rate,
            provisioning: config.provisioning,
            punch_holes,
            punching: Arc::new(AtomicBool::new(punch_holes == Some(true))),
            read_only: config.read_only,
            direct: config.direct,
            guess_backing_format: config.guess_backing_format,
            cache,
            image: Arc::new(image),
            layers,
            lost: Arc::default(),
            writeback: Arc::default(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        guest: Option<Buffer>,
        scratch: Option<Buffer>,
        first: Phase,
        guest_at: u64,
        end: u64,
    ) -> Result<Qcow2Transfer, Error> {
        let Some(scratch) = scratch else {
            if let Some(guest) = guest {
                ring.give_back(guest);
            }
            return Err(Error::InvalidIo(
                "qcow2 transfer requires a scratch buffer".into(),
            ));
        };
        if scratch.len() < self.image.largest_cluster_size() as usize {
            ring.give_back(scratch);
            if let Some(guest) = guest {
                ring.give_back(guest);
            }
            return Err(Error::InvalidIo(
                "scratch buffer is smaller than the largest cluster".into(),
            ));
        }
        Ok(Qcow2Transfer {
            image: Arc::clone(&self.image),
            writeback: Arc::clone(&self.writeback),
            gated: None,
            fds: Rc::clone(fds),
            guest: guest_at,
            end,
            dest_off: 0,
            guest_buf: guest,
            scratch: Some(scratch),
            phase: first,
            layer: 0,
            fill_layer: 1,
            fill_at: 0,
            inflight: None,
            flush: Vec::new(),
            flush_at: 0,
            free_mark: None,
            freed: None,
            resume: None,
            made_room: false,
            reserved: None,
            claimed: None,
            held: None,
            punch: None,
            sleeping: false,
            scheduled: None,
        })
    }
}

impl BlockDevice for Qcow2BlockDevice {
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

    fn capacity_bytes(&self) -> u64 {
        self.image.virtual_size()
    }

    fn path(&self) -> &Path {
        self.image.path()
    }

    fn scratch_bytes(&self) -> Option<usize> {
        Some(self.image.largest_cluster_size() as usize)
    }

    fn unmap_granularity_blocks(&self) -> u64 {
        (self.image.cluster_size() / u64::from(self.logical_block_size)).max(1)
    }

    fn reported_unmap_granularity_blocks(&self) -> u32 {
        // A cluster holds at most 2 MiB, so 4096 blocks of 512 bytes.
        u32::try_from(self.unmap_granularity_blocks()).unwrap_or(u32::MAX)
    }

    fn layer_fds(&self) -> &[OwnedFd] {
        &self.layers
    }

    fn backend_kind(&self) -> BlockDeviceBackendKind {
        BlockDeviceBackendKind::Qcow2
    }

    fn provisioning(&self) -> Provisioning {
        self.provisioning
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn punch_holes(&self) -> Option<bool> {
        self.punch_holes
    }

    fn direct(&self) -> bool {
        self.direct
    }

    fn needs_flush(&self) -> bool {
        self.image.is_dirty()
    }

    fn guess_backing_format(&self) -> Option<bool> {
        Some(self.guess_backing_format)
    }

    fn metadata_cache(&self) -> Option<MetadataCacheSizes> {
        Some(self.cache)
    }

    fn lost_flag(&self) -> Option<&Arc<LostFlag>> {
        Some(&self.lost)
    }

    fn writeback(&self) -> Option<&Arc<Writeback>> {
        Some(&self.writeback)
    }

    fn probe_lost(&self) -> bool {
        probe_files(&self.lost, &self.name, &self.layers)
    }

    fn begin_read(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        buf: Buffer,
        len: usize,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        debug_assert!(len > 0 && len <= buf.len(), "BufferedIO checks the length");
        let end = offset + len as u64;
        let transfer = self.start(ring, fds, Some(buf), scratch, Phase::Read, offset, end)?;
        Ok(Box::new(transfer))
    }

    fn begin_write(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        buf: Buffer,
        len: usize,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        debug_assert!(len > 0 && len <= buf.len(), "BufferedIO checks the length");
        let end = offset + len as u64;
        let transfer = self.start(ring, fds, Some(buf), scratch, Phase::Write, offset, end)?;
        Ok(Box::new(transfer))
    }

    fn begin_flush(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        let mut transfer = self.start(ring, fds, None, scratch, Phase::FlushNext, 0, 0)?;
        match self.image.pending_flush() {
            Ok(writes) => {
                transfer.flush = writes;
                transfer.free_mark = Some(self.image.flush_mark());
            }
            Err(err) => {
                for buffer in transfer.take_all() {
                    ring.give_back(buffer);
                }
                return Err(Error::Qcow2(err));
            }
        }
        Ok(Box::new(transfer))
    }

    fn begin_unmap(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        len: u64,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        let (start, end) = (offset, offset + len);
        // A range that covers no whole cluster deallocates nothing, and its
        // transfer finishes on the first poll.
        let (guest_at, span_end) = discard_bounds(
            self.image.cluster_size(),
            self.image.virtual_size(),
            start,
            end,
        )
        .unwrap_or((0, 0));
        let mut transfer =
            self.start(ring, fds, None, scratch, Phase::Unmap, guest_at, span_end)?;
        if self.punching.load(Ordering::Relaxed) {
            transfer.punch = Some(Box::new(Punch::new(Arc::clone(&self.punching))));
        }
        Ok(Box::new(Qcow2Unmap(transfer)))
    }

    /// QCOW2 reads its cluster map through every Layer (ADR-0114), to the
    /// virtual size, which a rescan never changes (ADR-0131).
    #[allow(clippy::too_many_arguments)]
    fn begin_lba_status(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        _capacity_bytes: u64,
        ask: LbaStatusAsk,
        buf: Buffer,
        scratch: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        let scratch = match scratch {
            Some(scratch) if scratch.len() >= self.image.largest_cluster_size() as usize => scratch,
            short => {
                ring.give_back(buf);
                if let Some(scratch) = short {
                    ring.give_back(scratch);
                }
                return Err(Error::InvalidIo(
                    "qcow2 LBA status needs a scratch buffer of the largest cluster".into(),
                ));
            }
        };
        let log = ExtentLog::new(ask, u64::from(self.logical_block_size), offset, buf.len());
        Ok(Box::new(Qcow2LbaStatus {
            image: Arc::clone(&self.image),
            fds: Rc::clone(fds),
            guest: offset,
            end: self.image.virtual_size(),
            log: Some(log),
            buffer: Some(buf),
            scratch: Some(scratch),
            loading: None,
        }))
    }
}

/// A look at the QCOW2 cluster map from the Overlay down. It reads an L2
/// table that is not cached through scratch, until it has found an extent
/// to report; after that it ends before any further read, so one command
/// costs little however large the image (ADR-0114).
struct Qcow2LbaStatus {
    image: Arc<Qcow2Image>,
    fds: Rc<[OwnedFd]>,
    /// Guest offset of the next byte to look at.
    guest: u64,
    end: u64,
    /// Taken when the scan writes its end.
    log: Option<ExtentLog>,
    buffer: Option<Buffer>,
    scratch: Option<Buffer>,
    /// The L2 table read in flight: its Layer, its host offset, and what is
    /// left of it.
    loading: Option<(usize, u64, Span)>,
}

/// Where the next guest bytes stand, through every Layer.
enum Resolved {
    /// Layer `layer` has its L2 table at `host_offset` uncached.
    NeedL2 {
        layer: usize,
        host_offset: u64,
    },
    Run {
        len: u64,
        state: LbaState,
    },
}

impl MediumTransfer for Qcow2LbaStatus {
    fn poll(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        if let Some(done) = done
            && let Some(op) = self.land(ring, done)?
        {
            return Ok(TransferStep::Pending(op));
        }
        self.scan(ring)
    }

    fn take_all(&mut self) -> Buffers {
        self.buffer
            .take()
            .into_iter()
            .chain(self.scratch.take())
            .collect()
    }
}

impl Qcow2LbaStatus {
    fn scan(&mut self, ring: &IORing) -> Result<TransferStep, Error> {
        loop {
            let full = self.log.as_ref().is_none_or(ExtentLog::is_full);
            if self.guest >= self.end || full {
                return self.finish();
            }
            match self.resolve()? {
                Resolved::NeedL2 { layer, host_offset } => {
                    if self.log.as_ref().is_some_and(ExtentLog::found) {
                        return self.finish();
                    }
                    return self
                        .load(ring, layer, host_offset)
                        .map(TransferStep::Pending);
                }
                Resolved::Run { len, state } => {
                    let (Some(log), Some(buffer)) = (self.log.as_mut(), self.buffer.as_mut())
                    else {
                        return Err(no_scan_state());
                    };
                    log.add(buffer.as_mut_slice(), len, state);
                    self.guest += len;
                }
            }
        }
    }

    /// The state of the guest bytes at `guest`: a Zero cluster or a hole in
    /// every Layer is deallocated, and the first Layer that holds the bytes
    /// makes them mapped.
    fn resolve(&self) -> Result<Resolved, Error> {
        let mut len = self.end - self.guest;
        for layer in 0..self.image.layer_count() {
            let (view, run) = self
                .image
                .resolve_span(layer, self.guest)
                .map_err(Error::Qcow2)?;
            let state = match view {
                SpanView::NeedL2 { host_offset } => {
                    return Ok(Resolved::NeedL2 { layer, host_offset });
                }
                SpanView::Hole => {
                    len = len.min(run);
                    continue;
                }
                SpanView::Zero => LbaState::Deallocated,
                SpanView::Allocated => LbaState::Mapped,
            };
            return Ok(Resolved::Run {
                len: len.min(run),
                state,
            });
        }
        if len == 0 {
            return Err(Error::InvalidIo("qcow2 map run is empty".into()));
        }
        Ok(Resolved::Run {
            len,
            state: LbaState::Deallocated,
        })
    }

    /// Read the L2 table of `layer` at `host_offset` into scratch.
    fn load(
        &mut self,
        ring: &IORing,
        layer: usize,
        host_offset: u64,
    ) -> Result<OpFut<Completion>, Error> {
        let LayerFormat::Qcow2 { cluster_size } =
            self.image.layer_format(layer).map_err(Error::Qcow2)?
        else {
            return Err(Error::InvalidIo(format!(
                "qcow2 layer {layer} is a raw-format Backing file"
            )));
        };
        let span = Span {
            position: host_offset,
            buf_off: 0,
            left: cluster_size as usize,
            write: false,
        };
        self.loading = Some((layer, host_offset, span));
        self.submit(ring, layer, span)
    }

    fn submit(
        &mut self,
        ring: &IORing,
        layer: usize,
        span: Span,
    ) -> Result<OpFut<Completion>, Error> {
        let fd = self
            .fds
            .get(layer)
            .ok_or_else(|| Error::InvalidIo(format!("qcow2 layer {layer} has no descriptor")))?
            .as_raw_fd();
        let scratch = self
            .scratch
            .take()
            .ok_or_else(|| Error::InvalidIo("qcow2 LBA status has no scratch".into()))?;
        span.submit(ring, fd, scratch)
    }

    /// An L2 read completed: cache the table, or return the read of the
    /// rest of a short one.
    fn land(
        &mut self,
        ring: &IORing,
        done: Completion,
    ) -> Result<Option<OpFut<Completion>>, Error> {
        let Completion { value, buffer } = done;
        let (layer, host_offset, mut span) = self
            .loading
            .take()
            .ok_or_else(|| Error::InvalidIo("qcow2 LBA status completion with no read".into()))?;
        self.scratch = Some(
            buffer.ok_or_else(|| Error::InvalidIo("qcow2 completion returned no buffer".into()))?,
        );
        let transferred = value.map_err(Error::Io)?;
        if !span.advance(transferred)? {
            self.loading = Some((layer, host_offset, span));
            return self.submit(ring, layer, span).map(Some);
        }
        let LayerFormat::Qcow2 { cluster_size } =
            self.image.layer_format(layer).map_err(Error::Qcow2)?
        else {
            return Err(no_scan_state());
        };
        let len = cluster_size as usize;
        let scratch = self.scratch.as_ref().ok_or_else(no_scan_state)?;
        let table = scratch
            .as_slice()
            .get(..len)
            .ok_or_else(|| Error::InvalidIo("qcow2 L2 table does not fit in scratch".into()))?;
        self.image
            .store_l2(layer, host_offset, table)
            .map_err(Error::Qcow2)?;
        Ok(None)
    }

    fn finish(&mut self) -> Result<TransferStep, Error> {
        let (Some(log), Some(buffer)) = (self.log.take(), self.buffer.as_mut()) else {
            return Err(no_scan_state());
        };
        log.finish(buffer.as_mut_slice());
        Ok(TransferStep::Finished)
    }
}

fn no_scan_state() -> Error {
    Error::InvalidIo("qcow2 LBA status scan has ended".into())
}

#[derive(Clone, Copy)]
enum Phase {
    /// Resolve the next guest chunk and read it.
    Read,
    /// Resolve the next guest chunk and write it.
    Write,
    /// Deallocate the next whole cluster.
    Unmap,
    Fill,
    Publish,
    FlushNext,
    /// The fsync that keeps refcounts on disk ahead of the map.
    Barrier,
    /// The map of the flush is on disk: drop the refcounts its discards
    /// freed.
    Release,
    /// The overlay fsync that ends a flush is in flight.
    Syncing,
    Done,
}

enum Sent {
    Guest,
    Scratch,
}

struct Inflight {
    sent: Sent,
    layer: usize,
    /// File offset of the original step. Short resumes do not change it.
    origin: u64,
    span: Span,
    /// Guest bytes this completion advances, once the span is done.
    advance: u64,
    /// The metadata this read loads, and the phase to return to after it.
    load: Option<(Load, Phase)>,
    /// Zero this part of scratch after a short read of a raw-format Backing
    /// file.
    zero_tail: Option<Range<usize>>,
    /// The flush write this completion lands, and its generation.
    meta: Option<(MetaId, u64)>,
}

/// Metadata a transfer reads into scratch and hands to the image.
#[derive(Clone, Copy)]
enum Load {
    L2,
    /// An Overlay refcount block, from the read's origin.
    Refcount,
}

struct Qcow2Transfer {
    image: Arc<Qcow2Image>,
    /// The Target's duplicates of every layer, overlay first.
    fds: Rc<[OwnedFd]>,
    guest: u64,
    end: u64,
    dest_off: usize,
    guest_buf: Option<Buffer>,
    scratch: Option<Buffer>,
    phase: Phase,
    layer: usize,
    fill_layer: usize,
    /// Guest offset of the next piece of the Overlay cluster to fill.
    fill_at: u64,
    inflight: Option<Inflight>,
    flush: Vec<FlushWrite>,
    flush_at: usize,
    /// Until the map of this flush is on disk: the generation it covers, so
    /// the refcounts its discards drop are written after it.
    free_mark: Option<u64>,
    /// The clusters this flush freed, until their refcounts are on disk.
    freed: Option<Freed>,
    /// A write or unmap that found no free cluster flushes to free the
    /// clusters discards unmapped, then goes on with this phase.
    resume: Option<Phase>,
    /// That flush ran and no allocation has succeeded since, so another
    /// would free nothing.
    made_room: bool,
    /// The Overlay cluster the guest bytes in flight are written to. It is
    /// linked when they land, and released if the transfer ends first.
    reserved: Option<Reservation>,
    /// The guest cluster this transfer allocates, held from its first step
    /// until it is linked or released, so no other write or unmap changes
    /// it meanwhile.
    claimed: Option<u64>,
    /// The operation in flight goes straight to or from a mapped Overlay
    /// cluster, which no allocation may take meanwhile.
    held: Option<Hold>,
    /// Of an unmap that punches: what it has unmapped and not freed yet.
    punch: Option<Box<Punch>>,
    /// The operation in flight is a sleep until what another transfer holds
    /// may have ended.
    sleeping: bool,
    scheduled: Option<OpFut<Completion>>,
    writeback: Arc<Writeback>,
    /// The barrier or final fsync of a flush, run behind the device's gate
    /// (ADR-0124).
    gated: Option<GatedFsync>,
}

/// The host clusters an unmap gives back to the host filesystem. Each one is
/// freed only once its punch has ended: freed earlier, another guest cluster
/// could take it and the punch would erase that cluster's bytes.
struct Punch {
    /// [`Qcow2BlockDevice::punching`].
    enabled: Arc<AtomicBool>,
    /// Unmapped clusters that adjoin in the Overlay file, for one punch.
    run: Range<u64>,
    /// The cluster that starts the run after it.
    next: Range<u64>,
    /// The operation in flight punches `run`.
    running: bool,
    /// The first punch that failed, other than for want of support.
    failed: Option<io::Error>,
}

impl Punch {
    fn new(enabled: Arc<AtomicBool>) -> Self {
        Self {
            enabled,
            run: 0..0,
            next: 0..0,
            running: false,
            failed: None,
        }
    }
}

/// An unmap: a [`Qcow2Transfer`] that also says when a punch failed and, when
/// it ends early, frees the clusters it has unmapped. Reads and writes do not
/// pay for either.
struct Qcow2Unmap(Qcow2Transfer);

impl MediumTransfer for Qcow2Unmap {
    fn poll(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        let Self(transfer) = self;
        let step = transfer.poll(ring, done);
        match step {
            Ok(TransferStep::Finished) => {
                let failed = transfer
                    .punch
                    .as_mut()
                    .and_then(|punch| punch.failed.take());
                Ok(failed.map_or(TransferStep::Finished, TransferStep::Unpunched))
            }
            Err(_) => {
                transfer.free_unmapped();
                step
            }
            Ok(_) => step,
        }
    }

    fn take_all(&mut self) -> Buffers {
        self.0.take_all()
    }

    fn abandon(&mut self, last: &io::Result<usize>) {
        self.0.abandon(last);
        self.0.free_unmapped();
    }
}

impl MediumTransfer for Qcow2Transfer {
    fn poll(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        let step = self.step(ring, done);
        if step.is_err() {
            // A failed step leaves nothing in flight.
            self.release();
        }
        step
    }

    fn take_all(&mut self) -> Buffers {
        let mut buffers = Buffers::new();
        if let Some(buffer) = self.guest_buf.take() {
            buffers.push(buffer);
        }
        if let Some(buffer) = self.scratch.take() {
            buffers.push(buffer);
        }
        buffers
    }

    fn abandon(&mut self, last: &io::Result<usize>) {
        if let Some(fsync) = self.gated.as_mut() {
            fsync.abandon(last);
        }
        self.release();
    }
}

impl Qcow2Transfer {
    fn step(&mut self, ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        if let Some(done) = done {
            if let Some(fsync) = self.gated.as_mut() {
                match fsync.advance(ring, &self.fds, Some(done))? {
                    GateStep::Pending(op) => return Ok(TransferStep::Pending(op)),
                    GateStep::Done => {
                        self.gated = None;
                        self.complete_sync()?;
                    }
                }
            } else {
                self.complete(done)?;
            }
        }
        loop {
            if matches!(self.phase, Phase::Done) {
                return Ok(TransferStep::Finished);
            }
            if self.inflight.is_some() {
                self.resubmit(ring)?;
            } else {
                self.kick(ring)?;
            }
            if let Some(id) = self.scheduled.take() {
                return Ok(TransferStep::Pending(id));
            }
        }
    }

    /// Claim the current guest cluster for an allocation. When another
    /// transfer holds it, this one sleeps and then looks again.
    fn claim(&mut self, ring: &IORing) -> Result<bool, Error> {
        // A refcount block read went between the claim and the reservation.
        if self.claimed.is_some() {
            return Ok(true);
        }
        if self.image.claim_guest(self.guest) {
            self.claimed = Some(self.guest);
            return Ok(true);
        }
        self.sleep_on_claim(ring);
        Ok(false)
    }

    /// Wait for another transfer's claim: sleep until it ends, then resolve
    /// again.
    fn sleep_on_claim(&mut self, ring: &IORing) {
        let guest = self.guest;
        self.sleep(ring, |image, waker| image.wait_guest(guest, waker));
    }

    /// Sleep until the waker given to `wait` wakes, or not at all when
    /// `wait` finds nothing to wait for.
    fn sleep(&mut self, ring: &IORing, wait: impl FnOnce(&Qcow2Image, &Waker) -> bool) {
        let (sleep, waker) = ring.wakeable_sleep(WAIT_FALLBACK);
        if !wait(&self.image, &waker) {
            waker.wake_by_ref();
        }
        self.scheduled = Some(sleep.into_completion());
        self.sleeping = true;
    }

    /// Let go of the claimed guest cluster and wake the transfers waiting
    /// for it.
    fn settle(&mut self) {
        if let Some(guest) = self.claimed.take() {
            self.image.settle_guest(guest);
        }
    }

    /// Set aside the Overlay cluster for the current guest cluster, or
    /// return `None` after starting what it waits for: the read of a
    /// refcount block, or a flush that makes room. The read lands in
    /// scratch, so the write resolves its cluster again after it, keeping
    /// its claim.
    fn reserve(&mut self, ring: &IORing) -> Result<Option<u64>, Error> {
        match self.image.reserve_guest(self.guest) {
            Ok(Reserve::Ready(reservation)) => {
                self.reserved = Some(reservation);
                self.made_room = false;
                Ok(Some(reservation.host()))
            }
            Ok(Reserve::NeedRefcount { host_offset }) => {
                self.read_refcount(ring, host_offset, Phase::Write)?;
                Ok(None)
            }
            Err(error) => {
                self.make_room(ring, error, Phase::Write)?;
                Ok(None)
            }
        }
    }

    /// No cluster was free. When discards unmapped clusters that a flush
    /// frees, run that flush and then `resume`. When freed clusters wait for
    /// a flush or a transfer in flight, sleep until that ends and then
    /// `resume`. Otherwise fail with `error`.
    fn make_room(
        &mut self,
        ring: &IORing,
        error: riscsi_qcow2::Error,
        resume: Phase,
    ) -> Result<(), Error> {
        if !matches!(error, riscsi_qcow2::Error::NoFreeCluster) {
            return Err(Error::Qcow2(error));
        }
        // The flush writes through scratch, so a filled cluster is filled
        // again, and the claim is taken again with it. A sleeper keeps no
        // claim either, since what it waits for may wait for that claim.
        if !self.made_room && self.image.has_frees() {
            self.settle();
            self.made_room = true;
            return self.flush_then(resume);
        }
        if self.image.awaits_reuse() {
            self.settle();
            // Another transfer may take the clusters this one waits for, so
            // it may flush again.
            self.made_room = false;
            self.phase = resume;
            self.sleep(ring, Qcow2Image::wait_reuse);
            return Ok(());
        }
        Err(Error::Qcow2(error))
    }

    /// Run the flush sequence, then go on with `resume`.
    fn flush_then(&mut self, resume: Phase) -> Result<(), Error> {
        self.flush = self.image.pending_flush().map_err(Error::Qcow2)?;
        self.flush_at = 0;
        self.free_mark = Some(self.image.flush_mark());
        self.resume = Some(resume);
        self.phase = Phase::FlushNext;
        Ok(())
    }

    /// When dirty metadata keeps a cache past its cap, flush it clean so the
    /// cache can evict it, then go on with `resume` (ADR-0084).
    fn trim_caches(&mut self, resume: Phase) -> Result<(), Error> {
        if !self.image.l2_cache_overfull() && !self.image.refcount_cache_overfull() {
            return Ok(());
        }
        self.flush_then(resume)
    }

    /// The operation on a mapped Overlay cluster has ended.
    fn let_go(&mut self) {
        if let Some(hold) = self.held.take() {
            self.image.let_go(hold);
        }
    }

    /// Give back a cluster whose guest bytes will not be linked, its claim,
    /// and the hold on a mapped one.
    fn release(&mut self) {
        self.let_go();
        if let Some(freed) = self.freed.take() {
            // The map no longer points at these clusters on disk, so a
            // reuse can at worst leak one if the refcount write was lost.
            self.image.reuse_freed(freed);
        }
        if let Some(reservation) = self.reserved.take()
            && let Err(error) = self.image.release_guest(reservation)
        {
            log::warn!("qcow2 reserved cluster was not released: {error}");
        }
        self.settle();
    }

    /// Advance the current phase: schedule one step, or move to the next phase.
    fn kick(&mut self, ring: &IORing) -> Result<(), Error> {
        match self.phase {
            Phase::Read => self.kick_read(ring),
            Phase::Write => self.kick_write(ring),
            Phase::Unmap => self.kick_unmap(ring),
            Phase::Fill => self.kick_fill(ring),
            Phase::Publish => self.kick_publish(ring),
            Phase::FlushNext => self.kick_flush(ring),
            Phase::Release => self.kick_release(ring),
            Phase::Barrier | Phase::Syncing => {
                Err(Error::InvalidIo("qcow2 fsync was already submitted".into()))
            }
            Phase::Done => Ok(()),
        }
    }

    fn kick_read(&mut self, ring: &IORing) -> Result<(), Error> {
        if self.guest >= self.end {
            self.phase = Phase::Done;
            return Ok(());
        }
        let chunk = self.chunk_through(self.layer)?;
        match self
            .image
            .resolve(self.layer, self.guest)
            .map_err(Error::Qcow2)?
        {
            ClusterView::NeedL2 { host_offset } => {
                self.read_l2(ring, self.layer, host_offset, Phase::Read)
            }
            ClusterView::Compressed => Err(compressed_cluster()),
            ClusterView::Zero => {
                self.zero_guest(chunk)?;
                self.advance(chunk as u64);
                self.layer = 0;
                Ok(())
            }
            ClusterView::Hole => {
                if self.layer + 1 < self.image.layer_count() {
                    self.layer += 1;
                    return Ok(());
                }
                self.zero_guest(chunk)?;
                self.advance(chunk as u64);
                self.layer = 0;
                Ok(())
            }
            ClusterView::Data { host_offset, .. } => {
                if self.layer == 0 && self.goes_past(chunk) {
                    return self.move_joined(ring, host_offset, chunk, false);
                }
                let (position, len) = self.data_span(self.layer, host_offset, self.guest, chunk)?;
                if len == 0 {
                    self.zero_guest(chunk)?;
                    self.advance(chunk as u64);
                    self.layer = 0;
                    return Ok(());
                }
                if len < chunk {
                    self.zero_guest_at(self.dest_off + len, chunk - len)?;
                }
                self.held = Some(self.image.hold());
                self.submit(
                    ring,
                    Inflight {
                        sent: Sent::Guest,
                        layer: self.layer,
                        origin: position,
                        span: Span {
                            position,
                            buf_off: self.dest_off,
                            left: len,
                            write: false,
                        },
                        advance: chunk as u64,
                        load: None,
                        zero_tail: None,
                        meta: None,
                    },
                )?;
                Ok(())
            }
        }
    }

    fn kick_write(&mut self, ring: &IORing) -> Result<(), Error> {
        if self.guest >= self.end {
            self.phase = Phase::Done;
            return Ok(());
        }
        let chunk = self.chunk()?;
        let in_cluster = self.image.offset_in_cluster(self.guest);
        let view = self.image.resolve(0, self.guest).map_err(Error::Qcow2)?;
        if matches!(view, ClusterView::Hole | ClusterView::Zero) && !self.claim(ring)? {
            return Ok(());
        }
        match view {
            ClusterView::NeedL2 { host_offset } => self.read_l2(ring, 0, host_offset, Phase::Write),
            ClusterView::Compressed => Err(compressed_cluster()),
            ClusterView::Hole | ClusterView::Zero
                if in_cluster == 0 && chunk as u64 == self.image.cluster_size() =>
            {
                // The guest bytes cover the new cluster, so nothing below
                // shows through and nothing is filled.
                let Some(host) = self.reserve(ring)? else {
                    return Ok(());
                };
                self.write_guest(ring, host, chunk)
            }
            ClusterView::Zero => {
                self.zero_scratch_cluster()?;
                self.phase = Phase::Publish;
                Ok(())
            }
            ClusterView::Data {
                host_offset,
                copied: true,
            } => {
                if self.goes_past(chunk) {
                    return self.move_joined(ring, host_offset, chunk, true);
                }
                self.held = Some(self.image.hold());
                self.write_guest(ring, host_offset + in_cluster, chunk)
            }
            ClusterView::Data { copied: false, .. } => {
                Err(Error::Qcow2(riscsi_qcow2::Error::shared_cluster()))
            }
            ClusterView::Hole => {
                self.fill_layer = 1;
                self.fill_at = self.guest - in_cluster;
                self.phase = Phase::Fill;
                Ok(())
            }
        }
    }

    /// Write the next `chunk` guest bytes straight to `position` in the
    /// Overlay.
    fn write_guest(&mut self, ring: &IORing, position: u64, chunk: usize) -> Result<(), Error> {
        self.submit(
            ring,
            Inflight {
                sent: Sent::Guest,
                layer: 0,
                origin: position,
                span: Span {
                    position,
                    buf_off: self.dest_off,
                    left: chunk,
                    write: true,
                },
                advance: chunk as u64,
                load: None,
                zero_tail: None,
                meta: None,
            },
        )
    }

    /// Fill the Overlay cluster in scratch from the Layers below, one piece
    /// at a time. A piece lies inside one cluster of every Layer it passes,
    /// so a Layer with smaller clusters splits the Overlay cluster.
    fn kick_fill(&mut self, ring: &IORing) -> Result<(), Error> {
        let cluster_guest = self.guest - self.image.offset_in_cluster(self.guest);
        let from = (self.fill_at - cluster_guest) as usize;
        let cluster = self.image.cluster_size() as usize;
        if self.fill_layer >= self.image.layer_count() {
            // No Backing file: the whole Overlay cluster starts as zeros.
            self.zero_scratch(from..cluster)?;
            self.phase = Phase::Publish;
            return Ok(());
        }
        if from >= cluster {
            self.phase = Phase::Publish;
            return Ok(());
        }
        let piece = self
            .image
            .room(self.fill_layer, self.fill_at)
            .map_err(Error::Qcow2)?;
        let len = piece as usize;
        match self
            .image
            .resolve(self.fill_layer, self.fill_at)
            .map_err(Error::Qcow2)?
        {
            ClusterView::NeedL2 { host_offset } => {
                // The L2 table lands in scratch, so the fill starts over.
                let layer = self.fill_layer;
                self.fill_at = cluster_guest;
                self.fill_layer = 1;
                self.read_l2(ring, layer, host_offset, Phase::Fill)
            }
            ClusterView::Compressed => Err(compressed_cluster()),
            ClusterView::Hole if self.fill_layer + 1 < self.image.layer_count() => {
                self.fill_layer += 1;
                Ok(())
            }
            ClusterView::Zero | ClusterView::Hole => {
                self.zero_scratch(from..from + len)?;
                self.next_fill_piece(piece);
                Ok(())
            }
            ClusterView::Data { host_offset, .. } => {
                let (position, readable) =
                    self.data_span(self.fill_layer, host_offset, self.fill_at, len)?;
                if readable == 0 {
                    self.zero_scratch(from..from + len)?;
                    self.next_fill_piece(piece);
                    return Ok(());
                }
                self.submit(
                    ring,
                    Inflight {
                        sent: Sent::Scratch,
                        layer: self.fill_layer,
                        origin: position,
                        span: Span {
                            position,
                            buf_off: from,
                            left: readable,
                            write: false,
                        },
                        advance: piece,
                        load: None,
                        zero_tail: (readable < len).then_some(from + readable..from + len),
                        meta: None,
                    },
                )?;
                Ok(())
            }
        }
    }

    fn next_fill_piece(&mut self, piece: u64) {
        self.fill_at += piece;
        self.fill_layer = 1;
    }

    fn kick_publish(&mut self, ring: &IORing) -> Result<(), Error> {
        self.merge_guest()?;
        let Some(host) = self.reserve(ring)? else {
            return Ok(());
        };
        let cluster = self.image.cluster_size() as usize;
        let chunk = self.chunk()?;
        self.submit(
            ring,
            Inflight {
                sent: Sent::Scratch,
                layer: 0,
                origin: host,
                span: Span {
                    position: host,
                    buf_off: 0,
                    left: cluster,
                    write: true,
                },
                advance: chunk as u64,
                load: None,
                zero_tail: None,
                meta: None,
            },
        )?;
        self.phase = Phase::Write;
        Ok(())
    }

    fn kick_flush(&mut self, ring: &IORing) -> Result<(), Error> {
        if self.flush_at >= self.flush.len() {
            self.start_fsync(ring)?;
            self.phase = Phase::Syncing;
            return Ok(());
        }
        let write = &mut self.flush[self.flush_at];
        if write.barrier {
            write.barrier = false;
            self.start_fsync(ring)?;
            self.phase = Phase::Barrier;
            return Ok(());
        }
        let (id, generation, offset, len) =
            (write.id, write.generation, write.offset, write.bytes.len());
        copy_to_scratch(&mut self.scratch, &write.bytes)?;
        self.submit(
            ring,
            Inflight {
                sent: Sent::Scratch,
                layer: 0,
                origin: offset,
                span: Span {
                    position: offset,
                    buf_off: 0,
                    left: len,
                    write: true,
                },
                advance: 0,
                load: None,
                zero_tail: None,
                meta: Some((id, generation)),
            },
        )?;
        self.flush_at += 1;
        Ok(())
    }

    fn kick_unmap(&mut self, ring: &IORing) -> Result<(), Error> {
        if self.guest >= self.end || self.guest >= self.image.virtual_size() {
            if !self.punch_run(ring)? {
                self.phase = Phase::Done;
            }
            return Ok(());
        }
        if self.image.is_claimed(self.guest) {
            // A write is allocating this cluster. Its link must not undo
            // the deallocation, so the unmap waits for it. That write may
            // itself wait for the clusters in hand.
            if !self.punch_run(ring)? {
                self.sleep_on_claim(ring);
            }
            return Ok(());
        }
        let discard = match self.image.discard_cluster(self.guest) {
            Ok(discard) => discard,
            // A zero cluster over a Backing file may need a new L2 table,
            // and a flush frees only clusters no longer in hand.
            Err(riscsi_qcow2::Error::NoFreeCluster) if self.punch_run(ring)? => return Ok(()),
            Err(error) => return self.make_room(ring, error, Phase::Unmap),
        };
        match discard {
            Discard::NeedL2 { host_offset } => self.read_l2(ring, 0, host_offset, Phase::Unmap),
            Discard::NeedRefcount { host_offset } => {
                self.read_refcount(ring, host_offset, Phase::Unmap)
            }
            Discard::Done { unmapped } => {
                self.made_room = false;
                let cluster = self.image.cluster_size();
                self.guest = self.guest.saturating_add(cluster);
                if let Some(host) = unmapped
                    && self.give_up(ring, host..host + cluster)?
                {
                    return Ok(());
                }
                self.trim_caches(Phase::Unmap)
            }
        }
    }

    /// Free the unmapped `cluster` of the Overlay file, once it has been
    /// punched if this unmap punches. True when a punch is now in flight.
    fn give_up(&mut self, ring: &IORing, cluster: Range<u64>) -> Result<bool, Error> {
        let Some(punch) = self.punch.as_mut() else {
            self.image.free_clusters(cluster);
            return Ok(false);
        };
        if punch.run.is_empty() {
            punch.run = cluster;
            return Ok(false);
        }
        if punch.run.end == cluster.start {
            punch.run.end = cluster.end;
            return Ok(false);
        }
        punch.next = cluster;
        self.punch_run(ring)
    }

    /// Punch the unmapped clusters in hand. False when there are none, or
    /// when the Overlay's filesystem cannot punch and they were freed as
    /// they are.
    fn punch_run(&mut self, ring: &IORing) -> Result<bool, Error> {
        let Some(punch) = self.punch.as_mut() else {
            return Ok(false);
        };
        if punch.run.is_empty() {
            return Ok(false);
        }
        if !punch.enabled.load(Ordering::Relaxed) {
            self.free_unmapped();
            return Ok(false);
        }
        let fd = first_fd(&self.fds)?;
        let len = punch.run.end - punch.run.start;
        let op = ring.fallocate(fd, punch.run.start, len, unmap_mode(true));
        punch.running = true;
        self.scheduled = Some(op.into_completion());
        Ok(true)
    }

    /// A punch ended. The guest already reads zeros there, so a failure only
    /// leaves the space with the Overlay file, where a later write reuses it.
    fn end_punch(&mut self, value: io::Result<usize>) -> Result<(), Error> {
        let Some(punch) = self.punch.as_mut() else {
            return Ok(());
        };
        punch.running = false;
        match value {
            Ok(_) => {}
            Err(error) if cannot_punch(&error) => {
                if punch.enabled.swap(false, Ordering::Relaxed) {
                    warn!(
                        "the filesystem cannot punch holes, so unmapped clusters keep their \
                         host space: path={}: {error}",
                        self.image.path().display()
                    );
                }
            }
            Err(error) => {
                punch.failed.get_or_insert(error);
            }
        }
        self.image.free_clusters(punch.run.clone());
        punch.run = std::mem::replace(&mut punch.next, 0..0);
        self.trim_caches(Phase::Unmap)
    }

    /// Free the unmapped clusters in hand without a punch.
    fn free_unmapped(&mut self) {
        if let Some(punch) = self.punch.as_mut() {
            for run in [&mut punch.run, &mut punch.next] {
                self.image.free_clusters(std::mem::replace(run, 0..0));
            }
        }
    }

    fn read_l2(
        &mut self,
        ring: &IORing,
        layer: usize,
        host: u64,
        next: Phase,
    ) -> Result<(), Error> {
        let cluster = self.layer_cluster(layer)?;
        self.submit(
            ring,
            Inflight {
                sent: Sent::Scratch,
                layer,
                origin: host,
                span: Span {
                    position: host,
                    buf_off: 0,
                    left: cluster,
                    write: false,
                },
                advance: 0,
                load: Some((Load::L2, next)),
                zero_tail: None,
                meta: None,
            },
        )?;
        Ok(())
    }

    /// Read the Overlay refcount block at `host` into scratch, then go on
    /// with `next`.
    fn read_refcount(&mut self, ring: &IORing, host: u64, next: Phase) -> Result<(), Error> {
        let cluster = self.image.cluster_size() as usize;
        self.submit(
            ring,
            Inflight {
                sent: Sent::Scratch,
                layer: 0,
                origin: host,
                span: Span {
                    position: host,
                    buf_off: 0,
                    left: cluster,
                    write: false,
                },
                advance: 0,
                load: Some((Load::Refcount, next)),
                zero_tail: None,
                meta: None,
            },
        )
    }

    /// Drop the refcounts this flush's discards freed, reading each block
    /// the cache lacks, then write the blocks and fsync once more.
    fn kick_release(&mut self, ring: &IORing) -> Result<(), Error> {
        let mark = self
            .free_mark
            .ok_or_else(|| Error::InvalidIo("qcow2 release has no flush mark".into()))?;
        let freed = self.freed.get_or_insert_with(Freed::default);
        match self
            .image
            .release_frees(mark, freed)
            .map_err(Error::Qcow2)?
        {
            Release::NeedRefcount { host_offset } => {
                self.read_refcount(ring, host_offset, Phase::Release)
            }
            Release::Done(writes) => {
                self.free_mark = None;
                if writes.is_empty() && freed.is_empty() {
                    self.end_flush();
                    self.phase = self.resume.take().unwrap_or(Phase::Done);
                    return Ok(());
                }
                // Even with every block written by another flush, an fsync
                // must land before the freed clusters are reused.
                self.flush = writes;
                self.flush_at = 0;
                self.phase = Phase::FlushNext;
                Ok(())
            }
        }
    }

    fn complete(&mut self, done: Completion) -> Result<(), Error> {
        let Completion { value, buffer } = done;
        // A sleep and a punch are the only operations with no byte range in
        // flight that come here: the fsyncs of a flush end in their gate, so
        // the data path never tests the phase.
        let Some(mut inflight) = self.inflight.take() else {
            if self.sleeping {
                self.sleeping = false;
                // The claim's end cancels the sleep.
                return match value {
                    Err(error) if error.raw_os_error() != Some(libc::ECANCELED) => {
                        Err(Error::Io(error))
                    }
                    _ => Ok(()),
                };
            }
            if self.punch.as_ref().is_some_and(|punch| punch.running) {
                return self.end_punch(value);
            }
            return Err(Error::InvalidIo(
                "qcow2 completion with no in-flight step".into(),
            ));
        };
        let buffer =
            buffer.ok_or_else(|| Error::InvalidIo("qcow2 completion returned no buffer".into()))?;
        match inflight.sent {
            Sent::Guest => self.guest_buf = Some(buffer),
            Sent::Scratch => self.scratch = Some(buffer),
        }
        let transferred = value.map_err(Error::Io)?;
        if inflight.span.advance(transferred)? {
            return self.finish_step(inflight);
        }
        self.inflight = Some(inflight);
        Ok(())
    }

    /// The map of this flush is on disk: release the refcounts its discards
    /// drop, which writes them and fsyncs once more. After that fsync the
    /// freed clusters may be reused.
    /// The barrier or final fsync of a flush is done, by this flush or by one
    /// that started after it arrived.
    fn complete_sync(&mut self) -> Result<(), Error> {
        let next = match self.phase {
            Phase::Barrier => Phase::FlushNext,
            Phase::Syncing => Phase::Done,
            _ => {
                return Err(Error::InvalidIo("qcow2 fsync ended outside a flush".into()));
            }
        };
        self.phase = next;
        if matches!(next, Phase::Done) {
            self.after_sync();
            if matches!(self.phase, Phase::Done)
                && let Some(resume) = self.resume.take()
            {
                self.phase = resume;
            }
        }
        Ok(())
    }

    /// Start a barrier or final fsync: it waits for the device's gate.
    fn start_fsync(&mut self, ring: &IORing) -> Result<(), Error> {
        let mut fsync = self.writeback.arrive();
        let GateStep::Pending(op) = fsync.advance(ring, &self.fds, None)? else {
            return Err(Error::InvalidIo(
                "qcow2 fsync was done before it started".into(),
            ));
        };
        self.scheduled = Some(op);
        self.gated = Some(fsync);
        Ok(())
    }

    fn after_sync(&mut self) {
        if self.free_mark.is_some() {
            self.phase = Phase::Release;
            return;
        }
        self.end_flush();
    }

    /// The flush is done: its freed clusters may be reused once no transfer
    /// in flight can reach them, and the caches evict what it cleaned.
    fn end_flush(&mut self) {
        if let Some(freed) = self.freed.take() {
            self.image.reuse_freed(freed);
        }
        self.image.shrink_caches();
    }

    fn finish_step(&mut self, inflight: Inflight) -> Result<(), Error> {
        if let Some(tail) = inflight.zero_tail.clone() {
            self.zero_scratch(tail)?;
        }
        if let Some((load, next)) = inflight.load {
            let len = self.layer_cluster(inflight.layer)?;
            let bytes = self.scratch_prefix(len)?;
            match load {
                Load::L2 => self.image.store_l2(inflight.layer, inflight.origin, bytes),
                Load::Refcount => self.image.store_refcount_block(inflight.origin, bytes),
            }
            .map_err(Error::Qcow2)?;
            self.phase = next;
            if matches!(next, Phase::Release) {
                // A flush is running: it trims the caches when it ends.
                return Ok(());
            }
            return self.trim_caches(next);
        }
        if let Some((id, generation)) = inflight.meta {
            self.image.ack_flush(id, generation);
            self.phase = Phase::FlushNext;
            return Ok(());
        }
        if inflight.advance == 0 {
            return Ok(());
        }
        // Only the data write of a new cluster follows a reservation, so the
        // cluster is mapped once its guest bytes are on the file.
        if let Some(reservation) = self.reserved {
            self.image.link_guest(reservation).map_err(Error::Qcow2)?;
            self.reserved = None;
            self.settle();
            self.advance(inflight.advance);
            self.layer = 0;
            // A new L2 table may have pushed the cache past its cap.
            return self.trim_caches(Phase::Write);
        }
        if matches!(self.phase, Phase::Fill) {
            self.next_fill_piece(inflight.advance);
        } else {
            self.let_go();
            self.advance(inflight.advance);
            self.layer = 0;
        }
        Ok(())
    }

    fn resubmit(&mut self, ring: &IORing) -> Result<(), Error> {
        let inflight = self.inflight.take().expect("inflight checked");
        self.submit(ring, inflight)
    }

    fn submit(&mut self, ring: &IORing, inflight: Inflight) -> Result<(), Error> {
        let layer = inflight.layer;
        let fd = self
            .fds
            .get(layer)
            .ok_or_else(|| Error::InvalidIo(format!("qcow2 layer {layer} has no descriptor")))?
            .as_raw_fd();
        let sent = match inflight.sent {
            Sent::Guest => self.guest_buf.take(),
            Sent::Scratch => self.scratch.take(),
        };
        let Some(buffer) = sent else {
            return Err(Error::InvalidIo("qcow2 step has no buffer".into()));
        };
        let span = inflight.span;
        self.inflight = Some(inflight);
        match span.submit(ring, fd, buffer) {
            Ok(op) => {
                self.scheduled = Some(op);
                Ok(())
            }
            Err(err) => {
                self.inflight = None;
                Err(err)
            }
        }
    }

    /// The guest bytes left in this Overlay cluster.
    fn chunk(&self) -> Result<usize, Error> {
        let room = self.image.cluster_size() - self.image.offset_in_cluster(self.guest);
        let left = self.end.saturating_sub(self.guest);
        usize::try_from(room.min(left)).map_err(|_| Error::InvalidIo("chunk does not fit".into()))
    }

    /// Whether the transfer has guest bytes after the next `chunk`.
    fn goes_past(&self, chunk: usize) -> bool {
        self.guest + (chunk as u64) < self.end
    }

    /// Read or write the next `first` guest bytes, which end the Overlay
    /// cluster at `host`, with one operation, and those of each cluster after
    /// it that [`Self::joined`] finds. Out of line, so that a transfer inside
    /// one cluster does not pay for it.
    #[cold]
    #[inline(never)]
    fn move_joined(
        &mut self,
        ring: &IORing,
        host: u64,
        first: usize,
        write: bool,
    ) -> Result<(), Error> {
        let position = host + self.image.offset_in_cluster(self.guest);
        let len = self.joined(host, first, write)?;
        // Taken in the same step as every look at the map, so it keeps each
        // joined cluster from being reused.
        self.held = Some(self.image.hold());
        self.submit(
            ring,
            Inflight {
                sent: Sent::Guest,
                layer: 0,
                origin: position,
                span: Span {
                    position,
                    buf_off: self.dest_off,
                    left: len,
                    write,
                },
                advance: len as u64,
                load: None,
                zero_tail: None,
                meta: None,
            },
        )
    }

    /// The guest bytes from `guest` on that one operation on the Overlay can
    /// move: the `first` ones, which end the cluster at `host`, and those of
    /// each cluster after it that follows it in the file too. A write joins
    /// only clusters it may write in place.
    fn joined(&self, host: u64, first: usize, write: bool) -> Result<usize, Error> {
        let cluster = self.image.cluster_size();
        let mut next = self.guest + first as u64;
        let mut next_host = host + cluster;
        while next < self.end {
            match self.image.resolve(0, next).map_err(Error::Qcow2)? {
                ClusterView::Data {
                    host_offset,
                    copied,
                } if host_offset == next_host && (copied || !write) => {
                    next += cluster.min(self.end - next);
                    next_host += cluster;
                }
                _ => break,
            }
        }
        usize::try_from(next - self.guest)
            .map_err(|_| Error::InvalidIo("joined clusters do not fit".into()))
    }

    /// The guest bytes left inside one cluster of every Layer from the
    /// Overlay down to `layer`.
    fn chunk_through(&self, layer: usize) -> Result<usize, Error> {
        if layer == 0 {
            return self.chunk();
        }
        let room = self.image.room(layer, self.guest).map_err(Error::Qcow2)?;
        let left = self.end.saturating_sub(self.guest);
        usize::try_from(room.min(left)).map_err(|_| Error::InvalidIo("chunk does not fit".into()))
    }

    /// The cluster size of a QCOW2 Layer.
    fn layer_cluster(&self, layer: usize) -> Result<usize, Error> {
        match self.image.layer_format(layer).map_err(Error::Qcow2)? {
            LayerFormat::Qcow2 { cluster_size } => Ok(cluster_size as usize),
            LayerFormat::RawFormat { .. } => Err(Error::InvalidIo(format!(
                "qcow2 layer {layer} is a raw-format Backing file"
            ))),
        }
    }

    fn advance(&mut self, bytes: u64) {
        self.guest += bytes;
        self.dest_off += bytes as usize;
    }

    /// Where `guest` lives in Layer `layer`, whose cluster holding it starts
    /// at `host_offset`, and how many of `want` bytes the file holds there.
    fn data_span(
        &self,
        layer: usize,
        host_offset: u64,
        guest: u64,
        want: usize,
    ) -> Result<(u64, usize), Error> {
        match self.image.layer_format(layer).map_err(Error::Qcow2)? {
            LayerFormat::Qcow2 { cluster_size } => {
                Ok((host_offset + (guest & (cluster_size - 1)), want))
            }
            LayerFormat::RawFormat { len } if guest >= len => Ok((guest, 0)),
            LayerFormat::RawFormat { len } => Ok((guest, want.min((len - guest) as usize))),
        }
    }

    fn zero_guest(&mut self, len: usize) -> Result<(), Error> {
        let dest = self.dest_off;
        self.zero_guest_at(dest, len)
    }

    fn zero_guest_at(&mut self, at: usize, len: usize) -> Result<(), Error> {
        let buf = self
            .guest_buf
            .as_mut()
            .ok_or_else(|| Error::InvalidIo("qcow2 read is missing the guest buffer".into()))?;
        buf.as_mut_slice()[at..at + len].fill(0);
        Ok(())
    }

    fn zero_scratch(&mut self, range: Range<usize>) -> Result<(), Error> {
        let buf = self.scratch.as_mut().ok_or_else(missing_scratch)?;
        buf.as_mut_slice()[range].fill(0);
        Ok(())
    }

    fn zero_scratch_cluster(&mut self) -> Result<(), Error> {
        let cluster = self.image.cluster_size() as usize;
        self.zero_scratch(0..cluster)
    }

    /// The first `len` bytes of the scratch buffer.
    fn scratch_prefix(&self, len: usize) -> Result<&[u8], Error> {
        let buf = self.scratch.as_ref().ok_or_else(missing_scratch)?;
        Ok(&buf.as_slice()[..len])
    }

    fn merge_guest(&mut self) -> Result<(), Error> {
        let chunk = self.chunk()?;
        let in_cluster = self.image.offset_in_cluster(self.guest) as usize;
        let dest_off = self.dest_off;
        let guest = self
            .guest_buf
            .as_ref()
            .ok_or_else(|| Error::InvalidIo("qcow2 write is missing the guest buffer".into()))?;
        let scratch = self.scratch.as_mut().ok_or_else(missing_scratch)?;
        scratch.as_mut_slice()[in_cluster..in_cluster + chunk]
            .copy_from_slice(&guest.as_slice()[dest_off..dest_off + chunk]);
        Ok(())
    }
}

/// Copy one metadata write into the start of the scratch buffer.
fn copy_to_scratch(scratch: &mut Option<Buffer>, bytes: &[u8]) -> Result<(), Error> {
    let buf = scratch.as_mut().ok_or_else(missing_scratch)?;
    if bytes.len() > buf.len() {
        return Err(Error::InvalidIo(
            "metadata write is larger than the scratch buffer".into(),
        ));
    }
    buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

/// Guest byte span of whole clusters a descriptor deallocates.
///
/// A partial cluster at either end is omitted. The last cluster is included
/// when the range reaches the end of a virtual disk that is not cluster aligned
/// and the range includes that cluster's first byte.
fn discard_bounds(cluster: u64, virtual_size: u64, start: u64, end: u64) -> Option<(u64, u64)> {
    if start >= end || !cluster.is_power_of_two() {
        return None;
    }
    let lo = align_up(start, cluster)?;
    let mut hi = align_down(end, cluster);
    if end == virtual_size && !virtual_size.is_multiple_of(cluster) {
        let tail = align_down(virtual_size, cluster);
        if start <= tail {
            hi = tail.saturating_add(cluster);
        }
    }
    if lo >= hi || lo >= virtual_size {
        return None;
    }
    Some((lo, hi))
}

fn align_down(value: u64, cluster: u64) -> u64 {
    value & !(cluster - 1)
}

fn align_up(value: u64, cluster: u64) -> Option<u64> {
    let mask = cluster - 1;
    if value & mask == 0 {
        return Some(value);
    }
    value.checked_add(cluster - (value & mask))
}

/// Whether `error` says the filesystem has no punch-hole at all.
fn cannot_punch(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS))
}

fn compressed_cluster() -> Error {
    Error::Qcow2(riscsi_qcow2::Error::compressed_cluster())
}

fn missing_scratch() -> Error {
    Error::InvalidIo("qcow2 transfer is missing its scratch buffer".into())
}

#[cfg(test)]
mod tests;
