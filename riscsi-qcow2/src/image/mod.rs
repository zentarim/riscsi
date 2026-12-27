//! Open a QCOW2 image by path (ADR-0010).

use std::cell::UnsafeCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::task::Waker;

use crate::backing::{BackingGuess, BackingKind, GUESSED_EXTENSIONS, guess_format};
use crate::cluster::{
    self, COPIED, ClusterKind, Geometry, standard_entry, table_offset, zero_entry,
};
use crate::direct::{self, DirectIoAlignment, direct_io_alignment};
use crate::error::Error;
use crate::header::{self, Header, INCOMPAT_DIRTY};
use crate::refcount;

use cache::{BlockCache, L2Cache, Source, key};
use grace::Grace;
pub use grace::Hold;

mod cache;
mod grace;

const MAX_CHAIN: usize = 64;

/// Room for the allocations usually in flight at once, so a claim does not
/// allocate.
const CLAIM_ROOM: usize = 8;

/// Room for the clusters an UNMAP usually frees between flushes, so a
/// discard does not allocate.
const FREE_ROOM: usize = 64;

/// Where one guest cluster's bytes live in this image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterView {
    /// The L2 table at `host_offset` is not cached yet.
    NeedL2 { host_offset: u64 },
    /// No allocation in this image. The caller reads the Backing file or fills zeros.
    Hole,
    /// The QCOW2 zero bit, plain or preallocated. A read returns zeros and
    /// does not read the Backing file.
    Zero,
    /// A compressed cluster. Reads and writes fail.
    Compressed,
    /// Allocated standard cluster. `copied` is the L2 entry's COPIED bit:
    /// the cluster's refcount is exactly 1, so a write may go in place.
    Data { host_offset: u64, copied: bool },
}

/// What a run of guest bytes is in one Layer, for a look at the map that
/// reads no data (ADR-0114).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanView {
    /// The L2 table at `host_offset` is not cached yet.
    NeedL2 { host_offset: u64 },
    /// No allocation in this Layer. The Layer below decides.
    Hole,
    /// The QCOW2 zero bit, plain or preallocated: the bytes read as zeros.
    Zero,
    /// Standard or compressed clusters, or a raw-format Backing file: the
    /// Layer holds the bytes.
    Allocated,
}

/// Outcome of [`Qcow2Image::reserve_guest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserve {
    Ready(Reservation),
    /// The allocation needs the Overlay refcount block at `host_offset`
    /// first: the caller reads that cluster, passes it to
    /// [`Qcow2Image::store_refcount_block`], and tries again.
    NeedRefcount {
        host_offset: u64,
    },
}

/// Outcome of [`Qcow2Image::release_frees`].
#[derive(Debug, PartialEq, Eq)]
pub enum Release {
    /// Dropping the next refcount needs the refcount block at
    /// `host_offset` first.
    NeedRefcount { host_offset: u64 },
    /// Every refcount is dropped. These refcount blocks hold the drops.
    Done(Vec<FlushWrite>),
}

/// How a transfer reads one Layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerFormat {
    /// A QCOW2 file whose clusters are `cluster_size` bytes.
    Qcow2 { cluster_size: u64 },
    /// A raw-format Backing file of `len` bytes.
    RawFormat { len: u64 },
}

/// One metadata cluster to write on flush, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlushWrite {
    pub id: MetaId,
    /// The change these bytes include. [`Qcow2Image::ack_flush`] passes it
    /// back, so a later change stays dirty.
    pub generation: u64,
    pub offset: u64,
    pub bytes: Vec<u8>,
    /// The Overlay must be fsynced before this write. It is the first
    /// refcount table write, so no table entry reaches disk ahead of the
    /// new block it names; the first L2 or L1 write, so the map never
    /// reaches disk ahead of the refcounts and the guest bytes of the
    /// clusters it points at; or the first L1 write, so no L1 entry reaches
    /// disk ahead of the new L2 table it names.
    pub barrier: bool,
}

/// A host cluster set aside for one guest cluster by
/// [`Qcow2Image::reserve_guest`] and not yet in its L2 entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation {
    /// The start of the guest cluster.
    guest: u64,
    host: u64,
    /// The L2 entry when the cluster was reserved.
    entry: u64,
}

impl Reservation {
    /// Where the guest cluster's bytes go.
    pub fn host(&self) -> u64 {
        self.host
    }
}

/// Outcome of [`Qcow2Image::discard_cluster`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discard {
    /// The L2 table at `host_offset` must be cached before the cluster can change.
    NeedL2 { host_offset: u64 },
    /// A new L2 table needs the refcount block at `host_offset` first.
    NeedRefcount { host_offset: u64 },
    /// The in-memory map was updated, or it already had nothing to change.
    /// `unmapped` is the host offset of the cluster it no longer maps, which
    /// the caller passes to [`Qcow2Image::free_clusters`].
    Done { unmapped: Option<u64> },
}

/// Which in-memory metadata a flush write came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaId {
    Refcount(usize),
    /// Host offset of the L2 table.
    L2(u64),
    /// A slice of the refcount table. Only `last` clears the dirty flag.
    RefcountTable {
        last: bool,
    },
    /// A slice of the L1 table. Only `last` clears the dirty flag.
    L1 {
        last: bool,
    },
}

/// An opened Overlay and the Backing files below it.
///
/// Layer 0 is the Overlay, and each later Layer is the Backing file of the one
/// before it. Backing files are read-only, so only the Overlay keeps
/// refcounts and a map that changes; it also caches the L2 tables of every
/// Layer. One LUN binds a QCOW2 Block Device, and that LUN's Target thread is
/// the only caller after open (ADR-0034).
#[derive(Debug)]
pub struct Qcow2Image {
    path: PathBuf,
    overlay: Qcow2Overlay,
    backing: Vec<BackingLayer>,
    /// How each Layer is read, in Layer order.
    formats: Vec<LayerFormat>,
    /// For each Layer, the smallest cluster size of the QCOW2 Layers from
    /// the Overlay down to it.
    smallest_cluster: Vec<u64>,
    largest_cluster: u64,
}

/// How [`Qcow2Image::open_with`] opens a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenOptions {
    /// Open the Overlay for writing, and repair it when it is dirty.
    pub write: bool,
    /// Open every file of the chain with `O_DIRECT` (ADR-0082).
    pub direct: bool,
    /// Every transfer is a whole number of blocks of this many bytes, so the
    /// virtual size must be too, and so must the alignment of a direct
    /// file divide it.
    pub logical_block_size: u64,
    /// Guess the Backing format of a Layer that records none from the
    /// extension of the Backing file's name (ADR-0145).
    pub guess_backing_format: bool,
}

impl Default for OpenOptions {
    /// Read-write and buffered, with transfers of any length.
    fn default() -> Self {
        Self {
            write: true,
            direct: false,
            logical_block_size: 1,
            guess_backing_format: false,
        }
    }
}

/// The opened Overlay. Its map changes as the Target thread writes.
#[derive(Debug)]
struct Qcow2Overlay {
    virtual_size: u64,
    geometry: Geometry,
    /// The direct I/O offset alignment of the Overlay file, 1 when it is
    /// buffered. A flush pads a table write out to it.
    write_alignment: usize,
    map: ClusterMap,
}

/// An opened QCOW2 Backing file. Nothing changes its L1 table, and its L2
/// tables are cached with the Overlay's.
#[derive(Debug)]
struct Qcow2Backing {
    virtual_size: u64,
    geometry: Geometry,
    l1: L1Table,
}

#[derive(Debug)]
enum BackingLayer {
    Qcow2(Box<Qcow2Backing>),
    RawFormat { size: u64 },
}

/// The L1 table of one QCOW2 Layer.
struct L1Table {
    entries: Vec<u64>,
}

impl std::fmt::Debug for L1Table {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("L1Table")
            .field("len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// The Overlay's L1 table and refcount blocks, which of them still has to
/// reach disk, and the L2 tables of every Layer.
struct OverlayBody {
    l1: L1Table,
    l2: L2Cache,
    l1_table_offset: u64,
    l1_dirty: Dirty,
    blocks: BlockCache,
    refcount_order: u32,
    refcount_block_offsets: Vec<u64>,
    refcount_table_offset: u64,
    refcount_table_dirty: Dirty,
    entries_per_block: usize,
    /// Counts every change to the metadata above.
    generation: u64,
    /// Guest clusters with an allocation in flight.
    claims: Vec<Claim>,
    /// Host clusters a discard unmapped, whose refcount drops only once
    /// that change of the map is on disk.
    frees: Vec<Free>,
    /// Host clusters whose dropped refcount is not on disk yet, or which a
    /// transfer in flight may still reach, sorted. No allocation takes them.
    freeing: Vec<usize>,
    /// The transfers in flight on mapped host clusters, and the freed
    /// clusters that wait for them.
    grace: Grace,
    /// The transfers that wait for a cluster of `freeing`.
    reuse_waiters: Vec<Waker>,
    /// No cluster below this index is free, so an allocation starts here.
    free_from: usize,
}

/// A host cluster to free, and the generation at which it was given up, no
/// older than the L2 change that unmapped it.
#[derive(Clone, Copy)]
struct Free {
    index: usize,
    generation: u64,
}

/// Host clusters [`Qcow2Image::release_frees`] freed, kept from allocation
/// at least until [`Qcow2Image::reuse_freed`], and the refcount blocks that hold the
/// drops.
#[derive(Debug, Default)]
pub struct Freed {
    /// Sorted once the release is done.
    clusters: Vec<usize>,
    blocks: Vec<usize>,
}

impl Freed {
    pub fn is_empty(&self) -> bool {
        self.clusters.is_empty()
    }
}

/// A guest cluster an allocation holds from its first step until it links or
/// releases the cluster, and the transfers waiting for that.
struct Claim {
    /// The start of the guest cluster.
    guest: u64,
    /// The host cluster reserved for it. Its refcount block stays cached, so
    /// a release can drop the count.
    host: Option<u64>,
    waiters: Vec<Waker>,
}

/// Why a change to the Overlay's map stopped short.
enum Fail {
    Error(Error),
    /// It needs the refcount block at this host offset first.
    Miss(u64),
}

impl From<Error> for Fail {
    fn from(error: Error) -> Self {
        Self::Error(error)
    }
}

/// The generation of the newest change the disk copy lacks, or `None` when
/// the disk copy is current.
type Dirty = Option<u64>;

/// Mark `dirty` clean if no change came after the flushed `generation`.
fn ack(dirty: &mut Dirty, generation: u64) {
    if *dirty == Some(generation) {
        *dirty = None;
    }
}

impl L1Table {
    /// The L1 entry at `index`. The open checks that L1 covers the virtual
    /// size, so an index past it is the caller's mistake.
    fn entry(&self, index: usize) -> Result<u64, Error> {
        self.entries
            .get(index)
            .copied()
            .ok_or_else(|| Error::InvalidRequest("guest offset is outside the L1 table".into()))
    }

    /// The index of the entry that names the L2 table at `host`.
    fn naming(&self, host: u64) -> Result<usize, Error> {
        self.entries
            .iter()
            .position(|entry| table_offset(*entry) == Some(host))
            .ok_or_else(|| {
                Error::InvalidRequest(format!("no L1 entry names an L2 table at {host:#x}"))
            })
    }
}

/// The Overlay's in-memory cluster map.
///
/// A QCOW2 Block Device is bound to one LUN, so one Target thread is the only
/// caller after open (ADR-0034).
struct ClusterMap {
    body: UnsafeCell<OverlayBody>,
}

impl std::fmt::Debug for ClusterMap {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ClusterMap { .. }")
    }
}

impl ClusterMap {
    fn new(body: OverlayBody) -> Self {
        Self {
            body: UnsafeCell::new(body),
        }
    }

    fn with<T>(&self, read: impl FnOnce(&OverlayBody) -> T) -> T {
        read(unsafe {
            // Safety: one thread uses this map, and `read` does not retain it.
            &*self.body.get()
        })
    }

    fn with_mut<T>(&self, update: impl FnOnce(&mut OverlayBody) -> T) -> T {
        update(unsafe {
            // Safety: one thread uses this map, and `update` does not retain it.
            &mut *self.body.get()
        })
    }
}

// Safety: open finishes before the image is shared. `lun add` refuses a second
// QCOW2 bind, so two threads never call `with` or `with_mut` on one map, and
// `block_device add` refuses a second device on the same Overlay unless both
// open it read-only, so no other map describes a file this map writes.
unsafe impl Sync for ClusterMap {}

impl Qcow2Image {
    /// Open the Overlay at `path` and every Backing file below it.
    ///
    /// One path identifies one Overlay (ADR-0010). Backing files are found from
    /// each image header and opened read-only. A dirty Overlay is repaired
    /// before this returns; a dirty Backing file is read as it is. The
    /// files come back in Layer order: the Overlay, then each Backing file.
    pub fn open(path: impl AsRef<Path>) -> Result<(Self, Vec<File>), Error> {
        Self::open_with(path, OpenOptions::default())
    }

    /// As [`Self::open`], with the Overlay opened read-only too. A dirty
    /// Overlay is read without repair, as a dirty Backing file is: only its
    /// refcounts can lag, and only a write or a discard reads them. The
    /// caller must start neither, since no file of the image can be written.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<(Self, Vec<File>), Error> {
        Self::open_with(
            path,
            OpenOptions {
                write: false,
                ..OpenOptions::default()
            },
        )
    }

    /// As [`Self::open`], as `options` say. Every file of the chain is
    /// opened and checked before a dirty Overlay is repaired, so an open
    /// that fails writes nothing.
    pub fn open_with(
        path: impl AsRef<Path>,
        options: OpenOptions,
    ) -> Result<(Self, Vec<File>), Error> {
        let (image, files, _) = Self::open_with_guesses(path, options)?;
        Ok((image, files))
    }

    /// As [`Self::open_with`], with each Backing format guess the open made,
    /// in Layer order.
    pub fn open_with_guesses(
        path: impl AsRef<Path>,
        options: OpenOptions,
    ) -> Result<(Self, Vec<File>, Vec<BackingGuess>), Error> {
        let path = path.as_ref();
        let mut seen = Vec::new();
        check_image_path(path)?;
        let OpenedOverlay {
            overlay,
            file,
            alignment,
            repair: dirty,
            below,
        } = open_overlay(path, &mut seen, options)?;
        let mut next = below;
        let mut files = vec![file];
        let mut backing = Vec::new();
        let mut guesses = Vec::new();
        let mut above = Above {
            cluster_size: overlay.geometry.cluster_size,
            path: path.to_path_buf(),
        };
        while let Some(Below {
            path: below,
            kind,
            guessed_from,
        }) = next.take()
        {
            let guessed = guessed_from.is_some();
            if let Some(name) = guessed_from {
                guesses.push(BackingGuess {
                    layer: files.len(),
                    name,
                    format: kind,
                });
            }
            match kind {
                BackingKind::Raw => {
                    let (layer, file) = open_raw_format_layer(&below, options, &above, guessed)?;
                    backing.push(layer);
                    files.push(file);
                }
                BackingKind::Qcow2 => {
                    check_image_path(&below)?;
                    let (layer, file, further) =
                        open_qcow2_backing(&below, &mut seen, options, &above)?;
                    if layer.geometry.cluster_size < above.cluster_size {
                        above = Above {
                            cluster_size: layer.geometry.cluster_size,
                            path: below,
                        };
                    }
                    backing.push(BackingLayer::Qcow2(layer));
                    files.push(file);
                    next = further;
                }
            }
        }
        if let Some(header) = dirty {
            overlay.map.with(|body| {
                repair(
                    &files[0],
                    alignment,
                    &header,
                    &overlay.geometry,
                    body.entries_per_block,
                    &body.l1.entries,
                    &body.refcount_block_offsets,
                )
            })?;
        }
        let mut formats = vec![LayerFormat::Qcow2 {
            cluster_size: overlay.geometry.cluster_size,
        }];
        formats.extend(backing.iter().map(|layer| match layer {
            BackingLayer::Qcow2(image) => LayerFormat::Qcow2 {
                cluster_size: image.geometry.cluster_size,
            },
            BackingLayer::RawFormat { size } => LayerFormat::RawFormat { len: *size },
        }));
        let mut smallest = u64::MAX;
        let mut largest = 0;
        let mut smallest_cluster = Vec::with_capacity(formats.len());
        for format in &formats {
            if let LayerFormat::Qcow2 { cluster_size } = format {
                smallest = smallest.min(*cluster_size);
                largest = largest.max(*cluster_size);
            }
            smallest_cluster.push(smallest);
        }
        let image = Self {
            path: path.to_path_buf(),
            overlay,
            backing,
            formats,
            smallest_cluster,
            largest_cluster: largest,
        };
        Ok((image, files, guesses))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn virtual_size(&self) -> u64 {
        self.overlay.virtual_size
    }

    pub fn cluster_size(&self) -> u64 {
        self.overlay.geometry.cluster_size
    }

    pub fn offset_in_cluster(&self, guest: u64) -> u64 {
        self.overlay.geometry.offset_in_cluster(guest)
    }

    /// The largest cluster of any QCOW2 Layer: one L2 table or one Overlay
    /// cluster fits in a buffer this long.
    pub fn largest_cluster_size(&self) -> u64 {
        self.largest_cluster
    }

    /// Bytes from `guest` to the next cluster boundary of any QCOW2 Layer
    /// from the Overlay down to `layer`. A step that long stays inside one
    /// cluster of every Layer it passed on the way down.
    pub fn room(&self, layer: usize, guest: u64) -> Result<u64, Error> {
        let smallest = self
            .smallest_cluster
            .get(layer)
            .copied()
            .ok_or_else(|| no_layer(layer))?;
        Ok(smallest - (guest & (smallest - 1)))
    }

    pub fn layer_count(&self) -> usize {
        1 + self.backing.len()
    }

    /// Resolve `guest` in Layer `layer` (0 is the Overlay).
    pub fn resolve(&self, layer: usize, guest: u64) -> Result<ClusterView, Error> {
        match self.layer(layer)? {
            Layer::Overlay(image) => {
                if guest >= image.virtual_size {
                    return Ok(ClusterView::Hole);
                }
                image
                    .map
                    .with(|body| view_cached(&body.l1, &body.l2, 0, &image.geometry, guest))
            }
            Layer::Qcow2Backing(image) => self
                .overlay
                .map
                .with(|overlay| image.view(&overlay.l2, layer, guest)),
            Layer::RawFormat { size } => {
                if guest >= size {
                    Ok(ClusterView::Hole)
                } else {
                    Ok(ClusterView::Data {
                        host_offset: guest,
                        copied: false,
                    })
                }
            }
        }
    }

    /// What `guest` is in Layer `layer`, and how many bytes from `guest`
    /// are the same there, as far as the L2 table that maps it reaches. A
    /// [`SpanView::NeedL2`] is zero bytes long. Past a Layer's virtual size
    /// the run is a hole to the end of the address space.
    pub fn resolve_span(&self, layer: usize, guest: u64) -> Result<(SpanView, u64), Error> {
        let rest = u64::MAX - guest;
        match self.layer(layer)? {
            Layer::Overlay(image) => {
                if guest >= image.virtual_size {
                    return Ok((SpanView::Hole, rest));
                }
                image.map.with(|body| {
                    span_cached(
                        &body.l1,
                        &body.l2,
                        0,
                        &image.geometry,
                        guest,
                        image.virtual_size,
                    )
                })
            }
            Layer::Qcow2Backing(image) => {
                if guest >= image.virtual_size {
                    return Ok((SpanView::Hole, rest));
                }
                self.overlay.map.with(|overlay| {
                    span_cached(
                        &image.l1,
                        &overlay.l2,
                        layer,
                        &image.geometry,
                        guest,
                        image.virtual_size,
                    )
                })
            }
            Layer::RawFormat { size } => {
                if guest >= size {
                    Ok((SpanView::Hole, rest))
                } else {
                    Ok((SpanView::Allocated, size - guest))
                }
            }
        }
    }

    pub fn layer_format(&self, layer: usize) -> Result<LayerFormat, Error> {
        self.formats
            .get(layer)
            .copied()
            .ok_or_else(|| no_layer(layer))
    }

    /// Cache an L2 table read from `host_offset` of Layer `layer`. A table
    /// already cached keeps its entries, which may be newer than the disk.
    pub fn store_l2(&self, layer: usize, host_offset: u64, bytes: &[u8]) -> Result<(), Error> {
        let (geometry, l1_index) = match self.layer(layer)? {
            Layer::Overlay(image) => (
                image.geometry,
                image.map.with(|body| body.l1.naming(host_offset))?,
            ),
            Layer::Qcow2Backing(image) => (image.geometry, image.l1.naming(host_offset)?),
            Layer::RawFormat { .. } => {
                return Err(Error::InvalidRequest(
                    "a raw-format Backing file has no L2 table".into(),
                ));
            }
        };
        if bytes.len() != geometry.cluster_size as usize {
            return Err(Error::InvalidRequest("L2 read was not one cluster".into()));
        }
        let guest = table_guest(&geometry, l1_index);
        let overlay_cluster = self.overlay.geometry.cluster_size;
        self.overlay.map.with_mut(|body| {
            body.cache_l2(
                key(layer, host_offset),
                guest,
                Source::Bytes(bytes),
                None,
                overlay_cluster,
            );
        });
        Ok(())
    }

    /// Cap the L2 tables cached for every Layer at `bytes` (ADR-0084).
    pub fn limit_l2_cache(&self, bytes: u64) {
        let smallest = self.smallest_cluster.last().copied().unwrap_or(u64::MAX);
        let mut tables = self.overlay.map.with(|body| body.l1.entries.len());
        for layer in &self.backing {
            if let BackingLayer::Qcow2(image) = layer {
                tables += image.l1.entries.len();
            }
        }
        let fit = usize::try_from(bytes / smallest).unwrap_or(usize::MAX);
        self.overlay
            .map
            .with_mut(|body| body.l2.limit_tables(bytes, tables.min(fit) + 1));
    }

    /// Cap the Overlay refcount blocks cached at `bytes` (ADR-0084).
    pub fn limit_refcount_cache(&self, bytes: u64) {
        let fit = usize::try_from(bytes / self.overlay.geometry.cluster_size).unwrap_or(usize::MAX);
        let block_bytes = self.overlay.geometry.cluster_size as usize;
        self.overlay.map.with_mut(|body| {
            let table = body.refcount_block_offsets.len();
            body.blocks
                .limit_blocks(bytes, table.min(fit) + 1, table, block_bytes);
        });
    }

    /// Whether the refcount cache is past its cap with dirty blocks that
    /// only a flush lets it evict.
    pub fn refcount_cache_overfull(&self) -> bool {
        self.overlay.map.with(|body| body.blocks.overfull())
    }

    /// Bytes of Overlay refcount blocks cached.
    pub fn refcount_cached_bytes(&self) -> u64 {
        self.overlay.map.with(|body| body.blocks.bytes())
    }

    /// Cache the refcount block read from `host_offset`. A block already
    /// cached keeps its counts, which may be newer than the disk.
    pub fn store_refcount_block(&self, host_offset: u64, bytes: &[u8]) -> Result<(), Error> {
        let geometry = &self.overlay.geometry;
        if bytes.len() != geometry.cluster_size as usize {
            return Err(Error::InvalidRequest(
                "refcount block read was not one cluster".into(),
            ));
        }
        self.overlay.map.with_mut(|body| {
            // A miss is rare, so the table is searched rather than indexed.
            let index = body
                .refcount_block_offsets
                .iter()
                .position(|offset| *offset == host_offset && host_offset != 0)
                .ok_or_else(|| {
                    Error::InvalidRequest(format!(
                        "no refcount table entry names a block at {host_offset:#x}"
                    ))
                })?;
            if !body.blocks.contains(index as u64) {
                body.cache_block(geometry, index, Source::Bytes(bytes), None);
            }
            Ok(())
        })
    }

    /// Whether the L2 cache is past its cap with dirty tables that only a
    /// flush lets it evict.
    pub fn l2_cache_overfull(&self) -> bool {
        self.overlay.map.with(|body| body.l2.overfull())
    }

    /// Evict clean L2 tables and refcount blocks until each cache is back
    /// within its cap, as far as allocations in flight allow. A flush calls
    /// it once its metadata is clean.
    pub fn shrink_caches(&self) {
        let geometry = &self.overlay.geometry;
        self.overlay.map.with_mut(|body| {
            let claims = &body.claims;
            body.l2
                .shrink(|range| claims_cover(claims, range, geometry.cluster_size));
            let per_block = body.entries_per_block;
            body.blocks
                .shrink(|block| claims_hold(claims, block, geometry, per_block));
        });
    }

    /// Bytes of L2 tables cached for every Layer.
    pub fn l2_cached_bytes(&self) -> u64 {
        self.overlay.map.with(|body| body.l2.bytes())
    }

    /// Set aside an Overlay cluster for the guest cluster holding `guest`,
    /// without mapping it.
    ///
    /// A preallocated zero cluster keeps its host cluster when its refcount
    /// is 1, as QEMU does, and fails otherwise. An unallocated or plain zero
    /// cluster gets a new one. Reads keep seeing the old mapping until
    /// [`Self::link_guest`], so the caller links only after the guest bytes
    /// land, and a flush in between never maps a cluster that holds no data.
    /// The L2 table must already be cached. A refcount block the
    /// allocation needs and the cache lacks comes back as
    /// [`Reserve::NeedRefcount`]. Disk metadata stays dirty until flush.
    pub fn reserve_guest(&self, guest: u64) -> Result<Reserve, Error> {
        let overlay = &self.overlay;
        overlay.check_guest(guest)?;
        let geometry = &overlay.geometry;
        let reserved = overlay.map.with_mut(|body| body.reserve(geometry, guest));
        match reserved {
            Ok(reservation) => Ok(Reserve::Ready(reservation)),
            Err(Fail::Miss(host_offset)) => Ok(Reserve::NeedRefcount { host_offset }),
            Err(Fail::Error(error)) => Err(error),
        }
    }

    /// Map the guest cluster to its reserved host cluster. It fails, and
    /// leaves the reservation to [`Self::release_guest`], when the L2 entry
    /// changed after [`Self::reserve_guest`].
    pub fn link_guest(&self, reservation: Reservation) -> Result<(), Error> {
        let geometry = &self.overlay.geometry;
        self.overlay.map.with_mut(|body| {
            if body.l2_entry(geometry, reservation.guest)? != reservation.entry {
                return Err(Error::InvalidRequest(
                    "guest cluster changed while its data was written".into(),
                ));
            }
            body.set_l2_entry(
                geometry,
                reservation.guest,
                standard_entry(reservation.host),
            )
        })
    }

    /// Give back a reservation that will not be linked. A new cluster is
    /// freed; the host cluster of a preallocated zero cluster stays with it.
    pub fn release_guest(&self, reservation: Reservation) -> Result<(), Error> {
        if let ClusterKind::Zero {
            offset: Some(offset),
        } = cluster::classify(reservation.entry)
            && offset == reservation.host
        {
            return Ok(());
        }
        let geometry = &self.overlay.geometry;
        let index = geometry.cluster_index(reservation.host)?;
        self.overlay.map.with_mut(|body| body.drop_refcount(index))
    }

    /// Reserve and link at once, for tests of the cluster map alone.
    #[cfg(test)]
    pub(crate) fn allocate_guest(&self, guest: u64) -> Result<u64, Error> {
        let reservation = self.reserve_loading(guest)?;
        self.link_guest(reservation)?;
        Ok(reservation.host)
    }

    /// Reserve, reading each refcount block it misses from the Overlay on
    /// disk, for tests of the cluster map alone.
    #[cfg(test)]
    pub(crate) fn reserve_loading(&self, guest: u64) -> Result<Reservation, Error> {
        loop {
            match self.reserve_guest(guest)? {
                Reserve::Ready(reservation) => return Ok(reservation),
                Reserve::NeedRefcount { host_offset } => self.load_block(host_offset)?,
            }
        }
    }

    /// Discard, reading each refcount block it misses from disk, and give up
    /// the cluster at once, for tests.
    #[cfg(test)]
    pub(crate) fn discard_loading(&self, guest: u64) -> Result<Discard, Error> {
        loop {
            match self.discard_cluster(guest)? {
                Discard::NeedRefcount { host_offset } => self.load_block(host_offset)?,
                discard => {
                    if let Discard::Done {
                        unmapped: Some(host),
                    } = discard
                    {
                        self.free_clusters(host..host + self.cluster_size());
                    }
                    return Ok(discard);
                }
            }
        }
    }

    /// Release frees up to `mark`, reading each refcount block it misses
    /// from disk, for tests.
    #[cfg(test)]
    pub(crate) fn release_loading(&self, mark: u64) -> Result<(Vec<FlushWrite>, Freed), Error> {
        let mut freed = Freed::default();
        loop {
            match self.release_frees(mark, &mut freed)? {
                Release::NeedRefcount { host_offset } => self.load_block(host_offset)?,
                Release::Done(writes) => return Ok((writes, freed)),
            }
        }
    }

    /// Read the refcount block the next allocation starts in, so a test can
    /// count the operations of one write without that read.
    #[cfg(any(test, feature = "test-util"))]
    pub fn warm_refcount_cache(&self) -> Result<(), Error> {
        let block = self.overlay.map.with(|body| {
            let index = body.free_from / body.entries_per_block;
            let host_offset = body.refcount_block_offsets.get(index).copied().unwrap_or(0);
            (host_offset != 0 && !body.blocks.contains(index as u64)).then_some(host_offset)
        });
        match block {
            Some(host_offset) => self.load_block(host_offset),
            None => Ok(()),
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    fn load_block(&self, host_offset: u64) -> Result<(), Error> {
        let file = File::open(&self.path)?;
        let bytes = direct::read_at(
            &file,
            DirectIoAlignment::BUFFERED,
            host_offset,
            self.cluster_size() as usize,
        )?;
        self.store_refcount_block(host_offset, &bytes)
    }

    /// Claim the guest cluster holding `guest` for an allocation, from its
    /// first step until [`Self::settle_guest`]. Returns false, and claims
    /// nothing, while another allocation holds it.
    pub fn claim_guest(&self, guest: u64) -> bool {
        let guest = self.cluster_start(guest);
        self.overlay.map.with_mut(|body| {
            if body.claims.iter().any(|claim| claim.guest == guest) {
                return false;
            }
            body.claims.push(Claim {
                guest,
                host: None,
                waiters: Vec::new(),
            });
            true
        })
    }

    /// Whether an allocation holds the guest cluster of `guest`.
    pub fn is_claimed(&self, guest: u64) -> bool {
        let guest = self.cluster_start(guest);
        self.overlay
            .map
            .with(|body| body.claims.iter().any(|claim| claim.guest == guest))
    }

    /// While an allocation holds the guest cluster of `guest`, have
    /// [`Self::settle_guest`] wake `waker`, and return true.
    pub fn wait_guest(&self, guest: u64, waker: &Waker) -> bool {
        let guest = self.cluster_start(guest);
        self.overlay.map.with_mut(|body| {
            let Some(claim) = body.claims.iter_mut().find(|claim| claim.guest == guest) else {
                return false;
            };
            add_waiter(&mut claim.waiters, waker);
            true
        })
    }

    /// End the claim on the guest cluster of `guest` and wake every transfer
    /// waiting for it.
    pub fn settle_guest(&self, guest: u64) {
        let guest = self.cluster_start(guest);
        let claim = self.overlay.map.with_mut(|body| {
            let index = body.claims.iter().position(|claim| claim.guest == guest)?;
            Some(body.claims.swap_remove(index))
        });
        if let Some(claim) = claim {
            wake_all(claim.waiters);
        }
    }

    fn cluster_start(&self, guest: u64) -> u64 {
        guest - self.overlay.geometry.offset_in_cluster(guest)
    }

    /// Deallocate the Overlay cluster that contains `guest`.
    ///
    /// A whole cluster becomes the zero bit, and a host cluster it held,
    /// preallocated zero ones included, comes back for
    /// [`Self::free_clusters`]. Disk metadata stays dirty until flush.
    /// An unallocated cluster is left alone when there is no Backing file.
    pub fn discard_cluster(&self, guest: u64) -> Result<Discard, Error> {
        let overlay = &self.overlay;
        overlay.check_guest(guest)?;
        let geometry = &overlay.geometry;
        let has_backing = !self.backing.is_empty();
        let discarded = overlay
            .map
            .with_mut(|body| discard_cached(body, geometry, guest, has_backing));
        match discarded {
            Ok(discard) => Ok(discard),
            Err(Fail::Miss(host_offset)) => Ok(Discard::NeedRefcount { host_offset }),
            Err(Fail::Error(error)) => Err(error),
        }
    }

    /// Give up the clusters of the host byte range `host`, which
    /// [`Self::discard_cluster`] unmapped. The next flush frees them, after
    /// its map is on disk. Nothing may write to them on behalf of the
    /// discard once this is called, since an allocation may take them then.
    pub fn free_clusters(&self, host: std::ops::Range<u64>) {
        let cluster_size = self.cluster_size();
        self.overlay.map.with_mut(|body| {
            let generation = body.generation;
            let clusters = host.start / cluster_size..host.end / cluster_size;
            body.frees.extend(clusters.map(|index| Free {
                index: index as usize,
                generation,
            }));
        });
    }

    /// The refcount of a host cluster: the cached count, or else the count
    /// on disk.
    #[cfg(test)]
    pub(crate) fn refcount_of_host(&self, host_offset: u64) -> Result<u64, Error> {
        let index = self.overlay.geometry.cluster_index(host_offset)?;
        let (at, order, cached, block_host) = self.overlay.map.with(|body| {
            let block = index / body.entries_per_block;
            let at = index % body.entries_per_block;
            let order = body.refcount_order;
            let cached = body
                .blocks
                .get(block)
                .map(|bytes| refcount::get(bytes, at, order));
            let block_host = body.refcount_block_offsets.get(block).copied().unwrap_or(0);
            (at, order, cached, block_host)
        });
        if let Some(count) = cached {
            return Ok(count);
        }
        if block_host == 0 {
            return Ok(0);
        }
        let file = File::open(&self.path)?;
        let bytes = direct::read_at(
            &file,
            DirectIoAlignment::BUFFERED,
            block_host,
            self.cluster_size() as usize,
        )?;
        Ok(refcount::get(&bytes, at, order))
    }

    /// Metadata that still needs to reach disk: refcount blocks, then the
    /// refcount table that points at them, then a barrier, then L2, then
    /// L1. Refcounts that discards drop are not among them; see
    /// [`Self::release_frees`].
    pub fn pending_flush(&self) -> Result<Vec<FlushWrite>, Error> {
        let cluster_size = self.overlay.geometry.cluster_size as usize;
        let pad = self.overlay.write_alignment;
        self.overlay
            .map
            .with(|body| pending_writes(body, cluster_size, pad))
    }

    /// The generation [`Self::pending_flush`] encodes now, for
    /// [`Self::release_frees`] once that flush's map is on disk.
    pub fn flush_mark(&self) -> u64 {
        self.overlay.map.with(|body| body.generation)
    }

    /// Drop the refcounts of the clusters that discards unmapped up to
    /// `mark`, from [`Self::flush_mark`], into `freed`, and return the
    /// refcount blocks to
    /// write. Call it only once the map of that flush is on disk: until
    /// then the disk may still map those clusters. They stay out of
    /// allocation until [`Self::reuse_freed`], so they are reused only once
    /// their refcount is on disk too. A refcount block the cache lacks comes
    /// back as [`Release::NeedRefcount`]; the drops made so far stay in
    /// `freed`, and the next call goes on from there.
    pub fn release_frees(&self, mark: u64, freed: &mut Freed) -> Result<Release, Error> {
        self.overlay
            .map
            .with_mut(|body| body.release_frees(mark, freed))
    }

    /// Whether metadata, or a refcount a discard drops, has not reached
    /// disk.
    pub fn is_dirty(&self) -> bool {
        self.overlay.map.with(|body| {
            body.l1_dirty.is_some()
                || body.refcount_table_dirty.is_some()
                || body.blocks.is_dirty()
                || body.l2.is_dirty()
                || !body.frees.is_empty()
        })
    }

    /// Whether discards unmapped clusters that a flush would free.
    pub fn has_frees(&self) -> bool {
        self.overlay.map.with(|body| !body.frees.is_empty())
    }

    /// The refcounts [`Self::release_frees`] dropped are on disk, or their
    /// flush ended, so allocations may take those clusters once every
    /// transfer that may have resolved one has let go.
    pub fn reuse_freed(&self, freed: Freed) {
        if freed.clusters.is_empty() {
            return;
        }
        let waiters = self.overlay.map.with_mut(|body| {
            let ready = body.grace.retire(freed.clusters);
            body.reuse(&ready)
        });
        wake_all(waiters);
    }

    /// A transfer resolved a mapped host cluster and is about to read or
    /// write it. Until it lets go, a discard may unmap that cluster, and no
    /// allocation takes it.
    pub fn hold(&self) -> Hold {
        self.overlay.map.with_mut(|body| body.grace.hold())
    }

    /// The operation `hold` was taken for has ended.
    pub fn let_go(&self, hold: Hold) {
        if self.overlay.map.with_mut(|body| body.grace.let_go(hold)) {
            self.reuse_ready();
        }
    }

    #[cold]
    #[inline(never)]
    fn reuse_ready(&self) {
        let waiters = self.overlay.map.with_mut(|body| {
            let ready = body.grace.take_ready();
            body.reuse(&ready)
        });
        wake_all(waiters);
    }

    /// While freed clusters are kept from allocation, have their reuse wake
    /// `waker`, and return true.
    pub fn wait_reuse(&self, waker: &Waker) -> bool {
        self.overlay.map.with_mut(|body| {
            if body.freeing.is_empty() {
                return false;
            }
            add_waiter(&mut body.reuse_waiters, waker);
            true
        })
    }

    /// Whether freed clusters are kept from allocation, so that one will be
    /// free without another flush.
    pub fn awaits_reuse(&self) -> bool {
        self.overlay.map.with(|body| !body.freeing.is_empty())
    }

    /// A flush write landed. Its metadata is clean unless it changed after
    /// [`Self::pending_flush`] encoded it at `generation`.
    pub fn ack_flush(&self, id: MetaId, generation: u64) {
        self.overlay.map.with_mut(|body| match id {
            MetaId::Refcount(index) => body.blocks.ack(index as u64, generation),
            MetaId::L2(offset) => {
                body.l2.ack(key(0, offset), generation);
            }
            MetaId::RefcountTable { last: true } => ack(&mut body.refcount_table_dirty, generation),
            MetaId::L1 { last: true } => ack(&mut body.l1_dirty, generation),
            MetaId::RefcountTable { last: false } | MetaId::L1 { last: false } => {}
        });
    }

    fn layer(&self, layer: usize) -> Result<Layer<'_>, Error> {
        let Some(below) = layer.checked_sub(1) else {
            return Ok(Layer::Overlay(&self.overlay));
        };
        match self.backing.get(below) {
            Some(BackingLayer::Qcow2(image)) => Ok(Layer::Qcow2Backing(image)),
            Some(BackingLayer::RawFormat { size }) => Ok(Layer::RawFormat { size: *size }),
            None => Err(no_layer(layer)),
        }
    }
}

impl Qcow2Overlay {
    fn check_guest(&self, guest: u64) -> Result<(), Error> {
        if guest >= self.virtual_size {
            return Err(Error::InvalidRequest(format!(
                "guest offset {guest} is past {}",
                self.virtual_size
            )));
        }
        Ok(())
    }
}

impl Qcow2Backing {
    /// Past its virtual size, a Backing file smaller than the Overlay reads
    /// as a hole.
    fn view(&self, cache: &L2Cache, layer: usize, guest: u64) -> Result<ClusterView, Error> {
        if guest >= self.virtual_size {
            return Ok(ClusterView::Hole);
        }
        view_cached(&self.l1, cache, layer, &self.geometry, guest)
    }
}

enum Layer<'a> {
    Overlay(&'a Qcow2Overlay),
    Qcow2Backing(&'a Qcow2Backing),
    RawFormat { size: u64 },
}

impl OverlayBody {
    /// The generation of a change being made now.
    fn change(&mut self) -> Dirty {
        self.generation += 1;
        Some(self.generation)
    }

    fn ensure_l2(&mut self, geometry: &Geometry, guest: u64) -> Result<(), Fail> {
        let l1_index = geometry.l1_index(guest) as usize;
        let entry = self.l1.entry(l1_index)?;
        if let Some(host) = table_offset(entry) {
            if self.l2.contains(key(0, host)) {
                return Ok(());
            }
            return Err(l2_not_cached().into());
        }
        let host = self.alloc_cluster(geometry)?;
        let dirty = self.change();
        self.cache_l2(
            key(0, host),
            table_guest(geometry, l1_index),
            Source::Empty(geometry.cluster_size as usize),
            dirty,
            geometry.cluster_size,
        );
        self.l1.entries[l1_index] = standard_entry(host);
        self.l1_dirty = dirty;
        Ok(())
    }

    /// Cache an L2 table unless it is cached already. A table that maps a
    /// guest cluster with an allocation in flight stays, because its link
    /// needs it.
    fn cache_l2(
        &mut self,
        key: u64,
        guest: std::ops::Range<u64>,
        source: Source<'_>,
        dirty: Dirty,
        overlay_cluster: u64,
    ) {
        if self.l2.contains(key) {
            return;
        }
        let claims = &self.claims;
        let in_use = |range: &std::ops::Range<u64>| claims_cover(claims, range, overlay_cluster);
        self.l2.insert(key, guest, source, dirty, in_use);
    }

    fn l2_host(&self, geometry: &Geometry, guest: u64) -> Result<u64, Error> {
        let entry = self.l1.entry(geometry.l1_index(guest) as usize)?;
        table_offset(entry)
            .ok_or_else(|| Error::InvalidRequest("L2 table disappeared before the update".into()))
    }

    fn l2_entry(&self, geometry: &Geometry, guest: u64) -> Result<u64, Error> {
        let host = self.l2_host(geometry, guest)?;
        let table = self.l2.get(key(0, host)).ok_or_else(l2_not_cached)?;
        Ok(table[geometry.l2_index(guest) as usize])
    }

    fn set_l2_entry(&mut self, geometry: &Geometry, guest: u64, entry: u64) -> Result<(), Error> {
        let host = self.l2_host(geometry, guest)?;
        let dirty = self.change();
        self.l2
            .set(
                key(0, host),
                geometry.l2_index(guest) as usize,
                entry,
                dirty,
            )
            .ok_or_else(l2_not_cached)
    }

    /// Set aside an Overlay cluster for the guest cluster holding `guest`.
    fn reserve(&mut self, geometry: &Geometry, guest: u64) -> Result<Reservation, Fail> {
        self.ensure_l2(geometry, guest)?;
        let entry = self.l2_entry(geometry, guest)?;
        let host = match cluster::classify(entry) {
            ClusterKind::Unallocated | ClusterKind::Zero { offset: None } => {
                self.alloc_cluster(geometry)?
            }
            ClusterKind::Zero {
                offset: Some(offset),
            } => {
                if entry & COPIED == 0 {
                    return Err(Error::shared_cluster().into());
                }
                offset
            }
            ClusterKind::Standard { .. } | ClusterKind::Compressed => {
                return Err(Error::InvalidRequest(
                    "guest cluster already has a host cluster".into(),
                )
                .into());
            }
        };
        let guest = guest - geometry.offset_in_cluster(guest);
        if let Some(claim) = self.claims.iter_mut().find(|claim| claim.guest == guest) {
            claim.host = Some(host);
        }
        Ok(Reservation { guest, host, entry })
    }

    /// Take the first free host cluster from the free cursor on. A refcount
    /// block the cache lacks stops the search as [`Fail::Miss`].
    fn alloc_cluster(&mut self, geometry: &Geometry) -> Result<u64, Fail> {
        let per_block = self.entries_per_block;
        let order = self.refcount_order;
        let total = self.refcount_block_offsets.len() * per_block;
        let mut index = self.free_from;
        while index < total {
            let block = index / per_block;
            let first = block * per_block;
            let end = first + per_block;
            let freeing = &self.freeing;
            let free = |at: &usize| freeing.binary_search(at).is_err();
            let block_host = self.refcount_block_offsets[block];
            if block_host == 0 {
                // No block counts these clusters, so each is free.
                match (index..end).find(free) {
                    Some(found) => return self.new_block(geometry, block, found),
                    None => {
                        index = end;
                        continue;
                    }
                }
            }
            let Some(bytes) = self.blocks.get(block) else {
                self.free_from = index;
                return Err(Fail::Miss(block_host));
            };
            let found =
                (index..end).find(|at| refcount::get(bytes, at - first, order) == 0 && free(at));
            let Some(found) = found else {
                index = end;
                continue;
            };
            let dirty = self.change();
            self.set_count(found, 1, dirty)?;
            self.free_from = found + 1;
            return Ok(found as u64 * geometry.cluster_size);
        }
        self.free_from = total;
        Err(Error::NoFreeCluster.into())
    }

    /// Cluster `index`, which no refcount block counts yet, becomes block
    /// `block` and counts itself. The caller gets the next free cluster.
    fn new_block(&mut self, geometry: &Geometry, block: usize, index: usize) -> Result<u64, Fail> {
        let dirty = self.change();
        let empty = Source::Empty(geometry.cluster_size as usize);
        self.cache_block(geometry, block, empty, dirty);
        self.set_count(index, 1, dirty)?;
        self.refcount_block_offsets[block] = index as u64 * geometry.cluster_size;
        self.refcount_table_dirty = dirty;
        self.free_from = index + 1;
        self.alloc_cluster(geometry)
    }

    /// Cache refcount block `block`, keeping the blocks of reserved clusters.
    fn cache_block(&mut self, geometry: &Geometry, block: usize, source: Source<'_>, dirty: Dirty) {
        let claims = &self.claims;
        let per_block = self.entries_per_block;
        self.blocks.insert(block, source, dirty, |block| {
            claims_hold(claims, block, geometry, per_block)
        });
    }

    /// Set the refcount of cluster `index`, a change made at `dirty`. Its
    /// block must be cached.
    fn set_count(&mut self, index: usize, value: u64, dirty: Dirty) -> Result<(), Error> {
        let order = self.refcount_order;
        let per_block = self.entries_per_block;
        let bytes = self
            .blocks
            .get_mut(index / per_block, dirty)
            .ok_or_else(|| Error::InvalidRequest("refcount block is not cached".into()))?;
        refcount::set(bytes, index % per_block, order, value)
    }

    /// The cached refcount of cluster `index`.
    fn count(&self, index: usize) -> Result<u64, Error> {
        let per_block = self.entries_per_block;
        let bytes = self
            .blocks
            .get(index / per_block)
            .ok_or_else(|| Error::InvalidRequest("refcount block is not cached".into()))?;
        Ok(refcount::get(bytes, index % per_block, self.refcount_order))
    }

    fn drop_refcount(&mut self, index: usize) -> Result<(), Error> {
        let dirty = self.change();
        self.drop_refcount_at(index, dirty)?;
        self.free_from = self.free_from.min(index);
        Ok(())
    }

    fn drop_refcount_at(&mut self, index: usize, dirty: Dirty) -> Result<(), Error> {
        let count = self.count(index)?;
        self.set_count(index, count.saturating_sub(1), dirty)
    }

    /// Let allocations take `clusters`, which are sorted, and return the
    /// transfers to wake for them.
    fn reuse(&mut self, clusters: &[usize]) -> Vec<Waker> {
        let Some(lowest) = clusters.first() else {
            return Vec::new();
        };
        self.freeing
            .retain(|index| clusters.binary_search(index).is_err());
        self.free_from = self.free_from.min(*lowest);
        std::mem::take(&mut self.reuse_waiters)
    }

    fn release_frees(&mut self, mark: u64, freed: &mut Freed) -> Result<Release, Error> {
        let per_block = self.entries_per_block;
        let mut at = 0;
        while at < self.frees.len() {
            let free = self.frees[at];
            if free.generation > mark {
                at += 1;
                continue;
            }
            let block = free.index / per_block;
            if !self.blocks.contains(block as u64) {
                let host_offset = self.refcount_block_offsets.get(block).copied().unwrap_or(0);
                if host_offset != 0 {
                    return Ok(Release::NeedRefcount { host_offset });
                }
                // No block counts the cluster, so there is no count to drop.
                self.frees.swap_remove(at);
                continue;
            }
            let dirty = self.change();
            self.drop_refcount_at(free.index, dirty)?;
            self.frees.swap_remove(at);
            if let Err(slot) = self.freeing.binary_search(&free.index) {
                self.freeing.insert(slot, free.index);
            }
            freed.clusters.push(free.index);
            if !freed.blocks.contains(&block) {
                freed.blocks.push(block);
            }
        }
        freed.clusters.sort_unstable();
        freed.blocks.sort_unstable();
        // A block another flush wrote since its drop is clean, and the fsync
        // that ends this release covers that write too.
        let writes = freed
            .blocks
            .iter()
            .filter_map(|&block| {
                let (generation, bytes) = self.blocks.dirty_block(block)?;
                Some(FlushWrite {
                    id: MetaId::Refcount(block),
                    generation,
                    offset: self.refcount_block_offsets[block],
                    bytes: bytes.to_vec(),
                    barrier: false,
                })
            })
            .collect();
        Ok(Release::Done(writes))
    }
}

fn add_waiter(waiters: &mut Vec<Waker>, waker: &Waker) {
    if !waiters.iter().any(|waiter| waiter.will_wake(waker)) {
        waiters.push(waker.clone());
    }
}

fn wake_all(waiters: Vec<Waker>) {
    for waiter in waiters {
        waiter.wake();
    }
}

fn no_layer(layer: usize) -> Error {
    Error::InvalidRequest(format!("backing layer {layer} does not exist"))
}

fn l2_not_cached() -> Error {
    Error::InvalidRequest("L2 table is not cached".into())
}

/// Whether an allocation in flight claims a guest cluster, of
/// `overlay_cluster` bytes, inside `range`.
fn claims_cover(claims: &[Claim], range: &std::ops::Range<u64>, overlay_cluster: u64) -> bool {
    claims
        .iter()
        .any(|claim| claim.guest < range.end && range.start < claim.guest + overlay_cluster)
}

/// Whether a reserved host cluster is counted by refcount block `block`.
fn claims_hold(claims: &[Claim], block: usize, geometry: &Geometry, per_block: usize) -> bool {
    claims.iter().any(|claim| {
        claim
            .host
            .is_some_and(|host| (host / geometry.cluster_size) as usize / per_block == block)
    })
}

/// The L1 index that names the L2 table at `host`.
/// The guest bytes the L2 table at `l1_index` maps.
fn table_guest(geometry: &Geometry, l1_index: usize) -> std::ops::Range<u64> {
    let span = geometry.l2_entries * geometry.cluster_size;
    let start = l1_index as u64 * span;
    start..start + span
}

fn view_cached(
    l1: &L1Table,
    cache: &L2Cache,
    layer: usize,
    geometry: &Geometry,
    guest: u64,
) -> Result<ClusterView, Error> {
    let Some(l2_host) = table_offset(l1.entry(geometry.l1_index(guest) as usize)?) else {
        return Ok(ClusterView::Hole);
    };
    let Some(table) = cache.get(key(layer, l2_host)) else {
        return Ok(ClusterView::NeedL2 {
            host_offset: l2_host,
        });
    };
    let l2_index = geometry.l2_index(guest) as usize;
    let entry = table.get(l2_index).copied().unwrap_or(0);
    match cluster::classify(entry) {
        ClusterKind::Unallocated => Ok(ClusterView::Hole),
        ClusterKind::Zero { .. } => Ok(ClusterView::Zero),
        ClusterKind::Compressed => Ok(ClusterView::Compressed),
        ClusterKind::Standard { offset } => Ok(ClusterView::Data {
            host_offset: offset,
            copied: entry & COPIED != 0,
        }),
    }
}

/// [`Qcow2Image::resolve_span`] in one QCOW2 Layer, for `guest` below its
/// `virtual_size`.
fn span_cached(
    l1: &L1Table,
    cache: &L2Cache,
    layer: usize,
    geometry: &Geometry,
    guest: u64,
    virtual_size: u64,
) -> Result<(SpanView, u64), Error> {
    let l1_index = geometry.l1_index(guest) as usize;
    let table = table_guest(geometry, l1_index);
    let table_end = table.end.min(virtual_size);
    let Some(l2_host) = table_offset(l1.entry(l1_index)?) else {
        return Ok((SpanView::Hole, table_end - guest));
    };
    let Some(entries) = cache.get(key(layer, l2_host)) else {
        return Ok((
            SpanView::NeedL2 {
                host_offset: l2_host,
            },
            0,
        ));
    };
    let view_of = |index: usize| match cluster::classify(entries.get(index).copied().unwrap_or(0)) {
        ClusterKind::Unallocated => SpanView::Hole,
        ClusterKind::Zero { .. } => SpanView::Zero,
        ClusterKind::Compressed | ClusterKind::Standard { .. } => SpanView::Allocated,
    };
    let first = geometry.l2_index(guest) as usize;
    let view = view_of(first);
    let last = ((table_end - table.start).div_ceil(geometry.cluster_size)) as usize;
    let mut next = first + 1;
    while next < last && view_of(next) == view {
        next += 1;
    }
    let run_end = (table.start + next as u64 * geometry.cluster_size).min(table_end);
    Ok((view, run_end - guest))
}

fn discard_cached(
    body: &mut OverlayBody,
    geometry: &Geometry,
    guest: u64,
    has_backing: bool,
) -> Result<Discard, Fail> {
    let Some(l2_host) = table_offset(body.l1.entry(geometry.l1_index(guest) as usize)?) else {
        if !has_backing {
            return Ok(Discard::Done { unmapped: None });
        }
        body.ensure_l2(geometry, guest)?;
        body.set_l2_entry(geometry, guest, zero_entry())?;
        return Ok(Discard::Done { unmapped: None });
    };
    let entry = match body.l2.get(key(0, l2_host)) {
        Some(table) => {
            let l2_index = geometry.l2_index(guest) as usize;
            table.get(l2_index).copied().unwrap_or(0)
        }
        None => {
            return Ok(Discard::NeedL2 {
                host_offset: l2_host,
            });
        }
    };
    match cluster::classify(entry) {
        ClusterKind::Zero { offset: None } => Ok(Discard::Done { unmapped: None }),
        ClusterKind::Unallocated => {
            if !has_backing {
                return Ok(Discard::Done { unmapped: None });
            }
            body.set_l2_entry(geometry, guest, zero_entry())?;
            Ok(Discard::Done { unmapped: None })
        }
        ClusterKind::Compressed => Err(Error::compressed_cluster().into()),
        ClusterKind::Standard { offset }
        | ClusterKind::Zero {
            offset: Some(offset),
        } => {
            geometry.cluster_index(offset)?;
            if entry & COPIED == 0 {
                return Err(Error::shared_cluster().into());
            }
            body.set_l2_entry(geometry, guest, zero_entry())?;
            Ok(Discard::Done {
                unmapped: Some(offset),
            })
        }
    }
}

fn pending_writes(
    body: &OverlayBody,
    cluster_size: usize,
    pad: usize,
) -> Result<Vec<FlushWrite>, Error> {
    let mut writes = Vec::new();
    for (index, generation, bytes) in body.blocks.dirty_blocks() {
        let offset = body.refcount_block_offsets[index];
        if offset == 0 {
            return Err(Error::InvalidImage(
                "a dirty refcount block has no host offset".into(),
            ));
        }
        writes.push(FlushWrite {
            id: MetaId::Refcount(index),
            generation,
            offset,
            bytes: bytes.to_vec(),
            barrier: false,
        });
    }
    writes.sort_unstable_by_key(|write| write.offset);
    let refcount_table = writes.len();
    if let Some(generation) = body.refcount_table_dirty {
        let table = cluster::encode_table(&body.refcount_block_offsets);
        push_table_writes(
            &mut writes,
            &table,
            body.refcount_table_offset,
            generation,
            cluster_size,
            pad,
            |last| MetaId::RefcountTable { last },
        );
    }
    let counted = writes.len();
    for (offset, generation, entries) in body.l2.dirty_overlay() {
        writes.push(FlushWrite {
            id: MetaId::L2(offset),
            generation,
            offset,
            bytes: cluster::encode_table(entries),
            barrier: false,
        });
    }
    writes[counted..].sort_unstable_by_key(|write| write.offset);
    let l1 = writes.len();
    if let Some(generation) = body.l1_dirty {
        let table = cluster::encode_table(&body.l1.entries);
        push_table_writes(
            &mut writes,
            &table,
            body.l1_table_offset,
            generation,
            cluster_size,
            pad,
            |last| MetaId::L1 { last },
        );
    }
    // Each table entry waits for what it names: a refcount table entry for
    // its new block, the map for the refcounts and guest bytes, and an L1
    // entry for its new L2 table. An index past the end names no write.
    for first in [refcount_table, counted, l1] {
        if let Some(write) = writes.get_mut(first) {
            write.barrier = true;
        }
    }
    Ok(writes)
}

/// Queue one write per cluster of an encoded table stored at `offset` and
/// last changed at `generation`. A last piece shorter than a cluster is
/// padded with zeros to a multiple of `pad`, the Overlay's direct I/O
/// offset alignment, as QEMU's `qcow2_write_l1_entry` pads past the end of
/// the L1 table. The table's clusters are its own, so the zeros overwrite
/// nothing, and a cluster is a multiple of `pad`, so the piece stays in it.
fn push_table_writes(
    writes: &mut Vec<FlushWrite>,
    table: &[u8],
    offset: u64,
    generation: u64,
    cluster_size: usize,
    pad: usize,
    id: impl Fn(bool) -> MetaId,
) {
    let pieces = table.len().div_ceil(cluster_size).max(1);
    for index in 0..pieces {
        let start = index * cluster_size;
        let end = (start + cluster_size).min(table.len());
        let mut bytes = table[start..end].to_vec();
        bytes.resize(bytes.len().next_multiple_of(pad.max(1)), 0);
        writes.push(FlushWrite {
            id: id(index + 1 == pieces),
            generation,
            offset: offset + start as u64,
            bytes,
            barrier: false,
        });
    }
}

/// The Backing file a QCOW2 Layer names, and its format.
struct Below {
    path: PathBuf,
    kind: BackingKind,
    /// The name as the Layer writes it, when the format is a guess from it.
    guessed_from: Option<String>,
}

/// The smallest cluster of the QCOW2 Layers above a file, and the file that
/// has it. Every piece of I/O that reaches a file stays inside one cluster
/// of each of them.
struct Above {
    cluster_size: u64,
    path: PathBuf,
}

/// A QCOW2 file at open, with what every Layer reads from it.
struct Qcow2File {
    file: File,
    alignment: DirectIoAlignment,
    header: Header,
    geometry: Geometry,
    l1: Vec<u64>,
    below: Option<Below>,
}

/// The Overlay at open, before any repair.
struct OpenedOverlay {
    overlay: Qcow2Overlay,
    file: File,
    alignment: DirectIoAlignment,
    /// The header of a dirty Overlay opened for writing, which the open
    /// repairs once the whole chain is checked.
    repair: Option<Header>,
    below: Option<Below>,
}

/// Open a file of the chain, read-write when `write`, with `O_DIRECT` when
/// `options` ask for it, and return it with the alignment its reads and
/// writes keep.
///
/// A direct file must report an alignment that divides the logical block
/// size and the smallest cluster `above` it, if any: every transfer is
/// whole logical blocks, and stays inside one cluster of each QCOW2 Layer
/// it passes (ADR-0082). Its own cluster size is checked once the header
/// gives it.
fn open_file(
    path: &Path,
    write: bool,
    options: OpenOptions,
    above: Option<&Above>,
) -> Result<(File, DirectIoAlignment), Error> {
    let mut open = std::fs::OpenOptions::new();
    open.read(true).write(write);
    if options.direct {
        open.custom_flags(libc::O_DIRECT);
    }
    let file = open.open(path).map_err(|error| map_io(path, error))?;
    if !options.direct {
        return Ok((file, DirectIoAlignment::BUFFERED));
    }
    let alignment = direct_io_alignment(&file).ok_or_else(|| {
        Error::InvalidPath(format!(
            "{} reports no direct I/O alignment",
            path.display()
        ))
    })??;
    check_alignment(path, alignment, options.logical_block_size, above)?;
    Ok((file, alignment))
}

/// Refuse a direct file at `path` whose `alignment` does not divide the
/// logical block size and the smallest cluster `above` it.
fn check_alignment(
    path: &Path,
    alignment: DirectIoAlignment,
    logical_block_size: u64,
    above: Option<&Above>,
) -> Result<(), Error> {
    let refuse = |message| Error::InvalidPath(format!("{}: {message}", path.display()));
    alignment
        .check("logical_block_size", logical_block_size)
        .map_err(refuse)?;
    if let Some(above) = above {
        let size = above.cluster_size;
        alignment
            .check_size(size, || {
                format!("cluster_size {size} of {}", above.path.display())
            })
            .map_err(refuse)?;
    }
    Ok(())
}

/// Open the QCOW2 file at a checked `path`, read-write for the Overlay and
/// read-only for a Backing file, and read its header and L1 table.
fn open_qcow2_file(
    path: &Path,
    seen: &mut Vec<PathBuf>,
    write: bool,
    options: OpenOptions,
    above: Option<&Above>,
) -> Result<Qcow2File, Error> {
    if seen.len() >= MAX_CHAIN {
        return Err(Error::InvalidImage("backing chain is too deep".into()));
    }
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if seen.contains(&canonical) {
        return Err(Error::InvalidImage("backing chain contains a cycle".into()));
    }
    seen.push(canonical);
    let (file, alignment) = open_file(path, write, options, above)?;
    let start = direct::read_at(&file, alignment, 0, header::HEADER_MIN)?;
    let geometry = header::geometry(&start)?;
    alignment
        .check("cluster_size", geometry.cluster_size)
        .map_err(|message| Error::InvalidPath(format!("{}: {message}", path.display())))?;
    let cluster0 = direct::read_at(&file, alignment, 0, geometry.cluster_size as usize)?;
    let header = header::parse_header(&cluster0)?;
    let l1 = direct::read_at(
        &file,
        alignment,
        header.l1_table_offset,
        header.l1_size as usize * 8,
    )?;
    let l1 = cluster::parse_table(&l1)?;
    for l2_host in l1.iter().copied().filter_map(table_offset) {
        header::check_aligned("L2 table", l2_host, &geometry)?;
    }
    let below = header
        .backing
        .as_ref()
        .map(|(name, format)| below(path, name, *format, options))
        .transpose()?;
    Ok(Qcow2File {
        file,
        alignment,
        header,
        geometry,
        l1,
        below,
    })
}

/// Open the Overlay at a checked `path`, read-write when `options` say,
/// with its open file and the Backing file it names. A dirty one opened for
/// writing comes back with the header its repair needs. No refcount block
/// is read: the cache fills on demand (ADR-0084).
fn open_overlay(
    path: &Path,
    seen: &mut Vec<PathBuf>,
    options: OpenOptions,
) -> Result<OpenedOverlay, Error> {
    let Qcow2File {
        file,
        alignment,
        header,
        geometry,
        l1,
        below,
    } = open_qcow2_file(path, seen, options.write, options, None)?;
    if !header
        .virtual_size
        .is_multiple_of(options.logical_block_size.max(1))
    {
        return Err(Error::InvalidImage(format!(
            "virtual size {} is not a multiple of logical_block_size {}",
            header.virtual_size, options.logical_block_size
        )));
    }
    let entries_per_block =
        refcount::entries_per_block(geometry.cluster_size, header.refcount_order);
    let refcount_block_offsets = load_refcount_table(&file, alignment, &header, &geometry)?;
    let overlay = Qcow2Overlay {
        virtual_size: header.virtual_size,
        geometry,
        write_alignment: alignment.offset_bytes() as usize,
        map: ClusterMap::new(OverlayBody {
            l1: L1Table { entries: l1 },
            l2: L2Cache::new(),
            l1_table_offset: header.l1_table_offset,
            l1_dirty: None,
            blocks: BlockCache::new(),
            refcount_order: header.refcount_order,
            refcount_block_offsets,
            refcount_table_offset: header.refcount_table_offset,
            refcount_table_dirty: None,
            entries_per_block,
            generation: 0,
            claims: Vec::with_capacity(CLAIM_ROOM),
            frees: Vec::with_capacity(FREE_ROOM),
            freeing: Vec::with_capacity(FREE_ROOM),
            grace: Grace::new(),
            reuse_waiters: Vec::new(),
            free_from: 0,
        }),
    };
    let repair = (options.write && header.dirty()).then_some(header);
    Ok(OpenedOverlay {
        overlay,
        file,
        alignment,
        repair,
        below,
    })
}

/// Open a QCOW2 Backing file at a checked `path` read-only. Its refcounts
/// are not read and a dirty one is not repaired: nothing writes it, and its
/// L1 and L2 tables stay valid while only its refcounts can lag.
fn open_qcow2_backing(
    path: &Path,
    seen: &mut Vec<PathBuf>,
    options: OpenOptions,
    above: &Above,
) -> Result<(Box<Qcow2Backing>, File, Option<Below>), Error> {
    let Qcow2File {
        file,
        header,
        geometry,
        l1,
        below,
        ..
    } = open_qcow2_file(path, seen, false, options, Some(above))?;
    let layer = Qcow2Backing {
        virtual_size: header.virtual_size,
        geometry,
        l1: L1Table { entries: l1 },
    };
    Ok((Box::new(layer), file, below))
}

/// The Backing file named `name` in the QCOW2 Layer at `layer`, with the
/// Backing format the Layer records, or a guess from the extension of `name`
/// when it records none and `options` allow one (ADR-0145).
fn below(
    layer: &Path,
    name: &str,
    recorded: Option<BackingKind>,
    options: OpenOptions,
) -> Result<Below, Error> {
    let path = resolve_backing(layer, name);
    if let Some(kind) = recorded {
        return Ok(Below {
            path,
            kind,
            guessed_from: None,
        });
    }
    if !options.guess_backing_format {
        return Err(Error::InvalidImage(format!(
            "{}: backing file {name} is missing backing_format; record it with \
             `qemu-img rebase -u -F`, or set guess_backing_format",
            layer.display()
        )));
    }
    let kind = guess_format(name).ok_or_else(|| {
        Error::InvalidImage(format!(
            "{}: backing file {name} is missing backing_format, and its name \
             gives no format to guess ({GUESSED_EXTENSIONS})",
            layer.display()
        ))
    })?;
    Ok(Below {
        path,
        kind,
        guessed_from: Some(name.to_string()),
    })
}

/// Open a raw-format Backing file read-only. A direct one must be a whole
/// number of offset alignment units long, since a read that reaches its end
/// stops there. A `guessed` one that starts with the QCOW2 magic is
/// refused: it is most likely a QCOW2 image, which raw reads would serve
/// as guest data (ADR-0145).
fn open_raw_format_layer(
    path: &Path,
    options: OpenOptions,
    above: &Above,
    guessed: bool,
) -> Result<(BackingLayer, File), Error> {
    let meta = check_image_path(path)?;
    let (file, alignment) = open_file(path, false, options, Some(above))?;
    let size = meta.len();
    let unit = alignment.offset_bytes();
    if !size.is_multiple_of(unit) {
        return Err(Error::InvalidPath(format!(
            "{}: size {size} is not a multiple of the direct I/O offset alignment {unit}",
            path.display()
        )));
    }
    if guessed && size >= header::MAGIC.len() as u64 {
        let start = direct::read_at(&file, alignment, 0, header::MAGIC.len())?;
        if start == header::MAGIC {
            return Err(Error::InvalidImage(format!(
                "{}: its name guesses raw, but it starts with the QCOW2 magic; \
                 record its format with `qemu-img rebase -u -F`",
                path.display()
            )));
        }
    }
    let layer = BackingLayer::RawFormat { size };
    Ok((layer, file))
}

fn resolve_backing(overlay: &Path, name: &str) -> PathBuf {
    let named = Path::new(name);
    if named.is_absolute() {
        named.to_path_buf()
    } else {
        overlay
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(named)
    }
}

/// The host offset of each refcount block, from the refcount table.
fn load_refcount_table(
    file: &File,
    alignment: DirectIoAlignment,
    header: &Header,
    geometry: &Geometry,
) -> Result<Vec<u64>, Error> {
    let table_bytes = header.refcount_table_clusters as usize * geometry.cluster_size as usize;
    let table = direct::read_at(file, alignment, header.refcount_table_offset, table_bytes)?;
    let offsets = cluster::parse_table(&table)?;
    for offset in offsets.iter().copied().filter(|offset| *offset != 0) {
        header::check_aligned("refcount block", offset, geometry)?;
    }
    Ok(offsets)
}

/// Recount every cluster the image references, write the counts to the
/// refcount blocks, and clear the dirty bit. A block that counts no
/// referenced cluster is written as zeros.
fn repair(
    file: &File,
    alignment: DirectIoAlignment,
    header: &Header,
    geometry: &Geometry,
    entries_per_block: usize,
    l1: &[u64],
    refcount_block_offsets: &[u64],
) -> Result<(), Error> {
    let counts = recount(
        file,
        alignment,
        header,
        geometry,
        entries_per_block,
        l1,
        refcount_block_offsets,
    )?;
    let zeros = vec![0_u8; geometry.cluster_size as usize];
    for (index, offset) in refcount_block_offsets.iter().copied().enumerate() {
        if offset == 0 {
            continue;
        }
        let bytes = counts.get(&index).unwrap_or(&zeros);
        direct::write_at(file, alignment, offset, bytes)?;
    }
    file.sync_all()?;
    let features = direct::read_at(file, alignment, 72, 8)?;
    let features: [u8; 8] = features[..]
        .try_into()
        .expect("eight bytes are a feature field");
    let value = u64::from_be_bytes(features) & !INCOMPAT_DIRTY;
    direct::write_at(file, alignment, 72, &value.to_be_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Count every cluster the image references, into only the refcount blocks
/// that count one, keyed by their number in the refcount table and held in
/// their on-disk encoding. A referenced cluster that no block counts fails.
fn recount(
    file: &File,
    alignment: DirectIoAlignment,
    header: &Header,
    geometry: &Geometry,
    entries_per_block: usize,
    l1: &[u64],
    refcount_block_offsets: &[u64],
) -> Result<BTreeMap<usize, Vec<u8>>, Error> {
    let mut counts = BTreeMap::new();
    let mut inc = |host: u64| -> Result<(), Error> {
        let index = geometry.cluster_index(host)?;
        let block = index / entries_per_block;
        let block_host = refcount_block_offsets.get(block).copied().ok_or_else(|| {
            Error::InvalidImage(format!("cluster {host} is outside the refcount table"))
        })?;
        if block_host == 0 {
            return Err(Error::InvalidImage(format!(
                "cluster {host} has no refcount block"
            )));
        }
        let bytes = counts
            .entry(block)
            .or_insert_with(|| vec![0_u8; geometry.cluster_size as usize]);
        let at = index % entries_per_block;
        let count = refcount::get(bytes, at, header.refcount_order) + 1;
        refcount::set(bytes, at, header.refcount_order, count)
    };
    inc(0)?;
    inc_range(
        &mut inc,
        header.l1_table_offset,
        header.l1_size as u64 * 8,
        geometry,
    )?;
    inc_range(
        &mut inc,
        header.refcount_table_offset,
        header.refcount_table_clusters as u64 * geometry.cluster_size,
        geometry,
    )?;
    for offset in refcount_block_offsets {
        if *offset != 0 {
            inc(*offset)?;
        }
    }
    for entry in l1 {
        let Some(l2_host) = table_offset(*entry) else {
            continue;
        };
        inc(l2_host)?;
        let bytes = direct::read_at(file, alignment, l2_host, geometry.cluster_size as usize)?;
        for l2_entry in cluster::parse_table(&bytes)? {
            match cluster::classify(l2_entry) {
                ClusterKind::Standard { offset }
                | ClusterKind::Zero {
                    offset: Some(offset),
                } => inc(offset)?,
                ClusterKind::Compressed => return Err(Error::compressed_cluster()),
                ClusterKind::Unallocated | ClusterKind::Zero { offset: None } => {}
            }
        }
    }
    Ok(counts)
}

fn inc_range(
    inc: &mut impl FnMut(u64) -> Result<(), Error>,
    offset: u64,
    len: u64,
    geometry: &Geometry,
) -> Result<(), Error> {
    if len == 0 {
        return Ok(());
    }
    let end = offset + len;
    let mut host = offset & !(geometry.cluster_size - 1);
    while host < end {
        inc(host)?;
        host += geometry.cluster_size;
    }
    Ok(())
}

/// Check that `path` names a regular file. A Raw File, a QCOW2 Overlay and
/// every Backing file go through this one check and its messages.
pub fn check_image_path(path: &Path) -> Result<std::fs::Metadata, Error> {
    if path.as_os_str().is_empty() {
        return Err(Error::InvalidPath("empty path".into()));
    }
    let metadata = std::fs::metadata(path).map_err(|error| map_io(path, error))?;
    if !metadata.is_file() {
        return Err(Error::InvalidPath(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    Ok(metadata)
}

fn map_io(path: &Path, error: std::io::Error) -> Error {
    if error.kind() == ErrorKind::NotFound {
        Error::NotFound(path.to_path_buf())
    } else {
        Error::Io(error)
    }
}

#[cfg(test)]
mod tests;
