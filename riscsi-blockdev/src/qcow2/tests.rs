use super::*;
use std::sync::Arc;
use std::time::Duration;

use riscsi_qcow2::{ImageSpec, MetaId, write_image};
use uring::{IORing, RegionSpec};

use crate::block_device_api::duplicate_layer_fds;
use crate::buffered_io::BufferedIO;
use crate::page_cache::tests::{cached_pages, direct_io_dir};
use crate::transfer::{MediumTransfer, TransferStep};

async fn await_within<T>(
    ring: &IORing,
    limit: Duration,
    what: &str,
    operation: impl std::future::Future<Output = T>,
) -> T {
    let mut operation = std::pin::pin!(operation);
    let mut deadline = std::pin::pin!(ring.sleep(limit));
    let output = std::future::poll_fn(|context| {
        if deadline.as_mut().poll(context).is_ready() {
            panic!("{what} timed out after {limit:?}");
        }
        operation.as_mut().poll(context)
    })
    .await;
    if deadline.as_mut().get_mut().cancel() {
        let _ = std::future::poll_fn(|context| deadline.as_mut().poll(context)).await;
    }
    output
}

#[test]
fn config_defaults_logical_block_size_to_512() {
    let config = Qcow2BlockDeviceConfig::new("/tmp/disk.qcow2");
    assert_eq!(config.logical_block_size, LogicalBlockSize::DEFAULT);
}

#[test]
fn open_propagates_missing_image_error() {
    let name = BlockDeviceName::new("qcow0").unwrap();
    let config = Qcow2BlockDeviceConfig::new("/no/such/riscsi-qcow2-image.qcow2");
    let error = Qcow2BlockDevice::open(name, config).unwrap_err();
    assert!(matches!(error, Error::Qcow2(_)));
}

fn open_image(path: &std::path::Path, lbs: u32) -> Arc<Qcow2BlockDevice> {
    let name = BlockDeviceName::new("qcow0").unwrap();
    let config = Qcow2BlockDeviceConfig::new(path)
        .with_logical_block_size(LogicalBlockSize::new(lbs).unwrap());
    Arc::new(Qcow2BlockDevice::open(name, config).unwrap())
}

fn register_pair(
    ring: &IORing,
    guest_bytes: usize,
    scratch_bytes: usize,
) -> (uring::BufferRegionId, uring::BufferRegionId) {
    let guest = RegionSpec::aligned(guest_bytes, 4).unwrap();
    let scratch = RegionSpec::aligned(scratch_bytes, 4).unwrap();
    (
        ring.register_region(guest).unwrap(),
        ring.register_region(scratch).unwrap(),
    )
}

/// The Target's duplicates of `device`'s layer descriptors.
fn layers_of(device: &Qcow2BlockDevice) -> Rc<[OwnedFd]> {
    duplicate_layer_fds(device).expect("duplicate layer descriptors")
}

fn guest_prefix(buffer: &uring::Buffer, len: usize) -> Vec<u8> {
    buffer.as_slice()[..len].to_vec()
}

/// Run one transfer to completion. It may finish without a ring operation.
fn drive(
    regions: u32,
    start: impl FnOnce(&IORing) -> Box<dyn MediumTransfer>,
) -> Result<Vec<u8>, String> {
    let driver = IORing::new(32, regions).expect("loop");
    let ring = driver.clone();
    driver.block_on(async move {
        let mut transfer = start(&ring);
        let mut last = None;
        loop {
            match transfer.poll(&ring, last.take()) {
                Ok(TransferStep::Finished) => {
                    let Some(buffer) = ring.keep_first(transfer.take_all()) else {
                        return Ok(Vec::new());
                    };
                    let guest = guest_prefix(&buffer, buffer.len());
                    ring.give_back(buffer);
                    return Ok(guest);
                }
                Ok(TransferStep::Unpunched(error)) => panic!("a punch failed: {error}"),
                Ok(TransferStep::Pending(op)) => {
                    last = Some(
                        await_within(&ring, Duration::from_secs(5), "transfer step", op).await,
                    );
                }
                Err(err) => {
                    ring.give_back_all(transfer.take_all());
                    return Err(err.to_string());
                }
            }
        }
    })
}

#[test]
fn open_repairs_a_dirty_image() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dirty.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.dirty = true;
    spec.data_refcount = 0;
    write_image(&path, &spec).unwrap();
    let _device = open_image(&path, 512);
    let bytes = std::fs::read(&path).unwrap();
    let features = u64::from_be_bytes(bytes[72..80].try_into().unwrap());
    assert_eq!(features & 1, 0);
}

#[test]
fn read_allocated_cluster_and_hole_zeros() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.data_guest = Some(0);
    spec.data = vec![0x5a; 512];
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0x5a; 512]);

    let zeros = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 512, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&zeros[..512], &[0; 512]);
}

#[test]
fn read_a_raw_format_and_a_qcow2_backing_file() {
    let dir = tempfile::tempdir().unwrap();
    let base_raw = dir.path().join("base.raw");
    std::fs::write(&base_raw, vec![0x22; 4096]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0x22; 512]);

    let base_qcow2 = dir.path().join("base.qcow2");
    let mut base = ImageSpec::empty(4096);
    base.data_guest = Some(0);
    base.data = vec![0x33; 512];
    write_image(&base_qcow2, &base).unwrap();
    let child = dir.path().join("child.qcow2");
    let mut child_spec = ImageSpec::empty(4096);
    child_spec.backing_name = Some("base.qcow2".into());
    child_spec.backing_kind = Some(riscsi_qcow2::BackingKind::Qcow2);
    write_image(&child, &child_spec).unwrap();
    let child_device = open_image(&child, 512);
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        child_device
            .begin_read(
                ring,
                &layers_of(&child_device),
                0,
                guest,
                512,
                Some(scratch),
            )
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0x33; 512]);
}

#[test]
fn a_dirty_read_only_backing_file_is_read_and_never_written() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.qcow2");
    let mut base_spec = ImageSpec::empty(4096);
    base_spec.data_guest = Some(0);
    base_spec.data = vec![0x44; 512];
    base_spec.dirty = true;
    base_spec.data_refcount = 0;
    write_image(&base, &base_spec).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o444)).unwrap();
    let before = std::fs::read(&base).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.backing_name = Some("base.qcow2".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Qcow2);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    let read_lba0 = || {
        drive(2, |ring| {
            let (guest_region, scratch_region) = register_pair(ring, 512, 512);
            let guest = ring.checkout(guest_region).unwrap();
            let scratch = ring.checkout(scratch_region).unwrap();
            device
                .begin_read(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
                .unwrap()
        })
        .unwrap()
    };
    assert_eq!(&read_lba0()[..512], &[0x44; 512]);
    drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice().fill(0x55);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_write(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read_lba0()[..512], &[0x55; 512]);
    assert_eq!(std::fs::read(&base).unwrap(), before);
}

/// An Overlay with `overlay_bits` clusters over a QCOW2 Backing file with
/// `base_bits` clusters that holds `data` at guest offset `data_guest`.
fn mixed_cluster_chain(
    dir: &std::path::Path,
    overlay_bits: u32,
    base_bits: u32,
    data_guest: u64,
    data: Vec<u8>,
) -> (Arc<Qcow2BlockDevice>, std::path::PathBuf) {
    let base = dir.join("base.qcow2");
    let mut base_spec = ImageSpec::empty(4096);
    base_spec.cluster_bits = base_bits;
    base_spec.data_guest = Some(data_guest);
    base_spec.data = data;
    write_image(&base, &base_spec).unwrap();
    let overlay = dir.join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.cluster_bits = overlay_bits;
    spec.backing_name = Some("base.qcow2".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Qcow2);
    write_image(&overlay, &spec).unwrap();
    (open_image(&overlay, 512), base)
}

#[test]
fn a_guessed_backing_format_serves_the_raw_format_backing_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("base.img"), vec![0x22; 4096]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.backing_name = Some("base.img".into());
    write_image(&overlay, &spec).unwrap();
    let name = BlockDeviceName::new("qcow0").unwrap();

    let refused =
        Qcow2BlockDevice::open(name.clone(), Qcow2BlockDeviceConfig::new(&overlay)).unwrap_err();
    assert!(
        refused.to_string().contains("missing backing_format"),
        "{refused}"
    );

    let config = Qcow2BlockDeviceConfig::new(&overlay).with_guess_backing_format(true);
    let device = Arc::new(Qcow2BlockDevice::open(name, config).unwrap());
    assert_eq!(device.guess_backing_format(), Some(true));
    assert_eq!(read_bytes(&device, 0, 512), vec![0x22; 512]);
}

fn read_bytes(device: &Arc<Qcow2BlockDevice>, offset: u64, len: usize) -> Vec<u8> {
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, len, 1024);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(device), offset, guest, len, Some(scratch))
            .unwrap()
    })
    .unwrap();
    read[..len].to_vec()
}

fn write_bytes(device: &Arc<Qcow2BlockDevice>, offset: u64, fill: u8) {
    drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice().fill(fill);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_write(ring, &layers_of(device), offset, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
}

#[test]
fn a_backing_file_with_larger_clusters_is_read_at_its_own_offsets() {
    let dir = tempfile::tempdir().unwrap();
    let data = [vec![0x11; 512], vec![0x22; 512]].concat();
    let (device, base) = mixed_cluster_chain(dir.path(), 9, 10, 0, data.clone());
    assert_eq!(device.scratch_bytes(), Some(1024));
    let before = std::fs::read(&base).unwrap();
    assert_eq!(read_bytes(&device, 0, 1024), data);
    write_bytes(&device, 512, 0x55);
    assert_eq!(
        read_bytes(&device, 0, 1024),
        [vec![0x11; 512], vec![0x55; 512]].concat()
    );
    assert_eq!(std::fs::read(&base).unwrap(), before);
}

#[test]
fn a_backing_file_with_smaller_clusters_fills_the_overlay_cluster_in_pieces() {
    let dir = tempfile::tempdir().unwrap();
    let (device, base) = mixed_cluster_chain(dir.path(), 10, 9, 512, vec![0x33; 512]);
    let before = std::fs::read(&base).unwrap();
    assert_eq!(
        read_bytes(&device, 0, 1024),
        [vec![0; 512], vec![0x33; 512]].concat()
    );
    write_bytes(&device, 0, 0x55);
    assert_eq!(
        read_bytes(&device, 0, 1024),
        [vec![0x55; 512], vec![0x33; 512]].concat()
    );
    assert_eq!(std::fs::read(&base).unwrap(), before);
}

#[test]
fn allocating_write_is_visible_before_metadata_reaches_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let device = open_image(&path, 512);
    drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice().fill(0xab);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_write(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    let pending = device.image.pending_flush().unwrap();
    let l2 = pending
        .iter()
        .find(|write| matches!(write.id, MetaId::L2(_)))
        .expect("dirty L2");
    let file = std::fs::read(&path).unwrap();
    let l2_off = l2.offset as usize;
    if file.len() >= l2_off + 8 {
        assert_eq!(&file[l2_off..l2_off + 8], &[0; 8]);
    }
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0xab; 512]);
}

#[test]
fn partial_copy_up_keeps_the_rest_of_the_backing_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 2048]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(2048);
    spec.cluster_bits = 10;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice()[..512].fill(0xab);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_write(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 1024, 1024);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 0, guest, 1024, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0xab; 512]);
    assert_eq!(&read[512..1024], &[0x22; 512]);
}

/// Run one read to completion and count its ring operations. Returns the
/// count and the bytes read.
fn read_counting_ops(device: &Arc<Qcow2BlockDevice>, offset: u64, len: usize) -> (usize, Vec<u8>) {
    let driver = IORing::new(32, 2).expect("loop");
    let ring = driver.clone();
    let device = Arc::clone(device);
    driver.block_on(async move {
        let (guest_region, scratch_region) = register_pair(&ring, len, 1024);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        let mut transfer = device
            .begin_read(
                &ring,
                &layers_of(&device),
                offset,
                guest,
                len,
                Some(scratch),
            )
            .unwrap();
        let ops = count_ops(&ring, &mut transfer).await;
        let buffers: Vec<_> = transfer.take_all().into_iter().collect();
        let read = guest_prefix(&buffers[0], len);
        ring.give_back_all(buffers);
        (ops, read)
    })
}

/// Run `transfer` to its end and count its ring operations.
async fn count_ops(ring: &IORing, transfer: &mut Box<dyn MediumTransfer>) -> usize {
    let mut ops = 0;
    let mut last = None;
    loop {
        match transfer.poll(ring, last.take()).unwrap() {
            TransferStep::Unpunched(error) => panic!("a punch failed: {error}"),
            TransferStep::Finished => return ops,
            TransferStep::Pending(op) => {
                ops += 1;
                let done = await_within(ring, Duration::from_secs(5), "transfer step", op);
                last = Some(done.await);
            }
        }
    }
}

/// Run one write to completion and count its ring operations. Returns the
/// count and the scratch buffer's bytes.
fn write_counting_ops(
    device: &Arc<Qcow2BlockDevice>,
    offset: u64,
    bytes: &[u8],
    scratch_fill: u8,
) -> (usize, Vec<u8>) {
    let driver = IORing::new(32, 2).expect("loop");
    let ring = driver.clone();
    let device = Arc::clone(device);
    let bytes = bytes.to_vec();
    driver.block_on(async move {
        let (guest_region, scratch_region) = register_pair(&ring, bytes.len(), 1024);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice()[..bytes.len()].copy_from_slice(&bytes);
        let mut scratch = ring.checkout(scratch_region).unwrap();
        scratch.as_mut_slice().fill(scratch_fill);
        let mut transfer = device
            .begin_write(
                &ring,
                &layers_of(&device),
                offset,
                guest,
                bytes.len(),
                Some(scratch),
            )
            .unwrap();
        let ops = count_ops(&ring, &mut transfer).await;
        let buffers: Vec<_> = transfer.take_all().into_iter().collect();
        let scratch = buffers[1].as_slice().to_vec();
        ring.give_back_all(buffers);
        (ops, scratch)
    })
}

#[test]
fn a_partial_write_to_an_allocated_cluster_goes_straight_to_its_host_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.cluster_bits = 10;
    spec.data_guest = Some(0);
    spec.data = vec![0xa5; 1024];
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    // A read caches the L2 table, so the write resolves without a miss.
    assert_eq!(read_bytes(&device, 0, 512), vec![0xa5; 512]);
    let (ops, scratch) = write_counting_ops(&device, 512, &[0x5a; 512], 0xee);
    assert_eq!(ops, 1);
    assert_eq!(scratch, vec![0xee; 1024]);
    assert_eq!(
        read_bytes(&device, 0, 1024),
        [vec![0xa5; 512], vec![0x5a; 512]].concat()
    );
}

#[test]
fn a_whole_cluster_write_reads_no_backing_file_and_leaves_scratch_alone() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 4096]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.cluster_bits = 10;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    device.image.warm_refcount_cache().unwrap();
    let (ops, scratch) = write_counting_ops(&device, 1024, &[0x5a; 1024], 0xee);
    assert_eq!(ops, 1);
    assert_eq!(scratch, vec![0xee; 1024]);
    assert_eq!(
        read_bytes(&device, 0, 3072),
        [vec![0x22; 1024], vec![0x5a; 1024], vec![0x22; 1024]].concat()
    );
    assert_eq!(std::fs::read(&base).unwrap(), vec![0x22; 4096]);
}

fn unmap_bytes(device: &Arc<Qcow2BlockDevice>, offset: u64, len: u64) {
    drive(2, |ring| {
        let (_guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_unmap(ring, &layers_of(device), offset, len, Some(scratch))
            .unwrap()
    })
    .unwrap();
}

#[test]
fn a_whole_cluster_write_over_a_zero_cluster_allocates_without_scratch() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 4096]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.cluster_bits = 10;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    unmap_bytes(&device, 0, 1024);
    assert_eq!(read_bytes(&device, 0, 1024), vec![0; 1024]);
    let (ops, scratch) = write_counting_ops(&device, 0, &[0x5a; 1024], 0xee);
    assert_eq!(ops, 1);
    assert_eq!(scratch, vec![0xee; 1024]);
    assert_eq!(
        read_bytes(&device, 0, 2048),
        [vec![0x5a; 1024], vec![0x22; 1024]].concat()
    );
}

/// An image of 512-byte clusters whose first clusters are written in `order`,
/// each filled with its number plus 1, so the file holds them in that order.
fn image_written_in(dir: &tempfile::TempDir, order: &[u64]) -> Arc<Qcow2BlockDevice> {
    let path = dir.path().join("written.qcow2");
    write_image(&path, &ImageSpec::empty(2 * TABLE_SPAN)).unwrap();
    let device = open_image(&path, 512);
    for &cluster in order {
        write_bytes(&device, cluster * 512, cluster as u8 + 1);
    }
    device
}

#[test]
fn neighbouring_clusters_move_in_one_operation() {
    let dir = tempfile::tempdir().unwrap();
    let device = image_written_in(&dir, &[0, 1, 2, 3]);
    let (ops, read) = read_counting_ops(&device, 0, 2048);
    assert_eq!(ops, 1);
    assert_eq!(
        read,
        [vec![1; 512], vec![2; 512], vec![3; 512], vec![4; 512]].concat()
    );
    let data: Vec<u8> = (0..1024_u32).map(|index| (index / 4) as u8).collect();
    let (ops, scratch) = write_counting_ops(&device, 512, &data, 0xee);
    assert_eq!(ops, 1);
    assert_eq!(scratch, vec![0xee; 1024]);
    let expected = [vec![1; 512], data, vec![4; 512]].concat();
    assert_eq!(read_counting_ops(&device, 0, 2048), (1, expected));
}

#[test]
fn joined_clusters_may_start_and_end_inside_a_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.qcow2");
    let mut spec = ImageSpec::empty(8192);
    spec.cluster_bits = 10;
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    for cluster in 0..3 {
        write_counting_ops(&device, cluster * 1024, &[cluster as u8 + 1; 1024], 0);
    }
    let (ops, _) = write_counting_ops(&device, 512, &[0x5a; 2048], 0xee);
    assert_eq!(ops, 1);
    assert_eq!(read_counting_ops(&device, 512, 2048), (1, vec![0x5a; 2048]));
    assert_eq!(
        read_bytes(&device, 0, 3072),
        [vec![1; 512], vec![0x5a; 2048], vec![3; 512]].concat()
    );
}

#[test]
fn clusters_apart_in_the_file_move_in_operations_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    // The file holds 2, 3, 0, 1 and then 4.
    let device = image_written_in(&dir, &[2, 3, 0, 1, 4]);
    let expected: Vec<u8> = (1..=5).flat_map(|fill| [fill; 512]).collect();
    assert_eq!(read_counting_ops(&device, 0, 2560), (3, expected));
    let data: Vec<u8> = (0..5).flat_map(|cluster| [0x40 + cluster; 512]).collect();
    assert_eq!(write_counting_ops(&device, 0, &data, 0).0, 3);
    assert_eq!(read_bytes(&device, 0, 2560), data);
}

#[test]
fn a_joined_operation_stops_at_an_unallocated_cluster() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("base.raw"), vec![0x22; 4096]).unwrap();
    let path = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    write_bytes(&device, 0, 0x11);
    write_bytes(&device, 512, 0x11);
    let expected = [vec![0x11; 1024], vec![0x22; 512]].concat();
    assert_eq!(read_counting_ops(&device, 0, 1536), (2, expected));
    let (ops, _) = write_counting_ops(&device, 0, &[0x5a; 1536], 0);
    assert_eq!(ops, 2);
    assert_eq!(
        read_bytes(&device, 0, 2048),
        [vec![0x5a; 1536], vec![0x22; 512]].concat()
    );
}

/// The second table is not cached at first. A joined operation stops there,
/// and the transfer loads the table and goes on.
#[test]
fn clusters_join_across_l2_tables_once_both_are_cached() {
    let dir = tempfile::tempdir().unwrap();
    let last = TABLE_SPAN / 512 - 1;
    // The second table is allocated by the first write past it, so that
    // the clusters around the boundary are neighbours in the file.
    let device = image_written_in(&dir, &[0, last + 2, last, last + 1]);
    flush(&device);
    assert_eq!(
        host_of(&device, TABLE_SPAN),
        host_of(&device, TABLE_SPAN - 512) + 512
    );
    drop(device);
    let device = open_image(&dir.path().join("written.qcow2"), 512);
    let expected = [vec![last as u8 + 1; 512], vec![last as u8 + 2; 512]].concat();
    let read = || read_counting_ops(&device, TABLE_SPAN - 512, 1024);
    assert_eq!(read(), (4, expected.clone()), "two tables, two clusters");
    assert_eq!(read(), (1, expected));
}

/// A joined write must not reach a cluster another reference may share.
#[test]
fn a_joined_write_stops_before_a_shared_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let device = image_written_in(&dir, &[0, 1]);
    flush(&device);
    let shared = host_of(&device, 512);
    drop(device);
    let path = dir.path().join("written.qcow2");
    let mut image = std::fs::read(&path).unwrap();
    // The L2 entry of cluster 1, without the COPIED bit.
    let copied = (shared | 1 << 63).to_be_bytes();
    let entries: Vec<usize> = (0..image.len())
        .step_by(8)
        .filter(|&at| image[at..at + 8] == copied)
        .collect();
    let [entry] = entries[..] else {
        panic!("cluster 1 is mapped at {entries:?}");
    };
    image[entry..entry + 8].copy_from_slice(&shared.to_be_bytes());
    std::fs::write(&path, &image).unwrap();

    let device = open_image(&path, 512);
    let before = [vec![1; 512], vec![2; 512]].concat();
    assert_eq!(read_bytes(&device, 0, 1024), before);
    assert_eq!(read_counting_ops(&device, 0, 1024), (1, before));
    let error = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 1024, 1024);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice().fill(0x5a);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_write(ring, &layers_of(&device), 0, guest, 1024, Some(scratch))
            .unwrap()
    })
    .unwrap_err();
    assert!(error.contains("is shared"), "{error}");
    assert_eq!(read_bytes(&device, 512, 512), vec![2; 512]);
}

/// The hold of a joined write covers its last cluster as well as its first.
#[test]
fn a_joined_write_never_lands_on_a_reused_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let device = image_written_in(&dir, &[0, 1]);
    let freed = host_of(&device, 512);
    let driver = IORing::new(32, 4).expect("loop");
    let ring = driver.clone();
    let writing = Arc::clone(&device);
    driver.block_on(async move {
        let device = writing;
        let held_regions = register_pair(&ring, 1024, 1024);
        let other_regions = register_pair(&ring, 512, 1024);
        let mut guest = ring.checkout(held_regions.0).unwrap();
        guest.as_mut_slice().fill(0xab);
        let scratch = ring.checkout(held_regions.1).unwrap();
        let mut held = device
            .begin_write(&ring, &layers_of(&device), 0, guest, 1024, Some(scratch))
            .unwrap();
        let TransferStep::Pending(op) = held.poll(&ring, None).unwrap() else {
            panic!("the write needs a ring operation");
        };
        unmap_flush_and_write_next(&device, &ring, other_regions, 512, 0x11).await;
        let next = step(&ring, &mut held, op).await.1;
        assert!(matches!(next, TransferStep::Finished), "one operation");
        finish(&ring, &mut held, next).await;
    });
    assert_eq!(read_bytes(&device, 1024, 512), vec![0x11; 512]);
    write_bytes(&device, 1536, 0x22);
    assert_eq!(host_of(&device, 1536), freed, "the write let it go");
}

#[test]
fn a_write_to_a_shared_cluster_fails_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.cluster_bits = 10;
    spec.data_guest = Some(0);
    spec.data = vec![0xa5; 1024];
    spec.data_refcount = 2;
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    let before = std::fs::read(&path).unwrap();
    for len in [512, 1024] {
        let error = drive(2, |ring| {
            let (guest_region, scratch_region) = register_pair(ring, len, 1024);
            let mut guest = ring.checkout(guest_region).unwrap();
            guest.as_mut_slice().fill(0x5a);
            let scratch = ring.checkout(scratch_region).unwrap();
            device
                .begin_write(ring, &layers_of(&device), 0, guest, len, Some(scratch))
                .unwrap()
        })
        .unwrap_err();
        assert!(error.contains("is shared"), "{len}: {error}");
    }
    assert_eq!(read_bytes(&device, 0, 1024), vec![0xa5; 1024]);
    assert!(device.image.pending_flush().unwrap().is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// An image whose guest cluster 0 is a preallocated zero cluster at host
/// cluster 5, holding stale 0xa5 bytes.
fn preallocated_zero_image(path: &std::path::Path) {
    let mut spec = ImageSpec::empty(4096);
    spec.cluster_bits = 10;
    spec.data_guest = Some(0);
    spec.data = vec![0xa5; 1024];
    spec.preallocated_zero = true;
    write_image(path, &spec).unwrap();
}

fn host_cluster_5(path: &std::path::Path) -> Vec<u8> {
    std::fs::read(path).unwrap()[5 * 1024..6 * 1024].to_vec()
}

#[test]
fn a_partial_write_to_a_preallocated_zero_cluster_reuses_its_host_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zero.qcow2");
    preallocated_zero_image(&path);
    let device = open_image(&path, 512);
    let len = std::fs::metadata(&path).unwrap().len();
    assert_eq!(read_bytes(&device, 0, 1024), vec![0; 1024]);
    write_bytes(&device, 512, 0x5a);
    let expected = [vec![0; 512], vec![0x5a; 512]].concat();
    assert_eq!(read_bytes(&device, 0, 1024), expected);
    assert_eq!(host_cluster_5(&path), expected);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
}

#[test]
fn a_whole_cluster_write_to_a_preallocated_zero_cluster_reuses_its_host_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zero.qcow2");
    preallocated_zero_image(&path);
    let device = open_image(&path, 512);
    let len = std::fs::metadata(&path).unwrap().len();
    assert_eq!(read_bytes(&device, 0, 512), vec![0; 512]);
    let (ops, scratch) = write_counting_ops(&device, 0, &[0x5a; 1024], 0xee);
    assert_eq!(ops, 1);
    assert_eq!(scratch, vec![0xee; 1024]);
    assert_eq!(read_bytes(&device, 0, 1024), vec![0x5a; 1024]);
    assert_eq!(host_cluster_5(&path), vec![0x5a; 1024]);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
}

#[test]
fn flush_writes_refcounts_then_l2_then_l1() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let device = open_image(&path, 512);
    drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice().fill(0xcd);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_write(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    let pending = device.image.pending_flush().unwrap();
    assert_eq!(pending.len(), 3, "{pending:?}");
    assert!(matches!(pending[0].id, MetaId::Refcount(_)));
    assert!(matches!(pending[1].id, MetaId::L2(_)));
    assert!(matches!(pending[2].id, MetaId::L1 { last: true }));
    let writes = pending.len();
    let io = layers_of(&device);
    let ring = IORing::new(32, 2).expect("loop");
    let flushing = Arc::clone(&device);
    let syncs = ring.block_on({
        let ring = ring.clone();
        async move {
            let (_guest_region, scratch_region) = register_pair(&ring, 512, 512);
            let scratch = ring.checkout(scratch_region).unwrap();
            let mut active = flushing.begin_flush(&ring, &io, Some(scratch)).unwrap();
            let mut index = 0_usize;
            let mut syncs = Vec::new();
            let mut last = None;
            loop {
                match active.poll(&ring, last.take()).unwrap() {
                    TransferStep::Unpunched(error) => panic!("a punch failed: {error}"),
                    TransferStep::Finished => {
                        ring.give_back_all(active.take_all());
                        break;
                    }
                    TransferStep::Pending(op) => {
                        let done =
                            await_within(&ring, Duration::from_secs(5), "transfer step", op).await;
                        if done.value.is_ok() && done.buffer.is_some() {
                            let file = std::fs::read(&path).unwrap();
                            let write = &pending[index];
                            let start = write.offset as usize;
                            let end = start + write.bytes.len();
                            assert_eq!(&file[start..end], write.bytes.as_slice());
                            if index + 1 < pending.len() {
                                let next = &pending[index + 1];
                                let next_at = next.offset as usize;
                                if file.len() >= next_at + 8 {
                                    assert_eq!(&file[next_at..next_at + 8], &[0; 8]);
                                }
                            }
                            index += 1;
                        }
                        if done.value.is_ok() && done.buffer.is_none() {
                            syncs.push(index);
                        }
                        last = Some(done);
                    }
                }
            }
            syncs
        }
    });
    // The refcount block is fsynced before the new L2 table is written, the
    // table before the L1 entry that points at it, and the map after them.
    assert_eq!(syncs, vec![1, 2, writes]);
    assert!(device.image.pending_flush().unwrap().is_empty());
}

/// A clean image flushes with one fsync, and a second poll with no completion
/// is refused instead of submitting the fsync again.
#[test]
fn flush_fsync_submits_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let device = open_image(&path, 512);
    let driver = IORing::new(32, 2).expect("loop");
    let ring = driver.clone();
    driver.block_on(async move {
        let (_guest_region, scratch_region) = register_pair(&ring, 512, 512);
        let scratch = ring.checkout(scratch_region).unwrap();
        let mut active = device
            .begin_flush(&ring, &layers_of(&device), Some(scratch))
            .unwrap();
        let first = active.poll(&ring, None).expect("first poll");
        assert!(matches!(first, TransferStep::Pending(_)));
        active.poll(&ring, None).expect_err("second poll");
        ring.give_back_all(active.take_all());
    });
}

/// Flush `device` and return, for each fsync it submits, the metadata
/// still pending when that fsync lands.
fn pending_at_each_fsync(device: &Arc<Qcow2BlockDevice>) -> Vec<Vec<MetaId>> {
    pending_at_each_fsync_of(device, |ring, device, guest, scratch| {
        ring.give_back(guest);
        device
            .begin_flush(ring, &layers_of(device), Some(scratch))
            .unwrap()
    })
}

/// Run the transfer `begin` starts and return, for each fsync it submits,
/// the metadata still pending when that fsync lands.
fn pending_at_each_fsync_of(
    device: &Arc<Qcow2BlockDevice>,
    begin: impl FnOnce(
        &IORing,
        &Arc<Qcow2BlockDevice>,
        uring::Buffer,
        uring::Buffer,
    ) -> Box<dyn MediumTransfer>
    + 'static,
) -> Vec<Vec<MetaId>> {
    let driver = IORing::new(32, 2).expect("loop");
    let ring = driver.clone();
    let device = Arc::clone(device);
    driver.block_on(async move {
        let (guest_region, scratch_region) = register_pair(&ring, 512, 512);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        let mut transfer = begin(&ring, &device, guest, scratch);
        let mut fsyncs = Vec::new();
        let mut last = None;
        loop {
            match transfer.poll(&ring, last.take()).unwrap() {
                TransferStep::Unpunched(error) => panic!("a punch failed: {error}"),
                TransferStep::Finished => break,
                TransferStep::Pending(op) => {
                    let done = await_within(&ring, Duration::from_secs(5), "step", op).await;
                    if done.buffer.is_none() {
                        let pending = device.image.pending_flush().unwrap();
                        fsyncs.push(pending.iter().map(|write| write.id).collect());
                    }
                    last = Some(done);
                }
            }
        }
        ring.give_back_all(transfer.take_all());
        fsyncs
    })
}

/// A reused preallocated zero cluster changes no refcount, yet its guest
/// bytes still reach disk before the L2 entry that maps them.
#[test]
fn a_flush_that_maps_a_reused_cluster_fsyncs_its_data_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zero.qcow2");
    let mut spec = ImageSpec::empty(512);
    spec.data_guest = Some(0);
    spec.data = vec![0x5a; 512];
    spec.preallocated_zero = true;
    spec.data_refcount = 1;
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    write_bytes(&device, 0, 0xcd);
    let fsyncs = pending_at_each_fsync(&device);
    let [barrier, last] = &fsyncs[..] else {
        panic!("a barrier and a final fsync expected: {fsyncs:?}");
    };
    assert!(matches!(barrier[..], [MetaId::L2(_)]), "{barrier:?}");
    assert!(last.is_empty());
}

#[test]
fn compressed_cluster_fails_the_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("compressed.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.data_guest = Some(0);
    spec.compressed = true;
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    let error = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap_err();
    assert!(error.contains("compressed"), "{error}");
}

#[test]
fn buffered_io_read_of_allocated_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.data_guest = Some(0);
    spec.data = vec![0x44; 512];
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    let read = drive(2, |ring| {
        let buffered = BufferedIO::register(device.clone(), ring, 2, 1).unwrap();
        let buf = buffered.checkout(ring).unwrap();
        buffered.schedule_read(ring, 0, 512, buf).unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0x44; 512]);
}

#[test]
fn unmap_of_a_full_cluster_hides_the_backing_file() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 4096]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    drive(2, |ring| {
        let (_guest_region, scratch_region) = register_pair(ring, 512, 512);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_unmap(ring, &layers_of(&device), 0, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0; 512]);
    assert_eq!(std::fs::read(&base).unwrap(), vec![0x22; 4096]);
}

#[test]
fn partial_unmap_leaves_backing_file_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 2048]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(2048);
    spec.cluster_bits = 10;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    let reading = Arc::clone(&device);
    let io = layers_of(&device);
    let ring = IORing::new(32, 2).expect("loop");
    ring.block_on({
        let ring = ring.clone();
        let device = Arc::clone(&device);
        async move {
            let (_guest_region, scratch_region) = register_pair(&ring, 512, 1024);
            let scratch = ring.checkout(scratch_region).unwrap();
            let mut transfer = device
                .begin_unmap(&ring, &io, 0, 512, Some(scratch))
                .unwrap();
            assert!(matches!(
                transfer.poll(&ring, None).unwrap(),
                TransferStep::Finished
            ));
            ring.give_back_all(transfer.take_all());
            assert_eq!(ring.free_buffers(scratch_region).unwrap(), 4);
        }
    });
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        reading
            .begin_read(ring, &layers_of(&reading), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0x22; 512]);
}

#[test]
fn write_after_unmap_does_not_restore_backing_file_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 2048]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(2048);
    spec.cluster_bits = 10;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    drive(2, |ring| {
        let (_guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_unmap(ring, &layers_of(&device), 0, 1024, Some(scratch))
            .unwrap()
    })
    .unwrap();
    drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice()[..512].fill(0xab);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_write(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 1024, 1024);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 0, guest, 1024, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0xab; 512]);
    assert_eq!(&read[512..1024], &[0; 512]);
}

#[test]
fn unmap_metadata_stays_off_disk_until_flush() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.data_guest = Some(0);
    spec.data = vec![0x5a; 512];
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    drive(2, |ring| {
        let (_guest_region, scratch_region) = register_pair(ring, 512, 512);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_unmap(ring, &layers_of(&device), 0, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    let pending = device.image.pending_flush().unwrap();
    let l2 = pending
        .iter()
        .find(|write| matches!(write.id, MetaId::L2(_)))
        .expect("dirty L2");
    let file = std::fs::read(&path).unwrap();
    let start = l2.offset as usize;
    let end = start + l2.bytes.len();
    assert_ne!(&file[start..end], l2.bytes.as_slice());
    let read = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 512);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&read[..512], &[0; 512]);
    drive(2, |ring| {
        let (_guest_region, scratch_region) = register_pair(ring, 512, 512);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_flush(ring, &layers_of(&device), Some(scratch))
            .unwrap()
    })
    .unwrap();
    let file = std::fs::read(&path).unwrap();
    assert_eq!(&file[start..end], l2.bytes.as_slice());
    assert!(device.image.pending_flush().unwrap().is_empty());
}

/// A 4 KiB image of 512-byte clusters whose guest cluster 0 holds 0x5a.
fn image_with_data(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let path = dir.path().join("data.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.data_guest = Some(0);
    spec.data = vec![0x5a; 512];
    write_image(&path, &spec).unwrap();
    path
}

#[test]
fn a_flush_frees_an_unmapped_cluster_after_its_map_is_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = image_with_data(&dir);
    let device = open_image(&path, 512);
    assert_eq!(read_bytes(&device, 0, 512), vec![0x5a; 512]);
    let freed = first_host(&device);
    unmap_bytes(&device, 0, 512);
    write_bytes(&device, 512, 0x11);
    assert_ne!(
        device.image.resolve(0, 512).unwrap(),
        ClusterView::Data {
            host_offset: freed,
            copied: true
        },
        "the disk still maps the unmapped cluster"
    );
    let fsyncs = pending_at_each_fsync(&device);
    // The map, then the refcount the unmap dropped, each behind an fsync.
    let [map, after_map, last] = &fsyncs[..] else {
        panic!("three fsyncs expected: {fsyncs:?}");
    };
    assert!(map.iter().all(|id| matches!(id, MetaId::L2(_))), "{map:?}");
    assert!(after_map.is_empty() && last.is_empty());
    write_bytes(&device, 1024, 0x22);
    assert_eq!(
        device.image.resolve(0, 1024).unwrap(),
        ClusterView::Data {
            host_offset: freed,
            copied: true
        }
    );
}

#[test]
fn an_unmap_lost_without_a_flush_leaves_the_old_map() {
    // The map still names the cluster, whose bytes a punch has zeroed.
    for (punch_holes, left) in [(false, 0x5a), (true, 0)] {
        let dir = tempfile::tempdir().unwrap();
        let path = image_with_data(&dir);
        let name = BlockDeviceName::new("qcow0").unwrap();
        let config = Qcow2BlockDeviceConfig::new(&path).with_punch_holes(punch_holes);
        let device = Arc::new(Qcow2BlockDevice::open(name, config).unwrap());
        unmap_bytes(&device, 0, 512);
        assert_eq!(read_bytes(&device, 0, 512), vec![0; 512]);
        drop(device);
        let reopened = open_image(&path, 512);
        assert!(matches!(
            reopened.image.resolve(0, 0).unwrap(),
            ClusterView::NeedL2 { .. }
        ));
        assert_eq!(read_bytes(&reopened, 0, 512), vec![left; 512]);
        assert!(matches!(
            reopened.image.resolve(0, 0).unwrap(),
            ClusterView::Data { .. }
        ));
    }
}

#[test]
fn unmap_of_the_tail_cluster_hides_the_backing_file() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 1536]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(1536);
    spec.cluster_bits = 10;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    drive(2, |ring| {
        let (_guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_unmap(ring, &layers_of(&device), 1024, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    let head = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&head[..512], &[0x22; 512]);
    let tail = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_read(ring, &layers_of(&device), 1024, guest, 512, Some(scratch))
            .unwrap()
    })
    .unwrap();
    assert_eq!(&tail[..512], &[0; 512]);
}

#[test]
fn unmap_granularity_is_one_cluster() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).expect("image");
    let device = Qcow2BlockDevice::open(
        BlockDeviceName::new("qcow0").expect("name"),
        Qcow2BlockDeviceConfig::new(&path),
    )
    .expect("open");
    assert_eq!(device.unmap_granularity_blocks(), 1, "512-byte clusters");
}

/// A QCOW2 image reports the logical block size as its physical one,
/// whatever its Cluster size, unless the operator names another (ADR-0132).
#[test]
fn physical_block_size_is_not_the_cluster() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("large.qcow2");
    let spec = ImageSpec {
        cluster_bits: 16,
        ..ImageSpec::empty(256 * 512)
    };
    write_image(&path, &spec).expect("image");
    assert_eq!(open_image(&path, 512).physical_block_exponent(), 0);
    let named = Qcow2BlockDevice::open(
        BlockDeviceName::new("qcow1").expect("name"),
        Qcow2BlockDeviceConfig::new(&path).with_physical_block_size(4096),
    )
    .expect("open");
    assert_eq!(named.physical_block_exponent(), 3);
    let error = Qcow2BlockDevice::open(
        BlockDeviceName::new("qcow2").expect("name"),
        Qcow2BlockDeviceConfig::new(&path).with_physical_block_size(1000),
    )
    .unwrap_err();
    assert!(matches!(error, Error::InvalidOption(_)), "{error:?}");
}

/// A QCOW2 image reports no rotation rate unless the operator names one
/// (ADR-0133).
#[test]
fn open_takes_a_named_rotation_rate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    write_image(&path, &ImageSpec::empty(256 * 512)).expect("image");
    assert_eq!(
        open_image(&path, 512).rotation_rate(),
        RotationRate::NOT_REPORTED
    );
    let rate = RotationRate::new(7200).expect("rate");
    let named = Qcow2BlockDevice::open(
        BlockDeviceName::new("qcow1").expect("name"),
        Qcow2BlockDeviceConfig::new(&path).with_rotation_rate(rate),
    )
    .expect("open");
    assert_eq!(named.rotation_rate(), rate);
}

#[test]
fn reported_unmap_granularity_is_the_cluster_in_logical_blocks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let large = dir.path().join("large.qcow2");
    let spec = ImageSpec {
        cluster_bits: 16,
        ..ImageSpec::empty(256 * 512)
    };
    write_image(&large, &spec).expect("large image");
    assert_eq!(
        open_image(&large, 512).reported_unmap_granularity_blocks(),
        128,
        "64 KiB clusters of 512-byte blocks"
    );
    let small = dir.path().join("small.qcow2");
    write_image(&small, &ImageSpec::empty(64 * 4096)).expect("small image");
    assert_eq!(
        open_image(&small, 4096).reported_unmap_granularity_blocks(),
        1,
        "a 4096-byte block over 512-byte clusters unmaps whole"
    );
}

/// One request the device must refuse, given its own device, a medium buffer,
/// a cluster-sized scratch buffer and a scratch buffer below the cluster size.
type Rejected<'a> = Box<
    dyn Fn(
            &Qcow2BlockDevice,
            &IORing,
            uring::Buffer,
            uring::Buffer,
            uring::Buffer,
        ) -> Result<Box<dyn MediumTransfer>, Error>
        + 'a,
>;

/// Run `active` until a step fails. Return the error and every buffer the
/// transfer still holds.
async fn run_until_error(
    ring: &IORing,
    mut transfer: Box<dyn MediumTransfer>,
) -> (Error, Vec<uring::Buffer>) {
    let mut last = None;
    loop {
        match transfer.poll(ring, last.take()) {
            Ok(TransferStep::Pending(op)) => {
                last = Some(await_within(ring, Duration::from_secs(5), "transfer step", op).await);
            }
            Ok(_) => panic!("transfer finished without an error"),
            Err(err) => return (err, transfer.take_all().into_iter().collect()),
        }
    }
}

/// A 4 KiB image of 512-byte clusters whose first cluster is allocated.
fn allocated_image(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let path = dir.path().join("allocated.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.data_guest = Some(0);
    spec.data = vec![0x5a; 512];
    write_image(&path, &spec).unwrap();
    path
}

#[test]
fn every_rejected_request_returns_its_buffers() {
    let dir = tempfile::tempdir().unwrap();
    let path = allocated_image(&dir);
    let none: Rc<[OwnedFd]> = Rc::from(Vec::new());
    let cases: Vec<(&str, Rejected)> = vec![
        (
            "read without scratch",
            Box::new(|device, ring, buf, scratch, small| {
                ring.give_back(small);
                ring.give_back(scratch);
                device.begin_read(ring, &layers_of(device), 0, buf, 512, None)
            }),
        ),
        (
            "write with scratch below the cluster size",
            Box::new(|device, ring, buf, scratch, small| {
                ring.give_back(scratch);
                device.begin_write(ring, &layers_of(device), 0, buf, 512, Some(small))
            }),
        ),
        (
            "flush without scratch",
            Box::new(|device, ring, buf, scratch, small| {
                ring.give_back_all(vec![buf, scratch, small]);
                device.begin_flush(ring, &layers_of(device), None)
            }),
        ),
        (
            "read without a descriptor",
            Box::new(|device, ring, buf, scratch, small| {
                ring.give_back(small);
                device.begin_read(ring, &none, 0, buf, 512, Some(scratch))
            }),
        ),
        (
            "write without a descriptor",
            Box::new(|device, ring, buf, scratch, small| {
                ring.give_back(small);
                device.begin_write(ring, &none, 0, buf, 512, Some(scratch))
            }),
        ),
        (
            "flush without a descriptor",
            Box::new(|device, ring, buf, scratch, small| {
                ring.give_back_all(vec![buf, small]);
                device.begin_flush(ring, &none, Some(scratch))
            }),
        ),
        (
            "unmap without a descriptor",
            Box::new(|device, ring, buf, scratch, small| {
                ring.give_back_all(vec![buf, small]);
                device.begin_unmap(ring, &none, 0, 512, Some(scratch))
            }),
        ),
    ];
    let driver = IORing::new(32, 3).expect("loop");
    let ring = driver.clone();
    driver.block_on(async move {
        let (medium, scratch) = register_pair(&ring, 512, 512);
        let small = RegionSpec::aligned(256, 4).unwrap();
        let small = ring.register_region(small).unwrap();
        for (case, request) in &cases {
            let device = open_image(&path, 512);
            let buf = ring.checkout(medium).expect("medium buffer");
            let spare = ring.checkout(scratch).expect("scratch buffer");
            let short = ring.checkout(small).expect("small scratch buffer");
            match request(&device, &ring, buf, spare, short) {
                Err(_) => {}
                // An error found on the first poll leaves the buffers with
                // the transfer for the owner to take.
                Ok(mut transfer) => {
                    let first = transfer.poll(&ring, None);
                    assert!(first.is_err(), "{case}: the request was accepted");
                    ring.give_back_all(transfer.take_all());
                }
            }
            for (name, region) in [("medium", medium), ("scratch", scratch), ("small", small)] {
                assert_eq!(ring.free_buffers(region).unwrap(), 4, "{case}: {name}");
            }
        }
    });
}

#[test]
fn failed_completion_leaves_the_buffers_with_the_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let path = allocated_image(&dir);
    let read_only: Rc<[OwnedFd]> = Rc::from(vec![OwnedFd::from(
        std::fs::File::open(&path).expect("open read-only"),
    )]);
    let write_only: Rc<[OwnedFd]> = Rc::from(vec![OwnedFd::from(
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open write-only"),
    )]);
    let driver = IORing::new(32, 2).expect("loop");
    let ring = driver.clone();
    driver.block_on(async move {
        let (medium, scratch) = register_pair(&ring, 512, 512);
        let cases = [
            ("write on a read-only descriptor", true, &read_only),
            ("read on a write-only descriptor", false, &write_only),
        ];
        for (case, write, fds) in cases {
            let device = open_image(&path, 512);
            let buf = ring.checkout(medium).expect("medium buffer");
            let spare = ring.checkout(scratch).expect("scratch buffer");
            let active = if write {
                device.begin_write(&ring, fds, 0, buf, 512, Some(spare))
            } else {
                device.begin_read(&ring, fds, 0, buf, 512, Some(spare))
            };
            let active = active.expect(case);
            let (error, buffers) = run_until_error(&ring, active).await;
            assert!(matches!(error, Error::Io(_)), "{case}: {error:?}");
            assert_eq!(buffers.len(), 2, "{case}: the transfer keeps both buffers");
            ring.give_back_all(buffers);
            assert_eq!(ring.free_buffers(medium).unwrap(), 4, "{case}: medium");
            assert_eq!(ring.free_buffers(scratch).unwrap(), 4, "{case}: scratch");
        }
    });
}

/// Run `transfer` to completion on `ring` and return its buffers.
async fn run_to_end(ring: &IORing, mut transfer: Box<dyn MediumTransfer>) -> Vec<uring::Buffer> {
    let mut last = None;
    loop {
        match transfer.poll(ring, last.take()).unwrap() {
            TransferStep::Unpunched(error) => panic!("a punch failed: {error}"),
            TransferStep::Finished => return transfer.take_all().into_iter().collect(),
            TransferStep::Pending(op) => {
                last = Some(await_within(ring, Duration::from_secs(5), "transfer step", op).await);
            }
        }
    }
}

/// A 1 KiB Overlay of 512-byte clusters over a raw base of 0x22 bytes.
fn overlay_over_raw(dir: &tempfile::TempDir) -> std::path::PathBuf {
    std::fs::write(dir.path().join("base.raw"), vec![0x22; 1024]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(1024);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    overlay
}

#[test]
fn a_read_and_a_flush_before_the_data_lands_see_the_old_mapping() {
    let dir = tempfile::tempdir().unwrap();
    let device = open_image(&overlay_over_raw(&dir), 512);
    device.image.warm_refcount_cache().unwrap();
    let driver = IORing::new(32, 4).expect("loop");
    let ring = driver.clone();
    let writing = Arc::clone(&device);
    driver.block_on(async move {
        let device = writing;
        let fds = layers_of(&device);
        let (guest_region, scratch_region) = register_pair(&ring, 512, 512);
        let (read_region, read_scratch) = register_pair(&ring, 512, 512);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice().fill(0xab);
        let scratch = ring.checkout(scratch_region).unwrap();
        let mut write = device
            .begin_write(&ring, &fds, 0, guest, 512, Some(scratch))
            .unwrap();
        // The whole cluster is written first; the operation submits when
        // awaited, so nothing has landed yet.
        let TransferStep::Pending(op) = write.poll(&ring, None).unwrap() else {
            panic!("the write needs a ring operation");
        };
        assert_eq!(device.image.resolve(0, 0).unwrap(), ClusterView::Hole);
        let pending = device.image.pending_flush().unwrap();
        assert!(
            pending
                .iter()
                .filter(|write| matches!(write.id, MetaId::L2(_)))
                .all(|write| write.bytes.iter().all(|byte| *byte == 0)),
            "a flush now would map the cluster"
        );
        let read = device
            .begin_read(
                &ring,
                &fds,
                0,
                ring.checkout(read_region).unwrap(),
                512,
                Some(ring.checkout(read_scratch).unwrap()),
            )
            .unwrap();
        let buffers = run_to_end(&ring, read).await;
        assert_eq!(guest_prefix(&buffers[0], 512), vec![0x22; 512]);
        ring.give_back_all(buffers);
        let done = await_within(&ring, Duration::from_secs(5), "data write", op).await;
        assert!(matches!(
            write.poll(&ring, Some(done)).unwrap(),
            TransferStep::Finished
        ));
        ring.give_back_all(write.take_all());
        assert!(matches!(
            device.image.resolve(0, 0).unwrap(),
            ClusterView::Data { .. }
        ));
    });
    assert_eq!(read_bytes(&device, 0, 512), vec![0xab; 512]);
}

/// The host offset a whole-cluster write to guest 0 of a fresh empty image
/// gets.
fn first_host(device: &Arc<Qcow2BlockDevice>) -> u64 {
    host_of(device, 0)
}

/// The host offset of the cluster that holds guest offset `guest`.
fn host_of(device: &Arc<Qcow2BlockDevice>, guest: u64) -> u64 {
    match device.image.resolve(0, guest).unwrap() {
        ClusterView::Data { host_offset, .. } => host_offset,
        other => panic!("guest {guest} is not mapped: {other:?}"),
    }
}

#[test]
fn a_failed_or_abandoned_allocating_write_frees_its_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let fresh = dir.path().join("fresh.qcow2");
    write_image(&fresh, &ImageSpec::empty(4096)).unwrap();
    let fresh = open_image(&fresh, 512);
    write_bytes(&fresh, 0, 0x11);
    let expected = first_host(&fresh);
    for abandon in [false, true] {
        let path = dir.path().join(format!("abandon-{abandon}.qcow2"));
        write_image(&path, &ImageSpec::empty(4096)).unwrap();
        let device = open_image(&path, 512);
        device.image.warm_refcount_cache().unwrap();
        let fds: Rc<[OwnedFd]> = if abandon {
            layers_of(&device)
        } else {
            Rc::from(vec![OwnedFd::from(std::fs::File::open(&path).unwrap())])
        };
        let driver = IORing::new(32, 2).expect("loop");
        let ring = driver.clone();
        let image = Arc::clone(&device);
        driver.block_on(async move {
            let (guest_region, scratch_region) = register_pair(&ring, 512, 512);
            let guest = ring.checkout(guest_region).unwrap();
            let scratch = ring.checkout(scratch_region).unwrap();
            let mut write = image
                .begin_write(&ring, &fds, 0, guest, 512, Some(scratch))
                .unwrap();
            let TransferStep::Pending(op) = write.poll(&ring, None).unwrap() else {
                panic!("the write needs a ring operation");
            };
            let done = await_within(&ring, Duration::from_secs(5), "data write", op).await;
            if abandon {
                // An aborted task stops here, after its operation completed.
                write.abandon(&done.value);
                ring.give_back_all(done.buffer);
            } else {
                assert!(write.poll(&ring, Some(done)).is_err());
            }
            ring.give_back_all(write.take_all());
        });
        assert_eq!(device.image.resolve(0, 0).unwrap(), ClusterView::Hole);
        write_bytes(&device, 0, 0x11);
        assert_eq!(first_host(&device), expected, "abandon {abandon}");
    }
}

/// A 2 KiB Overlay of 1 KiB clusters over a raw base of 0x22 bytes, so a
/// 512-byte write fills half a cluster from the base.
fn wide_overlay_over_raw(dir: &tempfile::TempDir) -> std::path::PathBuf {
    std::fs::write(dir.path().join("base.raw"), vec![0x22; 2048]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(2048);
    spec.cluster_bits = 10;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    overlay
}

/// Begin a 512-byte write of `fill` at `offset`, with buffers from the
/// given regions.
fn begin_fill_write(
    device: &Arc<Qcow2BlockDevice>,
    ring: &IORing,
    regions: (uring::BufferRegionId, uring::BufferRegionId),
    offset: u64,
    fill: u8,
) -> Box<dyn MediumTransfer> {
    let mut guest = ring.checkout(regions.0).unwrap();
    guest.as_mut_slice()[..512].fill(fill);
    let scratch = ring.checkout(regions.1).unwrap();
    device
        .begin_write(ring, &layers_of(device), offset, guest, 512, Some(scratch))
        .unwrap()
}

/// Await `op`, the operation `transfer` last returned, and poll again.
async fn step(
    ring: &IORing,
    transfer: &mut Box<dyn MediumTransfer>,
    op: uring::OpFut<uring::Completion>,
) -> (bool, TransferStep) {
    let done = await_within(ring, Duration::from_secs(5), "transfer step", op).await;
    let slept = done.buffer.is_none();
    (slept, transfer.poll(ring, Some(done)).unwrap())
}

/// Run `transfer` from `next` to the end.
async fn finish(ring: &IORing, transfer: &mut Box<dyn MediumTransfer>, mut next: TransferStep) {
    while let TransferStep::Pending(op) = next {
        next = step(ring, transfer, op).await.1;
    }
    ring.give_back_all(transfer.take_all());
}

#[test]
fn two_allocating_writes_to_one_cluster_both_land() {
    let dir = tempfile::tempdir().unwrap();
    let device = open_image(&wide_overlay_over_raw(&dir), 512);
    let driver = IORing::new(32, 6).expect("loop");
    let ring = driver.clone();
    let writing = Arc::clone(&device);
    driver.block_on(async move {
        let device = writing;
        let first_regions = register_pair(&ring, 512, 1024);
        let second_regions = register_pair(&ring, 512, 1024);
        let read_regions = register_pair(&ring, 512, 1024);
        // Two Sessions write the two halves of one unallocated cluster.
        let mut first = begin_fill_write(&device, &ring, first_regions, 0, 0xab);
        let mut second = begin_fill_write(&device, &ring, second_regions, 512, 0xcd);
        let TransferStep::Pending(fill) = first.poll(&ring, None).unwrap() else {
            panic!("the first write fills its cluster from the base");
        };
        let TransferStep::Pending(sleep) = second.poll(&ring, None).unwrap() else {
            panic!("the second write waits for the first");
        };
        let (slept, next) = step(&ring, &mut second, sleep).await;
        assert!(slept, "the second write slept");
        let TransferStep::Pending(sleep) = next else {
            panic!("the first write still holds the cluster");
        };
        // The other half still reads from the base, not from a cluster
        // that holds no data yet.
        let read = device
            .begin_read(
                &ring,
                &layers_of(&device),
                512,
                ring.checkout(read_regions.0).unwrap(),
                512,
                Some(ring.checkout(read_regions.1).unwrap()),
            )
            .unwrap();
        let buffers = run_to_end(&ring, read).await;
        assert_eq!(guest_prefix(&buffers[0], 512), vec![0x22; 512]);
        ring.give_back_all(buffers);
        let next = step(&ring, &mut first, fill).await.1;
        finish(&ring, &mut first, next).await;
        let next = step(&ring, &mut second, sleep).await.1;
        finish(&ring, &mut second, next).await;
    });
    assert_eq!(
        read_bytes(&device, 0, 1024),
        [vec![0xab; 512], vec![0xcd; 512]].concat()
    );
}

#[test]
fn an_unmap_waits_for_an_allocation_of_its_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let device = open_image(&wide_overlay_over_raw(&dir), 512);
    let driver = IORing::new(32, 4).expect("loop");
    let ring = driver.clone();
    let writing = Arc::clone(&device);
    driver.block_on(async move {
        let device = writing;
        let write_regions = register_pair(&ring, 512, 1024);
        let (_, unmap_scratch) = register_pair(&ring, 512, 1024);
        let mut write = begin_fill_write(&device, &ring, write_regions, 0, 0xab);
        let TransferStep::Pending(fill) = write.poll(&ring, None).unwrap() else {
            panic!("the write fills its cluster from the base");
        };
        let mut unmap = device
            .begin_unmap(
                &ring,
                &layers_of(&device),
                0,
                1024,
                Some(ring.checkout(unmap_scratch).unwrap()),
            )
            .unwrap();
        let TransferStep::Pending(sleep) = unmap.poll(&ring, None).unwrap() else {
            panic!("the unmap waits for the write");
        };
        let next = step(&ring, &mut write, fill).await.1;
        finish(&ring, &mut write, next).await;
        let (slept, next) = step(&ring, &mut unmap, sleep).await;
        assert!(slept, "the unmap slept");
        finish(&ring, &mut unmap, next).await;
    });
    // The unmap came last, so the base does not show through.
    assert_eq!(read_bytes(&device, 0, 1024), vec![0; 1024]);
}

#[test]
fn an_aborted_task_stops_waiting_for_a_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let device = open_image(&wide_overlay_over_raw(&dir), 512);
    let driver = IORing::new(32, 4).expect("loop");
    let ring = driver.clone();
    let writing = Arc::clone(&device);
    driver.block_on(async move {
        let device = writing;
        let first_regions = register_pair(&ring, 512, 1024);
        let second_regions = register_pair(&ring, 512, 1024);
        let mut first = begin_fill_write(&device, &ring, first_regions, 0, 0xab);
        let TransferStep::Pending(fill) = first.poll(&ring, None).unwrap() else {
            panic!("the first write fills its cluster from the base");
        };
        let mut second = begin_fill_write(&device, &ring, second_regions, 512, 0xcd);
        let task_ring = ring.clone();
        // The medium task's loop: await, stop if aborted, poll again.
        let waiter = ring.spawn_local(async move {
            let mut next = second.poll(&task_ring, None).unwrap();
            while let TransferStep::Pending(op) = next {
                let done = op.await;
                if task_ring.is_aborted() {
                    second.abandon(&done.value);
                    return (true, second.take_all());
                }
                next = second.poll(&task_ring, Some(done)).unwrap();
            }
            (false, second.take_all())
        });
        ring.sleep(Duration::from_millis(10)).await.unwrap();
        waiter.abort();
        let (aborted, buffers) =
            await_within(&ring, Duration::from_secs(5), "aborted waiter", waiter).await;
        assert!(aborted, "the waiter ended on the abort, not on the claim");
        ring.give_back_all(buffers);
        let next = step(&ring, &mut first, fill).await.1;
        finish(&ring, &mut first, next).await;
    });
    assert_eq!(
        read_bytes(&device, 0, 1024),
        [vec![0xab; 512], vec![0x22; 512]].concat()
    );
}

/// Unmap guest cluster 0 and flush, as another Session does while a
/// transfer of that cluster is in flight, then write `fill` to guest
/// cluster 1.
async fn unmap_flush_and_write_next(
    device: &Arc<Qcow2BlockDevice>,
    ring: &IORing,
    regions: (uring::BufferRegionId, uring::BufferRegionId),
    unmapped: u64,
    fill: u8,
) {
    let fds = layers_of(device);
    let scratch = ring.checkout(regions.1).unwrap();
    let unmap = device.begin_unmap(ring, &fds, unmapped, 512, Some(scratch));
    ring.give_back_all(run_to_end(ring, unmap.unwrap()).await);
    let scratch = ring.checkout(regions.1).unwrap();
    let flush = device.begin_flush(ring, &fds, Some(scratch));
    ring.give_back_all(run_to_end(ring, flush.unwrap()).await);
    let write = begin_fill_write(device, ring, regions, unmapped + 512, fill);
    ring.give_back_all(run_to_end(ring, write).await);
}

#[test]
fn a_write_in_place_never_lands_on_a_reused_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let device = open_image(&image_with_data(&dir), 512);
    assert_eq!(read_bytes(&device, 0, 512), vec![0x5a; 512]);
    let freed = first_host(&device);
    let driver = IORing::new(32, 4).expect("loop");
    let ring = driver.clone();
    let writing = Arc::clone(&device);
    driver.block_on(async move {
        let device = writing;
        let held_regions = register_pair(&ring, 512, 1024);
        let other_regions = register_pair(&ring, 512, 1024);
        let mut held = begin_fill_write(&device, &ring, held_regions, 0, 0xab);
        // The operation submits when awaited, so the write is resolved and
        // has not landed.
        let TransferStep::Pending(op) = held.poll(&ring, None).unwrap() else {
            panic!("the write needs a ring operation");
        };
        unmap_flush_and_write_next(&device, &ring, other_regions, 0, 0x11).await;
        let next = step(&ring, &mut held, op).await.1;
        finish(&ring, &mut held, next).await;
    });
    assert_eq!(read_bytes(&device, 512, 512), vec![0x11; 512]);
    write_bytes(&device, 1024, 0x22);
    assert_eq!(host_of(&device, 1024), freed, "the write let it go");
}

#[test]
fn a_failed_or_abandoned_write_in_place_lets_its_cluster_go() {
    for abandon in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = image_with_data(&dir);
        let device = open_image(&path, 512);
        assert_eq!(read_bytes(&device, 0, 512), vec![0x5a; 512]);
        let freed = first_host(&device);
        let driver = IORing::new(32, 4).expect("loop");
        let ring = driver.clone();
        let writing = Arc::clone(&device);
        // A write through a read-only descriptor fails.
        let fds: Rc<[OwnedFd]> = Rc::from(vec![OwnedFd::from(std::fs::File::open(&path).unwrap())]);
        driver.block_on(async move {
            let device = writing;
            let held_regions = register_pair(&ring, 512, 1024);
            let other_regions = register_pair(&ring, 512, 1024);
            let guest = ring.checkout(held_regions.0).unwrap();
            let scratch = ring.checkout(held_regions.1).unwrap();
            let mut held = device
                .begin_write(&ring, &fds, 0, guest, 512, Some(scratch))
                .unwrap();
            let TransferStep::Pending(op) = held.poll(&ring, None).unwrap() else {
                panic!("the write needs a ring operation");
            };
            unmap_flush_and_write_next(&device, &ring, other_regions, 0, 0x11).await;
            assert_ne!(host_of(&device, 512), freed);
            let done = await_within(&ring, Duration::from_secs(5), "data write", op).await;
            if abandon {
                held.abandon(&done.value);
                ring.give_back_all(done.buffer);
            } else {
                assert!(held.poll(&ring, Some(done)).is_err());
            }
            ring.give_back_all(held.take_all());
        });
        write_bytes(&device, 1024, 0x22);
        assert_eq!(host_of(&device, 1024), freed, "abandon {abandon}");
    }
}

#[test]
fn a_read_never_returns_a_reused_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let device = open_image(&image_with_data(&dir), 512);
    assert_eq!(read_bytes(&device, 0, 512), vec![0x5a; 512]);
    let driver = IORing::new(32, 4).expect("loop");
    let ring = driver.clone();
    let reading = Arc::clone(&device);
    let read = driver.block_on(async move {
        let device = reading;
        let held_regions = register_pair(&ring, 512, 1024);
        let other_regions = register_pair(&ring, 512, 1024);
        let guest = ring.checkout(held_regions.0).unwrap();
        let scratch = ring.checkout(held_regions.1).unwrap();
        let mut held = device
            .begin_read(&ring, &layers_of(&device), 0, guest, 512, Some(scratch))
            .unwrap();
        let TransferStep::Pending(op) = held.poll(&ring, None).unwrap() else {
            panic!("the read needs a ring operation");
        };
        unmap_flush_and_write_next(&device, &ring, other_regions, 0, 0x11).await;
        assert!(matches!(
            step(&ring, &mut held, op).await.1,
            TransferStep::Finished
        ));
        let buffers: Vec<_> = held.take_all().into_iter().collect();
        let read = guest_prefix(&buffers[0], 512);
        ring.give_back_all(buffers);
        read
    });
    assert!(
        read == vec![0x5a; 512] || read == vec![0; 512],
        "the read returned {:#x}, bytes of another LBA",
        read[0]
    );
}

/// One write of `len` bytes of `fill` at guest 0.
fn write_all(device: &Arc<Qcow2BlockDevice>, len: usize, fill: u8) {
    drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, len, 1024);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice().fill(fill);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_write(ring, &layers_of(device), 0, guest, len, Some(scratch))
            .unwrap()
    })
    .unwrap();
}

/// With 64-bit refcounts the fixture's refcount table covers 4 096
/// clusters of 512 bytes. Rewriting a 2 048-cluster disk after unmapping
/// it, with no flush, needs more than that unless the write flushes the
/// unmapped clusters free.
#[test]
fn a_write_with_no_free_cluster_flushes_the_unmapped_ones_free() {
    let len = 2048 * 512;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("churn.qcow2");
    let mut spec = ImageSpec::empty(len as u64);
    spec.refcount_order = 6;
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    write_all(&device, len, 0x11);
    unmap_bytes(&device, 0, len as u64);
    write_all(&device, len, 0x22);
    assert_eq!(read_bytes(&device, 0, 512), vec![0x22; 512]);
    assert_eq!(read_bytes(&device, len as u64 - 512, 512), vec![0x22; 512]);
    assert!(std::fs::metadata(&path).unwrap().len() <= 4096 * 512);
}

/// The image of the test above, whose freed clusters a read in flight keeps
/// from reuse: the write sleeps until the read ends.
#[test]
fn a_write_with_no_free_cluster_waits_for_a_read_of_a_freed_one() {
    let len = 2048 * 512;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("churn.qcow2");
    let mut spec = ImageSpec::empty(len as u64);
    spec.refcount_order = 6;
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    write_all(&device, len, 0x11);
    let driver = IORing::new(32, 4).expect("loop");
    let ring = driver.clone();
    let running = Arc::clone(&device);
    driver.block_on(async move {
        let device = running;
        let fds = layers_of(&device);
        let read_regions = register_pair(&ring, 512, 1024);
        let write_regions = register_pair(&ring, len, 1024);
        let mut read = device
            .begin_read(
                &ring,
                &fds,
                0,
                ring.checkout(read_regions.0).unwrap(),
                512,
                Some(ring.checkout(read_regions.1).unwrap()),
            )
            .unwrap();
        let TransferStep::Pending(read_op) = read.poll(&ring, None).unwrap() else {
            panic!("the read needs a ring operation");
        };
        let scratch = ring.checkout(write_regions.1).unwrap();
        let unmap = device
            .begin_unmap(&ring, &fds, 0, len as u64, Some(scratch))
            .unwrap();
        ring.give_back_all(run_to_end(&ring, unmap).await);
        let mut guest = ring.checkout(write_regions.0).unwrap();
        guest.as_mut_slice().fill(0x22);
        let scratch = ring.checkout(write_regions.1).unwrap();
        let mut write = device
            .begin_write(&ring, &fds, 0, guest, len, Some(scratch))
            .unwrap();
        let mut next = write.poll(&ring, None).unwrap();
        // Once the write has run out of clusters, its own flush releases the
        // unmapped ones, and only the read keeps them from reuse. No flush
        // runs three fsyncs in a row, so three operations without a buffer
        // are sleeps.
        let mut idle = 0;
        for _ in 0..10_000 {
            let TransferStep::Pending(op) = next else {
                panic!("the write ended with clusters still in use");
            };
            let (slept, after) = step(&ring, &mut write, op).await;
            next = after;
            idle = if slept { idle + 1 } else { 0 };
            if idle == 3 {
                break;
            }
        }
        assert_eq!(idle, 3, "the write never waited for the read");
        assert!(device.image.awaits_reuse(), "the read still holds them");
        assert!(matches!(
            step(&ring, &mut read, read_op).await.1,
            TransferStep::Finished
        ));
        let buffers: Vec<_> = read.take_all().into_iter().collect();
        // The unmap punched the cluster while the read was in flight.
        assert_eq!(guest_prefix(&buffers[0], 512), vec![0; 512]);
        ring.give_back_all(buffers);
        assert!(!device.image.awaits_reuse());
        finish(&ring, &mut write, next).await;
    });
    assert_eq!(read_bytes(&device, 0, 512), vec![0x22; 512]);
    assert_eq!(read_bytes(&device, len as u64 - 512, 512), vec![0x22; 512]);
    assert!(std::fs::metadata(&path).unwrap().len() <= 4096 * 512);
}

fn cache_of(
    path: &std::path::Path,
    config: Qcow2BlockDeviceConfig,
) -> Result<MetadataCacheSizes, Error> {
    let config = Qcow2BlockDeviceConfig {
        path: path.into(),
        ..config
    };
    let device = Qcow2BlockDevice::open(BlockDeviceName::new("qcow0").unwrap(), config)?;
    Ok(device.metadata_cache().unwrap())
}

/// A 1 GiB image of 4 KiB clusters, which one L1 cluster maps whole.
fn gib_image(dir: &std::path::Path, file: &str, backing: Option<&str>) -> std::path::PathBuf {
    let path = dir.join(file);
    let mut spec = ImageSpec::empty(1 << 30);
    spec.cluster_bits = 12;
    if let Some(name) = backing {
        spec.backing_name = Some(name.into());
        spec.backing_kind = Some(riscsi_qcow2::BackingKind::Qcow2);
    }
    write_image(&path, &spec).unwrap();
    path
}

#[test]
fn the_default_l2_cache_covers_the_disk_up_to_qemus_cap() {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    assert_eq!(full_l2_coverage(GIB, &[64 * KIB]), 128 * KIB);
    assert_eq!(full_l2_coverage(64 * GIB, &[64 * KIB, 64 * KIB]), 16 * MIB);
    assert_eq!(
        full_l2_coverage(4096, &[512]),
        512,
        "rounded up to one table"
    );
    assert_eq!(full_l2_coverage(GIB, &[]), 0, "no QCOW2 Layer");
    let tib = full_l2_coverage(1024 * GIB, &[64 * KIB]);
    assert_eq!(tib, 128 * MIB);
    assert_eq!(default_l2_cache(tib, 128 * KIB), DEFAULT_L2_CACHE_MAX);
    assert_eq!(default_l2_cache(512, 1024), 1024, "never below two tables");
}

#[test]
fn metadata_cache_defaults_follow_qemu() {
    let dir = tempfile::tempdir().unwrap();
    let default = || Qcow2BlockDeviceConfig::new("");
    let alone = gib_image(dir.path(), "base.qcow2", None);
    assert_eq!(
        cache_of(&alone, default()).unwrap(),
        MetadataCacheSizes {
            l2: 2 << 20,
            refcount: 4 << 12,
        },
        "256 Ki clusters take 2 MiB of entries; four refcount blocks"
    );
    let overlay = gib_image(dir.path(), "overlay.qcow2", Some("base.qcow2"));
    assert_eq!(
        cache_of(&overlay, default()).unwrap().l2,
        2 * (2 << 20),
        "every QCOW2 Layer is covered"
    );
}

#[test]
fn metadata_cache_sizes_keep_a_choice_and_refuse_one_below_the_minimum() {
    let dir = tempfile::tempdir().unwrap();
    let path = gib_image(dir.path(), "disk.qcow2", None);
    let chosen = Qcow2BlockDeviceConfig::new("")
        .with_l2_cache_size(2 << 12)
        .with_refcount_cache_size(4 << 12);
    assert_eq!(
        cache_of(&path, chosen).unwrap(),
        MetadataCacheSizes {
            l2: 2 << 12,
            refcount: 4 << 12,
        }
    );
    let small_l2 = Qcow2BlockDeviceConfig::new("").with_l2_cache_size((2 << 12) - 1);
    let small_refcount = Qcow2BlockDeviceConfig::new("").with_refcount_cache_size((4 << 12) - 1);
    for (config, option) in [
        (small_l2, "l2_cache_size"),
        (small_refcount, "refcount_cache_size"),
    ] {
        match cache_of(&path, config) {
            Err(Error::InvalidOption(message)) => assert!(message.starts_with(option), "{message}"),
            other => panic!("expected InvalidOption for {option}, got {other:?}"),
        }
    }
}

/// Guest bytes one L2 table of a 512-byte-cluster image maps.
const TABLE_SPAN: u64 = 64 * 512;

fn small_cache_device(path: &std::path::Path) -> Arc<Qcow2BlockDevice> {
    let config = Qcow2BlockDeviceConfig::new(path).with_l2_cache_size(2 * 512);
    Arc::new(Qcow2BlockDevice::open(BlockDeviceName::new("qcow0").unwrap(), config).unwrap())
}

#[test]
fn a_cache_of_two_l2_tables_serves_an_image_with_eight() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tables.qcow2");
    write_image(&path, &ImageSpec::empty(8 * TABLE_SPAN)).unwrap();
    let device = small_cache_device(&path);
    let fill = |table: u64| table as u8 + 1;
    for table in 0..8 {
        write_bytes(&device, table * TABLE_SPAN + 512, fill(table));
        assert!(device.image.l2_cached_bytes() <= 2 * 512, "table {table}");
    }
    for table in (0..8).rev() {
        let read = read_bytes(&device, table * TABLE_SPAN + 512, 512);
        assert_eq!(read, vec![fill(table); 512], "table {table}");
        assert!(device.image.l2_cached_bytes() <= 2 * 512);
    }
    pending_at_each_fsync(&device);
    drop(device);
    let reopened = open_image(&path, 512);
    for table in 0..8 {
        let read = read_bytes(&reopened, table * TABLE_SPAN + 512, 512);
        assert_eq!(read, vec![fill(table); 512], "table {table} after a reopen");
    }
}

/// A write whose new L2 table finds the cache full of dirty tables flushes
/// them in the order of every flush: refcounts, a barrier, the L2 tables, a
/// barrier, then L1.
#[test]
fn a_write_that_finds_the_cache_dirty_flushes_it_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tables.qcow2");
    write_image(&path, &ImageSpec::empty(8 * TABLE_SPAN)).unwrap();
    let device = small_cache_device(&path);
    write_bytes(&device, 0, 0x11);
    write_bytes(&device, TABLE_SPAN, 0x22);
    let fsyncs = pending_at_each_fsync_of(&device, |ring, device, mut guest, scratch| {
        guest.as_mut_slice().fill(0x33);
        device
            .begin_write(
                ring,
                &layers_of(device),
                2 * TABLE_SPAN,
                guest,
                512,
                Some(scratch),
            )
            .unwrap()
    });
    let [barrier, l1_barrier, last] = fsyncs.as_slice() else {
        panic!("expected two barriers and a final fsync, got {fsyncs:?}");
    };
    assert!(
        barrier
            .iter()
            .all(|id| matches!(id, MetaId::L2(_) | MetaId::L1 { .. })),
        "only the map waits for the barrier: {barrier:?}"
    );
    assert!(
        matches!(l1_barrier[..], [MetaId::L1 { last: true }]),
        "only L1 waits for the second barrier: {l1_barrier:?}"
    );
    assert_eq!(
        barrier
            .iter()
            .filter(|id| matches!(id, MetaId::L2(_)))
            .count(),
        3
    );
    assert!(last.is_empty(), "{last:?}");
    assert_eq!(
        device.image.l2_cached_bytes(),
        2 * 512,
        "the flush shrank it"
    );
    drop(device);
    let reopened = open_image(&path, 512);
    assert_eq!(read_bytes(&reopened, 2 * TABLE_SPAN, 512), vec![0x33; 512]);
}

/// A partial write over two QCOW2 Backing files needs three L2 tables at
/// once. With room for two, the claim keeps all three, so the fill makes
/// progress instead of evicting the table it needs next.
#[test]
fn a_fill_through_two_backing_files_outgrows_a_cache_of_two_tables() {
    let dir = tempfile::tempdir().unwrap();
    let mut base = ImageSpec::empty(4096);
    base.cluster_bits = 10;
    base.data_guest = Some(1024);
    base.data = vec![0x5a; 1024];
    write_image(&dir.path().join("base.qcow2"), &base).unwrap();
    for (file, below) in [("mid.qcow2", "base.qcow2"), ("top.qcow2", "mid.qcow2")] {
        let mut spec = ImageSpec::empty(4096);
        spec.cluster_bits = 10;
        spec.backing_name = Some(below.into());
        spec.backing_kind = Some(riscsi_qcow2::BackingKind::Qcow2);
        write_image(&dir.path().join(file), &spec).unwrap();
    }
    let top = dir.path().join("top.qcow2");
    let config = Qcow2BlockDeviceConfig::new(&top).with_l2_cache_size(2 * 1024);
    let device =
        Arc::new(Qcow2BlockDevice::open(BlockDeviceName::new("qcow0").unwrap(), config).unwrap());
    write_bytes(&device, 1024, 0x11);
    let read = read_bytes(&device, 1024, 1024);
    assert_eq!(read, [vec![0x11; 512], vec![0x5a; 512]].concat());
}

/// 64-bit refcounts in 512-byte clusters: one refcount block counts 64
/// clusters, so a few hundred allocations pass many blocks.
fn small_block_device(path: &std::path::Path, clusters: u64) -> Arc<Qcow2BlockDevice> {
    let mut spec = ImageSpec::empty(clusters * 512);
    spec.refcount_order = 6;
    write_image(path, &spec).unwrap();
    let config = Qcow2BlockDeviceConfig::new(path).with_refcount_cache_size(4 * 512);
    Arc::new(Qcow2BlockDevice::open(BlockDeviceName::new("qcow0").unwrap(), config).unwrap())
}

fn fill_of(index: u64) -> u8 {
    (index % 251) as u8 + 1
}

#[test]
fn a_cache_of_four_refcount_blocks_serves_allocations_across_many() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("blocks.qcow2");
    let device = small_block_device(&path, 512);
    assert_eq!(device.image.refcount_cached_bytes(), 0);
    for index in 0..400 {
        write_bytes(&device, index * 512, fill_of(index));
        assert!(
            device.image.refcount_cached_bytes() <= 4 * 512,
            "write {index}"
        );
    }
    pending_at_each_fsync(&device);
    assert!(!device.needs_flush());
    drop(device);
    let reopened = open_image(&path, 512);
    for index in 0..400 {
        let read = read_bytes(&reopened, index * 512, 512);
        assert_eq!(read, vec![fill_of(index); 512], "cluster {index}");
    }
}

/// The flush that frees unmapped clusters reads back the refcount blocks
/// the cache evicted since, and the freed clusters are allocated again.
#[test]
fn unmapped_clusters_are_freed_through_blocks_the_cache_evicted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("blocks.qcow2");
    let device = small_block_device(&path, 512);
    for index in 0..400 {
        write_bytes(&device, index * 512, 0x11);
    }
    pending_at_each_fsync(&device);
    let len = std::fs::metadata(&path).unwrap().len();
    unmap_bytes(&device, 0, 400 * 512);
    pending_at_each_fsync(&device);
    assert!(device.image.refcount_cached_bytes() <= 4 * 512);
    assert!(!device.needs_flush());
    for index in 0..400 {
        write_bytes(&device, index * 512, fill_of(index));
    }
    pending_at_each_fsync(&device);
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        len,
        "every freed cluster was allocated again"
    );
    drop(device);
    let reopened = open_image(&path, 512);
    for index in 0..400 {
        let read = read_bytes(&reopened, index * 512, 512);
        assert_eq!(read, vec![fill_of(index); 512], "cluster {index}");
    }
}

#[test]
fn a_qcow2_image_on_a_healthy_filesystem_is_not_lost_until_its_flag_is_set() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let device = open_image(&path, 512);
    assert!(!device.probe_lost());
    assert!(!device.is_lost());
    let flag = device.lost_flag().expect("a QCOW2 image can be found lost");
    flag.set();
    assert!(device.is_lost());
    assert!(device.probe_lost());
}

const EVERY_STATE: LbaStatusAsk = LbaStatusAsk {
    mapped: true,
    deallocated: true,
    unknown: true,
    extents: 64,
};

fn lba_status(
    device: &Arc<Qcow2BlockDevice>,
    offset: u64,
    ask: LbaStatusAsk,
) -> crate::LbaStatusScan {
    let bytes = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, 4096, 1024);
        let guest = ring.checkout(guest_region).unwrap();
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_lba_status(
                ring,
                &layers_of(device),
                offset,
                device.capacity_bytes(),
                ask,
                guest,
                Some(scratch),
            )
            .unwrap()
    })
    .unwrap();
    crate::read_lba_status(&bytes).unwrap()
}

fn flush(device: &Arc<Qcow2BlockDevice>) {
    drive(2, |ring| {
        let (_guest_region, scratch_region) = register_pair(ring, 512, 1024);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_flush(ring, &layers_of(device), Some(scratch))
            .unwrap()
    })
    .unwrap();
}

fn extent(lba: u64, blocks: u64, state: LbaState) -> crate::LbaExtent {
    crate::LbaExtent { lba, blocks, state }
}

#[test]
fn lba_status_of_an_empty_image_is_one_deallocated_extent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let device = open_image(&path, 512);
    let found = lba_status(&device, 0, EVERY_STATE);
    assert_eq!(found.end_lba, 8);
    assert_eq!(found.extents, vec![extent(0, 8, LbaState::Deallocated)]);
    let from_three = lba_status(&device, 3 * 512, EVERY_STATE);
    assert_eq!(
        from_three.extents,
        vec![extent(3, 5, LbaState::Deallocated)]
    );
}

#[test]
fn lba_status_sees_a_written_cluster_as_mapped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let device = open_image(&path, 512);
    write_bytes(&device, 1024, 0x5a);
    let found = lba_status(&device, 0, EVERY_STATE);
    assert_eq!(found.end_lba, 8);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 2, LbaState::Deallocated),
            extent(2, 1, LbaState::Mapped),
            extent(3, 5, LbaState::Deallocated),
        ]
    );
    unmap_bytes(&device, 1024, 512);
    let after = lba_status(&device, 0, EVERY_STATE);
    assert_eq!(after.extents, vec![extent(0, 8, LbaState::Deallocated)]);
}

#[test]
fn lba_status_reads_a_backing_file_table_and_maps_its_data() {
    let dir = tempfile::tempdir().unwrap();
    let (device, _base) = mixed_cluster_chain(dir.path(), 9, 9, 512, vec![0x33; 512]);
    let found = lba_status(&device, 0, EVERY_STATE);
    assert_eq!(found.end_lba, 8);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 1, LbaState::Deallocated),
            extent(1, 1, LbaState::Mapped),
            extent(2, 6, LbaState::Deallocated),
        ]
    );
}

#[test]
fn lba_status_of_a_zero_cluster_over_a_backing_file_is_deallocated() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0x22; 4096]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4096);
    spec.cluster_bits = 10;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&overlay, &spec).unwrap();
    let device = open_image(&overlay, 512);
    unmap_bytes(&device, 1024, 1024);
    let found = lba_status(&device, 0, EVERY_STATE);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 2, LbaState::Mapped),
            extent(2, 2, LbaState::Deallocated),
            extent(4, 4, LbaState::Mapped),
        ]
    );
}

#[test]
fn lba_status_ends_before_another_table_read_once_it_has_found_an_extent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("two-tables.qcow2");
    // One L2 table maps 32 KiB of 512-byte clusters, so this image has two
    // once both halves hold data.
    let mut spec = ImageSpec::empty(65_536);
    spec.data_guest = Some(0);
    spec.data = vec![0x11; 512];
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    write_bytes(&device, 32_768, 0x22);
    flush(&device);
    let reopened = open_image(&path, 512);
    let found = lba_status(&reopened, 0, EVERY_STATE);
    assert_eq!(found.end_lba, 64);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 1, LbaState::Mapped),
            extent(1, 63, LbaState::Deallocated),
        ]
    );
    // The second table is read when nothing was found before it, and the
    // rest of the image needs no other.
    let mapped_only = LbaStatusAsk {
        deallocated: false,
        unknown: false,
        ..EVERY_STATE
    };
    let found = lba_status(&reopened, 512, mapped_only);
    assert_eq!(found.end_lba, 128);
    assert_eq!(found.extents, vec![extent(64, 1, LbaState::Mapped)]);
}

#[test]
fn lba_status_without_scratch_returns_its_buffer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let device = open_image(&path, 512);
    let ring = IORing::new(32, 2).expect("loop");
    let (guest_region, _scratch_region) = register_pair(&ring, 4096, 1024);
    let guest = ring.checkout(guest_region).unwrap();
    let error = device
        .begin_lba_status(
            &ring,
            &layers_of(&device),
            0,
            device.capacity_bytes(),
            EVERY_STATE,
            guest,
            None,
        )
        .unwrap_err();
    assert!(matches!(error, Error::InvalidIo(_)));
    let again = ring.checkout(guest_region).unwrap();
    ring.give_back(again);
}

/// Open `path` for direct I/O with logical blocks of `lbs` bytes.
fn open_direct(path: &std::path::Path, lbs: usize) -> Arc<Qcow2BlockDevice> {
    let config = Qcow2BlockDeviceConfig::new(path)
        .with_logical_block_size(LogicalBlockSize::new(lbs as u32).unwrap())
        .with_direct(true);
    Arc::new(Qcow2BlockDevice::open(BlockDeviceName::new("qcow0").unwrap(), config).unwrap())
}

/// Run one read, write or flush of `len` guest bytes at `offset` on
/// `device`, with buffers as large as `len` and its scratch.
fn direct_step(
    device: &Arc<Qcow2BlockDevice>,
    phase: Phase,
    offset: u64,
    len: usize,
    fill: u8,
) -> Vec<u8> {
    drive(2, |ring| {
        let scratch_bytes = device.scratch_bytes().unwrap();
        let (guest_region, scratch_region) = register_pair(ring, len, scratch_bytes);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice().fill(fill);
        let scratch = Some(ring.checkout(scratch_region).unwrap());
        let io = layers_of(device);
        match phase {
            Phase::Read => device.begin_read(ring, &io, offset, guest, len, scratch),
            Phase::Write => device.begin_write(ring, &io, offset, guest, len, scratch),
            _ => {
                ring.give_back(guest);
                device.begin_flush(ring, &io, scratch)
            }
        }
        .unwrap()
    })
    .unwrap()
}

/// An image is created through the page cache, and no guest write replaces
/// its cached header, which would slow every direct write (ADR-0082).
#[test]
fn only_a_direct_writable_open_drops_the_overlays_cached_pages() {
    let Some(dir) = direct_io_dir() else {
        return;
    };
    for (direct, read_only) in [(true, false), (true, true), (false, false)] {
        let path = dir.path().join("disk.qcow2");
        write_image(&path, &ImageSpec::empty(1 << 20)).unwrap();
        assert!(cached_pages(&path) > 0, "the new image is cached");
        let config = Qcow2BlockDeviceConfig::new(&path)
            .with_logical_block_size(LogicalBlockSize::new(4096).unwrap())
            .with_direct(direct)
            .with_read_only(read_only);
        let device =
            Qcow2BlockDevice::open(BlockDeviceName::new("qcow0").unwrap(), config).unwrap();
        assert_eq!(
            cached_pages(&path) == 0,
            direct && !read_only,
            "direct={direct} read_only={read_only}"
        );
        drop(device);
    }
}

/// A direct Overlay over a QCOW2 Backing file reads the Backing file, writes
/// a new L2 table and a padded L1 piece on flush, and reads its write back
/// after a reopen. Runs where the build directory reports a direct I/O
/// alignment.
#[test]
fn a_direct_overlay_over_a_backing_file_keeps_its_writes_across_a_reopen() {
    let build = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    let dir = tempfile::tempdir_in(build).unwrap();
    let probe_path = dir.path().join("probe");
    std::fs::write(&probe_path, [0_u8; 512]).unwrap();
    let probe = std::fs::File::open(&probe_path).unwrap();
    let Some(alignment) = riscsi_qcow2::direct_io_alignment(&probe) else {
        return;
    };
    let alignment = alignment.unwrap();
    let unit = alignment.offset.max(alignment.memory).max(512) as usize;
    assert!(unit <= 65_536, "{alignment:?}");
    let base = dir.path().join("base.qcow2");
    let mut base_spec = ImageSpec::empty(4 * unit as u64);
    base_spec.cluster_bits = unit.trailing_zeros();
    base_spec.data_guest = Some(0);
    base_spec.data = vec![0xab; unit];
    write_image(&base, &base_spec).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = ImageSpec::empty(4 * unit as u64);
    spec.cluster_bits = unit.trailing_zeros();
    spec.backing_name = Some("base.qcow2".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Qcow2);
    write_image(&overlay, &spec).unwrap();
    let before = std::fs::read(&base).unwrap();

    let device = open_direct(&overlay, unit);
    assert!(device.direct());
    assert_eq!(
        direct_step(&device, Phase::Read, 0, unit, 0),
        vec![0xab; unit]
    );
    direct_step(&device, Phase::Write, unit as u64, unit, 0x5a);
    let pending = device.image.pending_flush().unwrap();
    let l1 = pending
        .iter()
        .find(|write| matches!(write.id, MetaId::L1 { last: true }))
        .expect("the new L2 table changes L1");
    assert_eq!(l1.bytes.len() % alignment.offset as usize, 0);
    direct_step(&device, Phase::FlushNext, 0, unit, 0);
    drop(device);

    let device = open_direct(&overlay, unit);
    assert_eq!(
        direct_step(&device, Phase::Read, 0, unit, 0),
        vec![0xab; unit]
    );
    assert_eq!(
        direct_step(&device, Phase::Read, unit as u64, unit, 0),
        vec![0x5a; unit]
    );
    assert_eq!(std::fs::read(&base).unwrap(), before);
}

#[test]
fn a_rescan_is_refused_and_keeps_the_virtual_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.qcow2");
    write_image(&path, &ImageSpec::empty(4096)).unwrap();
    let device = open_image(&path, 512);
    let refused = device.rescan_capacity();
    assert!(
        matches!(&refused, Err(Error::InvalidOption(message)) if message.contains("qcow0")),
        "{refused:?}"
    );
    assert_eq!(device.capacity_bytes(), 4096);
}

/// An image of `clusters` guest clusters of 4 KiB, which a filesystem page
/// matches, all written with their own fill and flushed.
fn filled_image(
    dir: &tempfile::TempDir,
    clusters: u64,
    punch_holes: bool,
) -> (std::path::PathBuf, Arc<Qcow2BlockDevice>) {
    let path = dir.path().join("punch.qcow2");
    let mut spec = ImageSpec::empty(clusters * PAGE);
    spec.cluster_bits = 12;
    write_image(&path, &spec).unwrap();
    let config = Qcow2BlockDeviceConfig::new(&path).with_punch_holes(punch_holes);
    let device = Qcow2BlockDevice::open(BlockDeviceName::new("qcow0").unwrap(), config);
    let device = Arc::new(device.unwrap());
    for cluster in 0..clusters {
        fill_page(&device, cluster, fill_of(cluster));
    }
    flush_pages(&device);
    (path, device)
}

const PAGE: u64 = 4096;

fn fill_page(device: &Arc<Qcow2BlockDevice>, cluster: u64, fill: u8) {
    direct_step(device, Phase::Write, cluster * PAGE, PAGE as usize, fill);
}

fn read_page(device: &Arc<Qcow2BlockDevice>, cluster: u64) -> Vec<u8> {
    direct_step(device, Phase::Read, cluster * PAGE, PAGE as usize, 0xee)
}

fn flush_pages(device: &Arc<Qcow2BlockDevice>) {
    direct_step(device, Phase::FlushNext, 0, PAGE as usize, 0);
}

fn begin_page_unmap(
    device: &Arc<Qcow2BlockDevice>,
    ring: &IORing,
    fds: &Rc<[OwnedFd]>,
    clusters: std::ops::Range<u64>,
) -> Box<dyn MediumTransfer> {
    let region = ring
        .register_region(RegionSpec::aligned(PAGE as usize, 1).unwrap())
        .unwrap();
    let scratch = ring.checkout(region).unwrap();
    let len = (clusters.end - clusters.start) * PAGE;
    device
        .begin_unmap(ring, fds, clusters.start * PAGE, len, Some(scratch))
        .unwrap()
}

/// Unmap `clusters` through `fds`. Returns how many operations it took, and
/// the punch failure it ended with.
fn unmap_pages(
    device: &Arc<Qcow2BlockDevice>,
    fds: &Rc<[OwnedFd]>,
    clusters: std::ops::Range<u64>,
) -> (usize, Option<io::Error>) {
    let driver = IORing::new(32, 1).expect("loop");
    let ring = driver.clone();
    driver.block_on(async move {
        let mut unmap = begin_page_unmap(device, &ring, fds, clusters);
        let mut ops = 0;
        let mut next = unmap.poll(&ring, None).unwrap();
        let failed = loop {
            match next {
                TransferStep::Pending(op) => {
                    ops += 1;
                    next = step(&ring, &mut unmap, op).await.1;
                }
                TransferStep::Finished => break None,
                TransferStep::Unpunched(error) => break Some(error),
            }
        };
        ring.give_back_all(unmap.take_all());
        (ops, failed)
    })
}

fn host_blocks(path: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::File::open(path).unwrap().sync_all().unwrap();
    std::fs::metadata(path).unwrap().blocks()
}

#[test]
fn an_unmap_gives_its_clusters_back_to_the_host_unless_told_not_to() {
    for punch_holes in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (path, device) = filled_image(&dir, 32, punch_holes);
        assert_eq!(device.punch_holes(), Some(punch_holes));
        let (blocks, len) = (host_blocks(&path), std::fs::metadata(&path).unwrap().len());
        let (ops, failed) = unmap_pages(&device, &layers_of(&device), 4..28);
        assert!(failed.is_none());
        let given_back = blocks - host_blocks(&path);
        let expected = if punch_holes { 24 * PAGE / 512 } else { 0 };
        assert_eq!(given_back, expected);
        assert_eq!(
            ops,
            usize::from(punch_holes),
            "adjoining clusters, one punch"
        );
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
        flush_pages(&device);
        // The freed clusters serve new data.
        for cluster in 10..20 {
            fill_page(&device, cluster, 0x77);
        }
        for cluster in 0..32 {
            let expected = match cluster {
                10..20 => 0x77,
                4..28 => 0,
                _ => fill_of(cluster),
            };
            assert_eq!(read_page(&device, cluster), vec![expected; PAGE as usize]);
        }
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
    }
}

#[test]
fn an_unmap_punches_each_run_of_adjoining_clusters() {
    let dir = tempfile::tempdir().unwrap();
    let (path, device) = filled_image(&dir, 8, true);
    let fds = layers_of(&device);
    // Cluster 3 goes first, so the host clusters of 0 to 7 have a gap.
    assert_eq!(unmap_pages(&device, &fds, 3..4).0, 1);
    let blocks = host_blocks(&path);
    assert_eq!(unmap_pages(&device, &fds, 0..8).0, 2);
    assert_eq!(blocks - host_blocks(&path), 7 * PAGE / 512);
    assert_eq!(unmap_pages(&device, &fds, 0..8).0, 0, "nothing is left");
}

/// A flush, and a write that looks for a free cluster, run while a punch is
/// in flight. The cluster must not be handed out until the punch has ended.
#[test]
fn a_cluster_is_not_reused_while_its_punch_is_in_flight() {
    for abandon in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (_path, device) = filled_image(&dir, 4, true);
        let punched = host_of(&device, 0);
        let driver = IORing::new(32, 4).expect("loop");
        let ring = driver.clone();
        let device_in = Arc::clone(&device);
        driver.block_on(async move {
            let device = device_in;
            let fds = layers_of(&device);
            let mut unmap = begin_page_unmap(&device, &ring, &fds, 0..1);
            let TransferStep::Pending(punch) = unmap.poll(&ring, None).unwrap() else {
                panic!("the unmap punches");
            };
            let regions = register_pair(&ring, PAGE as usize, PAGE as usize);
            let scratch = ring.checkout(regions.1).unwrap();
            let flush = device.begin_flush(&ring, &fds, Some(scratch)).unwrap();
            ring.give_back_all(run_to_end(&ring, flush).await);
            let mut guest = ring.checkout(regions.0).unwrap();
            guest.as_mut_slice().fill(0x77);
            let scratch = ring.checkout(regions.1).unwrap();
            let write = device
                .begin_write(&ring, &fds, 0, guest, PAGE as usize, Some(scratch))
                .unwrap();
            ring.give_back_all(run_to_end(&ring, write).await);
            assert_ne!(host_of(&device, 0), punched);
            if abandon {
                // The punch was cancelled before it was submitted.
                drop(punch);
                unmap.abandon(&Err(io::Error::from_raw_os_error(libc::ECANCELED)));
                ring.give_back_all(unmap.take_all());
            } else {
                let next = step(&ring, &mut unmap, punch).await.1;
                assert!(matches!(next, TransferStep::Finished));
                ring.give_back_all(unmap.take_all());
            }
        });
        assert_eq!(read_page(&device, 0), vec![0x77; PAGE as usize]);
        flush_pages(&device);
        let (_, failed) = unmap_pages(&device, &layers_of(&device), 1..2);
        assert!(failed.is_none());
        fill_page(&device, 1, 0x66);
        assert_eq!(host_of(&device, PAGE), punched, "abandon {abandon}");
        assert_eq!(read_page(&device, 0), vec![0x77; PAGE as usize]);
        assert_eq!(read_page(&device, 1), vec![0x66; PAGE as usize]);
    }
}

#[test]
fn a_filesystem_without_punch_hole_is_asked_once() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, device) = filled_image(&dir, 8, true);
    // A regular file whose filesystem has no fallocate. Nothing writes it.
    let proc = std::fs::File::options()
        .write(true)
        .open("/proc/self/comm")
        .unwrap();
    let fds: Rc<[OwnedFd]> = Rc::from(vec![OwnedFd::from(proc)]);
    let freed = host_of(&device, 0);
    let (ops, failed) = unmap_pages(&device, &fds, 0..1);
    assert_eq!((ops, failed.is_none()), (1, true), "the unmap succeeds");
    assert!(!device.punching.load(Ordering::Relaxed));
    assert_eq!(device.punch_holes(), Some(true), "the option stays");
    assert_eq!(unmap_pages(&device, &fds, 1..8).0, 0, "no more punches");
    flush_pages(&device);
    fill_page(&device, 5, 0x77);
    assert_eq!(host_of(&device, 5 * PAGE), freed);
}

#[test]
fn an_unmap_succeeds_and_frees_its_clusters_when_a_punch_fails() {
    let dir = tempfile::tempdir().unwrap();
    let (path, device) = filled_image(&dir, 8, true);
    let freed = host_of(&device, 0);
    // A read-only descriptor refuses the punch.
    let fds: Rc<[OwnedFd]> = Rc::from(vec![OwnedFd::from(std::fs::File::open(&path).unwrap())]);
    let (_, failed) = unmap_pages(&device, &fds, 0..8);
    let failed = failed.expect("the unmap says that a punch failed");
    assert_eq!(failed.raw_os_error(), Some(libc::EBADF));
    assert!(
        device.punching.load(Ordering::Relaxed),
        "the next one tries"
    );
    assert_eq!(read_page(&device, 0), vec![0; PAGE as usize]);
    flush_pages(&device);
    fill_page(&device, 5, 0x77);
    assert_eq!(host_of(&device, 5 * PAGE), freed);
}

/// An unmap of unallocated clusters over a Backing file needs a new L2 table.
/// In a full image it gets one only from the clusters it has itself unmapped,
/// so it punches and frees those before its flush.
#[test]
fn an_unmap_in_a_full_image_makes_room_from_the_clusters_in_hand() {
    // As many as the refcount table counts, so the metadata does not fit too.
    let len = 4096 * 512;
    let dir = tempfile::tempdir().unwrap();
    let base = std::fs::File::create(dir.path().join("base.raw")).unwrap();
    base.set_len(len).unwrap();
    let path = dir.path().join("full.qcow2");
    let mut spec = ImageSpec::empty(len);
    spec.refcount_order = 6;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    write_image(&path, &spec).unwrap();
    let device = open_image(&path, 512);
    let full = drive(2, |ring| {
        let (guest_region, scratch_region) = register_pair(ring, len as usize, 1024);
        let mut guest = ring.checkout(guest_region).unwrap();
        guest.as_mut_slice().fill(0x11);
        let scratch = ring.checkout(scratch_region).unwrap();
        device
            .begin_write(
                ring,
                &layers_of(&device),
                0,
                guest,
                len as usize,
                Some(scratch),
            )
            .unwrap()
    });
    assert!(
        full.is_err(),
        "the image holds fewer clusters than the disk"
    );
    assert_eq!(read_bytes(&device, 0, 512), vec![0x11; 512]);
    unmap_bytes(&device, 0, len);
    assert_eq!(read_bytes(&device, 0, 512), vec![0; 512]);
    assert_eq!(read_bytes(&device, len - 512, 512), vec![0; 512]);
    assert_eq!(
        device.image.resolve(0, len - 512).unwrap(),
        ClusterView::Zero,
        "the Backing file stays hidden"
    );
}

#[test]
fn a_full_device_has_no_punch_holes_option() {
    let dir = tempfile::tempdir().unwrap();
    let path = image_with_data(&dir);
    let name = BlockDeviceName::new("qcow1").unwrap();
    let full = Qcow2BlockDeviceConfig::new(&path).with_provisioning(Provisioning::Full);
    let device = Qcow2BlockDevice::open(name.clone(), full.clone()).unwrap();
    assert_eq!(device.punch_holes(), None);
    let error = Qcow2BlockDevice::open(name, full.with_punch_holes(true)).unwrap_err();
    assert!(
        matches!(&error, Error::InvalidOption(message) if message.contains("punch_holes")),
        "{error:?}"
    );
}
