use super::*;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use uring::{IORing, RegionSpec};

use crate::block_device_api::duplicate_layer_fds;
use crate::page_cache::tests::{cached_pages, direct_io_dir};
use crate::transfer::{MediumTransfer, TransferStep};

fn open_temp_device(size: usize, lbs: u32) -> (tempfile::TempDir, Arc<RawFileBlockDevice>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.raw");
    {
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&vec![0_u8; size]).unwrap();
    }
    let name = BlockDeviceName::new("raw0").unwrap();
    let config = RawFileBlockDeviceConfig::new(&path)
        .with_logical_block_size(LogicalBlockSize::new(lbs).unwrap());
    let device = Arc::new(RawFileBlockDevice::open(name, config).unwrap());
    (dir, device)
}

/// The Target's duplicates of `device`'s layer descriptors.
fn layers_of(device: &RawFileBlockDevice) -> Rc<[OwnedFd]> {
    duplicate_layer_fds(device).expect("duplicate layer descriptors")
}

fn with_ring(regions: u32, body: impl AsyncFnOnce(IORing)) {
    let ring = IORing::new(32, regions).expect("loop");
    ring.block_on(body(ring.clone()));
}

fn register_block(ring: &IORing) -> uring::BufferRegionId {
    let spec = RegionSpec::new(512, 4, 512).expect("spec");
    ring.register_region(spec).expect("region")
}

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

async fn run_transfer(
    ring: &IORing,
    mut transfer: Box<dyn MediumTransfer>,
) -> Result<Vec<uring::Buffer>, Error> {
    let mut last = None;
    while let TransferStep::Pending(op) = transfer.poll(ring, last.take())? {
        last = Some(await_within(ring, Duration::from_secs(5), "transfer step", op).await);
    }
    Ok(transfer.take_all().into_iter().collect())
}

#[test]
fn config_defaults_logical_block_size_to_512() {
    let config = RawFileBlockDeviceConfig::new("/tmp/disk.raw");
    assert_eq!(config.logical_block_size, LogicalBlockSize::DEFAULT);
    assert!(!config.direct);
}

#[test]
fn config_with_direct_sets_flag() {
    let config = RawFileBlockDeviceConfig::new("/tmp/disk.raw").with_direct(true);
    assert!(config.direct);
}

#[test]
fn direct_alignment_refuses_a_block_size_neither_alignment_divides() {
    let block = |bytes| LogicalBlockSize::new(bytes).unwrap();
    let alignment = |memory, offset| DirectIoAlignment { memory, offset };
    assert_eq!(
        check_direct_alignment(block(4096), alignment(512, 4096)),
        Ok(())
    );
    assert_eq!(
        check_direct_alignment(block(512), alignment(4, 512)),
        Ok(())
    );
    assert_eq!(
        check_direct_alignment(block(512), alignment(0, 512)),
        Ok(())
    );
    let offset = check_direct_alignment(block(512), alignment(512, 4096)).unwrap_err();
    assert!(offset.contains("offset alignment 4096"), "{offset}");
    let memory = check_direct_alignment(block(512), alignment(4096, 512)).unwrap_err();
    assert!(memory.contains("memory alignment 4096"), "{memory}");
}

/// A direct open succeeds with a block size the file's alignment divides and
/// fails with one it does not. A file system that reports no alignment, such
/// as tmpfs, refuses every direct open. The build directory usually sits on
/// a file system that reports one, so both paths run.
#[test]
fn direct_open_checks_the_file_alignment() {
    let build = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    for parent in [std::env::temp_dir(), build] {
        let dir = tempfile::tempdir_in(&parent).unwrap();
        let path = dir.path().join("disk.raw");
        std::fs::write(&path, vec![0_u8; 1 << 16]).unwrap();
        let open = |lbs| {
            let config = RawFileBlockDeviceConfig::new(&path)
                .with_logical_block_size(LogicalBlockSize::new(lbs).unwrap())
                .with_direct(true);
            RawFileBlockDevice::open(BlockDeviceName::new("raw0").unwrap(), config)
        };
        let probe = OwnedFd::from(std::fs::File::open(&path).unwrap());
        match direct_io_alignment(&probe) {
            None => assert!(matches!(open(4096), Err(Error::InvalidPath(_)))),
            Some(alignment) => {
                let alignment = alignment.unwrap();
                let strictest = alignment.offset.max(alignment.memory);
                let device = open(strictest.max(512)).expect("an aligned block size");
                assert!(device.direct());
                if strictest > 1 {
                    assert!(matches!(open(strictest / 2), Err(Error::InvalidIo(_))));
                }
            }
        }
    }
}

#[test]
fn accessors_reflect_name_and_backend() {
    let (dir, block_device) = open_temp_device(4096, 4096);

    assert_eq!(block_device.name().as_str(), "raw0");
    assert_eq!(block_device.path(), dir.path().join("disk.raw"));
    assert_eq!(block_device.logical_block_size().get(), 4096);
    assert_eq!(block_device.backend_kind(), BlockDeviceBackendKind::RawFile);
    assert_eq!(block_device.provisioning(), Provisioning::Thin);
    assert!(!block_device.direct());
    assert!(!block_device.read_only());
}

#[test]
fn a_read_only_open_needs_no_write_permission_and_gets_none() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.raw");
    std::fs::write(&path, vec![0u8; 4096]).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let name = BlockDeviceName::new("raw0").unwrap();
    let error =
        RawFileBlockDevice::open(name.clone(), RawFileBlockDeviceConfig::new(&path)).unwrap_err();
    assert!(matches!(&error, Error::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied));
    let config = RawFileBlockDeviceConfig::new(&path).with_read_only(true);
    let device = RawFileBlockDevice::open(name, config).unwrap();
    assert!(device.read_only());
    // SAFETY: the descriptor is open for the whole call; F_GETFL reads no memory.
    let flags = unsafe { libc::fcntl(device.fd().as_raw_fd(), libc::F_GETFL) };
    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
}

#[test]
fn open_rejects_missing_file() {
    let name = BlockDeviceName::new("missing").unwrap();
    let config = RawFileBlockDeviceConfig::new("/no/such/riscsi-raw-image.raw");
    let error = RawFileBlockDevice::open(name, config).unwrap_err();
    assert!(matches!(error, Error::NotFound(_)));
}

/// On the device named by `RISCSI_TEST_HOST_BLOCK_DEVICE`, when set: a Raw
/// File refuses it and names the backend that serves it.
#[test]
fn open_points_a_host_block_device_at_its_backend() {
    let Some(path) = std::env::var_os("RISCSI_TEST_HOST_BLOCK_DEVICE") else {
        return;
    };
    let name = BlockDeviceName::new("raw0").unwrap();
    let error = RawFileBlockDevice::open(name, RawFileBlockDeviceConfig::new(path)).unwrap_err();
    assert!(
        matches!(&error, Error::InvalidPath(message)
            if message.ends_with("; use backend host_block_device")),
        "{error:?}"
    );
}

#[test]
fn open_rejects_misaligned_file_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("odd.raw");
    {
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&[0_u8; 1000]).unwrap();
    }
    let name = BlockDeviceName::new("odd").unwrap();
    let config =
        RawFileBlockDeviceConfig::new(&path).with_logical_block_size(LogicalBlockSize::DEFAULT);
    let error = RawFileBlockDevice::open(name, config).unwrap_err();
    match error {
        Error::InvalidPath(message) => {
            assert!(message.contains("1000"));
            assert!(message.contains("512"));
            assert!(message.contains("max correct size 512"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn open_refuses_a_zero_byte_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.raw");
    std::fs::File::create(&path).unwrap();
    let name = BlockDeviceName::new("empty").unwrap();
    let config = RawFileBlockDeviceConfig::new(&path);
    let error = RawFileBlockDevice::open(name, config).unwrap_err();
    let Error::InvalidPath(message) = error else {
        panic!("expected InvalidPath, got {error:?}");
    };
    assert!(message.contains("empty.raw is empty"), "{message}");
}

/// A Raw File reports the logical block size as its physical one unless the
/// operator names another (ADR-0132).
#[test]
fn open_takes_a_named_physical_block_size() {
    let (dir, device) = open_temp_device(8192, 512);
    assert_eq!(device.physical_block_exponent(), 0);
    let config =
        RawFileBlockDeviceConfig::new(dir.path().join("disk.raw")).with_physical_block_size(4096);
    let device = RawFileBlockDevice::open(BlockDeviceName::new("raw1").unwrap(), config).unwrap();
    assert_eq!(device.physical_block_exponent(), 3);
}

/// A Raw File reports no rotation rate unless the operator names one
/// (ADR-0133).
#[test]
fn open_takes_a_named_rotation_rate() {
    let (dir, device) = open_temp_device(8192, 512);
    assert_eq!(device.rotation_rate(), RotationRate::NOT_REPORTED);
    let config = RawFileBlockDeviceConfig::new(dir.path().join("disk.raw"))
        .with_rotation_rate(RotationRate::NON_ROTATING);
    let device = RawFileBlockDevice::open(BlockDeviceName::new("raw1").unwrap(), config).unwrap();
    assert_eq!(device.rotation_rate(), RotationRate::NON_ROTATING);
}

#[test]
fn open_refuses_a_physical_block_size_below_the_logical_one() {
    let (dir, _device) = open_temp_device(8192, 4096);
    let config = RawFileBlockDeviceConfig::new(dir.path().join("disk.raw"))
        .with_logical_block_size(LogicalBlockSize::new(4096).unwrap())
        .with_physical_block_size(512);
    let error =
        RawFileBlockDevice::open(BlockDeviceName::new("raw1").unwrap(), config).unwrap_err();
    let Error::InvalidOption(message) = error else {
        panic!("expected InvalidOption, got {error:?}");
    };
    assert!(message.contains("physical_block_size 512"), "{message}");
}

#[test]
fn write_read_round_trip() {
    let (_dir, device) = open_temp_device(4096, 512);
    let io = layers_of(&device);
    with_ring(1, async move |ring| {
        let region = register_block(&ring);
        let mut buf = ring.checkout(region).expect("checkout");
        buf.as_mut_slice().fill(0xab);
        let active = device
            .begin_write(&ring, &io, 1024, buf, 512, None)
            .expect("schedule write");
        let buffers = run_transfer(&ring, active).await.expect("write");
        let buf = buffers.into_iter().next().expect("buffer");
        let active = device
            .begin_read(&ring, &io, 1024, buf, 512, None)
            .expect("schedule read");
        let buffers = run_transfer(&ring, active).await.expect("read");
        assert_eq!(&buffers[0].as_slice()[..512], &[0xab; 512]);
        ring.give_back_all(buffers);
    });
}

/// A cached page would slow every direct write (ADR-0082). A buffered open
/// keeps its cache, and a read-only one writes nothing.
#[test]
fn only_a_direct_writable_open_drops_the_cached_pages() {
    let Some(dir) = direct_io_dir() else {
        return;
    };
    for (direct, read_only) in [(true, false), (true, true), (false, false)] {
        let path = dir.path().join("disk.raw");
        std::fs::write(&path, vec![0x5a_u8; 1 << 16]).unwrap();
        let config = RawFileBlockDeviceConfig::new(&path)
            .with_logical_block_size(LogicalBlockSize::new(4096).unwrap())
            .with_direct(direct)
            .with_read_only(read_only);
        let device =
            RawFileBlockDevice::open(BlockDeviceName::new("raw0").unwrap(), config).unwrap();
        assert_eq!(
            cached_pages(&path) == 0,
            direct && !read_only,
            "direct={direct} read_only={read_only}"
        );
        drop(device);
    }
}

/// A direct Raw File's reads and writes bring back the same bytes. Runs where
/// the build directory reports a direct I/O alignment.
#[test]
fn a_direct_write_and_read_round_trip() {
    let build = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    let dir = tempfile::tempdir_in(build).unwrap();
    let path = dir.path().join("disk.raw");
    std::fs::write(&path, vec![0_u8; 1 << 16]).unwrap();
    let probe = OwnedFd::from(std::fs::File::open(&path).unwrap());
    let Some(alignment) = direct_io_alignment(&probe) else {
        return;
    };
    let alignment = alignment.unwrap();
    assert!(
        alignment.offset.max(alignment.memory) <= 4096,
        "{alignment:?}"
    );
    let config = RawFileBlockDeviceConfig::new(&path)
        .with_logical_block_size(LogicalBlockSize::new(4096).unwrap())
        .with_direct(true);
    let device = RawFileBlockDevice::open(BlockDeviceName::new("raw0").unwrap(), config).unwrap();
    let io = layers_of(&device);
    with_ring(1, async move |ring| {
        let region = ring
            .register_region(RegionSpec::aligned(4096, 1).expect("spec"))
            .expect("region");
        let mut buf = ring.checkout(region).expect("checkout");
        buf.as_mut_slice().fill(0xcd);
        let active = device
            .begin_write(&ring, &io, 8192, buf, 4096, None)
            .expect("schedule write");
        let mut buffers = run_transfer(&ring, active).await.expect("write");
        let mut buf = buffers.pop().expect("buffer");
        buf.as_mut_slice().fill(0);
        let active = device
            .begin_read(&ring, &io, 8192, buf, 4096, None)
            .expect("schedule read");
        let buffers = run_transfer(&ring, active).await.expect("read");
        assert_eq!(&buffers[0].as_slice()[..4096], &[0xcd; 4096]);
        ring.give_back_all(buffers);
    });
    let image = std::fs::read(&path).unwrap();
    assert_eq!(&image[8192..12_288], &[0xcd; 4096]);
}

#[test]
fn flush_and_unmap_complete_as_events() {
    let (_dir, device) = open_temp_device(4096, 512);
    let io = layers_of(&device);
    with_ring(1, async move |ring| {
        let region = register_block(&ring);
        let mut buf = ring.checkout(region).expect("checkout");
        buf.as_mut_slice().fill(0xff);
        let active = device
            .begin_write(&ring, &io, 0, buf, 512, None)
            .expect("write");
        let buffers = run_transfer(&ring, active).await.expect("write");
        ring.give_back_all(buffers);
        let active = device.begin_unmap(&ring, &io, 0, 512, None).expect("unmap");
        let buffers = run_transfer(&ring, active).await.expect("unmap");
        ring.give_back_all(buffers);
        let active = device.begin_flush(&ring, &io, None).expect("flush");
        let buffers = run_transfer(&ring, active).await.expect("flush");
        ring.give_back_all(buffers);
    });
}

/// A flush or unmap is one operation, so a second poll with no completion is
/// refused instead of submitting it twice.
#[test]
fn flush_and_unmap_submit_once() {
    let (_dir, device) = open_temp_device(4096, 512);
    let io = layers_of(&device);
    with_ring(1, async move |ring| {
        let mut flush = device.begin_flush(&ring, &io, None).expect("flush");
        let mut unmap = device.begin_unmap(&ring, &io, 0, 512, None).expect("unmap");
        for transfer in [&mut flush, &mut unmap] {
            let first = transfer.poll(&ring, None).expect("first poll");
            assert!(matches!(first, TransferStep::Pending(_)));
            transfer.poll(&ring, None).expect_err("second poll");
        }
    });
}

/// A transfer shares the Target's duplicate instead of making its own, so
/// starting one costs no `dup` and ending one no `close`.
#[test]
fn every_transfer_shares_the_target_descriptor() {
    let (_dir, device) = open_temp_device(4096, 512);
    let io = layers_of(&device);
    assert_eq!(io.len(), 1);
    assert_ne!(io[0].as_raw_fd(), device.fd().as_raw_fd());
    with_ring(1, async move |ring| {
        let region = register_block(&ring);
        let buf = ring.checkout(region).expect("checkout");
        let write = device
            .begin_write(&ring, &io, 0, buf, 512, None)
            .expect("write");
        assert_eq!(Rc::strong_count(&io), 2, "write");
        ring.give_back_all(run_transfer(&ring, write).await.expect("write"));
        assert_eq!(Rc::strong_count(&io), 1, "after write");
        let buf = ring.checkout(region).expect("checkout");
        let read = device
            .begin_read(&ring, &io, 0, buf, 512, None)
            .expect("read");
        assert_eq!(Rc::strong_count(&io), 2, "read");
        ring.give_back_all(run_transfer(&ring, read).await.expect("read"));
        let unmap = device.begin_unmap(&ring, &io, 0, 512, None).expect("unmap");
        assert_eq!(Rc::strong_count(&io), 2, "unmap");
        ring.give_back_all(run_transfer(&ring, unmap).await.expect("unmap"));
        let flush = device.begin_flush(&ring, &io, None).expect("flush");
        assert_eq!(Rc::strong_count(&io), 2, "flush");
        ring.give_back_all(run_transfer(&ring, flush).await.expect("flush"));
        assert_eq!(Rc::strong_count(&io), 1, "after all");
    });
}

#[test]
fn unmap_punches_hole() {
    let (_dir, device) = open_temp_device(4096, 512);
    let io = layers_of(&device);
    with_ring(1, async move |ring| {
        let region = register_block(&ring);
        let mut buf = ring.checkout(region).expect("checkout");
        buf.as_mut_slice().fill(0xff);
        let active = device
            .begin_write(&ring, &io, 0, buf, 512, None)
            .expect("write");
        let buffers = run_transfer(&ring, active).await.expect("write");
        ring.give_back_all(buffers);
        let active = device.begin_unmap(&ring, &io, 0, 512, None).expect("unmap");
        let buffers = run_transfer(&ring, active).await.expect("unmap");
        ring.give_back_all(buffers);
        let buf = ring.checkout(region).expect("checkout");
        let active = device
            .begin_read(&ring, &io, 0, buf, 512, None)
            .expect("read");
        let buffers = run_transfer(&ring, active).await.expect("read");
        assert!(buffers[0].as_slice()[..512].iter().all(|byte| *byte == 0));
        ring.give_back_all(buffers);
    });
}

/// With `punch_holes`, an unmap gives the space back. Without it, the space
/// stays where the filesystem has a zero-range, and the unmap fails where it
/// has none, as on tmpfs.
#[test]
fn punch_holes_decides_whether_an_unmap_keeps_the_space() {
    use std::os::unix::fs::MetadataExt;
    let build = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target");
    let len = 1 << 20;
    for parent in [std::env::temp_dir(), build] {
        for punch_holes in [true, false] {
            let dir = tempfile::tempdir_in(&parent).unwrap();
            let path = dir.path().join("disk.raw");
            std::fs::write(&path, vec![0xff_u8; len]).unwrap();
            std::fs::File::open(&path).unwrap().sync_all().unwrap();
            let before = std::fs::metadata(&path).unwrap().blocks();
            let config = RawFileBlockDeviceConfig::new(&path).with_punch_holes(punch_holes);
            let device =
                RawFileBlockDevice::open(BlockDeviceName::new("raw0").unwrap(), config).unwrap();
            assert_eq!(device.punch_holes(), Some(punch_holes));
            let io = layers_of(&device);
            let (sent, received) = std::sync::mpsc::channel();
            with_ring(1, async move |ring| {
                let unmap = device.begin_unmap(&ring, &io, 0, len as u64, None).unwrap();
                sent.send(run_transfer(&ring, unmap).await.map(|_| ()))
                    .unwrap();
            });
            let unmapped = received.try_recv().unwrap();
            if let Err(error) = unmapped {
                assert!(!punch_holes, "a punch failed: {error}");
                assert!(
                    matches!(&error, Error::Io(error)
                        if error.raw_os_error() == Some(libc::EOPNOTSUPP)),
                    "{error}"
                );
                continue;
            }
            assert_eq!(std::fs::read(&path).unwrap(), vec![0; len]);
            let after = std::fs::metadata(&path).unwrap().blocks();
            if punch_holes {
                assert!(after < before / 2, "{after} of {before} blocks left");
            } else {
                assert!(after >= before, "{after} of {before} blocks left");
            }
        }
    }
}

#[test]
fn punch_holes_is_refused_on_a_full_device_only_when_named() {
    let (dir, _device) = open_temp_device(4096, 512);
    let full = RawFileBlockDeviceConfig::new(dir.path().join("disk.raw"))
        .with_provisioning(Provisioning::Full);
    let name = BlockDeviceName::new("raw1").unwrap();
    let device = RawFileBlockDevice::open(name.clone(), full.clone()).unwrap();
    assert_eq!(device.punch_holes(), None);
    for punch_holes in [true, false] {
        let config = full.clone().with_punch_holes(punch_holes);
        let error = RawFileBlockDevice::open(name.clone(), config).unwrap_err();
        assert!(
            matches!(&error, Error::InvalidOption(message)
                if message.contains("use provisioning thin")),
            "{error:?}"
        );
    }
}

#[test]
fn two_devices_write_on_one_ring() {
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.raw");
    let path_b = dir.path().join("b.raw");
    std::fs::write(&path_a, [0_u8; 4096]).unwrap();
    std::fs::write(&path_b, [0_u8; 4096]).unwrap();
    let device_a = Arc::new(
        RawFileBlockDevice::open(
            BlockDeviceName::new("a").unwrap(),
            RawFileBlockDeviceConfig::new(&path_a),
        )
        .unwrap(),
    );
    let device_b = Arc::new(
        RawFileBlockDevice::open(
            BlockDeviceName::new("b").unwrap(),
            RawFileBlockDeviceConfig::new(&path_b),
        )
        .unwrap(),
    );
    with_ring(1, async move |ring| {
        let region = register_block(&ring);
        let mut buf_a = ring.checkout(region).expect("a");
        buf_a.as_mut_slice().fill(0xaa);
        let mut buf_b = ring.checkout(region).expect("b");
        buf_b.as_mut_slice().fill(0xbb);
        let ring_a = ring.clone();
        let io_a = layers_of(&device_a);
        let dev_a = Arc::clone(&device_a);
        let left = ring.spawn_local(async move {
            let active = dev_a
                .begin_write(&ring_a, &io_a, 0, buf_a, 512, None)
                .expect("write a");
            let buffers = run_transfer(&ring_a, active).await.expect("write a");
            assert_eq!(&buffers[0].as_slice()[..512], &[0xaa; 512]);
            ring_a.give_back_all(buffers);
        });
        let ring_b = ring.clone();
        let io_b = layers_of(&device_b);
        let dev_b = Arc::clone(&device_b);
        let right = ring.spawn_local(async move {
            let active = dev_b
                .begin_write(&ring_b, &io_b, 0, buf_b, 512, None)
                .expect("write b");
            let buffers = run_transfer(&ring_b, active).await.expect("write b");
            assert_eq!(&buffers[0].as_slice()[..512], &[0xbb; 512]);
            ring_b.give_back_all(buffers);
        });
        left.await;
        right.await;
    });
}

/// One request the device must refuse, given a medium buffer.
type Rejected<'a> =
    Box<dyn Fn(&IORing, uring::Buffer) -> Result<Box<dyn MediumTransfer>, Error> + 'a>;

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

#[test]
fn every_rejected_request_returns_its_buffers() {
    let (_dir, device) = open_temp_device(4096, 512);
    let none: Rc<[OwnedFd]> = Rc::from(Vec::new());
    let cases: Vec<(&str, Rejected)> = vec![
        (
            "read without a descriptor",
            Box::new(|ring, buf| device.begin_read(ring, &none, 0, buf, 512, None)),
        ),
        (
            "write without a descriptor",
            Box::new(|ring, buf| device.begin_write(ring, &none, 0, buf, 512, None)),
        ),
        (
            "flush without a descriptor",
            Box::new(|ring, buf| {
                ring.give_back(buf);
                device.begin_flush(ring, &none, None)
            }),
        ),
        (
            "unmap without a descriptor",
            Box::new(|ring, buf| {
                ring.give_back(buf);
                device.begin_unmap(ring, &none, 0, 512, None)
            }),
        ),
    ];
    with_ring(1, async move |ring| {
        let medium = register_block(&ring);
        for (case, request) in &cases {
            let buf = ring.checkout(medium).expect("medium buffer");
            match request(&ring, buf) {
                Err(_) => {}
                // A missing descriptor shows on the first poll, and the
                // transfer keeps its buffers for the owner to take.
                Ok(mut transfer) => {
                    let first = transfer.poll(&ring, None);
                    assert!(first.is_err(), "{case}: the request was accepted");
                    ring.give_back_all(transfer.take_all());
                }
            }
            assert_eq!(ring.free_buffers(medium).unwrap(), 4, "{case}: medium");
        }
    });
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "Raw File has no scratch region")]
fn scratch_buffer_is_a_bug() {
    let (_dir, device) = open_temp_device(4096, 512);
    let fds = layers_of(&device);
    with_ring(1, async move |ring| {
        let scratch = register_block(&ring);
        let spare = ring.checkout(scratch).expect("scratch buffer");
        let _ = device.begin_flush(&ring, &fds, Some(spare));
    });
}

#[test]
fn failed_completion_leaves_the_buffer_with_the_transfer() {
    let (dir, device) = open_temp_device(4096, 512);
    let path = dir.path().join("disk.raw");
    let read_only: Rc<[OwnedFd]> = Rc::from(vec![OwnedFd::from(
        std::fs::File::open(&path).expect("open read-only"),
    )]);
    let write_only: Rc<[OwnedFd]> = Rc::from(vec![OwnedFd::from(
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open write-only"),
    )]);
    with_ring(1, async move |ring| {
        let region = register_block(&ring);
        let buf = ring.checkout(region).expect("write buffer");
        let active = device
            .begin_write(&ring, &read_only, 0, buf, 512, None)
            .expect("schedule write");
        let (error, buffers) = run_until_error(&ring, active).await;
        assert!(matches!(error, Error::Io(_)), "write: {error:?}");
        assert_eq!(buffers.len(), 1, "write keeps its buffer");
        ring.give_back_all(buffers);
        let buf = ring.checkout(region).expect("read buffer");
        let active = device
            .begin_read(&ring, &write_only, 0, buf, 512, None)
            .expect("schedule read");
        let (error, buffers) = run_until_error(&ring, active).await;
        assert!(matches!(error, Error::Io(_)), "read: {error:?}");
        assert_eq!(buffers.len(), 1, "read keeps its buffer");
        ring.give_back_all(buffers);
        assert_eq!(ring.free_buffers(region).unwrap(), 4);
    });
}

#[test]
fn a_raw_file_on_a_healthy_filesystem_is_not_lost_until_its_flag_is_set() {
    let (_dir, device) = open_temp_device(4096, 512);
    assert!(!device.probe_lost());
    assert!(!device.is_lost());
    let flag = device.lost_flag().expect("a Raw File can be found lost");
    flag.set();
    assert!(device.is_lost());
    assert!(device.probe_lost());
}

const EVERY_STATE: LbaStatusAsk = LbaStatusAsk {
    mapped: true,
    deallocated: true,
    unknown: true,
    extents: 16,
};

/// A sparse Raw File of `size` bytes with `data` written at each offset.
fn sparse_device(size: u64, data: &[(u64, usize)]) -> (tempfile::TempDir, Arc<RawFileBlockDevice>) {
    use std::os::unix::fs::FileExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sparse.raw");
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(size).unwrap();
    for &(offset, len) in data {
        file.write_all_at(&vec![0x5a; len], offset).unwrap();
    }
    file.sync_all().unwrap();
    let name = BlockDeviceName::new("raw0").unwrap();
    let device =
        Arc::new(RawFileBlockDevice::open(name, RawFileBlockDeviceConfig::new(&path)).unwrap());
    (dir, device)
}

fn raw_lba_status(
    device: &Arc<RawFileBlockDevice>,
    offset: u64,
    ask: LbaStatusAsk,
) -> crate::LbaStatusScan {
    let io = layers_of(device);
    let device = Arc::clone(device);
    let found = std::rc::Rc::new(std::cell::RefCell::new(None));
    let slot = std::rc::Rc::clone(&found);
    with_ring(1, async move |ring| {
        let spec = RegionSpec::new(4096, 1, 4096).expect("spec");
        let region = ring.register_region(spec).expect("region");
        let buf = ring.checkout(region).expect("checkout");
        let scan = device
            .begin_lba_status(&ring, &io, offset, device.capacity_bytes(), ask, buf, None)
            .expect("scan");
        let buffers = run_transfer(&ring, scan).await.expect("scan");
        *slot.borrow_mut() = Some(crate::read_lba_status(buffers[0].as_slice()).expect("read"));
        ring.give_back_all(buffers);
    });
    found.borrow_mut().take().expect("the scan ran")
}

fn extent(lba: u64, blocks: u64, state: LbaState) -> crate::LbaExtent {
    crate::LbaExtent { lba, blocks, state }
}

#[test]
fn lba_status_reports_the_holes_of_a_sparse_file() {
    let (_dir, device) = sparse_device(65_536, &[(16_384, 4096)]);
    let found = raw_lba_status(&device, 0, EVERY_STATE);
    assert_eq!(found.end_lba, 128);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 32, LbaState::Deallocated),
            extent(32, 8, LbaState::Mapped),
            extent(40, 88, LbaState::Deallocated),
        ]
    );
    let from_inside = raw_lba_status(&device, 35 * 512, EVERY_STATE);
    assert_eq!(
        from_inside.extents,
        vec![
            extent(35, 5, LbaState::Mapped),
            extent(40, 88, LbaState::Deallocated),
        ]
    );
}

#[test]
fn lba_status_of_a_file_with_no_hole_is_mapped() {
    let (_dir, device) = open_temp_device(4096, 512);
    let found = raw_lba_status(&device, 0, EVERY_STATE);
    assert_eq!(found.end_lba, 8);
    assert_eq!(found.extents, vec![extent(0, 8, LbaState::Mapped)]);
}

#[test]
fn lba_status_stops_at_the_asked_extents() {
    let (_dir, device) = sparse_device(65_536, &[(8192, 4096), (32_768, 4096)]);
    let ask = LbaStatusAsk {
        extents: 2,
        ..EVERY_STATE
    };
    let found = raw_lba_status(&device, 0, ask);
    assert_eq!(found.end_lba, 24);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 16, LbaState::Deallocated),
            extent(16, 8, LbaState::Mapped),
        ]
    );
    let deallocated_only = LbaStatusAsk {
        mapped: false,
        ..EVERY_STATE
    };
    let found = raw_lba_status(&device, 0, deallocated_only);
    assert_eq!(found.end_lba, 128);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 16, LbaState::Deallocated),
            extent(24, 40, LbaState::Deallocated),
            extent(72, 56, LbaState::Deallocated),
        ]
    );
}

#[test]
fn lba_status_sees_an_unmapped_range_as_deallocated() {
    let (_dir, device) = open_temp_device(65_536, 512);
    let io = layers_of(&device);
    let unmapping = Arc::clone(&device);
    with_ring(1, async move |ring| {
        let active = unmapping
            .begin_unmap(&ring, &io, 8192, 8192, None)
            .expect("unmap");
        ring.give_back_all(run_transfer(&ring, active).await.expect("unmap"));
    });
    let found = raw_lba_status(&device, 0, EVERY_STATE);
    assert_eq!(
        found.extents,
        vec![
            extent(0, 16, LbaState::Mapped),
            extent(16, 16, LbaState::Deallocated),
            extent(32, 96, LbaState::Mapped),
        ]
    );
}

#[test]
fn a_rescan_follows_a_grown_or_shrunk_file() {
    let (dir, device) = open_temp_device(4096, 512);
    let path = dir.path().join("disk.raw");
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(8192).unwrap();
    assert_eq!(
        device.capacity_bytes(),
        4096,
        "nothing changes until a rescan"
    );
    assert_eq!(device.rescan_capacity().unwrap(), 8192);
    assert_eq!(device.capacity_bytes(), 8192);
    file.set_len(1024).unwrap();
    assert_eq!(device.rescan_capacity().unwrap(), 1024);
    assert_eq!(device.capacity_bytes(), 1024);
}

#[test]
fn a_rescan_refuses_a_size_of_partial_blocks_or_zero_and_keeps_the_capacity() {
    let (dir, device) = open_temp_device(4096, 512);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.path().join("disk.raw"))
        .unwrap();
    for size in [8000, 0] {
        file.set_len(size).unwrap();
        let refused = device.rescan_capacity();
        assert!(
            matches!(refused, Err(Error::InvalidIo(_))),
            "{size}: {refused:?}"
        );
        assert_eq!(device.capacity_bytes(), 4096, "{size}");
    }
}

#[test]
fn a_rescan_reads_the_opened_file_not_the_path() {
    let (dir, device) = open_temp_device(4096, 512);
    let path = dir.path().join("disk.raw");
    std::fs::rename(&path, dir.path().join("moved.raw")).unwrap();
    std::fs::write(&path, vec![0_u8; 16384]).unwrap();
    assert_eq!(device.rescan_capacity().unwrap(), 4096);
}
