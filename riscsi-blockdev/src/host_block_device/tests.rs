use super::*;
use std::io::Write;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use uring::RegionSpec;

use crate::block_device_api::duplicate_layer_fds;

/// Held by the test that has the test device: each takes its exclusive claim,
/// so two at once would refuse each other.
static TEST_DEVICE_TURN: Mutex<()> = Mutex::new(());

/// How long a test waits for another to finish with the test device.
const TEST_DEVICE_TURN_LIMIT: Duration = Duration::from_secs(60);

/// The block device a test may claim, from `RISCSI_TEST_HOST_BLOCK_DEVICE`,
/// and the turn to claim it, which the test holds until it is done. Its
/// contents are overwritten. Tests that need one pass when it is unset.
fn test_device() -> Option<(PathBuf, MutexGuard<'static, ()>)> {
    let path = std::env::var_os("RISCSI_TEST_HOST_BLOCK_DEVICE").map(PathBuf::from)?;
    let deadline = Instant::now() + TEST_DEVICE_TURN_LIMIT;
    loop {
        match TEST_DEVICE_TURN.try_lock() {
            Ok(turn) => return Some((path, turn)),
            Err(TryLockError::Poisoned(poisoned)) => return Some((path, poisoned.into_inner())),
            Err(TryLockError::WouldBlock) => {}
        }
        assert!(
            Instant::now() < deadline,
            "the test device's turn did not come within {TEST_DEVICE_TURN_LIMIT:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn facts(sector_size: u32, capacity_bytes: u64) -> DeviceFacts {
    DeviceFacts {
        sector_size,
        physical_sector_size: None,
        rotational: None,
        capacity_bytes,
        read_only: false,
        write_zeroes_max_bytes: 0,
    }
}

fn block(bytes: u32) -> LogicalBlockSize {
    LogicalBlockSize::new(bytes).unwrap()
}

/// A device over a regular file of `size` zero bytes, as `open` would build
/// it, for the transfers, which do the same on a file and a device.
fn file_device(size: usize) -> (tempfile::TempDir, Arc<HostBlockDevice>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.img");
    std::fs::File::create(&path)
        .unwrap()
        .write_all(&vec![0_u8; size])
        .unwrap();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let device = HostBlockDevice {
        name: BlockDeviceName::new("host0").unwrap(),
        path,
        logical_block_size: LogicalBlockSize::DEFAULT,
        physical_block_exponent: 0,
        rotation_rate: RotationRate::NOT_REPORTED,
        direct: false,
        provisioning: Provisioning::Thin,
        punch_holes: Some(true),
        read_only: false,
        capacity_bytes: AtomicU64::new(size as u64),
        fd: OwnedFd::from(file),
        presence: None,
        lost: Arc::default(),
        writeback: Arc::default(),
    };
    (dir, Arc::new(device))
}

/// Write `value` as the sysfs attribute at `path`.
fn attribute(path: &Path, value: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("{value}\n")).unwrap();
}

fn with_ring(body: impl AsyncFnOnce(IORing)) {
    let ring = IORing::new(32, 1).expect("ring");
    ring.block_on(body(ring.clone()));
}

/// Await `operation`, failing the test once `limit` passes.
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
) -> Result<Vec<Buffer>, Error> {
    let mut last = None;
    while let TransferStep::Pending(op) = transfer.poll(ring, last.take())? {
        last = Some(await_within(ring, Duration::from_secs(5), "transfer step", op).await);
    }
    Ok(transfer.take_all().into_iter().collect())
}

#[test]
fn config_defaults_to_the_device_size_buffered_and_full() {
    let config = HostBlockDeviceConfig::new("/dev/sdz");
    assert_eq!(config.logical_block_size, None);
    assert_eq!(config.physical_block_size, None);
    assert_eq!(config.rotation_rate, None);
    assert!(!config.direct);
    assert_eq!(config.provisioning, Provisioning::Full);
    let config = config
        .with_logical_block_size(block(4096))
        .with_direct(true)
        .with_provisioning(Provisioning::Thin);
    assert_eq!(config.logical_block_size, Some(block(4096)));
    assert!(config.direct);
    assert_eq!(config.provisioning, Provisioning::Thin);
}

#[test]
fn admit_takes_the_device_sector_size_when_none_is_named() {
    let config = HostBlockDeviceConfig::new("/dev/sdz");
    assert_eq!(admit(&config, &facts(4096, 1 << 20)).unwrap(), block(4096));
    assert_eq!(admit(&config, &facts(512, 1 << 20)).unwrap(), block(512));
}

#[test]
fn admit_takes_a_multiple_of_the_sector_size() {
    let config = HostBlockDeviceConfig::new("/dev/sdz").with_logical_block_size(block(8192));
    assert_eq!(admit(&config, &facts(4096, 1 << 20)).unwrap(), block(8192));
}

#[test]
fn admit_refuses_a_size_the_sector_size_does_not_divide() {
    let config = HostBlockDeviceConfig::new("/dev/sdz").with_logical_block_size(block(512));
    let error = admit(&config, &facts(4096, 1 << 20)).unwrap_err();
    let Error::InvalidOption(message) = error else {
        panic!("expected InvalidOption, got {error:?}");
    };
    assert!(message.contains("logical sector size 4096"), "{message}");
}

#[test]
fn admit_refuses_a_capacity_that_is_not_whole_blocks() {
    let config = HostBlockDeviceConfig::new("/dev/sdz").with_logical_block_size(block(8192));
    let error = admit(&config, &facts(4096, 3 * 4096)).unwrap_err();
    let Error::InvalidOption(message) = error else {
        panic!("expected InvalidOption, got {error:?}");
    };
    assert!(message.contains("12288"), "{message}");
}

#[test]
fn admit_refuses_a_device_of_zero_bytes() {
    let config = HostBlockDeviceConfig::new("/dev/sdz");
    let error = admit(&config, &facts(512, 0)).unwrap_err();
    let Error::InvalidOption(message) = error else {
        panic!("expected InvalidOption, got {error:?}");
    };
    assert!(
        message.contains("/dev/sdz has a size of 0 bytes"),
        "{message}"
    );
}

#[test]
fn admit_refuses_a_read_only_device() {
    let config = HostBlockDeviceConfig::new("/dev/sdz");
    let device = DeviceFacts {
        read_only: true,
        ..facts(512, 1 << 20)
    };
    let error = admit(&config, &device).unwrap_err();
    assert!(matches!(&error, Error::InvalidPath(message) if message.contains("read-only")));
}

#[test]
fn admit_takes_a_read_only_device_only_when_read_only() {
    let device = DeviceFacts {
        read_only: true,
        ..facts(512, 1 << 20)
    };
    let error = admit(&HostBlockDeviceConfig::new("/dev/sdz"), &device).unwrap_err();
    assert!(
        matches!(&error, Error::InvalidPath(message) if message.contains("use read_only true")),
        "{error:?}"
    );
    let config = HostBlockDeviceConfig::new("/dev/sdz").with_read_only(true);
    assert_eq!(admit(&config, &device).unwrap(), block(512));
}

#[test]
fn admit_takes_thin_read_only_on_a_device_that_writes_no_zeroes() {
    let config = HostBlockDeviceConfig::new("/dev/sdz")
        .with_provisioning(Provisioning::Thin)
        .with_read_only(true);
    assert_eq!(admit(&config, &facts(512, 1 << 20)).unwrap(), block(512));
}

#[test]
fn admit_refuses_thin_on_a_device_that_writes_no_zeroes() {
    let config = HostBlockDeviceConfig::new("/dev/sdz").with_provisioning(Provisioning::Thin);
    let error = admit(&config, &facts(512, 1 << 20)).unwrap_err();
    let Error::InvalidOption(message) = error else {
        panic!("expected InvalidOption, got {error:?}");
    };
    assert!(message.contains("write_zeroes_max_bytes 0"), "{message}");
    let zeroing = DeviceFacts {
        write_zeroes_max_bytes: 1 << 20,
        ..facts(512, 1 << 20)
    };
    assert_eq!(admit(&config, &zeroing).unwrap(), block(512));
}

#[test]
fn punch_holes_on_a_full_device_is_refused_with_what_fits_the_device() {
    let zeroing = DeviceFacts {
        write_zeroes_max_bytes: 1 << 20,
        ..facts(512, 1 << 20)
    };
    let config = HostBlockDeviceConfig::new("/dev/sdz");
    assert_eq!(admit_punch_holes(&config, &zeroing).unwrap(), None);
    let named = config.with_punch_holes(false);
    for (device, remedy) in [
        (zeroing, "use provisioning thin"),
        (facts(512, 1 << 20), "/dev/sdz cannot deallocate"),
    ] {
        let error = admit_punch_holes(&named, &device).unwrap_err();
        assert!(
            matches!(&error, Error::InvalidOption(message) if message.contains(remedy)),
            "{error:?}"
        );
    }
    let thin = named.with_provisioning(Provisioning::Thin);
    assert_eq!(admit_punch_holes(&thin, &zeroing).unwrap(), Some(false));
    let default = HostBlockDeviceConfig::new("/dev/sdz").with_provisioning(Provisioning::Thin);
    assert_eq!(admit_punch_holes(&default, &zeroing).unwrap(), Some(true));
}

#[test]
fn path_check_refuses_what_is_not_a_block_device() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("disk.raw");
    std::fs::write(&file, [0_u8; 512]).unwrap();
    let error = check_block_device_path(&file).unwrap_err();
    assert!(
        matches!(&error, Error::InvalidPath(message) if message.ends_with("; use backend raw_file")),
        "{error:?}"
    );
    let error = check_block_device_path(Path::new("/dev/null")).unwrap_err();
    assert!(
        matches!(&error, Error::InvalidPath(message) if message == "not a block device: /dev/null"),
        "{error:?}"
    );
    let missing = dir.path().join("missing");
    assert!(matches!(
        check_block_device_path(&missing),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        check_block_device_path(Path::new("")),
        Err(Error::InvalidPath(_))
    ));
}

#[test]
fn open_refuses_a_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("disk.raw");
    std::fs::write(&file, [0_u8; 512]).unwrap();
    let name = BlockDeviceName::new("host0").unwrap();
    let error = HostBlockDevice::open(name, HostBlockDeviceConfig::new(&file)).unwrap_err();
    assert!(matches!(error, Error::InvalidPath(_)), "{error:?}");
}

/// A regular file has device number 0:0, so a fake sysfs directory under
/// that name stands in for a disk.
#[test]
fn probe_reads_a_disk_from_sysfs_and_its_size_from_the_descriptor() {
    let (dir, device) = file_device(8192);
    let sysfs = dir.path().join("sysfs");
    attribute(&sysfs.join("0:0/queue/logical_block_size"), "4096");
    attribute(&sysfs.join("0:0/queue/physical_block_size"), "4096");
    attribute(&sysfs.join("0:0/queue/rotational"), "0");
    attribute(&sysfs.join("0:0/queue/write_zeroes_max_bytes"), "1048576");
    attribute(&sysfs.join("0:0/ro"), "0");
    let found = probe(device.fd(), &device_dir(device.fd(), &sysfs).unwrap()).unwrap();
    assert_eq!(
        found,
        DeviceFacts {
            sector_size: 4096,
            physical_sector_size: Some(4096),
            rotational: Some(false),
            capacity_bytes: 8192,
            read_only: false,
            write_zeroes_max_bytes: 1 << 20,
        }
    );
}

/// A partition's sysfs directory sits inside its disk's and has no `queue`.
#[test]
fn probe_reads_a_partition_queue_from_its_disk() {
    let (dir, device) = file_device(4096);
    let sysfs = dir.path().join("sysfs");
    let disk = dir.path().join("block/sdz");
    attribute(&disk.join("queue/logical_block_size"), "512");
    attribute(&disk.join("queue/physical_block_size"), "4096");
    attribute(&disk.join("queue/rotational"), "1");
    attribute(&disk.join("sdz1/ro"), "1");
    std::fs::create_dir_all(&sysfs).unwrap();
    std::os::unix::fs::symlink(disk.join("sdz1"), sysfs.join("0:0")).unwrap();
    let found = probe(device.fd(), &device_dir(device.fd(), &sysfs).unwrap()).unwrap();
    assert_eq!(
        found,
        DeviceFacts {
            sector_size: 512,
            physical_sector_size: Some(4096),
            rotational: Some(true),
            capacity_bytes: 4096,
            read_only: true,
            write_zeroes_max_bytes: 0,
        }
    );
}

/// A disk whose sysfs has no `physical_block_size` is still admitted; the
/// physical size is then unknown.
#[test]
fn probe_leaves_an_unreadable_physical_sector_size_unknown() {
    let (dir, device) = file_device(4096);
    let sysfs = dir.path().join("sysfs");
    attribute(&sysfs.join("0:0/queue/logical_block_size"), "512");
    attribute(&sysfs.join("0:0/queue/physical_block_size"), "many");
    attribute(&sysfs.join("0:0/queue/rotational"), "spinning");
    attribute(&sysfs.join("0:0/ro"), "0");
    let found = probe(device.fd(), &device_dir(device.fd(), &sysfs).unwrap()).unwrap();
    assert_eq!(found.physical_sector_size, None);
    assert_eq!(found.rotational, None);
    std::fs::remove_file(sysfs.join("0:0/queue/physical_block_size")).unwrap();
    std::fs::remove_file(sysfs.join("0:0/queue/rotational")).unwrap();
    let found = probe(device.fd(), &device_dir(device.fd(), &sysfs).unwrap()).unwrap();
    assert_eq!(found.physical_sector_size, None);
    assert_eq!(found.rotational, None);
}

#[test]
fn only_a_disk_sysfs_says_does_not_rotate_is_non_rotating() {
    let rotating = |rotational| DeviceFacts {
        rotational,
        ..facts(512, 1 << 20)
    };
    assert_eq!(
        probed_rotation_rate(&rotating(Some(false))),
        RotationRate::NON_ROTATING
    );
    assert_eq!(
        probed_rotation_rate(&rotating(Some(true))),
        RotationRate::NOT_REPORTED
    );
    assert_eq!(
        probed_rotation_rate(&rotating(None)),
        RotationRate::NOT_REPORTED
    );
}

fn facts_with_physical(sector_size: u32, physical: Option<u64>) -> DeviceFacts {
    DeviceFacts {
        physical_sector_size: physical,
        ..facts(sector_size, 1 << 20)
    }
}

#[test]
fn a_512e_disk_reports_its_physical_sector_size() {
    let config = HostBlockDeviceConfig::new("/dev/sdz");
    let facts = facts_with_physical(512, Some(4096));
    assert_eq!(
        physical_block_exponent(&config, &facts, block(512)).unwrap(),
        3
    );
}

#[test]
fn a_physical_sector_size_that_does_not_fit_the_logical_block_size_reports_exponent_0() {
    let config = HostBlockDeviceConfig::new("/dev/sdz");
    let facts = facts_with_physical(512, Some(4096));
    assert_eq!(
        physical_block_exponent(&config, &facts, block(8192)).unwrap(),
        0
    );
    assert_eq!(
        physical_block_exponent(&config, &facts, block(1536)).unwrap(),
        0
    );
    let unknown = facts_with_physical(512, None);
    assert_eq!(
        physical_block_exponent(&config, &unknown, block(512)).unwrap(),
        0
    );
}

#[test]
fn a_named_physical_block_size_overrides_the_disk() {
    let facts = facts_with_physical(512, Some(4096));
    let config = HostBlockDeviceConfig::new("/dev/sdz").with_physical_block_size(512);
    assert_eq!(
        physical_block_exponent(&config, &facts, block(512)).unwrap(),
        0
    );
    let config = HostBlockDeviceConfig::new("/dev/sdz").with_physical_block_size(3000);
    let error = physical_block_exponent(&config, &facts, block(512)).unwrap_err();
    assert!(matches!(error, Error::InvalidOption(_)), "{error:?}");
}

#[test]
fn accessors_reflect_the_opened_device() {
    let (_dir, device) = file_device(4096);
    assert_eq!(device.name().as_str(), "host0");
    assert_eq!(
        device.backend_kind(),
        BlockDeviceBackendKind::HostBlockDevice
    );
    assert_eq!(device.capacity_bytes(), 4096);
    assert_eq!(device.logical_block_size(), LogicalBlockSize::DEFAULT);
    assert_eq!(device.provisioning(), Provisioning::Thin);
    assert!(!device.direct());
    assert!(!device.needs_flush());
    assert_eq!(device.scratch_bytes(), None);
    assert_eq!(device.layer_fds().len(), 1);
}

/// A device over a regular file whose disk sysfs numbers `diskseq` at
/// `diskseq_path`, as `open` would have found it.
fn watched_device(diskseq_path: PathBuf, diskseq: u64) -> (tempfile::TempDir, HostBlockDevice) {
    let (dir, device) = file_device(4096);
    let mut device = Arc::into_inner(device).unwrap();
    device.presence = Some(Presence {
        diskseq_path,
        diskseq,
    });
    (dir, device)
}

#[test]
fn a_disk_that_keeps_its_sequence_number_is_not_lost() {
    let sysfs = tempfile::tempdir().unwrap();
    let diskseq = sysfs.path().join("8:16/diskseq");
    attribute(&diskseq, "7");
    let (_dir, device) = watched_device(diskseq, 7);
    assert!(!device.probe_lost());
    assert!(!device.is_lost());
}

#[test]
fn a_disk_whose_sysfs_entry_is_gone_is_lost() {
    let sysfs = tempfile::tempdir().unwrap();
    let (_dir, device) = watched_device(sysfs.path().join("8:16/diskseq"), 7);
    assert!(!device.is_lost(), "only a probe finds the loss");
    assert!(device.probe_lost());
    assert!(device.is_lost());
}

/// A disk plugged in again may take the same `major:minor`, and the kernel
/// gives it a new sequence number.
#[test]
fn a_disk_with_a_new_sequence_number_is_lost() {
    let sysfs = tempfile::tempdir().unwrap();
    let diskseq = sysfs.path().join("8:16/diskseq");
    attribute(&diskseq, "8");
    let (_dir, device) = watched_device(diskseq, 7);
    assert!(device.probe_lost());
}

#[test]
fn an_unreadable_sequence_number_says_nothing() {
    let sysfs = tempfile::tempdir().unwrap();
    let diskseq = sysfs.path().join("8:16/diskseq");
    std::fs::create_dir_all(&diskseq).unwrap();
    let (_dir, device) = watched_device(diskseq.clone(), 7);
    assert!(!device.probe_lost(), "a directory cannot be read");
    std::fs::remove_dir(&diskseq).unwrap();
    attribute(&diskseq, "seven");
    assert!(!device.probe_lost(), "a number that does not parse");
}

#[test]
fn a_lost_device_stays_lost_when_the_disk_returns() {
    let sysfs = tempfile::tempdir().unwrap();
    let diskseq = sysfs.path().join("8:16/diskseq");
    let (_dir, device) = watched_device(diskseq.clone(), 7);
    assert!(device.probe_lost());
    attribute(&diskseq, "7");
    assert!(device.probe_lost());
    assert!(device.is_lost());
}

#[test]
fn a_device_without_a_sequence_number_is_never_lost() {
    let (dir, device) = file_device(4096);
    std::fs::remove_dir_all(dir.path()).unwrap();
    assert!(!device.probe_lost());
}

/// A regular file answers no `BLKGETDISKSEQ`, so it gets no presence check.
#[test]
fn presence_needs_the_descriptor_to_name_a_disk() {
    let (dir, device) = file_device(4096);
    let sysfs = dir.path().join("sysfs");
    attribute(&sysfs.join("0:0/queue/logical_block_size"), "512");
    attribute(&sysfs.join("0:0/diskseq"), "0");
    assert_eq!(presence(device.fd(), &sysfs.join("0:0")), None);
}

/// A partition's `diskseq` is its disk's, one directory up.
#[test]
fn a_partition_reads_the_sequence_number_of_its_disk() {
    let dir = tempfile::tempdir().unwrap();
    let disk = dir.path().join("block/sdz");
    attribute(&disk.join("queue/logical_block_size"), "512");
    std::fs::create_dir_all(disk.join("sdz1")).unwrap();
    assert_eq!(disk_dir(&disk), disk);
    assert_eq!(disk_dir(&disk.join("sdz1")), disk.join("sdz1/.."));
}

#[test]
fn write_unmap_flush_and_read_round_trip() {
    let (_dir, device) = file_device(4096);
    let io = duplicate_layer_fds(device.as_ref()).unwrap();
    with_ring(async move |ring| {
        let region = ring
            .register_region(RegionSpec::new(512, 4, 512).unwrap())
            .expect("region");
        let mut buf = ring.checkout(region).expect("checkout");
        buf.as_mut_slice().fill(0xa5);
        let written = device.begin_write(&ring, &io, 512, buf, 512, None).unwrap();
        ring.give_back_all(run_transfer(&ring, written).await.expect("write"));

        let buf = ring.checkout(region).expect("checkout");
        let read = device.begin_read(&ring, &io, 512, buf, 512, None).unwrap();
        let buffers = run_transfer(&ring, read).await.expect("read");
        assert!(
            buffers[0].as_slice()[..512]
                .iter()
                .all(|byte| *byte == 0xa5)
        );
        ring.give_back_all(buffers);

        let unmap = device.begin_unmap(&ring, &io, 512, 512, None).unwrap();
        assert!(run_transfer(&ring, unmap).await.expect("unmap").is_empty());
        let flush = device.begin_flush(&ring, &io, None).unwrap();
        assert!(run_transfer(&ring, flush).await.expect("flush").is_empty());

        let buf = ring.checkout(region).expect("checkout");
        let read = device.begin_read(&ring, &io, 512, buf, 512, None).unwrap();
        let buffers = run_transfer(&ring, read).await.expect("read");
        assert!(buffers[0].as_slice()[..512].iter().all(|byte| *byte == 0));
        ring.give_back_all(buffers);
    });
}

#[test]
fn flush_and_unmap_submit_once() {
    let (_dir, device) = file_device(4096);
    let io = duplicate_layer_fds(device.as_ref()).unwrap();
    with_ring(async move |ring| {
        let mut flush = device.begin_flush(&ring, &io, None).unwrap();
        let TransferStep::Pending(op) = flush.poll(&ring, None).unwrap() else {
            panic!("a flush submits on its first poll");
        };
        assert!(matches!(flush.poll(&ring, None), Err(Error::InvalidIo(_))));
        let limit = Duration::from_secs(5);
        let done = await_within(&ring, limit, "fsync", op).await;
        done.value.expect("fsync");
        let mut unmap = device.begin_unmap(&ring, &io, 0, 512, None).unwrap();
        let TransferStep::Pending(op) = unmap.poll(&ring, None).unwrap() else {
            panic!("an unmap submits on its first poll");
        };
        assert!(matches!(unmap.poll(&ring, None), Err(Error::InvalidIo(_))));
        let done = await_within(&ring, limit, "fallocate", op).await;
        done.value.expect("fallocate");
    });
}

/// On a real device, buffered and direct: the exclusive claim refuses a
/// second open, and an unmapped range reads zeros, punched or kept.
#[test]
fn a_real_device_is_claimed_once_and_unmaps_to_zeros() {
    let Some((path, _turn)) = test_device() else {
        return;
    };
    // The zero-range comes last: a loop device whose file takes none stops
    // writing zeroes after it, and can no longer be thin.
    for (direct, punch_holes) in [(false, true), (true, true), (true, false)] {
        let config = HostBlockDeviceConfig::new(&path)
            .with_provisioning(Provisioning::Thin)
            .with_punch_holes(punch_holes)
            .with_direct(direct);
        let device = HostBlockDevice::open(BlockDeviceName::new("host0").unwrap(), config.clone())
            .expect("open the test device");
        assert_eq!(device.direct(), direct);
        assert_eq!(device.punch_holes(), Some(punch_holes));
        assert!(device.presence.is_some(), "the kernel numbers every disk");
        assert!(!device.probe_lost());
        let second = HostBlockDevice::open(BlockDeviceName::new("host1").unwrap(), config);
        assert!(matches!(second, Err(Error::Busy(_))), "{second:?}");
        let device = Arc::new(device);
        let io = duplicate_layer_fds(device.as_ref()).unwrap();
        let lbs = usize::from(device.logical_block_size());
        with_ring(async move |ring| {
            let region = ring
                .register_region(RegionSpec::new(lbs, 2, lbs).unwrap())
                .expect("region");
            let mut buf = ring.checkout(region).expect("checkout");
            buf.as_mut_slice().fill(0x5a);
            let written = device.begin_write(&ring, &io, 0, buf, lbs, None).unwrap();
            ring.give_back_all(run_transfer(&ring, written).await.expect("write"));
            let buf = ring.checkout(region).expect("checkout");
            let read = device.begin_read(&ring, &io, 0, buf, lbs, None).unwrap();
            let buffers = run_transfer(&ring, read).await.expect("read");
            assert!(
                buffers[0].as_slice()[..lbs]
                    .iter()
                    .all(|byte| *byte == 0x5a)
            );
            ring.give_back_all(buffers);
            let unmap = device.begin_unmap(&ring, &io, 0, lbs as u64, None).unwrap();
            run_transfer(&ring, unmap)
                .await
                .expect("fallocate under O_EXCL");
            let buf = ring.checkout(region).expect("checkout");
            let read = device.begin_read(&ring, &io, 0, buf, lbs, None).unwrap();
            let buffers = run_transfer(&ring, read).await.expect("read");
            assert!(buffers[0].as_slice()[..lbs].iter().all(|byte| *byte == 0));
            ring.give_back_all(buffers);
        });
    }
}

/// A read-only open of a real device takes the same exclusive claim and no
/// write access.
#[test]
fn a_real_device_opened_read_only_is_claimed_without_write_access() {
    let Some((path, _turn)) = test_device() else {
        return;
    };
    let config = HostBlockDeviceConfig::new(&path).with_read_only(true);
    let device = HostBlockDevice::open(BlockDeviceName::new("host0").unwrap(), config.clone())
        .expect("open the test device");
    assert!(device.read_only());
    // SAFETY: the descriptor is open for the whole call; F_GETFL reads no memory.
    let flags = unsafe { libc::fcntl(device.fd().as_raw_fd(), libc::F_GETFL) };
    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
    let second = HostBlockDevice::open(BlockDeviceName::new("host1").unwrap(), config);
    assert!(matches!(second, Err(Error::Busy(_))), "{second:?}");
}

#[test]
fn a_rescan_reads_the_size_through_the_descriptor() {
    let (dir, device) = file_device(4096);
    let file = OpenOptions::new()
        .write(true)
        .open(dir.path().join("disk.img"))
        .unwrap();
    file.set_len(8192).unwrap();
    assert_eq!(
        device.capacity_bytes(),
        4096,
        "nothing changes until a rescan"
    );
    assert_eq!(device.rescan_capacity().unwrap(), 8192);
    assert_eq!(device.capacity_bytes(), 8192);
    for size in [8000, 0] {
        file.set_len(size).unwrap();
        let refused = device.rescan_capacity();
        assert!(
            matches!(refused, Err(Error::InvalidIo(_))),
            "{size}: {refused:?}"
        );
        assert_eq!(device.capacity_bytes(), 8192, "{size}");
    }
}

/// Resize the loop device at `path` to its backing file, as `losetup -c`
/// does, which needs only the device open for writing.
fn set_loop_capacity(path: &Path) {
    let node = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open the loop device");
    // SAFETY: the descriptor is open for the whole call; LOOP_SET_CAPACITY
    // reads no memory.
    let done = unsafe { libc::ioctl(node.as_raw_fd(), 0x4C07, 0) };
    assert_eq!(done, 0, "LOOP_SET_CAPACITY: {}", io::Error::last_os_error());
}

/// On a loop device, a rescan follows its backing file as it grows by 1 MiB
/// and shrinks back (ADR-0131). The device keeps its claim throughout.
#[test]
fn a_rescan_follows_a_resized_loop_device() {
    let Some((path, _turn)) = test_device() else {
        return;
    };
    let rdev = std::fs::metadata(&path).expect("stat").rdev();
    let entry = format!(
        "/sys/dev/block/{}:{}/loop/backing_file",
        libc::major(rdev),
        libc::minor(rdev)
    );
    let backing = match std::fs::read_to_string(&entry) {
        Ok(text) => PathBuf::from(text.trim_end()),
        Err(error) => {
            eprintln!(
                "{} is not a loop device ({error}); nothing to resize",
                path.display()
            );
            return;
        }
    };
    let config = HostBlockDeviceConfig::new(&path);
    let device = HostBlockDevice::open(BlockDeviceName::new("host0").unwrap(), config)
        .expect("open the test device");
    let before = device.capacity_bytes();
    let file = OpenOptions::new()
        .write(true)
        .open(&backing)
        .expect("open the backing file");
    file.set_len(before + (1 << 20))
        .expect("grow the backing file");
    set_loop_capacity(&path);
    let grown = device.rescan_capacity();
    file.set_len(before).expect("shrink the backing file");
    set_loop_capacity(&path);
    let shrunk = device.rescan_capacity();
    assert_eq!(grown.expect("grown"), before + (1 << 20));
    assert_eq!(shrunk.expect("shrunk"), before);
    assert_eq!(device.capacity_bytes(), before);
}
