use super::*;
use std::io::Write;
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::identity::BlockDeviceName;
use crate::qcow2::{Qcow2BlockDevice, Qcow2BlockDeviceConfig};
use crate::raw_file::{RawFileBlockDevice, RawFileBlockDeviceConfig};
use crate::transfer::{MediumTransfer, TransferStep};
use crate::{Error, LogicalBlockSize};
use uring::IORing;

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

fn with_ring(regions: u32, body: impl AsyncFnOnce(IORing)) {
    let ring = IORing::new(32, regions).expect("loop");
    ring.block_on(body(ring.clone()));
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

/// The file descriptor `fd` names in this process, if it is open.
fn fd_target(fd: RawFd) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()
}

#[test]
fn register_rejects_zero_depth_or_count() {
    let (_dir, device) = open_temp_device(4096, 512);
    with_ring(1, async move |ring| {
        assert!(matches!(
            BufferedIO::register(device.clone(), &ring, 0, 1),
            Err(Error::InvalidIo(_))
        ));
        assert!(matches!(
            BufferedIO::register(device.clone(), &ring, 1, 0),
            Err(Error::InvalidIo(_))
        ));
    });
}

#[test]
fn read_write_round_trip() {
    let (_dir, device) = open_temp_device(4096, 512);
    with_ring(1, async move |ring| {
        let bio = BufferedIO::register(device.clone(), &ring, 2, 2).unwrap();
        let mut buf = bio.checkout(&ring).unwrap();
        buf.as_mut_slice()[..512].fill(0xab);
        let active = bio.schedule_write(&ring, 1, 512, buf).unwrap();
        let buffers = run_transfer(&ring, active).await.unwrap();
        ring.give_back_all(buffers);
        let buf = bio.checkout(&ring).unwrap();
        let active = bio.schedule_read(&ring, 1, 512, buf).unwrap();
        let buffers = run_transfer(&ring, active).await.unwrap();
        assert_eq!(&buffers[0].as_slice()[..512], &[0xab; 512]);
        ring.give_back_all(buffers);
        bio.unregister(&ring).unwrap();
    });
}

/// An IoBuf still out keeps the medium region's memory, an Orphaned medium
/// region, after the binding goes, and a new binding gets a region of its own.
#[test]
fn an_iobuf_outlives_unregister() {
    let (_dir, device) = open_temp_device(4096, 512);
    with_ring(1, async move |ring| {
        let bio = BufferedIO::register(device.clone(), &ring, 2, 2).unwrap();
        let mut buf = bio.checkout(&ring).unwrap();
        buf.as_mut_slice()[..512].fill(0xab);
        let active = bio.schedule_write(&ring, 0, 512, buf).unwrap();
        let mut buffers = run_transfer(&ring, active).await.unwrap();
        let held = IoBuf::from_buffer(buffers.remove(0));
        ring.give_back_all(buffers);
        bio.unregister(&ring)
            .expect("an IoBuf out does not hold the unbind");
        let again = BufferedIO::register(device.clone(), &ring, 2, 2).unwrap();
        let other = again.checkout(&ring).unwrap();
        assert_eq!(&held.as_slice()[..512], &[0xab; 512]);
        held.release(&ring);
        other.release(&ring);
        again.unregister(&ring).unwrap();
    });
}

/// Two bindings on one ring have a region each, and an IoBuf of one is not
/// for a transfer of the other.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "the IoBuf is of another binding")]
fn an_iobuf_of_another_binding_is_caught() {
    let (_dir, device) = open_temp_device(4096, 512);
    with_ring(2, async move |ring| {
        let bio = BufferedIO::register(device.clone(), &ring, 2, 2).unwrap();
        let other = BufferedIO::register(device.clone(), &ring, 2, 2).unwrap();
        let buf = other.checkout(&ring).unwrap();
        let _ = bio.schedule_read(&ring, 0, 512, buf);
    });
}

const INVALID: &str = "invalid";
const TOO_LONG: &str = "too long";
const OUT_OF_RANGE: &str = "out of range";

/// Which of the range refusals `error` is.
fn refusal(error: &Error) -> &'static str {
    match error {
        Error::InvalidIo(_) => INVALID,
        Error::TooLong { .. } => TOO_LONG,
        Error::OutOfRange(_) => OUT_OF_RANGE,
        _ => "another error",
    }
}

/// `BufferedIO` is the only check of a range. A refused range returns the
/// guest buffer and takes no scratch buffer, on either backend.
#[test]
fn every_refused_range_returns_its_buffers() {
    let (_raw_dir, raw) = open_temp_device(4096, 512);
    let qcow2_dir = tempfile::tempdir().unwrap();
    let image = qcow2_dir.path().join("disk.qcow2");
    riscsi_qcow2::write_image(&image, &riscsi_qcow2::ImageSpec::empty(4096)).unwrap();
    let name = BlockDeviceName::new("qcow0").unwrap();
    let qcow2 =
        Arc::new(Qcow2BlockDevice::open(name, Qcow2BlockDeviceConfig::new(&image)).unwrap());
    let devices: [(&str, Arc<dyn BlockDevice>); 2] = [("raw", raw), ("qcow2", qcow2)];
    let edge = u64::MAX / 512;
    let transfers = [
        ("empty read", false, 0, 0, INVALID),
        ("empty write", true, 0, 0, INVALID),
        ("misaligned write", true, 0, 100, INVALID),
        ("read longer than its buffer", false, 0, 1024, TOO_LONG),
        (
            "read whose offset overflows",
            false,
            u64::MAX,
            512,
            OUT_OF_RANGE,
        ),
        ("write whose end overflows", true, edge, 512, OUT_OF_RANGE),
        ("write past the end", true, 8, 512, OUT_OF_RANGE),
    ];
    let unmaps = [
        ("empty unmap", 0, 0, INVALID),
        ("unmap whose offset overflows", u64::MAX, 1, OUT_OF_RANGE),
        ("unmap whose length overflows", 0, u64::MAX, OUT_OF_RANGE),
        ("unmap whose end overflows", edge, 1, OUT_OF_RANGE),
        ("unmap past the end", 8, 1, OUT_OF_RANGE),
    ];
    with_ring(3, async move |ring| {
        for (backend, device) in devices {
            let bio = BufferedIO::register(device, &ring, 1, 1).unwrap();
            for (case, write, lba, len, expected) in transfers {
                let buf = bio.checkout(&ring).unwrap();
                let refused = if write {
                    bio.schedule_write(&ring, lba, len, buf)
                } else {
                    bio.schedule_read(&ring, lba, len, buf)
                }
                .expect_err(case);
                assert_eq!(refusal(&refused), expected, "{backend} {case}: {refused:?}");
            }
            for (case, lba, blocks, expected) in unmaps {
                let refused = bio.schedule_unmap(&ring, lba, blocks).expect_err(case);
                assert_eq!(refusal(&refused), expected, "{backend} {case}: {refused:?}");
            }
            // One slot per region: the last block still reads, so every
            // refusal gave its buffers back.
            let buf = bio.checkout(&ring).unwrap();
            let read = bio.schedule_read(&ring, 7, 512, buf).expect(backend);
            ring.give_back_all(run_transfer(&ring, read).await.expect(backend));
            bio.unregister(&ring).expect(backend);
        }
    });
}

#[test]
fn an_iobuf_names_the_region_of_its_binding() {
    let (_dir, device) = open_temp_device(4096, 512);
    with_ring(2, async move |ring| {
        let first = BufferedIO::register(device.clone(), &ring, 1, 1).unwrap();
        let second = BufferedIO::register(device.clone(), &ring, 1, 1).unwrap();
        let held = first.checkout(&ring).unwrap();
        assert_eq!(held.region(), first.region());
        assert_ne!(held.region(), second.region());
        held.release(&ring);
        first.unregister(&ring).unwrap();
        second.unregister(&ring).unwrap();
    });
}

#[test]
fn checkout_exhausts_region() {
    let (_dir, device) = open_temp_device(4096, 512);
    with_ring(1, async move |ring| {
        let bio = BufferedIO::register(device.clone(), &ring, 1, 1).unwrap();
        let held = bio.checkout(&ring).unwrap();
        assert!(matches!(bio.checkout(&ring), Err(Error::PoolExhausted)));
        held.release(&ring);
        bio.checkout(&ring).unwrap().release(&ring);
        bio.unregister(&ring).unwrap();
    });
}

#[test]
fn flush_and_unmap() {
    let (_dir, device) = open_temp_device(4096, 512);
    with_ring(1, async move |ring| {
        let bio = BufferedIO::register(device.clone(), &ring, 2, 1).unwrap();
        let active = bio.schedule_unmap(&ring, 0, 1).unwrap();
        let buffers = run_transfer(&ring, active).await.unwrap();
        ring.give_back_all(buffers);
        let buf = bio.checkout(&ring).unwrap();
        let active = bio.schedule_read(&ring, 0, 512, buf).unwrap();
        let buffers = run_transfer(&ring, active).await.unwrap();
        assert!(buffers[0].as_slice()[..512].iter().all(|byte| *byte == 0));
        ring.give_back_all(buffers);
        let active = bio.schedule_flush(&ring).unwrap();
        let buffers = run_transfer(&ring, active).await.unwrap();
        ring.give_back_all(buffers);
        bio.unregister(&ring).unwrap();
    });
}

#[test]
fn unregister_closes_each_layer_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    std::fs::write(&base, vec![0_u8; 4096]).unwrap();
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(4096);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    riscsi_qcow2::write_image(&overlay, &spec).unwrap();
    let name = BlockDeviceName::new("qcow0").unwrap();
    let device = Qcow2BlockDevice::open(name, Qcow2BlockDeviceConfig::new(&overlay)).unwrap();
    let device = Arc::new(device);
    with_ring(2, async move |ring| {
        let bio = BufferedIO::register(device.clone(), &ring, 1, 1).unwrap();
        let layers: Vec<(RawFd, PathBuf)> = bio
            .fds
            .iter()
            .map(|fd| (fd.as_raw_fd(), fd_target(fd.as_raw_fd()).expect("open")))
            .collect();
        assert_eq!(layers.len(), 2, "the Overlay and its Backing file");
        bio.unregister(&ring).unwrap();
        for (fd, path) in layers {
            assert_ne!(fd_target(fd), Some(path), "descriptor {fd} is still open");
        }
    });
}

#[test]
fn a_transfer_that_outlives_unregister_closes_the_descriptor() {
    let (dir, device) = open_temp_device(4096, 512);
    let path = std::fs::canonicalize(dir.path().join("disk.raw")).unwrap();
    with_ring(1, async move |ring| {
        let bio = BufferedIO::register(device.clone(), &ring, 1, 1).unwrap();
        let fd = bio.fds[0].as_raw_fd();
        let mut active = bio.schedule_flush(&ring).unwrap();
        let mut last = None;
        while let TransferStep::Pending(op) = active.poll(&ring, last.take()).unwrap() {
            last = Some(await_within(&ring, Duration::from_secs(5), "flush", op).await);
        }
        bio.unregister(&ring).unwrap();
        assert_eq!(
            fd_target(fd),
            Some(path.clone()),
            "the transfer still shares it"
        );
        drop(active);
        assert_ne!(fd_target(fd), Some(path), "dropping the transfer closes it");
    });
}

const EVERY_STATE: crate::LbaStatusAsk = crate::LbaStatusAsk {
    mapped: true,
    deallocated: true,
    unknown: true,
    extents: 16,
};

/// GET LBA STATUS takes an LBA below the capacity and returns its buffers
/// when refused, on both backends.
#[test]
fn lba_status_is_scheduled_below_the_capacity() {
    let (_raw_dir, raw) = open_temp_device(4096, 512);
    let qcow2_dir = tempfile::tempdir().unwrap();
    let image = qcow2_dir.path().join("disk.qcow2");
    riscsi_qcow2::write_image(&image, &riscsi_qcow2::ImageSpec::empty(4096)).unwrap();
    let name = BlockDeviceName::new("qcow0").unwrap();
    let qcow2 =
        Arc::new(Qcow2BlockDevice::open(name, Qcow2BlockDeviceConfig::new(&image)).unwrap());
    let devices: [(&str, Arc<dyn BlockDevice>); 2] = [("raw", raw), ("qcow2", qcow2)];
    with_ring(3, async move |ring| {
        for (backend, device) in devices {
            let bio = BufferedIO::register(device, &ring, 1, 1).unwrap();
            for lba in [8, u64::MAX] {
                let buf = bio.checkout(&ring).unwrap();
                let refused = bio
                    .schedule_lba_status(&ring, lba, EVERY_STATE, buf)
                    .expect_err(backend);
                assert_eq!(refusal(&refused), OUT_OF_RANGE, "{backend} LBA {lba}");
            }
            let buf = bio.checkout(&ring).unwrap();
            let scan = bio
                .schedule_lba_status(&ring, 7, EVERY_STATE, buf)
                .expect(backend);
            let buffers = run_transfer(&ring, scan).await.expect(backend);
            let found = crate::read_lba_status(buffers[0].as_slice()).expect(backend);
            assert_eq!(found.end_lba, 8, "{backend}");
            assert_eq!(found.extents.len(), 1, "{backend}");
            assert_eq!(found.extents[0].lba, 7, "{backend}");
            ring.give_back_all(buffers);
            bio.unregister(&ring).expect(backend);
        }
    });
}

/// A binding serves the capacity it is given, not the device's: every range
/// and the end of a GET LBA STATUS scan follow it (ADR-0131).
#[test]
fn a_new_capacity_moves_every_range_check() {
    let (dir, raw) = open_temp_device(4096, 512);
    std::fs::OpenOptions::new()
        .write(true)
        .open(dir.path().join("disk.raw"))
        .unwrap()
        .set_len(8192)
        .unwrap();
    with_ring(1, async move |ring| {
        let mut bio = BufferedIO::register(raw, &ring, 1, 1).unwrap();
        assert_eq!(bio.capacity_bytes(), 4096);
        let buf = bio.checkout(&ring).unwrap();
        let refused = bio
            .schedule_read(&ring, 15, 512, buf)
            .expect_err("past 4096");
        assert_eq!(refusal(&refused), OUT_OF_RANGE);

        bio.set_capacity_bytes(8192);
        assert_eq!(bio.capacity_bytes(), 8192);
        let buf = bio.checkout(&ring).unwrap();
        let read = bio.schedule_read(&ring, 15, 512, buf).expect("grown");
        ring.give_back_all(run_transfer(&ring, read).await.expect("grown"));
        let buf = bio.checkout(&ring).unwrap();
        let scan = bio
            .schedule_lba_status(&ring, 7, EVERY_STATE, buf)
            .expect("scan");
        let buffers = run_transfer(&ring, scan).await.expect("scan");
        let found = crate::read_lba_status(buffers[0].as_slice()).expect("read");
        assert_eq!(found.end_lba, 16);
        ring.give_back_all(buffers);

        bio.set_capacity_bytes(2048);
        let buf = bio.checkout(&ring).unwrap();
        let refused = bio.schedule_write(&ring, 4, 512, buf).expect_err("shrunk");
        assert_eq!(refusal(&refused), OUT_OF_RANGE);
        bio.unregister(&ring).expect("unregister");
    });
}

const IOBUF_BYTES: usize = 256 * 1024;

/// A zero-copy send that holds an IoBuf of `bio`. It is never submitted, and
/// dropping it gives the IoBuf back.
fn hold_in_a_send(ring: &IORing, bio: &BufferedIO) -> uring::OpFut<uring::Transferred> {
    let buffer = bio.checkout(ring).expect("checkout").into_buffer();
    ring.send_zero_copy(
        -1,
        uring::Transfer::whole(buffer),
        uring::CopyReport::default(),
    )
}

fn large_io(ring: &IORing, slots: usize) -> (tempfile::TempDir, BufferedIO) {
    let (dir, device) = open_temp_device(4096, 512);
    let bio = BufferedIO::register(device, ring, slots, IOBUF_BYTES / 512).expect("register");
    (dir, bio)
}

/// However many IoBufs zero-copy sends hold, as many as `register` was asked
/// for are left for commands.
#[test]
fn zero_copy_sends_hold_spare_iobufs_only() {
    with_ring(4, async move |ring| {
        let (_dir, mut bio) = large_io(&ring, 33);
        if bio.zero_copy(&ring) == ZeroCopy::Refused {
            eprintln!("skipped: no huge pages");
            return bio.unregister(&ring).expect("unregister");
        }
        let mut sends = Vec::new();
        for spares in [7, 15, 23, 31] {
            while bio.zero_copy(&ring) == ZeroCopy::Allowed {
                sends.push(hold_in_a_send(&ring, &bio));
            }
            assert_eq!(sends.len(), spares);
            if spares < 31 {
                assert_eq!(bio.zero_copy(&ring), ZeroCopy::NoSpare);
                bio.add_spares(&ring);
            }
        }
        assert_eq!(bio.zero_copy(&ring), ZeroCopy::Refused, "one per task");
        assert_eq!(bio.spare_regions(), 3);
        let held: Vec<_> = std::iter::from_fn(|| bio.checkout(&ring).ok()).collect();
        assert_eq!(held.len(), 33);
        assert!(held.iter().all(|buffer| bio.has_region(buffer.region())));
        held.into_iter().for_each(|buffer| buffer.release(&ring));
        sends.pop();
        assert_eq!(bio.zero_copy(&ring), ZeroCopy::Allowed);
        // The sends keep their IoBufs past the binding, and no longer.
        bio.unregister(&ring).expect("unregister");
        assert_eq!(ring.retired_regions(), 1, "the medium region held them");
        drop(sends);
        assert_eq!(ring.retired_regions(), 0);
    });
}

#[test]
fn a_refused_spare_region_is_not_asked_for_again() {
    with_ring(1, async move |ring| {
        let (_dir, mut bio) = large_io(&ring, 33);
        let mut sends = Vec::new();
        while bio.zero_copy(&ring) == ZeroCopy::Allowed {
            sends.push(hold_in_a_send(&ring, &bio));
        }
        bio.add_spares(&ring);
        assert_eq!(bio.zero_copy(&ring), ZeroCopy::Refused);
        assert_eq!(bio.spare_regions(), 0);
        drop(sends);
        bio.unregister(&ring).expect("unregister");
    });
}

/// Too few or too small IoBufs to ask for a huge page.
#[test]
fn a_small_medium_region_allows_no_zero_copy_send() {
    with_ring(1, async move |ring| {
        let (_dir, bio) = large_io(&ring, 7);
        assert_eq!(bio.zero_copy(&ring), ZeroCopy::Refused);
        assert_eq!(ring.free_buffers(bio.region()).expect("region"), 7);
        bio.unregister(&ring).expect("unregister");
    });
}
