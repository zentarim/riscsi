use super::*;

#[test]
fn default_logical_block_size_is_512() {
    assert_eq!(LogicalBlockSize::DEFAULT.get(), 512);
}

#[test]
fn logical_block_size_refuses_zero() {
    assert!(matches!(LogicalBlockSize::new(0), Err(Error::InvalidIo(_))));
    assert_eq!(LogicalBlockSize::new(4096).unwrap().get(), 4096);
    assert_eq!(u64::from(LogicalBlockSize::DEFAULT), 512);
    assert_eq!(usize::from(LogicalBlockSize::DEFAULT), 512);
}

#[test]
fn a_named_physical_block_size_is_the_logical_size_times_a_power_of_two() {
    let logical = LogicalBlockSize::DEFAULT;
    assert_eq!(named_physical_block_exponent(logical, 512).unwrap(), 0);
    assert_eq!(named_physical_block_exponent(logical, 4096).unwrap(), 3);
    assert_eq!(
        named_physical_block_exponent(logical, 512 << 15).unwrap(),
        15
    );
    let thousand = LogicalBlockSize::new(1000).unwrap();
    assert_eq!(named_physical_block_exponent(thousand, 8000).unwrap(), 3);
}

#[test]
fn a_named_physical_block_size_is_refused_otherwise() {
    let logical = LogicalBlockSize::new(4096).unwrap();
    for physical in [0, 512, 4096 * 3, 6144, 4096 << 16] {
        let error = named_physical_block_exponent(logical, physical).unwrap_err();
        let Error::InvalidOption(message) = error else {
            panic!("expected InvalidOption, got {error:?}");
        };
        assert!(
            message.contains(&format!("physical_block_size {physical} ")),
            "{message}"
        );
    }
}

#[test]
fn a_probed_physical_block_size_that_does_not_fit_reports_exponent_0() {
    let logical = LogicalBlockSize::DEFAULT;
    assert_eq!(probed_physical_block_exponent(logical, 4096), 3);
    let large = LogicalBlockSize::new(4096).unwrap();
    assert_eq!(probed_physical_block_exponent(large, 512), 0);
    let odd = LogicalBlockSize::new(1536).unwrap();
    assert_eq!(probed_physical_block_exponent(odd, 4096), 0);
    assert_eq!(probed_physical_block_exponent(logical, 512 << 16), 0);
    assert_eq!(probed_physical_block_exponent(logical, 0), 0);
}

#[test]
fn a_device_reports_exponent_0_unless_its_backend_knows_better() {
    assert_eq!(NoMap.physical_block_exponent(), 0);
}

#[test]
fn rotation_rate_takes_the_codes_sbc_4_defines() {
    for code in [0, 1, 0x0401, 7200, 0xFFFE] {
        assert_eq!(RotationRate::new(code).unwrap().get(), code);
    }
    assert_eq!(RotationRate::NOT_REPORTED.get(), 0);
    assert_eq!(RotationRate::NON_ROTATING.get(), 1);
    assert_eq!(RotationRate::default(), RotationRate::NOT_REPORTED);
    assert_eq!(NoMap.rotation_rate(), RotationRate::NOT_REPORTED);
}

#[test]
fn rotation_rate_refuses_a_reserved_code() {
    for code in [2, 0x0400, 0xFFFF] {
        let error = RotationRate::new(code).unwrap_err();
        let Error::InvalidOption(message) = error else {
            panic!("expected InvalidOption, got {error:?}");
        };
        assert!(
            message.contains(&format!("rotation_rate {code} ")),
            "{message}"
        );
    }
}

#[test]
fn backend_kind_equality() {
    assert_eq!(
        BlockDeviceBackendKind::RawFile,
        BlockDeviceBackendKind::RawFile
    );
    assert_ne!(
        BlockDeviceBackendKind::RawFile,
        BlockDeviceBackendKind::Qcow2
    );
}

#[test]
fn provisioning_defaults_to_thin() {
    assert_eq!(Provisioning::default(), Provisioning::Thin);
}

#[test]
fn provisioning_parses_what_it_prints() {
    for value in [Provisioning::Thin, Provisioning::Full] {
        assert_eq!(Provisioning::parse(value.as_str()), Some(value));
    }
    assert_eq!(Provisioning::parse("thick"), None);
}

/// A device with no map of its own, as a Host Block Device is: the default
/// scan reports every LBA unknown.
struct NoMap;

impl BlockDevice for NoMap {
    fn name(&self) -> &BlockDeviceName {
        unreachable!("not named in this test")
    }
    fn logical_block_size(&self) -> LogicalBlockSize {
        LogicalBlockSize::DEFAULT
    }
    fn capacity_bytes(&self) -> u64 {
        8 * 512
    }
    fn path(&self) -> &Path {
        Path::new("/dev/null")
    }
    fn layer_fds(&self) -> &[OwnedFd] {
        &[]
    }
    fn backend_kind(&self) -> BlockDeviceBackendKind {
        BlockDeviceBackendKind::HostBlockDevice
    }
    fn provisioning(&self) -> Provisioning {
        Provisioning::Thin
    }
    fn begin_read(
        &self,
        _: &IORing,
        _: &Rc<[OwnedFd]>,
        _: u64,
        _: Buffer,
        _: usize,
        _: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        unreachable!("no read in this test")
    }
    fn begin_write(
        &self,
        _: &IORing,
        _: &Rc<[OwnedFd]>,
        _: u64,
        _: Buffer,
        _: usize,
        _: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        unreachable!("no write in this test")
    }
    fn begin_flush(
        &self,
        _: &IORing,
        _: &Rc<[OwnedFd]>,
        _: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        unreachable!("no flush in this test")
    }
    fn begin_unmap(
        &self,
        _: &IORing,
        _: &Rc<[OwnedFd]>,
        _: u64,
        _: u64,
        _: Option<Buffer>,
    ) -> Result<Box<dyn MediumTransfer>, Error> {
        unreachable!("no unmap in this test")
    }
}

#[test]
fn the_default_lba_status_is_unknown_to_the_capacity() {
    use crate::lba_status::{LbaExtent, read_lba_status};
    use crate::transfer::TransferStep;
    let ring = IORing::new(8, 1).expect("loop");
    let spec = uring::RegionSpec::new(512, 1, 512).expect("spec");
    let region = ring.register_region(spec).expect("region");
    let buf = ring.checkout(region).expect("checkout");
    let ask = LbaStatusAsk {
        mapped: true,
        deallocated: true,
        unknown: true,
        extents: 4,
    };
    let fds: Rc<[OwnedFd]> = Rc::from(Vec::new());
    let mut scan = NoMap
        .begin_lba_status(&ring, &fds, 3 * 512, 6 * 512, ask, buf, None)
        .expect("scan");
    assert!(matches!(scan.poll(&ring, None), Ok(TransferStep::Finished)));
    let buffers: Vec<_> = scan.take_all().into_iter().collect();
    let found = read_lba_status(buffers[0].as_slice()).expect("read");
    // The scan ends at the capacity it is given, not the device's.
    assert_eq!(found.end_lba, 6);
    assert_eq!(
        found.extents,
        vec![LbaExtent {
            lba: 3,
            blocks: 3,
            state: LbaState::Unknown,
        }]
    );
    ring.give_back_all(buffers);
}

#[test]
fn the_default_reports_no_unmap_granularity() {
    assert_eq!(NoMap.unmap_granularity_blocks(), 1);
    assert_eq!(NoMap.reported_unmap_granularity_blocks(), 0);
}

#[test]
fn a_rescanned_capacity_is_a_whole_number_of_blocks() {
    let name = BlockDeviceName::new("disk0").unwrap();
    let block_size = LogicalBlockSize::new(4096).unwrap();
    assert_eq!(rescanned_capacity(&name, 8192, block_size).unwrap(), 8192);
    for bytes in [0, 4095, 8193] {
        let refused = rescanned_capacity(&name, bytes, block_size);
        assert!(
            matches!(&refused, Err(Error::InvalidIo(message)) if message.contains("disk0")),
            "{bytes}: {refused:?}"
        );
    }
}
