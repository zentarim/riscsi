use super::*;

fn extent(lba: u64, blocks: u64, state: LbaProvisioning) -> LbaStatusExtent {
    LbaStatusExtent { lba, blocks, state }
}

fn found(extents: &[LbaStatusExtent], end_lba: u64, capacity_blocks: u64) -> LbaStatusFound<'_> {
    LbaStatusFound {
        extents,
        end_lba,
        capacity_blocks,
    }
}

/// The descriptors of `data` as LBA, block count and PROVISIONING STATUS.
fn descriptors(data: &[u8]) -> Vec<(u64, u32, u8)> {
    data[LBA_STATUS_HEADER_LEN..]
        .chunks(LBA_STATUS_DESCRIPTOR_LEN)
        .map(|descriptor| {
            (
                u64::from_be_bytes(descriptor[..8].try_into().unwrap()),
                u32::from_be_bytes(descriptor[8..12].try_into().unwrap()),
                descriptor[12],
            )
        })
        .collect()
}

fn parameter_data_length(data: &[u8]) -> u32 {
    u32::from_be_bytes(data[..4].try_into().unwrap())
}

fn completion(data: &[u8]) -> u8 {
    (data[7] >> 1) & 0x07
}

#[test]
fn report_type_codes() {
    assert_eq!(ReportType::from_code(0x00), Some(ReportType::All));
    assert_eq!(ReportType::from_code(0x01), Some(ReportType::NonZero));
    assert_eq!(ReportType::from_code(0x02), Some(ReportType::Mapped));
    assert_eq!(ReportType::from_code(0x03), Some(ReportType::Deallocated));
    assert_eq!(ReportType::from_code(0x04), Some(ReportType::Anchored));
    assert_eq!(
        ReportType::from_code(0x10),
        Some(ReportType::UnrecoveredError)
    );
    for reserved in [0x05, 0x0F, 0x11, 0xFF] {
        assert_eq!(ReportType::from_code(reserved), None, "{reserved:#04X}");
    }
}

#[test]
fn descriptors_for_an_allocation_length() {
    assert_eq!(lba_status_descriptors_for(0), 1);
    assert_eq!(lba_status_descriptors_for(8), 1);
    assert_eq!(lba_status_descriptors_for(24), 1);
    assert_eq!(lba_status_descriptors_for(39), 1);
    assert_eq!(lba_status_descriptors_for(40), 2);
    assert_eq!(
        lba_status_descriptors_for(u32::MAX),
        (u32::MAX as usize - 8) / 16
    );
}

#[test]
fn report_type_all_says_mapped_or_unknown_and_deallocated() {
    let extents = [
        extent(0, 4, LbaProvisioning::Mapped),
        extent(4, 2, LbaProvisioning::Deallocated),
        extent(6, 10, LbaProvisioning::Mapped),
    ];
    let data = lba_status_data(ReportType::All, found(&extents, 16, 16), 8);
    assert_eq!(data.len(), 8 + 3 * 16);
    assert_eq!(parameter_data_length(&data), 4 + 3 * 16);
    assert_eq!(data[7] & RTP, RTP);
    assert_eq!(completion(&data), 0b011);
    assert_eq!(
        descriptors(&data),
        vec![(0, 4, 0x0), (4, 2, 0x1), (6, 10, 0x0)]
    );
}

#[test]
fn report_type_all_merges_mapped_with_unknown() {
    let extents = [
        extent(0, 4, LbaProvisioning::Mapped),
        extent(4, 4, LbaProvisioning::Unknown),
    ];
    let data = lba_status_data(ReportType::All, found(&extents, 8, 8), 8);
    assert_eq!(descriptors(&data), vec![(0, 8, 0x0)]);
}

#[test]
fn a_non_zero_report_type_says_mapped_and_unknown_apart() {
    let extents = [
        extent(0, 4, LbaProvisioning::Mapped),
        extent(4, 4, LbaProvisioning::Unknown),
        extent(8, 4, LbaProvisioning::Deallocated),
    ];
    let data = lba_status_data(ReportType::NonZero, found(&extents, 12, 12), 8);
    assert_eq!(
        descriptors(&data),
        vec![(0, 4, 0x3), (4, 4, 0x4), (8, 4, 0x1)]
    );
}

#[test]
fn report_types_mapped_and_deallocated_leave_the_rest_out() {
    let extents = [
        extent(0, 4, LbaProvisioning::Mapped),
        extent(4, 4, LbaProvisioning::Deallocated),
        extent(8, 4, LbaProvisioning::Mapped),
        extent(12, 4, LbaProvisioning::Unknown),
    ];
    let mapped = lba_status_data(ReportType::Mapped, found(&extents, 16, 16), 8);
    assert_eq!(descriptors(&mapped), vec![(0, 4, 0x3), (8, 4, 0x3)]);
    let deallocated = lba_status_data(ReportType::Deallocated, found(&extents, 16, 16), 8);
    assert_eq!(descriptors(&deallocated), vec![(4, 4, 0x1)]);
}

#[test]
fn anchored_and_unrecovered_error_report_types_have_no_descriptors() {
    let extents = [
        extent(0, 4, LbaProvisioning::Mapped),
        extent(4, 4, LbaProvisioning::Deallocated),
    ];
    for report in [ReportType::Anchored, ReportType::UnrecoveredError] {
        let data = lba_status_data(report, found(&extents, 8, 8), 8);
        assert_eq!(data.len(), 8, "{report:?}");
        assert_eq!(parameter_data_length(&data), 4, "{report:?}");
        assert_eq!(completion(&data), 0b011, "{report:?}");
    }
}

#[test]
fn a_long_extent_takes_several_descriptors() {
    let blocks = u64::from(u32::MAX) * 2 + 5;
    let extents = [extent(7, blocks, LbaProvisioning::Deallocated)];
    let data = lba_status_data(ReportType::All, found(&extents, 7 + blocks, 7 + blocks), 8);
    let max = u64::from(u32::MAX);
    assert_eq!(
        descriptors(&data),
        vec![
            (7, u32::MAX, 0x1),
            (7 + max, u32::MAX, 0x1),
            (7 + 2 * max, 5, 0x1),
        ]
    );
}

#[test]
fn completion_is_allocation_length_when_descriptors_are_cut() {
    let extents = [
        extent(0, 1, LbaProvisioning::Mapped),
        extent(1, 1, LbaProvisioning::Deallocated),
        extent(2, 1, LbaProvisioning::Mapped),
    ];
    let data = lba_status_data(ReportType::All, found(&extents, 3, 3), 2);
    assert_eq!(descriptors(&data), vec![(0, 1, 0x0), (1, 1, 0x1)]);
    assert_eq!(parameter_data_length(&data), 4 + 2 * 16);
    assert_eq!(completion(&data), 0b001);
}

#[test]
fn completion_is_allocation_length_when_the_look_filled_it() {
    let extents = [
        extent(0, 1, LbaProvisioning::Mapped),
        extent(1, 1, LbaProvisioning::Deallocated),
    ];
    let data = lba_status_data(ReportType::All, found(&extents, 2, 10), 2);
    assert_eq!(completion(&data), 0b001);
}

#[test]
fn completion_is_capacity_when_the_last_descriptor_ends_there() {
    let extents = [
        extent(0, 1, LbaProvisioning::Mapped),
        extent(1, 9, LbaProvisioning::Deallocated),
    ];
    let data = lba_status_data(ReportType::All, found(&extents, 10, 10), 2);
    assert_eq!(completion(&data), 0b011);
}

#[test]
fn completion_is_none_when_the_look_stopped_short() {
    let extents = [extent(0, 4, LbaProvisioning::Mapped)];
    let data = lba_status_data(ReportType::All, found(&extents, 4, 10), 8);
    assert_eq!(descriptors(&data), vec![(0, 4, 0x0)]);
    assert_eq!(completion(&data), 0b000);
}

#[test]
fn extents_apart_stay_apart() {
    let extents = [
        extent(0, 4, LbaProvisioning::Deallocated),
        extent(8, 4, LbaProvisioning::Deallocated),
    ];
    let data = lba_status_data(ReportType::Deallocated, found(&extents, 12, 12), 8);
    assert_eq!(descriptors(&data), vec![(0, 4, 0x1), (8, 4, 0x1)]);
}

#[test]
fn a_fully_provisioned_unit_is_mapped_by_report_type() {
    // SBC-4 5.5.2.2: 0h for REPORT TYPE 00h, 3h for any other.
    let extents = [extent(5, 11, LbaProvisioning::Mapped)];
    let all = lba_status_data(ReportType::All, found(&extents, 16, 16), 8);
    assert_eq!(descriptors(&all), vec![(5, 11, 0x0)]);
    let non_zero = lba_status_data(ReportType::NonZero, found(&extents, 16, 16), 8);
    assert_eq!(descriptors(&non_zero), vec![(5, 11, 0x3)]);
    let deallocated = lba_status_data(ReportType::Deallocated, found(&extents, 16, 16), 8);
    assert!(descriptors(&deallocated).is_empty());
}
