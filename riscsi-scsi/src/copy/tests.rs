use super::*;

/// The designator of an identification target descriptor, as libiscsi
/// copies it from a Device Identification page: binary, logical unit,
/// vendor specific.
const DESIGNATOR: [u8; 16] = [0xA5; 16];

/// An identification target descriptor of a 512-byte block device.
fn target() -> [u8; TARGET_DESCRIPTOR_LEN] {
    let mut descriptor = [0u8; TARGET_DESCRIPTOR_LEN];
    descriptor[0] = IDENTIFICATION_TARGET;
    descriptor[4] = 0x01;
    descriptor[7] = DESIGNATOR.len() as u8;
    descriptor[8..8 + DESIGNATOR.len()].copy_from_slice(&DESIGNATOR);
    descriptor[29..32].copy_from_slice(&[0x00, 0x02, 0x00]);
    descriptor
}

/// A block device to block device segment descriptor.
fn segment(source: u16, destination: u16, blocks: u16, lbas: (u64, u64)) -> Vec<u8> {
    let mut descriptor = vec![0u8; BLOCK_SEGMENT_LEN];
    descriptor[0] = BLOCK_TO_BLOCK;
    descriptor[2..4].copy_from_slice(&BLOCK_SEGMENT_DESCRIPTOR_LENGTH.to_be_bytes());
    descriptor[4..6].copy_from_slice(&source.to_be_bytes());
    descriptor[6..8].copy_from_slice(&destination.to_be_bytes());
    descriptor[10..12].copy_from_slice(&blocks.to_be_bytes());
    descriptor[12..20].copy_from_slice(&lbas.0.to_be_bytes());
    descriptor[20..28].copy_from_slice(&lbas.1.to_be_bytes());
    descriptor
}

/// A parameter list of `targets` and `segments`, with lengths that match.
fn list(list_id: u8, targets: &[[u8; TARGET_DESCRIPTOR_LEN]], segments: &[Vec<u8>]) -> Vec<u8> {
    let target_len = targets.len() * TARGET_DESCRIPTOR_LEN;
    let segment_len: usize = segments.iter().map(Vec::len).sum();
    let mut data = vec![0u8; PARAMETER_LIST_HEADER_LEN];
    data[0] = list_id;
    data[2..4].copy_from_slice(&(target_len as u16).to_be_bytes());
    data[8..12].copy_from_slice(&(segment_len as u32).to_be_bytes());
    for descriptor in targets {
        data.extend_from_slice(descriptor);
    }
    for descriptor in segments {
        data.extend_from_slice(descriptor);
    }
    data
}

fn one_copy() -> Vec<u8> {
    list(7, &[target()], &[segment(0, 0, 2048, (0, 4096))])
}

#[test]
fn a_simple_list_parses() {
    let parsed = parse_copy_parameter_list(&one_copy()).unwrap();
    assert_eq!(parsed.list_id, 7);
    assert!(!parsed.nrcr);
    assert_eq!(
        parsed.targets,
        vec![CopyTarget {
            null: false,
            peripheral: 0,
            designator: CopyDesignator {
                code_set: 1,
                association: 0,
                designator_type: 0,
                value: DESIGNATOR.to_vec(),
            },
            disk_block_length: 512,
        }]
    );
    assert_eq!(
        parsed.segments,
        vec![BlockSegment {
            source: 0,
            destination: 0,
            blocks: 2048,
            source_lba: 0,
            destination_lba: 4096,
        }]
    );
}

#[test]
fn a_header_alone_copies_nothing() {
    let parsed = parse_copy_parameter_list(&list(1, &[], &[])).unwrap();
    assert!(parsed.targets.is_empty());
    assert!(parsed.segments.is_empty());
}

#[test]
fn nrcr_is_read_and_str_and_priority_are_accepted() {
    let mut data = one_copy();
    data[1] = 0x20 | 0x10 | 0x07;
    assert!(parse_copy_parameter_list(&data).unwrap().nrcr);
}

#[test]
fn reserved_header_fields_are_refused() {
    for (byte, value) in [(1, 0x08), (1, 0x40), (4, 0x01), (7, 0x01)] {
        let mut data = one_copy();
        data[byte] |= value;
        assert_eq!(
            parse_copy_parameter_list(&data),
            Err(SenseData::invalid_field_in_parameter_list()),
            "byte {byte} value {value:#x}"
        );
    }
}

/// libiscsi's `ParamHdr` cuts the list inside each descriptor, and a list
/// shorter than its header is cut too (SPC-3 6.3.1).
#[test]
fn a_truncated_list_is_a_parameter_list_length_error() {
    let data = one_copy();
    for len in [
        1,
        PARAMETER_LIST_HEADER_LEN - 1,
        PARAMETER_LIST_HEADER_LEN + TARGET_DESCRIPTOR_LEN - 1,
        data.len() - 1,
    ] {
        assert_eq!(
            parse_copy_parameter_list(&data[..len]),
            Err(SenseData::parameter_list_length_error()),
            "{len} bytes"
        );
    }
}

#[test]
fn a_target_list_of_part_of_a_descriptor_is_a_parameter_list_length_error() {
    let mut data = one_copy();
    data[2..4].copy_from_slice(&31u16.to_be_bytes());
    assert_eq!(
        parse_copy_parameter_list(&data),
        Err(SenseData::parameter_list_length_error())
    );
}

#[test]
fn a_segment_list_that_ends_inside_a_descriptor_is_a_parameter_list_length_error() {
    let mut data = one_copy();
    data[8..12].copy_from_slice(&((BLOCK_SEGMENT_LEN - 1) as u32).to_be_bytes());
    assert_eq!(
        parse_copy_parameter_list(&data),
        Err(SenseData::parameter_list_length_error())
    );
}

/// libiscsi's `DescrLimits`: one target or segment descriptor over the
/// limit, then both, which also passes the descriptor list limit, and that
/// limit is checked first.
#[test]
fn descriptor_limits_are_enforced_in_order() {
    let one_segment = [segment(0, 0, 2048, (0, 4096))];
    let three_targets = [target(); MAX_TARGET_DESCRIPTORS + 1];
    let seventeen_segments = vec![segment(0, 0, 2048, (0, 4096)); MAX_SEGMENT_DESCRIPTORS + 1];
    assert_eq!(
        parse_copy_parameter_list(&list(1, &three_targets, &one_segment)),
        Err(SenseData::too_many_target_descriptors())
    );
    assert_eq!(
        parse_copy_parameter_list(&list(2, &[target()], &seventeen_segments)),
        Err(SenseData::too_many_segment_descriptors())
    );
    assert_eq!(
        parse_copy_parameter_list(&list(3, &three_targets, &seventeen_segments)),
        Err(SenseData::parameter_list_length_error())
    );
    let most = vec![segment(0, 1, 1, (0, 0)); MAX_SEGMENT_DESCRIPTORS];
    let parsed = parse_copy_parameter_list(&list(4, &[target(); 2], &most)).unwrap();
    assert_eq!(parsed.segments.len(), MAX_SEGMENT_DESCRIPTORS);
}

/// libiscsi's `DescrType`: a Fibre Channel N_Port_Name target descriptor and
/// a stream to stream segment descriptor.
#[test]
fn unsupported_descriptor_types_are_refused() {
    let mut fibre_channel = target();
    fibre_channel[0] = 0xE0;
    assert_eq!(
        parse_copy_parameter_list(&list(1, &[fibre_channel], &[segment(0, 0, 1, (0, 1))])),
        Err(SenseData::unsupported_target_descriptor_type_code())
    );
    let mut stream = segment(0, 0, 1, (0, 1));
    stream[0] = 0x03;
    assert_eq!(
        parse_copy_parameter_list(&list(1, &[target()], &[stream])),
        Err(SenseData::unsupported_segment_descriptor_type_code())
    );
}

/// libiscsi's `ValidTgtDescr` on an SPC-3 device: a reserved LU ID TYPE.
/// A proxy token is not supported either.
#[test]
fn an_lu_id_type_other_than_a_lun_is_refused() {
    for lu_id_type in [0b01, 0b10, 0b11] {
        let mut descriptor = target();
        descriptor[1] |= lu_id_type << 6;
        assert_eq!(
            parse_copy_parameter_list(&list(1, &[descriptor], &[segment(0, 0, 1, (0, 1))])),
            Err(SenseData::invalid_field_in_parameter_list()),
            "LU ID TYPE {lu_id_type:#04b}"
        );
    }
}

#[test]
fn a_null_target_ignores_its_designator() {
    let mut descriptor = target();
    descriptor[1] |= NUL;
    descriptor[7] = 0xFF;
    let parsed =
        parse_copy_parameter_list(&list(1, &[descriptor], &[segment(0, 0, 1, (0, 1))])).unwrap();
    assert!(parsed.targets[0].null);
    assert!(parsed.targets[0].designator.value.is_empty());
}

#[test]
fn a_designator_longer_than_twenty_bytes_is_refused() {
    let mut descriptor = target();
    descriptor[7] = 21;
    assert_eq!(
        parse_copy_parameter_list(&list(1, &[descriptor], &[segment(0, 0, 1, (0, 1))])),
        Err(SenseData::invalid_field_in_parameter_list())
    );
}

#[test]
fn inline_data_is_refused() {
    let mut data = one_copy();
    data[12..16].copy_from_slice(&1u32.to_be_bytes());
    data.push(0);
    assert_eq!(
        parse_copy_parameter_list(&data),
        Err(SenseData::invalid_field_in_parameter_list())
    );
}

#[test]
fn a_block_segment_of_another_length_or_with_reserved_bits_is_refused() {
    let mut long = segment(0, 0, 1, (0, 1));
    long[2..4].copy_from_slice(&(BLOCK_SEGMENT_DESCRIPTOR_LENGTH + 4).to_be_bytes());
    long.extend_from_slice(&[0; 4]);
    let mut reserved = segment(0, 0, 1, (0, 1));
    reserved[1] = 0x04;
    let mut reserved_byte = segment(0, 0, 1, (0, 1));
    reserved_byte[9] = 1;
    for descriptor in [long, reserved, reserved_byte] {
        assert_eq!(
            parse_copy_parameter_list(&list(1, &[target()], &[descriptor])),
            Err(SenseData::invalid_field_in_parameter_list())
        );
    }
    let mut both = segment(0, 0, 1, (0, 1));
    both[1] = SEGMENT_FLAGS;
    assert!(parse_copy_parameter_list(&list(1, &[target()], &[both])).is_ok());
}

/// Indexes, NUL and LBAs are checked when the segment is processed, which
/// ends the copy with COPY ABORTED rather than ILLEGAL REQUEST.
#[test]
fn an_index_past_the_target_list_parses() {
    let parsed =
        parse_copy_parameter_list(&list(1, &[target()], &[segment(0, 1, 1, (0, u64::MAX))]))
            .unwrap();
    assert_eq!(parsed.segments[0].destination, 1);
}

#[test]
fn operating_parameters_report_the_limits_and_descriptor_types() {
    let data = operating_parameters();
    assert_eq!(data.len(), 46);
    assert_eq!(u32::from_be_bytes(data[0..4].try_into().unwrap()), 42);
    assert_eq!(u16::from_be_bytes(data[8..10].try_into().unwrap()), 2);
    assert_eq!(u16::from_be_bytes(data[10..12].try_into().unwrap()), 16);
    assert_eq!(u32::from_be_bytes(data[12..16].try_into().unwrap()), 512);
    assert_eq!(
        data[16..36],
        [0; 20],
        "segment, inline, held and stream limits"
    );
    assert_eq!(data[36], 16, "MAXIMUM CONCURRENT COPIES");
    assert_eq!(data[37..43], [0; 6], "granularities");
    assert_eq!(data[43], 2);
    assert_eq!(data[44..], [BLOCK_TO_BLOCK, IDENTIFICATION_TARGET]);
}

#[test]
fn copy_status_reports_progress_in_bytes() {
    let data = copy_status(CopyProgress {
        status: CopyManagerStatus::CompletedWithErrors,
        segments_processed: 3,
        bytes_written: 1_048_576,
    });
    assert_eq!(
        data,
        [0, 0, 0, 8, 0x02, 0, 3, 0x00, 0x00, 0x10, 0x00, 0x00],
        "AVAILABLE DATA 8, no HDD, TRANSFER COUNT in bytes"
    );
}

/// SPC-3 table 138: a count past 32 bits goes in kibibytes or larger.
#[test]
fn copy_status_takes_a_larger_unit_for_a_large_count() {
    let progress = |bytes_written| CopyProgress {
        status: CopyManagerStatus::InProgress,
        segments_processed: 1,
        bytes_written,
    };
    let data = copy_status(progress(u64::from(u32::MAX)));
    assert_eq!((data[7], &data[8..12]), (0x00, &[0xFF; 4][..]));
    let data = copy_status(progress(u64::from(u32::MAX) + 1));
    assert_eq!(data[7], 0x01, "kibibytes");
    assert_eq!(u32::from_be_bytes(data[8..12].try_into().unwrap()), 1 << 22);
    let data = copy_status(progress(u64::MAX));
    assert_eq!(data[7], 0x04, "tebibytes");
    assert_eq!(
        u32::from_be_bytes(data[8..12].try_into().unwrap()),
        u32::MAX >> 8
    );
}

#[test]
fn failed_segment_details_carry_the_status_and_sense() {
    let sense = [0x70, 0, 0x0A, 0, 0, 0, 0, 10];
    let data = failed_segment_details(Some((0x02, &sense)));
    assert_eq!(data.len(), 60 + sense.len());
    assert_eq!(u32::from_be_bytes(data[0..4].try_into().unwrap()), 64);
    assert_eq!(data[4..56], [0; 52]);
    assert_eq!(data[56], 0x02, "EXTENDED COPY COMMAND STATUS");
    assert_eq!(data[57], 0);
    assert_eq!(u16::from_be_bytes([data[58], data[59]]), 8);
    assert_eq!(data[60..], sense);
}

#[test]
fn a_copy_without_a_failed_segment_has_no_details() {
    assert_eq!(failed_segment_details(None), [0; 4]);
}
