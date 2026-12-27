use super::*;
use crate::SenseData;

fn cdb(opcode: u8) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0] = opcode;
    bytes
}

#[test]
fn parses_the_four_commands() {
    assert_eq!(parse_cdb(&cdb(0x00)), Ok(Cdb::TestUnitReady));
    assert_eq!(Cdb::TestUnitReady.direction(), DataDirection::None);

    let mut inquiry = cdb(0x12);
    inquiry[1] = 0x01;
    inquiry[2] = 0x80;
    inquiry[3] = 0x00;
    inquiry[4] = 36;
    assert_eq!(
        parse_cdb(&inquiry),
        Ok(Cdb::Inquiry {
            evpd: true,
            page_code: 0x80,
            allocation_length: 36,
        })
    );

    let mut read = cdb(0x28);
    read[1] = 0x08;
    read[2..6].copy_from_slice(&0x10u32.to_be_bytes());
    read[7..9].copy_from_slice(&4u16.to_be_bytes());
    assert_eq!(
        parse_cdb(&read),
        Ok(Cdb::Read10 {
            lba: 0x10,
            blocks: 4,
            fua: true,
        })
    );
    assert_eq!(
        Cdb::Read10 {
            lba: 0,
            blocks: 0,
            fua: false
        }
        .direction(),
        DataDirection::In
    );

    let mut write = cdb(0x2A);
    write[7] = 0x00;
    write[8] = 0x01;
    assert_eq!(
        parse_cdb(&write),
        Ok(Cdb::Write10 {
            lba: 0,
            blocks: 1,
            fua: false,
        })
    );
}

#[test]
fn parses_read6_lba_and_implicit_length() {
    let mut read = cdb(0x08);
    read[1] = 0x01;
    read[2] = 0x02;
    read[3] = 0x03;
    read[4] = 4;
    read[5] = 0x80;
    assert_eq!(
        parse_cdb(&read),
        Ok(Cdb::Read6 {
            lba: 0x01_0203,
            blocks: 4,
        })
    );
    assert_eq!(
        Cdb::Read6 { lba: 0, blocks: 1 }.direction(),
        DataDirection::In
    );

    let mut implicit = cdb(0x08);
    implicit[3] = 7;
    assert_eq!(
        parse_cdb(&implicit),
        Ok(Cdb::Read6 {
            lba: 7,
            blocks: 256,
        })
    );

    let mut reserved = cdb(0x08);
    reserved[1] = 0x20;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));
}

#[test]
fn parses_write6_lba_and_implicit_length() {
    let mut write = cdb(0x0A);
    write[1] = 0x01;
    write[2] = 0x02;
    write[3] = 0x03;
    write[4] = 4;
    write[5] = 0x80;
    assert_eq!(
        parse_cdb(&write),
        Ok(Cdb::Write6 {
            lba: 0x01_0203,
            blocks: 4,
        })
    );
    assert_eq!(
        Cdb::Write6 { lba: 0, blocks: 1 }.direction(),
        DataDirection::Out
    );

    let mut implicit = cdb(0x0A);
    implicit[3] = 7;
    assert_eq!(
        parse_cdb(&implicit),
        Ok(Cdb::Write6 {
            lba: 7,
            blocks: 256,
        })
    );

    let mut reserved = cdb(0x0A);
    reserved[1] = 0x20;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));
}

#[test]
fn parses_read12_and_write12() {
    let mut read = cdb(0xA8);
    read[1] = 0x08;
    read[2..6].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    read[6..10].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    assert_eq!(
        parse_cdb(&read),
        Ok(Cdb::Read12 {
            lba: 0x0102_0304,
            blocks: 0x0001_0000,
            fua: true,
        })
    );

    let mut write = cdb(0xAA);
    write[1] = 0x10;
    write[9] = 2;
    let parsed = parse_cdb(&write).expect("write (12)");
    assert_eq!(
        parsed,
        Cdb::Write12 {
            lba: 0,
            blocks: 2,
            fua: false,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::Out);
    assert_eq!(
        Cdb::Read12 {
            lba: 0,
            blocks: 0,
            fua: false,
        }
        .direction(),
        DataDirection::In
    );
}

#[test]
fn read12_and_write12_reject_protection() {
    for opcode in [0xA8, 0xAA] {
        let mut protected = cdb(opcode);
        protected[1] = 0x20;
        assert_eq!(parse_cdb(&protected), Err(CdbError::InvalidField));
    }
}

#[test]
fn parses_read16_and_write16() {
    let mut read = cdb(0x88);
    read[1] = 0x1A;
    read[2..10].copy_from_slice(&0x1_0000_0000u64.to_be_bytes());
    read[10..14].copy_from_slice(&4u32.to_be_bytes());
    read[14] = 0x3F;
    read[15] = 0x80;
    assert_eq!(
        parse_cdb(&read),
        Ok(Cdb::Read16 {
            lba: 0x1_0000_0000,
            blocks: 4,
            fua: true,
        })
    );
    assert_eq!(
        Cdb::Read16 {
            lba: 0,
            blocks: 0,
            fua: false,
        }
        .direction(),
        DataDirection::In
    );

    let mut write = cdb(0x8A);
    write[1] = 0x12;
    write[9] = 7;
    write[13] = 1;
    assert_eq!(
        parse_cdb(&write),
        Ok(Cdb::Write16 {
            lba: 7,
            blocks: 1,
            fua: false,
        })
    );
    assert_eq!(
        Cdb::Write16 {
            lba: 0,
            blocks: 0,
            fua: false,
        }
        .direction(),
        DataDirection::Out
    );

    let mut zero = cdb(0x88);
    zero[2] = 0xFF;
    assert_eq!(
        parse_cdb(&zero),
        Ok(Cdb::Read16 {
            lba: 0xFF00_0000_0000_0000,
            blocks: 0,
            fua: false,
        })
    );

    read[1] = 0x20;
    assert_eq!(parse_cdb(&read), Err(CdbError::InvalidField));
    write[1] = 0xE0;
    assert_eq!(parse_cdb(&write), Err(CdbError::InvalidField));
}

#[test]
fn rejects_protect_bits_cmd_dt_and_unknown_opcodes() {
    let mut protected = cdb(0x28);
    protected[1] = 0x20;
    assert_eq!(parse_cdb(&protected), Err(CdbError::InvalidField));

    let mut inquiry = cdb(0x12);
    inquiry[1] = 0x02;
    assert_eq!(parse_cdb(&inquiry), Err(CdbError::InvalidField));

    inquiry[1] = 0x00;
    inquiry[2] = 0x80;
    assert_eq!(parse_cdb(&inquiry), Err(CdbError::InvalidField));

    let mut tur = cdb(0x00);
    tur[4] = 1;
    assert_eq!(parse_cdb(&tur), Err(CdbError::InvalidField));

    assert_eq!(parse_cdb(&cdb(0x9E)), Err(CdbError::UnknownOpcode(0x9E)));
}

#[test]
fn parses_read_capacity10() {
    assert_eq!(parse_cdb(&cdb(0x25)), Ok(Cdb::ReadCapacity10));
    assert_eq!(Cdb::ReadCapacity10.direction(), DataDirection::In);

    let mut control = cdb(0x25);
    control[9] = 0x80;
    assert_eq!(parse_cdb(&control), Ok(Cdb::ReadCapacity10));

    let mut pmi = cdb(0x25);
    pmi[8] = 0x01;
    assert_eq!(parse_cdb(&pmi), Err(CdbError::InvalidField));

    let mut lba = cdb(0x25);
    lba[5] = 1;
    assert_eq!(parse_cdb(&lba), Err(CdbError::InvalidField));

    let mut reserved = cdb(0x25);
    reserved[1] = 0x01;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));

    reserved[1] = 0;
    reserved[6] = 1;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));

    reserved[6] = 0;
    reserved[7] = 1;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));

    reserved[7] = 0;
    reserved[8] = 0x02;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));
}

fn unmap_list(descriptors: &[(u64, u32)]) -> Vec<u8> {
    let descriptor_bytes = descriptors.len() * 16;
    let mut data = vec![0u8; 8 + descriptor_bytes];
    let following = u16::try_from(6 + descriptor_bytes).expect("descriptor list fits in u16");
    data[0..2].copy_from_slice(&following.to_be_bytes());
    data[2..4].copy_from_slice(&u16::try_from(descriptor_bytes).unwrap().to_be_bytes());
    for (index, (lba, blocks)) in descriptors.iter().enumerate() {
        let start = 8 + index * 16;
        data[start..start + 8].copy_from_slice(&lba.to_be_bytes());
        data[start + 8..start + 12].copy_from_slice(&blocks.to_be_bytes());
    }
    data
}

#[test]
fn parses_unmap_and_rejects_anchor() {
    let mut unmap = cdb(0x42);
    unmap[7..9].copy_from_slice(&24u16.to_be_bytes());
    unmap[6] = 0x05;
    assert_eq!(
        parse_cdb(&unmap),
        Ok(Cdb::Unmap {
            parameter_list_length: 24,
        })
    );
    assert_eq!(
        Cdb::Unmap {
            parameter_list_length: 0
        }
        .direction(),
        DataDirection::Out
    );

    unmap[1] = 0x01;
    assert_eq!(parse_cdb(&unmap), Err(CdbError::InvalidField));

    unmap[1] = 0;
    unmap[6] = 0x80;
    assert_eq!(parse_cdb(&unmap), Err(CdbError::InvalidField));
}

#[test]
fn unmap_parameter_list_keeps_overlaps_and_skips_zero_blocks() {
    let data = unmap_list(&[(0, 2), (1, 2), (10, 0)]);
    assert_eq!(
        parse_unmap_parameter_list(&data, 10),
        Ok(vec![
            UnmapRange { lba: 0, blocks: 2 },
            UnmapRange { lba: 1, blocks: 2 },
        ])
    );
}

#[test]
fn unmap_parameter_list_ignores_a_short_tail_and_an_empty_descriptor_list() {
    let mut data = unmap_list(&[(1, 2)]);
    data[2..4].copy_from_slice(&20u16.to_be_bytes());
    data[0..2].copy_from_slice(&26u16.to_be_bytes());
    data.extend_from_slice(&[0xAB, 0xCD, 0xEF, 0x01]);
    assert_eq!(
        parse_unmap_parameter_list(&data, 10),
        Ok(vec![UnmapRange { lba: 1, blocks: 2 }])
    );

    let mut empty = vec![0u8; 8];
    empty[0..2].copy_from_slice(&6u16.to_be_bytes());
    assert_eq!(parse_unmap_parameter_list(&empty, 10), Ok(vec![]));
    assert_eq!(
        parse_unmap_parameter_list(&[0, 0, 0, 0], 10),
        Err(SenseData::parameter_list_length_error())
    );
}

#[test]
fn unmap_parameter_list_rejects_a_range_past_capacity_before_later_descriptors() {
    let data = unmap_list(&[(0, 1), (8, 1)]);
    assert_eq!(
        parse_unmap_parameter_list(&data, 8),
        Err(SenseData::lba_out_of_range())
    );
}

#[test]
fn unmap_parameter_list_rejects_a_zero_block_descriptor_past_capacity() {
    let data = unmap_list(&[(0, 1), (11, 0)]);
    assert_eq!(
        parse_unmap_parameter_list(&data, 10),
        Err(SenseData::lba_out_of_range())
    );
}

#[test]
fn unmap_parameter_list_rejects_a_block_count_above_the_maximum() {
    let data = unmap_list(&[(0, u32::MAX), (u64::from(u32::MAX), u32::MAX)]);
    assert_eq!(
        parse_unmap_parameter_list(&data, u64::MAX),
        Err(SenseData::invalid_field_in_parameter_list())
    );
}

#[test]
fn unmap_parameter_list_accepts_the_advertised_descriptor_maximum() {
    let mut descriptors =
        vec![(0u64, 0u32); usize::try_from(MAX_UNMAP_BLOCK_DESCRIPTOR_COUNT).unwrap()];
    let last = descriptors.len() - 1;
    descriptors[last] = (3, 1);
    let data = unmap_list(&descriptors);
    assert_eq!(
        parse_unmap_parameter_list(&data, 10),
        Ok(vec![UnmapRange { lba: 3, blocks: 1 }])
    );
}

fn read_capacity16(allocation_length: u32) -> [u8; 16] {
    let mut bytes = cdb(0x9E);
    bytes[1] = 0x10;
    bytes[10..14].copy_from_slice(&allocation_length.to_be_bytes());
    bytes
}

#[test]
fn parses_read_capacity16() {
    let parsed = parse_cdb(&read_capacity16(32)).unwrap();
    assert_eq!(
        parsed,
        Cdb::ReadCapacity16 {
            allocation_length: 32,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::In);
}

#[test]
fn read_capacity16_rejects_the_obsolete_lba_and_pmi() {
    let mut lba = read_capacity16(32);
    lba[9] = 1;
    assert_eq!(parse_cdb(&lba), Err(CdbError::InvalidField));

    let mut pmi = read_capacity16(32);
    pmi[14] = 0x01;
    assert_eq!(parse_cdb(&pmi), Err(CdbError::InvalidField));
}

fn get_lba_status(lba: u64, allocation_length: u32, report_type: u8) -> [u8; 16] {
    let mut bytes = cdb(0x9E);
    bytes[1] = SERVICE_ACTION_GET_LBA_STATUS;
    bytes[2..10].copy_from_slice(&lba.to_be_bytes());
    bytes[10..14].copy_from_slice(&allocation_length.to_be_bytes());
    bytes[14] = report_type;
    bytes
}

#[test]
fn parses_get_lba_status() {
    let parsed = parse_cdb(&get_lba_status(0x0102_0304_0506_0708, 24, 0x03)).unwrap();
    assert_eq!(
        parsed,
        Cdb::GetLbaStatus {
            lba: 0x0102_0304_0506_0708,
            allocation_length: 24,
            report_type: ReportType::Deallocated,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::In);
    assert!(parsed.accesses_medium());
}

#[test]
fn get_lba_status_takes_every_report_type_but_the_reserved_ones() {
    for code in [0x00, 0x01, 0x02, 0x03, 0x04, 0x10] {
        assert!(
            parse_cdb(&get_lba_status(0, 24, code)).is_ok(),
            "{code:#04X}"
        );
    }
    for code in [0x05, 0x0F, 0x11, 0x80, 0xFF] {
        assert_eq!(
            parse_cdb(&get_lba_status(0, 24, code)),
            Err(CdbError::InvalidField),
            "{code:#04X}"
        );
    }
}

#[test]
fn get_lba_status_refuses_the_reserved_bits_of_byte_one() {
    let mut reserved = get_lba_status(0, 24, 0);
    reserved[1] |= 0x20;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));
}

#[test]
fn another_service_action_is_an_unknown_opcode() {
    let mut other = read_capacity16(32);
    other[1] = 0x11;
    assert_eq!(parse_cdb(&other), Err(CdbError::UnknownOpcode(0x9E)));
}

fn report_luns(select_report: u8, allocation_length: u32) -> [u8; 16] {
    let mut bytes = cdb(0xA0);
    bytes[2] = select_report;
    bytes[6..10].copy_from_slice(&allocation_length.to_be_bytes());
    bytes
}

#[test]
fn parses_report_luns_select_report() {
    for select_report in [0x00, 0x02] {
        let parsed = parse_cdb(&report_luns(select_report, 4096)).unwrap();
        assert_eq!(
            parsed,
            Cdb::ReportLuns {
                well_known_only: false,
                allocation_length: 4096,
            }
        );
        assert_eq!(parsed.direction(), DataDirection::In);
    }
    assert_eq!(
        parse_cdb(&report_luns(0x01, 0)),
        Ok(Cdb::ReportLuns {
            well_known_only: true,
            allocation_length: 0,
        })
    );
}

#[test]
fn report_luns_rejects_a_reserved_select_report() {
    assert_eq!(
        parse_cdb(&report_luns(0x03, 16)),
        Err(CdbError::InvalidField)
    );
}

#[test]
fn parses_request_sense_and_rejects_descriptor_format() {
    let mut request = cdb(0x03);
    request[4] = 18;
    let parsed = parse_cdb(&request).unwrap();
    assert_eq!(
        parsed,
        Cdb::RequestSense {
            allocation_length: 18,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::In);

    request[1] = 0x01;
    assert_eq!(parse_cdb(&request), Err(CdbError::InvalidField));
}

#[test]
fn parses_synchronize_cache10_and_16() {
    let mut ten = cdb(0x35);
    ten[2..6].copy_from_slice(&7u32.to_be_bytes());
    ten[7..9].copy_from_slice(&3u16.to_be_bytes());
    let parsed = parse_cdb(&ten).unwrap();
    assert_eq!(
        parsed,
        Cdb::SynchronizeCache {
            lba: 7,
            blocks: 3,
            immed: false,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::None);

    let mut sixteen = cdb(0x91);
    sixteen[2..10].copy_from_slice(&(1u64 << 40).to_be_bytes());
    sixteen[10..14].copy_from_slice(&9u32.to_be_bytes());
    assert_eq!(
        parse_cdb(&sixteen),
        Ok(Cdb::SynchronizeCache {
            lba: 1 << 40,
            blocks: 9,
            immed: false,
        })
    );
}

#[test]
fn parses_compare_and_write() {
    let mut bytes = cdb(0x89);
    bytes[1] = 0x18;
    bytes[2..10].copy_from_slice(&(1u64 << 40).to_be_bytes());
    bytes[13] = 255;
    let parsed = Cdb::CompareAndWrite {
        lba: 1 << 40,
        blocks: 255,
        fua: true,
    };
    assert_eq!(parse_cdb(&bytes), Ok(parsed));
    assert_eq!(parsed.direction(), DataDirection::Out);
    assert!(parsed.accesses_medium());
}

#[test]
fn parses_orwrite16() {
    let mut bytes = cdb(0x8B);
    bytes[1] = 0x10;
    bytes[2..10].copy_from_slice(&7u64.to_be_bytes());
    bytes[10..14].copy_from_slice(&70_000u32.to_be_bytes());
    let parsed = Cdb::OrWrite {
        lba: 7,
        blocks: 70_000,
        fua: false,
    };
    assert_eq!(parse_cdb(&bytes), Ok(parsed));
    assert_eq!(parsed.direction(), DataDirection::Out);
    assert!(parsed.accesses_medium());
}

#[test]
fn compare_and_write_and_orwrite_reject_protection() {
    for opcode in [0x89, 0x8B] {
        for flags in [0x20, 0x40, 0x80, 0xE0] {
            let mut bytes = cdb(opcode);
            bytes[1] = flags;
            assert_eq!(parse_cdb(&bytes), Err(CdbError::InvalidField));
        }
    }
}

#[test]
fn parses_write_same10_and_16() {
    let mut ten = cdb(0x41);
    ten[1] = 0x08;
    ten[2..6].copy_from_slice(&7u32.to_be_bytes());
    ten[7..9].copy_from_slice(&9u16.to_be_bytes());
    let parsed = Cdb::WriteSame {
        lba: 7,
        blocks: 9,
        unmap: true,
        no_data_out: false,
    };
    assert_eq!(parse_cdb(&ten), Ok(parsed));
    assert_eq!(parsed.direction(), DataDirection::Out);
    assert!(parsed.accesses_medium());

    let mut sixteen = cdb(0x93);
    sixteen[1] = 0x01;
    sixteen[2..10].copy_from_slice(&(1u64 << 40).to_be_bytes());
    sixteen[10..14].copy_from_slice(&70_000u32.to_be_bytes());
    let parsed = Cdb::WriteSame {
        lba: 1 << 40,
        blocks: 70_000,
        unmap: false,
        no_data_out: true,
    };
    assert_eq!(parse_cdb(&sixteen), Ok(parsed));
    assert_eq!(parsed.direction(), DataDirection::None);
}

#[test]
fn write_same_rejects_wrprotect_anchor_and_the_obsolete_data_bits() {
    for opcode in [0x41, 0x93] {
        for flags in [0x20, 0xE0, 0x10, 0x18, 0x04, 0x02] {
            let mut bytes = cdb(opcode);
            bytes[1] = flags;
            assert_eq!(parse_cdb(&bytes), Err(CdbError::InvalidField), "{flags:#x}");
        }
    }
}

#[test]
fn write_same10_ignores_its_obsolete_bit() {
    let mut ten = cdb(0x41);
    ten[1] = 0x01;
    assert!(matches!(
        parse_cdb(&ten),
        Ok(Cdb::WriteSame {
            no_data_out: false,
            ..
        })
    ));
}

#[test]
fn parses_pre_fetch10_and_16() {
    let mut ten = cdb(0x34);
    ten[2..6].copy_from_slice(&7u32.to_be_bytes());
    ten[7..9].copy_from_slice(&9u16.to_be_bytes());
    let parsed = Cdb::PreFetch { lba: 7, blocks: 9 };
    assert_eq!(parse_cdb(&ten), Ok(parsed));
    assert_eq!(parsed.direction(), DataDirection::None);
    assert!(parsed.accesses_medium());

    let mut sixteen = cdb(0x90);
    sixteen[2..10].copy_from_slice(&(1u64 << 40).to_be_bytes());
    sixteen[10..14].copy_from_slice(&70_000u32.to_be_bytes());
    assert_eq!(
        parse_cdb(&sixteen),
        Ok(Cdb::PreFetch {
            lba: 1 << 40,
            blocks: 70_000
        })
    );
}

#[test]
fn pre_fetch_accepts_immed_and_group_and_rejects_reserved_bits() {
    for (opcode, group) in [(0x34, 6), (0x90, 14)] {
        let mut immed = cdb(opcode);
        immed[1] = 0x02;
        immed[group] = 3;
        assert!(matches!(parse_cdb(&immed), Ok(Cdb::PreFetch { .. })));

        let mut reserved = cdb(opcode);
        reserved[1] = 0x04;
        assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));
    }

    let mut obsolete = cdb(0x34);
    obsolete[1] = 0x01;
    assert!(matches!(parse_cdb(&obsolete), Ok(Cdb::PreFetch { .. })));
    let mut reserved = cdb(0x90);
    reserved[1] = 0x01;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));
}

#[test]
fn synchronize_cache_carries_immed_and_ignores_the_obsolete_bits() {
    for opcode in [0x35, 0x91] {
        let mut request = cdb(opcode);
        for (flags, immed) in [(0x02, true), (0x05, false), (0x07, true)] {
            request[1] = flags;
            assert!(
                matches!(parse_cdb(&request), Ok(Cdb::SynchronizeCache { immed: parsed, .. }) if parsed == immed),
                "opcode {opcode:#04x} flags {flags:#04x}"
            );
        }
        for reserved in [0x08, 0x10, 0x80] {
            request[1] = reserved;
            assert_eq!(parse_cdb(&request), Err(CdbError::InvalidField));
        }
    }
}

#[test]
fn parses_mode_sense6() {
    let mut request = cdb(0x1A);
    request[1] = 0x08;
    request[2] = 0x48;
    request[3] = 0xFF;
    request[4] = 192;
    let parsed = parse_cdb(&request).unwrap();
    assert_eq!(
        parsed,
        Cdb::ModeSense(ModeSenseAsk {
            form: ModeForm::Six,
            disable_block_descriptors: true,
            long_lba: false,
            page_control: PageControl::Changeable,
            page_code: 0x08,
            subpage_code: 0xFF,
            allocation_length: 192,
        })
    );
    assert_eq!(parsed.direction(), DataDirection::In);
}

#[test]
fn parses_mode_sense10() {
    let mut request = cdb(0x5A);
    request[1] = 0x10;
    request[2] = 0x3F;
    request[7..9].copy_from_slice(&512u16.to_be_bytes());
    assert_eq!(
        parse_cdb(&request),
        Ok(Cdb::ModeSense(ModeSenseAsk {
            form: ModeForm::Ten,
            disable_block_descriptors: false,
            long_lba: true,
            page_control: PageControl::Current,
            page_code: 0x3F,
            subpage_code: 0,
            allocation_length: 512,
        }))
    );
}

#[test]
fn mode_sense_rejects_reserved_bits() {
    let mut six = cdb(0x1A);
    six[1] = 0x10;
    assert_eq!(parse_cdb(&six), Err(CdbError::InvalidField));

    let mut ten = cdb(0x5A);
    ten[5] = 1;
    assert_eq!(parse_cdb(&ten), Err(CdbError::InvalidField));
}

#[test]
fn parses_mode_select6_and_10() {
    let mut six = cdb(0x15);
    six[1] = 0x10;
    six[4] = 24;
    let parsed = parse_cdb(&six).unwrap();
    assert_eq!(
        parsed,
        Cdb::ModeSelect {
            form: ModeForm::Six,
            parameter_list_length: 24,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::Out);

    let mut ten = cdb(0x55);
    ten[1] = 0x10;
    ten[7..9].copy_from_slice(&300u16.to_be_bytes());
    assert_eq!(
        parse_cdb(&ten),
        Ok(Cdb::ModeSelect {
            form: ModeForm::Ten,
            parameter_list_length: 300,
        })
    );
}

#[test]
fn mode_select_rejects_vendor_format_and_saving() {
    for opcode in [0x15, 0x55] {
        let mut vendor = cdb(opcode);
        vendor[1] = 0x00;
        assert_eq!(parse_cdb(&vendor), Err(CdbError::InvalidField));

        let mut save = cdb(opcode);
        save[1] = 0x11;
        assert_eq!(parse_cdb(&save), Err(CdbError::InvalidField));
    }
}

#[test]
fn parses_start_stop_unit() {
    let mut start = cdb(0x1B);
    start[4] = 0x01;
    let parsed = parse_cdb(&start).expect("start");
    assert_eq!(
        parsed,
        Cdb::StartStopUnit {
            immed: false,
            no_flush: false,
            loej: false,
            start: true,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::None);
    assert!(!parsed.accesses_medium());

    let mut stop = cdb(0x1B);
    stop[1] = 0x01;
    stop[4] = 0x04;
    assert_eq!(
        parse_cdb(&stop),
        Ok(Cdb::StartStopUnit {
            immed: true,
            no_flush: true,
            loej: false,
            start: false,
        })
    );

    let mut load = cdb(0x1B);
    load[4] = 0x03;
    assert_eq!(
        parse_cdb(&load),
        Ok(Cdb::StartStopUnit {
            immed: false,
            no_flush: false,
            loej: true,
            start: true,
        })
    );

    let mut eject = cdb(0x1B);
    eject[4] = 0x02;
    assert_eq!(
        parse_cdb(&eject),
        Ok(Cdb::StartStopUnit {
            immed: false,
            no_flush: false,
            loej: true,
            start: false,
        }),
        "a fixed medium refuses the eject when it is planned"
    );
}

#[test]
fn start_stop_unit_rejects_power_conditions_and_reserved_bits() {
    let mut power_condition = cdb(0x1B);
    power_condition[4] = 0x10;
    assert_eq!(parse_cdb(&power_condition), Err(CdbError::InvalidField));

    let mut modifier = cdb(0x1B);
    modifier[3] = 0x01;
    assert_eq!(parse_cdb(&modifier), Err(CdbError::InvalidField));

    let mut reserved = cdb(0x1B);
    reserved[1] = 0x02;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));
    let mut reserved = cdb(0x1B);
    reserved[4] = 0x08;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));
}

#[test]
fn only_logical_block_access_commands_access_the_medium() {
    for parsed in [
        Cdb::Read6 { lba: 0, blocks: 1 },
        Cdb::Write12 {
            lba: 0,
            blocks: 1,
            fua: false,
        },
        Cdb::SynchronizeCache {
            lba: 0,
            blocks: 0,
            immed: false,
        },
        Cdb::Unmap {
            parameter_list_length: 0,
        },
    ] {
        assert!(parsed.accesses_medium(), "{parsed:?}");
    }
    for parsed in [Cdb::TestUnitReady, Cdb::ReadCapacity10] {
        assert!(!parsed.accesses_medium(), "{parsed:?}");
    }
}

#[test]
fn parses_prevent_allow_medium_removal() {
    let mut prevent = cdb(0x1E);
    prevent[4] = 1;
    let parsed = parse_cdb(&prevent).expect("prevent");
    assert_eq!(parsed, Cdb::PreventAllowMediumRemoval { prevent: true });
    assert_eq!(parsed.direction(), DataDirection::None);
    assert!(!parsed.accesses_medium());
    assert_eq!(
        parse_cdb(&cdb(0x1E)),
        Ok(Cdb::PreventAllowMediumRemoval { prevent: false })
    );
}

#[test]
fn prevent_allow_rejects_obsolete_values_and_reserved_bytes() {
    for value in [2, 3, 0x81] {
        let mut obsolete = cdb(0x1E);
        obsolete[4] = value;
        assert_eq!(parse_cdb(&obsolete), Err(CdbError::InvalidField));
    }
    let mut reserved = cdb(0x1E);
    reserved[2] = 1;
    assert_eq!(parse_cdb(&reserved), Err(CdbError::InvalidField));
}

#[test]
fn parses_write_and_verify_in_all_three_sizes() {
    let mut ten = cdb(0x2E);
    ten[1] = 0x02;
    ten[2..6].copy_from_slice(&7u32.to_be_bytes());
    ten[7..9].copy_from_slice(&2u16.to_be_bytes());
    let parsed = parse_cdb(&ten).expect("ten");
    assert_eq!(
        parsed,
        Cdb::WriteAndVerify {
            lba: 7,
            blocks: 2,
            byte_check: true,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::Out);
    assert!(parsed.accesses_medium());

    let mut twelve = cdb(0xAE);
    twelve[1] = 0x10;
    twelve[2..6].copy_from_slice(&7u32.to_be_bytes());
    twelve[6..10].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    assert_eq!(
        parse_cdb(&twelve),
        Ok(Cdb::WriteAndVerify {
            lba: 7,
            blocks: 0x0001_0000,
            byte_check: false,
        })
    );

    let mut sixteen = cdb(0x8E);
    sixteen[2..10].copy_from_slice(&0x1_0000_0000u64.to_be_bytes());
    sixteen[10..14].copy_from_slice(&3u32.to_be_bytes());
    assert_eq!(
        parse_cdb(&sixteen),
        Ok(Cdb::WriteAndVerify {
            lba: 0x1_0000_0000,
            blocks: 3,
            byte_check: false,
        })
    );
}

#[test]
fn write_and_verify_rejects_protection_and_reserved_values() {
    for opcode in [0x2E, 0xAE, 0x8E] {
        for flags in [0x20, 0x08, 0x04, 0x06] {
            let mut refused = cdb(opcode);
            refused[1] = flags;
            assert_eq!(
                parse_cdb(&refused),
                Err(CdbError::InvalidField),
                "opcode {opcode:#x} flags {flags:#x}"
            );
        }
    }
}

#[test]
fn parses_verify_in_all_three_sizes() {
    let mut ten = cdb(0x2F);
    ten[1] = 0x10;
    ten[2..6].copy_from_slice(&7u32.to_be_bytes());
    ten[6] = 0x3F;
    ten[7..9].copy_from_slice(&2u16.to_be_bytes());
    let parsed = parse_cdb(&ten).expect("ten");
    assert_eq!(
        parsed,
        Cdb::Verify {
            lba: 7,
            blocks: 2,
            byte_check: ByteCheck::None,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::None);
    assert!(parsed.accesses_medium());

    let mut twelve = cdb(0xAF);
    twelve[1] = 0x02;
    twelve[2..6].copy_from_slice(&7u32.to_be_bytes());
    twelve[6..10].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    let parsed = parse_cdb(&twelve).expect("twelve");
    assert_eq!(
        parsed,
        Cdb::Verify {
            lba: 7,
            blocks: 0x0001_0000,
            byte_check: ByteCheck::Range,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::Out);

    let mut sixteen = cdb(0x8F);
    sixteen[1] = 0x07;
    sixteen[2..10].copy_from_slice(&0x1_0000_0000u64.to_be_bytes());
    sixteen[10..14].copy_from_slice(&3u32.to_be_bytes());
    let parsed = parse_cdb(&sixteen).expect("sixteen");
    assert_eq!(
        parsed,
        Cdb::Verify {
            lba: 0x1_0000_0000,
            blocks: 3,
            byte_check: ByteCheck::OneBlock,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::Out);
}

#[test]
fn verify_rejects_protection_and_reserved_values() {
    for opcode in [0x2F, 0xAF, 0x8F] {
        for flags in [0x20, 0x80, 0x08, 0x04] {
            let mut refused = cdb(opcode);
            refused[1] = flags;
            assert_eq!(
                parse_cdb(&refused),
                Err(CdbError::InvalidField),
                "opcode {opcode:#x} flags {flags:#x}"
            );
        }
    }
}

#[test]
fn parses_format_unit() {
    let parsed = parse_cdb(&cdb(0x04)).expect("default format");
    assert_eq!(
        parsed,
        Cdb::FormatUnit {
            parameter_list: false,
            long_list: false,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::None);
    assert!(parsed.accesses_medium());

    let mut listed = cdb(0x04);
    listed[1] = 0x38;
    listed[2] = 0xFF;
    let parsed = parse_cdb(&listed).expect("listed format");
    assert_eq!(
        parsed,
        Cdb::FormatUnit {
            parameter_list: true,
            long_list: true,
        }
    );
    assert_eq!(parsed.direction(), DataDirection::Out);
}

#[test]
fn format_unit_rejects_protection_defect_formats_and_fast_format() {
    for (byte, value) in [
        (1, 0x40),
        (1, 0x80),
        (1, 0x01),
        (1, 0x05),
        (3, 1),
        (4, 1),
        (4, 2),
    ] {
        let mut refused = cdb(0x04);
        refused[byte] = value;
        assert_eq!(
            parse_cdb(&refused),
            Err(CdbError::InvalidField),
            "byte {byte} value {value:#x}"
        );
    }
}

#[test]
fn format_header_accepts_the_defaults() {
    let waits = Ok(FormatHeader { immed: false });
    assert_eq!(check_format_header(&[0; 4], false), waits);
    assert_eq!(check_format_header(&[0; 8], true), waits);
    // FOV with the options that need no defect list.
    assert_eq!(check_format_header(&[0, 0xF0, 0, 0], false), waits);
    // The obsolete and vendor specific bits mean nothing here.
    assert_eq!(check_format_header(&[0, 0x05, 0, 0], false), waits);
}

#[test]
fn format_header_reports_immed() {
    let answers_first = Ok(FormatHeader { immed: true });
    assert_eq!(check_format_header(&[0, 0x02, 0, 0], false), answers_first);
    assert_eq!(
        check_format_header(&[0, 0x02, 0, 0, 0, 0, 0, 0], true),
        answers_first
    );
    assert_eq!(check_format_header(&[0, 0xF2, 0, 0], false), answers_first);
}

#[test]
fn format_header_refuses_what_it_cannot_do() {
    let invalid = Err(SenseData::invalid_field_in_parameter_list());
    for short in [
        [0x01, 0, 0, 0],
        [0, 0x88, 0, 0],
        [0, 0x08, 0, 0],
        [0, 0x20, 0, 0],
        [0, 0, 0, 8],
    ] {
        assert_eq!(check_format_header(&short, false), invalid, "{short:?}");
    }
    for long in [
        [0, 0, 1, 0, 0, 0, 0, 0],
        [0, 0, 0, 0x10, 0, 0, 0, 0],
        [0, 0, 0, 0x01, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 8],
    ] {
        assert_eq!(check_format_header(&long, true), invalid, "{long:?}");
    }
    assert_eq!(
        check_format_header(&[0; 3], false),
        Err(SenseData::parameter_list_length_error())
    );
    assert_eq!(
        check_format_header(&[0; 4], true),
        Err(SenseData::parameter_list_length_error())
    );
}

fn assert_covers(ranges: &[UnmapRange], capacity: u64, granularity: u64) {
    let mut lba = 0;
    for range in ranges {
        assert_eq!(range.lba, lba);
        lba += u64::from(range.blocks);
    }
    assert_eq!(lba, capacity, "the LU is covered exactly");
    for range in &ranges[..ranges.len() - 1] {
        assert!(
            u64::from(range.blocks).is_multiple_of(granularity),
            "{range:?}"
        );
    }
}

#[test]
fn format_ranges_cover_the_lu_on_cluster_boundaries() {
    for (capacity, granularity) in [
        (1, 1),
        (255, 1),
        (256, 1),
        (257, 1),
        (1_000_000, 1),
        (1_000_000, 128),
        (1_000_003, 128),
        (129, 128),
        (127, 128),
    ] {
        let ranges = format_ranges(capacity, granularity);
        assert!(ranges.len() <= 257, "{} ranges", ranges.len());
        assert_covers(&ranges, capacity, granularity);
    }
}

#[test]
fn format_ranges_handle_more_blocks_than_one_range_can_carry() {
    let capacity = (u64::from(u32::MAX) + 1) * 4;
    let ranges = format_ranges(capacity, 1 << 16);
    assert_covers(&ranges, capacity, 1 << 16);
    assert!(ranges.len() <= 300, "{} ranges", ranges.len());
}

#[test]
fn format_ranges_of_nothing_is_empty() {
    assert!(format_ranges(0, 1).is_empty());
}

/// A CDB that parses for `opcode`, with its length, or None when riscsi does
/// not support the opcode.
fn supported_cdb(opcode: u8) -> Option<([u8; 16], usize)> {
    let mut bytes = cdb(opcode);
    match opcode {
        0x15 | 0x55 => bytes[1] = PF,
        0x9E => bytes[1] = SERVICE_ACTION_READ_CAPACITY16,
        0xA3 => bytes[1] = SERVICE_ACTION_REPORT_SUPPORTED_OPERATION_CODES,
        _ => {}
    }
    if let Err(CdbError::UnknownOpcode(_)) = parse_operation(&bytes) {
        return None;
    }
    assert!(
        parse_cdb(&bytes).is_ok(),
        "opcode {opcode:#04X} needs a valid CDB here"
    );
    let len = match opcode >> 5 {
        0 => 6,
        1 | 2 => 10,
        4 => 16,
        5 => 12,
        group => panic!("opcode {opcode:#04X} is in group {group}"),
    };
    let mut marked = bytes;
    marked[len - 1] = 0xA0;
    assert_eq!(control_byte(&marked), Some(0xA0), "opcode {opcode:#04X}");
    Some((bytes, len))
}

#[test]
fn naca_and_link_are_refused_on_every_supported_cdb() {
    let mut lengths = Vec::new();
    for opcode in 0..=u8::MAX {
        let Some((bytes, len)) = supported_cdb(opcode) else {
            continue;
        };
        if !lengths.contains(&len) {
            lengths.push(len);
        }
        for control in [NACA, LINK, NACA | LINK, 0xFF] {
            let mut refused = bytes;
            refused[len - 1] = control;
            assert_eq!(
                parse_cdb(&refused),
                Err(CdbError::InvalidField),
                "opcode {opcode:#04X}, CONTROL {control:#04X}"
            );
        }
    }
    lengths.sort_unstable();
    assert_eq!(lengths, [6, 10, 12, 16]);
}

#[test]
fn other_control_bits_are_ignored_except_by_test_unit_ready() {
    for opcode in 0..=u8::MAX {
        let Some((bytes, len)) = supported_cdb(opcode) else {
            continue;
        };
        let expected = if opcode == 0x00 {
            Err(CdbError::InvalidField)
        } else {
            parse_cdb(&bytes)
        };
        for control in [0x80, 0x40, 0x20, 0x10, 0x08, 0x02, 0xFA] {
            let mut ignored = bytes;
            ignored[len - 1] = control;
            assert_eq!(
                parse_cdb(&ignored),
                expected,
                "opcode {opcode:#04X}, CONTROL {control:#04X}"
            );
        }
    }
}

#[test]
fn read6_with_naca_is_refused_though_its_fields_are_valid() {
    let mut read = cdb(0x08);
    read[4] = 1;
    assert!(parse_cdb(&read).is_ok());
    read[5] = NACA;
    assert_eq!(parse_cdb(&read), Err(CdbError::InvalidField));
}

#[test]
fn parses_extended_copy_and_receive_copy_results() {
    let mut copy = cdb(0x83);
    copy[10..14].copy_from_slice(&0x0001_0203u32.to_be_bytes());
    assert_eq!(
        parse_cdb(&copy),
        Ok(Cdb::ExtendedCopy {
            parameter_list_length: 0x0001_0203,
        })
    );
    assert_eq!(parse_cdb(&copy).unwrap().direction(), DataDirection::Out);
    assert!(parse_cdb(&copy).unwrap().accesses_medium());

    let mut results = cdb(0x84);
    results[1] = 0x03;
    results[2] = 9;
    results[10..14].copy_from_slice(&1024u32.to_be_bytes());
    assert_eq!(
        parse_cdb(&results),
        Ok(Cdb::ReceiveCopyResults {
            service_action: 3,
            list_id: 9,
            allocation_length: 1024,
        })
    );
    let parsed = parse_cdb(&results).unwrap();
    assert_eq!(parsed.direction(), DataDirection::In);
    assert!(!parsed.accesses_medium());
}

/// SPC-3 tables 50 and 134: the reserved bytes, and NACA in CONTROL.
#[test]
fn copy_cdbs_refuse_reserved_fields() {
    for (opcode, byte, value) in [
        (0x83, 1, 0x01),
        (0x83, 9, 0x01),
        (0x83, 14, 0x01),
        (0x83, 15, 0x04),
        (0x84, 1, 0x20),
        (0x84, 3, 0x01),
        (0x84, 9, 0x01),
        (0x84, 14, 0x01),
        (0x84, 15, 0x04),
    ] {
        let mut bytes = cdb(opcode);
        bytes[byte] = value;
        assert_eq!(
            parse_cdb(&bytes),
            Err(CdbError::InvalidField),
            "{opcode:#04x} byte {byte}"
        );
    }
}

/// SPC-3 tables 101 and 102: each of the four service actions, and the
/// allocation length.
#[test]
fn parses_persistent_reserve_in_service_actions() {
    for (code, service_action) in [
        (0x00, PrinServiceAction::ReadKeys),
        (0x01, PrinServiceAction::ReadReservation),
        (0x02, PrinServiceAction::ReportCapabilities),
        (0x03, PrinServiceAction::ReadFullStatus),
    ] {
        let mut bytes = cdb(0x5E);
        bytes[1] = code;
        bytes[7..9].copy_from_slice(&0x1234u16.to_be_bytes());
        let parsed = parse_cdb(&bytes).unwrap();
        assert_eq!(
            parsed,
            Cdb::PersistentReserveIn {
                service_action,
                allocation_length: 0x1234
            }
        );
        assert_eq!(parsed.direction(), DataDirection::In);
        assert!(!parsed.accesses_medium());
    }
}

/// SPC-3 table 112: REGISTER and REGISTER AND IGNORE EXISTING KEY, whatever
/// SCOPE and TYPE say.
#[test]
fn parses_persistent_reserve_out_registers() {
    for (action, ignore_existing) in [(0x00, false), (0x06, true)] {
        let mut bytes = cdb(0x5F);
        bytes[1] = action;
        bytes[2] = 0x35;
        bytes[5..9].copy_from_slice(&24u32.to_be_bytes());
        let parsed = parse_cdb(&bytes).unwrap();
        assert_eq!(
            parsed,
            Cdb::PersistentReserveOut {
                action: ProutAction::Register { ignore_existing },
                parameter_list_length: 24,
            }
        );
        assert_eq!(parsed.direction(), DataDirection::Out);
        assert!(!parsed.accesses_medium());
    }
}

/// SPC-3 5.6.10.6: CLEAR ignores SCOPE and TYPE, an obsolete or reserved
/// one included.
#[test]
fn parses_persistent_reserve_out_clear() {
    for byte2 in [0x00, 0x01, 0x02, 0x35, 0xFF] {
        let mut bytes = cdb(0x5F);
        bytes[1] = 0x03;
        bytes[2] = byte2;
        bytes[5..9].copy_from_slice(&24u32.to_be_bytes());
        let parsed = parse_cdb(&bytes).unwrap();
        assert_eq!(
            parsed,
            Cdb::PersistentReserveOut {
                action: ProutAction::Clear,
                parameter_list_length: 24,
            },
            "byte 2 {byte2:#04x}"
        );
        assert_eq!(parsed.direction(), DataDirection::Out);
    }
}

/// SPC-3 tables 107 and 112: RESERVE and RELEASE with LU_SCOPE and each of
/// the six types.
#[test]
fn parses_persistent_reserve_out_reserve_and_release() {
    for code in [0x1, 0x3, 0x5, 0x6, 0x7, 0x8] {
        let kind = ReservationType::from_code(code).unwrap();
        assert_eq!(kind.code(), code);
        for (action, expected) in [
            (0x01, ProutAction::Reserve(kind)),
            (0x02, ProutAction::Release(kind)),
        ] {
            let mut bytes = cdb(0x5F);
            bytes[1] = action;
            bytes[2] = code;
            bytes[5..9].copy_from_slice(&24u32.to_be_bytes());
            let parsed = parse_cdb(&bytes).unwrap();
            assert_eq!(
                parsed,
                Cdb::PersistentReserveOut {
                    action: expected,
                    parameter_list_length: 24,
                }
            );
            assert_eq!(parsed.direction(), DataDirection::Out);
            assert!(!parsed.accesses_medium());
        }
    }
}

/// SPC-3 5.6.1 and table 107: a scope other than LU_SCOPE, and an obsolete
/// or reserved type, are INVALID FIELD IN CDB.
#[test]
fn reserve_and_release_refuse_other_scopes_and_types() {
    for action in [0x01, 0x02] {
        for byte2 in [0x00, 0x02, 0x04, 0x09, 0x0F, 0x11, 0x21, 0xF1] {
            let mut bytes = cdb(0x5F);
            bytes[1] = action;
            bytes[2] = byte2;
            assert_eq!(
                parse_cdb(&bytes),
                Err(CdbError::InvalidField),
                "action {action} byte 2 {byte2:#04x}"
            );
        }
    }
}

/// SPC-3 table 116 and 5.6.10.4.4: PREEMPT and PREEMPT AND ABORT parse
/// whatever SCOPE and TYPE say, and keep whether they name a reservation
/// they could take.
#[test]
fn parses_persistent_reserve_out_preempt() {
    for (service_action, abort) in [(0x04, false), (0x05, true)] {
        parses_preempt_with(service_action, abort);
    }
}

fn parses_preempt_with(service_action: u8, abort: bool) {
    for (byte2, expected) in [
        (0x01, ReservationType::from_code(0x1)),
        (0x03, ReservationType::from_code(0x3)),
        (0x08, ReservationType::from_code(0x8)),
        (0x00, None),
        (0x02, None),
        (0x09, None),
        (0x13, None),
        (0xF1, None),
    ] {
        let mut bytes = cdb(0x5F);
        bytes[1] = service_action;
        bytes[2] = byte2;
        bytes[5..9].copy_from_slice(&24u32.to_be_bytes());
        let parsed = parse_cdb(&bytes).unwrap();
        assert_eq!(
            parsed,
            Cdb::PersistentReserveOut {
                action: ProutAction::Preempt {
                    kind: expected,
                    abort,
                },
                parameter_list_length: 24,
            },
            "service action {service_action:#04x} byte 2 {byte2:#04x}"
        );
        assert_eq!(parsed.direction(), DataDirection::Out);
        assert!(!parsed.accesses_medium());
    }
}

/// The service actions not supported, the reserved ones among them, are
/// INVALID FIELD IN CDB.
#[test]
fn persistent_reserve_refuses_other_service_actions() {
    for action in 0x04..=0x1F {
        let mut bytes = cdb(0x5E);
        bytes[1] = action;
        assert_eq!(parse_cdb(&bytes), Err(CdbError::InvalidField), "{action}");
    }
    for action in 0x07..=0x1F {
        let mut bytes = cdb(0x5F);
        bytes[1] = action;
        bytes[2] = 0x01;
        assert_eq!(parse_cdb(&bytes), Err(CdbError::InvalidField), "{action}");
    }
}

/// SPC-3 tables 101 and 112: the reserved bytes, and NACA in CONTROL.
#[test]
fn persistent_reserve_refuses_reserved_fields() {
    for (opcode, byte, value) in [
        (0x5E, 1, 0x20),
        (0x5E, 2, 0x01),
        (0x5E, 6, 0x01),
        (0x5E, 9, 0x04),
        (0x5F, 1, 0x20),
        (0x5F, 3, 0x01),
        (0x5F, 4, 0x01),
        (0x5F, 9, 0x04),
    ] {
        let mut bytes = cdb(opcode);
        bytes[byte] = value;
        assert_eq!(
            parse_cdb(&bytes),
            Err(CdbError::InvalidField),
            "{opcode:#04x} byte {byte}"
        );
    }
}

fn rsoc(options: u8, opcode: u8, service_action: u16) -> [u8; 16] {
    let mut bytes = cdb(0xA3);
    bytes[1] = 0x0C;
    bytes[2] = options;
    bytes[3] = opcode;
    bytes[4..6].copy_from_slice(&service_action.to_be_bytes());
    bytes[6..10].copy_from_slice(&4096u32.to_be_bytes());
    bytes
}

#[test]
fn parses_report_supported_operation_codes() {
    assert_eq!(
        parse_cdb(&rsoc(0x80, 0x28, 0x1234)),
        Ok(Cdb::ReportSupportedOperationCodes {
            reporting: Reporting::All,
            timeouts: true,
            allocation_length: 4096,
        })
    );
    assert_eq!(
        parse_cdb(&rsoc(0x01, 0x28, 0x1234)),
        Ok(Cdb::ReportSupportedOperationCodes {
            reporting: Reporting::OperationCode(0x28),
            timeouts: false,
            allocation_length: 4096,
        })
    );
    assert_eq!(
        parse_cdb(&rsoc(0x02, 0x9E, 0x0010)),
        Ok(Cdb::ReportSupportedOperationCodes {
            reporting: Reporting::ServiceAction {
                opcode: 0x9E,
                service_action: 0x10,
            },
            timeouts: false,
            allocation_length: 4096,
        })
    );
    assert_eq!(
        parse_cdb(&rsoc(0x83, 0x5E, 0x0003)),
        Ok(Cdb::ReportSupportedOperationCodes {
            reporting: Reporting::OperationCodeAndServiceAction {
                opcode: 0x5E,
                service_action: 0x03,
            },
            timeouts: true,
            allocation_length: 4096,
        })
    );
    assert_eq!(
        Cdb::ReportSupportedOperationCodes {
            reporting: Reporting::All,
            timeouts: false,
            allocation_length: 0,
        }
        .direction(),
        DataDirection::In
    );
}

#[test]
fn report_supported_operation_codes_refuses_reserved_values() {
    for options in [0x04, 0x05, 0x06, 0x07, 0x08, 0x40] {
        assert_eq!(
            parse_cdb(&rsoc(options, 0, 0)),
            Err(CdbError::InvalidField),
            "options {options:#04x}"
        );
    }
    let mut reserved_byte_1 = rsoc(0, 0, 0);
    reserved_byte_1[1] |= 0x20;
    assert_eq!(parse_cdb(&reserved_byte_1), Err(CdbError::InvalidField));
    let mut reserved_byte_10 = rsoc(0, 0, 0);
    reserved_byte_10[10] = 0x01;
    assert_eq!(parse_cdb(&reserved_byte_10), Err(CdbError::InvalidField));
}

#[test]
fn another_maintenance_in_service_action_is_an_invalid_field() {
    for action in [0x00, 0x05, 0x0A, 0x0B, 0x0D, 0x0E, 0x0F, 0x1F] {
        let mut bytes = cdb(0xA3);
        bytes[1] = action;
        assert_eq!(
            parse_cdb(&bytes),
            Err(CdbError::InvalidField),
            "{action:#04x}"
        );
    }
}

/// SPC-3 clause 1 c and d make RESERVE and RELEASE obsolete, and riscsi
/// runs neither form (ADR-0121).
#[test]
fn reserve_and_release_are_unknown() {
    for opcode in [0x16, 0x17, 0x56, 0x57] {
        assert_eq!(
            parse_cdb(&cdb(opcode)),
            Err(CdbError::UnknownOpcode(opcode)),
            "{opcode:#04x}"
        );
    }
}

/// riscsi cannot make erased data unrecoverable from the storage under an
/// image, so it runs no SANITIZE service action (ADR-0122).
#[test]
fn sanitize_is_unknown() {
    for service_action in [0x01, 0x02, 0x03, 0x1F] {
        let mut sanitize = cdb(0x48);
        sanitize[1] = service_action;
        assert_eq!(
            parse_cdb(&sanitize),
            Err(CdbError::UnknownOpcode(0x48)),
            "{service_action:#04x}"
        );
    }
}
