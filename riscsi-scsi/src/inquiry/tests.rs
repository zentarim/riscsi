use super::*;

/// The TPGT of the target port the commands come through.
const TPGT: u16 = 1;

fn thin_lun() -> DataLunVpd {
    DataLunVpd {
        removable: false,
        thin: true,
        max_write_same_blocks: 2048,
        max_compare_and_write_blocks: 200,
        max_transfer_blocks: 512,
        unmap_granularity_blocks: 0,
        rotation_rate: 0,
    }
}

#[test]
fn block_limits_report_write_same() {
    let InquiryData::Page(limits) = build_inquiry(
        0,
        false,
        &InquiryIdentityDefaults::default(),
        1,
        "iqn.t",
        true,
        0xB0,
        Some(thin_lun()),
        1,
        TPGT,
    ) else {
        panic!("expected a page");
    };
    assert_eq!(limits[4], 0x01, "WSNZ");
    assert_eq!(limits[5], 200, "MAXIMUM COMPARE AND WRITE LENGTH");
    assert_eq!(limits[36..44], 2048u64.to_be_bytes());
}

fn block_limits_of(data_lun: DataLunVpd) -> Vec<u8> {
    let InquiryData::Page(limits) = build_inquiry(
        0,
        false,
        &InquiryIdentityDefaults::default(),
        1,
        "iqn.t",
        true,
        0xB0,
        Some(data_lun),
        1,
        TPGT,
    ) else {
        panic!("expected a page");
    };
    limits
}

#[test]
fn block_limits_report_the_unmap_granularity_from_lba_0() {
    let limits = block_limits_of(DataLunVpd {
        unmap_granularity_blocks: 128,
        ..thin_lun()
    });
    assert_eq!(
        limits[28..32],
        128u32.to_be_bytes(),
        "OPTIMAL UNMAP GRANULARITY"
    );
    assert_eq!(limits[32], 0x80, "UGAVALID, alignment high bits 0");
    assert_eq!(limits[33..36], [0; 3], "UNMAP GRANULARITY ALIGNMENT 0");
}

#[test]
fn block_limits_report_no_unmap_granularity_unless_thin_and_set() {
    for data_lun in [
        thin_lun(),
        DataLunVpd {
            thin: false,
            unmap_granularity_blocks: 128,
            ..thin_lun()
        },
    ] {
        assert_eq!(block_limits_of(data_lun)[28..36], [0; 8], "{data_lun:?}");
    }
}

#[test]
fn block_limits_report_the_transfer_limit_alone() {
    let InquiryData::Page(limits) = build_inquiry(
        0,
        false,
        &InquiryIdentityDefaults::default(),
        1,
        "iqn.t",
        true,
        0xB0,
        Some(thin_lun()),
        1,
        TPGT,
    ) else {
        panic!("expected a page");
    };
    assert_eq!(
        limits[8..12],
        512u32.to_be_bytes(),
        "MAXIMUM TRANSFER LENGTH"
    );
    assert_eq!(limits[6..8], [0, 0], "OPTIMAL TRANSFER LENGTH GRANULARITY");
    assert_eq!(limits[12..16], [0; 4], "OPTIMAL TRANSFER LENGTH");
    assert_eq!(limits[16..20], [0; 4], "MAXIMUM PREFETCH LENGTH");
}

#[test]
fn a_fully_provisioned_lun_reports_no_provisioning_support() {
    let InquiryData::Page(provisioning) = build_inquiry(
        0,
        false,
        &InquiryIdentityDefaults::default(),
        1,
        "iqn.t",
        true,
        0xB2,
        Some(DataLunVpd {
            removable: false,
            thin: false,
            max_write_same_blocks: 2048,
            max_compare_and_write_blocks: 200,
            max_transfer_blocks: 512,
            unmap_granularity_blocks: 0,
            rotation_rate: 0,
        }),
        1,
        TPGT,
    ) else {
        panic!("expected a page");
    };
    assert_eq!(provisioning[5], 0, "no LBPU, LBPWS or LBPWS10");
    assert_eq!(provisioning[6], 0, "not thin");
}

#[test]
fn defaults_match_adr_0019() {
    let defaults = InquiryIdentityDefaults::default();
    assert_eq!(defaults.vendor, "RISCSI");
    assert_eq!(defaults.product_block, "BLOCK");
    assert_eq!(defaults.product_admin, "ADMIN");
    assert_eq!(defaults.revision, "0001");
}

#[test]
fn product_for_lun_selects_admin_on_lun0() {
    let defaults = InquiryIdentityDefaults::default();
    assert_eq!(defaults.product_for_lun(0), "ADMIN");
    assert_eq!(defaults.product_for_lun(1), "BLOCK");
}

fn standard_data(
    peripheral: u8,
    not_supported: bool,
    lun: u64,
    data_lun: Option<DataLunVpd>,
    iscsi_protocol_level: u8,
) -> Vec<u8> {
    let defaults = InquiryIdentityDefaults::default();
    let InquiryData::Page(page) = build_inquiry(
        peripheral,
        not_supported,
        &defaults,
        lun,
        "iqn.t",
        false,
        0,
        data_lun,
        iscsi_protocol_level,
        TPGT,
    ) else {
        panic!("page");
    };
    page
}

/// The eight VERSION DESCRIPTOR fields, bytes 58 to 73.
fn descriptors(page: &[u8]) -> Vec<u16> {
    page[58..74]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect()
}

#[test]
fn standard_inquiry_is_74_bytes_spc3() {
    let page = standard_data(0x0C, false, 0, None, 1);
    assert_eq!(page.len(), 74);
    assert_eq!(page.len(), STANDARD_INQUIRY_LEN);
    assert_eq!(page[0], 0x0C);
    assert_eq!(page[1], 0x00, "LUN 0 is not removable");
    assert_eq!(page[2], 0x05);
    assert_eq!(page[3], 0x02);
    assert_eq!(page[4], 69, "ADDITIONAL LENGTH");
    assert_eq!(page[7], 0x02);
    assert_eq!(&page[8..16], b"RISCSI  ");
    assert_eq!(&page[16..32], b"ADMIN           ");
    assert_eq!(&page[32..36], b"0001");
    assert_eq!(page[36..58], [0; 22], "vendor specific and reserved bytes");
}

#[test]
fn a_data_lun_claims_sam3_iscsi_spc3_and_sbc3() {
    let page = standard_data(0, false, 1, Some(thin_lun()), 1);
    assert_eq!(
        descriptors(&page),
        [0x0060, 0x0961, 0x0300, 0x04C0, 0, 0, 0, 0]
    );
}

#[test]
fn a_data_lun_without_a_medium_still_claims_sbc3() {
    let page = standard_data(0, false, 1, Some(DataLunVpd::default()), 1);
    assert_eq!(descriptors(&page)[3], 0x04C0);
}

#[test]
fn lun0_claims_no_device_type_command_set() {
    let page = standard_data(0x0C, false, 0, None, 1);
    assert_eq!(descriptors(&page), [0x0060, 0x0961, 0x0300, 0, 0, 0, 0, 0]);
}

#[test]
fn a_missing_lun_claims_what_lun0_claims() {
    let page = standard_data(0, true, 9, None, 1);
    assert_eq!(page[0], PERIPHERAL_NOT_SUPPORTED);
    assert_eq!(descriptors(&page), [0x0060, 0x0961, 0x0300, 0, 0, 0, 0, 0]);
}

#[test]
fn the_iscsi_descriptor_follows_the_agreed_protocol_level() {
    let level0 = standard_data(0, false, 1, Some(thin_lun()), 0);
    assert_eq!(descriptors(&level0)[1], 0x0960, "no version claimed");
    let level1 = standard_data(0, false, 1, Some(thin_lun()), 1);
    assert_eq!(descriptors(&level1)[1], 0x0961, "RFC 7143");
}

#[test]
fn vpd_pages_use_the_logical_unit_scsi_name() {
    let defaults = InquiryIdentityDefaults::default();
    let name = logical_unit_scsi_name("iqn.1993-08.org.debian:target", 1);
    assert_eq!(name, "iqn.1993-08.org.debian:target,L,0x0000000000000001");

    let InquiryData::Page(supported) = build_inquiry(
        0,
        false,
        &defaults,
        1,
        "iqn.t",
        true,
        0x00,
        Some(DataLunVpd::default()),
        1,
        TPGT,
    ) else {
        panic!("supported pages");
    };
    assert_eq!(
        supported,
        vec![0x00, 0x00, 0x00, 0x06, 0x00, 0x80, 0x83, 0xB0, 0xB1, 0xB2]
    );

    let InquiryData::Page(serial) =
        build_inquiry(0, false, &defaults, 1, "iqn.t", true, 0x80, None, 1, TPGT)
    else {
        panic!("serial");
    };
    let expected = logical_unit_scsi_name("iqn.t", 1);
    assert_eq!(serial[3] as usize, expected.len());
    assert_eq!(&serial[4..], expected.as_bytes());

    let InquiryData::Page(ident) =
        build_inquiry(0, true, &defaults, 1, "iqn.t", true, 0x83, None, 1, TPGT)
    else {
        panic!("identification");
    };
    assert_eq!(ident[0], PERIPHERAL_NOT_SUPPORTED);
    assert_eq!(ident[1], 0x83);
    assert_eq!(ident[4], (5 << 4) | 3);
    assert_eq!(ident[5], 0x80 | 0x08);
    assert_eq!(&ident[8..8 + expected.len()], expected.as_bytes());

    let InquiryData::Page(limits) = build_inquiry(
        0,
        false,
        &defaults,
        1,
        "iqn.t",
        true,
        0xB0,
        Some(DataLunVpd::default()),
        1,
        TPGT,
    ) else {
        panic!("block limits");
    };
    assert_eq!(limits[1], 0xB0);
    assert_eq!(&limits[20..28], &[0u8; 8]);

    assert_eq!(
        build_inquiry(
            0x0C, false, &defaults, 0, "iqn.t", true, 0xB0, None, 1, TPGT
        ),
        InquiryData::InvalidField
    );
    assert_eq!(
        build_inquiry(
            0x0C, false, &defaults, 0, "iqn.t", true, 0xB1, None, 1, TPGT
        ),
        InquiryData::InvalidField
    );
    assert_eq!(
        build_inquiry(
            0x0C, false, &defaults, 0, "iqn.t", true, 0xB2, None, 1, TPGT
        ),
        InquiryData::InvalidField
    );
}

#[test]
fn every_data_lun_reports_vbuls() {
    let defaults = InquiryIdentityDefaults::default();
    for data_lun in [DataLunVpd::default(), thin_lun()] {
        let InquiryData::Page(page) = build_inquiry(
            0,
            false,
            &defaults,
            1,
            "iqn.t",
            true,
            0xB1,
            Some(data_lun),
            1,
            TPGT,
        ) else {
            panic!("block device characteristics");
        };
        assert_eq!(page[7] & 0xF0, 0, "WABEREQ and WACEREQ (ADR-0122)");
        let mut expected = vec![0u8; 64];
        expected[1] = 0xB1;
        expected[3] = 0x3C;
        expected[8] = 0x01;
        assert_eq!(page, expected);
    }
}

/// MEDIUM ROTATION RATE is the Block Device's (ADR-0133).
#[test]
fn block_device_characteristics_report_the_rotation_rate() {
    for rate in [1u16, 7200] {
        let data_lun = DataLunVpd {
            rotation_rate: rate,
            ..thin_lun()
        };
        let InquiryData::Page(page) = build_inquiry(
            0,
            false,
            &InquiryIdentityDefaults::default(),
            1,
            "iqn.t",
            true,
            0xB1,
            Some(data_lun),
            1,
            TPGT,
        ) else {
            panic!("block device characteristics");
        };
        assert_eq!(page[4..6], rate.to_be_bytes(), "MEDIUM ROTATION RATE");
        assert_eq!(page[8], 0x01, "VBULS");
    }
}

#[test]
fn thin_data_lun_advertises_unmap() {
    let defaults = InquiryIdentityDefaults::default();
    let InquiryData::Page(limits) = build_inquiry(
        0,
        false,
        &defaults,
        1,
        "iqn.t",
        true,
        0xB0,
        Some(thin_lun()),
        1,
        TPGT,
    ) else {
        panic!("block limits");
    };
    assert_eq!(&limits[20..24], &u32::MAX.to_be_bytes());
    assert_eq!(
        &limits[24..28],
        &crate::MAX_UNMAP_BLOCK_DESCRIPTOR_COUNT.to_be_bytes()
    );

    let InquiryData::Page(provisioning) = build_inquiry(
        0,
        false,
        &defaults,
        1,
        "iqn.t",
        true,
        0xB2,
        Some(thin_lun()),
        1,
        TPGT,
    ) else {
        panic!("logical block provisioning");
    };
    assert_eq!(provisioning[5], 0xE4, "LBPU, LBPWS, LBPWS10 and LBPRZ");
    assert_eq!(provisioning[6], 0x02);

    let InquiryData::Page(quiet) = build_inquiry(
        0,
        false,
        &defaults,
        1,
        "iqn.t",
        true,
        0xB2,
        Some(DataLunVpd::default()),
        1,
        TPGT,
    ) else {
        panic!("logical block provisioning");
    };
    assert_eq!(&quiet[4..], &[0, 0, 0, 0]);
}

/// libiscsi's `BlockLimits` skips this check on a fully provisioned LUN.
#[test]
fn a_fully_provisioned_lun_reports_no_unmap_limits() {
    let full = DataLunVpd {
        thin: false,
        ..thin_lun()
    };
    let InquiryData::Page(limits) = build_inquiry(
        0,
        false,
        &InquiryIdentityDefaults::default(),
        1,
        "iqn.t",
        true,
        0xB0,
        Some(full),
        1,
        TPGT,
    ) else {
        panic!("block limits");
    };
    assert_eq!(limits[20..24], [0; 4], "MAXIMUM UNMAP LBA COUNT");
    assert_eq!(
        limits[24..28],
        [0; 4],
        "MAXIMUM UNMAP BLOCK DESCRIPTOR COUNT"
    );
}

#[test]
fn a_removable_data_lun_sets_rmb() {
    let defaults = InquiryIdentityDefaults::default();
    let removable = DataLunVpd {
        removable: true,
        ..DataLunVpd::default()
    };
    for (data_lun, rmb) in [(Some(removable), 0x80), (Some(DataLunVpd::default()), 0x00)] {
        let InquiryData::Page(page) =
            build_inquiry(0, false, &defaults, 1, "iqn.t", false, 0, data_lun, 1, TPGT)
        else {
            panic!("page");
        };
        assert_eq!(page[1], rmb);
    }
}

/// FNV-1a 128 of the logical unit SCSI name, computed outside riscsi: the
/// designator must never change, or every host sees a new LU.
#[test]
fn lu_designator_is_the_fnv1a_128_hash_of_the_scsi_name() {
    assert_eq!(
        logical_unit_designator("iqn.t", 1),
        [
            0x57, 0x33, 0x70, 0x2c, 0x22, 0x53, 0x09, 0x3c, 0x84, 0xf3, 0xe4, 0x5f, 0x1c, 0xac,
            0x27, 0xd4,
        ]
    );
    assert_ne!(
        logical_unit_designator("iqn.t", 1),
        logical_unit_designator("iqn.t", 2)
    );
    assert_ne!(
        logical_unit_designator("iqn.t", 1),
        logical_unit_designator("iqn.u", 1)
    );
}

#[test]
fn a_data_lun_reports_its_designator_after_its_scsi_name() {
    let name = logical_unit_scsi_name("iqn.t", 1);
    for data_lun in [thin_lun(), DataLunVpd::default()] {
        let InquiryData::Page(ident) = build_inquiry(
            0,
            false,
            &InquiryIdentityDefaults::default(),
            1,
            "iqn.t",
            true,
            0x83,
            Some(data_lun),
            1,
            TPGT,
        ) else {
            panic!("identification");
        };
        let designator = 8 + padded_name_len(&name);
        assert_eq!(
            usize::from(u16::from_be_bytes(ident[2..4].try_into().unwrap())),
            ident.len() - 4
        );
        assert_eq!(&ident[8..8 + name.len()], name.as_bytes());
        assert_eq!(ident[designator], 0x01, "binary, no protocol identifier");
        assert_eq!(ident[designator + 1], 0x00, "logical unit, vendor specific");
        assert_eq!(usize::from(ident[designator + 3]), LU_DESIGNATOR_LEN);
        assert_eq!(
            ident[designator + 4..designator + 4 + LU_DESIGNATOR_LEN],
            logical_unit_designator("iqn.t", 1)
        );
    }
}

#[test]
fn only_a_data_lun_reports_a_designator() {
    for (lun, not_supported) in [(0, false), (5, true)] {
        let InquiryData::Page(ident) = build_inquiry(
            0,
            not_supported,
            &InquiryIdentityDefaults::default(),
            lun,
            "iqn.t",
            true,
            0x83,
            None,
            1,
            TPGT,
        ) else {
            panic!("identification");
        };
        let name = logical_unit_scsi_name("iqn.t", lun);
        assert_eq!(
            ident.len(),
            8 + padded_name_len(&name) + target_port_len("iqn.t")
        );
    }
}

/// SPC-3 7.6.3.11: a SCSI name string ends in at least one null and is
/// padded with nulls to a multiple of four bytes, which its length counts.
#[test]
fn the_scsi_name_string_is_null_terminated_and_padded_to_four_bytes() {
    for target in ["iqn.t", "iqn.ta", "iqn.tar", "iqn.targ"] {
        let name = logical_unit_scsi_name(target, 0);
        let InquiryData::Page(ident) = build_inquiry(
            0x0C,
            false,
            &InquiryIdentityDefaults::default(),
            0,
            target,
            true,
            0x83,
            None,
            1,
            TPGT,
        ) else {
            panic!("identification");
        };
        let len = usize::from(ident[7]);
        assert_eq!(len % 4, 0, "{target}");
        assert!(len > name.len(), "{target}: no terminating null");
        assert_eq!(&ident[8..8 + name.len()], name.as_bytes());
        assert!(ident[8 + name.len()..8 + len].iter().all(|&byte| byte == 0));
        assert_eq!(ident.len(), 8 + len + target_port_len(target));
    }
}

/// SPC-3 7.6.3: after the logical unit's designators, the target port the
/// command came through: its relative target port identifier, which is its
/// TPGT, then its SCSI name string `TargetName,t,0x<TPGT>` (RFC 7143 4.4.2),
/// both with PIV and protocol identifier iSCSI. The page length counts them.
#[test]
fn every_lun_reports_the_target_port_it_was_asked_through() {
    for (lun, data_lun) in [(0, None), (1, Some(DataLunVpd::default()))] {
        let InquiryData::Page(ident) = build_inquiry(
            0,
            false,
            &InquiryIdentityDefaults::default(),
            lun,
            "iqn.t",
            true,
            0x83,
            data_lun,
            1,
            0x0102,
        ) else {
            panic!("identification");
        };
        assert_eq!(
            usize::from(u16::from_be_bytes([ident[2], ident[3]])),
            ident.len() - 4
        );
        let port_name = target_port_scsi_name("iqn.t", 0x0102);
        assert_eq!(port_name, "iqn.t,t,0x0102");
        let port = ident.len() - target_port_len("iqn.t");
        assert_eq!(
            &ident[port..port + 8],
            &[0x51, 0x94, 0x00, 0x04, 0x00, 0x00, 0x01, 0x02],
            "iSCSI binary, PIV, target port, relative target port {lun}"
        );
        let name = port + 8;
        assert_eq!(&ident[name..name + 2], &[0x53, 0x98], "target port name");
        assert_eq!(usize::from(ident[name + 3]), padded_name_len(&port_name));
        assert_eq!(
            &ident[name + 4..name + 4 + port_name.len()],
            port_name.as_bytes()
        );
        assert!(
            ident[name + 4 + port_name.len()..]
                .iter()
                .all(|&byte| byte == 0)
        );
    }
}

/// The bytes the two target port designators take for a Target named
/// `target`.
fn target_port_len(target: &str) -> usize {
    8 + 4 + padded_name_len(&target_port_scsi_name(target, TPGT))
}

/// The length of `name` as a SCSI name string: with its terminating null,
/// rounded up to a multiple of four.
fn padded_name_len(name: &str) -> usize {
    (name.len() + 1).next_multiple_of(4)
}

/// SPC-3 6.4.2: 3PC, byte 5 bit 3. A data LUN is a copy manager; LUN 0 and a
/// LUN number with no logical unit are not.
#[test]
fn only_a_data_lun_sets_3pc() {
    assert_eq!(
        standard_data(0, false, 1, Some(DataLunVpd::default()), 1)[5],
        0x08
    );
    assert_eq!(standard_data(0x0C, false, 0, None, 1)[5], 0x00);
    assert_eq!(standard_data(0, true, 5, None, 1)[5], 0x00);
}
