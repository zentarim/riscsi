use super::*;

fn list(reservation_key: u64, service_action_key: u64, flags: u8) -> [u8; 24] {
    let mut list = [0u8; 24];
    list[0..8].copy_from_slice(&reservation_key.to_be_bytes());
    list[8..16].copy_from_slice(&service_action_key.to_be_bytes());
    list[20] = flags;
    list
}

#[test]
fn reads_both_keys() {
    assert_eq!(
        parse_register_list(&list(0x0102_0304_0506_0708, 0x1112_1314_1516_1718, 0)),
        Ok(RegisterList {
            reservation_key: 0x0102_0304_0506_0708,
            service_action_key: 0x1112_1314_1516_1718,
            all_target_ports: false,
        })
    );
}

/// SPC-3 table 114: ALL_TG_PT is read, and the obsolete bytes are ignored.
#[test]
fn accepts_all_target_ports_and_obsolete_bytes() {
    let mut bytes = list(0, 7, 0x04);
    bytes[16..20].fill(0xFF);
    bytes[22..24].fill(0xFF);
    assert_eq!(
        parse_register_list(&bytes),
        Ok(RegisterList {
            reservation_key: 0,
            service_action_key: 7,
            all_target_ports: true,
        })
    );
}

/// SPEC_I_PT, APTPL and the reserved bits of bytes 20 and 21.
#[test]
fn refuses_what_it_does_not_support() {
    for (byte, value) in [(20, 0x08), (20, 0x01), (20, 0x02), (20, 0x10), (21, 0x01)] {
        let mut bytes = list(0, 7, 0);
        bytes[byte] = value;
        assert_eq!(
            parse_register_list(&bytes),
            Err(SenseData::invalid_field_in_parameter_list()),
            "byte {byte} value {value:#04x}"
        );
    }
}

#[test]
fn a_short_list_is_a_length_error() {
    assert_eq!(
        parse_register_list(&list(0, 7, 0)[..23]),
        Err(SenseData::parameter_list_length_error())
    );
}

/// SPC-3 table 103: each key once per registration, duplicates included.
#[test]
fn read_keys_lists_every_key() {
    let data = read_keys_data(0x0A0B_0C0D, [5, 5, 0x0102_0304_0506_0708]);
    assert_eq!(data.len(), 8 + 24);
    assert_eq!(data[0..4], [0x0A, 0x0B, 0x0C, 0x0D]);
    assert_eq!(data[4..8], 24u32.to_be_bytes());
    assert_eq!(data[8..16], 5u64.to_be_bytes());
    assert_eq!(data[16..24], 5u64.to_be_bytes());
    assert_eq!(data[24..32], 0x0102_0304_0506_0708u64.to_be_bytes());
}

#[test]
fn read_keys_with_no_registration_is_its_header() {
    assert_eq!(read_keys_data(3, []), [0, 0, 0, 3, 0, 0, 0, 0]);
}

/// SPC-3 table 104: no persistent reservation is held.
#[test]
fn read_reservation_with_none_held_is_its_header() {
    assert_eq!(
        read_reservation_data(0x0102_0304, None),
        [1, 2, 3, 4, 0, 0, 0, 0]
    );
}

/// SPC-3 table 105: the holder's key, LU_SCOPE and the type.
#[test]
fn read_reservation_reports_the_holder_key_and_type() {
    let data = read_reservation_data(
        9,
        Some((0x1122_3344_5566_7788, ReservationType::ExclusiveAccess)),
    );
    assert_eq!(data.len(), 24);
    assert_eq!(data[0..4], 9u32.to_be_bytes());
    assert_eq!(data[4..8], 16u32.to_be_bytes());
    assert_eq!(data[8..16], 0x1122_3344_5566_7788u64.to_be_bytes());
    assert_eq!(data[16..21], [0; 5]);
    assert_eq!(data[21], 0x03, "LU_SCOPE and Exclusive Access");
    assert_eq!(data[22..24], [0, 0]);
}

/// SPC-3 5.6.9: an All Registrants type reports a key of zero.
#[test]
fn read_reservation_of_all_registrants_reports_key_zero() {
    let data = read_reservation_data(1, Some((5, ReservationType::WriteExclusiveAllRegistrants)));
    assert_eq!(data[8..16], [0; 8]);
    assert_eq!(data[21], 0x07);
}

/// SPC-3 tables 108 and 109: ATP_C, and TMV over all six types.
#[test]
fn report_capabilities_reports_all_target_ports_and_six_types() {
    let data = report_capabilities_data();
    assert_eq!(u16::from_be_bytes([data[0], data[1]]), 8);
    assert_eq!(data[2], 0x04, "ATP_C alone, no CRH, SIP_C or PTPL_C");
    assert_eq!(data[3], 0x80, "TMV, no PTPL_A, ALLOW COMMANDS zero");
    assert_eq!(data[4], 0xEA, "WR_EX_AR, EX_AC_RO, WR_EX_RO, EX_AC, WR_EX");
    assert_eq!(data[5], 0x01, "EX_AC_AR");
    assert_eq!(data[6..8], [0, 0]);
}

/// SPC-3 table 116: only RESERVATION KEY is read, and SPEC_I_PT, ALL_TG_PT,
/// APTPL, SERVICE ACTION RESERVATION KEY and the obsolete bytes are ignored.
#[test]
fn reservation_list_reads_only_the_reservation_key() {
    let mut bytes = list(0x0102_0304_0506_0708, 0xFFFF, 0x08 | 0x04 | 0x01);
    bytes[16..20].fill(0xFF);
    bytes[22..24].fill(0xFF);
    assert_eq!(parse_reservation_list(&bytes), Ok(0x0102_0304_0506_0708));
}

#[test]
fn reservation_list_refuses_reserved_bits_and_a_short_list() {
    for (byte, value) in [(20, 0x02), (20, 0x10), (20, 0x80), (21, 0x01)] {
        let mut bytes = list(1, 0, 0);
        bytes[byte] = value;
        assert_eq!(
            parse_reservation_list(&bytes),
            Err(SenseData::invalid_field_in_parameter_list()),
            "byte {byte} value {value:#04x}"
        );
    }
    assert_eq!(
        parse_reservation_list(&list(1, 0, 0)[..23]),
        Err(SenseData::parameter_list_length_error())
    );
}

/// SPC-3 table 116: PREEMPT reads both keys, and SPEC_I_PT, ALL_TG_PT,
/// APTPL and the obsolete bytes are ignored.
#[test]
fn preempt_list_reads_both_keys_and_ignores_the_flags() {
    let mut bytes = list(
        0x0102_0304_0506_0708,
        0x1112_1314_1516_1718,
        0x08 | 0x04 | 0x01,
    );
    bytes[16..20].fill(0xFF);
    bytes[22..24].fill(0xFF);
    assert_eq!(
        parse_preempt_list(&bytes),
        Ok(PreemptList {
            reservation_key: 0x0102_0304_0506_0708,
            service_action_key: 0x1112_1314_1516_1718,
        })
    );
}

#[test]
fn preempt_list_refuses_reserved_bits_and_a_short_list() {
    for (byte, value) in [(20, 0x02), (20, 0x10), (20, 0x80), (21, 0x01)] {
        let mut bytes = list(1, 2, 0);
        bytes[byte] = value;
        assert_eq!(
            parse_preempt_list(&bytes),
            Err(SenseData::invalid_field_in_parameter_list()),
            "byte {byte} value {value:#04x}"
        );
    }
    assert_eq!(
        parse_preempt_list(&list(1, 2, 0)[..23]),
        Err(SenseData::parameter_list_length_error())
    );
}

/// SPC-3 table 107: six types, the rest obsolete or reserved.
#[test]
fn reservation_types_and_what_they_exclude() {
    use ReservationType::*;
    let kinds: Vec<_> = (0..=0x0F).filter_map(ReservationType::from_code).collect();
    assert_eq!(
        kinds,
        [
            WriteExclusive,
            ExclusiveAccess,
            WriteExclusiveRegistrantsOnly,
            ExclusiveAccessRegistrantsOnly,
            WriteExclusiveAllRegistrants,
            ExclusiveAccessAllRegistrants,
        ]
    );
    for kind in kinds {
        assert_eq!(ReservationType::from_code(kind.code()), Some(kind));
    }
    assert_eq!(WriteExclusive.excludes(), Excluded::Writes);
    assert_eq!(WriteExclusiveRegistrantsOnly.excludes(), Excluded::Writes);
    assert_eq!(WriteExclusiveAllRegistrants.excludes(), Excluded::Writes);
    assert_eq!(ExclusiveAccess.excludes(), Excluded::ReadsAndWrites);
    assert_eq!(
        ExclusiveAccessRegistrantsOnly.excludes(),
        Excluded::ReadsAndWrites
    );
    assert_eq!(
        ExclusiveAccessAllRegistrants.excludes(),
        Excluded::ReadsAndWrites
    );
    assert!(!WriteExclusive.admits_registrants() && !ExclusiveAccess.admits_registrants());
    assert!(WriteExclusiveRegistrantsOnly.is_registrants_only());
    assert!(!WriteExclusiveAllRegistrants.is_registrants_only());
    assert!(ExclusiveAccessAllRegistrants.is_all_registrants());
    assert!(ExclusiveAccessAllRegistrants.admits_registrants());
}

fn command(opcode: u8, byte1: u8, byte4: u8) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = opcode;
    cdb[1] = byte1;
    cdb[4] = byte4;
    cdb
}

const WRITES: Restriction = Restriction {
    excluded: Some(Excluded::Writes),
    registered: false,
};
const ACCESS: Restriction = Restriction {
    excluded: Some(Excluded::ReadsAndWrites),
    registered: false,
};
/// A registered I_T nexus under a Registrants Only type.
const REGISTRANT: Restriction = Restriction {
    excluded: None,
    registered: true,
};

/// SPC-3 table 31 and SBC-3 table 5: the commands every type allows.
#[test]
fn some_commands_are_allowed_under_every_type() {
    for cdb in [
        command(0x00, 0, 0),
        command(0x03, 0, 0),
        command(0x12, 0, 0),
        command(0x25, 0, 0),
        command(0x9E, 0x10, 0),
        command(0x5E, 0, 0),
        command(0xA0, 0, 0),
        command(0x1E, 0, 0),
        command(0x1B, 0, 0x01),
        command(0x1B, 0, 0x03),
    ] {
        for restriction in [WRITES, ACCESS, REGISTRANT] {
            assert!(!reservation_conflict(&cdb, restriction), "{:#04x}", cdb[0]);
        }
    }
}

/// SBC-3 table 5: READ, VERIFY, PRE-FETCH and GET LBA STATUS are allowed
/// under Write Exclusive and conflict under Exclusive Access.
#[test]
fn reads_conflict_only_under_exclusive_access() {
    for cdb in [
        command(0x08, 0, 0),
        command(0x28, 0, 0),
        command(0xA8, 0, 0),
        command(0x88, 0, 0),
        command(0x2F, 0, 0),
        command(0xAF, 0, 0),
        command(0x8F, 0, 0),
        command(0x34, 0, 0),
        command(0x90, 0, 0),
        command(0x9E, 0x12, 0),
    ] {
        assert!(!reservation_conflict(&cdb, WRITES), "{:#04x}", cdb[0]);
        assert!(reservation_conflict(&cdb, ACCESS), "{:#04x}", cdb[0]);
        assert!(!reservation_conflict(&cdb, REGISTRANT), "{:#04x}", cdb[0]);
    }
}

/// SPC-3 table 31 and SBC-3 table 5: what changes the medium or its state,
/// MODE SENSE and the copy commands conflict under every type, and a
/// registrant runs them under a Registrants Only type.
#[test]
fn writes_and_the_rest_conflict_under_every_type() {
    for cdb in [
        command(0x04, 0, 0),
        command(0x0A, 0, 0),
        command(0x2A, 0, 0),
        command(0xAA, 0, 0),
        command(0x8A, 0, 0),
        command(0x15, 0, 0),
        command(0x55, 0, 0),
        command(0x1A, 0, 0),
        command(0x5A, 0, 0),
        command(0x1B, 0, 0x00),
        command(0x1B, 0, 0x11),
        command(0x1E, 0, 0x01),
        command(0x2E, 0, 0),
        command(0xAE, 0, 0),
        command(0x8E, 0, 0),
        command(0x35, 0, 0),
        command(0x91, 0, 0),
        command(0x41, 0, 0),
        command(0x93, 0, 0),
        command(0x42, 0, 0),
        command(0x89, 0, 0),
        command(0x8B, 0, 0),
        command(0x83, 0, 0),
        command(0x84, 0, 0),
        command(0xA3, 0x0C, 0),
    ] {
        assert!(reservation_conflict(&cdb, WRITES), "{:#04x}", cdb[0]);
        assert!(reservation_conflict(&cdb, ACCESS), "{:#04x}", cdb[0]);
        assert!(!reservation_conflict(&cdb, REGISTRANT), "{:#04x}", cdb[0]);
    }
}

/// SPC-3 table 32: REGISTER is always allowed, RELEASE, CLEAR, PREEMPT and
/// PREEMPT AND ABORT only from a registered I_T nexus, and RESERVE only from the holder.
#[test]
fn persistent_reserve_out_follows_table_32() {
    let registered = Restriction {
        registered: true,
        ..WRITES
    };
    for action in [0x00, 0x06] {
        let cdb = command(0x5F, action, 0);
        assert!(!reservation_conflict(&cdb, ACCESS));
        assert!(!reservation_conflict(&cdb, registered));
    }
    for action in [0x02, 0x03, 0x04, 0x05] {
        let cdb = command(0x5F, action, 0);
        assert!(reservation_conflict(&cdb, ACCESS), "{action}");
        assert!(!reservation_conflict(&cdb, registered), "{action}");
        assert!(!reservation_conflict(&cdb, REGISTRANT), "{action}");
    }
    let reserve = command(0x5F, 0x01, 0);
    for restriction in [ACCESS, registered, REGISTRANT] {
        assert!(reservation_conflict(&reserve, restriction));
    }
}

/// A command riscsi does not run is left to INVALID OPERATION CODE or
/// INVALID FIELD IN CDB.
#[test]
fn commands_riscsi_does_not_run_are_not_checked() {
    for cdb in [
        command(0x16, 0, 0),
        command(0x4C, 0, 0),
        command(0x9E, 0x13, 0),
        command(0x5F, 0x07, 0),
        command(0xA3, 0x0A, 0),
        command(0xFF, 0, 0),
    ] {
        assert!(!reservation_conflict(&cdb, ACCESS), "{:#04x}", cdb[0]);
    }
}

/// SPC-3 table 290: a name of eight bytes, the separator and twelve digits
/// with their null are 26 bytes, padded to 28.
#[test]
fn transport_id_names_the_initiator_port() {
    let id = iscsi_port_transport_id("iqn.a:b1", [0x80, 0x12, 0x34, 0xAB, 0xCD, 0xEF]);
    assert_eq!(id[0], 0x45, "format code 01b, iSCSI");
    assert_eq!(id[1], 0);
    assert_eq!(u16::from_be_bytes([id[2], id[3]]), 28);
    assert_eq!(id.len(), 4 + 28);
    assert_eq!(&id[4..30], b"iqn.a:b1,i,0x801234abcdef\0");
    assert_eq!(id[30..32], [0, 0]);
}

/// SPC-3 7.5.4.6: ADDITIONAL LENGTH is at least 20, and the ISID field
/// keeps its null even when the text is a multiple of four long.
#[test]
fn transport_id_pads_to_twenty_and_keeps_its_null() {
    let short = iscsi_port_transport_id("a", [0; 6]);
    assert_eq!(u16::from_be_bytes([short[2], short[3]]), 20);
    assert_eq!(&short[4..23], b"a,i,0x000000000000\0");
    assert!(short[23..].iter().all(|byte| *byte == 0));
    // 7 + 5 + 12 = 24 bytes of text, then a null: 28.
    let even = iscsi_port_transport_id("iqn.a:b", [0; 6]);
    assert_eq!(u16::from_be_bytes([even[2], even[3]]), 28);
    assert_eq!(even[28..], [0, 0, 0, 0]);
}

/// SPC-3 tables 110 and 111: one descriptor per Registration, each with its
/// TransportID, and ADDITIONAL LENGTH over all of them.
#[test]
fn read_full_status_describes_each_registration() {
    let data = read_full_status_data(
        7,
        [
            FullStatus {
                key: 0x1122_3344_5566_7788,
                relative_target_port: 1,
                initiator_name: "iqn.a:b1",
                isid: [0x80, 0, 0, 0, 0, 1],
                holds: None,
            },
            FullStatus {
                key: 9,
                relative_target_port: 1,
                initiator_name: "a",
                isid: [0; 6],
                holds: Some(ReservationType::WriteExclusiveRegistrantsOnly),
            },
        ],
    );
    let first_len = 24 + 32;
    let second_len = 24 + 24;
    assert_eq!(data.len(), 8 + first_len + second_len);
    assert_eq!(data[0..4], 7u32.to_be_bytes());
    assert_eq!(data[4..8], ((first_len + second_len) as u32).to_be_bytes());
    let first = &data[8..8 + first_len];
    assert_eq!(first[0..8], 0x1122_3344_5566_7788u64.to_be_bytes());
    assert_eq!(
        first[8..18],
        [0; 10],
        "no ALL_TG_PT, R_HOLDER, SCOPE or TYPE"
    );
    assert_eq!(first[18..20], [0, 1]);
    assert_eq!(first[20..24], 32u32.to_be_bytes());
    assert_eq!(
        first[24..],
        iscsi_port_transport_id("iqn.a:b1", [0x80, 0, 0, 0, 0, 1])
    );
    let second = &data[8 + first_len..];
    assert_eq!(second[0..8], 9u64.to_be_bytes());
    assert_eq!(second[8..12], [0; 4]);
    assert_eq!(second[12], 0x01, "R_HOLDER, no ALL_TG_PT");
    assert_eq!(second[13], 0x05, "LU_SCOPE and the type");
    assert_eq!(second[14..18], [0; 4]);
    assert_eq!(second[20..24], 24u32.to_be_bytes());
}

#[test]
fn read_full_status_with_no_registration_is_its_header() {
    assert_eq!(read_full_status_data(0, []), [0; 8]);
}
