use super::*;
use riscsi_iscsi::Residual;
use riscsi_scsi::{
    Excluded, InquiryIdentityDefaults, ReservationType, STATUS_CHECK_CONDITION, STATUS_GOOD,
    SenseData,
};

fn bhs(opcode: u8, flags: u8, edtl: u32, cmd_sn: u32, lun: u8) -> [u8; 48] {
    let mut bytes = [0u8; 48];
    bytes[0] = 0x01;
    bytes[1] = flags;
    bytes[9] = lun;
    bytes[20..24].copy_from_slice(&edtl.to_be_bytes());
    bytes[24..28].copy_from_slice(&cmd_sn.to_be_bytes());
    bytes[32] = opcode;
    bytes
}

fn identity() -> InquiryIdentityDefaults {
    InquiryIdentityDefaults::default()
}

fn bound() -> LunPresence {
    LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    }
}

const INVENTORY: [LunNumber; 3] = [LunNumber::new(0), LunNumber::new(2), LunNumber::new(1)];

fn plan_at(header: &[u8; 48], presence: LunPresence, lun_number: u64) -> Plan {
    plan_command(
        header,
        &CommandContext {
            presence,
            lun_number,
            identity: &identity(),
            target_port: &TargetPort {
                target_name: "iqn.t".into(),
                tpgt: 1,
            },
            lun0_peripheral: 0x0C,
            inventory: &INVENTORY,
            attention: None,
            deferred: None,
            immediate_limit: riscsi_iscsi::FIRST_BURST_LENGTH,
            iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
            reservation: None,
        },
    )
}

#[test]
fn tur_ready_and_not_ready() {
    let ready = plan_at(
        &bhs(0x00, 0x80, 0, 0, 0),
        LunPresence::Administrative { peripheral: 0x0C },
        0,
    );
    assert!(matches!(
        ready,
        Plan::Respond(Respond {
            status: STATUS_GOOD,
            sense: None,
            ..
        })
    ));

    let missing = plan_at(&bhs(0x00, 0x80, 0, 0, 9), LunPresence::Missing, 9);
    match missing {
        Plan::Respond(response) => {
            assert_eq!(
                response.sense,
                Some(SenseData::logical_unit_not_supported())
            );
        }
        other => panic!("expected not supported, got {other:?}"),
    }
}

#[test]
fn inquiry_truncates_and_names_the_lun() {
    let mut header = bhs(0x12, 0xC0, 8, 1, 1);
    header[36] = 36;
    let plan = plan_at(&header, LunPresence::Unbound { removable: false }, 1);
    match plan {
        Plan::Respond(response) => {
            assert_eq!(response.data.len(), 8);
            assert_eq!(response.residual, Residual::Overflow(28));
            assert_eq!(response.data[0], 0x00);
        }
        other => panic!("expected inquiry data, got {other:?}"),
    }
}

#[test]
fn inquiry_reports_rmb_of_a_removable_lun_bound_or_not() {
    let mut removable_bound = bound();
    if let LunPresence::Bound { removable, .. } = &mut removable_bound {
        *removable = true;
    }
    let cases = [
        (removable_bound, 0x80),
        (LunPresence::Unbound { removable: true }, 0x80),
        (bound(), 0x00),
        (LunPresence::Unbound { removable: false }, 0x00),
    ];
    for (presence, rmb) in cases {
        let reply = expect_data(plan_at(&inquiry_bhs(), presence, 1));
        assert_eq!(reply.data[1], rmb, "{presence:?}");
    }
}

#[test]
fn inquiry_claims_the_sessions_iscsi_protocol_level() {
    let mut header = bhs(0x12, 0xC0, 74, 0, 1);
    header[36] = 74;
    for (level, descriptor) in [(0u8, [0x09, 0x60]), (1, [0x09, 0x61])] {
        let plan = plan_command(
            &header,
            &CommandContext {
                presence: bound(),
                lun_number: 1,
                identity: &identity(),
                target_port: &TargetPort {
                    target_name: "iqn.t".into(),
                    tpgt: 1,
                },
                lun0_peripheral: 0x0C,
                inventory: &INVENTORY,
                attention: None,
                deferred: None,
                immediate_limit: riscsi_iscsi::FIRST_BURST_LENGTH,
                iscsi_protocol_level: level,
                reservation: None,
            },
        );
        let reply = expect_data(plan);
        assert_eq!(reply.data.len(), 74);
        assert_eq!(reply.data[60..62], descriptor, "level {level}");
    }
}

/// The Device Identification page names the Target port of the Session the
/// command came through (ADR-0117).
#[test]
fn inquiry_names_the_target_port_of_the_session() {
    let mut header = bhs(0x12, 0xC0, 255, 0, 1);
    header[33] = 0x01;
    header[34] = 0x83;
    header[36] = 255;
    let plan = plan_command(
        &header,
        &CommandContext {
            presence: bound(),
            lun_number: 1,
            identity: &identity(),
            target_port: &TargetPort {
                target_name: "iqn.t".into(),
                tpgt: 0x0203,
            },
            lun0_peripheral: 0x0C,
            inventory: &INVENTORY,
            attention: None,
            deferred: None,
            immediate_limit: riscsi_iscsi::FIRST_BURST_LENGTH,
            iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
            reservation: None,
        },
    );
    let page = expect_data(plan).data;
    let name = riscsi_scsi::inquiry::target_port_scsi_name("iqn.t", 0x0203);
    assert!(
        page.windows(name.len())
            .any(|window| window == name.as_bytes()),
        "{page:02x?}"
    );
    assert!(
        page.windows(8)
            .any(|window| window == [0x51, 0x94, 0, 4, 0, 0, 0x02, 0x03]),
        "relative target port: {page:02x?}"
    );
}

#[test]
fn oversize_read_is_invalid_field_before_range() {
    let mut header = bhs(0x28, 0xC0, 513 * 512, 0, 1);
    header[39] = 2;
    header[40] = 0x01;
    let plan = plan_at(&header, bound(), 1);
    match plan {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::invalid_field_in_cdb()));
        }
        other => panic!("expected invalid field, got {other:?}"),
    }
}

#[test]
fn read_past_end_is_out_of_range() {
    let mut header = bhs(0x28, 0xC0, 512, 0, 1);
    header[40] = 1;
    header[34] = 0;
    header[35] = 0;
    header[36] = 0;
    header[37] = 20;
    let plan = plan_at(&header, bound(), 1);
    match plan {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::lba_out_of_range()));
        }
        other => panic!("expected out of range, got {other:?}"),
    }
}

#[test]
fn no_data_expected_accepts_any_direction_bits() {
    let mut no_bits = bhs(0x12, 0x80, 0, 0, 1);
    no_bits[36] = 36;
    let plan = plan_at(&no_bits, bound(), 1);
    match plan {
        Plan::Respond(response) => {
            assert_eq!(response.status, STATUS_GOOD);
            assert!(response.data.is_empty());
        }
        other => panic!("expected an empty reply, got {other:?}"),
    }

    let both_bits = plan_at(&bhs(0x00, 0xE0, 0, 0, 1), bound(), 1);
    assert!(matches!(both_bits, Plan::Respond(_)));
}

#[test]
fn expected_data_needs_one_direction_bit() {
    let mut no_bits = bhs(0x12, 0x80, 36, 0, 1);
    no_bits[36] = 36;
    assert_eq!(plan_at(&no_bits, bound(), 1), Plan::Close);
    assert_eq!(
        command_fault(&no_bits),
        Some(CommandFault::NeitherDirection { edtl: 36 })
    );
    for (opcode, flags) in [(0x12, 0xE0), (0x00, 0x80), (0x00, 0xE0), (0x2A, 0xE0)] {
        let header = bhs(opcode, flags, 512, 0, 1);
        assert_eq!(
            plan_at(&header, bound(), 1),
            Plan::Close,
            "{opcode:#x} {flags:#x}"
        );
        let fault = if flags == 0xE0 {
            CommandFault::BothDirections
        } else {
            CommandFault::NeitherDirection { edtl: 512 }
        };
        assert_eq!(
            command_fault(&header),
            Some(fault),
            "{opcode:#x} {flags:#x}"
        );
    }
}

/// A command `plan_command` does not close for has no fault.
#[test]
fn a_command_planned_on_has_no_fault() {
    let headers = [
        bhs(0x12, 0xC0, 36, 0, 1),
        bhs(0x00, 0x80, 0, 0, 1),
        bhs(0x00, 0xE0, 0, 0, 1),
        bhs(0x28, 0xC0, 512, 0, 1),
    ];
    for header in headers {
        assert_ne!(plan_at(&header, bound(), 1), Plan::Close);
        assert_eq!(command_fault(&header), None);
    }
}

/// The plan of a command with no buffer for the `spdtl` bytes its CDB moves.
fn unbuffered(spdtl: u32) -> MediumRange {
    MediumRange {
        lba: 0,
        bytes: 0,
        fua: false,
        compare: false,
        residual: Residual::Overflow(spdtl),
    }
}

#[test]
fn a_data_in_cdb_with_only_the_w_bit_runs_with_no_buffer() {
    assert_eq!(
        plan_at(&read_write(0x28, 0xA0, 512, 0, 1), bound(), 1),
        Plan::Read(unbuffered(512))
    );

    let mut inquiry = bhs(0x12, 0xA0, 36, 0, 1);
    inquiry[36] = 36;
    let response = respond(plan_at(&inquiry, bound(), 1));
    assert_eq!(response.status, STATUS_GOOD);
    assert!(response.data.is_empty());
    assert_eq!(response.residual, Residual::Overflow(36));
}

#[test]
fn a_read_with_only_the_w_bit_still_checks_its_lba() {
    let response = respond(plan_at(&read_write(0x28, 0xA0, 512, 8, 1), bound(), 1));
    assert_eq!(response.sense, Some(SenseData::lba_out_of_range()));
    assert_eq!(response.residual, Residual::Exact);
}

#[test]
fn a_data_out_cdb_with_only_the_r_bit_writes_nothing() {
    assert_eq!(
        plan_at(&read_write(0x2A, 0xC0, 1024, 0, 2), bound(), 1),
        Plan::Write(unbuffered(1024))
    );
}

#[test]
fn a_data_in_cdb_with_only_the_w_bit_discards_its_immediate_data() {
    let mut header = read_write(0x28, 0xA0, 512, 0, 1);
    header[7] = 0x02;
    assert_eq!(plan_at(&header, bound(), 1), Plan::Read(unbuffered(512)));
}

#[test]
fn a_no_data_cdb_with_one_bit_underflows_its_whole_length() {
    for flags in [0xC0, 0xA0] {
        let response = respond(plan_at(&bhs(0x00, flags, 512, 0, 1), bound(), 1));
        assert_eq!(response.status, STATUS_GOOD, "{flags:#x}");
        assert_eq!(response.residual, Residual::Underflow(512), "{flags:#x}");
    }
}

#[test]
fn write_fua_is_a_medium_transfer() {
    let mut header = bhs(0x2A, 0xA0, 512, 0, 1);
    header[33] = 0x08;
    header[40] = 1;
    let plan = plan_at(&header, bound(), 1);
    assert_eq!(
        plan,
        Plan::Write(MediumRange {
            lba: 0,
            bytes: 512,
            fua: true,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

#[test]
fn read_fua_and_cache_hints_are_ordinary_transfers() {
    let mut read_fua = bhs(0x28, 0xC0, 512, 0, 1);
    read_fua[33] = 0x08;
    read_fua[40] = 1;
    assert_eq!(
        plan_at(&read_fua, bound(), 1),
        Plan::Read(MediumRange {
            lba: 0,
            bytes: 512,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        })
    );

    let mut read_dpo = bhs(0x28, 0xC0, 512, 0, 1);
    read_dpo[33] = 0x10;
    read_dpo[40] = 1;
    assert_eq!(
        plan_at(&read_dpo, bound(), 1),
        Plan::Read(MediumRange {
            lba: 0,
            bytes: 512,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        })
    );

    let mut write_fua_nv = bhs(0x2A, 0xA0, 512, 0, 1);
    write_fua_nv[33] = 0x02;
    write_fua_nv[40] = 1;
    assert_eq!(
        plan_at(&write_fua_nv, bound(), 1),
        Plan::Write(MediumRange {
            lba: 0,
            bytes: 512,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

fn read_write(opcode: u8, flags: u8, edtl: u32, lba: u32, blocks: u16) -> [u8; 48] {
    let mut header = bhs(opcode, flags, edtl, 0, 1);
    header[34..38].copy_from_slice(&lba.to_be_bytes());
    header[39..41].copy_from_slice(&blocks.to_be_bytes());
    header
}

fn plan_medium(header: &[u8; 48], presence: LunPresence) -> Plan {
    plan_at(header, presence, 1)
}

#[test]
fn read_underflow_transfers_the_cdb_length() {
    let header = read_write(0x28, 0xC0, 1024, 0, 1);
    assert_eq!(
        plan_medium(&header, bound()),
        Plan::Read(MediumRange {
            lba: 0,
            bytes: 512,
            fua: false,
            compare: false,
            residual: Residual::Underflow(512),
        })
    );
}

#[test]
fn write_overflow_transfers_expected_length() {
    let mut header = read_write(0x2A, 0xA0, 512, 0, 2);
    header[33] = 0x08;
    assert_eq!(
        plan_medium(&header, bound()),
        Plan::Write(MediumRange {
            lba: 0,
            bytes: 512,
            fua: true,
            compare: false,
            residual: Residual::Overflow(512),
        })
    );
}

#[test]
fn zero_block_read_inside_the_medium_moves_nothing() {
    let header = read_write(0x28, 0xC0, 512, 8, 0);
    assert_eq!(
        plan_medium(&header, bound()),
        Plan::Read(MediumRange {
            lba: 8,
            bytes: 0,
            fua: false,
            compare: false,
            residual: Residual::Underflow(512),
        })
    );
}

#[test]
fn zero_block_read_past_the_medium_is_lba_out_of_range() {
    let header = read_write(0x28, 0xC0, 512, 9, 0);
    match plan_medium(&header, bound()) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::lba_out_of_range()));
        }
        other => panic!("unexpected plan {other:?}"),
    }
}

#[test]
fn a_read_cut_mid_block_sends_only_the_expected_length() {
    let header = read_write(0x28, 0xC0, 100, 0, 1);
    assert_eq!(
        plan_medium(&header, bound()),
        Plan::Read(MediumRange {
            lba: 0,
            bytes: 100,
            fua: false,
            compare: false,
            residual: Residual::Overflow(412),
        })
    );
}

#[test]
fn an_unaligned_expected_length_past_the_cdb_is_an_underflow() {
    for (opcode, flags) in [(0x28, 0xC0), (0x2A, 0xA0)] {
        let plan = plan_medium(&read_write(opcode, flags, 10_000, 0, 1), bound());
        let range = MediumRange {
            lba: 0,
            bytes: 512,
            fua: false,
            compare: false,
            residual: Residual::Underflow(9488),
        };
        let expected = if opcode == 0x28 {
            Plan::Read(range)
        } else {
            Plan::Write(range)
        };
        assert_eq!(plan, expected, "opcode {opcode:#04X}");
    }
}

#[test]
fn a_write_cut_mid_block_is_invalid_field_in_command_information_unit() {
    let header = read_write(0x2A, 0xA0, 200, 0, 1);
    match plan_medium(&header, bound()) {
        Plan::Respond(response) => {
            assert_eq!(response.status, STATUS_CHECK_CONDITION);
            assert_eq!(
                response.sense,
                Some(SenseData::invalid_field_in_command_information_unit())
            );
            assert_eq!(response.residual, Residual::Overflow(312));
            assert!(response.data.is_empty());
        }
        other => panic!("expected invalid field in command IU, got {other:?}"),
    }
}

#[test]
fn a_write_cut_mid_block_is_refused_after_the_cdb_checks() {
    assert_eq!(
        sense_of(plan_medium(&read_write(0x2A, 0xA0, 700, 7, 2), bound())),
        Some(SenseData::lba_out_of_range())
    );
    let small_slot = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 2048,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        sense_of(plan_medium(&read_write(0x2A, 0xA0, 700, 0, 5), small_slot)),
        Some(SenseData::invalid_field_in_cdb())
    );
}

#[test]
fn naca_or_link_in_the_control_byte_is_invalid_field_and_moves_no_block() {
    for control in [0x04, 0x01] {
        let mut header = read_write(0x28, 0xC0, 512, 0, 1);
        header[32 + 9] = control;
        match plan_medium(&header, bound()) {
            Plan::Respond(response) => {
                assert_eq!(response.status, STATUS_CHECK_CONDITION);
                assert_eq!(response.sense, Some(SenseData::invalid_field_in_cdb()));
                assert_eq!(response.residual, Residual::Underflow(512));
                assert!(response.data.is_empty(), "no block moves");
            }
            other => panic!("CONTROL {control:#04X}: expected invalid field, got {other:?}"),
        }
    }
}

#[test]
fn a_cdb_past_the_transfer_limit_is_refused_whatever_the_expected_length() {
    let disk = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 512 * 600,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    let header = read_write(0x28, 0xC0, 512, 0, 520);
    match plan_medium(&header, disk) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::invalid_field_in_cdb()));
            assert!(response.data.is_empty(), "no block moves");
        }
        other => panic!("expected invalid field, got {other:?}"),
    }
}

#[test]
fn short_expected_length_does_not_hide_lba_out_of_range() {
    let header = read_write(0x28, 0xC0, 512, 20, 1);
    match plan_medium(&header, bound()) {
        Plan::Respond(response) => {
            assert_eq!(response.status, STATUS_CHECK_CONDITION);
            assert_eq!(response.sense, Some(SenseData::lba_out_of_range()));
            assert_eq!(response.residual, Residual::Underflow(512));
        }
        other => panic!("expected out of range, got {other:?}"),
    }
}

fn read6_header(edtl: u32, lba: u32, length: u8) -> [u8; 48] {
    let mut header = bhs(0x08, 0xC0, edtl, 0, 1);
    header[33] = u8::try_from(lba >> 16).expect("read6 lba fits in 21 bits");
    let low = u16::try_from(lba & 0xFFFF).expect("read6 lba low half");
    header[34..36].copy_from_slice(&low.to_be_bytes());
    header[36] = length;
    header
}

#[test]
fn read6_one_block_is_a_medium_transfer() {
    let header = read6_header(512, 0x1_0203, 1);
    let disk = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 512 * (0x1_0203 + 1),
        buffer_bytes: 262_144,
        thin: true,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        plan_medium(&header, disk),
        Plan::Read(MediumRange {
            lba: 0x1_0203,
            bytes: 512,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

#[test]
fn read6_zero_length_reads_256_blocks() {
    let header = read6_header(256 * 512, 0, 0);
    let disk = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 512 * 256,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        plan_medium(&header, disk),
        Plan::Read(MediumRange {
            lba: 0,
            bytes: 256 * 512,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

fn write6_header(edtl: u32, lba: u32, length: u8) -> [u8; 48] {
    let mut header = bhs(0x0A, 0xA0, edtl, 0, 1);
    header[33] = u8::try_from(lba >> 16).expect("write6 lba fits in 21 bits");
    let low = u16::try_from(lba & 0xFFFF).expect("write6 lba low half");
    header[34..36].copy_from_slice(&low.to_be_bytes());
    header[36] = length;
    header
}

#[test]
fn write6_one_block_is_a_medium_transfer() {
    let header = write6_header(512, 0x1_0203, 1);
    let disk = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 512 * (0x1_0203 + 1),
        buffer_bytes: 262_144,
        thin: true,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        plan_medium(&header, disk),
        Plan::Write(MediumRange {
            lba: 0x1_0203,
            bytes: 512,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

#[test]
fn write6_zero_length_writes_256_blocks() {
    let header = write6_header(256 * 512, 0, 0);
    let disk = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 512 * 256,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        plan_medium(&header, disk),
        Plan::Write(MediumRange {
            lba: 0,
            bytes: 256 * 512,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

#[test]
fn read6_short_expected_length_does_not_hide_the_implicit_span() {
    let header = read6_header(512, 0, 0);
    match plan_medium(&header, bound()) {
        Plan::Respond(response) => {
            assert_eq!(response.status, STATUS_CHECK_CONDITION);
            assert_eq!(response.sense, Some(SenseData::lba_out_of_range()));
            assert_eq!(response.residual, Residual::Underflow(512));
        }
        other => panic!("expected out of range, got {other:?}"),
    }
}

fn read_write16(opcode: u8, flags: u8, edtl: u32, lba: u64, blocks: u32) -> [u8; 48] {
    let mut header = bhs(opcode, flags, edtl, 0, 1);
    header[34..42].copy_from_slice(&lba.to_be_bytes());
    header[42..46].copy_from_slice(&blocks.to_be_bytes());
    header
}

fn read_write12(opcode: u8, flags: u8, edtl: u32, lba: u32, blocks: u32) -> [u8; 48] {
    let mut header = bhs(opcode, flags, edtl, 0, 1);
    header[34..38].copy_from_slice(&lba.to_be_bytes());
    header[38..42].copy_from_slice(&blocks.to_be_bytes());
    header
}

#[test]
fn read12_and_write12_are_medium_transfers() {
    let read = plan_at(&read_write12(0xA8, 0xC0, 512, 3, 1), bound(), 1);
    assert_eq!(
        read,
        Plan::Read(MediumRange {
            lba: 3,
            bytes: 512,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        })
    );

    let mut write = read_write12(0xAA, 0xA0, 512, 3, 1);
    write[33] = 0x08;
    assert_eq!(
        plan_at(&write, bound(), 1),
        Plan::Write(MediumRange {
            lba: 3,
            bytes: 512,
            fua: true,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

#[test]
fn read12_transfer_length_uses_all_four_bytes() {
    // A slot of 65 536 blocks, so the length reaches the range check.
    let disk = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 0x0001_0000 * 512,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    let plan = plan_at(&read_write12(0xA8, 0xC0, 512, 0, 0x0001_0000), disk, 1);
    match plan {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::lba_out_of_range()));
        }
        other => panic!("unexpected plan {other:?}"),
    }
}

#[test]
fn read12_on_lun0_is_invalid_opcode() {
    let plan = plan_at(
        &read_write12(0xA8, 0xC0, 512, 0, 1),
        LunPresence::Administrative { peripheral: 0x0C },
        0,
    );
    match plan {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::invalid_opcode()));
        }
        other => panic!("unexpected plan {other:?}"),
    }
}

#[test]
fn read16_at_a_64_bit_lba_is_a_medium_transfer() {
    let header = read_write16(0x88, 0xC0, 512, 0x1_0000_0000, 1);
    let disk = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 512 * (0x1_0000_0000 + 1),
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        plan_medium(&header, disk),
        Plan::Read(MediumRange {
            lba: 0x1_0000_0000,
            bytes: 512,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

#[test]
fn write16_fua_is_a_medium_transfer() {
    let mut header = read_write16(0x8A, 0xA0, 512, 0, 1);
    header[33] = 0x08;
    assert_eq!(
        plan_medium(&header, bound()),
        Plan::Write(MediumRange {
            lba: 0,
            bytes: 512,
            fua: true,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

#[test]
fn read16_zero_blocks_past_the_medium_is_lba_out_of_range() {
    let header = read_write16(0x88, 0xC0, 512, u64::MAX, 0);
    match plan_medium(&header, bound()) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::lba_out_of_range()));
        }
        other => panic!("unexpected plan {other:?}"),
    }
}

#[test]
fn read16_protect_is_invalid_field() {
    let mut header = read_write16(0x88, 0xC0, 512, 0, 1);
    header[33] = 0x20;
    match plan_medium(&header, bound()) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::invalid_field_in_cdb()));
        }
        other => panic!("expected invalid field, got {other:?}"),
    }
}

#[test]
fn read16_past_capacity_is_lba_out_of_range() {
    let header = read_write16(0x88, 0xC0, 512, 0x1_0000_0000, 1);
    match plan_medium(&header, bound()) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::lba_out_of_range()));
        }
        other => panic!("expected out of range, got {other:?}"),
    }
}

#[test]
fn read16_byte_count_past_32_bits_is_invalid_field() {
    let blocks = 8_388_608u32;
    let header = read_write16(0x88, 0xC0, 512, 0, blocks);
    let disk = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: u64::from(blocks) * 512,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    match plan_medium(&header, disk) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::invalid_field_in_cdb()));
        }
        other => panic!("expected invalid field, got {other:?}"),
    }
}

#[test]
fn read6_on_an_administrative_lun_is_invalid_opcode() {
    let header = read6_header(512, 0, 1);
    match plan_medium(&header, LunPresence::Administrative { peripheral: 0x0C }) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::invalid_opcode()));
        }
        other => panic!("expected invalid opcode, got {other:?}"),
    }
}

fn capacity_header(flags: u8, edtl: u32) -> [u8; 48] {
    bhs(0x25, flags, edtl, 0, 1)
}

fn plan_capacity(header: &[u8; 48], presence: LunPresence) -> Plan {
    plan_at(header, presence, 1)
}

#[test]
fn read_capacity10_reports_last_lba_and_block_length() {
    assert_eq!(
        plan_capacity(&capacity_header(0xC0, 8), bound()),
        Plan::Respond(Respond {
            status: STATUS_GOOD,
            sense: None,
            data: vec![0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x02, 0x00],
            residual: Residual::Exact,
            clears: None,
        })
    );
}

#[test]
fn read_capacity10_saturates_a_last_lba_past_32_bits() {
    let huge = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 512 * (u64::from(u32::MAX) + 2),
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        plan_capacity(&capacity_header(0xC0, 8), huge),
        Plan::Respond(Respond {
            status: STATUS_GOOD,
            sense: None,
            data: vec![0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x02, 0x00],
            residual: Residual::Exact,
            clears: None,
        })
    );
}

#[test]
fn read_capacity10_truncates_to_expected_length() {
    assert_eq!(
        plan_capacity(&capacity_header(0xC0, 4), bound()),
        Plan::Respond(Respond {
            status: STATUS_GOOD,
            sense: None,
            data: vec![0x00, 0x00, 0x00, 0x07],
            residual: Residual::Overflow(4),
            clears: None,
        })
    );
}

#[test]
fn read_capacity10_lun_and_medium_outcomes() {
    let header = capacity_header(0xC0, 8);
    let cases = [
        (
            LunPresence::Administrative { peripheral: 0x0C },
            SenseData::invalid_opcode(),
        ),
        (
            LunPresence::Unbound { removable: false },
            SenseData::medium_not_present(),
        ),
        (
            LunPresence::Missing,
            SenseData::logical_unit_not_supported(),
        ),
        (
            LunPresence::Bound {
                block_size: 512,
                capacity_bytes: 0,
                buffer_bytes: 262_144,
                thin: false,
                removable: false,
                state: LuState::default(),
                write_protected: false,
                unmap_granularity_blocks: 0,
                physical_block_exponent: 0,
                rotation_rate: 0,
            },
            SenseData::medium_not_present(),
        ),
        (
            LunPresence::Bound {
                block_size: 0,
                capacity_bytes: 4096,
                buffer_bytes: 262_144,
                thin: false,
                removable: false,
                state: LuState::default(),
                write_protected: false,
                unmap_granularity_blocks: 0,
                physical_block_exponent: 0,
                rotation_rate: 0,
            },
            SenseData::medium_error(),
        ),
    ];
    for (presence, sense) in cases {
        assert_eq!(
            plan_capacity(&header, presence),
            Plan::Respond(Respond {
                status: STATUS_CHECK_CONDITION,
                sense: Some(sense),
                data: Vec::new(),
                residual: Residual::Underflow(8),
                clears: None,
            })
        );
    }
}

#[test]
fn read_capacity10_with_only_the_w_bit_sends_nothing() {
    let response = respond(plan_capacity(&capacity_header(0xA0, 8), bound()));
    assert_eq!(response.status, STATUS_GOOD);
    assert!(response.data.is_empty());
    assert_eq!(response.residual, Residual::Overflow(8));
}

fn thin_disk() -> LunPresence {
    LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: true,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    }
}

fn unmap_header(edtl: u32, parameter_list_length: u16, anchor: bool) -> [u8; 48] {
    let mut header = bhs(0x42, 0x20, edtl, 0, 1);
    if anchor {
        header[33] = 0x01;
    }
    header[39..41].copy_from_slice(&parameter_list_length.to_be_bytes());
    header
}

#[test]
fn unmap_on_a_qcow2_lun_collects_the_parameter_list() {
    assert_eq!(
        plan_medium(&unmap_header(24, 24, false), thin_disk()),
        Plan::ParameterList(ParameterListTransfer {
            bytes: 24,
            residual: Residual::Exact,
            kind: ParameterListKind::Unmap { capacity_blocks: 8 },
        })
    );
}

#[test]
fn unmap_on_a_thick_lun_is_invalid_opcode_with_no_data_out() {
    let plan = plan_medium(&unmap_header(24, 24, false), bound());
    match plan {
        Plan::Respond(response) => {
            assert_eq!(response.status, STATUS_CHECK_CONDITION);
            assert_eq!(response.sense, Some(SenseData::invalid_opcode()));
            assert!(response.data.is_empty());
        }
        other => panic!("expected invalid opcode, got {other:?}"),
    }
}

#[test]
fn unmap_on_a_raw_file_collects_the_parameter_list() {
    assert_eq!(
        plan_medium(&unmap_header(24, 24, false), thin_disk()),
        Plan::ParameterList(ParameterListTransfer {
            bytes: 24,
            residual: Residual::Exact,
            kind: ParameterListKind::Unmap { capacity_blocks: 8 },
        })
    );
    match plan_medium(&unmap_header(0, 0, false), thin_disk()) {
        Plan::Respond(response) => {
            assert_eq!(response.status, STATUS_GOOD);
            assert!(response.data.is_empty());
        }
        other => panic!("expected good, got {other:?}"),
    }
    match plan_medium(&unmap_header(7, 7, false), thin_disk()) {
        Plan::Respond(response) => {
            assert_eq!(
                response.sense,
                Some(SenseData::parameter_list_length_error())
            );
            assert!(response.data.is_empty());
        }
        other => panic!("expected parameter list length error, got {other:?}"),
    }
}

#[test]
fn unmap_anchor_is_invalid_field_and_admin_is_invalid_opcode() {
    match plan_medium(&unmap_header(24, 24, true), thin_disk()) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::invalid_field_in_cdb()));
        }
        other => panic!("expected invalid field, got {other:?}"),
    }
    match plan_at(
        &unmap_header(24, 24, false),
        LunPresence::Administrative { peripheral: 0x0C },
        0,
    ) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::invalid_opcode()));
        }
        other => panic!("expected invalid opcode, got {other:?}"),
    }
    match plan_medium(
        &unmap_header(24, 24, false),
        LunPresence::Unbound { removable: false },
    ) {
        Plan::Respond(response) => {
            assert_eq!(response.sense, Some(SenseData::medium_not_present()));
        }
        other => panic!("expected medium not present, got {other:?}"),
    }
}

fn read_capacity16_header(allocation_length: u32, edtl: u32) -> [u8; 48] {
    let mut header = bhs(0x9E, 0xC0, edtl, 0, 1);
    header[33] = 0x10;
    header[42..46].copy_from_slice(&allocation_length.to_be_bytes());
    header
}

fn expect_data(plan: Plan) -> Respond {
    match plan {
        Plan::Respond(response) if response.status == STATUS_GOOD => response,
        other => panic!("expected data, got {other:?}"),
    }
}

fn expect_sense(plan: Plan, sense: SenseData) {
    match plan {
        Plan::Respond(response) => {
            assert_eq!(response.status, STATUS_CHECK_CONDITION);
            assert_eq!(response.sense, Some(sense));
        }
        other => panic!("expected CHECK CONDITION, got {other:?}"),
    }
}

#[test]
fn read_capacity16_reports_the_last_lba_and_block_size() {
    let reply = expect_data(plan_capacity(&read_capacity16_header(32, 32), bound()));
    assert_eq!(reply.residual, Residual::Exact);
    assert_eq!(reply.data.len(), 32);
    assert_eq!(reply.data[..8], 7u64.to_be_bytes());
    assert_eq!(reply.data[8..12], 512u32.to_be_bytes());
    assert_eq!(reply.data[13], 0, "physical block exponent");
    assert_eq!(reply.data[14], 0);
}

/// A 512e LUN: eight logical blocks per physical block, aligned at LBA 0
/// (ADR-0132).
#[test]
fn read_capacity16_reports_the_physical_block_exponent() {
    let mut emulated = bound();
    if let LunPresence::Bound {
        physical_block_exponent,
        ..
    } = &mut emulated
    {
        *physical_block_exponent = 3;
    }
    let reply = expect_data(plan_capacity(&read_capacity16_header(32, 32), emulated));
    assert_eq!(reply.data[13], 3);
    assert_eq!(reply.data[14..16], [0, 0], "lowest aligned LBA 0");
}

#[test]
fn read_capacity16_keeps_a_last_lba_past_32_bits() {
    let huge = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 512 * (1 << 33),
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    let reply = expect_data(plan_capacity(&read_capacity16_header(32, 32), huge));
    assert_eq!(reply.data[..8], ((1u64 << 33) - 1).to_be_bytes());
}

#[test]
fn read_capacity16_marks_a_thin_lun_as_provisioned_and_reading_zeros() {
    let reply = expect_data(plan_capacity(&read_capacity16_header(32, 32), thin_disk()));
    assert_eq!(reply.data[14], 0xC0);
}

#[test]
fn read_capacity16_stops_at_the_allocation_length() {
    let reply = expect_data(plan_capacity(&read_capacity16_header(8, 32), bound()));
    assert_eq!(reply.data.len(), 8);
    assert_eq!(reply.residual, Residual::Underflow(24));

    let reply = expect_data(plan_capacity(&read_capacity16_header(0, 0), bound()));
    assert!(reply.data.is_empty());
}

#[test]
fn read_capacity16_needs_a_bound_data_lun() {
    let header = read_capacity16_header(32, 32);
    expect_sense(
        plan_capacity(&header, LunPresence::Unbound { removable: false }),
        SenseData::medium_not_present(),
    );
    expect_sense(
        plan_capacity(&header, LunPresence::Missing),
        SenseData::logical_unit_not_supported(),
    );
    expect_sense(
        plan_capacity(&header, LunPresence::Administrative { peripheral: 0x0C }),
        SenseData::invalid_opcode(),
    );
}

fn report_luns_header(select_report: u8, allocation_length: u32, edtl: u32, lun: u8) -> [u8; 48] {
    let mut header = bhs(0xA0, 0xC0, edtl, 0, lun);
    header[34] = select_report;
    header[38..42].copy_from_slice(&allocation_length.to_be_bytes());
    header
}

#[test]
fn report_luns_lists_the_inventory_on_every_kind_of_lun() {
    for presence in [
        LunPresence::Administrative { peripheral: 0x0C },
        bound(),
        LunPresence::Unbound { removable: false },
        LunPresence::Missing,
    ] {
        let reply = expect_data(plan_at(
            &report_luns_header(0x00, 4096, 4096, 9),
            presence,
            9,
        ));
        assert_eq!(reply.data[..4], 24u32.to_be_bytes());
        assert_eq!(reply.data.len(), 32);
        assert_eq!(reply.data[17], 1);
        assert_eq!(reply.data[25], 2);
        assert_eq!(reply.residual, Residual::Underflow(4064));
    }
}

#[test]
fn report_luns_keeps_the_list_length_when_truncated() {
    let reply = expect_data(plan_at(
        &report_luns_header(0x00, 4, 4, 0),
        LunPresence::Administrative { peripheral: 0x0C },
        0,
    ));
    assert_eq!(reply.data, 24u32.to_be_bytes());
    assert_eq!(reply.residual, Residual::Exact);
}

#[test]
fn report_luns_lists_no_well_known_luns() {
    let reply = expect_data(plan_at(
        &report_luns_header(0x01, 16, 16, 0),
        LunPresence::Administrative { peripheral: 0x0C },
        0,
    ));
    assert_eq!(reply.data, vec![0u8; 8]);
}

#[test]
fn request_sense_reports_the_state_of_the_lun_with_good_status() {
    let mut header = bhs(0x03, 0xC0, 252, 0, 1);
    header[36] = 252;
    let cases = [
        (bound(), SenseData::no_sense()),
        (
            LunPresence::Administrative { peripheral: 0x0C },
            SenseData::no_sense(),
        ),
        (
            LunPresence::Unbound { removable: false },
            SenseData::medium_not_present(),
        ),
        (
            LunPresence::Missing,
            SenseData::logical_unit_not_supported(),
        ),
    ];
    for (presence, sense) in cases {
        let reply = expect_data(plan_at(&header, presence, 1));
        assert_eq!(reply.sense, None);
        assert_eq!(reply.data, sense.fixed_bytes());
        assert_eq!(reply.residual, Residual::Underflow(234));
    }
}

#[test]
fn request_sense_stops_at_the_allocation_length() {
    let mut header = bhs(0x03, 0xC0, 8, 0, 1);
    header[36] = 8;
    let reply = expect_data(plan_at(
        &header,
        LunPresence::Unbound { removable: false },
        1,
    ));
    assert_eq!(reply.data.len(), 8);
    assert_eq!(reply.data[7], 10);
}

fn compare_and_write_header(flags: u8, edtl: u32, lba: u64, blocks: u8) -> [u8; 48] {
    let mut header = bhs(0x89, 0xA0, edtl, 0, 1);
    header[33] = flags;
    header[34..42].copy_from_slice(&lba.to_be_bytes());
    header[45] = blocks;
    header
}

fn orwrite_header(flags: u8, edtl: u32, lba: u64, blocks: u32) -> [u8; 48] {
    let mut header = bhs(0x8B, 0xA0, edtl, 0, 1);
    header[33] = flags;
    header[34..42].copy_from_slice(&lba.to_be_bytes());
    header[42..46].copy_from_slice(&blocks.to_be_bytes());
    header
}

#[test]
fn compare_and_write_collects_both_instances() {
    assert_eq!(
        plan_at(&compare_and_write_header(0x08, 1024, 2, 1), bound(), 1),
        Plan::Sequence {
            kind: SequenceKind::CompareAndWrite,
            range: MediumRange {
                lba: 2,
                bytes: 512,
                fua: true,
                compare: false,
                residual: Residual::Exact,
            },
        }
    );
}

#[test]
fn compare_and_write_needs_exactly_two_instances() {
    for edtl in [0, 512, 1536, 2048] {
        expect_sense(
            plan_at(&compare_and_write_header(0, edtl, 0, 1), bound(), 1),
            SenseData::invalid_field_in_cdb(),
        );
    }
}

#[test]
fn compare_and_write_of_no_blocks_moves_nothing() {
    assert!(matches!(
        plan_at(&compare_and_write_header(0, 0, 8, 0), bound(), 1),
        Plan::Respond(Respond {
            status: STATUS_GOOD,
            ..
        })
    ));
    expect_sense(
        plan_at(&compare_and_write_header(0, 0, 9, 0), bound(), 1),
        SenseData::lba_out_of_range(),
    );
}

#[test]
fn compare_and_write_past_the_medium_is_lba_out_of_range() {
    expect_sense(
        plan_at(&compare_and_write_header(0, 1024, 8, 1), bound(), 1),
        SenseData::lba_out_of_range(),
    );
}

#[test]
fn compare_and_write_is_limited_by_one_medium_buffer() {
    let small = LunPresence::Bound {
        block_size: 4096,
        capacity_bytes: 1 << 30,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(block_limits_of(small)[5], 32);
    assert_eq!(block_limits_of(bound())[5], 255, "the field is one byte");
    let header = compare_and_write_header(0, 66 * 4096, 0, 33);
    expect_sense(
        plan_at(&header, small, 1),
        SenseData::invalid_field_in_cdb(),
    );
    assert_eq!(
        block_limits_of(LunPresence::Unbound { removable: false })[5],
        0
    );
}

#[test]
fn orwrite_is_a_medium_transfer_of_a_sequence() {
    assert_eq!(
        plan_at(&orwrite_header(0x08, 1024, 2, 2), bound(), 1),
        Plan::Sequence {
            kind: SequenceKind::OrWrite,
            range: MediumRange {
                lba: 2,
                bytes: 1024,
                fua: true,
                compare: false,
                residual: Residual::Exact,
            },
        }
    );
}

#[test]
fn orwrite_keeps_the_residual_rule_of_write() {
    let Plan::Sequence { range, .. } = plan_at(&orwrite_header(0, 512, 0, 2), bound(), 1) else {
        panic!("expected a sequence");
    };
    assert_eq!(range.bytes, 512);
    assert_eq!(range.residual, Residual::Overflow(512));
}

#[test]
fn orwrite_past_the_medium_is_lba_out_of_range() {
    expect_sense(
        plan_at(&orwrite_header(0, 512, 8, 1), bound(), 1),
        SenseData::lba_out_of_range(),
    );
}

fn write_same_header(flags: u8, edtl: u32, lba: u32, blocks: u16) -> [u8; 48] {
    let mut header = bhs(0x41, 0xA0, edtl, 0, 1);
    header[33] = flags;
    header[34..38].copy_from_slice(&lba.to_be_bytes());
    header[39..41].copy_from_slice(&blocks.to_be_bytes());
    header
}

fn write_same16_header(flags: u8, edtl: u32, lba: u64, blocks: u32) -> [u8; 48] {
    let mut header = bhs(0x93, if edtl == 0 { 0x80 } else { 0xA0 }, edtl, 0, 1);
    header[33] = flags;
    header[34..42].copy_from_slice(&lba.to_be_bytes());
    header[42..46].copy_from_slice(&blocks.to_be_bytes());
    header
}

const UNMAP_BIT: u8 = 0x08;

#[test]
fn write_same_collects_exactly_one_block() {
    assert_eq!(
        plan_at(&write_same_header(0, 512, 2, 3), bound(), 1),
        Plan::ParameterList(ParameterListTransfer {
            bytes: 512,
            residual: Residual::Exact,
            kind: ParameterListKind::WriteSame(WriteSameTransfer {
                lba: 2,
                blocks: 3,
                unmap: false,
            }),
        })
    );
}

#[test]
fn write_same_needs_a_data_out_of_exactly_one_block() {
    for edtl in [0, 256, 1024] {
        expect_sense(
            plan_at(&write_same_header(0, edtl, 0, 1), bound(), 1),
            SenseData::invalid_field_in_cdb(),
        );
    }
}

#[test]
fn write_same_refuses_a_zero_block_count() {
    expect_sense(
        plan_at(&write_same_header(0, 512, 0, 0), thin_disk(), 1),
        SenseData::invalid_field_in_cdb(),
    );
}

#[test]
fn write_same_refuses_more_than_its_limit() {
    let huge = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 1 << 40,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    expect_sense(
        plan_at(&write_same16_header(0, 512, 0, 2_097_153), huge, 1),
        SenseData::invalid_field_in_cdb(),
    );
    assert!(matches!(
        plan_at(&write_same16_header(0, 512, 0, 2_097_152), huge, 1),
        Plan::ParameterList(_)
    ));
}

#[test]
fn write_same_past_the_medium_is_lba_out_of_range() {
    for (lba, blocks) in [(7, 2), (8, 1), (u32::MAX, 1)] {
        expect_sense(
            plan_at(&write_same_header(0, 512, lba, blocks), bound(), 1),
            SenseData::lba_out_of_range(),
        );
    }
}

#[test]
fn write_same_unmap_needs_a_thin_lun() {
    expect_sense(
        plan_at(&write_same_header(UNMAP_BIT, 512, 0, 1), bound(), 1),
        SenseData::invalid_field_in_cdb(),
    );
    assert!(matches!(
        plan_at(&write_same_header(UNMAP_BIT, 512, 0, 1), thin_disk(), 1),
        Plan::ParameterList(_)
    ));
}

#[test]
fn write_same_ndob_needs_no_data_out_on_any_lun() {
    assert_eq!(
        plan_at(&write_same16_header(0x01, 0, 2, 3), bound(), 1),
        Plan::WriteSameZeros {
            same: WriteSameTransfer {
                lba: 2,
                blocks: 3,
                unmap: false,
            },
            residual: Residual::Exact,
        }
    );
    expect_sense(
        plan_at(&write_same16_header(0x09, 0, 0, 1), bound(), 1),
        SenseData::invalid_field_in_cdb(),
    );
    assert!(matches!(
        plan_at(&write_same16_header(0x09, 0, 0, 1), thin_disk(), 1),
        Plan::WriteSameZeros { .. }
    ));
}

#[test]
fn write_same_ndob_with_a_direction_bit_still_needs_no_length() {
    for flags in [0xA0, 0xC0] {
        let mut header = write_same16_header(0x01, 0, 0, 1);
        header[1] = flags;
        header[20..24].copy_from_slice(&512u32.to_be_bytes());
        let plan = plan_at(&header, bound(), 1);
        expect_sense(plan.clone(), SenseData::invalid_field_in_cdb());
        assert_eq!(
            respond(plan).residual,
            Residual::Underflow(512),
            "{flags:#x}"
        );
    }
}

#[test]
fn write_same_needs_a_bound_data_lun() {
    let header = write_same_header(0, 512, 0, 1);
    for (presence, sense) in [
        (
            LunPresence::Unbound { removable: false },
            SenseData::medium_not_present(),
        ),
        (
            LunPresence::Missing,
            SenseData::logical_unit_not_supported(),
        ),
        (
            LunPresence::Administrative { peripheral: 0x0C },
            SenseData::invalid_opcode(),
        ),
    ] {
        expect_sense(plan_at(&header, presence, 1), sense);
    }
}

fn block_limits_of(presence: LunPresence) -> Vec<u8> {
    let mut header = bhs(0x12, 0xC0, 64, 0, 1);
    header[33] = 0x01;
    header[34] = 0xB0;
    header[36] = 64;
    match plan_at(&header, presence, 1) {
        Plan::Respond(response) => response.data,
        other => panic!("expected a page, got {other:?}"),
    }
}

#[test]
fn block_limits_follow_the_logical_block_size() {
    let limits = block_limits_of(bound());
    assert_eq!(limits[36..44], 2_097_152u64.to_be_bytes());
    let limits = block_limits_of(LunPresence::Unbound { removable: false });
    assert_eq!(limits[36..44], 0u64.to_be_bytes());
}

#[test]
fn block_limits_report_the_unmap_granularity_of_a_thin_bound_lu() {
    let with_granularity = |thin| LunPresence::Bound {
        thin,
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 128,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    let limits = block_limits_of(with_granularity(true));
    assert_eq!(limits[28..32], 128u32.to_be_bytes());
    assert_eq!(limits[32], 0x80, "UGAVALID");
    for presence in [
        with_granularity(false),
        bound(),
        LunPresence::Unbound { removable: true },
    ] {
        assert_eq!(block_limits_of(presence)[28..36], [0; 8], "{presence:?}");
    }
}

/// A disk whose slot is sized from the default max burst length, as ADR-0048
/// sizes it, with one block more than the slot holds.
fn disk_past_one_slot(block_size: u32) -> (LunPresence, u32) {
    let limit = 262_144u32.div_ceil(block_size);
    let disk = LunPresence::Bound {
        block_size,
        capacity_bytes: u64::from(limit + 1) * u64::from(block_size),
        buffer_bytes: limit as usize * block_size as usize,
        thin: true,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    (disk, limit)
}

const BLOCK_SIZES: [u32; 4] = [512, 520, 4096, 1 << 20];

#[test]
fn block_limits_report_the_slot_as_maximum_transfer_length() {
    for block_size in BLOCK_SIZES {
        let (disk, limit) = disk_past_one_slot(block_size);
        let limits = block_limits_of(disk);
        assert_eq!(limits[8..12], limit.to_be_bytes(), "{block_size}");
        assert!(
            u32::from(limits[5]) <= limit,
            "MAXIMUM COMPARE AND WRITE LENGTH within it at {block_size}"
        );
        assert_eq!(limits[16..20], [0; 4], "MAXIMUM PREFETCH LENGTH");
    }
}

#[test]
fn read_and_write_at_the_transfer_limit_are_medium_transfers() {
    for block_size in BLOCK_SIZES {
        let (disk, limit) = disk_past_one_slot(block_size);
        let edtl = limit * block_size;
        let range = MediumRange {
            lba: 0,
            bytes: edtl as usize,
            fua: false,
            compare: false,
            residual: Residual::Exact,
        };
        assert_eq!(
            plan_medium(&read_write16(0x88, 0xC0, edtl, 0, limit), disk),
            Plan::Read(range),
            "READ (16) at {block_size}"
        );
        assert_eq!(
            plan_medium(&read_write16(0x8A, 0xA0, edtl, 0, limit), disk),
            Plan::Write(range),
            "WRITE (16) at {block_size}"
        );
    }
}

#[test]
fn one_block_past_the_transfer_limit_is_invalid_field() {
    for block_size in BLOCK_SIZES {
        let (disk, limit) = disk_past_one_slot(block_size);
        let past = limit + 1;
        let edtl = past * block_size;
        let blocks = u16::try_from(past).expect("the limit fits a 10-byte CDB");
        for (header, command) in [
            (read_write16(0x88, 0xC0, edtl, 0, past), "READ (16)"),
            (read_write16(0x8A, 0xA0, edtl, 0, past), "WRITE (16)"),
            (
                write_and_verify(0, edtl, 0, blocks),
                "WRITE AND VERIFY (10)",
            ),
            (orwrite_header(0, edtl, 0, past), "ORWRITE (16)"),
        ] {
            assert_eq!(
                sense_of(plan_medium(&header, disk)),
                Some(SenseData::invalid_field_in_cdb()),
                "{command} at {block_size}"
            );
        }
    }
}

fn pre_fetch_header(lba: u32, blocks: u16) -> [u8; 48] {
    let mut header = bhs(0x34, 0x80, 0, 0, 1);
    header[34..38].copy_from_slice(&lba.to_be_bytes());
    header[39..41].copy_from_slice(&blocks.to_be_bytes());
    header
}

#[test]
fn pre_fetch_inside_the_medium_is_good_with_no_medium_work() {
    for (lba, blocks) in [(0, 1), (0, 0), (7, 1), (7, 0)] {
        let plan = plan_at(&pre_fetch_header(lba, blocks), bound(), 1);
        assert!(
            matches!(
                plan,
                Plan::Respond(Respond {
                    status: STATUS_GOOD,
                    sense: None,
                    ..
                })
            ),
            "{lba} {blocks}: {plan:?}"
        );
    }
}

#[test]
fn pre_fetch_past_the_medium_is_lba_out_of_range() {
    for (lba, blocks) in [(7, 2), (8, 0), (9, 0)] {
        expect_sense(
            plan_at(&pre_fetch_header(lba, blocks), bound(), 1),
            SenseData::lba_out_of_range(),
        );
    }
}

#[test]
fn pre_fetch_needs_a_bound_ready_data_lun() {
    let header = pre_fetch_header(0, 1);
    for (presence, sense) in [
        (
            LunPresence::Unbound { removable: false },
            SenseData::medium_not_present(),
        ),
        (
            LunPresence::Missing,
            SenseData::logical_unit_not_supported(),
        ),
        (
            LunPresence::Administrative { peripheral: 0x0C },
            SenseData::invalid_opcode(),
        ),
    ] {
        expect_sense(plan_at(&header, presence, 1), sense);
    }
    let stopped = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
        state: LuState {
            power: Power::Stopped,
            ..LuState::default()
        },
    };
    expect_sense(
        plan_at(&header, stopped, 1),
        SenseData::initializing_command_required(),
    );
}

fn synchronize_cache_header(lba: u32, blocks: u16) -> [u8; 48] {
    let mut header = bhs(0x35, 0x80, 0, 0, 1);
    header[34..38].copy_from_slice(&lba.to_be_bytes());
    header[39..41].copy_from_slice(&blocks.to_be_bytes());
    header
}

#[test]
fn synchronize_cache_flushes_a_range_inside_the_medium() {
    for (lba, blocks) in [(0, 0), (7, 0), (0, 8), (7, 1)] {
        assert_eq!(
            plan_at(&synchronize_cache_header(lba, blocks), bound(), 1),
            Plan::Flush {
                residual: Residual::Exact,
                immed: false,
            }
        );
    }
}

#[test]
fn synchronize_cache_past_the_medium_is_lba_out_of_range() {
    for (lba, blocks) in [(8, 0), (8, 1), (7, 2), (0, 9)] {
        expect_sense(
            plan_at(&synchronize_cache_header(lba, blocks), bound(), 1),
            SenseData::lba_out_of_range(),
        );
    }
}

#[test]
fn synchronize_cache_needs_a_bound_data_lun() {
    let header = synchronize_cache_header(0, 0);
    expect_sense(
        plan_at(&header, LunPresence::Unbound { removable: false }, 1),
        SenseData::medium_not_present(),
    );
    expect_sense(
        plan_at(&header, LunPresence::Missing, 1),
        SenseData::logical_unit_not_supported(),
    );
    expect_sense(
        plan_at(&header, LunPresence::Administrative { peripheral: 0x0C }, 1),
        SenseData::invalid_opcode(),
    );
}

#[test]
fn synchronize_cache_with_immed_flushes_only_where_immed_0_would() {
    for opcode in [0x35, 0x91] {
        let mut header = bhs(opcode, 0x80, 0, 0, 1);
        header[33] = 0x02;
        assert_eq!(
            plan_at(&header, bound(), 1),
            Plan::Flush {
                residual: Residual::Exact,
                immed: true,
            },
            "opcode {opcode:#04x}"
        );
        for (presence, sense) in [
            (ejected(), SenseData::medium_not_present_tray_open()),
            (
                with_power(Power::Stopped),
                SenseData::initializing_command_required(),
            ),
            (
                LunPresence::Unbound { removable: true },
                SenseData::medium_not_present(),
            ),
        ] {
            assert_eq!(
                sense_of(plan_at(&header, presence, 1)),
                Some(sense),
                "opcode {opcode:#04x} {presence:?}"
            );
        }
    }
}

fn mode_sense6_header(page_code: u8, allocation_length: u8, edtl: u32) -> [u8; 48] {
    let mut header = bhs(0x1A, 0xC0, edtl, 0, 1);
    header[34] = page_code;
    header[36] = allocation_length;
    header
}

#[test]
fn mode_sense_on_a_bound_lun_has_a_block_descriptor() {
    let reply = expect_data(plan_at(&mode_sense6_header(0x08, 255, 255), bound(), 1));
    assert_eq!(reply.data.len(), 32);
    assert_eq!(reply.data[3], 8);
    assert_eq!(reply.data[4..8], 8u32.to_be_bytes());
    assert_eq!(reply.residual, Residual::Underflow(223));
}

#[test]
fn mode_sense_on_an_unbound_lun_has_pages_and_no_block_descriptor() {
    let reply = expect_data(plan_at(
        &mode_sense6_header(0x08, 255, 255),
        LunPresence::Unbound { removable: false },
        1,
    ));
    assert_eq!(reply.data.len(), 24);
    assert_eq!(reply.data[3], 0);
}

#[test]
fn mode_sense_keeps_the_mode_data_length_when_truncated() {
    let reply = expect_data(plan_at(&mode_sense6_header(0x08, 4, 4), bound(), 1));
    assert_eq!(reply.data.len(), 4);
    assert_eq!(reply.data[0], 31);
}

#[test]
fn mode_sense_needs_a_data_lun() {
    let header = mode_sense6_header(0x08, 255, 255);
    expect_sense(
        plan_at(&header, LunPresence::Missing, 1),
        SenseData::logical_unit_not_supported(),
    );
    expect_sense(
        plan_at(&header, LunPresence::Administrative { peripheral: 0x0C }, 0),
        SenseData::invalid_opcode(),
    );
}

#[test]
fn mode_sense_rejects_an_unimplemented_page() {
    expect_sense(
        plan_at(&mode_sense6_header(0x1C, 255, 255), bound(), 1),
        SenseData::invalid_field_in_cdb(),
    );
}

fn mode_select6_header(parameter_list_length: u8, edtl: u32) -> [u8; 48] {
    let mut header = bhs(0x15, 0xA0, edtl, 0, 1);
    header[33] = 0x10;
    header[36] = parameter_list_length;
    header
}

#[test]
fn mode_select_collects_the_parameter_list_on_a_bound_lun() {
    assert_eq!(
        plan_at(&mode_select6_header(24, 24), bound(), 1),
        Plan::ParameterList(ParameterListTransfer {
            bytes: 24,
            residual: Residual::Exact,
            kind: ParameterListKind::ModeSelect {
                form: ModeForm::Six,
                disk: ModeDisk {
                    block_size: 512,
                    blocks: 8,
                    write_protected: false,
                },
            },
        })
    );
}

#[test]
fn mode_select_with_an_empty_list_changes_nothing() {
    let plan = plan_at(&mode_select6_header(0, 0), bound(), 1);
    assert!(matches!(
        plan,
        Plan::Respond(Respond {
            status: STATUS_GOOD,
            sense: None,
            ..
        })
    ));
}

#[test]
fn mode_select_without_expected_data_is_a_length_error() {
    expect_sense(
        plan_at(&mode_select6_header(24, 0), bound(), 1),
        SenseData::parameter_list_length_error(),
    );
}

#[test]
fn mode_select_needs_a_bound_data_lun() {
    let header = mode_select6_header(24, 24);
    expect_sense(
        plan_at(&header, LunPresence::Unbound { removable: false }, 1),
        SenseData::medium_not_present(),
    );
    expect_sense(
        plan_at(&header, LunPresence::Missing, 1),
        SenseData::logical_unit_not_supported(),
    );
    expect_sense(
        plan_at(&header, LunPresence::Administrative { peripheral: 0x0C }, 0),
        SenseData::invalid_opcode(),
    );
}

fn with_power(power: Power) -> LunPresence {
    LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: true,
        removable: false,
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
        state: LuState {
            power,
            ..LuState::default()
        },
    }
}

fn with_format(format: FormatState) -> LunPresence {
    LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: true,
        removable: false,
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
        state: LuState {
            format,
            ..LuState::default()
        },
    }
}

fn sense_of(plan: Plan) -> Option<SenseData> {
    match plan {
        Plan::Respond(response) => response.sense,
        other => panic!("unexpected plan {other:?}"),
    }
}

fn start_stop(cdb1: u8, cdb4: u8) -> [u8; 48] {
    let mut header = bhs(0x1B, 0x80, 0, 0, 1);
    header[33] = cdb1;
    header[36] = cdb4;
    header
}

#[test]
fn a_stopped_lu_refuses_tur_and_medium_access() {
    let not_ready = Some(SenseData::initializing_command_required());
    for power in [Power::Stopped, Power::Stopping] {
        let presence = with_power(power);
        assert_eq!(
            sense_of(plan_at(&bhs(0x00, 0x80, 0, 0, 1), presence, 1)),
            not_ready
        );
        assert_eq!(
            sense_of(plan_at(&read_write(0x28, 0xC0, 512, 0, 1), presence, 1)),
            not_ready
        );
        assert_eq!(
            sense_of(plan_at(&read_write(0x2A, 0xA0, 512, 0, 1), presence, 1)),
            not_ready
        );
        assert_eq!(
            sense_of(plan_at(&bhs(0x35, 0x80, 0, 0, 1), presence, 1)),
            not_ready
        );
        assert_eq!(
            sense_of(plan_at(&bhs(0x42, 0xA0, 24, 0, 1), presence, 1)),
            not_ready
        );
    }
}

#[test]
fn a_stopped_lu_still_answers_what_needs_no_medium() {
    let presence = with_power(Power::Stopped);
    let inquiry = {
        let mut header = bhs(0x12, 0xC0, 36, 0, 1);
        header[36] = 36;
        header
    };
    assert_eq!(sense_of(plan_at(&inquiry, presence, 1)), None);
    let capacity = bhs(0x25, 0xC0, 8, 0, 1);
    assert_eq!(sense_of(plan_at(&capacity, presence, 1)), None);
    let mut luns = bhs(0xA0, 0xC0, 64, 0, 1);
    luns[41] = 64;
    assert_eq!(sense_of(plan_at(&luns, presence, 1)), None);
}

#[test]
fn request_sense_reports_a_stopped_lu_with_good_status() {
    let mut header = bhs(0x03, 0xC0, 18, 0, 1);
    header[36] = 18;
    match plan_at(&header, with_power(Power::Stopped), 1) {
        Plan::Respond(response) => {
            assert_eq!(response.status, STATUS_GOOD);
            assert_eq!(response.sense, None);
            assert_eq!(
                (response.data[2], response.data[12], response.data[13]),
                (0x02, 0x04, 0x02)
            );
        }
        other => panic!("unexpected plan {other:?}"),
    }
}

#[test]
fn start_stop_unit_plans_when_to_flush() {
    let stop_at = |header: &[u8; 48]| plan_at(header, bound(), 1);
    assert_eq!(
        stop_at(&start_stop(0, 0x00)),
        Plan::StartStop {
            stop: true,
            loej: false,
            flush: StopFlush::BeforeStatus,
            residual: Residual::Exact,
        }
    );
    assert_eq!(
        stop_at(&start_stop(0x01, 0x00)),
        Plan::StartStop {
            stop: true,
            loej: false,
            flush: StopFlush::AfterStatus,
            residual: Residual::Exact,
        }
    );
    assert_eq!(
        stop_at(&start_stop(0, 0x04)),
        Plan::StartStop {
            stop: true,
            loej: false,
            flush: StopFlush::None,
            residual: Residual::Exact,
        }
    );
    assert_eq!(
        stop_at(&start_stop(0x01, 0x01)),
        Plan::StartStop {
            stop: false,
            loej: false,
            flush: StopFlush::None,
            residual: Residual::Exact,
        }
    );
}

#[test]
fn start_is_refused_while_a_stop_flushes_and_a_second_stop_is_not() {
    let stopping = with_power(Power::Stopping);
    assert_eq!(
        sense_of(plan_at(&start_stop(0, 0x01), stopping, 1)),
        Some(SenseData::start_stop_in_progress())
    );
    assert!(matches!(
        plan_at(&start_stop(0, 0x00), stopping, 1),
        Plan::StartStop { stop: true, .. }
    ));
    assert!(matches!(
        plan_at(&start_stop(0, 0x01), with_power(Power::Stopped), 1),
        Plan::StartStop { stop: false, .. }
    ));
}

#[test]
fn start_stop_unit_needs_a_bound_data_lun() {
    assert_eq!(
        sense_of(plan_at(
            &start_stop(0, 0x01),
            LunPresence::Administrative { peripheral: 0x0C },
            0
        )),
        Some(SenseData::invalid_opcode())
    );
    assert_eq!(
        sense_of(plan_at(
            &start_stop(0, 0x01),
            LunPresence::Unbound { removable: false },
            1
        )),
        Some(SenseData::medium_not_present())
    );
    assert_eq!(
        sense_of(plan_at(&start_stop(0, 0x01), LunPresence::Missing, 9)),
        Some(SenseData::logical_unit_not_supported())
    );
}

fn removable(state: LuState) -> LunPresence {
    LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: false,
        removable: true,
        state,
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    }
}

fn ejected() -> LunPresence {
    removable(LuState {
        power: Power::Stopped,
        medium: Medium::Ejected,
        ..LuState::default()
    })
}

#[test]
fn a_removable_lu_ejects_with_a_flush_and_loads() {
    let at = |header: &[u8; 48]| plan_at(header, removable(LuState::default()), 1);
    for (cdb1, flush) in [(0, StopFlush::BeforeStatus), (0x01, StopFlush::AfterStatus)] {
        assert_eq!(
            at(&start_stop(cdb1, 0x06)),
            Plan::StartStop {
                stop: true,
                loej: true,
                flush,
                residual: Residual::Exact,
            },
            "an eject flushes whatever NO_FLUSH says"
        );
    }
    assert_eq!(
        plan_at(&start_stop(0, 0x03), ejected(), 1),
        Plan::StartStop {
            stop: false,
            loej: true,
            flush: StopFlush::None,
            residual: Residual::Exact,
        }
    );
    assert_eq!(
        plan_at(&start_stop(0, 0x02), ejected(), 1),
        Plan::StartStop {
            stop: true,
            loej: true,
            flush: StopFlush::BeforeStatus,
            residual: Residual::Exact,
        },
        "a repeat eject is planned as the first"
    );
}

#[test]
fn a_fixed_lu_refuses_an_eject_and_takes_a_load_as_a_start() {
    assert_eq!(
        sense_of(plan_at(&start_stop(0, 0x02), bound(), 1)),
        Some(SenseData::invalid_field_in_cdb())
    );
    assert_eq!(
        sense_of(plan_at(
            &start_stop(0, 0x02),
            LunPresence::Unbound { removable: false },
            1
        )),
        Some(SenseData::invalid_field_in_cdb())
    );
    assert_eq!(
        plan_at(&start_stop(0, 0x03), bound(), 1),
        Plan::StartStop {
            stop: false,
            loej: false,
            flush: StopFlush::None,
            residual: Residual::Exact,
        }
    );
}

#[test]
fn an_unbound_removable_lu_takes_loej_and_nothing_else() {
    let unbound = LunPresence::Unbound { removable: true };
    for cdb4 in [0x02, 0x03] {
        let plan = plan_at(&start_stop(0, cdb4), unbound, 1);
        assert!(
            matches!(&plan, Plan::Respond(response) if response.status == STATUS_GOOD && response.sense.is_none()),
            "{plan:?}"
        );
    }
    assert_eq!(
        sense_of(plan_at(&start_stop(0, 0x01), unbound, 1)),
        Some(SenseData::medium_not_present())
    );
}

#[test]
fn an_ejected_lu_refuses_what_needs_the_medium_with_tray_open() {
    let tray_open = Some(SenseData::medium_not_present_tray_open());
    let started = removable(LuState {
        medium: Medium::Ejected,
        ..LuState::default()
    });
    for presence in [ejected(), started] {
        assert_eq!(
            sense_of(plan_at(&bhs(0x00, 0x80, 0, 0, 1), presence, 1)),
            tray_open
        );
        assert_eq!(
            sense_of(plan_at(&read_write(0x28, 0xC0, 512, 0, 1), presence, 1)),
            tray_open
        );
        assert_eq!(
            sense_of(plan_at(&bhs(0x25, 0xC0, 8, 0, 1), presence, 1)),
            tray_open
        );
        assert_eq!(
            sense_of(plan_at(&bhs(0x35, 0x80, 0, 0, 1), presence, 1)),
            tray_open
        );
        assert!(matches!(
            plan_at(&prevent_allow(1), presence, 1),
            Plan::MediumRemoval { prevent: true, .. }
        ));
        let mut inquiry = bhs(0x12, 0xC0, 36, 0, 1);
        inquiry[36] = 36;
        assert_eq!(sense_of(plan_at(&inquiry, presence, 1)), None);
    }
}

#[test]
fn a_format_comes_before_an_ejected_medium_and_that_before_a_stop() {
    let formatting = removable(LuState {
        power: Power::Stopped,
        format: FormatState::InProgress { progress: 9 },
        medium: Medium::Ejected,
    });
    let test_unit_ready = bhs(0x00, 0x80, 0, 0, 1);
    assert_eq!(
        sense_of(plan_at(&test_unit_ready, formatting, 1)),
        Some(SenseData::format_in_progress(9))
    );
    assert_eq!(
        sense_of(plan_at(&start_stop(0, 0x02), formatting, 1)),
        Some(SenseData::format_in_progress(9)),
        "an eject waits for the format"
    );
    let corrupt = removable(LuState {
        power: Power::Stopped,
        format: FormatState::Corrupt,
        medium: Medium::Ejected,
    });
    let mut request_sense = bhs(0x03, 0xC0, 18, 0, 1);
    request_sense[36] = 18;
    match plan_at(&request_sense, corrupt, 1) {
        Plan::Respond(response) => assert_eq!(
            (response.data[2], response.data[12], response.data[13]),
            (0x02, 0x3A, 0x02)
        ),
        other => panic!("unexpected plan {other:?}"),
    }
}

fn prevent_allow(value: u8) -> [u8; 48] {
    let mut header = bhs(0x1E, 0x80, 0, 0, 1);
    header[36] = value;
    header
}

#[test]
fn prevent_allow_needs_a_data_lun_and_not_a_medium() {
    for presence in [
        bound(),
        LunPresence::Unbound { removable: false },
        with_power(Power::Stopped),
    ] {
        assert_eq!(
            plan_at(&prevent_allow(1), presence, 1),
            Plan::MediumRemoval {
                prevent: true,
                residual: Residual::Exact,
            }
        );
    }
    assert_eq!(
        plan_at(&prevent_allow(0), bound(), 1),
        Plan::MediumRemoval {
            prevent: false,
            residual: Residual::Exact,
        }
    );
    assert_eq!(
        sense_of(plan_at(
            &prevent_allow(1),
            LunPresence::Administrative { peripheral: 0x0C },
            0
        )),
        Some(SenseData::invalid_opcode())
    );
    assert_eq!(
        sense_of(plan_at(&prevent_allow(1), LunPresence::Missing, 9)),
        Some(SenseData::logical_unit_not_supported())
    );
    assert_eq!(
        sense_of(plan_at(&prevent_allow(2), bound(), 1)),
        Some(SenseData::invalid_field_in_cdb())
    );
}

fn write_and_verify(flags: u8, edtl: u32, lba: u32, blocks: u16) -> [u8; 48] {
    let mut header = read_write(0x2E, 0xA0, edtl, lba, blocks);
    header[33] = flags;
    header
}

#[test]
fn write_and_verify_is_a_write_that_flushes() {
    assert_eq!(
        plan_at(&write_and_verify(0, 512, 3, 1), bound(), 1),
        Plan::Write(MediumRange {
            lba: 3,
            bytes: 512,
            fua: true,
            compare: false,
            residual: Residual::Exact,
        })
    );
}

#[test]
fn write_and_verify_with_bytchk_also_compares() {
    assert_eq!(
        plan_at(&write_and_verify(0x02, 512, 3, 1), bound(), 1),
        Plan::Write(MediumRange {
            lba: 3,
            bytes: 512,
            fua: true,
            compare: true,
            residual: Residual::Exact,
        })
    );
}

#[test]
fn write_and_verify_is_refused_like_a_write() {
    assert_eq!(
        sense_of(plan_at(&write_and_verify(0x02, 512, 9, 1), bound(), 1)),
        Some(SenseData::lba_out_of_range())
    );
    assert_eq!(
        sense_of(plan_at(
            &write_and_verify(0x02, 512, 0, 1),
            with_power(Power::Stopped),
            1
        )),
        Some(SenseData::initializing_command_required())
    );
    assert_eq!(
        sense_of(plan_at(
            &write_and_verify(0x02, 512, 0, 1),
            LunPresence::Administrative { peripheral: 0x0C },
            0
        )),
        Some(SenseData::invalid_opcode())
    );
}

fn verify10(flags: u8, edtl: u32, lba: u32, blocks: u16) -> [u8; 48] {
    let mut header = read_write(0x2F, 0x80, edtl, lba, blocks);
    header[33] = flags;
    header
}

#[test]
fn verify_without_bytchk_reads_its_range_and_moves_no_data() {
    for flags in [0x00, 0x10, 0x01] {
        assert_eq!(
            plan_at(&verify10(flags, 0, 3, 2), bound(), 1),
            Plan::Verify {
                range: MediumRange {
                    lba: 3,
                    bytes: 1024,
                    fua: false,
                    compare: false,
                    residual: Residual::Exact,
                },
                data_out: 0,
            },
            "flags {flags:#x}"
        );
    }
    let mut with_w = verify10(0, 512, 3, 2);
    with_w[1] = 0xA0;
    let Plan::Verify { range, .. } = plan_at(&with_w, bound(), 1) else {
        panic!("verify");
    };
    assert_eq!(range.residual, Residual::Underflow(512));
    assert_eq!(plan_at(&verify10(0, 512, 3, 2), bound(), 1), Plan::Close);
}

/// VERIFY (10) whose BHS carries Data-Out.
fn verify10_out(flags: u8, edtl: u32, lba: u32, blocks: u16) -> [u8; 48] {
    let mut header = read_write(0x2F, 0xA0, edtl, lba, blocks);
    header[33] = flags;
    header
}

#[test]
fn verify_with_bytchk_collects_the_range_it_compares() {
    let plan = plan_at(&verify10_out(0x02, 1024, 3, 2), bound(), 1);
    assert_eq!(
        plan,
        Plan::Verify {
            range: MediumRange {
                lba: 3,
                bytes: 1024,
                fua: false,
                compare: false,
                residual: Residual::Exact,
            },
            data_out: 1024,
        }
    );
    assert!(plan.collects());
}

#[test]
fn verify_with_bytchk_compares_only_the_blocks_that_arrive() {
    let Plan::Verify { range, data_out } = plan_at(&verify10_out(0x02, 512, 3, 2), bound(), 1)
    else {
        panic!("verify");
    };
    assert_eq!(
        (range.bytes, data_out, range.residual),
        (512, 512, Residual::Overflow(512))
    );
    let Plan::Verify { range, data_out } = plan_at(&verify10_out(0x02, 1536, 3, 2), bound(), 1)
    else {
        panic!("verify");
    };
    assert_eq!(
        (range.bytes, data_out, range.residual),
        (1024, 1024, Residual::Underflow(512))
    );
    let Plan::Respond(cut) = plan_at(&verify10_out(0x02, 700, 3, 2), bound(), 1) else {
        panic!("verify cut mid-block");
    };
    assert_eq!(
        (cut.sense, cut.residual),
        (
            Some(SenseData::invalid_field_in_command_information_unit()),
            Residual::Overflow(324)
        )
    );
}

#[test]
fn verify_with_bytchk_is_refused_past_the_capacity_or_the_transfer_limit() {
    assert_eq!(
        sense_of(plan_at(&verify10_out(0x02, 1024, 7, 2), bound(), 1)),
        Some(SenseData::lba_out_of_range())
    );
    let small_slot = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 2048,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        sense_of(plan_at(&verify10_out(0x02, 2560, 0, 5), small_slot, 1)),
        Some(SenseData::invalid_field_in_cdb())
    );
}

#[test]
fn verify_with_a_one_block_check_collects_one_block_for_the_range() {
    let plan = plan_at(&verify10_out(0x06, 512, 3, 2), bound(), 1);
    assert_eq!(
        plan,
        Plan::Verify {
            range: MediumRange {
                lba: 3,
                bytes: 1024,
                fua: false,
                compare: false,
                residual: Residual::Exact,
            },
            data_out: 512,
        }
    );
    assert!(plan.collects());
    let Plan::Respond(response) = plan_at(&verify10_out(0x06, 512, 8, 0), bound(), 1) else {
        panic!("status");
    };
    assert_eq!(response.status, STATUS_GOOD);
}

#[test]
fn verify_with_a_one_block_check_refuses_any_other_data_out_length() {
    for edtl in [0, 1024, 511] {
        assert_eq!(
            sense_of(plan_at(&verify10_out(0x06, edtl, 0, 2), bound(), 1)),
            Some(SenseData::invalid_field_in_cdb()),
            "Expected Data Transfer Length {edtl}"
        );
    }
    let small_slot = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 2048,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        sense_of(plan_at(&verify10_out(0x06, 512, 0, 5), small_slot, 1)),
        Some(SenseData::invalid_field_in_cdb())
    );
    assert_eq!(
        sense_of(plan_at(&verify10_out(0x06, 512, 7, 2), bound(), 1)),
        Some(SenseData::lba_out_of_range())
    );
}

#[test]
fn verify_of_no_blocks_is_good_inside_the_capacity() {
    let Plan::Respond(response) = plan_at(&verify10(0, 0, 8, 0), bound(), 1) else {
        panic!("status");
    };
    assert_eq!(response.status, STATUS_GOOD);
    assert_eq!(
        sense_of(plan_at(&verify10(0, 0, 9, 0), bound(), 1)),
        Some(SenseData::lba_out_of_range())
    );
}

#[test]
fn verify_is_refused_past_the_capacity_or_the_transfer_limit() {
    assert_eq!(
        sense_of(plan_at(&verify10(0, 0, 7, 2), bound(), 1)),
        Some(SenseData::lba_out_of_range())
    );
    let small_slot = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 2048,
        thin: false,
        removable: false,
        state: LuState::default(),
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        sense_of(plan_at(&verify10(0, 0, 0, 5), small_slot, 1)),
        Some(SenseData::invalid_field_in_cdb())
    );
    assert!(matches!(
        plan_at(&verify10(0, 0, 0, 4), small_slot, 1),
        Plan::Verify { .. }
    ));
}

#[test]
fn verify_is_refused_like_a_read() {
    assert_eq!(
        sense_of(plan_at(
            &verify10(0, 0, 0, 1),
            with_power(Power::Stopped),
            1
        )),
        Some(SenseData::initializing_command_required())
    );
    assert_eq!(
        sense_of(plan_at(
            &verify10(0, 0, 0, 1),
            LunPresence::Administrative { peripheral: 0x0C },
            0
        )),
        Some(SenseData::invalid_opcode())
    );
    assert_eq!(
        sense_of(plan_at(&verify10(0x20, 0, 0, 1), bound(), 1)),
        Some(SenseData::invalid_field_in_cdb())
    );
}

fn format_unit_bhs(cdb1: u8, flags: u8, edtl: u32) -> [u8; 48] {
    let mut header = bhs(0x04, flags, edtl, 0, 1);
    header[33] = cdb1;
    header
}

fn inquiry_bhs() -> [u8; 48] {
    let mut header = bhs(0x12, 0xC0, 36, 0, 1);
    header[36] = 36;
    header
}

#[test]
fn a_default_format_covers_the_capacity() {
    assert_eq!(
        plan_at(&format_unit_bhs(0, 0x80, 0), bound(), 1),
        Plan::Format {
            capacity_blocks: 8,
            residual: Residual::Exact,
        }
    );
}

#[test]
fn a_format_header_is_collected_first() {
    assert_eq!(
        plan_at(&format_unit_bhs(0x10, 0xA0, 4), bound(), 1),
        Plan::ParameterList(ParameterListTransfer {
            bytes: 4,
            residual: Residual::Exact,
            kind: ParameterListKind::Format {
                long_list: false,
                capacity_blocks: 8,
            },
        })
    );
    assert!(matches!(
        plan_at(&format_unit_bhs(0x30, 0xA0, 8), bound(), 1),
        Plan::ParameterList(ParameterListTransfer {
            bytes: 8,
            kind: ParameterListKind::Format {
                long_list: true,
                ..
            },
            ..
        })
    ));
}

#[test]
fn a_header_too_short_for_its_form_is_a_length_error() {
    assert_eq!(
        sense_of(plan_at(&format_unit_bhs(0x30, 0xA0, 4), bound(), 1)),
        Some(SenseData::parameter_list_length_error())
    );
}

#[test]
fn format_unit_needs_a_bound_data_lun() {
    let header = format_unit_bhs(0, 0x80, 0);
    assert_eq!(
        sense_of(plan_at(
            &header,
            LunPresence::Administrative { peripheral: 0x0C },
            0
        )),
        Some(SenseData::invalid_opcode())
    );
    assert_eq!(
        sense_of(plan_at(
            &header,
            LunPresence::Unbound { removable: false },
            1
        )),
        Some(SenseData::medium_not_present())
    );
    assert_eq!(
        sense_of(plan_at(&header, LunPresence::Missing, 9)),
        Some(SenseData::logical_unit_not_supported())
    );
    assert_eq!(
        sense_of(plan_at(&header, with_power(Power::Stopped), 1)),
        Some(SenseData::initializing_command_required())
    );
}

#[test]
fn a_running_format_refuses_everything_but_three_commands() {
    let presence = with_format(FormatState::InProgress { progress: 0x4000 });
    let busy = Some(SenseData::format_in_progress(0x4000));
    for header in [
        bhs(0x00, 0x80, 0, 0, 1),
        read_write(0x28, 0xC0, 512, 0, 1),
        read_write(0x2A, 0xA0, 512, 0, 1),
        bhs(0x25, 0xC0, 8, 0, 1),
        bhs(0x35, 0x80, 0, 0, 1),
        start_stop(0, 1),
        prevent_allow(1),
        format_unit_bhs(0, 0x80, 0),
    ] {
        assert_eq!(sense_of(plan_at(&header, presence, 1)), busy);
    }
    assert_eq!(sense_of(plan_at(&inquiry_bhs(), presence, 1)), None);
    let mut luns = bhs(0xA0, 0xC0, 64, 0, 1);
    luns[41] = 64;
    assert_eq!(sense_of(plan_at(&luns, presence, 1)), None);
}

#[test]
fn a_format_waiting_for_older_commands_counts_as_running() {
    assert_eq!(
        sense_of(plan_at(
            &bhs(0x00, 0x80, 0, 0, 1),
            with_format(FormatState::Draining),
            1
        )),
        Some(SenseData::format_in_progress(0))
    );
}

#[test]
fn request_sense_reports_format_progress_with_good_status() {
    let mut header = bhs(0x03, 0xC0, 18, 0, 1);
    header[36] = 18;
    let presence = with_format(FormatState::InProgress { progress: 0x8000 });
    match plan_at(&header, presence, 1) {
        Plan::Respond(response) => {
            assert_eq!(response.status, STATUS_GOOD);
            assert_eq!(
                (response.data[2], response.data[12], response.data[13]),
                (0x02, 0x04, 0x04)
            );
            assert_eq!(response.data[15..18], [0x80, 0x80, 0x00]);
        }
        other => panic!("unexpected plan {other:?}"),
    }
}

#[test]
fn a_corrupt_lu_refuses_block_access_and_test_unit_ready_until_a_format() {
    let presence = with_format(FormatState::Corrupt);
    let corrupt = Some(SenseData::medium_format_corrupted());
    for header in [
        read_write(0x28, 0xC0, 512, 0, 1),
        read_write(0x2A, 0xA0, 512, 0, 1),
        bhs(0x35, 0x80, 0, 0, 1),
        bhs(0x00, 0x80, 0, 0, 1),
    ] {
        assert_eq!(sense_of(plan_at(&header, presence, 1)), corrupt);
    }
    assert_eq!(
        sense_of(plan_at(&bhs(0x00, 0x80, 0, 0, 1), bound(), 1)),
        None,
        "TEST UNIT READY on an LU that is not format corrupt"
    );
    assert!(matches!(
        plan_at(&format_unit_bhs(0, 0x80, 0), presence, 1),
        Plan::Format { .. }
    ));
}

#[test]
fn test_unit_ready_on_a_stopped_and_corrupt_lu_reports_the_stop_first() {
    let stopped_and_corrupt = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: true,
        removable: false,
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
        state: LuState {
            power: Power::Stopped,
            format: FormatState::Corrupt,
            ..LuState::default()
        },
    };
    expect_sense(
        plan_at(&bhs(0x00, 0x80, 0, 0, 1), stopped_and_corrupt, 1),
        SenseData::initializing_command_required(),
    );
}

#[test]
fn request_sense_says_which_condition_comes_first() {
    let running = LuState {
        power: Power::Stopped,
        format: FormatState::InProgress { progress: 1 },
        medium: Medium::Ejected,
    };
    assert_eq!(state_sense(running), SenseData::format_in_progress(1));
    let ejected = LuState {
        power: Power::Stopped,
        format: FormatState::Corrupt,
        medium: Medium::Ejected,
    };
    assert_eq!(
        state_sense(ejected),
        SenseData::medium_not_present_tray_open()
    );
    let stopped_and_corrupt = LuState {
        power: Power::Stopped,
        format: FormatState::Corrupt,
        ..LuState::default()
    };
    assert_eq!(
        state_sense(stopped_and_corrupt),
        SenseData::initializing_command_required()
    );
    let corrupt = LuState {
        format: FormatState::Corrupt,
        ..LuState::default()
    };
    assert_eq!(state_sense(corrupt), SenseData::medium_format_corrupted());
    assert_eq!(state_sense(LuState::default()), SenseData::no_sense());
}

const CHANGED: UnitAttention = UnitAttention::ReportedLunsDataHasChanged;

/// `plan_at` with a condition pending on the I_T_L.
fn plan_pending(header: &[u8; 48], presence: LunPresence, lun_number: u64) -> Plan {
    plan_command(
        header,
        &CommandContext {
            presence,
            lun_number,
            identity: &identity(),
            target_port: &TargetPort {
                target_name: "iqn.t".into(),
                tpgt: 1,
            },
            lun0_peripheral: 0x0C,
            inventory: &INVENTORY,
            attention: Some(CHANGED),
            deferred: None,
            immediate_limit: riscsi_iscsi::FIRST_BURST_LENGTH,
            iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
            reservation: None,
        },
    )
}

fn respond(plan: Plan) -> Respond {
    match plan {
        Plan::Respond(response) => response,
        other => panic!("unexpected plan {other:?}"),
    }
}

fn reported_on(lun: u64) -> Clearing {
    Clearing::Reported {
        lun: LunNumber::new(lun),
        kind: CHANGED,
    }
}

fn request_sense_header(allocation_length: u8, edtl: u32) -> [u8; 48] {
    let mut header = bhs(0x03, 0xC0, edtl, 0, 1);
    header[36] = allocation_length;
    header
}

#[test]
fn a_pending_condition_ends_a_command_and_names_what_to_clear() {
    let response = respond(plan_pending(&bhs(0x00, 0x80, 0, 0, 1), bound(), 1));
    assert_eq!(response.status, STATUS_CHECK_CONDITION);
    assert_eq!(
        response.sense,
        Some(SenseData::reported_luns_data_has_changed())
    );
    assert_eq!(response.clears, Some(reported_on(1)));
}

#[test]
fn the_condition_reaches_the_administrative_lun_too() {
    let response = respond(plan_pending(
        &bhs(0x00, 0x80, 0, 0, 0),
        LunPresence::Administrative { peripheral: 0x0C },
        0,
    ));
    assert_eq!(
        response.sense,
        Some(SenseData::reported_luns_data_has_changed())
    );
    assert_eq!(response.clears, Some(reported_on(0)));
}

#[test]
fn the_condition_goes_ahead_of_what_the_lu_state_refuses() {
    for presence in [
        with_format(FormatState::Draining),
        with_format(FormatState::InProgress { progress: 9 }),
        with_format(FormatState::Corrupt),
        with_power(Power::Stopped),
    ] {
        let response = respond(plan_pending(&bhs(0x28, 0xC0, 512, 0, 1), presence, 1));
        assert_eq!(
            response.sense,
            Some(SenseData::reported_luns_data_has_changed())
        );
    }
}

#[test]
fn the_condition_goes_ahead_of_a_cdb_that_cannot_run() {
    let unknown = bhs(0xFF, 0x80, 0, 0, 1);
    let mut invalid = bhs(0x00, 0x80, 0, 0, 1);
    invalid[33] = 0x01;
    for header in [unknown, invalid] {
        let response = respond(plan_pending(&header, bound(), 1));
        assert_eq!(
            response.sense,
            Some(SenseData::reported_luns_data_has_changed())
        );
        assert_eq!(response.clears, Some(reported_on(1)));
    }
}

#[test]
fn a_protocol_fault_stays_a_close_with_a_condition_pending() {
    let both_bits = bhs(0x28, 0xE0, 512, 0, 1);
    assert_eq!(plan_pending(&both_bits, bound(), 1), Plan::Close);
    assert_eq!(
        command_fault(&both_bits),
        Some(CommandFault::BothDirections)
    );
}

/// The I bit changes nothing in what a command does, a fault included.
#[test]
fn an_immediate_command_is_planned_as_any_other() {
    let headers = [
        bhs(0x00, 0x80, 0, 0, 1),
        bhs(0x28, 0xC0, 512, 0, 1),
        bhs(0x28, 0xE0, 512, 0, 1),
        bhs(0x12, 0x80, 36, 0, 1),
    ];
    for header in headers {
        let mut immediate = header;
        immediate[0] |= 0x40;
        assert_eq!(
            plan_at(&immediate, bound(), 1),
            plan_at(&header, bound(), 1)
        );
        assert_eq!(command_fault(&immediate), command_fault(&header));
    }
}

#[test]
fn the_condition_ends_a_command_with_one_bit_against_its_cdb() {
    let response = respond(plan_pending(&read_write(0x28, 0xA0, 512, 0, 1), bound(), 1));
    assert_eq!(
        response.sense,
        Some(SenseData::reported_luns_data_has_changed())
    );
    assert_eq!(response.residual, Residual::Exact);
    assert_eq!(response.clears, Some(reported_on(1)));
}

#[test]
fn inquiry_neither_reports_nor_clears() {
    let mut header = bhs(0x12, 0xC0, 36, 0, 1);
    header[36] = 36;
    let response = respond(plan_pending(&header, bound(), 1));
    assert_eq!(response.status, STATUS_GOOD);
    assert_eq!(response.clears, None);

    header[33] = 0x02;
    let response = respond(plan_pending(&header, bound(), 1));
    assert_eq!(response.sense, Some(SenseData::invalid_field_in_cdb()));
    assert_eq!(response.clears, None);
}

#[test]
fn request_sense_reports_the_condition_as_parameter_data() {
    let response = respond(plan_pending(&request_sense_header(252, 252), bound(), 1));
    assert_eq!(response.status, STATUS_GOOD);
    assert_eq!(response.sense, None);
    assert_eq!(response.data.len(), 18);
    assert_eq!(response.data[0], 0x70);
    assert_eq!(response.data[2], 0x06);
    assert_eq!(response.data[7], 10);
    assert_eq!(response.data[12..14], [0x3F, 0x0E]);
    assert_eq!(response.clears, Some(reported_on(1)));
}

#[test]
fn request_sense_clears_at_any_allocation_length() {
    for (allocation_length, bytes) in [(0, 0), (8, 8), (18, 18)] {
        let response = respond(plan_pending(
            &request_sense_header(allocation_length, 252),
            bound(),
            1,
        ));
        assert_eq!(response.data.len(), bytes);
        assert_eq!(response.clears, Some(reported_on(1)));
    }
}

#[test]
fn request_sense_puts_a_lu_that_is_not_ready_ahead_of_the_condition() {
    let cases = [
        (
            LunPresence::Unbound { removable: true },
            SenseData::medium_not_present(),
        ),
        (
            removable(LuState {
                medium: Medium::Lost,
                ..LuState::default()
            }),
            SenseData::medium_not_present(),
        ),
        (
            with_format(FormatState::InProgress { progress: 9 }),
            SenseData::format_in_progress(9),
        ),
        (ejected(), SenseData::medium_not_present_tray_open()),
        (
            with_format(FormatState::Corrupt),
            SenseData::medium_format_corrupted(),
        ),
    ];
    for (presence, sense) in cases {
        for plan in [
            plan_pending(&request_sense_header(18, 18), presence, 1),
            plan_deferred(&request_sense_header(18, 18), presence, Some(CHANGED)),
        ] {
            let response = respond(plan);
            assert_eq!(response.status, STATUS_GOOD);
            assert_eq!(response.data, sense.fixed_bytes());
            assert_eq!(response.clears, None);
        }
    }
}

#[test]
fn request_sense_reports_the_condition_ahead_of_a_stopped_lu() {
    let response = respond(plan_pending(
        &request_sense_header(18, 18),
        with_power(Power::Stopped),
        1,
    ));
    assert_eq!(response.data, CHANGED.sense().fixed_bytes());
    assert_eq!(response.clears, Some(reported_on(1)));
}

#[test]
fn request_sense_puts_format_corrupt_ahead_of_the_stop() {
    let stopped_and_corrupt = removable(LuState {
        power: Power::Stopped,
        format: FormatState::Corrupt,
        ..LuState::default()
    });
    let response = respond(plan_pending(
        &request_sense_header(18, 18),
        stopped_and_corrupt,
        1,
    ));
    assert_eq!(
        response.data,
        SenseData::medium_format_corrupted().fixed_bytes()
    );
    assert_eq!(response.clears, None);
}

#[test]
fn a_request_sense_that_fails_leaves_the_condition() {
    let mut header = request_sense_header(18, 18);
    header[33] = 0x01;
    let response = respond(plan_pending(&header, bound(), 1));
    assert_eq!(response.status, STATUS_CHECK_CONDITION);
    assert_eq!(response.sense, Some(SenseData::invalid_field_in_cdb()));
    assert_eq!(response.clears, None);
}

#[test]
fn report_luns_runs_and_clears_the_inventory_condition() {
    for select_report in [0x00, 0x02] {
        let header = report_luns_header(select_report, 64, 64, 1);
        let response = respond(plan_pending(&header, bound(), 1));
        assert_eq!(response.status, STATUS_GOOD);
        assert_eq!(response.data[..4], 24u32.to_be_bytes());
        assert_eq!(response.clears, Some(Clearing::Inventory));
    }
}

#[test]
fn report_luns_clears_at_any_allocation_length() {
    for (allocation_length, bytes) in [(0u32, 0), (8, 8)] {
        let header = report_luns_header(0x00, allocation_length, 64, 1);
        let response = respond(plan_pending(&header, bound(), 1));
        assert_eq!(response.data.len(), bytes);
        assert_eq!(response.clears, Some(Clearing::Inventory));
    }
}

#[test]
fn report_luns_names_the_clearing_with_nothing_on_this_i_t_l() {
    let header = report_luns_header(0x00, 64, 64, 1);
    let response = respond(plan_at(&header, LunPresence::Missing, 9));
    assert_eq!(response.clears, Some(Clearing::Inventory));
}

#[test]
fn a_report_of_well_known_lus_returned_no_inventory_so_clears_nothing() {
    let header = report_luns_header(0x01, 64, 64, 1);
    let response = respond(plan_pending(&header, bound(), 1));
    assert_eq!(response.status, STATUS_GOOD);
    assert_eq!(response.data[..4], 0u32.to_be_bytes());
    assert_eq!(response.clears, None);
}

#[test]
fn a_report_luns_that_fails_clears_nothing() {
    let header = report_luns_header(0x03, 64, 64, 1);
    let response = respond(plan_pending(&header, bound(), 1));
    assert_eq!(response.status, STATUS_CHECK_CONDITION);
    assert_eq!(response.sense, Some(SenseData::invalid_field_in_cdb()));
    assert_eq!(response.clears, None);
}

#[test]
fn with_nothing_pending_a_status_clears_nothing() {
    let tur = respond(plan_at(&bhs(0x00, 0x80, 0, 0, 1), bound(), 1));
    let sense = respond(plan_at(&request_sense_header(18, 18), bound(), 1));
    assert_eq!(tur.clears, None);
    assert_eq!(sense.clears, None);
    assert_eq!(sense.data[2], 0x00);
}

fn plan_deferred(
    header: &[u8; 48],
    presence: LunPresence,
    attention: Option<UnitAttention>,
) -> Plan {
    plan_command(
        header,
        &CommandContext {
            presence,
            lun_number: 1,
            identity: &identity(),
            target_port: &TargetPort {
                target_name: "iqn.t".into(),
                tpgt: 1,
            },
            lun0_peripheral: 0x0C,
            inventory: &INVENTORY,
            attention,
            deferred: Some(SenseData::medium_error().deferred()),
            immediate_limit: riscsi_iscsi::FIRST_BURST_LENGTH,
            iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
            reservation: None,
        },
    )
}

const DEFERRED_ON_1: Option<Clearing> = Some(Clearing::Deferred {
    lun: LunNumber::new(1),
});

#[test]
fn a_deferred_error_ends_the_next_command_and_names_what_to_clear() {
    let response = respond(plan_deferred(&bhs(0x00, 0x80, 0, 0, 1), bound(), None));
    assert_eq!(response.status, STATUS_CHECK_CONDITION);
    assert_eq!(response.sense, Some(SenseData::medium_error().deferred()));
    assert_eq!(response.clears, DEFERRED_ON_1);
}

#[test]
fn a_deferred_error_is_reported_ahead_of_the_stopped_lu() {
    let response = respond(plan_deferred(
        &bhs(0x00, 0x80, 0, 0, 1),
        with_power(Power::Stopped),
        None,
    ));
    assert_eq!(response.sense, Some(SenseData::medium_error().deferred()));
    assert_eq!(response.clears, DEFERRED_ON_1);
}

#[test]
fn inquiry_leaves_a_deferred_error_pending() {
    let mut header = bhs(0x12, 0xC0, 36, 0, 1);
    header[36] = 36;
    let response = respond(plan_deferred(&header, bound(), None));
    assert_eq!(response.status, STATUS_GOOD);
    assert_eq!(response.clears, None);
}

#[test]
fn request_sense_reports_a_deferred_error_ahead_of_a_stopped_lu() {
    let response = respond(plan_deferred(
        &request_sense_header(18, 18),
        with_power(Power::Stopped),
        None,
    ));
    assert_eq!(response.status, STATUS_GOOD);
    assert_eq!(response.data[0], 0x71);
    assert_eq!(response.data[2], 0x03);
    assert_eq!(response.data[12..14], [0x11, 0x00]);
    assert_eq!(response.clears, DEFERRED_ON_1);
}

#[test]
fn request_sense_reports_a_deferred_error_once_the_lu_is_ready() {
    let response = respond(plan_deferred(&request_sense_header(18, 18), bound(), None));
    assert_eq!(response.status, STATUS_GOOD);
    assert_eq!(response.data[0], 0x71);
    assert_eq!(response.data[2], 0x03);
    assert_eq!(response.data[12..14], [0x11, 0x00]);
    assert_eq!(response.clears, DEFERRED_ON_1);
}

#[test]
fn a_unit_attention_is_reported_ahead_of_a_deferred_error() {
    for header in [bhs(0x00, 0x80, 0, 0, 1), request_sense_header(18, 18)] {
        let response = respond(plan_deferred(&header, bound(), Some(CHANGED)));
        assert_eq!(response.clears, Some(reported_on(1)));
    }
}

fn with_attribute(mut header: [u8; 48], attribute: u8) -> [u8; 48] {
    header[1] = (header[1] & !0x07) | attribute;
    header
}

#[test]
fn untagged_is_simple_and_aca_or_a_reserved_value_is_no_attribute() {
    let header = bhs(0x00, 0x80, 0, 0, 1);
    let expected = [
        Some(Attribute::Simple),
        Some(Attribute::Simple),
        Some(Attribute::Ordered),
        Some(Attribute::HeadOfQueue),
        None,
        None,
        None,
        None,
    ];
    for (value, attribute) in expected.into_iter().enumerate() {
        assert_eq!(
            task_attribute(&with_attribute(header, value as u8)),
            attribute,
            "ATTR {value}"
        );
    }
}

/// SAM-3 5.9.5, for every command and on every LUN. The command enters no
/// Task Set, so it clears no condition.
#[test]
fn a_task_attribute_that_is_not_valid_is_invalid_message_error() {
    for attribute in 4..=7 {
        for header in [
            bhs(0x00, 0x80, 0, 0, 1),
            inquiry_bhs(),
            read_write(0x28, 0xC0, 512, 0, 1),
            read_write(0x2A, 0xA0, 512, 0, 1),
        ] {
            let header = with_attribute(header, attribute);
            for presence in [
                bound(),
                LunPresence::Unbound { removable: false },
                LunPresence::Missing,
            ] {
                expect_sense(
                    plan_at(&header, presence, 1),
                    SenseData::invalid_message_error(),
                );
            }
            let pending = respond(plan_pending(&header, bound(), 1));
            assert_eq!(pending.sense, Some(SenseData::invalid_message_error()));
            assert_eq!(pending.clears, None);
        }
    }
    for attribute in 0..=3 {
        let header = with_attribute(read_write(0x28, 0xC0, 512, 0, 1), attribute);
        assert!(matches!(plan_at(&header, bound(), 1), Plan::Read(_)));
    }
}

fn reach_of(header: &[u8; 48], presence: LunPresence) -> Option<(u64, u64, Access, ReachStage)> {
    plan_at(header, presence, 1)
        .reach(presence)
        .map(|reach| (reach.lba, reach.end, reach.access, reach.stage))
}

#[test]
fn a_medium_command_claims_its_lbas_as_what_it_does_there() {
    use ReachStage::{Claimed, Collected};
    let whole = u64::MAX;
    assert_eq!(
        reach_of(&read_write(0x28, 0xC0, 1024, 3, 2), bound()),
        Some((3, 5, Access::Read, Collected))
    );
    assert_eq!(
        reach_of(&read_write(0x2A, 0xA0, 1024, 3, 2), bound()),
        Some((3, 5, Access::Write, Claimed))
    );
    // WRITE AND VERIFY (10).
    assert_eq!(
        reach_of(&read_write(0x2E, 0xA0, 512, 6, 1), bound()),
        Some((6, 7, Access::Write, Claimed))
    );
    // VERIFY (10) with BYTCHK=00b.
    assert_eq!(
        reach_of(&verify10(0, 0, 4, 3), bound()),
        Some((4, 7, Access::Read, Collected))
    );
    // VERIFY (10) with BYTCHK=01b.
    assert_eq!(
        reach_of(&verify10_out(0x02, 1024, 4, 2), bound()),
        Some((4, 6, Access::Read, Claimed))
    );
    // VERIFY (10) with BYTCHK=11b.
    assert_eq!(
        reach_of(&verify10_out(0x06, 512, 4, 3), bound()),
        Some((4, 7, Access::Read, Claimed))
    );
    assert_eq!(
        reach_of(&compare_and_write_header(0, 1024, 2, 1), bound()),
        Some((2, 3, Access::Sequence, Claimed))
    );
    assert_eq!(
        reach_of(&orwrite_header(0, 1024, 4, 2), bound()),
        Some((4, 6, Access::Sequence, Claimed))
    );
    assert_eq!(
        reach_of(&write_same_header(0, 512, 2, 3), bound()),
        Some((2, 5, Access::Write, Claimed))
    );
    assert_eq!(
        reach_of(&write_same16_header(0x01, 0, 2, 3), bound()),
        Some((2, 5, Access::Write, Collected))
    );
    assert_eq!(
        reach_of(&synchronize_cache_header(2, 1), bound()),
        Some((0, whole, Access::Flush, Collected))
    );
    // Its LBAs are in the parameter list.
    assert_eq!(
        reach_of(&unmap_header(24, 24, false), thin_disk()),
        Some((0, whole, Access::Unknown, Claimed))
    );
    assert_eq!(
        reach_of(&format_unit_bhs(0, 0x80, 0), bound()),
        Some((0, whole, Access::Sequence, Collected))
    );
    assert_eq!(
        reach_of(&format_unit_bhs(0x10, 0xA0, 4), bound()),
        Some((0, whole, Access::Sequence, Claimed))
    );
}

#[test]
fn a_command_with_no_lba_range_claims_nothing() {
    let pre_fetch = read_write(0x34, 0x80, 0, 0, 1);
    let start_stop = bhs(0x1B, 0x80, 0, 0, 1);
    let no_blocks = read_write(0x2A, 0x80, 0, 3, 0);
    for header in [
        bhs(0x00, 0x80, 0, 0, 1),
        inquiry_bhs(),
        pre_fetch,
        start_stop,
        no_blocks,
        // Refused, so it reaches no LBA.
        read_write(0x28, 0xC0, 512, 9, 1),
    ] {
        assert_eq!(reach_of(&header, bound()), None, "opcode {:#x}", header[32]);
    }
    assert_eq!(
        reach_of(
            &read_write(0x28, 0xC0, 512, 0, 1),
            LunPresence::Unbound { removable: false }
        ),
        None
    );
}

/// Only a command that will get an R2T collects before it waits.
#[test]
fn a_command_collects_when_it_solicits_data_out() {
    let collects = |header: &[u8; 48], presence| plan_at(header, presence, 1).collects();
    assert!(collects(&read_write(0x2A, 0xA0, 512, 0, 1), bound()));
    assert!(collects(&compare_and_write_header(0, 1024, 2, 1), bound()));
    assert!(collects(&unmap_header(24, 24, false), thin_disk()));
    assert!(collects(&write_same_header(0, 512, 2, 3), bound()));
    assert!(collects(&format_unit_bhs(0x10, 0xA0, 4), bound()));
    assert!(!collects(&read_write(0x2A, 0x80, 0, 3, 0), bound()));
    assert!(!collects(&unmap_header(0, 0, false), thin_disk()));
    assert!(!collects(&read_write(0x28, 0xC0, 512, 0, 1), bound()));
    assert!(!collects(&write_same16_header(0x01, 0, 2, 3), bound()));
    assert!(!collects(&format_unit_bhs(0, 0x80, 0), bound()));
    assert!(!collects(&bhs(0x00, 0x80, 0, 0, 1), bound()));
    // Refused before any Data-Out.
    assert!(!collects(&read_write(0x2A, 0xA0, 512, 9, 1), bound()));
}

/// `header` with `dsl` bytes of Immediate data, planned on LUN 1 of a
/// Session whose Immediate data limit is `limit` (ADR-0103).
fn plan_immediate(
    header: &[u8; 48],
    dsl: u32,
    limit: u32,
    attention: Option<UnitAttention>,
) -> Plan {
    let mut header = *header;
    header[5..8].copy_from_slice(&dsl.to_be_bytes()[1..4]);
    plan_command(
        &header,
        &CommandContext {
            presence: bound(),
            lun_number: 1,
            identity: &identity(),
            target_port: &TargetPort {
                target_name: "iqn.t".into(),
                tpgt: 1,
            },
            lun0_peripheral: 0x0C,
            inventory: &INVENTORY,
            attention,
            deferred: None,
            immediate_limit: limit,
            iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
            reservation: None,
        },
    )
}

/// WRITE (10) of `blocks` 512-byte blocks at LBA 0, with `edtl`.
fn write10_header(blocks: u8, edtl: u32) -> [u8; 48] {
    let mut header = bhs(0x2A, 0xA0, edtl, 0, 1);
    header[40] = blocks;
    header
}

#[test]
fn immediate_data_on_a_session_that_agreed_no_is_unexpected_unsolicited_data() {
    let plan = plan_immediate(&write10_header(1, 512), 512, 0, None);
    assert_eq!(
        sense_of(plan),
        Some(SenseData::unexpected_unsolicited_data())
    );
}

#[test]
fn immediate_data_without_the_w_bit_is_unexpected_unsolicited_data() {
    let mut read = bhs(0x28, 0xC0, 512, 0, 1);
    read[40] = 1;
    let plan = plan_immediate(&read, 512, 65_536, None);
    assert_eq!(
        sense_of(plan),
        Some(SenseData::unexpected_unsolicited_data())
    );
}

#[test]
fn immediate_data_past_first_burst_length_is_an_incorrect_amount() {
    let plan = plan_immediate(&write10_header(4, 2048), 2048, 1024, None);
    assert_eq!(sense_of(plan), Some(SenseData::incorrect_amount_of_data()));
}

#[test]
fn immediate_data_past_the_expected_length_is_an_incorrect_amount() {
    let plan = plan_immediate(&write10_header(1, 512), 1024, 65_536, None);
    assert_eq!(sense_of(plan), Some(SenseData::incorrect_amount_of_data()));
}

/// The iSCSI condition ends the command first, and a pending unit attention
/// waits for the next command (ADR-0103).
#[test]
fn an_immediate_data_refusal_comes_before_a_unit_attention() {
    let plan = plan_immediate(&write10_header(1, 512), 512, 0, Some(CHANGED));
    assert_eq!(
        sense_of(plan),
        Some(SenseData::unexpected_unsolicited_data())
    );
}

#[test]
fn immediate_data_that_fits_plans_the_write() {
    let plan = plan_immediate(&write10_header(1, 512), 512, 65_536, None);
    assert!(matches!(plan, Plan::Write(_)), "{plan:?}");
}

/// Data past the CDB's byte count but within the Expected Data Transfer
/// Length is taken, and the write reports the underflow (ADR-0056).
#[test]
fn immediate_data_past_the_cdb_within_the_expected_length_plans_the_write() {
    let plan = plan_immediate(&write10_header(1, 1024), 1024, 65_536, None);
    match plan {
        Plan::Write(range) => {
            assert_eq!(range.bytes, 512);
            assert_eq!(range.residual, Residual::Underflow(512));
        }
        other => panic!("expected a write, got {other:?}"),
    }
}

fn extended_copy_header(edtl: u32, parameter_list_length: u32) -> [u8; 48] {
    let mut header = bhs(0x83, 0xA0, edtl, 0, 1);
    header[42..46].copy_from_slice(&parameter_list_length.to_be_bytes());
    header
}

fn receive_copy_results_header(service_action: u8, allocation_length: u32) -> [u8; 48] {
    let mut header = bhs(0x84, 0xC0, allocation_length, 0, 1);
    header[33] = service_action;
    header[42..46].copy_from_slice(&allocation_length.to_be_bytes());
    header
}

#[test]
fn extended_copy_collects_its_parameter_list_and_claims_the_whole_lu() {
    let plan = plan_medium(&extended_copy_header(76, 76), bound());
    assert_eq!(
        plan,
        Plan::ParameterList(ParameterListTransfer {
            bytes: 76,
            residual: Residual::Exact,
            kind: ParameterListKind::ExtendedCopy,
        })
    );
    let reach = plan.reach(bound()).expect("a copy claims its LU");
    assert_eq!((reach.lba, reach.end), (0, u64::MAX));
    assert_eq!(reach.access, Access::Write);
}

/// SPC-3 6.3.1: a parameter list length of zero is no error and does
/// nothing. A list longer than a medium buffer holds more descriptors than
/// the copy manager allows.
#[test]
fn extended_copy_of_no_list_is_good_and_of_too_long_a_list_is_refused() {
    match plan_medium(&extended_copy_header(0, 0), bound()) {
        Plan::Respond(response) => assert_eq!(response.status, STATUS_GOOD),
        other => panic!("expected good, got {other:?}"),
    }
    assert_eq!(
        sense_of(plan_medium(
            &extended_copy_header(262_145, 262_145),
            bound()
        )),
        Some(SenseData::parameter_list_length_error())
    );
}

#[test]
fn extended_copy_needs_a_data_lun_with_a_medium() {
    for (presence, sense) in [
        (
            LunPresence::Administrative { peripheral: 0x0C },
            SenseData::invalid_opcode(),
        ),
        (
            LunPresence::Missing,
            SenseData::logical_unit_not_supported(),
        ),
        (
            LunPresence::Unbound { removable: true },
            SenseData::medium_not_present(),
        ),
    ] {
        assert_eq!(
            sense_of(plan_at(&extended_copy_header(76, 76), presence, 1)),
            Some(sense)
        );
    }
    let stopped = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
        state: LuState {
            power: Power::Stopped,
            ..LuState::default()
        },
    };
    assert_eq!(
        sense_of(plan_at(&extended_copy_header(76, 76), stopped, 1)),
        Some(SenseData::initializing_command_required())
    );
}

#[test]
fn receive_copy_results_returns_operating_parameters_in_any_state() {
    let formatting = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: false,
        removable: false,
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
        state: LuState {
            format: FormatState::InProgress { progress: 1 },
            ..LuState::default()
        },
    };
    for presence in [
        bound(),
        LunPresence::Unbound { removable: true },
        formatting,
    ] {
        match plan_at(&receive_copy_results_header(0x03, 1024), presence, 1) {
            Plan::Respond(response) => {
                assert_eq!(response.status, STATUS_GOOD);
                assert_eq!(response.data, operating_parameters());
            }
            other => panic!("expected operating parameters, got {other:?}"),
        }
    }
    match plan_at(&receive_copy_results_header(0x03, 8), bound(), 1) {
        Plan::Respond(response) => assert_eq!(response.data.len(), 8),
        other => panic!("expected truncated data, got {other:?}"),
    }
}

#[test]
fn receive_copy_results_asks_the_copy_manager_about_one_copy_in_any_state() {
    for presence in [bound(), LunPresence::Unbound { removable: false }] {
        for (service_action, action) in [
            (0x00, CopyResultsAction::CopyStatus),
            (0x04, CopyResultsAction::FailedSegmentDetails),
        ] {
            let mut header = receive_copy_results_header(service_action, 96);
            header[34] = 7;
            assert_eq!(
                plan_at(&header, presence, 1),
                Plan::CopyResults {
                    action,
                    list_id: 7,
                    allocation_length: 96,
                }
            );
        }
    }
}

/// RECEIVE DATA returns held data, which no supported segment descriptor
/// holds (SPC-3 6.17.3), and LUN 0 is no copy manager.
#[test]
fn receive_copy_results_refuses_other_service_actions_and_lun_0() {
    for service_action in [0x01, 0x02, 0x05, 0x1F] {
        assert_eq!(
            sense_of(plan_medium(
                &receive_copy_results_header(service_action, 64),
                bound()
            )),
            Some(SenseData::invalid_field_in_cdb()),
            "service action {service_action:#04x}"
        );
    }
    assert_eq!(
        sense_of(plan_at(
            &receive_copy_results_header(0x03, 64),
            LunPresence::Administrative { peripheral: 0x0C },
            0
        )),
        Some(SenseData::invalid_opcode())
    );
}

fn get_lba_status_header(lba: u64, allocation_length: u32, report: u8, edtl: u32) -> [u8; 48] {
    let mut header = bhs(0x9E, 0xC0, edtl, 0, 1);
    header[33] = 0x12;
    header[34..42].copy_from_slice(&lba.to_be_bytes());
    header[42..46].copy_from_slice(&allocation_length.to_be_bytes());
    header[46] = report;
    header
}

/// The descriptors of GET LBA STATUS parameter data as LBA, block count and
/// PROVISIONING STATUS.
fn lba_descriptors(data: &[u8]) -> Vec<(u64, u32, u8)> {
    data[8..]
        .chunks(16)
        .map(|descriptor| {
            (
                u64::from_be_bytes(descriptor[..8].try_into().unwrap()),
                u32::from_be_bytes(descriptor[8..12].try_into().unwrap()),
                descriptor[12],
            )
        })
        .collect()
}

#[test]
fn get_lba_status_on_a_thin_lu_looks_at_the_map() {
    let plan = plan_at(&get_lba_status_header(3, 24, 0x00, 24), thin_disk(), 1);
    let expected = LbaStatusPlan {
        lba: 3,
        report: ReportType::All,
        allocation_length: 24,
        capacity_blocks: 8,
    };
    assert_eq!(plan, Plan::LbaStatus(expected));
    assert_eq!(expected.max_descriptors(), 1);
    assert_eq!(plan.reach(thin_disk()), None, "it waits for no write");
    assert!(!plan.collects());
}

#[test]
fn get_lba_status_on_a_fully_provisioned_lu_is_mapped() {
    let reply = expect_data(plan_at(&get_lba_status_header(2, 64, 0x00, 64), bound(), 1));
    assert_eq!(reply.data.len(), 24);
    assert_eq!(reply.residual, Residual::Underflow(40));
    assert_eq!(reply.data[..4], 20u32.to_be_bytes());
    // COMPLETION CONDITION 011b, the capacity, and RTP.
    assert_eq!(reply.data[7], 0x07);
    assert_eq!(lba_descriptors(&reply.data), vec![(2, 6, 0x0)]);

    let reply = expect_data(plan_at(&get_lba_status_header(0, 64, 0x01, 64), bound(), 1));
    assert_eq!(lba_descriptors(&reply.data), vec![(0, 8, 0x3)]);

    for report in [0x03, 0x04, 0x10] {
        let reply = expect_data(plan_at(
            &get_lba_status_header(0, 64, report, 64),
            bound(),
            1,
        ));
        assert_eq!(reply.data.len(), 8, "{report:#04X}");
        assert_eq!(reply.data[..4], 4u32.to_be_bytes(), "{report:#04X}");
    }
}

#[test]
fn get_lba_status_cuts_its_data_to_the_allocation_length() {
    let reply = expect_data(plan_at(&get_lba_status_header(0, 8, 0x00, 24), bound(), 1));
    assert_eq!(reply.data.len(), 8);
    assert_eq!(reply.data[..4], 20u32.to_be_bytes());
    assert_eq!(reply.residual, Residual::Underflow(16));

    let reply = expect_data(plan_at(
        &get_lba_status_header(0, 0, 0x00, 0),
        thin_disk(),
        1,
    ));
    assert!(reply.data.is_empty());
    assert_eq!(reply.residual, Residual::Exact);
}

#[test]
fn get_lba_status_at_or_past_the_capacity_is_lba_out_of_range() {
    for lba in [8, 9, 1 << 63, u64::MAX] {
        for presence in [bound(), thin_disk()] {
            expect_sense(
                plan_at(&get_lba_status_header(lba, 24, 0x00, 24), presence, 1),
                SenseData::lba_out_of_range(),
            );
        }
    }
    // The range is checked before the allocation length.
    expect_sense(
        plan_at(&get_lba_status_header(8, 0, 0x00, 0), thin_disk(), 1),
        SenseData::lba_out_of_range(),
    );
}

#[test]
fn get_lba_status_with_a_reserved_report_type_is_invalid_field() {
    expect_sense(
        plan_at(&get_lba_status_header(0, 24, 0x05, 24), thin_disk(), 1),
        SenseData::invalid_field_in_cdb(),
    );
}

#[test]
fn get_lba_status_needs_a_ready_bound_data_lun() {
    let header = get_lba_status_header(0, 24, 0x00, 24);
    expect_sense(
        plan_at(&header, LunPresence::Unbound { removable: false }, 1),
        SenseData::medium_not_present(),
    );
    expect_sense(
        plan_at(&header, LunPresence::Missing, 1),
        SenseData::logical_unit_not_supported(),
    );
    expect_sense(
        plan_at(&header, LunPresence::Administrative { peripheral: 0x0C }, 0),
        SenseData::invalid_opcode(),
    );
    expect_sense(
        plan_at(&header, ejected(), 1),
        SenseData::medium_not_present_tray_open(),
    );
    expect_sense(
        plan_at(&header, with_format(FormatState::Corrupt), 1),
        SenseData::medium_format_corrupted(),
    );
    let lost = LunPresence::Bound {
        block_size: 512,
        capacity_bytes: 4096,
        buffer_bytes: 262_144,
        thin: true,
        removable: false,
        write_protected: false,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
        state: LuState {
            medium: Medium::Lost,
            ..LuState::default()
        },
    };
    expect_sense(plan_at(&header, lost, 1), SenseData::medium_not_present());
}

fn persistent_reserve_in(action: u8, allocation_length: u16, edtl: u32) -> [u8; 48] {
    let mut header = bhs(0x5E, 0xC0, edtl, 0, 1);
    header[33] = action;
    header[39..41].copy_from_slice(&allocation_length.to_be_bytes());
    header
}

fn register(action: u8, parameter_list_length: u32, edtl: u32) -> [u8; 48] {
    let mut header = bhs(0x5F, 0xA0, edtl, 0, 1);
    header[33] = action;
    header[37..41].copy_from_slice(&parameter_list_length.to_be_bytes());
    header
}

/// Every LU state but a format, because Registrations are LU state, not
/// medium state (ADR-0117).
fn registration_states() -> [LunPresence; 5] {
    let state = |medium, power, format| LuState {
        medium,
        power,
        format,
    };
    [
        bound(),
        removable(state(Medium::Ejected, Power::Active, FormatState::Idle)),
        with_power(Power::Stopped),
        removable(state(Medium::Lost, Power::Active, FormatState::Idle)),
        removable(state(Medium::Loaded, Power::Active, FormatState::Corrupt)),
    ]
}

/// Each of the four service actions, on any data LUN.
#[test]
fn persistent_reserve_in_answers_on_a_data_lun_bound_or_not() {
    let unbound = LunPresence::Unbound { removable: false };
    for (action, service_action) in [
        (0x00, PrinServiceAction::ReadKeys),
        (0x01, PrinServiceAction::ReadReservation),
        (0x02, PrinServiceAction::ReportCapabilities),
        (0x03, PrinServiceAction::ReadFullStatus),
    ] {
        for presence in registration_states().into_iter().chain([unbound]) {
            assert_eq!(
                plan_at(&persistent_reserve_in(action, 16, 16), presence, 1),
                Plan::PersistentReserveIn {
                    service_action,
                    allocation_length: 16
                },
                "{action} {presence:?}"
            );
        }
    }
}

/// SPC-3 table 102: 04h to 1Fh are reserved.
#[test]
fn persistent_reserve_in_refuses_a_reserved_service_action() {
    for action in 0x04..=0x1F {
        expect_sense(
            plan_at(&persistent_reserve_in(action, 16, 16), bound(), 1),
            SenseData::invalid_field_in_cdb(),
        );
    }
}

#[test]
fn register_collects_its_list_on_a_bound_lun() {
    for (action, ignore_existing) in [(0x00, false), (0x06, true)] {
        for presence in registration_states() {
            assert_eq!(
                plan_at(&register(action, 24, 24), presence, 1),
                Plan::ParameterList(ParameterListTransfer {
                    bytes: 24,
                    residual: Residual::Exact,
                    kind: ParameterListKind::ReserveOut(ProutAction::Register { ignore_existing }),
                }),
                "{presence:?}"
            );
        }
    }
}

/// A parameter list needs a medium buffer, which an unbound LU has none of
/// (ADR-0117).
#[test]
fn register_on_an_unbound_lun_is_medium_not_present() {
    let unbound = LunPresence::Unbound { removable: false };
    assert_eq!(
        sense_of(plan_at(&register(0x00, 24, 24), unbound, 1)),
        Some(SenseData::medium_not_present())
    );
}

#[test]
fn persistent_reserve_needs_a_data_lun_and_no_format() {
    let administrative = LunPresence::Administrative { peripheral: 0x0C };
    let formatting = removable(LuState {
        format: FormatState::InProgress { progress: 9 },
        ..LuState::default()
    });
    for header in [persistent_reserve_in(0x00, 16, 16), register(0x00, 24, 24)] {
        assert_eq!(
            sense_of(plan_at(&header, administrative, 0)),
            Some(SenseData::invalid_opcode())
        );
        assert_eq!(
            sense_of(plan_at(&header, LunPresence::Missing, 9)),
            Some(SenseData::logical_unit_not_supported())
        );
        assert_eq!(
            sense_of(plan_at(&header, formatting, 1)),
            Some(SenseData::format_in_progress(9))
        );
    }
}

/// SPC-3 6.12.1: with SPEC_I_PT=0 the list is 24 bytes, so any other
/// length is refused before Data-Out, and so is a list the Expected Data
/// Transfer Length leaves out.
#[test]
fn register_with_another_list_length_is_a_length_error() {
    for (parameter_list_length, edtl) in [(0, 0), (23, 23), (25, 25), (0x1_0000, 24), (24, 0)] {
        assert_eq!(
            sense_of(plan_at(
                &register(0x00, parameter_list_length, edtl),
                bound(),
                1
            )),
            Some(SenseData::parameter_list_length_error()),
            "length {parameter_list_length} edtl {edtl}"
        );
    }
}

#[test]
fn register_collects_what_the_expected_length_allows() {
    assert_eq!(
        plan_at(&register(0x00, 24, 16), bound(), 1),
        Plan::ParameterList(ParameterListTransfer {
            bytes: 16,
            residual: Residual::Overflow(8),
            kind: ParameterListKind::ReserveOut(ProutAction::Register {
                ignore_existing: false
            }),
        })
    );
}

#[test]
fn persistent_reserve_out_service_actions_not_supported_are_invalid_field() {
    assert_eq!(
        sense_of(plan_at(&register(0x07, 24, 24), bound(), 1)),
        Some(SenseData::invalid_field_in_cdb())
    );
}

/// RESERVE, RELEASE, CLEAR, PREEMPT and PREEMPT AND ABORT collect the same
/// basic list (SPC-3 6.12.3).
#[test]
fn reserve_release_clear_and_preempt_collect_their_list() {
    let mut preempt_and_abort = register(0x05, 24, 24);
    preempt_and_abort[34] = 0x03;
    let mut reserve = register(0x01, 24, 24);
    reserve[34] = 0x03;
    let mut release = register(0x02, 24, 24);
    release[34] = 0x05;
    let mut preempt = register(0x04, 24, 24);
    preempt[34] = 0x01;
    for (header, action) in [
        (register(0x03, 24, 24), ProutAction::Clear),
        (
            preempt,
            ProutAction::Preempt {
                kind: Some(ReservationType::WriteExclusive),
                abort: false,
            },
        ),
        (
            preempt_and_abort,
            ProutAction::Preempt {
                kind: Some(ReservationType::ExclusiveAccess),
                abort: true,
            },
        ),
        (
            reserve,
            ProutAction::Reserve(ReservationType::ExclusiveAccess),
        ),
        (
            release,
            ProutAction::Release(ReservationType::WriteExclusiveRegistrantsOnly),
        ),
    ] {
        assert_eq!(
            plan_at(&header, bound(), 1),
            Plan::ParameterList(ParameterListTransfer {
                bytes: 24,
                residual: Residual::Exact,
                kind: ParameterListKind::ReserveOut(action),
            })
        );
        assert_eq!(
            sense_of(plan_at(
                &header,
                LunPresence::Unbound { removable: false },
                1
            )),
            Some(SenseData::medium_not_present())
        );
    }
}

/// `plan_at` on LUN 1 under a Persistent reservation another port holds,
/// with `attention` pending.
fn plan_reserved(
    header: &[u8; 48],
    presence: LunPresence,
    attention: Option<UnitAttention>,
    restriction: Restriction,
) -> Plan {
    plan_command(
        header,
        &CommandContext {
            presence,
            lun_number: 1,
            identity: &identity(),
            target_port: &TargetPort {
                target_name: "iqn.t".into(),
                tpgt: 1,
            },
            lun0_peripheral: 0x0C,
            inventory: &INVENTORY,
            attention,
            deferred: None,
            immediate_limit: riscsi_iscsi::FIRST_BURST_LENGTH,
            iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
            reservation: Some(restriction),
        },
    )
}

const EXCLUSIVE_ACCESS: Restriction = Restriction {
    excluded: Some(Excluded::ReadsAndWrites),
    registered: false,
};

fn conflict_of(plan: Plan) -> bool {
    match plan {
        Plan::Respond(response) => {
            response.status == STATUS_RESERVATION_CONFLICT && response.sense.is_none()
        }
        _ => false,
    }
}

/// SBC-3 table 5: a READ conflicts under Exclusive Access and runs under
/// Write Exclusive, and a WRITE conflicts under both, with no sense and
/// before any Data-Out.
#[test]
fn a_reservation_conflict_is_its_status_alone() {
    let read = bhs(0x28, 0xC0, 512, 0, 1);
    let write = bhs(0x2A, 0xA0, 512, 0, 1);
    let writes = Restriction {
        excluded: Some(Excluded::Writes),
        registered: true,
    };
    let response = respond(plan_reserved(&write, bound(), None, writes));
    assert_eq!(response.status, STATUS_RESERVATION_CONFLICT);
    assert_eq!(response.sense, None);
    assert!(response.data.is_empty());
    assert_eq!(response.clears, None);
    assert!(conflict_of(plan_reserved(
        &read,
        bound(),
        None,
        EXCLUSIVE_ACCESS
    )));
    assert!(!conflict_of(plan_reserved(&read, bound(), None, writes)));
    let registrant = Restriction {
        excluded: None,
        registered: true,
    };
    assert!(!conflict_of(plan_reserved(
        &write,
        bound(),
        None,
        registrant
    )));
}

/// RESERVE and RELEASE, (6) and (10), are INVALID OPERATION CODE on a data
/// LUN, on LUN 0, and under a Persistent reservation another port holds,
/// which they do not conflict with (ADR-0121).
#[test]
fn reserve_and_release_are_invalid_opcode() {
    for opcode in [0x16, 0x17, 0x56, 0x57] {
        let header = bhs(opcode, 0x80, 0, 0, 1);
        for plan in [
            plan_at(&header, bound(), 1),
            plan_at(&header, LunPresence::Administrative { peripheral: 0x0C }, 0),
            plan_reserved(&header, bound(), None, EXCLUSIVE_ACCESS),
        ] {
            let response = respond(plan);
            assert_eq!(response.status, STATUS_CHECK_CONDITION, "{opcode:#04x}");
            assert_eq!(
                response.sense,
                Some(SenseData::invalid_opcode()),
                "{opcode:#04x}"
            );
        }
    }
}

/// SANITIZE is INVALID OPERATION CODE for every service action, with or
/// without parameter data, on a data LUN, on LUN 0, and under a Persistent
/// reservation another port holds, which it does not conflict with. REPORT
/// SUPPORTED OPERATION CODES reports it as not supported (ADR-0122).
#[test]
fn sanitize_is_invalid_opcode() {
    for service_action in [0x01, 0x02, 0x03, 0x1F] {
        // OVERWRITE carries a four-byte header and one block of pattern.
        let (flags, parameter_list_length) = if service_action == 0x01 {
            (0xA0, 516u16)
        } else {
            (0x80, 0)
        };
        let mut header = bhs(0x48, flags, u32::from(parameter_list_length), 0, 1);
        header[33] = service_action;
        header[39..41].copy_from_slice(&parameter_list_length.to_be_bytes());
        for plan in [
            plan_at(&header, bound(), 1),
            plan_at(&header, LunPresence::Administrative { peripheral: 0x0C }, 0),
            plan_reserved(&header, bound(), None, EXCLUSIVE_ACCESS),
        ] {
            let response = respond(plan);
            assert_eq!(
                response.status, STATUS_CHECK_CONDITION,
                "{service_action:#04x}"
            );
            assert_eq!(
                response.sense,
                Some(SenseData::invalid_opcode()),
                "{service_action:#04x}"
            );
        }
    }
    let ask = report_supported_operation_codes(0x01, 0x48, 0);
    for (presence, lun) in [
        (LunPresence::Administrative { peripheral: 0x0C }, 0),
        (bound(), 1),
        (thin_disk(), 1),
    ] {
        let reply = expect_data(plan_at(&ask, presence, lun));
        assert_eq!(reply.data, [0, 0x01, 0, 0], "{presence:?}");
    }
}

/// SAM-3 5.3.2: a reset condition goes before the conflict, and the
/// conflict before every other condition, which it leaves pending.
#[test]
fn a_conflict_comes_after_a_reset_and_before_other_conditions() {
    let write = bhs(0x2A, 0xA0, 512, 0, 1);
    let reset = UnitAttention::LogicalUnitReset;
    assert_eq!(
        sense_of(plan_reserved(
            &write,
            bound(),
            Some(reset),
            EXCLUSIVE_ACCESS
        )),
        Some(SenseData::bus_device_reset_function_occurred())
    );
    for attention in [
        CHANGED,
        UnitAttention::MediumRemoved,
        UnitAttention::ReservationsReleased,
    ] {
        assert!(conflict_of(plan_reserved(
            &write,
            bound(),
            Some(attention),
            EXCLUSIVE_ACCESS
        )));
    }
}

/// SAM-3 5.3.2: the conflict goes before a CHECK CONDITION of the LU's
/// state or of the CDB.
#[test]
fn a_conflict_comes_before_refusals_of_state_and_cdb() {
    let unbound = LunPresence::Unbound { removable: false };
    let formatting = removable(LuState {
        format: FormatState::InProgress { progress: 9 },
        ..LuState::default()
    });
    let write = bhs(0x2A, 0xA0, 512, 0, 1);
    for presence in [unbound, formatting] {
        assert!(conflict_of(plan_reserved(
            &write,
            presence,
            None,
            EXCLUSIVE_ACCESS
        )));
    }
    let mut malformed = write;
    malformed[33] = 0x01;
    assert!(conflict_of(plan_reserved(
        &malformed,
        bound(),
        None,
        EXCLUSIVE_ACCESS
    )));
    let mut reserve = register(0x01, 24, 24);
    reserve[34] = 0x01;
    assert!(conflict_of(plan_reserved(
        &reserve,
        unbound,
        None,
        EXCLUSIVE_ACCESS
    )));
}

/// INQUIRY, REPORT LUNS and REQUEST SENSE run under every reservation, and
/// still report or keep a pending condition as they do without one.
#[test]
fn commands_every_type_allows_run_as_without_a_reservation() {
    let inquiry = {
        let mut header = bhs(0x12, 0xC0, 36, 0, 1);
        header[36] = 36;
        header
    };
    let request_sense = {
        let mut header = bhs(0x03, 0xC0, 18, 0, 1);
        header[36] = 18;
        header
    };
    for header in [inquiry, request_sense] {
        assert_eq!(
            plan_reserved(&header, bound(), Some(CHANGED), EXCLUSIVE_ACCESS),
            plan_pending(&header, bound(), 1)
        );
    }
}

/// A thin LU on a read-only Block Device (ADR-0119).
fn write_protected() -> LunPresence {
    let LunPresence::Bound {
        block_size,
        capacity_bytes,
        buffer_bytes,
        thin,
        removable,
        state,
        ..
    } = thin_disk()
    else {
        unreachable!("thin_disk is bound");
    };
    LunPresence::Bound {
        block_size,
        capacity_bytes,
        buffer_bytes,
        thin,
        removable,
        state,
        write_protected: true,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    }
}

#[test]
fn every_command_that_alters_the_medium_is_write_protected() {
    let headers = [
        ("WRITE (6)", write6_header(512, 0, 1)),
        ("WRITE (10)", read_write(0x2A, 0xA0, 512, 0, 1)),
        ("WRITE (12)", read_write12(0xAA, 0xA0, 512, 0, 1)),
        ("WRITE (16)", read_write16(0x8A, 0xA0, 512, 0, 1)),
        ("WRITE AND VERIFY (10)", read_write(0x2E, 0xA0, 512, 0, 1)),
        ("WRITE AND VERIFY (16)", read_write16(0x8E, 0xA0, 512, 0, 1)),
        ("ORWRITE", orwrite_header(0, 512, 0, 1)),
        ("COMPARE AND WRITE", compare_and_write_header(0, 1024, 0, 1)),
        ("WRITE SAME (10)", write_same_header(0, 512, 0, 1)),
        (
            "WRITE SAME (10) UNMAP",
            write_same_header(UNMAP_BIT, 512, 0, 1),
        ),
        ("WRITE SAME (16) NDOB", write_same16_header(0x01, 0, 0, 1)),
        ("UNMAP", unmap_header(24, 24, false)),
        ("FORMAT UNIT", format_unit_bhs(0, 0x80, 0)),
        ("FORMAT UNIT with a list", format_unit_bhs(0x10, 0xA0, 4)),
    ];
    for (name, header) in headers {
        assert_eq!(
            sense_of(plan_at(&header, write_protected(), 1)),
            Some(SenseData::write_protected()),
            "{name}"
        );
        assert!(
            sense_of_or_none(plan_at(&header, thin_disk(), 1)).is_none(),
            "{name} runs on a writable LU"
        );
    }
}

fn sense_of_or_none(plan: Plan) -> Option<SenseData> {
    match plan {
        Plan::Respond(response) => response.sense,
        _ => None,
    }
}

#[test]
fn a_write_protected_lu_runs_what_leaves_the_medium_alone() {
    let headers = [
        ("READ (10)", read_write(0x28, 0xC0, 512, 0, 1)),
        ("VERIFY (10)", read_write(0x2F, 0x80, 0, 0, 1)),
        ("PRE-FETCH (10)", pre_fetch_header(0, 1)),
        ("SYNCHRONIZE CACHE (10)", synchronize_cache_header(0, 0)),
        ("EXTENDED COPY", extended_copy_header(64, 64)),
    ];
    for (name, header) in headers {
        assert_eq!(
            plan_at(&header, write_protected(), 1),
            plan_at(&header, thin_disk(), 1),
            "{name}"
        );
    }
}

#[test]
fn mode_sense_sets_wp_on_a_write_protected_lu_only() {
    let header = mode_sense6_header(0x3F, 255, 255);
    let protected = expect_data(plan_at(&header, write_protected(), 1));
    assert_eq!(protected.data[2], 0x90, "WP and DPOFUA");
    let writable = expect_data(plan_at(&header, thin_disk(), 1));
    assert_eq!(writable.data[2], 0x10, "DPOFUA only");
    assert_eq!(protected.data[3..], writable.data[3..]);
}

#[test]
fn a_command_that_asks_to_change_no_block_is_good_on_a_write_protected_lu() {
    let headers = [
        ("WRITE (10)", read_write(0x2A, 0x80, 0, 0, 0)),
        ("WRITE (16)", read_write16(0x8A, 0x80, 0, 0, 0)),
        ("WRITE AND VERIFY (10)", read_write(0x2E, 0x80, 0, 0, 0)),
        ("ORWRITE", orwrite_header(0, 0, 0, 0)),
        ("COMPARE AND WRITE", compare_and_write_header(0, 0, 0, 0)),
        ("UNMAP of no list", unmap_header(0, 0, false)),
    ];
    for (name, header) in headers {
        assert_eq!(
            plan_at(&header, write_protected(), 1),
            plan_at(&header, thin_disk(), 1),
            "{name}"
        );
        assert_eq!(
            sense_of_or_none(plan_at(&header, write_protected(), 1)),
            None,
            "{name}"
        );
    }
    // A list with room for its header only holds no block descriptor.
    assert!(matches!(
        plan_at(&unmap_header(8, 8, false), write_protected(), 1),
        Plan::ParameterList(ParameterListTransfer {
            kind: ParameterListKind::Unmap { .. },
            ..
        })
    ));
}

#[test]
fn write_protection_comes_after_the_cdb_checks_and_the_lu_state() {
    assert_eq!(
        sense_of(plan_at(
            &read_write(0x2A, 0xA0, 512, 8, 1),
            write_protected(),
            1
        )),
        Some(SenseData::lba_out_of_range())
    );
    assert_eq!(
        sense_of(plan_at(
            &write_same_header(0, 512, 0, 0),
            write_protected(),
            1
        )),
        Some(SenseData::invalid_field_in_cdb()),
        "WSNZ refuses a WRITE SAME of no blocks first"
    );
    let LunPresence::Bound {
        block_size,
        capacity_bytes,
        buffer_bytes,
        thin,
        removable,
        ..
    } = write_protected()
    else {
        unreachable!("write_protected is bound");
    };
    let stopped = LunPresence::Bound {
        block_size,
        capacity_bytes,
        buffer_bytes,
        thin,
        removable,
        state: LuState {
            power: Power::Stopped,
            ..LuState::default()
        },
        write_protected: true,
        unmap_granularity_blocks: 0,
        physical_block_exponent: 0,
        rotation_rate: 0,
    };
    assert_eq!(
        sense_of(plan_at(&read_write(0x2A, 0xA0, 512, 0, 1), stopped, 1)),
        Some(SenseData::initializing_command_required())
    );
    assert!(conflict_of(plan_reserved(
        &read_write(0x2A, 0xA0, 512, 0, 1),
        write_protected(),
        None,
        EXCLUSIVE_ACCESS,
    )));
}

#[test]
fn a_write_with_immediate_data_is_refused_without_taking_more() {
    let mut header = read_write(0x2A, 0xA0, 1024, 0, 2);
    header[5..8].copy_from_slice(&512u32.to_be_bytes()[1..4]);
    let plan = plan_at(&header, write_protected(), 1);
    let Plan::Respond(response) = plan else {
        panic!("expected a SCSI Response, got {plan:?}");
    };
    assert_eq!(response.status, STATUS_CHECK_CONDITION);
    assert_eq!(response.sense, Some(SenseData::write_protected()));
}

#[test]
fn write_protection_comes_before_every_check_of_the_expected_data_transfer_length() {
    let mut headers = Vec::new();
    for edtl in [0, 100, 256, 513, 1024] {
        headers.extend([
            ("WRITE (6)", edtl, write6_header(edtl, 0, 1)),
            ("WRITE (10)", edtl, read_write(0x2A, 0xA0, edtl, 0, 1)),
            ("WRITE (12)", edtl, read_write12(0xAA, 0xA0, edtl, 0, 1)),
            ("WRITE (16)", edtl, read_write16(0x8A, 0xA0, edtl, 0, 1)),
            (
                "WRITE AND VERIFY (10)",
                edtl,
                read_write(0x2E, 0xA0, edtl, 0, 1),
            ),
            (
                "WRITE AND VERIFY (16)",
                edtl,
                read_write16(0x8E, 0xA0, edtl, 0, 1),
            ),
            ("ORWRITE", edtl, orwrite_header(0, edtl, 0, 1)),
            (
                "COMPARE AND WRITE",
                edtl,
                compare_and_write_header(0, edtl, 0, 1),
            ),
            ("WRITE SAME (10)", edtl, write_same_header(0, edtl, 0, 1)),
            (
                "WRITE SAME (10) UNMAP",
                edtl,
                write_same_header(UNMAP_BIT, edtl, 0, 1),
            ),
            (
                "WRITE SAME (16) UNMAP",
                edtl,
                write_same16_header(UNMAP_BIT, edtl, 0, 1),
            ),
            // The CDB alone says whether the list has room for a block
            // descriptor, whatever part of it would be transferred.
            ("UNMAP", edtl, unmap_header(edtl, 24, false)),
            (
                "FORMAT UNIT with a list",
                edtl,
                format_unit_bhs(0x10, 0xA0, edtl),
            ),
            (
                "FORMAT UNIT with a long list",
                edtl,
                format_unit_bhs(0x30, 0xA0, edtl),
            ),
        ]);
    }
    for (name, edtl, header) in headers {
        assert_eq!(
            plan_at(&header, write_protected(), 1),
            check(SenseData::write_protected(), edtl),
            "{name} with {edtl} bytes"
        );
    }
}

#[test]
fn write_same_unmap_with_no_data_out_is_write_protected() {
    // libiscsi's SCSI.ReadOnly.ReadOnlySBC sends no data buffer, so an
    // Expected Data Transfer Length of 0, which a writable LU refuses.
    for header in [
        write_same_header(UNMAP_BIT, 0, 0, 1),
        write_same16_header(UNMAP_BIT, 0, 0, 1),
    ] {
        assert_eq!(
            sense_of(plan_at(&header, thin_disk(), 1)),
            Some(SenseData::invalid_field_in_cdb())
        );
        assert_eq!(
            sense_of(plan_at(&header, write_protected(), 1)),
            Some(SenseData::write_protected())
        );
    }
}

#[test]
fn write_protected_comes_before_a_write_cut_mid_block() {
    let header = read_write(0x2A, 0xA0, 200, 0, 1);
    assert_eq!(
        sense_of(plan_at(&header, write_protected(), 1)),
        Some(SenseData::write_protected())
    );
}

#[test]
fn a_write_protected_lu_answers_a_faulty_cdb_as_a_writable_lu() {
    let headers = [
        (
            "WRITE (10) past the end, short of a block",
            read_write(0x2A, 0xA0, 100, 8, 1),
        ),
        (
            "WRITE (10) past the end, no Data-Out",
            read_write(0x2A, 0xA0, 0, 8, 1),
        ),
        (
            "WRITE SAME (10) past the end, no Data-Out",
            write_same_header(0, 0, 8, 1),
        ),
        (
            "WRITE SAME (10) of no blocks, no Data-Out",
            write_same_header(0, 0, 0, 0),
        ),
        (
            "COMPARE AND WRITE past the end, no Data-Out",
            compare_and_write_header(0, 0, 8, 1),
        ),
        (
            "UNMAP of a list shorter than its header",
            unmap_header(0, 4, false),
        ),
    ];
    for (name, header) in headers {
        let writable = plan_at(&header, thin_disk(), 1);
        assert!(
            sense_of_or_none(writable.clone())
                .is_some_and(|sense| sense != SenseData::write_protected()),
            "{name} is refused on a writable LU: {writable:?}"
        );
        assert_eq!(plan_at(&header, write_protected(), 1), writable, "{name}");
    }
}

/// The operation codes of riscsi that have service actions, in byte 1.
const SERVICE_ACTION_OPCODES: [u8; 5] = [0x5E, 0x5F, 0x84, 0x9E, 0xA3];

fn report_supported_operation_codes(options: u8, opcode: u8, service_action: u16) -> [u8; 48] {
    let mut header = bhs(0xA3, 0xC0, 65_535, 0, 1);
    header[33] = 0x0C;
    header[34] = options;
    header[35] = opcode;
    header[36..38].copy_from_slice(&service_action.to_be_bytes());
    header[38..42].copy_from_slice(&65_535u32.to_be_bytes());
    header
}

/// The operation code and, for one that has them, the service action of
/// each command descriptor in all_commands data without timeouts.
fn listed_commands(data: &[u8]) -> Vec<(u8, Option<u16>)> {
    let length = u32::from_be_bytes(data[..4].try_into().expect("command data length"));
    assert_eq!(length as usize, data.len() - 4);
    data[4..]
        .chunks(8)
        .map(|descriptor| {
            let action = u16::from_be_bytes(descriptor[2..4].try_into().expect("service action"));
            (descriptor[0], (descriptor[5] & 0x01 != 0).then_some(action))
        })
        .collect()
}

/// ADR-0120: an LU lists exactly the commands it does not refuse as an
/// unknown operation code or an unsupported service action.
#[test]
fn report_supported_operation_codes_lists_what_the_lu_runs() {
    for (presence, lun) in [
        (LunPresence::Administrative { peripheral: 0x0C }, 0),
        (bound(), 1),
        (thin_disk(), 1),
        (LunPresence::Unbound { removable: false }, 1),
    ] {
        let header = report_supported_operation_codes(0, 0, 0);
        let listed = listed_commands(&expect_data(plan_at(&header, presence, lun)).data);
        for opcode in 0..=u8::MAX {
            let has_service_actions = SERVICE_ACTION_OPCODES.contains(&opcode);
            let actions: Vec<Option<u8>> = if has_service_actions {
                (0..0x20).map(Some).collect()
            } else {
                vec![None]
            };
            for action in actions {
                let mut command = bhs(opcode, 0x80, 0, 0, 1);
                command[33] = action.unwrap_or(0);
                match opcode {
                    // PF, which MODE SELECT requires.
                    0x15 | 0x55 => command[33] = 0x10,
                    // A TYPE that RESERVE and RELEASE accept.
                    0x5F => command[34] = 0x01,
                    _ => {}
                }
                let sense = sense_of_or_none(plan_at(&command, presence, lun));
                let refused = sense == Some(SenseData::invalid_opcode())
                    || has_service_actions && sense == Some(SenseData::invalid_field_in_cdb());
                assert_eq!(
                    listed.contains(&(opcode, action.map(u16::from))),
                    !refused,
                    "{presence:?} {opcode:#04x} {action:?}: {sense:?}"
                );
            }
        }
    }
}

#[test]
fn report_supported_operation_codes_on_a_missing_lun_is_not_supported() {
    let header = report_supported_operation_codes(0, 0, 0);
    expect_sense(
        plan_at(&header, LunPresence::Missing, 9),
        SenseData::logical_unit_not_supported(),
    );
}

#[test]
fn report_supported_operation_codes_cuts_its_data_to_the_allocation_length() {
    let mut header = report_supported_operation_codes(0, 0, 0);
    header[38..42].copy_from_slice(&6u32.to_be_bytes());
    let reply = expect_data(plan_at(&header, bound(), 1));
    assert_eq!(reply.data.len(), 6);
    assert_eq!(reply.residual, Residual::Underflow(65_529));
}

#[test]
fn report_supported_operation_codes_refuses_the_wrong_reporting_option() {
    expect_sense(
        plan_at(&report_supported_operation_codes(0x01, 0x9E, 0), bound(), 1),
        SenseData::invalid_field_in_cdb_at(riscsi_scsi::opcodes::REPORTING_OPTIONS),
    );
    expect_sense(
        plan_at(&report_supported_operation_codes(0x02, 0x28, 0), bound(), 1),
        SenseData::invalid_field_in_cdb_at(riscsi_scsi::opcodes::REPORTING_OPTIONS),
    );
    let reply = expect_data(plan_at(
        &report_supported_operation_codes(0x01, 0x42, 0),
        bound(),
        1,
    ));
    assert_eq!(reply.data, [0, 0x01, 0, 0]);
}
