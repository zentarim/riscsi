use super::*;
use crate::cdb::{CdbError, parse_cdb};

const DATA_LU: CommandSet = CommandSet::Data { unmap: true };
const FULL_DATA_LU: CommandSet = CommandSet::Data { unmap: false };

/// A CDB of `command` that riscsi accepts, for the bits to be set on.
fn accepted_cdb(command: &SupportedCommand) -> [u8; 16] {
    const PF: u8 = 0x10;
    const EVPD: u8 = 0x01;
    const WRITE_EXCLUSIVE: u8 = 0x01;
    const REPORT_OPERATION_CODE_AND_SERVICE_ACTION: u8 = 0b011;
    let mut cdb = [0u8; 16];
    cdb[0] = command.opcode;
    if let Some(action) = command.service_action {
        cdb[1] = action;
    }
    match (command.opcode, command.service_action) {
        (0x15 | 0x55, _) => cdb[1] = PF,
        (0x12, _) => cdb[1] = EVPD,
        (0x5F, Some(0x01 | 0x02 | 0x04 | 0x05)) => cdb[2] = WRITE_EXCLUSIVE,
        (0xA3, _) => cdb[2] = REPORT_OPERATION_CODE_AND_SERVICE_ACTION,
        _ => {}
    }
    cdb
}

/// Bits whose usage the CDB parse alone cannot show, with the reason: DPO is
/// taken but has nothing to act on, SELECT REPORT `02h` lists the same LUs
/// as `00h`, and OPERATING PARAMETERS keeps the LIST IDENTIFIER it parses
/// without reading it.
fn parse_cannot_show(command: &SupportedCommand, byte: usize, mask: u8) -> bool {
    const DPO: u8 = 0x10;
    let takes_dpo = matches!(
        command.opcode,
        0x28 | 0x2A
            | 0x2E
            | 0x2F
            | 0x88
            | 0x89
            | 0x8A
            | 0x8B
            | 0x8E
            | 0x8F
            | 0xA8
            | 0xAA
            | 0xAE
            | 0xAF
    );
    matches!(
        (command.opcode, command.service_action, byte, mask),
        (0xA0, None, 2, 0x02) | (0x84, Some(0x03), 2, _)
    ) || takes_dpo && byte == 1 && mask == DPO
}

#[test]
fn the_table_is_sorted_by_operation_code_and_service_action() {
    let keys: Vec<(u8, Option<u8>)> = SUPPORTED_COMMANDS
        .iter()
        .map(|command| (command.opcode, command.service_action))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(keys, sorted);
}

#[test]
fn each_usage_map_is_as_long_as_its_cdb_and_names_its_command() {
    for command in &SUPPORTED_COMMANDS {
        let length = match command.opcode >> 5 {
            0 => 6,
            1 | 2 => 10,
            4 => 16,
            5 => 12,
            group => panic!("group {group} of {command:?}"),
        };
        assert_eq!(command.usage.len(), length, "{command:?}");
        assert_eq!(command.usage[0], command.opcode, "{command:?}");
        if let Some(action) = command.service_action {
            assert_eq!(command.usage[1], action, "{command:?}");
        }
    }
}

#[test]
fn every_command_of_the_table_parses_and_no_other_operation_code_does() {
    for command in &SUPPORTED_COMMANDS {
        assert!(
            parse_cdb(&accepted_cdb(command)).is_ok(),
            "{command:?} is refused"
        );
    }
    for opcode in 0..=u8::MAX {
        if SUPPORTED_COMMANDS
            .iter()
            .any(|command| command.opcode == opcode)
        {
            continue;
        }
        let mut cdb = [0u8; 16];
        cdb[0] = opcode;
        assert_eq!(
            parse_cdb(&cdb),
            Err(CdbError::UnknownOpcode(opcode)),
            "{opcode:#04x}"
        );
    }
}

/// SPC-4 6.35.3: a usage bit is zero when the bit is reserved or ignored,
/// which riscsi also makes it for a field it refuses whenever it is set.
/// So setting such a bit on an accepted CDB is refused or changes nothing,
/// and setting any other bit changes the parsed command or is refused.
#[test]
fn each_usage_bit_matches_what_the_parse_makes_of_it() {
    for command in &SUPPORTED_COMMANDS {
        let accepted = accepted_cdb(command);
        let parsed = parse_cdb(&accepted).expect("accepted CDB");
        for byte in 1..command.usage.len() {
            for bit in 0..8 {
                let mask = 1u8 << bit;
                if byte == 1 && command.service_action.is_some() && mask & 0x1F != 0 {
                    continue;
                }
                if parse_cannot_show(command, byte, mask) {
                    continue;
                }
                let mut changed = accepted;
                changed[byte] ^= mask;
                let result = parse_cdb(&changed);
                let used = command.usage[byte] & mask != 0;
                let at = format!("{command:?} byte {byte} bit {bit}: {result:?}");
                if used {
                    assert_ne!(result, Ok(parsed), "used but ignored, {at}");
                } else {
                    assert!(
                        result == Ok(parsed) || result == Err(CdbError::InvalidField),
                        "marked unused, {at}"
                    );
                }
            }
        }
    }
}

#[test]
fn lun_0_runs_the_five_commands_of_every_lu() {
    let data = supported_operation_codes(CommandSet::Administrative, Reporting::All, false)
        .expect("all commands");
    let opcodes: Vec<(u8, u16, u8)> = data[4..]
        .chunks(8)
        .map(|descriptor| {
            (
                descriptor[0],
                u16::from_be_bytes(descriptor[2..4].try_into().expect("service action")),
                descriptor[5],
            )
        })
        .collect();
    assert_eq!(
        opcodes,
        [
            (0x00, 0, 0),
            (0x03, 0, 0),
            (0x12, 0, 0),
            (0xA0, 0, 0),
            (0xA3, 0x0C, 1),
        ]
    );
    assert_eq!(data[..4], 40u32.to_be_bytes());
    assert_eq!(data[4..12], [0x00, 0, 0, 0, 0, 0x00, 0, 6]);
}

#[test]
fn a_fully_provisioned_lu_lists_every_command_but_unmap() {
    let count = |set| {
        let data = supported_operation_codes(set, Reporting::All, false).expect("all commands");
        let descriptors: Vec<u8> = data[4..].chunks(8).map(|chunk| chunk[0]).collect();
        assert_eq!(data.len(), 4 + descriptors.len() * 8);
        descriptors
    };
    let thin = count(DATA_LU);
    let full = count(FULL_DATA_LU);
    assert_eq!(thin.len(), SUPPORTED_COMMANDS.len());
    assert!(thin.contains(&0x42));
    assert!(!full.contains(&0x42));
    assert_eq!(full.len(), thin.len() - 1);
}

#[test]
fn rctd_adds_a_zero_timeouts_descriptor_to_each_command() {
    let data = supported_operation_codes(DATA_LU, Reporting::All, true).expect("all commands");
    assert_eq!(data.len(), 4 + SUPPORTED_COMMANDS.len() * 20);
    let length = u32::from_be_bytes(data[..4].try_into().expect("length"));
    assert_eq!(length as usize, data.len() - 4);
    for descriptor in data[4..].chunks(20) {
        assert_eq!(descriptor[5] & 0x02, 0x02, "CTDP of {descriptor:02x?}");
        assert_eq!(descriptor[8..], [0x00, 0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
}

#[test]
fn one_operation_code_reports_its_usage_data() {
    let data =
        supported_operation_codes(DATA_LU, Reporting::OperationCode(0x28), false).expect("READ");
    assert_eq!(
        data,
        [
            0, 0x03, 0, 10, 0x28, 0x18, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0x00
        ]
    );
    let timed =
        supported_operation_codes(DATA_LU, Reporting::OperationCode(0x28), true).expect("READ");
    assert_eq!(timed[1], 0x83);
    assert_eq!(timed.len(), 4 + 10 + 12);
    assert_eq!(timed[14..16], [0x00, 0x0A]);
}

#[test]
fn a_command_riscsi_does_not_run_reports_support_001b() {
    for (set, reporting) in [
        (DATA_LU, Reporting::OperationCode(0x7F)),
        (FULL_DATA_LU, Reporting::OperationCode(0x42)),
        (CommandSet::Administrative, Reporting::OperationCode(0x28)),
        (
            DATA_LU,
            Reporting::ServiceAction {
                opcode: 0x5F,
                service_action: 0x07,
            },
        ),
        (
            DATA_LU,
            Reporting::OperationCodeAndServiceAction {
                opcode: 0x28,
                service_action: 0x01,
            },
        ),
        (
            DATA_LU,
            Reporting::OperationCodeAndServiceAction {
                opcode: 0x9E,
                service_action: 0x11,
            },
        ),
    ] {
        assert_eq!(
            supported_operation_codes(set, reporting, true),
            Ok(vec![0, 0x01, 0, 0]),
            "{set:?} {reporting:?}"
        );
    }
}

#[test]
fn the_reporting_option_must_match_whether_the_code_has_service_actions() {
    for (set, reporting) in [
        (DATA_LU, Reporting::OperationCode(0x5E)),
        (CommandSet::Administrative, Reporting::OperationCode(0xA3)),
        (
            DATA_LU,
            Reporting::ServiceAction {
                opcode: 0x28,
                service_action: 0,
            },
        ),
        (
            CommandSet::Administrative,
            Reporting::ServiceAction {
                opcode: 0x9E,
                service_action: 0x10,
            },
        ),
    ] {
        assert_eq!(
            supported_operation_codes(set, reporting, false),
            Err(SenseData::invalid_field_in_cdb_at(REPORTING_OPTIONS)),
            "{set:?} {reporting:?}"
        );
    }
    let action = supported_operation_codes(
        DATA_LU,
        Reporting::ServiceAction {
            opcode: 0x9E,
            service_action: 0x12,
        },
        false,
    )
    .expect("GET LBA STATUS");
    assert_eq!(data_of(&action), [0x9E, 0x12]);
}

#[test]
fn option_011b_takes_either_kind_of_operation_code() {
    for (opcode, service_action) in [(0x28, 0), (0x5E, 0x03), (0xA3, 0x0C)] {
        let data = supported_operation_codes(
            DATA_LU,
            Reporting::OperationCodeAndServiceAction {
                opcode,
                service_action,
            },
            false,
        )
        .expect("one command");
        assert_eq!(data[1], 0x03, "{opcode:#04x}");
        assert_eq!(data[4], opcode);
    }
}

/// The operation code and service action of one_command data.
fn data_of(data: &[u8]) -> [u8; 2] {
    [data[4], data[5]]
}
