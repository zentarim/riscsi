//! REPORT SUPPORTED OPERATION CODES: the commands riscsi runs and the CDB
//! usage data of each (SPC-4 6.35, ADR-0120).

use crate::sense::{CdbField, SenseData};

/// SUPPORT `001b`: the device server does not support the command.
const SUPPORT_NONE: u8 = 0b001;
/// SUPPORT `011b`: supported in conformance with a SCSI standard.
const SUPPORT_STANDARD: u8 = 0b011;

/// A command timeouts descriptor whose times are all zero: riscsi indicates
/// none (SPC-4 6.35.4).
const COMMAND_TIMEOUTS_DESCRIPTOR: [u8; 12] = [0x00, 0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// What REPORTING OPTIONS asks for (SPC-4 table 295).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reporting {
    /// `000b`: every command, in the all_commands format.
    All,
    /// `001b`: one operation code that has no service actions.
    OperationCode(u8),
    /// `010b`: one service action of an operation code that has them.
    ServiceAction { opcode: u8, service_action: u16 },
    /// `011b`: one operation code, and its service action if it has them.
    OperationCodeAndServiceAction { opcode: u8, service_action: u16 },
}

/// The logical units that run a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// Every logical unit, LUN 0 included.
    EveryLu,
    /// A data LU, with a medium or without.
    DataLu,
    /// A data LU but a fully provisioned one, which refuses the command as
    /// an unknown operation code.
    DataLuButFull,
}

/// The commands one logical unit runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandSet {
    /// LUN 0, which runs no SCC-2 command (ADR-0017).
    Administrative,
    /// A data LU. `unmap` is false on a fully provisioned medium. An LU with
    /// no medium answers UNMAP with MEDIUM NOT PRESENT, so it runs UNMAP.
    Data { unmap: bool },
}

impl CommandSet {
    const fn runs(self, runs: Runs) -> bool {
        match (self, runs) {
            (_, Runs::EveryLu) | (Self::Data { .. }, Runs::DataLu) => true,
            (Self::Data { unmap }, Runs::DataLuButFull) => unmap,
            (Self::Administrative, _) => false,
        }
    }
}

/// One command riscsi runs: an operation code, or one service action of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportedCommand {
    pub opcode: u8,
    /// The service action, in bits 4 to 0 of CDB byte 1, of an operation
    /// code that has them.
    pub service_action: Option<u8>,
    /// CDB USAGE DATA, as long as the CDB. Byte 0 is the operation code and
    /// the service action sits in its field. Every other bit is one when
    /// riscsi accepts a non-zero value in its field, DPO among them, and zero
    /// when the bit is reserved, ignored, as GROUP NUMBER is, or refused
    /// whenever it is set, as RDPROTECT and NACA are (ADR-0120).
    pub usage: &'static [u8],
    pub runs: Runs,
}

const fn command(opcode: u8, usage: &'static [u8]) -> SupportedCommand {
    SupportedCommand {
        opcode,
        service_action: None,
        usage,
        runs: Runs::DataLu,
    }
}

const fn on_every_lu(command: SupportedCommand) -> SupportedCommand {
    SupportedCommand {
        runs: Runs::EveryLu,
        ..command
    }
}

const fn service_action(opcode: u8, action: u8, usage: &'static [u8]) -> SupportedCommand {
    SupportedCommand {
        opcode,
        service_action: Some(action),
        usage,
        runs: Runs::DataLu,
    }
}

/// Usage of a 10-byte READ, WRITE, WRITE AND VERIFY or VERIFY: byte 1, the
/// LBA and the transfer length. GROUP NUMBER is ignored.
const fn ten_byte_block(opcode: u8, flags: u8) -> [u8; 10] {
    [
        opcode, flags, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0x00,
    ]
}

/// Usage of a 12-byte block command: byte 1, the LBA and the transfer
/// length. GROUP NUMBER is ignored.
const fn twelve_byte_block(opcode: u8, flags: u8) -> [u8; 12] {
    [
        opcode, flags, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00,
    ]
}

/// Usage of a 16-byte block command: byte 1, the LBA and the transfer
/// length. GROUP NUMBER is ignored.
const fn sixteen_byte_block(opcode: u8, flags: u8) -> [u8; 16] {
    [
        opcode, flags, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x00, 0x00,
    ]
}

/// DPO, which riscsi takes as DPOFUA says it does (SBC-4 6.5.1): it keeps no
/// cache of its own, so there is nothing for DPO to keep or let go.
const DPO: u8 = 0x10;
/// DPO and FUA of READ, WRITE, COMPARE AND WRITE and ORWRITE.
const DPO_FUA: u8 = DPO | 0x08;
/// DPO and BYTCHK of VERIFY and WRITE AND VERIFY.
const DPO_BYTCHK: u8 = DPO | 0x06;

const READ10: [u8; 10] = ten_byte_block(0x28, DPO_FUA);
const WRITE10: [u8; 10] = ten_byte_block(0x2A, DPO_FUA);
const WRITE_AND_VERIFY10: [u8; 10] = ten_byte_block(0x2E, DPO_BYTCHK);
const VERIFY10: [u8; 10] = ten_byte_block(0x2F, DPO_BYTCHK);
/// SYNCHRONIZE CACHE (10): IMMED. Its two obsolete bits are ignored.
const SYNCHRONIZE_CACHE10: [u8; 10] = ten_byte_block(0x35, 0x02);
/// PRE-FETCH (10): IMMED changes nothing, so it is ignored.
const PRE_FETCH10: [u8; 10] = ten_byte_block(0x34, 0x00);
/// WRITE SAME (10): UNMAP. ANCHOR, PBDATA and LBDATA are refused.
const WRITE_SAME10: [u8; 10] = ten_byte_block(0x41, 0x08);
const READ12: [u8; 12] = twelve_byte_block(0xA8, DPO_FUA);
const WRITE12: [u8; 12] = twelve_byte_block(0xAA, DPO_FUA);
const WRITE_AND_VERIFY12: [u8; 12] = twelve_byte_block(0xAE, DPO_BYTCHK);
const VERIFY12: [u8; 12] = twelve_byte_block(0xAF, DPO_BYTCHK);
const READ16: [u8; 16] = sixteen_byte_block(0x88, DPO_FUA);
const WRITE16: [u8; 16] = sixteen_byte_block(0x8A, DPO_FUA);
const ORWRITE16: [u8; 16] = sixteen_byte_block(0x8B, DPO_FUA);
const WRITE_AND_VERIFY16: [u8; 16] = sixteen_byte_block(0x8E, DPO_BYTCHK);
const VERIFY16: [u8; 16] = sixteen_byte_block(0x8F, DPO_BYTCHK);
const PRE_FETCH16: [u8; 16] = sixteen_byte_block(0x90, 0x00);
const SYNCHRONIZE_CACHE16: [u8; 16] = sixteen_byte_block(0x91, 0x02);
/// WRITE SAME (16): UNMAP and NDOB.
const WRITE_SAME16: [u8; 16] = sixteen_byte_block(0x93, 0x09);

/// PERSISTENT RESERVE OUT whose SCOPE and TYPE are ignored.
const fn prout_ignoring_type(action: u8) -> [u8; 10] {
    [0x5F, action, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]
}

/// PERSISTENT RESERVE IN, whose service actions all read the same fields.
const fn prin(action: u8) -> [u8; 10] {
    [0x5E, action, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00]
}

const PRIN_READ_KEYS: [u8; 10] = prin(0x00);
const PRIN_READ_RESERVATION: [u8; 10] = prin(0x01);
const PRIN_REPORT_CAPABILITIES: [u8; 10] = prin(0x02);
const PRIN_READ_FULL_STATUS: [u8; 10] = prin(0x03);
const PROUT_REGISTER: [u8; 10] = prout_ignoring_type(0x00);
/// RESERVE and RELEASE take LU_SCOPE only, so only TYPE is used.
const PROUT_RESERVE: [u8; 10] = [0x5F, 0x01, 0x0F, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0];
const PROUT_RELEASE: [u8; 10] = [0x5F, 0x02, 0x0F, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0];
const PROUT_CLEAR: [u8; 10] = prout_ignoring_type(0x03);
/// PREEMPT keeps any SCOPE and TYPE, and refuses them only when it takes the
/// reservation.
const PROUT_PREEMPT: [u8; 10] = [0x5F, 0x04, 0xFF, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0];
const PROUT_PREEMPT_AND_ABORT: [u8; 10] = [0x5F, 0x05, 0xFF, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0];
const PROUT_REGISTER_AND_IGNORE_EXISTING_KEY: [u8; 10] = prout_ignoring_type(0x06);

/// Every command riscsi runs, by operation code and then service action.
pub static SUPPORTED_COMMANDS: [SupportedCommand; 53] = [
    on_every_lu(command(0x00, &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00])),
    on_every_lu(command(0x03, &[0x03, 0x00, 0x00, 0x00, 0xFF, 0x00])),
    // FORMAT UNIT: LONGLIST and FMTDATA. CMPLST and the vendor specific
    // byte 2 are ignored.
    command(0x04, &[0x04, 0x30, 0x00, 0x00, 0x00, 0x00]),
    command(0x08, &[0x08, 0x1F, 0xFF, 0xFF, 0xFF, 0x00]),
    command(0x0A, &[0x0A, 0x1F, 0xFF, 0xFF, 0xFF, 0x00]),
    on_every_lu(command(0x12, &[0x12, 0x01, 0xFF, 0xFF, 0xFF, 0x00])),
    // MODE SELECT (6): PF, which must be one.
    command(0x15, &[0x15, 0x10, 0x00, 0x00, 0xFF, 0x00]),
    command(0x1A, &[0x1A, 0x08, 0xFF, 0xFF, 0xFF, 0x00]),
    // START STOP UNIT: IMMED, NO_FLUSH, LOEJ and START. POWER CONDITION is
    // refused.
    command(0x1B, &[0x1B, 0x01, 0x00, 0x00, 0x07, 0x00]),
    command(0x1E, &[0x1E, 0x00, 0x00, 0x00, 0x03, 0x00]),
    // READ CAPACITY (10): LOGICAL BLOCK ADDRESS and PMI are refused.
    command(0x25, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    command(0x28, &READ10),
    command(0x2A, &WRITE10),
    command(0x2E, &WRITE_AND_VERIFY10),
    command(0x2F, &VERIFY10),
    command(0x34, &PRE_FETCH10),
    command(0x35, &SYNCHRONIZE_CACHE10),
    command(0x41, &WRITE_SAME10),
    // UNMAP: ANCHOR is refused and GROUP NUMBER ignored.
    SupportedCommand {
        runs: Runs::DataLuButFull,
        ..command(0x42, &[0x42, 0x00, 0, 0, 0, 0, 0x00, 0xFF, 0xFF, 0x00])
    },
    command(0x55, &[0x55, 0x10, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0x00]),
    command(0x5A, &[0x5A, 0x18, 0xFF, 0xFF, 0, 0, 0, 0xFF, 0xFF, 0x00]),
    service_action(0x5E, 0x00, &PRIN_READ_KEYS),
    service_action(0x5E, 0x01, &PRIN_READ_RESERVATION),
    service_action(0x5E, 0x02, &PRIN_REPORT_CAPABILITIES),
    service_action(0x5E, 0x03, &PRIN_READ_FULL_STATUS),
    service_action(0x5F, 0x00, &PROUT_REGISTER),
    service_action(0x5F, 0x01, &PROUT_RESERVE),
    service_action(0x5F, 0x02, &PROUT_RELEASE),
    service_action(0x5F, 0x03, &PROUT_CLEAR),
    service_action(0x5F, 0x04, &PROUT_PREEMPT),
    service_action(0x5F, 0x05, &PROUT_PREEMPT_AND_ABORT),
    service_action(0x5F, 0x06, &PROUT_REGISTER_AND_IGNORE_EXISTING_KEY),
    // EXTENDED COPY, the SPC-3 command with no service action.
    command(
        0x83,
        &[
            0x83, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0,
        ],
    ),
    // RECEIVE COPY RESULTS: COPY STATUS, OPERATING PARAMETERS, which reads
    // no LIST IDENTIFIER, and FAILED SEGMENT DETAILS.
    service_action(
        0x84,
        0x00,
        &[
            0x84, 0x00, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0,
        ],
    ),
    service_action(
        0x84,
        0x03,
        &[
            0x84, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0,
        ],
    ),
    service_action(
        0x84,
        0x04,
        &[
            0x84, 0x04, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0,
        ],
    ),
    command(0x88, &READ16),
    // COMPARE AND WRITE: DPO, FUA, the LBA and NUMBER OF LOGICAL BLOCKS.
    command(
        0x89,
        &[
            0x89, DPO_FUA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0xFF, 0, 0,
        ],
    ),
    command(0x8A, &WRITE16),
    command(0x8B, &ORWRITE16),
    command(0x8E, &WRITE_AND_VERIFY16),
    command(0x8F, &VERIFY16),
    command(0x90, &PRE_FETCH16),
    command(0x91, &SYNCHRONIZE_CACHE16),
    command(0x93, &WRITE_SAME16),
    // READ CAPACITY (16): the obsolete LBA and PMI are refused.
    service_action(
        0x9E,
        0x10,
        &[
            0x9E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0,
        ],
    ),
    // GET LBA STATUS (16): the LBA, ALLOCATION LENGTH and REPORT TYPE.
    service_action(
        0x9E,
        0x12,
        &[
            0x9E, 0x12, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0x00,
        ],
    ),
    on_every_lu(command(
        0xA0,
        &[0xA0, 0, 0xFF, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0],
    )),
    // REPORT SUPPORTED OPERATION CODES: RCTD and REPORTING OPTIONS, and the
    // operation code and service action asked for.
    SupportedCommand {
        runs: Runs::EveryLu,
        ..service_action(
            0xA3,
            0x0C,
            &[
                0xA3, 0x0C, 0x87, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00,
            ],
        )
    },
    command(0xA8, &READ12),
    command(0xAA, &WRITE12),
    command(0xAE, &WRITE_AND_VERIFY12),
    command(0xAF, &VERIFY12),
];

/// The REPORTING OPTIONS field, CDB byte 2 bits 2 to 0. A one_command
/// request that does not match whether its operation code has service
/// actions names it as the field in error: libiscsi takes INVALID FIELD IN
/// CDB from MAINTENANCE IN without a field pointer, or with one at the
/// service action, as the command not being supported (ADR-0120).
pub const REPORTING_OPTIONS: CdbField = CdbField {
    byte: 2,
    bit: Some(2),
};

#[cold]
fn wrong_reporting_option() -> SenseData {
    SenseData::invalid_field_in_cdb_at(REPORTING_OPTIONS)
}

/// The REPORT SUPPORTED OPERATION CODES parameter data of `set`, with a
/// command timeouts descriptor in each command descriptor when `timeouts`
/// (RCTD). An operation code has service actions when `set` runs one of
/// them (SPC-4 table 295). A one_command request for a command `set` does
/// not run reports SUPPORT `001b`; one that names an operation code with
/// service actions under `001b`, or one without under `010b`, is INVALID
/// FIELD IN CDB at [`REPORTING_OPTIONS`].
pub fn supported_operation_codes(
    set: CommandSet,
    reporting: Reporting,
    timeouts: bool,
) -> Result<Vec<u8>, SenseData> {
    let (opcode, wanted) = match reporting {
        Reporting::All => return Ok(all_commands(set, timeouts)),
        Reporting::OperationCode(opcode) => {
            if has_service_actions(set, opcode) {
                return Err(wrong_reporting_option());
            }
            (opcode, None)
        }
        Reporting::ServiceAction {
            opcode,
            service_action,
        } => {
            if !has_service_actions(set, opcode) {
                return Err(wrong_reporting_option());
            }
            (opcode, Some(service_action))
        }
        Reporting::OperationCodeAndServiceAction {
            opcode,
            service_action,
        } => {
            if has_service_actions(set, opcode) {
                (opcode, Some(service_action))
            } else if service_action == 0 {
                (opcode, None)
            } else {
                return Ok(one_command(None, timeouts));
            }
        }
    };
    let found = commands_of(set).find(|command| {
        command.opcode == opcode && command.service_action.map(u16::from) == wanted
    });
    Ok(one_command(found, timeouts))
}

fn commands_of(set: CommandSet) -> impl Iterator<Item = &'static SupportedCommand> {
    SUPPORTED_COMMANDS
        .iter()
        .filter(move |command| set.runs(command.runs))
}

fn has_service_actions(set: CommandSet, opcode: u8) -> bool {
    commands_of(set).any(|command| command.opcode == opcode && command.service_action.is_some())
}

/// The all_commands parameter data (SPC-4 6.35.2).
fn all_commands(set: CommandSet, timeouts: bool) -> Vec<u8> {
    let mut data = vec![0u8; 4];
    for command in commands_of(set) {
        let ctdp = if timeouts { 0x02 } else { 0x00 };
        let servactv = u8::from(command.service_action.is_some());
        let action = u16::from(command.service_action.unwrap_or(0)).to_be_bytes();
        let cdb_length = cdb_length(command).to_be_bytes();
        data.extend_from_slice(&[
            command.opcode,
            0,
            action[0],
            action[1],
            0,
            ctdp | servactv,
            cdb_length[0],
            cdb_length[1],
        ]);
        if timeouts {
            data.extend_from_slice(&COMMAND_TIMEOUTS_DESCRIPTOR);
        }
    }
    let length = u32::try_from(data.len() - 4).expect("command data fits in 32 bits");
    data[..4].copy_from_slice(&length.to_be_bytes());
    data
}

/// The one_command parameter data (SPC-4 6.35.3): SUPPORT `001b` alone for a
/// command riscsi does not run, whose other bytes SPC-4 leaves undefined.
fn one_command(command: Option<&SupportedCommand>, timeouts: bool) -> Vec<u8> {
    let Some(command) = command else {
        return vec![0, SUPPORT_NONE, 0, 0];
    };
    let ctdp = if timeouts { 0x80 } else { 0x00 };
    let mut data = vec![0, ctdp | SUPPORT_STANDARD];
    data.extend_from_slice(&cdb_length(command).to_be_bytes());
    data.extend_from_slice(command.usage);
    if timeouts {
        data.extend_from_slice(&COMMAND_TIMEOUTS_DESCRIPTOR);
    }
    data
}

fn cdb_length(command: &SupportedCommand) -> u16 {
    u16::try_from(command.usage.len()).expect("a CDB is at most 16 bytes")
}

#[cfg(test)]
mod tests;
