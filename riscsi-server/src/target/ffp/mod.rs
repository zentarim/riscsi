//! Admission of a SCSI command on a Normal Session Connection (ADR-0094).

use crate::target::attention::{Clearing, UnitAttention};
use crate::target::close::CommandFault;
use crate::target::lun::{FormatState, LuState, Medium, Power};
use crate::target::task::{Access, Attribute, Reach, ReachStage};
use riscsi_iscsi::{
    Residual, TaskAttribute, bhs_data_segment_length, scsi_command_cdb,
    scsi_command_expected_data_transfer_length, scsi_command_read, scsi_command_task_attribute,
    scsi_command_write,
};
use riscsi_scsi::{
    BASIC_PARAMETER_LIST_LEN, ByteCheck, Cdb, CdbError, CommandSet, DataDirection, DataLunVpd,
    InquiryData, InquiryIdentityDefaults, LbaProvisioning, LbaStatusExtent, LbaStatusFound,
    LunNumber, ModeDisk, ModeForm, ModeSenseAsk, PrinServiceAction, ProutAction, ReportType,
    Reporting, Restriction, STATUS_CHECK_CONDITION, STATUS_GOOD, STATUS_RESERVATION_CONFLICT,
    SenseData, build_inquiry, build_mode_sense, format_header_len, lba_status_data,
    lba_status_descriptors_for, max_write_same_blocks, operating_parameters, parse_cdb,
    report_luns_data, reservation_conflict, supported_operation_codes,
};

/// What the Target knows about the LUN named in the SCSI Command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LunPresence {
    Administrative {
        peripheral: u8,
    },
    Bound {
        block_size: u32,
        capacity_bytes: u64,
        buffer_bytes: usize,
        /// The Block Device can deallocate LBAs.
        thin: bool,
        state: LuState,
        /// The LU reports a removable medium (ADR-0100).
        removable: bool,
        /// The Block Device is read-only, so the LU refuses every command
        /// that would alter its medium (ADR-0119).
        write_protected: bool,
        /// The OPTIMAL UNMAP GRANULARITY of the Block Device, or 0 for none.
        unmap_granularity_blocks: u32,
        /// LOGICAL BLOCKS PER PHYSICAL BLOCK EXPONENT of the Block Device
        /// (ADR-0132).
        physical_block_exponent: u8,
        /// MEDIUM ROTATION RATE of the Block Device (ADR-0133).
        rotation_rate: u16,
    },
    Unbound {
        removable: bool,
    },
    Missing,
}

/// One admitted command, or a protocol fault that closes the Connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    Close,
    /// SCSI Response, or Data-In when `data` is not empty.
    Respond(Respond),
    Read(MediumRange),
    Write(MediumRange),
    /// SYNCHRONIZE CACHE: SCSI Response once the Block Device has flushed,
    /// or with `immed` before the flush (ADR-0116).
    Flush {
        residual: Residual,
        immed: bool,
    },
    /// Data-Out of a parameter list, checked before it acts on anything.
    ParameterList(ParameterListTransfer),
    /// FORMAT UNIT on a bound LU, with no parameter list to collect.
    Format {
        capacity_blocks: u64,
        residual: Residual,
    },
    /// COMPARE AND WRITE or ORWRITE. `range` describes the blocks on the
    /// medium, not what crosses the wire.
    Sequence {
        kind: SequenceKind,
        range: MediumRange,
    },
    /// VERIFY. `range` describes the blocks on the medium, not what crosses
    /// the wire.
    Verify {
        range: MediumRange,
        /// Bytes of Data-Out, each run of as many bytes read is compared
        /// with: none with `BYTCHK=00b`, the range with `01b`, and one block
        /// with `11b`.
        data_out: usize,
    },
    /// WRITE SAME with `NDOB=1`: an all-zero block with no Data-Out.
    WriteSameZeros {
        same: WriteSameTransfer,
        residual: Residual,
    },
    /// PREVENT ALLOW MEDIUM REMOVAL on a data LUN.
    MediumRemoval {
        prevent: bool,
        residual: Residual,
    },
    /// START STOP UNIT on a bound LU. `loej` ejects the medium of a
    /// removable one with the stop, or loads it with the start.
    StartStop {
        stop: bool,
        loej: bool,
        flush: StopFlush,
        residual: Residual,
    },
    /// GET LBA STATUS (16) on a thin-provisioned LU: a look at the Block
    /// Device's map (ADR-0114).
    LbaStatus(LbaStatusPlan),
    /// RECEIVE COPY RESULTS on what the copy manager knows of the copy
    /// `list_id` of this I_T_L.
    CopyResults {
        action: CopyResultsAction,
        list_id: u8,
        allocation_length: u32,
    },
    /// PERSISTENT RESERVE IN on what the LU's Registrations hold
    /// (ADR-0117).
    PersistentReserveIn {
        service_action: PrinServiceAction,
        allocation_length: u16,
    },
}

/// A GET LBA STATUS (16) that looks at the Block Device's map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LbaStatusPlan {
    /// The starting LBA, below the capacity.
    pub lba: u64,
    pub report: ReportType,
    /// Not zero: an allocation length of zero is answered at once.
    pub allocation_length: u32,
    pub capacity_blocks: u64,
}

impl LbaStatusPlan {
    /// The most descriptors the allocation length holds, and at least one.
    #[must_use]
    pub const fn max_descriptors(&self) -> usize {
        lba_status_descriptors_for(self.allocation_length)
    }
}

/// A service action of RECEIVE COPY RESULTS about one copy (SPC-3 6.17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyResultsAction {
    CopyStatus,
    FailedSegmentDetails,
}

impl Plan {
    /// The command solicits Data-Out before it acts on anything. Such a
    /// command collects its data whatever it waits for (SAM-3 8.5.2).
    #[must_use]
    pub const fn collects(&self) -> bool {
        match self {
            Self::Write(range) | Self::Sequence { range, .. } => range.bytes > 0,
            Self::Verify { data_out, .. } => *data_out > 0,
            Self::ParameterList(transfer) => transfer.bytes > 0,
            _ => false,
        }
    }

    /// The LBAs the command claims on an LU of `presence` (ADR-0092).
    /// PRE-FETCH and a command with no LBA range claim nothing.
    #[must_use]
    pub fn reach(&self, presence: LunPresence) -> Option<Reach> {
        let blocks_of = |bytes: usize| match presence {
            LunPresence::Bound { block_size, .. } if block_size > 0 => {
                bytes.div_ceil(block_size as usize) as u64
            }
            _ => 0,
        };
        let reach = match self {
            Self::Read(range) | Self::Verify { range, .. } => {
                Reach::new(range.lba, blocks_of(range.bytes), Access::Read)
            }
            Self::Write(range) => Reach::new(range.lba, blocks_of(range.bytes), Access::Write),
            Self::Sequence { range, .. } => {
                Reach::new(range.lba, blocks_of(range.bytes), Access::Sequence)
            }
            Self::Flush { .. } => Some(Reach::whole_lu(Access::Flush)),
            Self::Format { .. } => Some(Reach::whole_lu(Access::Sequence)),
            Self::WriteSameZeros { same, .. } => {
                Reach::new(same.lba, u64::from(same.blocks), Access::Write)
            }
            Self::ParameterList(transfer) => match transfer.kind {
                ParameterListKind::Unmap { .. } => Some(Reach::whole_lu(Access::Unknown)),
                ParameterListKind::Format { .. } => Some(Reach::whole_lu(Access::Sequence)),
                ParameterListKind::WriteSame(same) => {
                    Reach::new(same.lba, u64::from(same.blocks), Access::Write)
                }
                ParameterListKind::ModeSelect { .. } | ParameterListKind::ReserveOut(_) => None,
                // Its ranges may be on this LU or another, and are known
                // only segment by segment (ADR-0113).
                ParameterListKind::ExtendedCopy => Some(Reach::whole_lu(Access::Write)),
            },
            // SBC-4 5.5.1 lets its answer be out of date, so it waits for
            // no write (ADR-0114).
            Self::Close
            | Self::Respond(_)
            | Self::MediumRemoval { .. }
            | Self::StartStop { .. }
            | Self::LbaStatus(_)
            | Self::CopyResults { .. }
            | Self::PersistentReserveIn { .. } => None,
        };
        // A command that solicits no Data-Out is as far as one that has
        // collected all of its own.
        reach.map(|reach| Reach {
            stage: if self.collects() {
                ReachStage::Claimed
            } else {
                ReachStage::Collected
            },
            ..reach
        })
    }
}

/// The Task attribute a command runs with, or none for one that is not valid
/// here: ACA, which has no ACA condition to belong to, and the reserved
/// values. An untagged command is a SIMPLE one.
#[must_use]
pub fn task_attribute(bhs: &[u8; 48]) -> Option<Attribute> {
    match scsi_command_task_attribute(bhs) {
        Ok(TaskAttribute::Untagged | TaskAttribute::Simple) => Some(Attribute::Simple),
        Ok(TaskAttribute::Ordered) => Some(Attribute::Ordered),
        Ok(TaskAttribute::HeadOfQueue) => Some(Attribute::HeadOfQueue),
        Ok(TaskAttribute::Aca) | Err(_) => None,
    }
}

/// When a stop puts cached data on the medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopFlush {
    /// `START=1`, or `NO_FLUSH=1` on a stop that ejects nothing.
    None,
    BeforeStatus,
    /// `IMMED=1`: status goes out once the CDB is valid.
    AfterStatus,
}

/// Parameter-list bytes to collect for one command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParameterListTransfer {
    pub bytes: usize,
    pub residual: Residual,
    pub kind: ParameterListKind,
}

/// The command a parameter list belongs to, and what checks it after Data-Out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterListKind {
    Unmap {
        /// Logical blocks on the medium. Ranges are checked against this.
        capacity_blocks: u64,
    },
    ModeSelect {
        form: ModeForm,
        disk: ModeDisk,
    },
    Format {
        long_list: bool,
        capacity_blocks: u64,
    },
    /// The one logical block of a WRITE SAME. It is not a list, but it is
    /// collected the same way and acts on nothing until it has all arrived.
    WriteSame(WriteSameTransfer),
    /// An EXTENDED COPY parameter list (ADR-0113).
    ExtendedCopy,
    /// The basic parameter list of a PERSISTENT RESERVE OUT (ADR-0117,
    /// ADR-0118).
    ReserveOut(ProutAction),
}

/// The command an Uninterrupted sequence belongs to (ADR-0071).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceKind {
    CompareAndWrite,
    OrWrite,
}

impl SequenceKind {
    /// Data-Out bytes for `bytes` on the medium: COMPARE AND WRITE carries a
    /// compare instance and a write instance.
    #[must_use]
    pub const fn data_bytes(self, bytes: usize) -> usize {
        match self {
            Self::CompareAndWrite => bytes * 2,
            Self::OrWrite => bytes,
        }
    }

    /// Medium bytes for `data_bytes` of Data-Out.
    #[must_use]
    pub const fn read_bytes(self, data_bytes: usize) -> usize {
        match self {
            Self::CompareAndWrite => data_bytes / 2,
            Self::OrWrite => data_bytes,
        }
    }
}

/// The range of a WRITE SAME.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteSameTransfer {
    pub lba: u64,
    pub blocks: u32,
    /// `UNMAP=1`: an all-zero block may deallocate.
    pub unmap: bool,
}

/// A status PDU, optionally preceded by Data-In of `data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Respond {
    pub status: u8,
    pub sense: Option<SenseData>,
    /// Bytes to send as Data-In before the status. Empty means a SCSI Response.
    pub data: Vec<u8>,
    pub residual: Residual,
    /// What this status clears. The planner only names it: a response can
    /// still turn into Task Set Full, so the caller clears once it goes out.
    pub clears: Option<Clearing>,
}

/// The blocks a READ or WRITE command moves, sized to fit in one IoBuf. The
/// medium transfer that moves them is built from it when the command starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediumRange {
    pub lba: u64,
    /// Bytes moved on the wire: the smaller of Expected Data Transfer Length
    /// and the CDB byte count. A READ cut mid-block reads its last block
    /// whole; a write is never cut there.
    pub bytes: usize,
    pub fua: bool,
    /// Read the bytes back after the flush and compare them (`BYTCHK=1`).
    pub compare: bool,
    /// Residual of Expected Data Transfer Length versus the CDB byte count.
    pub residual: Residual,
}

/// The SCSI target port of a Connection: the Target's iSCSI Name and the
/// TPGT of the Portal Group its Session came through (RFC 7143 4.4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetPort {
    /// A `Box<str>` rather than a `String`: the name never changes, and the
    /// 8 bytes saved keep `ConnectionSlot` at 1024 bytes, not 1032.
    pub target_name: Box<str>,
    pub tpgt: u16,
}

/// What the Target knows about one SCSI Command beyond its BHS.
#[derive(Debug, Clone, Copy)]
pub struct CommandContext<'a> {
    pub presence: LunPresence,
    pub lun_number: u64,
    pub identity: &'a InquiryIdentityDefaults,
    /// The Target port of the Session, which INQUIRY names (ADR-0112,
    /// ADR-0117). One pointer, read only by INQUIRY.
    pub target_port: &'a TargetPort,
    pub lun0_peripheral: u8,
    /// The LUNs of the I_T Nexus: the I_T_L list of the Session.
    pub inventory: &'a [LunNumber],
    /// The condition to report next on this I_T_L. A LUN that does not exist
    /// has no I_T_L, so it has none.
    pub attention: Option<UnitAttention>,
    /// The failure of work a command left running after it returned GOOD, on
    /// this I_T_L (SPC-4 4.5.7). None when the LUN does not exist.
    pub deferred: Option<SenseData>,
    /// The most Immediate data a command of the Session may carry: its
    /// FirstBurstLength, or 0 when it agreed ImmediateData=No (ADR-0103).
    pub immediate_limit: u32,
    /// The `iSCSIProtocolLevel` the Session agreed, for the iSCSI version
    /// descriptor of standard INQUIRY data (RFC 7144 4.2, ADR-0111).
    pub iscsi_protocol_level: u8,
    /// How a Persistent reservation that another I_T nexus holds on this LU
    /// bears on the Session's nexus (ADR-0118). None when the LU has none,
    /// or the nexus holds it.
    pub reservation: Option<Restriction>,
}

/// Why [`plan_command`] gives [`Plan::Close`] for `bhs`, from the same checks
/// in the same order, or `None` when it would not.
#[cold]
#[inline(never)]
#[must_use]
pub fn command_fault(bhs: &[u8; 48]) -> Option<CommandFault> {
    let read = scsi_command_read(bhs);
    let write = scsi_command_write(bhs);
    let parsed = parse_cdb(&scsi_command_cdb(bhs));
    let mismatched = edtl(bhs) != 0
        && parsed.is_ok_and(|parsed| !direction_matches(parsed.direction(), read, write));
    match (mismatched, read, write) {
        (true, true, true) => Some(CommandFault::BothDirections),
        (true, false, false) => Some(CommandFault::NeitherDirection { edtl: edtl(bhs) }),
        _ => None,
    }
}

/// Decide the outcome of one SCSI Command BHS.
pub fn plan_command(bhs: &[u8; 48], context: &CommandContext<'_>) -> Plan {
    let &CommandContext {
        presence,
        lun_number,
        identity,
        target_port,
        lun0_peripheral,
        inventory,
        attention,
        deferred,
        immediate_limit,
        iscsi_protocol_level,
        reservation,
    } = context;
    let immediate = bhs_data_segment_length(bhs);
    if immediate != 0
        && let Some(sense) = refused_immediate_data(bhs, immediate, immediate_limit)
    {
        return check(sense, edtl(bhs));
    }
    let read = scsi_command_read(bhs);
    let write = scsi_command_write(bhs);
    let cdb = scsi_command_cdb(bhs);
    let parsed = parse_cdb(&cdb);
    let unbuffered;
    let bhs = if edtl(bhs) != 0
        && parsed.is_ok_and(|parsed| !direction_matches(parsed.direction(), read, write))
    {
        let Some(header) = unbuffered_header(bhs, read, write) else {
            return Plan::Close;
        };
        unbuffered = header;
        &unbuffered
    } else {
        bhs
    };
    // SAM-3 5.9.5. The command enters no Task Set, so it reports no
    // condition of the LU either.
    if task_attribute(bhs).is_none() {
        return check(SenseData::invalid_message_error(), edtl(bhs));
    }
    // SAM-3 5.3.2 puts RESERVATION CONFLICT after a reset condition and
    // before every other one. The condition weighed is the one this I_T_L
    // reports next. A conflict clears nothing (ADR-0118).
    if let Some(restriction) = reservation
        && !attention.is_some_and(UnitAttention::is_reset)
        && reservation_conflict(&cdb, restriction)
    {
        return status_only(STATUS_RESERVATION_CONFLICT, None, edtl(bhs), 0);
    }
    // SAM-3 5.9.7 has the condition end the command whatever else is wrong
    // with it. SAM-3 5.3.2 lets an ILLEGAL REQUEST go either way, and sets no
    // order against the refusals of `refused_by_state`.
    if let Some(attention) = attention
        && !runs_with_sense_pending(cdb[0])
    {
        let lun = LunNumber::new(lun_number);
        return clears(
            check(attention.sense(), edtl(bhs)),
            Clearing::Reported {
                lun,
                kind: attention,
            },
        );
    }
    // SPC-4 4.5.7: the command that reports a deferred error is not processed.
    if let Some(sense) = deferred
        && !runs_with_sense_pending(cdb[0])
    {
        let lun = LunNumber::new(lun_number);
        return clears(check(sense, edtl(bhs)), Clearing::Deferred { lun });
    }
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(CdbError::UnknownOpcode(_)) => {
            return check(SenseData::invalid_opcode(), edtl(bhs));
        }
        Err(CdbError::InvalidField) => {
            return check(SenseData::invalid_field_in_cdb(), edtl(bhs));
        }
    };
    if let Some(sense) = refused_by_state(parsed, presence) {
        return check(sense, edtl(bhs));
    }
    match parsed {
        Cdb::TestUnitReady => tur(presence, edtl(bhs)),
        Cdb::RequestSense { allocation_length } => request_sense(
            presence,
            attention,
            deferred,
            LunNumber::new(lun_number),
            allocation_length,
            edtl(bhs),
        ),
        Cdb::Inquiry {
            evpd,
            page_code,
            allocation_length,
        } => inquiry(
            presence,
            lun_number,
            identity,
            target_port,
            InquiryAsk {
                lun0_peripheral,
                iscsi_protocol_level,
                evpd,
                page_code,
                allocation_length,
                edtl: edtl(bhs),
            },
        ),
        Cdb::ModeSense(ask) => mode_sense(presence, &ask, edtl(bhs)),
        Cdb::ModeSelect {
            form,
            parameter_list_length,
        } => mode_select(presence, form, parameter_list_length, edtl(bhs)),
        Cdb::ReadCapacity10 => read_capacity10(presence, edtl(bhs)),
        Cdb::ReadCapacity16 { allocation_length } => {
            read_capacity16(presence, allocation_length, edtl(bhs))
        }
        Cdb::GetLbaStatus {
            lba,
            allocation_length,
            report_type,
        } => get_lba_status(presence, lba, allocation_length, report_type, edtl(bhs)),
        Cdb::ReportLuns {
            well_known_only,
            allocation_length,
        } => report_luns(inventory, well_known_only, allocation_length, edtl(bhs)),
        Cdb::Read6 { lba, blocks } => medium(
            presence,
            u64::from(lba),
            u32::from(blocks),
            false,
            edtl(bhs),
            false,
        ),
        Cdb::Write6 { lba, blocks } => unless_protected(presence, parsed, edtl(bhs), |edtl| {
            medium(
                presence,
                u64::from(lba),
                u32::from(blocks),
                false,
                edtl,
                true,
            )
        }),
        Cdb::Read10 { lba, blocks, fua } => medium(
            presence,
            u64::from(lba),
            u32::from(blocks),
            fua,
            edtl(bhs),
            false,
        ),
        Cdb::Write10 { lba, blocks, fua } => {
            unless_protected(presence, parsed, edtl(bhs), |edtl| {
                medium(presence, u64::from(lba), u32::from(blocks), fua, edtl, true)
            })
        }
        Cdb::Read12 { lba, blocks, fua } => {
            medium(presence, u64::from(lba), blocks, fua, edtl(bhs), false)
        }
        Cdb::Write12 { lba, blocks, fua } => {
            unless_protected(presence, parsed, edtl(bhs), |edtl| {
                medium(presence, u64::from(lba), blocks, fua, edtl, true)
            })
        }
        Cdb::Read16 { lba, blocks, fua } => medium(presence, lba, blocks, fua, edtl(bhs), false),
        Cdb::Write16 { lba, blocks, fua } => {
            unless_protected(presence, parsed, edtl(bhs), |edtl| {
                medium(presence, lba, blocks, fua, edtl, true)
            })
        }
        Cdb::WriteAndVerify {
            lba,
            blocks,
            byte_check,
        } => unless_protected(presence, parsed, edtl(bhs), |edtl| {
            match medium(presence, lba, blocks, true, edtl, true) {
                Plan::Write(range) => Plan::Write(MediumRange {
                    compare: byte_check,
                    ..range
                }),
                refused => refused,
            }
        }),
        Cdb::Verify {
            lba,
            blocks,
            byte_check,
        } => verify(presence, lba, blocks, byte_check, edtl(bhs)),
        Cdb::SynchronizeCache { lba, blocks, immed } => {
            synchronize_cache(presence, lba, blocks, immed, edtl(bhs))
        }
        Cdb::PreFetch { lba, blocks } => pre_fetch(presence, lba, blocks, edtl(bhs)),
        Cdb::CompareAndWrite { lba, blocks, fua } => {
            unless_protected(presence, parsed, edtl(bhs), |edtl| {
                compare_and_write(presence, lba, blocks, fua, edtl)
            })
        }
        Cdb::OrWrite { lba, blocks, fua } => {
            unless_protected(presence, parsed, edtl(bhs), |edtl| {
                match medium(presence, lba, blocks, fua, edtl, true) {
                    Plan::Write(range) => Plan::Sequence {
                        kind: SequenceKind::OrWrite,
                        range,
                    },
                    refused => refused,
                }
            })
        }
        Cdb::WriteSame {
            lba,
            blocks,
            unmap,
            no_data_out,
        } => unless_protected(presence, parsed, edtl(bhs), |edtl| {
            write_same(
                presence,
                WriteSameTransfer { lba, blocks, unmap },
                no_data_out,
                edtl,
            )
        }),
        Cdb::Unmap {
            parameter_list_length,
        } => unless_protected(presence, parsed, edtl(bhs), |edtl| {
            unmap(presence, parameter_list_length, edtl)
        }),
        Cdb::StartStopUnit {
            immed,
            no_flush,
            loej,
            start,
        } => start_stop_unit(
            presence,
            StartStop {
                immed,
                no_flush,
                loej,
                start,
            },
            edtl(bhs),
        ),
        Cdb::FormatUnit {
            parameter_list,
            long_list,
        } => unless_protected(presence, parsed, edtl(bhs), |edtl| {
            format_unit(presence, parameter_list, long_list, edtl)
        }),
        Cdb::PreventAllowMediumRemoval { prevent } => {
            prevent_allow_medium_removal(presence, prevent, edtl(bhs))
        }
        Cdb::ExtendedCopy {
            parameter_list_length,
        } => extended_copy(presence, parameter_list_length, edtl(bhs)),
        Cdb::ReceiveCopyResults {
            service_action,
            list_id,
            allocation_length,
        } => receive_copy_results(
            presence,
            service_action,
            list_id,
            allocation_length,
            edtl(bhs),
        ),
        Cdb::PersistentReserveIn {
            service_action,
            allocation_length,
        } => persistent_reserve_in(presence, service_action, allocation_length, edtl(bhs)),
        Cdb::PersistentReserveOut {
            action,
            parameter_list_length,
        } => persistent_reserve_out(presence, action, parameter_list_length, edtl(bhs)),
        Cdb::ReportSupportedOperationCodes {
            reporting,
            timeouts,
            allocation_length,
        } => report_supported_operation_codes(
            presence,
            reporting,
            timeouts,
            allocation_length,
            edtl(bhs),
        ),
    }
}

/// `plan` of the Expected Data Transfer Length, for a command that can alter
/// the medium. Only those commands' arms of [`plan_command`] call this, so
/// every other command plans as it does on a writable LU, and a writable LU
/// plans this one as it would without write protection.
#[inline(always)]
fn unless_protected(
    presence: LunPresence,
    parsed: Cdb,
    edtl: u32,
    plan: impl Fn(u32) -> Plan,
) -> Plan {
    if let LunPresence::Bound {
        write_protected: true,
        block_size,
        ..
    } = presence
    {
        return plan_write_protected(parsed, block_size, edtl, &plan);
    }
    plan(edtl)
}

/// A command that can alter the medium, on a write-protected LU (ADR-0119).
/// SBC-4 4.12 refuses with WRITE PROTECTED every otherwise valid command
/// that would alter the medium, and a Data-Out length that differs from the
/// CDB is a residual (RFC 7143 11.4.5.2), not a fault of the command. So the
/// command is first planned with its SCSI-Presented Data Transfer Length,
/// which no check of the Expected Data Transfer Length refuses: if that plan
/// would alter the medium, the LU refuses it. Otherwise it answers as a
/// writable LU does, with the Expected Data Transfer Length it was sent.
#[cold]
#[inline(never)]
fn plan_write_protected(
    parsed: Cdb,
    block_size: u32,
    edtl: u32,
    plan: &dyn Fn(u32) -> Plan,
) -> Plan {
    let presented = scsi_presented_length(parsed, block_size).unwrap_or(edtl);
    let presented_plan = plan(presented);
    if alters_medium(parsed, &presented_plan) {
        return check(SenseData::write_protected(), edtl);
    }
    if presented == edtl {
        return presented_plan;
    }
    plan(edtl)
}

/// The bytes the CDB of a command that can alter the medium asks to transfer,
/// or `None` for any other command and when they do not fit in 32 bits,
/// which the CDB check refuses whatever the Expected Data Transfer Length.
/// Each planner of those commands checks the Expected Data Transfer Length
/// against this.
fn scsi_presented_length(parsed: Cdb, block_size: u32) -> Option<u32> {
    match parsed {
        Cdb::Write6 { blocks, .. } => scsi_byte_count(u32::from(blocks), block_size),
        Cdb::Write10 { blocks, .. } => scsi_byte_count(u32::from(blocks), block_size),
        Cdb::Write12 { blocks, .. }
        | Cdb::Write16 { blocks, .. }
        | Cdb::WriteAndVerify { blocks, .. }
        | Cdb::OrWrite { blocks, .. } => scsi_byte_count(blocks, block_size),
        Cdb::CompareAndWrite { blocks, .. } => {
            scsi_byte_count(u32::from(blocks), block_size)?.checked_mul(2)
        }
        Cdb::WriteSame { no_data_out, .. } => Some(if no_data_out { 0 } else { block_size }),
        Cdb::Unmap {
            parameter_list_length,
        } => Some(u32::from(parameter_list_length)),
        Cdb::FormatUnit {
            parameter_list,
            long_list,
        } => Some(if parameter_list {
            u32::try_from(format_header_len(long_list)).ok()?
        } else {
            0
        }),
        _ => None,
    }
}

/// The smallest UNMAP parameter list that holds a block descriptor: the
/// 8-byte header and one 16-byte descriptor (SBC-4 5.30.2).
const UNMAP_LIST_WITH_A_DESCRIPTOR: usize = 24;

/// Whether `plan`, made with the command's SCSI-Presented Data Transfer
/// Length, passed every check of its CDB and would alter the medium. A
/// write-protected LU refuses it with WRITE PROTECTED, before any Data-Out
/// (SBC-4 4.12, ADR-0119). A command that asks to change no block alters
/// nothing, so it runs as on any LU: a transfer length of zero, and an UNMAP
/// whose parameter list length leaves no room for a block descriptor. FORMAT
/// UNIT always alters the medium.
#[cold]
#[inline(never)]
fn alters_medium(parsed: Cdb, plan: &Plan) -> bool {
    let blocks = match parsed {
        Cdb::Write6 { blocks, .. } => u32::from(blocks),
        Cdb::Write10 { blocks, .. } => u32::from(blocks),
        Cdb::Write12 { blocks, .. }
        | Cdb::Write16 { blocks, .. }
        | Cdb::WriteAndVerify { blocks, .. }
        | Cdb::OrWrite { blocks, .. } => blocks,
        Cdb::CompareAndWrite { blocks, .. } => u32::from(blocks),
        Cdb::WriteSame { blocks, .. } => blocks,
        Cdb::FormatUnit { .. } => 1,
        Cdb::Unmap { .. } => {
            return matches!(
                plan,
                Plan::ParameterList(ParameterListTransfer { bytes, .. })
                    if *bytes >= UNMAP_LIST_WITH_A_DESCRIPTOR
            );
        }
        _ => return false,
    };
    blocks != 0
        && matches!(
            plan,
            Plan::Write(_)
                | Plan::Sequence { .. }
                | Plan::WriteSameZeros { .. }
                | Plan::Format { .. }
                | Plan::ParameterList(_)
        )
}

/// The commands that run while a unit attention (SAM-3 5.9.7) or a deferred
/// error is pending. INQUIRY and REPORT LUNS return CHECK CONDITION only when
/// they cannot return their data (SPC-4 6.6, 6.33), and REQUEST SENSE reports
/// the condition in its data (SPC-4 6.39). They are told apart by operation
/// code, because a malformed one is still that command.
const fn runs_with_sense_pending(opcode: u8) -> bool {
    matches!(
        opcode,
        OPCODE_REQUEST_SENSE | OPCODE_INQUIRY | OPCODE_REPORT_LUNS
    )
}

/// What the state of a bound LU turns away before the command runs.
fn refused_by_state(parsed: Cdb, presence: LunPresence) -> Option<SenseData> {
    let LunPresence::Bound { state, .. } = presence else {
        return None;
    };
    // A lost medium is gone for every command that needs it, and moving it
    // means nothing any more (ADR-0109).
    if state.medium == Medium::Lost
        && (parsed.accesses_medium()
            || matches!(
                parsed,
                Cdb::TestUnitReady
                    | Cdb::ReadCapacity10
                    | Cdb::ReadCapacity16 { .. }
                    | Cdb::StartStopUnit { .. }
            ))
    {
        return Some(SenseData::medium_not_present());
    }
    if let Some(progress) = state.format.running()
        && !matches!(
            parsed,
            Cdb::Inquiry { .. }
                | Cdb::ReportLuns { .. }
                | Cdb::RequestSense { .. }
                | Cdb::ReceiveCopyResults { .. }
        )
    {
        return Some(SenseData::format_in_progress(progress));
    }
    let needs_ready = parsed.accesses_medium() || matches!(parsed, Cdb::TestUnitReady);
    // An ejected medium has no capacity to report either (ADR-0100).
    if state.medium == Medium::Ejected
        && (needs_ready || matches!(parsed, Cdb::ReadCapacity10 | Cdb::ReadCapacity16 { .. }))
    {
        return Some(SenseData::medium_not_present_tray_open());
    }
    if needs_ready && state.power != Power::Active {
        return Some(SenseData::initializing_command_required());
    }
    // TEST UNIT READY is GOOD only when a medium access would be
    // (SPC-4 6.47).
    let formats = matches!(parsed, Cdb::FormatUnit { .. });
    (needs_ready && !formats && state.format == FormatState::Corrupt)
        .then(SenseData::medium_format_corrupted)
}

fn tur(presence: LunPresence, edtl: u32) -> Plan {
    match presence {
        LunPresence::Administrative { .. } | LunPresence::Bound { .. } => {
            status_only(STATUS_GOOD, None, edtl, 0)
        }
        LunPresence::Unbound { .. } => check(SenseData::medium_not_present(), edtl),
        LunPresence::Missing => check(SenseData::logical_unit_not_supported(), edtl),
    }
}

/// REQUEST SENSE reports the state of the logical unit. Sense from a command
/// went out with its CHECK CONDITION and was cleared, so none is held here.
/// SPC-4 6.39 sets the order: an LU that is not ready for access first, which
/// leaves both conditions pending, then a unit attention, then a deferred
/// error, and the stopped power condition last, since SPC-4 5.11.7 makes it
/// pollable sense data.
#[cold]
fn request_sense(
    presence: LunPresence,
    attention: Option<UnitAttention>,
    deferred: Option<SenseData>,
    lun: LunNumber,
    allocation_length: u8,
    edtl: u32,
) -> Plan {
    let not_ready = match presence {
        LunPresence::Missing => Some(SenseData::logical_unit_not_supported()),
        LunPresence::Unbound { .. } => Some(SenseData::medium_not_present()),
        LunPresence::Bound { state, .. } => not_ready_sense(state),
        LunPresence::Administrative { .. } => None,
    };
    let reply = |sense: SenseData| {
        data_in(
            sense.fixed_bytes().to_vec(),
            u32::from(allocation_length),
            edtl,
        )
    };
    if let Some(sense) = not_ready {
        return reply(sense);
    }
    if let Some(attention) = attention {
        return report_in_parameter_data(attention, lun, allocation_length, edtl);
    }
    if let Some(deferred) = deferred {
        return clears(reply(deferred), Clearing::Deferred { lun });
    }
    match presence {
        LunPresence::Bound { state, .. } if state.power != Power::Active => {
            reply(SenseData::initializing_command_required())
        }
        _ => reply(SenseData::no_sense()),
    }
}

/// SAM-3 5.9.7 option b: REQUEST SENSE reports the condition, and a deferred
/// error stays pending for later. SPC-3 6.27 clears the condition at any
/// allocation length.
fn report_in_parameter_data(
    attention: UnitAttention,
    lun: LunNumber,
    allocation_length: u8,
    edtl: u32,
) -> Plan {
    let sense = attention.sense();
    clears(
        data_in(
            sense.fixed_bytes().to_vec(),
            u32::from(allocation_length),
            edtl,
        ),
        Clearing::Reported {
            lun,
            kind: attention,
        },
    )
}

/// What makes a bound LU not ready for access, as SPC-4 6.39 has REQUEST
/// SENSE report it ahead of a unit attention: every condition of
/// `state_sense` but the stopped power condition, which is pollable sense data
/// (SPC-4 5.11.7).
fn not_ready_sense(state: LuState) -> Option<SenseData> {
    if state.medium == Medium::Lost {
        return Some(SenseData::medium_not_present());
    }
    if let Some(progress) = state.format.running() {
        return Some(SenseData::format_in_progress(progress));
    }
    if state.medium == Medium::Ejected {
        return Some(SenseData::medium_not_present_tray_open());
    }
    if state.format == FormatState::Corrupt {
        return Some(SenseData::medium_format_corrupted());
    }
    None
}

/// The condition of a bound LU, most pressing first.
pub(crate) fn state_sense(state: LuState) -> SenseData {
    if state.medium == Medium::Lost {
        return SenseData::medium_not_present();
    }
    if let Some(progress) = state.format.running() {
        return SenseData::format_in_progress(progress);
    }
    if state.medium == Medium::Ejected {
        return SenseData::medium_not_present_tray_open();
    }
    if state.power != Power::Active {
        return SenseData::initializing_command_required();
    }
    if state.format == FormatState::Corrupt {
        return SenseData::medium_format_corrupted();
    }
    SenseData::no_sense()
}

/// Only a command that returned the inventory clears the condition: SAM-3
/// 5.9.7 reads wider, but SPC-3 6.21, the command's own clause, ties clearing
/// to that. Asked for well known LUs only, the list here is empty, so the
/// initiator has learned nothing and must still be told. Any allocation length
/// counts: SPC-3 4.3.4.6 makes truncation no error, and LUN LIST LENGTH shows
/// what was cut.
fn report_luns(
    inventory: &[LunNumber],
    well_known_only: bool,
    allocation_length: u32,
    edtl: u32,
) -> Plan {
    if well_known_only {
        return data_in(report_luns_data(&[]), allocation_length, edtl);
    }
    clears(
        data_in(report_luns_data(inventory), allocation_length, edtl),
        Clearing::Inventory,
    )
}

struct InquiryAsk {
    lun0_peripheral: u8,
    iscsi_protocol_level: u8,
    evpd: bool,
    page_code: u8,
    allocation_length: u16,
    edtl: u32,
}

struct BoundDisk {
    block_size: u32,
    capacity_bytes: u64,
    buffer_bytes: usize,
}

fn inquiry(
    presence: LunPresence,
    lun_number: u64,
    identity: &InquiryIdentityDefaults,
    target_port: &TargetPort,
    ask: InquiryAsk,
) -> Plan {
    let InquiryAsk {
        lun0_peripheral,
        iscsi_protocol_level,
        evpd,
        page_code,
        allocation_length,
        edtl,
    } = ask;
    let (peripheral, not_supported) = match presence {
        LunPresence::Administrative { .. } => (lun0_peripheral, false),
        LunPresence::Bound { .. } | LunPresence::Unbound { .. } => (PERIPHERAL_DATA, false),
        LunPresence::Missing => (0, true),
    };
    let data_lun = match presence {
        LunPresence::Bound {
            thin,
            block_size,
            buffer_bytes,
            removable,
            unmap_granularity_blocks,
            rotation_rate,
            ..
        } => Some(DataLunVpd {
            removable,
            thin,
            unmap_granularity_blocks,
            rotation_rate,
            max_write_same_blocks: max_write_same_blocks(block_size),
            max_compare_and_write_blocks: max_compare_and_write_blocks(block_size, buffer_bytes),
            max_transfer_blocks: max_transfer_blocks(block_size, buffer_bytes),
        }),
        LunPresence::Unbound { removable } => Some(DataLunVpd {
            removable,
            ..DataLunVpd::default()
        }),
        LunPresence::Administrative { .. } | LunPresence::Missing => None,
    };
    match build_inquiry(
        peripheral,
        not_supported,
        identity,
        lun_number,
        &target_port.target_name,
        evpd,
        page_code,
        data_lun,
        iscsi_protocol_level,
        target_port.tpgt,
    ) {
        InquiryData::InvalidField => check(SenseData::invalid_field_in_cdb(), edtl),
        InquiryData::Page(page) => data_in(page, u32::from(allocation_length), edtl),
    }
}

fn mode_sense(presence: LunPresence, ask: &ModeSenseAsk, edtl: u32) -> Plan {
    let disk = match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Bound { block_size: 0, .. } => return check(SenseData::medium_error(), edtl),
        LunPresence::Unbound { .. } => None,
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            write_protected,
            ..
        } => Some(ModeDisk {
            block_size,
            blocks: capacity_bytes / u64::from(block_size),
            write_protected,
        }),
    };
    match build_mode_sense(ask, disk) {
        Ok(list) => data_in(list, u32::from(ask.allocation_length), edtl),
        Err(sense) => check(sense, edtl),
    }
}

fn mode_select(
    presence: LunPresence,
    form: ModeForm,
    parameter_list_length: u16,
    edtl: u32,
) -> Plan {
    let (disk, buffer_bytes) = match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Unbound { .. } => return check(SenseData::medium_not_present(), edtl),
        LunPresence::Bound { block_size: 0, .. } => return check(SenseData::medium_error(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            buffer_bytes,
            write_protected,
            ..
        } => (
            ModeDisk {
                block_size,
                blocks: capacity_bytes / u64::from(block_size),
                write_protected,
            },
            buffer_bytes,
        ),
    };
    if parameter_list_length == 0 {
        return status_only(STATUS_GOOD, None, edtl, 0);
    }
    let (wire, residual) = Residual::from_lengths(edtl, u32::from(parameter_list_length));
    let Ok(byte_len) = usize::try_from(wire) else {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    };
    if byte_len == 0 {
        return check(SenseData::parameter_list_length_error(), edtl);
    }
    if byte_len > buffer_bytes {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    }
    Plan::ParameterList(ParameterListTransfer {
        bytes: byte_len,
        residual,
        kind: ParameterListKind::ModeSelect { form, disk },
    })
}

const READ_CAPACITY10_LEN: u32 = 8;
const READ_CAPACITY16_LEN: usize = 32;
/// READ CAPACITY (16) byte 14: logical block provisioning management is enabled.
const LBPME: u8 = 0x80;
/// READ CAPACITY (16) byte 14: a deallocated LBA reads as zeros.
const LBPRZ: u8 = 0x40;

fn read_capacity10(presence: LunPresence, edtl: u32) -> Plan {
    match presence {
        LunPresence::Administrative { .. } => check(SenseData::invalid_opcode(), edtl),
        LunPresence::Unbound { .. } => check(SenseData::medium_not_present(), edtl),
        LunPresence::Missing => check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            ..
        } => read_capacity10_bound(block_size, capacity_bytes, edtl),
    }
}

fn read_capacity10_bound(block_size: u32, capacity_bytes: u64, edtl: u32) -> Plan {
    let last_lba = match last_lba(block_size, capacity_bytes) {
        Ok(last_lba) => u32::try_from(last_lba).unwrap_or(u32::MAX),
        Err(sense) => return check(sense, edtl),
    };
    let mut data = last_lba.to_be_bytes().to_vec();
    data.extend_from_slice(&block_size.to_be_bytes());
    data_in(data, READ_CAPACITY10_LEN, edtl)
}

fn read_capacity16(presence: LunPresence, allocation_length: u32, edtl: u32) -> Plan {
    match presence {
        LunPresence::Administrative { .. } => check(SenseData::invalid_opcode(), edtl),
        LunPresence::Unbound { .. } => check(SenseData::medium_not_present(), edtl),
        LunPresence::Missing => check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            thin,
            physical_block_exponent,
            ..
        } => match last_lba(block_size, capacity_bytes) {
            Ok(last_lba) => data_in(
                read_capacity16_data(last_lba, block_size, physical_block_exponent, thin),
                allocation_length,
                edtl,
            ),
            Err(sense) => check(sense, edtl),
        },
    }
}

/// READ CAPACITY (16) parameter data. `LBPME` and `LBPRZ` agree with VPD page
/// `0xB2`. The Physical block size is reported as its exponent, with LOWEST
/// ALIGNED LOGICAL BLOCK ADDRESS 0 (ADR-0132), and protection is not
/// reported.
fn read_capacity16_data(
    last_lba: u64,
    block_size: u32,
    physical_block_exponent: u8,
    thin: bool,
) -> Vec<u8> {
    let mut data = vec![0u8; READ_CAPACITY16_LEN];
    data[..8].copy_from_slice(&last_lba.to_be_bytes());
    data[8..12].copy_from_slice(&block_size.to_be_bytes());
    data[13] = physical_block_exponent & 0x0F;
    if thin {
        data[14] = LBPME | LBPRZ;
    }
    data
}

/// GET LBA STATUS (16) (SBC-4 5.5, ADR-0114). A fully provisioned LU has
/// every LBA mapped, so only a thin one looks at its Block Device's map.
fn get_lba_status(
    presence: LunPresence,
    lba: u64,
    allocation_length: u32,
    report: ReportType,
    edtl: u32,
) -> Plan {
    let (block_size, capacity_bytes, thin) = match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Unbound { .. } => return check(SenseData::medium_not_present(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            thin,
            ..
        } => (block_size, capacity_bytes, thin),
    };
    let last_lba = match last_lba(block_size, capacity_bytes) {
        Ok(last_lba) => last_lba,
        Err(sense) => return check(sense, edtl),
    };
    if lba > last_lba {
        return check(SenseData::lba_out_of_range(), edtl);
    }
    if allocation_length == 0 {
        return data_in(Vec::new(), 0, edtl);
    }
    let capacity_blocks = last_lba + 1;
    let plan = LbaStatusPlan {
        lba,
        report,
        allocation_length,
        capacity_blocks,
    };
    if thin {
        return Plan::LbaStatus(plan);
    }
    let mapped = [LbaStatusExtent {
        lba,
        blocks: capacity_blocks - lba,
        state: LbaProvisioning::Mapped,
    }];
    let found = LbaStatusFound {
        extents: &mapped,
        end_lba: capacity_blocks,
        capacity_blocks,
    };
    data_in(
        lba_status_data(report, found, plan.max_descriptors()),
        allocation_length,
        edtl,
    )
}

fn last_lba(block_size: u32, capacity_bytes: u64) -> Result<u64, SenseData> {
    if block_size == 0 {
        return Err(SenseData::medium_error());
    }
    match capacity_bytes / u64::from(block_size) {
        0 => Err(SenseData::medium_not_present()),
        blocks => Ok(blocks - 1),
    }
}

fn medium(presence: LunPresence, lba: u64, blocks: u32, fua: bool, edtl: u32, write: bool) -> Plan {
    match presence {
        LunPresence::Administrative { .. } => check(SenseData::invalid_opcode(), edtl),
        LunPresence::Unbound { .. } => check(SenseData::medium_not_present(), edtl),
        LunPresence::Missing => check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            buffer_bytes,
            ..
        } => bound_medium(
            lba,
            blocks,
            fua,
            edtl,
            write,
            BoundDisk {
                block_size,
                capacity_bytes,
                buffer_bytes,
            },
        ),
    }
}

// READ, WRITE and VERIFY plan through this on every command: a call costs
// more than inlining it into each of its callers.
#[inline(always)]
fn bound_medium(lba: u64, blocks: u32, fua: bool, edtl: u32, write: bool, disk: BoundDisk) -> Plan {
    let BoundDisk {
        block_size,
        capacity_bytes,
        buffer_bytes,
    } = disk;
    if block_size == 0 {
        return check(SenseData::medium_error(), edtl);
    }
    let Some(spdtl) = scsi_byte_count(blocks, block_size) else {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    };
    // SBC-4 4.36 limits the CDB's TRANSFER LENGTH, so a short Expected Data
    // Transfer Length does not let a longer CDB through (ADR-0056).
    if blocks > max_transfer_blocks(block_size, buffer_bytes) {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    }
    let (wire, residual) = Residual::from_lengths(edtl, spdtl);
    let Ok(byte_len) = usize::try_from(wire) else {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    };
    if !range_in_capacity(lba, blocks, block_size, capacity_bytes) {
        return check(SenseData::lba_out_of_range(), edtl);
    }
    // A READ cut mid-block still reads whole blocks and sends only the bytes
    // asked for, but a write cut there would change part of a logical block,
    // so it writes nothing. The residual is still the CDB's (ADR-0056).
    if write && !wire.is_multiple_of(block_size) {
        return status_only(
            STATUS_CHECK_CONDITION,
            Some(SenseData::invalid_field_in_command_information_unit()),
            edtl,
            spdtl,
        );
    }
    let range = MediumRange {
        lba,
        bytes: byte_len,
        fua: write && fua,
        compare: false,
        residual,
    };
    if write {
        Plan::Write(range)
    } else {
        Plan::Read(range)
    }
}

/// VERIFY reads its range whatever the byte check, so SBC-4 4.36 limits the
/// VERIFICATION LENGTH as it does a READ's. With `BYTCHK=00b` no data crosses
/// the wire. With `01b` the Data-Out is cut short or ends early as a WRITE's,
/// and only the blocks that arrive are compared. With `11b` the one block of
/// Data-Out is compared with every block of the range, and only exactly one
/// block means anything, as for WRITE SAME (ADR-0073).
fn verify(presence: LunPresence, lba: u64, blocks: u32, byte_check: ByteCheck, edtl: u32) -> Plan {
    let disk = match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Unbound { .. } => return check(SenseData::medium_not_present(), edtl),
        LunPresence::Bound { block_size: 0, .. } => return check(SenseData::medium_error(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            buffer_bytes,
            ..
        } => BoundDisk {
            block_size,
            capacity_bytes,
            buffer_bytes,
        },
    };
    let data_out = match byte_check {
        ByteCheck::None => 0,
        ByteCheck::Range => {
            return match bound_medium(lba, blocks, false, edtl, true, disk) {
                Plan::Write(range) => Plan::Verify {
                    range,
                    data_out: range.bytes,
                },
                refused => refused,
            };
        }
        ByteCheck::OneBlock => disk.block_size,
    };
    let exact_data = byte_check == ByteCheck::None || edtl == data_out;
    if blocks > max_transfer_blocks(disk.block_size, disk.buffer_bytes) || !exact_data {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    }
    if !range_in_capacity(lba, blocks, disk.block_size, disk.capacity_bytes) {
        return check(SenseData::lba_out_of_range(), edtl);
    }
    let (_wire, residual) = Residual::from_lengths(edtl, data_out);
    if blocks == 0 {
        return status_only(STATUS_GOOD, None, edtl, 0);
    }
    Plan::Verify {
        range: MediumRange {
            lba,
            bytes: blocks as usize * disk.block_size as usize,
            fua: false,
            compare: false,
            residual,
        },
        data_out: data_out as usize,
    }
}

/// The whole Block Device is flushed, so the range is only validated. Every
/// state of the LU answers before an `IMMED=1` GOOD (ADR-0116).
fn synchronize_cache(presence: LunPresence, lba: u64, blocks: u32, immed: bool, edtl: u32) -> Plan {
    match check_open_range(presence, lba, blocks) {
        Ok(()) => {
            let (_wire, residual) = Residual::from_lengths(edtl, 0);
            Plan::Flush { residual, immed }
        }
        Err(sense) => check(sense, edtl),
    }
}

/// MAXIMUM TRANSFER LENGTH: the medium slot in logical blocks. The slot holds
/// whole blocks (ADR-0048), so nothing is lost to the division.
fn max_transfer_blocks(block_size: u32, buffer_bytes: usize) -> u32 {
    let blocks = buffer_bytes.checked_div(block_size as usize).unwrap_or(0);
    u32::try_from(blocks).unwrap_or(u32::MAX)
}

/// Both instances must fit in one IoBuf, and the VPD field is one byte.
fn max_compare_and_write_blocks(block_size: u32, buffer_bytes: usize) -> u8 {
    let blocks = buffer_bytes.checked_div(block_size as usize).unwrap_or(0) / 2;
    blocks.min(usize::from(u8::MAX)) as u8
}

/// The Data-Out length cannot be cut short as for WRITE: only exactly two
/// instances can be told apart (ADR-0071).
fn compare_and_write(presence: LunPresence, lba: u64, blocks: u8, fua: bool, edtl: u32) -> Plan {
    let (block_size, capacity_bytes, buffer_bytes) = match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Unbound { .. } => return check(SenseData::medium_not_present(), edtl),
        LunPresence::Bound { block_size: 0, .. } => return check(SenseData::medium_error(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            buffer_bytes,
            ..
        } => (block_size, capacity_bytes, buffer_bytes),
    };
    if blocks > max_compare_and_write_blocks(block_size, buffer_bytes) {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    }
    if !range_in_capacity(lba, u32::from(blocks), block_size, capacity_bytes) {
        return check(SenseData::lba_out_of_range(), edtl);
    }
    if blocks == 0 {
        return status_only(STATUS_GOOD, None, edtl, 0);
    }
    let bytes = usize::from(blocks) * block_size as usize;
    if edtl as usize != bytes * 2 {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    }
    Plan::Sequence {
        kind: SequenceKind::CompareAndWrite,
        range: MediumRange {
            lba,
            bytes,
            fua,
            compare: false,
            residual: Residual::Exact,
        },
    }
}

/// `UNMAP=1` asks for what a fully provisioned LU cannot do. Unlike WRITE, the
/// Data-Out length cannot be cut short: only exactly one block means anything
/// (ADR-0073).
fn write_same(
    presence: LunPresence,
    same: WriteSameTransfer,
    no_data_out: bool,
    edtl: u32,
) -> Plan {
    let (block_size, capacity_bytes, thin) = match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Unbound { .. } => return check(SenseData::medium_not_present(), edtl),
        LunPresence::Bound { block_size: 0, .. } => return check(SenseData::medium_error(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            thin,
            ..
        } => (block_size, capacity_bytes, thin),
    };
    let exact_data = edtl == if no_data_out { 0 } else { block_size };
    if same.blocks == 0
        || same.blocks > max_write_same_blocks(block_size)
        || (same.unmap && !thin)
        || !exact_data
    {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    }
    if !range_in_capacity(same.lba, same.blocks, block_size, capacity_bytes) {
        return check(SenseData::lba_out_of_range(), edtl);
    }
    if no_data_out {
        let (_wire, residual) = Residual::from_lengths(edtl, 0);
        return Plan::WriteSameZeros { same, residual };
    }
    Plan::ParameterList(ParameterListTransfer {
        bytes: block_size as usize,
        residual: Residual::Exact,
        kind: ParameterListKind::WriteSame(same),
    })
}

/// riscsi has no cache of its own to fill, so no block goes to one. SBC-4 5.12
/// gives that GOOD status with either IMMED value, and CONDITION MET would
/// claim the blocks are cached.
fn pre_fetch(presence: LunPresence, lba: u64, blocks: u32, edtl: u32) -> Plan {
    match check_open_range(presence, lba, blocks) {
        Ok(()) => status_only(STATUS_GOOD, None, edtl, 0),
        Err(sense) => check(sense, edtl),
    }
}

/// Validate a range on a bound LU, where zero blocks runs to the last LBA.
fn check_open_range(presence: LunPresence, lba: u64, blocks: u32) -> Result<(), SenseData> {
    let (block_size, capacity_bytes) = match presence {
        LunPresence::Administrative { .. } => return Err(SenseData::invalid_opcode()),
        LunPresence::Unbound { .. } => return Err(SenseData::medium_not_present()),
        LunPresence::Missing => return Err(SenseData::logical_unit_not_supported()),
        LunPresence::Bound { block_size: 0, .. } => return Err(SenseData::medium_error()),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            ..
        } => (block_size, capacity_bytes),
    };
    let in_range = if blocks == 0 {
        lba < capacity_bytes / u64::from(block_size)
    } else {
        range_in_capacity(lba, blocks, block_size, capacity_bytes)
    };
    if in_range {
        Ok(())
    } else {
        Err(SenseData::lba_out_of_range())
    }
}

/// The bits of a START STOP UNIT CDB with POWER CONDITION zero.
#[derive(Debug, Clone, Copy)]
struct StartStop {
    immed: bool,
    no_flush: bool,
    loej: bool,
    start: bool,
}

/// LOEJ moves only a removable medium (ADR-0100). A fixed one refuses the
/// eject and takes the load as a plain start. An unbound removable LU has no
/// medium to move, so LOEJ does nothing there. An eject always flushes, as
/// SBC-4 4.4 requires before the medium is demounted.
fn start_stop_unit(presence: LunPresence, cdb: StartStop, edtl: u32) -> Plan {
    let removable = match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Bound { removable, .. } | LunPresence::Unbound { removable } => removable,
    };
    if cdb.loej && !cdb.start && !removable {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    }
    let loej = cdb.loej && removable;
    let state = match presence {
        LunPresence::Bound { state, .. } => state,
        _ if loej => return status_only(STATUS_GOOD, None, edtl, 0),
        _ => return check(SenseData::medium_not_present(), edtl),
    };
    if cdb.start && state.power == Power::Stopping {
        return check(SenseData::start_stop_in_progress(), edtl);
    }
    let flush = match (cdb.start || (cdb.no_flush && !loej), cdb.immed) {
        (true, _) => StopFlush::None,
        (false, false) => StopFlush::BeforeStatus,
        (false, true) => StopFlush::AfterStatus,
    };
    let (_wire, residual) = Residual::from_lengths(edtl, 0);
    Plan::StartStop {
        stop: !cdb.start,
        loej,
        flush,
        residual,
    }
}

/// A format reads a header at most. What it does with the LU is the Target
/// thread's: the plan only has the capacity it must cover.
fn format_unit(presence: LunPresence, parameter_list: bool, long_list: bool, edtl: u32) -> Plan {
    let capacity_blocks = match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Unbound { .. } => return check(SenseData::medium_not_present(), edtl),
        LunPresence::Bound { block_size: 0, .. } => return check(SenseData::medium_error(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            ..
        } => capacity_bytes / u64::from(block_size),
    };
    if capacity_blocks == 0 {
        return check(SenseData::medium_not_present(), edtl);
    }
    if !parameter_list {
        let (_wire, residual) = Residual::from_lengths(edtl, 0);
        return Plan::Format {
            capacity_blocks,
            residual,
        };
    }
    let header = format_header_len(long_list);
    let (wire, residual) = Residual::from_lengths(edtl, header as u32);
    if wire as usize != header {
        return check(SenseData::parameter_list_length_error(), edtl);
    }
    Plan::ParameterList(ParameterListTransfer {
        bytes: header,
        residual,
        kind: ParameterListKind::Format {
            long_list,
            capacity_blocks,
        },
    })
}

/// Removal of the medium needs no medium, so an unbound LU takes this too.
fn prevent_allow_medium_removal(presence: LunPresence, prevent: bool, edtl: u32) -> Plan {
    match presence {
        LunPresence::Administrative { .. } => check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Bound { .. } | LunPresence::Unbound { .. } => {
            let (_wire, residual) = Residual::from_lengths(edtl, 0);
            Plan::MediumRemoval { prevent, residual }
        }
    }
}

fn unmap(presence: LunPresence, parameter_list_length: u16, edtl: u32) -> Plan {
    match presence {
        LunPresence::Administrative { .. } => check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Unbound { .. } => check(SenseData::medium_not_present(), edtl),
        LunPresence::Bound { thin: false, .. } => check(SenseData::invalid_opcode(), edtl),
        LunPresence::Bound { block_size: 0, .. } => check(SenseData::medium_error(), edtl),
        LunPresence::Bound {
            block_size,
            capacity_bytes,
            buffer_bytes,
            ..
        } => unmap_bound(
            parameter_list_length,
            edtl,
            block_size,
            capacity_bytes,
            buffer_bytes,
        ),
    }
}

fn unmap_bound(
    parameter_list_length: u16,
    edtl: u32,
    block_size: u32,
    capacity_bytes: u64,
    buffer_bytes: usize,
) -> Plan {
    let capacity_blocks = capacity_bytes / u64::from(block_size);
    if capacity_blocks == 0 {
        return check(SenseData::medium_not_present(), edtl);
    }
    if parameter_list_length == 0 {
        return status_only(STATUS_GOOD, None, edtl, 0);
    }
    if parameter_list_length < 8 {
        return check(SenseData::parameter_list_length_error(), edtl);
    }
    let scsi_length = u32::from(parameter_list_length);
    let (wire, residual) = Residual::from_lengths(edtl, scsi_length);
    let Ok(byte_len) = usize::try_from(wire) else {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    };
    if byte_len > buffer_bytes {
        return check(SenseData::invalid_field_in_cdb(), edtl);
    }
    if byte_len < 8 {
        return check(SenseData::parameter_list_length_error(), edtl);
    }
    Plan::ParameterList(ParameterListTransfer {
        bytes: byte_len,
        residual,
        kind: ParameterListKind::Unmap { capacity_blocks },
    })
}

/// EXTENDED COPY on the LU that is its copy manager (ADR-0113). A data LU
/// with no medium refuses it, as it refuses every block command. A list
/// longer than a medium buffer is longer than any the copy manager accepts.
fn extended_copy(presence: LunPresence, parameter_list_length: u32, edtl: u32) -> Plan {
    let buffer_bytes = match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Unbound { .. } => return check(SenseData::medium_not_present(), edtl),
        LunPresence::Bound { block_size: 0, .. } => return check(SenseData::medium_error(), edtl),
        LunPresence::Bound { buffer_bytes, .. } => buffer_bytes,
    };
    // SPC-3 6.3.1: no data, and no change to any state.
    if parameter_list_length == 0 {
        return status_only(STATUS_GOOD, None, edtl, 0);
    }
    let (wire, residual) = Residual::from_lengths(edtl, parameter_list_length);
    let Ok(bytes) = usize::try_from(wire) else {
        return check(SenseData::parameter_list_length_error(), edtl);
    };
    if usize::try_from(parameter_list_length).map_or(true, |length| length > buffer_bytes) {
        return check(SenseData::parameter_list_length_error(), edtl);
    }
    Plan::ParameterList(ParameterListTransfer {
        bytes,
        residual,
        kind: ParameterListKind::ExtendedCopy,
    })
}

/// RECEIVE COPY RESULTS on a data LU, in any state, so that an initiator
/// can still learn how a copy ended (ADR-0113). RECEIVE DATA returns held
/// data, and no supported segment descriptor holds any (SPC-3 6.17.3).
/// RECEIVE COPY RESULTS answers on a data LUN in any state (ADR-0113). No
/// segment descriptor riscsi takes holds data, so RECEIVE DATA is refused.
/// Registrations belong to the LU, not its medium, so an unbound LU reports
/// them too (ADR-0117).
fn persistent_reserve_in(
    presence: LunPresence,
    service_action: PrinServiceAction,
    allocation_length: u16,
    edtl: u32,
) -> Plan {
    match presence {
        LunPresence::Administrative { .. } => check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Bound { .. } | LunPresence::Unbound { .. } => Plan::PersistentReserveIn {
            service_action,
            allocation_length,
        },
    }
}

/// A parameter list is collected into a medium buffer, which an unbound LU
/// has none of, so every service action waits for a Block Device (ADR-0117).
/// With `SPEC_I_PT=0`, which is all riscsi supports, the list is 24 bytes
/// and any other length is refused before Data-Out (SPC-3 6.12.1).
fn persistent_reserve_out(
    presence: LunPresence,
    action: ProutAction,
    parameter_list_length: u32,
    edtl: u32,
) -> Plan {
    match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Unbound { .. } => return check(SenseData::medium_not_present(), edtl),
        LunPresence::Bound { block_size: 0, .. } => return check(SenseData::medium_error(), edtl),
        LunPresence::Bound { .. } => {}
    }
    if parameter_list_length != BASIC_PARAMETER_LIST_LEN {
        return check(SenseData::parameter_list_length_error(), edtl);
    }
    let (wire, residual) = Residual::from_lengths(edtl, parameter_list_length);
    if wire == 0 {
        return check(SenseData::parameter_list_length_error(), edtl);
    }
    Plan::ParameterList(ParameterListTransfer {
        bytes: wire as usize,
        residual,
        kind: ParameterListKind::ReserveOut(action),
    })
}

fn receive_copy_results(
    presence: LunPresence,
    service_action: u8,
    list_id: u8,
    allocation_length: u32,
    edtl: u32,
) -> Plan {
    const COPY_STATUS: u8 = 0x00;
    const OPERATING_PARAMETERS: u8 = 0x03;
    const FAILED_SEGMENT_DETAILS: u8 = 0x04;
    match presence {
        LunPresence::Administrative { .. } => return check(SenseData::invalid_opcode(), edtl),
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
        LunPresence::Bound { .. } | LunPresence::Unbound { .. } => {}
    }
    let action = match service_action {
        OPERATING_PARAMETERS => {
            return data_in(operating_parameters(), allocation_length, edtl);
        }
        COPY_STATUS => CopyResultsAction::CopyStatus,
        FAILED_SEGMENT_DETAILS => CopyResultsAction::FailedSegmentDetails,
        _ => return check(SenseData::invalid_field_in_cdb(), edtl),
    };
    Plan::CopyResults {
        action,
        list_id,
        allocation_length,
    }
}

/// The commands this LU runs: those it answers with anything but INVALID
/// COMMAND OPERATION CODE (ADR-0120). A fully provisioned medium refuses
/// UNMAP so, and an LU with no medium does not.
#[cold]
#[inline(never)]
fn report_supported_operation_codes(
    presence: LunPresence,
    reporting: Reporting,
    timeouts: bool,
    allocation_length: u32,
    edtl: u32,
) -> Plan {
    let set = match presence {
        LunPresence::Administrative { .. } => CommandSet::Administrative,
        LunPresence::Bound { thin, .. } => CommandSet::Data { unmap: thin },
        LunPresence::Unbound { .. } => CommandSet::Data { unmap: true },
        LunPresence::Missing => return check(SenseData::logical_unit_not_supported(), edtl),
    };
    match supported_operation_codes(set, reporting, timeouts) {
        Ok(data) => data_in(data, allocation_length, edtl),
        Err(sense) => check(sense, edtl),
    }
}

fn scsi_byte_count(blocks: u32, block_size: u32) -> Option<u32> {
    let bytes = u64::from(blocks).checked_mul(u64::from(block_size))?;
    u32::try_from(bytes).ok()
}

/// SBC-3 5.7: an LBA past the medium is refused even when no block moves.
fn range_in_capacity(lba: u64, blocks: u32, block_size: u32, capacity_bytes: u64) -> bool {
    let capacity_blocks = capacity_bytes / u64::from(block_size);
    lba.checked_add(u64::from(blocks))
        .is_some_and(|end| end <= capacity_blocks)
}

/// The iSCSI condition that ends a command carrying `immediate` bytes of
/// Immediate data, before any SCSI check (RFC 7143 4.2.5.2, 11.4.7.2,
/// ADR-0103). Data that fits is taken, even past the CDB's byte count.
fn refused_immediate_data(bhs: &[u8; 48], immediate: usize, limit: u32) -> Option<SenseData> {
    if limit == 0 || !scsi_command_write(bhs) {
        Some(SenseData::unexpected_unsolicited_data())
    } else if immediate > limit as usize || immediate > edtl(bhs) as usize {
        Some(SenseData::incorrect_amount_of_data())
    } else {
        None
    }
}

fn check(sense: SenseData, edtl: u32) -> Plan {
    status_only(STATUS_CHECK_CONDITION, Some(sense), edtl, 0)
}

/// `plan`, with `clearing` to apply once its status goes out.
fn clears(plan: Plan, clearing: Clearing) -> Plan {
    match plan {
        Plan::Respond(response) => Plan::Respond(Respond {
            clears: Some(clearing),
            ..response
        }),
        other => other,
    }
}

/// GOOD status and `page`, cut to the allocation length and to Expected Data
/// Transfer Length.
fn data_in(page: Vec<u8>, allocation_length: u32, edtl: u32) -> Plan {
    Plan::Respond(data_in_response(page, allocation_length, edtl))
}

/// GOOD with as much of `page` as both `allocation_length` and `edtl` take.
pub(crate) fn data_in_response(mut page: Vec<u8>, allocation_length: u32, edtl: u32) -> Respond {
    let available = u32::try_from(page.len()).unwrap_or(u32::MAX);
    let (wire, residual) = Residual::from_lengths(edtl, available.min(allocation_length));
    page.truncate(usize::try_from(wire).unwrap_or(0));
    Respond {
        status: STATUS_GOOD,
        sense: None,
        data: page,
        residual,
        clears: None,
    }
}

fn status_only(status: u8, sense: Option<SenseData>, edtl: u32, scsi_length: u32) -> Plan {
    let (_wire, residual) = Residual::from_lengths(edtl, scsi_length);
    Plan::Respond(Respond {
        status,
        sense,
        data: Vec::new(),
        residual,
        clears: None,
    })
}

/// The R and W bits of a command whose Expected Data Transfer Length is not
/// zero name one direction, and the CDB moves data that way or none at all.
fn direction_matches(direction: DataDirection, read: bool, write: bool) -> bool {
    match direction {
        DataDirection::None => read != write,
        DataDirection::In => read && !write,
        DataDirection::Out => !read && write,
    }
}

/// The header a command whose R and W bits fail `direction_matches` runs
/// with (ADR-0123), or none when both bits or neither break RFC 7143 11.3.1
/// and close the Connection. One bit against the CDB's direction gives that
/// direction no buffer, so the command runs as with an Expected Data Transfer
/// Length of zero, and any Immediate data it carried is discarded. The caller
/// plans on with it rather than calling `plan_command` again, which would
/// keep `plan_command` from being inlined.
#[cold]
#[inline(never)]
fn unbuffered_header(bhs: &[u8; 48], read: bool, write: bool) -> Option<[u8; 48]> {
    if read == write {
        return None;
    }
    let mut unbuffered = *bhs;
    unbuffered[5..8].fill(0);
    unbuffered[20..24].fill(0);
    Some(unbuffered)
}

fn edtl(bhs: &[u8; 48]) -> u32 {
    scsi_command_expected_data_transfer_length(bhs)
}

const PERIPHERAL_DATA: u8 = 0x00;
pub const OPCODE_TEST_UNIT_READY: u8 = 0x00;
const OPCODE_REQUEST_SENSE: u8 = 0x03;
const OPCODE_INQUIRY: u8 = 0x12;
pub const OPCODE_REPORT_LUNS: u8 = 0xA0;

#[cfg(test)]
mod tests;
