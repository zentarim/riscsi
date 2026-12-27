//! SCSI sense data for command outcomes.

/// Fixed format sense data about the current command.
const RESPONSE_CODE_CURRENT: u8 = 0x70;
/// Fixed format sense data about a command that already returned GOOD.
const RESPONSE_CODE_DEFERRED: u8 = 0x71;
/// Fixed format sense data byte 0: the INFORMATION field is valid.
const VALID: u8 = 0x80;

/// Sense key values riscsi returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SenseKey {
    NoSense = 0x00,
    NotReady = 0x02,
    MediumError = 0x03,
    IllegalRequest = 0x05,
    UnitAttention = 0x06,
    DataProtect = 0x07,
    CopyAborted = 0x0A,
    AbortedCommand = 0x0B,
    Miscompare = 0x0E,
}

/// Sense data for one CHECK CONDITION.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenseData {
    pub sense_key: SenseKey,
    pub additional_sense_code: u8,
    pub additional_sense_code_qualifier: u8,
    /// Numerator over 65536 of how far a long operation has got.
    pub progress: Option<u16>,
    /// The INFORMATION field, whose meaning belongs to the sense it comes with.
    pub information: Option<u32>,
    /// Set when this sense belongs to a command that already returned GOOD.
    pub deferred: bool,
    /// What a COPY ABORTED reports beyond its codes (SPC-3 6.3.3).
    pub copy: Option<CopyAbort>,
    /// The CDB field an ILLEGAL REQUEST names as in error.
    pub cdb_field: Option<CdbField>,
}

/// Where in the CDB the field in error starts, as field pointer sense key
/// specific data reports it with C/D set (SPC-4 4.5.2.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CdbField {
    /// The first byte of the field.
    pub byte: u16,
    /// The left-most bit of the field in that byte, when it starts mid-byte.
    pub bit: Option<u8>,
}

/// Where an EXTENDED COPY stopped, as COPY ABORTED reports it (SPC-3 6.3.3).
/// The residual of the segment is [`SenseData::information`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyAbort {
    /// The segment descriptor being processed, numbered from zero, in the
    /// third and fourth bytes of COMMAND-SPECIFIC INFORMATION.
    pub segment: u16,
    /// The byte in error, or the first byte of the target descriptor of the
    /// copy target device that failed or could not be reached.
    pub field_pointer: Option<FieldPointer>,
    /// The status and sense a copy target device returned, which follow the
    /// fixed sense data unchanged.
    pub target: Option<TargetStatus>,
}

/// The FIELD POINTER of segment pointer sense key specific data (SPC-3
/// 4.5.2.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldPointer {
    /// SD: `byte` counts from the start of the segment descriptor, not of
    /// the parameter list.
    pub in_segment: bool,
    pub byte: u16,
}

/// What a copy target device returned for a command of the copy manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetStatus {
    /// The copy destination device returned it, not the copy source device.
    pub destination: bool,
    pub status: u8,
    /// Its fixed format sense data, if it returned any.
    pub sense: Option<[u8; 18]>,
}

impl SenseData {
    /// No sense: no additional sense information.
    pub fn no_sense() -> Self {
        Self {
            sense_key: SenseKey::NoSense,
            additional_sense_code: 0x00,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: invalid command operation code.
    pub fn invalid_opcode() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x20,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: invalid field in CDB.
    pub fn invalid_field_in_cdb() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x24,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: invalid field in CDB, naming the field in error.
    pub fn invalid_field_in_cdb_at(field: CdbField) -> Self {
        Self {
            cdb_field: Some(field),
            ..Self::invalid_field_in_cdb()
        }
    }

    /// Illegal request: invalid field in command information unit. The
    /// transport's byte count, not the CDB, is what is wrong.
    pub fn invalid_field_in_command_information_unit() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x0E,
            additional_sense_code_qualifier: 0x03,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: parameter list length error.
    pub fn parameter_list_length_error() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x1A,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: invalid field in the parameter list.
    pub fn invalid_field_in_parameter_list() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x26,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: an EXTENDED COPY parameter list holds more target
    /// descriptors than the copy manager allows (SPC-3 6.3.1).
    pub fn too_many_target_descriptors() -> Self {
        Self::illegal_request(0x26, 0x06)
    }

    /// Illegal request: a target descriptor of a type the copy manager does
    /// not support (SPC-3 6.3.6.1).
    pub fn unsupported_target_descriptor_type_code() -> Self {
        Self::illegal_request(0x26, 0x07)
    }

    /// Illegal request: an EXTENDED COPY parameter list holds more segment
    /// descriptors than the copy manager allows (SPC-3 6.3.1).
    pub fn too_many_segment_descriptors() -> Self {
        Self::illegal_request(0x26, 0x08)
    }

    /// Illegal request: a segment descriptor of a type the copy manager does
    /// not support (SPC-3 6.3.7.1).
    pub fn unsupported_segment_descriptor_type_code() -> Self {
        Self::illegal_request(0x26, 0x09)
    }

    /// Illegal request: an EXTENDED COPY with the list identifier of a copy
    /// still running on the same I_T nexus (SPC-3 6.3.1).
    pub fn operation_in_progress() -> Self {
        Self::illegal_request(0x00, 0x16)
    }

    /// Copy aborted, with the additional sense code `code` and `qualifier`
    /// and where the copy stopped. `residual` is the INFORMATION field, set
    /// when data of the segment was written.
    pub const fn copy_aborted(
        code: u8,
        qualifier: u8,
        abort: CopyAbort,
        residual: Option<u32>,
    ) -> Self {
        Self {
            sense_key: SenseKey::CopyAborted,
            additional_sense_code: code,
            additional_sense_code_qualifier: qualifier,
            progress: None,
            information: residual,
            deferred: false,
            copy: Some(abort),
            cdb_field: None,
        }
    }

    const fn illegal_request(code: u8, qualifier: u8) -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: code,
            additional_sense_code_qualifier: qualifier,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: logical block address out of range.
    pub fn lba_out_of_range() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x21,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: logical unit not supported.
    pub fn logical_unit_not_supported() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x25,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: invalid message error. SAM-3 5.9.5 gives it to a task
    /// attribute that is not supported or not valid.
    pub fn invalid_message_error() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x49,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: saving parameters not supported.
    pub fn saving_parameters_not_supported() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x39,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Not ready: medium not present.
    pub fn medium_not_present() -> Self {
        Self {
            sense_key: SenseKey::NotReady,
            additional_sense_code: 0x3A,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Not ready: medium not present, tray open. The medium was ejected.
    pub fn medium_not_present_tray_open() -> Self {
        Self {
            sense_key: SenseKey::NotReady,
            additional_sense_code: 0x3A,
            additional_sense_code_qualifier: 0x02,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: medium removal prevented. Ends an eject that a
    /// prevention holds off (SBC-4 4.4).
    pub fn medium_removal_prevented() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x53,
            additional_sense_code_qualifier: 0x02,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: insufficient registration resources. A registration
    /// the logical unit has no room for (SPC-3 5.6.6).
    pub fn insufficient_registration_resources() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x55,
            additional_sense_code_qualifier: 0x04,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Illegal request: invalid release of persistent reservation. A RELEASE
    /// from the holder whose TYPE is not that of the reservation (SPC-3
    /// 5.6.10.2).
    pub fn invalid_release_of_persistent_reservation() -> Self {
        Self {
            sense_key: SenseKey::IllegalRequest,
            additional_sense_code: 0x26,
            additional_sense_code_qualifier: 0x04,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Unit attention: reservations preempted. CLEAR from another Initiator
    /// port removed this port's Registration and any Persistent reservation
    /// (SPC-3 5.6.10.6).
    pub fn reservations_preempted() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x2A,
            additional_sense_code_qualifier: 0x03,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Unit attention: registrations preempted. PREEMPT from another
    /// Initiator port removed this port's Registration, and any Persistent
    /// reservation it held (SPC-3 5.6.10.4.3, 5.6.10.4.4).
    pub fn registrations_preempted() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x2A,
            additional_sense_code_qualifier: 0x05,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Unit attention: CAPACITY DATA HAS CHANGED. The READ CAPACITY data of
    /// the logical unit changed (SBC-4 4.10).
    pub fn capacity_data_has_changed() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x2A,
            additional_sense_code_qualifier: 0x09,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Unit attention: reservations released. The persistent reservation of
    /// a Registrants Only or All Registrants type was released (SPC-3
    /// 5.6.10.2, 5.6.10.3).
    pub fn reservations_released() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x2A,
            additional_sense_code_qualifier: 0x04,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Data protect: WRITE PROTECTED, a command that would alter the medium
    /// of a write-protected logical unit (SBC-4 4.12).
    pub fn write_protected() -> Self {
        Self {
            sense_key: SenseKey::DataProtect,
            additional_sense_code: 0x27,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Medium error: unrecovered read, write, or flush. A write or flush gets
    /// UNRECOVERED READ ERROR too, the one ASC Linux does not retry (ADR-0125).
    pub fn medium_error() -> Self {
        Self {
            sense_key: SenseKey::MediumError,
            additional_sense_code: 0x11,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Aborted command: iSCSI Condition "Protocol Service CRC error".
    pub fn protocol_service_crc_error() -> Self {
        Self {
            sense_key: SenseKey::AbortedCommand,
            additional_sense_code: 0x47,
            additional_sense_code_qualifier: 0x05,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Aborted command: iSCSI Condition "Unexpected unsolicited data" (RFC
    /// 7143 11.4.7.2).
    pub fn unexpected_unsolicited_data() -> Self {
        Self {
            sense_key: SenseKey::AbortedCommand,
            additional_sense_code: 0x0C,
            additional_sense_code_qualifier: 0x0C,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Aborted command: iSCSI Condition "Incorrect amount of data" (RFC 7143
    /// 11.4.7.2).
    pub fn incorrect_amount_of_data() -> Self {
        Self {
            sense_key: SenseKey::AbortedCommand,
            additional_sense_code: 0x0C,
            additional_sense_code_qualifier: 0x0D,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Miscompare: bytes read back differ from the bytes just written.
    pub fn miscompare() -> Self {
        Self {
            sense_key: SenseKey::Miscompare,
            additional_sense_code: 0x1D,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Miscompare: the compare instance differs at this Data-Out byte offset.
    pub fn miscompare_at(offset: u32) -> Self {
        Self {
            information: Some(offset),
            ..Self::miscompare()
        }
    }

    /// Not ready: a format is running, `progress` of the way through.
    pub fn format_in_progress(progress: u16) -> Self {
        Self {
            sense_key: SenseKey::NotReady,
            additional_sense_code: 0x04,
            additional_sense_code_qualifier: 0x04,
            progress: Some(progress),
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Medium error: a format failed or was aborted, so only a format clears it.
    pub fn medium_format_corrupted() -> Self {
        Self {
            sense_key: SenseKey::MediumError,
            additional_sense_code: 0x31,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Not ready: the logical unit is stopped, and START STOP UNIT starts it.
    pub fn initializing_command_required() -> Self {
        Self {
            sense_key: SenseKey::NotReady,
            additional_sense_code: 0x04,
            additional_sense_code_qualifier: 0x02,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Not ready: a START STOP UNIT is still being processed.
    pub fn start_stop_in_progress() -> Self {
        Self {
            sense_key: SenseKey::NotReady,
            additional_sense_code: 0x04,
            additional_sense_code_qualifier: 0x1A,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Another I_T Nexus aborted tasks of this one (SAM-3 5.7.3).
    #[must_use]
    pub fn commands_cleared_by_another_initiator() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x2F,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// The I_T_L is new and has no past: POWER ON OCCURRED, which SAM-3 6.3.4
    /// gives for an I_T nexus the logical unit keeps no history of.
    #[must_use]
    pub fn power_on_occurred() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x29,
            additional_sense_code_qualifier: 0x01,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// The logical unit was reset by LOGICAL UNIT RESET: BUS DEVICE RESET
    /// FUNCTION OCCURRED, the most specific code SAM-3 6.2 gives for it.
    #[must_use]
    pub fn bus_device_reset_function_occurred() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x29,
            additional_sense_code_qualifier: 0x03,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Unit attention: the logical unit inventory changed (SPC-3 6.21).
    pub fn reported_luns_data_has_changed() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x3F,
            additional_sense_code_qualifier: 0x0E,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Unit attention: the INQUIRY data of the logical unit changed
    /// (SPC-4 6.6.1).
    pub fn inquiry_data_has_changed() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x3F,
            additional_sense_code_qualifier: 0x03,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Unit attention: a medium was loaded (SBC-4 4.4).
    pub fn not_ready_to_ready_change() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x28,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// Unit attention: the medium was removed (SBC-4 4.4).
    pub fn medium_removed() -> Self {
        Self {
            sense_key: SenseKey::UnitAttention,
            additional_sense_code: 0x3A,
            additional_sense_code_qualifier: 0x00,
            progress: None,
            information: None,
            deferred: false,
            copy: None,
            cdb_field: None,
        }
    }

    /// The same sense, reported for a command that already returned GOOD.
    #[must_use]
    pub const fn deferred(mut self) -> Self {
        self.deferred = true;
        self
    }

    /// Fixed-format autosense, 18 bytes. Response code `0x70` for the current
    /// command, `0x71` when [`Self::deferred`]. A copy target's status and
    /// sense, which follow these bytes, are in [`Self::bytes`] only.
    pub fn fixed_bytes(self) -> [u8; 18] {
        let mut bytes = [0u8; 18];
        bytes[0] = if self.deferred {
            RESPONSE_CODE_DEFERRED
        } else {
            RESPONSE_CODE_CURRENT
        };
        bytes[2] = self.sense_key as u8;
        if let Some(information) = self.information {
            bytes[0] |= VALID;
            bytes[3..7].copy_from_slice(&information.to_be_bytes());
        }
        bytes[7] = 10;
        bytes[12] = self.additional_sense_code;
        bytes[13] = self.additional_sense_code_qualifier;
        if let Some(progress) = self.progress {
            bytes[15] = SKSV;
            bytes[16..18].copy_from_slice(&progress.to_be_bytes());
        }
        if let Some(field) = self.cdb_field {
            bytes[15] = SKSV | CD | field.bit.map_or(0, |bit| BPV | bit);
            bytes[16..18].copy_from_slice(&field.byte.to_be_bytes());
        }
        if let Some(copy) = self.copy {
            bytes[10..12].copy_from_slice(&copy.segment.to_be_bytes());
            if let Some(pointer) = copy.field_pointer {
                bytes[15] = SKSV | if pointer.in_segment { SD } else { 0 };
                bytes[16..18].copy_from_slice(&pointer.byte.to_be_bytes());
            }
            if let Some(target) = copy.target {
                // COMMAND-SPECIFIC INFORMATION byte 0 for the source, 1 for
                // the destination.
                let at = if target.destination { 9 } else { 8 };
                bytes[at] = TARGET_STATUS_OFFSET;
                bytes[7] += target_status_len(target);
            }
        }
        bytes
    }

    /// The sense data a CHECK CONDITION carries: [`Self::fixed_bytes`], and
    /// after them the status byte and sense data of a copy target device
    /// (SPC-3 6.3.3 d and e).
    pub fn bytes(self) -> Vec<u8> {
        let mut bytes = self.fixed_bytes().to_vec();
        if let Some(target) = self.copy.and_then(|copy| copy.target) {
            bytes.push(target.status);
            if let Some(sense) = target.sense {
                bytes.extend_from_slice(&sense);
            }
        }
        bytes
    }
}

/// Fixed format sense data byte 15: the sense key specific field is valid.
const SKSV: u8 = 0x80;
/// Field pointer byte 15: the field in error is in the CDB.
const CD: u8 = 0x40;
/// Field pointer byte 15: the BIT POINTER field is valid.
const BPV: u8 = 0x08;
/// Segment pointer byte 15: the field pointer counts from the segment
/// descriptor.
const SD: u8 = 0x20;
/// Where a copy target's status byte starts in the sense data: right after
/// the fixed format bytes.
const TARGET_STATUS_OFFSET: u8 = 18;

/// Bytes of a copy target's status byte and sense data.
const fn target_status_len(target: TargetStatus) -> u8 {
    if target.sense.is_some() { 19 } else { 1 }
}

#[cfg(test)]
mod tests;
