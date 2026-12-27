use super::*;

#[test]
fn commands_cleared_by_another_initiator_sense() {
    let sense = SenseData::commands_cleared_by_another_initiator();
    assert_eq!(sense.sense_key, SenseKey::UnitAttention);
    assert_eq!(sense.additional_sense_code, 0x2F);
    assert_eq!(sense.additional_sense_code_qualifier, 0x00);
}

#[test]
fn power_on_occurred_sense() {
    let sense = SenseData::power_on_occurred();
    assert_eq!(sense.sense_key, SenseKey::UnitAttention);
    assert_eq!(sense.additional_sense_code, 0x29);
    assert_eq!(sense.additional_sense_code_qualifier, 0x01);
}

#[test]
fn bus_device_reset_function_occurred_sense() {
    let sense = SenseData::bus_device_reset_function_occurred();
    assert_eq!(sense.sense_key, SenseKey::UnitAttention);
    assert_eq!(sense.additional_sense_code, 0x29);
    assert_eq!(sense.additional_sense_code_qualifier, 0x03);
}

#[test]
fn invalid_opcode_sense() {
    let sense = SenseData::invalid_opcode();
    assert_eq!(sense.sense_key, SenseKey::IllegalRequest);
    assert_eq!(sense.additional_sense_code, 0x20);
    assert_eq!(sense.additional_sense_code_qualifier, 0x00);
}

#[test]
fn invalid_field_in_cdb_sense() {
    let sense = SenseData::invalid_field_in_cdb();
    assert_eq!(sense.sense_key, SenseKey::IllegalRequest);
    assert_eq!(sense.additional_sense_code, 0x24);
    assert_eq!(sense.additional_sense_code_qualifier, 0x00);
}

#[test]
fn invalid_field_in_command_information_unit_is_illegal_request_0e_03() {
    let sense = SenseData::invalid_field_in_command_information_unit();
    assert_eq!(sense.sense_key, SenseKey::IllegalRequest);
    assert_eq!(sense.additional_sense_code, 0x0E);
    assert_eq!(sense.additional_sense_code_qualifier, 0x03);
}

#[test]
fn a_deferred_medium_error_uses_response_code_71() {
    let current = SenseData::medium_error().fixed_bytes();
    let deferred = SenseData::medium_error().deferred().fixed_bytes();
    assert_eq!(current[0], 0x70);
    assert_eq!(deferred[0], 0x71);
    assert_eq!(deferred[2], SenseKey::MediumError as u8);
    assert_eq!((deferred[12], deferred[13]), (0x11, 0x00));
    assert!(!SenseData::medium_error().deferred);
}

#[test]
fn fixed_autosense_is_18_bytes() {
    let bytes = SenseData::medium_not_present().fixed_bytes();
    assert_eq!(bytes[0], 0x70);
    assert_eq!(bytes[2], SenseKey::NotReady as u8);
    assert_eq!(bytes[7], 10);
    assert_eq!(bytes[12], 0x3A);
    assert_eq!(bytes[13], 0x00);
    assert_eq!(SenseData::lba_out_of_range().additional_sense_code, 0x21);
    assert_eq!(
        SenseData::logical_unit_not_supported().additional_sense_code,
        0x25
    );
    assert_eq!(
        SenseData::invalid_message_error().sense_key,
        SenseKey::IllegalRequest
    );
    assert_eq!(
        SenseData::invalid_message_error().additional_sense_code,
        0x49
    );
    assert_eq!(SenseData::medium_error().sense_key, SenseKey::MediumError);
    assert_eq!(
        SenseData::parameter_list_length_error().additional_sense_code,
        0x1A
    );
    assert_eq!(
        SenseData::invalid_field_in_parameter_list().additional_sense_code,
        0x26
    );
}

#[test]
fn protocol_service_crc_error_is_aborted_command_47_05() {
    let sense = SenseData::protocol_service_crc_error();
    assert_eq!(sense.sense_key as u8, 0x0B);
    assert_eq!(sense.additional_sense_code, 0x47);
    assert_eq!(sense.additional_sense_code_qualifier, 0x05);
}

#[test]
fn unexpected_unsolicited_data_is_aborted_command_0c_0c() {
    let sense = SenseData::unexpected_unsolicited_data();
    assert_eq!(sense.sense_key as u8, 0x0B);
    assert_eq!(sense.additional_sense_code, 0x0C);
    assert_eq!(sense.additional_sense_code_qualifier, 0x0C);
}

#[test]
fn incorrect_amount_of_data_is_aborted_command_0c_0d() {
    let sense = SenseData::incorrect_amount_of_data();
    assert_eq!(sense.sense_key as u8, 0x0B);
    assert_eq!(sense.additional_sense_code, 0x0C);
    assert_eq!(sense.additional_sense_code_qualifier, 0x0D);
}

#[test]
fn reported_luns_data_has_changed_is_unit_attention_3f_0e() {
    let bytes = SenseData::reported_luns_data_has_changed().fixed_bytes();
    assert_eq!(bytes[0], 0x70);
    assert_eq!(bytes[2], 0x06);
    assert_eq!(bytes[7], 10);
    assert_eq!(bytes[12], 0x3F);
    assert_eq!(bytes[13], 0x0E);
}

#[test]
fn no_sense_is_all_zero_past_the_format_fields() {
    let bytes = SenseData::no_sense().fixed_bytes();
    assert_eq!(bytes[0], 0x70);
    assert_eq!(bytes[2], 0x00);
    assert_eq!(bytes[7], 10);
    assert_eq!(bytes[12], 0x00);
    assert_eq!(bytes[13], 0x00);
}

#[test]
fn not_ready_power_codes() {
    let stopped = SenseData::initializing_command_required();
    assert_eq!(stopped.sense_key, SenseKey::NotReady);
    assert_eq!(
        (
            stopped.additional_sense_code,
            stopped.additional_sense_code_qualifier
        ),
        (0x04, 0x02)
    );
    let busy = SenseData::start_stop_in_progress();
    assert_eq!(busy.sense_key, SenseKey::NotReady);
    assert_eq!(
        (
            busy.additional_sense_code,
            busy.additional_sense_code_qualifier
        ),
        (0x04, 0x1A)
    );
}

#[test]
fn miscompare_is_its_own_sense_key() {
    let bytes = SenseData::miscompare().fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x0E, 0x1D, 0x00));
}

#[test]
fn format_in_progress_carries_its_progress() {
    let bytes = SenseData::format_in_progress(0x1234).fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x02, 0x04, 0x04));
    assert_eq!(bytes[15..18], [0x80, 0x12, 0x34]);
}

#[test]
fn other_sense_leaves_the_sense_key_specific_bytes_clear() {
    let bytes = SenseData::medium_format_corrupted().fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x03, 0x31, 0x00));
    assert_eq!(bytes[15..18], [0, 0, 0]);
}

/// SPC-4 table 43: SKSV and C/D, with BPV and the BIT POINTER only for a
/// field that starts mid-byte.
#[test]
fn an_invalid_cdb_field_carries_its_field_pointer() {
    let at_bit = SenseData::invalid_field_in_cdb_at(CdbField {
        byte: 2,
        bit: Some(2),
    })
    .fixed_bytes();
    assert_eq!((at_bit[2], at_bit[12], at_bit[13]), (0x05, 0x24, 0x00));
    assert_eq!(at_bit[15..18], [0xCA, 0x00, 0x02]);
    let at_byte = SenseData::invalid_field_in_cdb_at(CdbField {
        byte: 0x0103,
        bit: None,
    })
    .fixed_bytes();
    assert_eq!(at_byte[15..18], [0xC0, 0x01, 0x03]);
    assert_eq!(
        SenseData::invalid_field_in_cdb().fixed_bytes()[15..18],
        [0, 0, 0]
    );
}

#[test]
fn medium_change_senses_carry_their_codes() {
    let cases = [
        (SenseData::medium_not_present_tray_open(), 0x02, 0x3A, 0x02),
        (SenseData::medium_removal_prevented(), 0x05, 0x53, 0x02),
        (SenseData::not_ready_to_ready_change(), 0x06, 0x28, 0x00),
        (SenseData::medium_removed(), 0x06, 0x3A, 0x00),
    ];
    for (sense, key, asc, ascq) in cases {
        let bytes = sense.fixed_bytes();
        assert_eq!((bytes[2], bytes[12], bytes[13]), (key, asc, ascq));
    }
}

/// SPC-3 table 28: the codes the copy manager refuses a parameter list with.
#[test]
fn copy_manager_refusals_carry_their_codes() {
    for (sense, code) in [
        (SenseData::too_many_target_descriptors(), [0x26, 0x06]),
        (
            SenseData::unsupported_target_descriptor_type_code(),
            [0x26, 0x07],
        ),
        (SenseData::too_many_segment_descriptors(), [0x26, 0x08]),
        (
            SenseData::unsupported_segment_descriptor_type_code(),
            [0x26, 0x09],
        ),
    ] {
        let bytes = sense.fixed_bytes();
        assert_eq!(bytes[2], SenseKey::IllegalRequest as u8);
        assert_eq!(bytes[12..14], code);
    }
}

/// SPC-3 6.3.3 and 4.5.2.4.5: the segment in COMMAND-SPECIFIC INFORMATION,
/// the residual in INFORMATION, a segment pointer, and a copy target's
/// status and sense after the fixed bytes, located by its offset.
#[test]
fn copy_aborted_reports_where_the_copy_stopped() {
    let target_sense = SenseData::medium_error().fixed_bytes();
    let sense = SenseData::copy_aborted(
        0x0D,
        0x01,
        CopyAbort {
            segment: 0x0102,
            field_pointer: Some(FieldPointer {
                in_segment: false,
                byte: 48,
            }),
            target: Some(TargetStatus {
                destination: true,
                status: 0x02,
                sense: Some(target_sense),
            }),
        },
        Some(7),
    );
    let bytes = sense.bytes();
    assert_eq!(bytes.len(), 18 + 1 + 18);
    assert_eq!(bytes[0], 0xF0, "current, VALID");
    assert_eq!(bytes[2], 0x0A, "COPY ABORTED");
    assert_eq!(bytes[3..7], 7u32.to_be_bytes());
    assert_eq!(
        usize::from(bytes[7]),
        bytes.len() - 8,
        "ADDITIONAL SENSE LENGTH"
    );
    assert_eq!(
        bytes[8..12],
        [0, 18, 0x01, 0x02],
        "source none, destination at 18"
    );
    assert_eq!(bytes[12..14], [0x0D, 0x01]);
    assert_eq!(bytes[15..18], [0x80, 0, 48], "SKSV, SD=0, byte 48");
    assert_eq!(bytes[18], 0x02, "CHECK CONDITION");
    assert_eq!(bytes[19..], target_sense);
    assert_eq!(sense.fixed_bytes()[..], bytes[..18]);
}

#[test]
fn copy_aborted_without_a_target_is_eighteen_bytes() {
    let sense = SenseData::copy_aborted(
        0x00,
        0x00,
        CopyAbort {
            segment: 0,
            field_pointer: Some(FieldPointer {
                in_segment: true,
                byte: 20,
            }),
            target: Some(TargetStatus {
                destination: false,
                status: 0x40,
                sense: None,
            }),
        },
        None,
    );
    let bytes = sense.bytes();
    assert_eq!(bytes.len(), 19, "a status byte with no sense");
    assert_eq!(bytes[0], 0x70, "no residual");
    assert_eq!(bytes[7], 11);
    assert_eq!(bytes[8..10], [18, 0]);
    assert_eq!(bytes[15..18], [0xA0, 0, 20], "SKSV and SD");
    assert_eq!(bytes[18], 0x40, "TASK ABORTED");
}

#[test]
fn insufficient_registration_resources_carries_its_codes() {
    let bytes = SenseData::insufficient_registration_resources().fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x05, 0x55, 0x04));
}

#[test]
fn invalid_release_of_persistent_reservation_carries_its_codes() {
    let bytes = SenseData::invalid_release_of_persistent_reservation().fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x05, 0x26, 0x04));
}

#[test]
fn capacity_data_has_changed_is_unit_attention_2a_09() {
    let bytes = SenseData::capacity_data_has_changed().fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x06, 0x2A, 0x09));
}

#[test]
fn inquiry_data_has_changed_is_unit_attention_3f_03() {
    let bytes = SenseData::inquiry_data_has_changed().fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x06, 0x3F, 0x03));
}

#[test]
fn reservations_released_is_unit_attention_2a_04() {
    let bytes = SenseData::reservations_released().fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x06, 0x2A, 0x04));
}

#[test]
fn reservations_preempted_is_unit_attention_2a_03() {
    let bytes = SenseData::reservations_preempted().fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x06, 0x2A, 0x03));
}

#[test]
fn registrations_preempted_is_unit_attention_2a_05() {
    let bytes = SenseData::registrations_preempted().fixed_bytes();
    assert_eq!((bytes[2], bytes[12], bytes[13]), (0x06, 0x2A, 0x05));
}

#[test]
fn write_protected_is_data_protect_27_00() {
    let bytes = SenseData::write_protected().fixed_bytes();
    assert_eq!(bytes[2], 0x07);
    assert_eq!((bytes[12], bytes[13]), (0x27, 0x00));
}
