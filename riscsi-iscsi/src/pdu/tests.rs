use super::*;

fn sample_login_request() -> LoginRequest {
    LoginRequest {
        transit: false,
        continue_login: false,
        current_stage: LoginStage::SecurityNegotiation,
        next_stage: LoginStage::SecurityNegotiation,
        version_max: ISCSI_VERSION,
        version_min: ISCSI_VERSION,
        isid: [0x80, 0x00, 0x00, 0x00, 0x00, 0x01],
        tsih: 0,
        itt: 0x1234_5678,
        cid: 1,
        cmd_sn: 1,
        exp_stat_sn: 0,
        data_segment: Vec::new(),
    }
}

#[test]
fn pdu_opcode_values_are_distinct() {
    assert_ne!(PduOpcode::LoginRequest, PduOpcode::LoginResponse);
    assert_eq!(PduOpcode::NopOut as u8, 0x00);
    assert_eq!(PduOpcode::NopIn as u8, 0x20);
    assert_eq!(PduOpcode::ScsiCommand as u8, 0x01);
    assert_eq!(PduOpcode::ScsiTaskManagement as u8, 0x02);
    assert_eq!(PduOpcode::TextRequest as u8, 0x04);
    assert_eq!(PduOpcode::ScsiDataOut as u8, 0x05);
    assert_eq!(PduOpcode::TextResponse as u8, 0x24);
    assert_eq!(PduOpcode::LogoutRequest as u8, 0x06);
    assert_eq!(PduOpcode::LogoutResponse as u8, 0x26);
    assert_eq!(PduOpcode::ScsiDataIn as u8, 0x25);
    assert_eq!(PduOpcode::ReadyToTransfer as u8, 0x31);
}

#[test]
fn golden_login_request_bhs_48_bytes() {
    let request = sample_login_request();
    let wire = encode_pdu(&Pdu::LoginRequest(request.clone())).expect("encode");
    assert_eq!(wire.len(), BHS_LENGTH);
    assert_eq!(wire[0], 0x43);
    assert_eq!(wire[1], 0x00);
    assert_eq!(wire[2], ISCSI_VERSION);
    assert_eq!(wire[3], ISCSI_VERSION);
    assert_eq!(&wire[8..14], &[0x80, 0x00, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(read_u32_be(&wire[16..20]), 0x1234_5678);
    assert_eq!(read_u16_be(&wire[20..22]), 1);
    assert_eq!(read_u32_be(&wire[24..28]), 1);

    let decoded = decode_pdu(&wire).expect("decode");
    assert_eq!(decoded, Pdu::LoginRequest(request));
}

#[test]
fn golden_login_response_bhs_48_bytes() {
    let response = LoginResponse {
        transit: true,
        continue_login: false,
        current_stage: LoginStage::SecurityNegotiation,
        next_stage: LoginStage::LoginOperationalNegotiation,
        version_max: ISCSI_VERSION,
        version_active: ISCSI_VERSION,
        isid: [0x80, 0x00, 0x00, 0x00, 0x00, 0x01],
        tsih: 1,
        itt: 0x1234_5678,
        stat_sn: 1,
        exp_cmd_sn: 1,
        max_cmd_sn: 16,
        status_class: 0x00,
        status_detail: 0x00,
        data_segment: Vec::new(),
    };
    let wire = encode_pdu(&Pdu::LoginResponse(response.clone())).expect("encode");
    assert_eq!(wire.len(), BHS_LENGTH);
    assert_eq!(wire[0], 0x23);
    assert_eq!(wire[1], 0x81);
    assert_eq!(read_u16_be(&wire[14..16]), 1);
    assert_eq!(read_u32_be(&wire[24..28]), 1);
    assert_eq!(read_u32_be(&wire[32..36]), 16);

    let decoded = decode_pdu(&wire).expect("decode");
    assert_eq!(decoded, Pdu::LoginResponse(response));
}

#[test]
fn login_flag_bit_packing() {
    let flags = pack_login_flags(
        true,
        true,
        LoginStage::LoginOperationalNegotiation,
        LoginStage::FullFeaturePhase,
    );
    assert_eq!(flags, 0xC7);

    let unpacked = unpack_login_flags(flags).expect("unpack");
    assert_eq!(
        unpacked,
        (
            true,
            true,
            LoginStage::LoginOperationalNegotiation,
            LoginStage::FullFeaturePhase
        )
    );
}

#[test]
fn non_immediate_login_request_rejected() {
    let mut wire = encode_pdu(&Pdu::LoginRequest(sample_login_request())).expect("encode");
    wire[0] = PduOpcode::LoginRequest as u8;
    let err = decode_pdu(&wire).expect_err("non-immediate login");
    assert!(matches!(err, Error::InvalidPdu(_)));
}

#[test]
fn version_mismatch_maps_to_status_class_and_detail() {
    let response = LoginResponse {
        transit: false,
        continue_login: false,
        current_stage: LoginStage::SecurityNegotiation,
        next_stage: LoginStage::SecurityNegotiation,
        version_max: ISCSI_VERSION,
        version_active: ISCSI_VERSION,
        isid: [0; 6],
        tsih: 0,
        itt: 0,
        stat_sn: 0,
        exp_cmd_sn: 0,
        max_cmd_sn: 0,
        status_class: STATUS_CLASS_INITIATOR_ERROR,
        status_detail: STATUS_DETAIL_VERSION_MISMATCH,
        data_segment: Vec::new(),
    };
    let wire = encode_pdu(&Pdu::LoginResponse(response.clone())).expect("encode");
    assert_eq!(wire[36], STATUS_CLASS_INITIATOR_ERROR);
    assert_eq!(wire[37], STATUS_DETAIL_VERSION_MISMATCH);

    let decoded = decode_pdu(&wire).expect("decode");
    assert_eq!(decoded, Pdu::LoginResponse(response));
}

#[test]
fn unsupported_opcode_errors_cleanly() {
    let mut wire = [0u8; BHS_LENGTH];
    wire[0] = PduOpcode::ScsiCommand as u8;
    let err = decode_pdu(&wire).expect_err("unsupported opcode");
    assert!(matches!(err, Error::InvalidPdu("unsupported PDU opcode")));
}

#[test]
fn non_zero_total_ahs_length_rejected() {
    let mut wire = [0u8; BHS_LENGTH];
    wire[0] = PduOpcode::LoginRequest as u8 | 0x40;
    wire[4] = 1; // TotalAHSLength in 4-byte words
    assert_eq!(total_ahs_length(&wire), 1);
    let err = decode_pdu(&wire).expect_err("ahs");
    assert!(matches!(
        err,
        Error::InvalidPdu("non-zero TotalAHSLength is not supported")
    ));
}

fn sample_text_request() -> TextRequest {
    TextRequest {
        immediate: true,
        final_bit: true,
        continue_bit: false,
        lun: [0; 8],
        itt: 0x1111_2222,
        ttt: RESERVED_TTT,
        cmd_sn: 1,
        exp_stat_sn: 0,
        data_segment: b"SendTargets=All\0".to_vec(),
    }
}

#[test]
fn golden_text_request_round_trip() {
    let request = sample_text_request();
    let wire = encode_pdu(&Pdu::TextRequest(request.clone())).expect("encode");
    assert_eq!(wire[0], 0x44);
    assert_eq!(wire[1], 0x80);
    assert_eq!(read_u32_be(&wire[20..24]), RESERVED_TTT);
    let decoded = decode_pdu(&wire).expect("decode");
    assert_eq!(decoded, Pdu::TextRequest(request));
}

#[test]
fn golden_text_response_continuation_flags() {
    let response = TextResponse {
        final_bit: false,
        continue_bit: true,
        lun: [0; 8],
        itt: 7,
        ttt: 3,
        stat_sn: 2,
        exp_cmd_sn: 1,
        max_cmd_sn: 1,
        data_segment: vec![b'A'; 5],
    };
    let wire = encode_pdu(&Pdu::TextResponse(response.clone())).expect("encode");
    assert_eq!(wire[0], 0x24);
    assert_eq!(wire[1], 0x40);
    assert_eq!(wire.len(), BHS_LENGTH + data_segment_padded_len(5));
    let decoded = decode_pdu(&wire).expect("decode");
    assert_eq!(decoded, Pdu::TextResponse(response));
}

#[test]
fn text_f_and_c_both_set_rejected() {
    let mut request = sample_text_request();
    request.final_bit = true;
    request.continue_bit = true;
    let err = encode_pdu(&Pdu::TextRequest(request)).expect_err("F and C");
    assert!(matches!(err, Error::InvalidPdu(_)));
}

#[test]
fn golden_logout_request_response_round_trip() {
    let request = LogoutRequest {
        immediate: true,
        reason: 0,
        itt: 9,
        cid: 1,
        cmd_sn: 2,
        exp_stat_sn: 1,
    };
    let wire = encode_pdu(&Pdu::LogoutRequest(request.clone())).expect("encode");
    assert_eq!(wire.len(), BHS_LENGTH);
    assert_eq!(wire[0], 0x46);
    assert_eq!(wire[1], 0x80);
    assert_eq!(
        decode_pdu(&wire).expect("decode"),
        Pdu::LogoutRequest(request)
    );

    let response = LogoutResponse {
        response: 0,
        itt: 9,
        stat_sn: 2,
        exp_cmd_sn: 2,
        max_cmd_sn: 2,
        time2wait: 0,
        time2retain: 0,
    };
    let wire = encode_pdu(&Pdu::LogoutResponse(response.clone())).expect("encode");
    assert_eq!(wire[0], 0x26);
    assert_eq!(wire[1], 0x80);
    assert_eq!(
        decode_pdu(&wire).expect("decode"),
        Pdu::LogoutResponse(response)
    );
}

#[test]
fn padded_data_segment_len_aligns_to_four() {
    assert_eq!(data_segment_padded_len(0), 0);
    assert_eq!(data_segment_padded_len(1), 4);
    assert_eq!(data_segment_padded_len(4), 4);
    assert_eq!(data_segment_padded_len(5), 8);
}

fn empty_bhs(opcode: u8) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = opcode;
    bhs
}

#[test]
fn validate_ffp_scsi_command() {
    let mut bhs = empty_bhs(PduOpcode::ScsiCommand as u8 | 0x40);
    bhs[1] = 0xE1; // F | R | W | SIMPLE
    write_data_segment_length(&mut bhs, 0);
    bhs[8..16].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    write_u32_be(&mut bhs[16..20], 0x1111_2222);
    write_u32_be(&mut bhs[20..24], 512);
    write_u32_be(&mut bhs[24..28], 7);
    write_u32_be(&mut bhs[28..32], 3);
    let mut cdb = [0u8; 16];
    cdb[0] = 0x28; // READ (10)
    bhs[32..48].copy_from_slice(&cdb);

    assert_eq!(
        validate_ffp_initiator_bhs(&bhs).expect("validate"),
        PduOpcode::ScsiCommand
    );
    assert!(bhs_immediate(&bhs));
    assert!(bhs_final(&bhs));
    assert!(scsi_command_read(&bhs));
    assert!(scsi_command_write(&bhs));
    assert_eq!(bhs_data_segment_length(&bhs), 0);
    assert_eq!(bhs_lun(&bhs)[7], 1);
    assert_eq!(bhs_itt(&bhs), 0x1111_2222);
    assert_eq!(scsi_command_expected_data_transfer_length(&bhs), 512);
    assert_eq!(bhs_cmd_sn(&bhs), 7);
    assert_eq!(scsi_command_cdb(&bhs)[0], 0x28);
    assert_eq!(scsi_command_task_attribute(&bhs), Ok(TaskAttribute::Simple));
}

#[test]
fn scsi_command_task_attribute_reads_the_three_low_bits() {
    let mut bhs = empty_bhs(PduOpcode::ScsiCommand as u8);
    let named = [
        TaskAttribute::Untagged,
        TaskAttribute::Simple,
        TaskAttribute::Ordered,
        TaskAttribute::HeadOfQueue,
        TaskAttribute::Aca,
    ];
    for (value, attribute) in named.into_iter().enumerate() {
        // The flag bits above the field do not reach it.
        bhs[1] = 0xF8 | value as u8;
        assert_eq!(scsi_command_task_attribute(&bhs), Ok(attribute));
    }
    for reserved in 5..=7 {
        bhs[1] = 0x80 | reserved;
        assert_eq!(scsi_command_task_attribute(&bhs), Err(reserved));
    }
}

#[test]
fn validate_ffp_scsi_data_out() {
    let mut bhs = empty_bhs(PduOpcode::ScsiDataOut as u8);
    bhs[1] = FLAG_FINAL;
    write_data_segment_length(&mut bhs, 100);
    write_u32_be(&mut bhs[16..20], 9);
    write_u32_be(&mut bhs[20..24], 0xABCD);
    write_u32_be(&mut bhs[28..32], 4);
    write_u32_be(&mut bhs[36..40], 2);
    write_u32_be(&mut bhs[40..44], 512);

    assert_eq!(
        validate_ffp_initiator_bhs(&bhs).expect("validate"),
        PduOpcode::ScsiDataOut
    );
    assert!(bhs_final(&bhs));
    assert_eq!(bhs_data_segment_length(&bhs), 100);
    assert_eq!(bhs_itt(&bhs), 9);
    assert_eq!(scsi_data_out_ttt(&bhs), 0xABCD);
    assert_eq!(scsi_data_out_data_sn(&bhs), 2);
    assert_eq!(scsi_data_out_buffer_offset(&bhs), 512);
}

#[test]
fn validate_ffp_task_management_accepts_initiator_pdu() {
    let mut bhs = empty_bhs(PduOpcode::ScsiTaskManagement as u8 | FLAG_IMMEDIATE);
    bhs[1] = FLAG_FINAL | 0x08; // unknown function 8
    write_u32_be(&mut bhs[16..20], 1);

    assert_eq!(
        validate_ffp_initiator_bhs(&bhs).expect("validate"),
        PduOpcode::ScsiTaskManagement
    );
    assert!(bhs_immediate(&bhs));
    assert_eq!(bhs_itt(&bhs), 1);
}

#[test]
fn encode_nop_in_ping_is_empty_and_does_not_advance_stat_sn() {
    let lun = [0u8; 8];
    let bhs = encode_nop_in(RESERVED_TTT, 1, &lun, 4, 9, 9, 0);
    assert_eq!(bhs_opcode(&bhs), PduOpcode::NopIn as u8);
    assert!(bhs_final(&bhs));
    assert_eq!(bhs_itt(&bhs), RESERVED_TTT);
    assert_eq!(read_u32_be(&bhs[20..24]), 1);
    assert_eq!(bhs_data_segment_length(&bhs), 0);
    assert_eq!(read_u32_be(&bhs[24..28]), 4);
    assert_eq!(read_u32_be(&bhs[28..32]), 9);
    assert_eq!(read_u32_be(&bhs[32..36]), 9);
    assert_eq!(&bhs[8..16], &lun);
    assert!(!nop_in_advances_stat_sn(false));
}

#[test]
fn encode_nop_in_response_echoes_ping_data_and_advances_stat_sn() {
    let lun = [0u8; 8];
    let ping = [1u8, 2, 3, 4, 5];
    let echo = nop_in_echo_len(ping.len(), 4);
    assert_eq!(echo, 4);
    let bhs = encode_nop_in(0x1111_2222, RESERVED_TTT, &lun, 7, 3, 3, echo);
    assert_eq!(bhs_itt(&bhs), 0x1111_2222);
    assert_eq!(read_u32_be(&bhs[20..24]), RESERVED_TTT);
    assert_eq!(bhs_data_segment_length(&bhs), 4);
    assert_eq!(read_u32_be(&bhs[24..28]), 7);
    assert!(nop_in_advances_stat_sn(true));
    assert_eq!(nop_in_echo_len(2, 8), 2);
}

#[test]
fn validate_ffp_nop_out_and_logout() {
    let mut nop = empty_bhs(PduOpcode::NopOut as u8 | FLAG_IMMEDIATE);
    nop[1] = FLAG_FINAL;
    write_u32_be(&mut nop[16..20], 0xFFFF_FFFF);
    write_u32_be(&mut nop[20..24], RESERVED_TTT);
    assert_eq!(
        validate_ffp_initiator_bhs(&nop).expect("nop"),
        PduOpcode::NopOut
    );
    assert!(bhs_immediate(&nop));
    assert_eq!(bhs_itt(&nop), 0xFFFF_FFFF);
    assert_eq!(nop_out_ttt(&nop), RESERVED_TTT);

    let logout = empty_bhs(PduOpcode::LogoutRequest as u8);
    // F bit required
    let mut logout_f = logout;
    logout_f[1] = FLAG_FINAL;
    write_u32_be(&mut logout_f[16..20], 9);
    write_u16_be(&mut logout_f[20..22], 1);
    assert_eq!(
        validate_ffp_initiator_bhs(&logout_f).expect("logout"),
        PduOpcode::LogoutRequest
    );
    assert_eq!(bhs_itt(&logout_f), 9);
}

#[test]
fn validate_ffp_rejects_ahs_target_opcodes_and_unknown() {
    let mut ahs = empty_bhs(PduOpcode::ScsiCommand as u8);
    ahs[1] = FLAG_FINAL;
    ahs[4] = 1;
    let err = validate_ffp_initiator_bhs(&ahs).expect_err("ahs");
    assert!(matches!(
        err,
        Error::InvalidPdu("non-zero TotalAHSLength is not supported")
    ));

    let mut response = empty_bhs(PduOpcode::ScsiResponse as u8);
    response[1] = FLAG_FINAL;
    assert!(matches!(
        validate_ffp_initiator_bhs(&response).expect_err("target opcode"),
        Error::InvalidPdu("unsupported PDU opcode")
    ));

    let mut snack = empty_bhs(0x10);
    snack[1] = FLAG_FINAL;
    assert!(matches!(
        validate_ffp_initiator_bhs(&snack).expect_err("snack"),
        Error::InvalidPdu("unsupported PDU opcode")
    ));
}

#[test]
fn scsi_response_data_in_and_r2t_headers() {
    let (wire, residual) = Residual::from_lengths(96, 36);
    assert_eq!(wire, 36);
    assert_eq!(residual, Residual::Underflow(60));
    let fields = ScsiStatusFields {
        itt: 7,
        stat_sn: 3,
        exp_cmd_sn: 4,
        max_cmd_sn: 4,
        status: 0x02,
        residual,
    };
    let sense = [0x70u8, 0x00, 0x05];
    let response = encode_scsi_response(fields, &sense);
    assert_eq!(response.bhs[0], PduOpcode::ScsiResponse as u8);
    assert_eq!(response.bhs[1] & FLAG_FINAL, FLAG_FINAL);
    assert_eq!(response.bhs[1] & 0x02, 0x02);
    assert_eq!(response.bhs[3], 0x02);
    assert_eq!(bhs_data_segment_length(&response.bhs), 5);
    assert_eq!(response.sense_segment, vec![0x00, 0x03, 0x70, 0x00, 0x05]);
    assert_eq!(bhs_itt(&response.bhs), 7);

    let lun = [0, 1, 0, 0, 0, 0, 0, 0];
    let data_in = encode_data_in(fields, &lun, 2, 1024, 512, true, true);
    assert_eq!(data_in[0], PduOpcode::ScsiDataIn as u8);
    assert_eq!(data_in[1] & FLAG_FINAL, FLAG_FINAL);
    assert_eq!(data_in[1] & 0x01, 0x01);
    assert_eq!(bhs_lun(&data_in), lun);
    assert_eq!(read_u32_be(&data_in[20..24]), RESERVED_TTT);
    assert_eq!(read_u32_be(&data_in[36..40]), 2);
    assert_eq!(read_u32_be(&data_in[40..44]), 1024);

    let burst = R2tBurst {
        r2t_sn: 2,
        buffer_offset: 8192,
        desired_length: 4096,
    };
    let r2t = encode_r2t(7, &lun, 1, 3, 4, 4, burst);
    assert_eq!(r2t[0], PduOpcode::ReadyToTransfer as u8);
    assert_eq!(r2t[1], FLAG_FINAL);
    assert_eq!(read_u32_be(&r2t[20..24]), 1);
    assert_eq!(read_u32_be(&r2t[36..40]), 2);
    assert_eq!(read_u32_be(&r2t[40..44]), 8192);
    assert_eq!(read_u32_be(&r2t[44..48]), 4096);
    assert_eq!(bhs_data_segment_length(&r2t), 0);
}

#[test]
fn reject_carries_reason_and_the_reserved_tag() {
    let bhs = encode_reject(REJECT_REASON_DATA_DIGEST, 7, 8, 9, BHS_LENGTH);
    assert_eq!(bhs[0], 0x3F);
    assert_eq!(bhs[1], 0x80);
    assert_eq!(bhs[2], 0x02);
    assert_eq!(bhs_data_segment_length(&bhs), BHS_LENGTH);
    assert_eq!(&bhs[16..20], &[0xFF; 4]);
    assert_eq!(&bhs[24..28], &7_u32.to_be_bytes());
    assert_eq!(&bhs[28..32], &8_u32.to_be_bytes());
    assert_eq!(&bhs[32..36], &9_u32.to_be_bytes());
}

#[test]
fn task_management_response_carries_the_tag_and_the_sequence_numbers() {
    let bhs = encode_task_management_response(0x11, TMF_NOT_SUPPORTED, 7, 8, 9);
    assert_eq!(bhs[0], 0x22);
    assert_eq!(bhs[1], 0x80);
    assert_eq!(bhs[2], 5);
    assert_eq!(bhs_itt(&bhs), 0x11);
    assert_eq!(bhs[24..28], 7u32.to_be_bytes());
    assert_eq!(bhs[28..32], 8u32.to_be_bytes());
    assert_eq!(bhs[32..36], 9u32.to_be_bytes());
}

#[test]
fn task_management_request_fields_are_read_from_the_bhs() {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[1] = 0x80 | TMF_ABORT_TASK;
    bhs[20..24].copy_from_slice(&0x22u32.to_be_bytes());
    assert_eq!(tmf_function(&bhs), TMF_ABORT_TASK);
    assert_eq!(tmf_referenced_task_tag(&bhs), 0x22);
}

#[test]
fn ref_cmd_sn_is_read_from_bytes_32_to_35() {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[32..36].copy_from_slice(&0x0a0b_0c0du32.to_be_bytes());
    assert_eq!(tmf_ref_cmd_sn(&bhs), 0x0a0b_0c0d);
}

#[test]
fn exp_stat_sn_is_read_from_bytes_28_to_31() {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[28..32].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    assert_eq!(bhs_exp_stat_sn(&bhs), 0x0102_0304);
}

#[test]
fn validate_ffp_text_request_accepts_one_of_f_and_c() {
    for flags in [FLAG_FINAL, FLAG_CONTINUE, 0] {
        let mut text = empty_bhs(PduOpcode::TextRequest as u8);
        text[1] = flags;
        assert_eq!(
            validate_ffp_initiator_bhs(&text).expect("text request"),
            PduOpcode::TextRequest
        );
    }
    let mut both = empty_bhs(PduOpcode::TextRequest as u8);
    both[1] = FLAG_FINAL | FLAG_CONTINUE;
    assert!(matches!(
        validate_ffp_initiator_bhs(&both).expect_err("F and C"),
        Error::InvalidPdu("text request with both F and C bits")
    ));
}

/// Every opcode a Session does not serve gets Command not supported when
/// another target may serve it, and Protocol Error when no target may take it
/// there (ADR-0151).
#[test]
fn an_unserved_opcode_is_rejected_by_its_class() {
    let cases = [
        (
            0x10,
            SessionKind::Normal,
            "opcode 0x10 (SNACK Request) not supported",
            0x05,
        ),
        (
            0x07,
            SessionKind::Normal,
            "opcode 0x07 (reserved) not supported",
            0x05,
        ),
        (
            0x1c,
            SessionKind::Normal,
            "opcode 0x1c (vendor-specific) not supported",
            0x05,
        ),
        (
            0x1f,
            SessionKind::Normal,
            "opcode 0x1f (reserved) not supported",
            0x05,
        ),
        (
            0x21,
            SessionKind::Normal,
            "opcode 0x21 (SCSI Response) is a target opcode",
            0x04,
        ),
        (
            0x3f,
            SessionKind::Normal,
            "opcode 0x3f (Reject) is a target opcode",
            0x04,
        ),
        (
            0x03,
            SessionKind::Normal,
            "opcode 0x03 (Login Request) in Full Feature Phase",
            0x04,
        ),
        (
            0x10,
            SessionKind::Discovery,
            "opcode 0x10 (SNACK Request) not supported",
            0x05,
        ),
        (
            0x01,
            SessionKind::Discovery,
            "opcode 0x01 (SCSI Command) not taken by a Discovery Session",
            0x04,
        ),
        (
            0x05,
            SessionKind::Discovery,
            "opcode 0x05 (SCSI Data-Out) not taken by a Discovery Session",
            0x04,
        ),
        (
            0x03,
            SessionKind::Discovery,
            "opcode 0x03 (Login Request) in Full Feature Phase",
            0x04,
        ),
        (
            0x23,
            SessionKind::Discovery,
            "opcode 0x23 (Login Response) is a target opcode",
            0x04,
        ),
    ];
    for (opcode, kind, cause, reason) in cases {
        let unserved = UnservedOpcode::of(opcode, kind).expect(cause);
        assert_eq!(unserved.to_string(), cause);
        assert_eq!(unserved.reject_reason(), reason, "{cause}");
        assert_eq!(unserved.opcode(), opcode, "{cause}");
    }
}

/// The opcodes each Session kind serves are not classed as unserved, and the
/// Immediate bit does not change the class.
#[test]
fn a_served_opcode_is_not_unserved() {
    for opcode in [0x00, 0x01, 0x02, 0x04, 0x05, 0x06] {
        assert_eq!(
            UnservedOpcode::of(opcode, SessionKind::Normal),
            None,
            "{opcode:#x}"
        );
    }
    for opcode in [0x04, 0x06] {
        assert_eq!(
            UnservedOpcode::of(opcode, SessionKind::Discovery),
            None,
            "{opcode:#x}"
        );
    }
    assert_eq!(
        UnservedOpcode::of(FLAG_IMMEDIATE | 0x10, SessionKind::Normal),
        Some(UnservedOpcode::NotSupported(0x10))
    );
}
