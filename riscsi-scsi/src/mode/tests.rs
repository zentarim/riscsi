use super::*;

const DISK: ModeDisk = ModeDisk {
    block_size: 512,
    blocks: 8,
    write_protected: false,
};

fn ask(form: ModeForm, page_code: u8) -> ModeSenseAsk {
    ModeSenseAsk {
        form,
        disable_block_descriptors: false,
        long_lba: false,
        page_control: PageControl::Current,
        page_code,
        subpage_code: 0,
        allocation_length: 255,
    }
}

#[test]
fn page_control_decodes_the_two_bit_field() {
    assert_eq!(PageControl::from_bits(0), PageControl::Current);
    assert_eq!(PageControl::from_bits(1), PageControl::Changeable);
    assert_eq!(PageControl::from_bits(2), PageControl::Default);
    assert_eq!(PageControl::from_bits(3), PageControl::Saved);
}

#[test]
fn six_byte_list_has_header_descriptor_and_caching_page() {
    let list = build_mode_sense(&ask(ModeForm::Six, PAGE_CACHING), Some(DISK)).unwrap();
    assert_eq!(list.len(), 4 + 8 + 20);
    assert_eq!(list[..4], [31, 0, DPOFUA, 8]);
    assert_eq!(list[4..8], 8u32.to_be_bytes());
    assert_eq!(list[8], 0);
    assert_eq!(list[9..12], [0x00, 0x02, 0x00]);
    assert_eq!(list[12..15], [PAGE_CACHING, 0x12, WCE]);
    assert!(list[15..].iter().all(|byte| *byte == 0));
}

#[test]
fn control_page_is_all_zero_after_its_length() {
    let list = build_mode_sense(&ask(ModeForm::Six, PAGE_CONTROL), None).unwrap();
    assert_eq!(list[..4], [15, 0, DPOFUA, 0]);
    assert_eq!(list[4..6], [PAGE_CONTROL, 0x0A]);
    assert_eq!(list.len(), 4 + 12);
    assert!(list[6..].iter().all(|byte| *byte == 0));
}

#[test]
fn all_pages_are_in_ascending_order() {
    for subpage_code in [0x00, SUBPAGE_ALL] {
        let mut request = ask(ModeForm::Six, PAGE_ALL);
        request.subpage_code = subpage_code;
        request.disable_block_descriptors = true;
        let list = build_mode_sense(&request, Some(DISK)).unwrap();
        assert_eq!(list.len(), 4 + 12 + 20 + 12);
        assert_eq!(list[4], PAGE_READ_WRITE_ERROR_RECOVERY);
        assert_eq!(list[16], PAGE_CACHING);
        assert_eq!(list[36], PAGE_CONTROL);
    }
}

#[test]
fn read_write_error_recovery_page_is_all_zero_after_its_length() {
    for form in [ModeForm::Six, ModeForm::Ten] {
        for page_control in [
            PageControl::Current,
            PageControl::Changeable,
            PageControl::Default,
        ] {
            let mut request = ask(form, PAGE_READ_WRITE_ERROR_RECOVERY);
            request.page_control = page_control;
            request.disable_block_descriptors = true;
            let list = build_mode_sense(&request, Some(DISK)).unwrap();
            let header = match form {
                ModeForm::Six => 4,
                ModeForm::Ten => 8,
            };
            assert_eq!(list.len(), header + 12);
            assert_eq!(
                list[header..header + 2],
                [PAGE_READ_WRITE_ERROR_RECOVERY, 0x0A]
            );
            assert!(list[header + 2..].iter().all(|byte| *byte == 0));
        }
    }
}

#[test]
fn page_zero_is_the_header_and_descriptor() {
    let list = build_mode_sense(&ask(ModeForm::Six, 0x00), Some(DISK)).unwrap();
    assert_eq!(list.len(), 12);
}

#[test]
fn an_unimplemented_page_or_subpage_is_an_invalid_field() {
    let invalid = Err(SenseData::invalid_field_in_cdb());
    assert_eq!(build_mode_sense(&ask(ModeForm::Six, 0x1C), None), invalid);
    let mut subpage = ask(ModeForm::Six, PAGE_CACHING);
    subpage.subpage_code = 0x01;
    assert_eq!(build_mode_sense(&subpage, None), invalid);
    let mut changeable_zero = ask(ModeForm::Six, 0x00);
    changeable_zero.page_control = PageControl::Changeable;
    assert_eq!(build_mode_sense(&changeable_zero, None), invalid);
}

#[test]
fn ten_byte_header_is_eight_bytes() {
    let list = build_mode_sense(&ask(ModeForm::Ten, PAGE_CONTROL), Some(DISK)).unwrap();
    assert_eq!(list.len(), 8 + 8 + 12);
    assert_eq!(list[..8], [0, 26, 0, DPOFUA, 0, 0, 0, 8]);
}

#[test]
fn long_lba_uses_the_sixteen_byte_descriptor() {
    let mut request = ask(ModeForm::Ten, PAGE_CONTROL);
    request.long_lba = true;
    let disk = ModeDisk {
        block_size: 4096,
        blocks: 1 << 40,
        write_protected: false,
    };
    let list = build_mode_sense(&request, Some(disk)).unwrap();
    assert_eq!(list[4], 1);
    assert_eq!(list[6..8], [0, 16]);
    assert_eq!(list[8..16], (1u64 << 40).to_be_bytes());
    assert_eq!(list[20..24], 4096u32.to_be_bytes());
}

#[test]
fn long_lba_is_clear_when_no_descriptor_is_returned() {
    let mut request = ask(ModeForm::Ten, PAGE_CONTROL);
    request.long_lba = true;
    request.disable_block_descriptors = true;
    let list = build_mode_sense(&request, Some(DISK)).unwrap();
    assert_eq!(list[4], 0);
    assert_eq!(list[6..8], [0, 0]);
}

#[test]
fn a_short_descriptor_saturates_the_block_count() {
    let disk = ModeDisk {
        block_size: 512,
        blocks: 1 << 40,
        write_protected: false,
    };
    let list = build_mode_sense(&ask(ModeForm::Six, PAGE_CONTROL), Some(disk)).unwrap();
    assert_eq!(list[4..8], u32::MAX.to_be_bytes());
}

#[test]
fn changeable_values_are_a_zero_mask_and_default_values_match_current() {
    let mut changeable = ask(ModeForm::Six, PAGE_CACHING);
    changeable.page_control = PageControl::Changeable;
    let list = build_mode_sense(&changeable, None).unwrap();
    assert_eq!(list[4..6], [PAGE_CACHING, 0x12]);
    assert!(list[6..].iter().all(|byte| *byte == 0));

    let mut default = ask(ModeForm::Six, PAGE_CACHING);
    default.page_control = PageControl::Default;
    assert_eq!(
        build_mode_sense(&default, None),
        build_mode_sense(&ask(ModeForm::Six, PAGE_CACHING), None)
    );
}

#[test]
fn saved_values_are_not_supported() {
    let mut saved = ask(ModeForm::Six, PAGE_CACHING);
    saved.page_control = PageControl::Saved;
    assert_eq!(
        build_mode_sense(&saved, None),
        Err(SenseData::saving_parameters_not_supported())
    );
}

fn current_list(form: ModeForm, page_code: u8) -> Vec<u8> {
    build_mode_sense(&ask(form, page_code), Some(DISK)).unwrap()
}

fn invalid_list() -> Result<(), SenseData> {
    Err(SenseData::invalid_field_in_parameter_list())
}

fn truncated_list() -> Result<(), SenseData> {
    Err(SenseData::parameter_list_length_error())
}

#[test]
fn mode_select_accepts_what_mode_sense_reported() {
    for form in [ModeForm::Six, ModeForm::Ten] {
        for page_code in [
            0x00,
            PAGE_READ_WRITE_ERROR_RECOVERY,
            PAGE_CACHING,
            PAGE_CONTROL,
            PAGE_ALL,
        ] {
            let list = current_list(form, page_code);
            assert_eq!(check_mode_select(&list, form, DISK), Ok(()));
        }
    }
}

#[test]
fn mode_select_accepts_a_long_descriptor() {
    let mut request = ask(ModeForm::Ten, PAGE_CONTROL);
    request.long_lba = true;
    let list = build_mode_sense(&request, Some(DISK)).unwrap();
    assert_eq!(check_mode_select(&list, ModeForm::Ten, DISK), Ok(()));
}

#[test]
fn mode_select_ignores_the_block_count_and_the_reserved_header_fields() {
    let mut list = current_list(ModeForm::Six, PAGE_CACHING);
    list[0] = 0;
    list[2] = 0x80;
    list[4..8].copy_from_slice(&1234u32.to_be_bytes());
    assert_eq!(check_mode_select(&list, ModeForm::Six, DISK), Ok(()));
}

#[test]
fn mode_select_masks_the_ps_bit() {
    let mut list = current_list(ModeForm::Six, PAGE_CACHING);
    list[12] |= 0x80;
    assert_eq!(check_mode_select(&list, ModeForm::Six, DISK), Ok(()));
}

#[test]
fn mode_select_refuses_a_changed_value() {
    let mut wce_off = current_list(ModeForm::Six, PAGE_CACHING);
    wce_off[14] = 0;
    assert_eq!(
        check_mode_select(&wce_off, ModeForm::Six, DISK),
        invalid_list()
    );

    let mut awre_on = current_list(ModeForm::Six, PAGE_READ_WRITE_ERROR_RECOVERY);
    awre_on[12 + 2] = 0x80;
    assert_eq!(
        check_mode_select(&awre_on, ModeForm::Six, DISK),
        invalid_list()
    );

    let mut swp_on = current_list(ModeForm::Six, PAGE_CONTROL);
    swp_on[12 + 4] = 0x08;
    assert_eq!(
        check_mode_select(&swp_on, ModeForm::Six, DISK),
        invalid_list()
    );
}

#[test]
fn mode_select_refuses_a_changed_block_length() {
    let mut list = current_list(ModeForm::Six, PAGE_CONTROL);
    list[10] = 0x10;
    assert_eq!(
        check_mode_select(&list, ModeForm::Six, DISK),
        invalid_list()
    );
}

#[test]
fn mode_select_refuses_a_page_it_does_not_have() {
    let list = [0, 0, 0, 0, 0x1C, 0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        check_mode_select(&list, ModeForm::Six, DISK),
        invalid_list()
    );
}

#[test]
fn mode_select_refuses_a_subpage() {
    let list = [0, 0, 0, 0, 0x48, 0x01, 0, 0];
    assert_eq!(
        check_mode_select(&list, ModeForm::Six, DISK),
        invalid_list()
    );
}

#[test]
fn mode_select_refuses_another_page_length() {
    let list = [0, 0, 0, 0, PAGE_CONTROL, 0x02, 0, 0];
    assert_eq!(
        check_mode_select(&list, ModeForm::Six, DISK),
        invalid_list()
    );
}

#[test]
fn mode_select_refuses_a_medium_type_or_descriptor_of_the_wrong_size() {
    let medium_type = [0, 1, 0, 0];
    assert_eq!(
        check_mode_select(&medium_type, ModeForm::Six, DISK),
        invalid_list()
    );
    let descriptor = [0, 0, 0, 4, 0, 0, 0, 0];
    assert_eq!(
        check_mode_select(&descriptor, ModeForm::Six, DISK),
        invalid_list()
    );
}

#[test]
fn mode_select_reports_a_list_cut_inside_any_part() {
    assert_eq!(
        check_mode_select(&[0, 0, 0], ModeForm::Six, DISK),
        truncated_list()
    );
    assert_eq!(
        check_mode_select(&[0; 7], ModeForm::Ten, DISK),
        truncated_list()
    );

    let list = current_list(ModeForm::Six, PAGE_CACHING);
    assert_eq!(
        check_mode_select(&list[..8], ModeForm::Six, DISK),
        truncated_list()
    );
    assert_eq!(
        check_mode_select(&list[..13], ModeForm::Six, DISK),
        truncated_list()
    );
    assert_eq!(
        check_mode_select(&list[..20], ModeForm::Six, DISK),
        truncated_list()
    );
}

#[test]
fn a_write_protected_medium_sets_wp_in_both_headers_with_or_without_a_descriptor() {
    let protected = ModeDisk {
        write_protected: true,
        ..DISK
    };
    for disable_block_descriptors in [false, true] {
        let mut six = ask(ModeForm::Six, PAGE_CONTROL);
        six.disable_block_descriptors = disable_block_descriptors;
        assert_eq!(
            build_mode_sense(&six, Some(protected)).unwrap()[2],
            WP | DPOFUA
        );
        assert_eq!(build_mode_sense(&six, Some(DISK)).unwrap()[2], DPOFUA);
        let mut ten = ask(ModeForm::Ten, PAGE_CONTROL);
        ten.disable_block_descriptors = disable_block_descriptors;
        assert_eq!(
            build_mode_sense(&ten, Some(protected)).unwrap()[3],
            WP | DPOFUA
        );
        assert_eq!(build_mode_sense(&ten, Some(DISK)).unwrap()[3], DPOFUA);
    }
    assert_eq!(
        build_mode_sense(&ask(ModeForm::Six, PAGE_CONTROL), None).unwrap()[2],
        DPOFUA,
        "an unbound LUN has no medium to protect"
    );
}
