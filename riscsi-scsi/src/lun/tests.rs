use super::*;

#[test]
fn administrative_constant_is_zero() {
    assert_eq!(LunNumber::ADMINISTRATIVE.get(), 0);
    assert!(LunNumber::ADMINISTRATIVE.is_administrative());
    assert!(!LunNumber::new(1).is_administrative());
}

#[test]
fn iscsi_lun_field_is_peripheral_single_level() {
    assert_eq!(lun_from_iscsi(&[0, 0, 0, 0, 0, 0, 0, 0]), Some(0));
    assert_eq!(lun_from_iscsi(&[0, 4, 0, 0, 0, 0, 0, 0]), Some(4));
    assert_eq!(lun_from_iscsi(&[0, 1, 0, 0, 0, 0, 0, 1]), None);
}

#[test]
fn iscsi_lun_field_round_trips_every_addressable_number() {
    for number in 0..=MAX_LUN_NUMBER {
        let bytes = lun_to_iscsi(LunNumber::new(number)).unwrap();
        assert_eq!(lun_from_iscsi(&bytes), Some(number));
    }
}

#[test]
fn a_number_past_the_one_byte_format_is_not_addressable() {
    assert!(LunNumber::new(MAX_LUN_NUMBER).is_addressable());
    assert!(!LunNumber::new(MAX_LUN_NUMBER + 1).is_addressable());
    assert_eq!(lun_to_iscsi(LunNumber::new(MAX_LUN_NUMBER + 1)), None);
    assert_eq!(lun_to_iscsi(LunNumber::new(u64::MAX)), None);
}

#[test]
fn report_luns_data_lists_in_ascending_order() {
    let data = report_luns_data(&[LunNumber::new(0), LunNumber::new(7), LunNumber::new(2)]);
    assert_eq!(data.len(), 32);
    assert_eq!(data[..4], 24u32.to_be_bytes());
    assert_eq!(data[4..8], [0; 4]);
    assert_eq!(lun_from_iscsi(data[8..16].try_into().unwrap()), Some(0));
    assert_eq!(lun_from_iscsi(data[16..24].try_into().unwrap()), Some(2));
    assert_eq!(lun_from_iscsi(data[24..32].try_into().unwrap()), Some(7));
}

#[test]
fn report_luns_data_for_an_empty_list_is_the_header() {
    assert_eq!(report_luns_data(&[]), vec![0u8; 8]);
}
