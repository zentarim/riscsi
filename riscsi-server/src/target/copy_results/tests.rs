use super::*;

const LUN_1: LunNumber = LunNumber::new(1);
const LUN_2: LunNumber = LunNumber::new(2);

fn failed() -> FailedCopy {
    FailedCopy {
        status: 0x02,
        sense: Some(SenseData::medium_error()),
    }
}

#[test]
fn a_finished_copy_reports_its_status_once() {
    let mut results = CopyResults::default();
    results.keep((1, LUN_1, 7), 2, 4096, None);
    let data = results.take_status(1, LUN_1, 7).unwrap();
    assert_eq!(data[4], CopyManagerStatus::Completed as u8);
    assert_eq!(u16::from_be_bytes([data[5], data[6]]), 2);
    assert_eq!(u32::from_be_bytes(data[8..12].try_into().unwrap()), 4096);
    assert_eq!(results.take_status(1, LUN_1, 7), None);
    assert_eq!(
        results.failed_segment_details((1, LUN_1, 7), 1024),
        None,
        "nothing is left of a copy without a failed segment"
    );
}

#[test]
fn a_copy_without_a_failed_segment_has_empty_details() {
    let mut results = CopyResults::default();
    results.keep((1, LUN_1, 7), 1, 512, None);
    assert_eq!(
        results.failed_segment_details((1, LUN_1, 7), 1024),
        Some(vec![0; 4])
    );
    assert!(results.take_status(1, LUN_1, 7).is_some());
}

#[test]
fn failed_segment_details_stay_until_taken_whole() {
    let mut results = CopyResults::default();
    results.keep((1, LUN_1, 7), 1, 0, Some(failed()));
    let status = results.take_status(1, LUN_1, 7).unwrap();
    assert_eq!(status[4], CopyManagerStatus::CompletedWithErrors as u8);
    let whole = results.failed_segment_details((1, LUN_1, 7), 8).unwrap();
    assert_eq!(whole[56], 0x02);
    assert_eq!(
        whole[60..],
        SenseData::medium_error().bytes(),
        "the copy's own sense"
    );
    let len = u32::try_from(whole.len()).unwrap();
    assert_eq!(
        results.failed_segment_details((1, LUN_1, 7), len - 1),
        Some(whole.clone()),
        "part of it leaves it kept"
    );
    assert_eq!(
        results.failed_segment_details((1, LUN_1, 7), len),
        Some(whole)
    );
    assert_eq!(results.failed_segment_details((1, LUN_1, 7), len), None);
}

#[test]
fn an_allocation_length_of_zero_discards_the_details() {
    let mut results = CopyResults::default();
    results.keep((1, LUN_1, 7), 1, 0, Some(failed()));
    assert!(results.failed_segment_details((1, LUN_1, 7), 0).is_some());
    assert!(results.take_status(1, LUN_1, 7).is_some());
    assert_eq!(results.failed_segment_details((1, LUN_1, 7), 1024), None);
}

#[test]
fn results_belong_to_one_session_lun_and_list_identifier() {
    let mut results = CopyResults::default();
    results.keep((1, LUN_1, 7), 1, 0, None);
    assert_eq!(results.take_status(2, LUN_1, 7), None, "another Session");
    assert_eq!(results.take_status(1, LUN_2, 7), None, "another LUN");
    assert_eq!(results.take_status(1, LUN_1, 8), None, "another list");
    assert!(results.take_status(1, LUN_1, 7).is_some());
}

#[test]
fn a_new_copy_of_the_list_identifier_discards_the_old_results() {
    let mut results = CopyResults::default();
    results.keep((1, LUN_1, 7), 1, 0, Some(failed()));
    results.forget(1, LUN_1, 7);
    assert_eq!(results.take_status(1, LUN_1, 7), None);
    assert_eq!(results.failed_segment_details((1, LUN_1, 7), 1024), None);
}

#[test]
fn the_newest_copies_of_an_itl_are_kept() {
    let mut results = CopyResults::default();
    results.keep((1, LUN_2, 0), 1, 0, None);
    for list_id in 0..=KEPT_PER_ITL as u8 {
        results.keep((1, LUN_1, list_id), 1, 0, None);
    }
    assert_eq!(results.take_status(1, LUN_1, 0), None, "the oldest went");
    for list_id in 1..=KEPT_PER_ITL as u8 {
        assert!(
            results.take_status(1, LUN_1, list_id).is_some(),
            "{list_id}"
        );
    }
    assert!(
        results.take_status(1, LUN_2, 0).is_some(),
        "another I_T_L keeps its own"
    );
}

#[test]
fn a_reset_or_a_gone_lun_forgets_its_results() {
    let mut results = CopyResults::default();
    results.keep((1, LUN_1, 7), 1, 0, None);
    results.keep((2, LUN_1, 7), 1, 0, None);
    results.keep((1, LUN_2, 7), 1, 0, None);
    results.forget_lun(LUN_1);
    assert_eq!(results.take_status(1, LUN_1, 7), None);
    assert_eq!(results.take_status(2, LUN_1, 7), None);
    assert!(results.take_status(1, LUN_2, 7).is_some());
}

#[test]
fn the_end_of_a_session_forgets_its_results() {
    let mut results = CopyResults::default();
    results.keep((1, LUN_1, 7), 1, 0, None);
    results.keep((2, LUN_1, 7), 1, 0, None);
    results.forget_session(1);
    assert_eq!(results.take_status(1, LUN_1, 7), None);
    assert!(results.take_status(2, LUN_1, 7).is_some());
}
