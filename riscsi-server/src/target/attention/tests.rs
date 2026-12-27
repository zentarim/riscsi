use super::*;

const LUN_0: LunNumber = LunNumber::new(0);
const LUN_1: LunNumber = LunNumber::new(1);
const CHANGED: UnitAttention = UnitAttention::ReportedLunsDataHasChanged;

#[test]
fn a_new_session_has_nothing_pending() {
    assert_eq!(PendingAttentions::default().oldest(LUN_0), None);
}

#[test]
fn the_condition_reports_reported_luns_data_has_changed() {
    assert_eq!(CHANGED.sense(), SenseData::reported_luns_data_has_changed());
}

#[test]
fn the_condition_reports_commands_cleared_by_another_initiator() {
    assert_eq!(
        UnitAttention::CommandsClearedByAnotherInitiator.sense(),
        SenseData::commands_cleared_by_another_initiator()
    );
}

#[test]
fn only_the_report_of_cleared_commands_needs_a_fence() {
    let reported = |kind| Clearing::Reported { lun: LUN_0, kind };
    assert!(reported(UnitAttention::CommandsClearedByAnotherInitiator).needs_fence());
    assert!(!reported(CHANGED).needs_fence());
    assert!(!Clearing::Inventory.needs_fence());
    assert!(!Clearing::Deferred { lun: LUN_0 }.needs_fence());
}

#[test]
fn raising_a_kind_twice_keeps_one_in_its_place() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, CHANGED);
    pending.raise(LUN_0, UnitAttention::Other);
    pending.raise(LUN_0, CHANGED);
    assert_eq!(pending.0.len(), 2);
    assert_eq!(pending.oldest(LUN_0), Some(CHANGED));
}

#[test]
fn an_i_t_l_reports_its_own_conditions_oldest_first() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, UnitAttention::Other);
    pending.raise(LUN_0, CHANGED);
    pending.raise(LUN_1, CHANGED);
    assert_eq!(pending.oldest(LUN_0), Some(UnitAttention::Other));
    assert_eq!(pending.oldest(LUN_1), Some(CHANGED));
    pending.clear(Clearing::Reported {
        lun: LUN_0,
        kind: UnitAttention::Other,
    });
    assert_eq!(pending.oldest(LUN_0), Some(CHANGED));
}

#[test]
fn a_reported_condition_clears_on_one_i_t_l_only() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, CHANGED);
    pending.raise(LUN_1, CHANGED);
    pending.clear(Clearing::Reported {
        lun: LUN_0,
        kind: CHANGED,
    });
    assert_eq!(pending.oldest(LUN_0), None);
    assert_eq!(pending.oldest(LUN_1), Some(CHANGED));
}

#[test]
fn the_inventory_clearing_spans_i_t_ls_and_spares_other_kinds() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, CHANGED);
    pending.raise(LUN_0, UnitAttention::Other);
    pending.raise(LUN_1, CHANGED);
    pending.clear(Clearing::Inventory);
    assert_eq!(pending.oldest(LUN_0), Some(UnitAttention::Other));
    assert_eq!(pending.oldest(LUN_1), None);
}

#[test]
fn clearing_a_deferred_error_leaves_unit_attentions() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, CHANGED);
    pending.clear(Clearing::Deferred { lun: LUN_0 });
    assert_eq!(pending.oldest(LUN_0), Some(CHANGED));
}

#[test]
fn a_gone_i_t_l_loses_every_kind() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, CHANGED);
    pending.raise(LUN_1, CHANGED);
    pending.raise(LUN_1, UnitAttention::Other);
    pending.forget_lun(LUN_1);
    assert_eq!(pending.oldest(LUN_1), None);
    assert_eq!(pending.oldest(LUN_0), Some(CHANGED));
}

const RESET: UnitAttention = UnitAttention::LogicalUnitReset;

#[test]
fn the_condition_reports_bus_device_reset_function_occurred() {
    assert_eq!(
        RESET.sense(),
        SenseData::bus_device_reset_function_occurred()
    );
}

/// RFC 7143 4.2.2.3.4 a names the issuing and third-party Sessions, and
/// riscsi fences the report on every Session that hears of the reset.
#[test]
fn every_report_of_a_reset_needs_a_fence() {
    assert!(
        Clearing::Reported {
            lun: LUN_0,
            kind: RESET
        }
        .needs_fence()
    );
}

#[test]
fn an_i_t_l_holds_one_reset() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, CHANGED);
    pending.raise(LUN_0, RESET);
    pending.raise(LUN_0, RESET);
    pending.raise(LUN_1, RESET);
    assert_eq!(
        pending.0,
        [(LUN_0, CHANGED), (LUN_0, RESET), (LUN_1, RESET)]
    );
}

const POWER_ON: UnitAttention = UnitAttention::PowerOnOccurred;

#[test]
fn the_condition_reports_power_on_occurred() {
    assert_eq!(POWER_ON.sense(), SenseData::power_on_occurred());
    assert!(
        !Clearing::Reported {
            lun: LUN_0,
            kind: POWER_ON
        }
        .needs_fence()
    );
}

#[test]
fn a_new_session_starts_with_power_on_on_each_i_t_l() {
    let pending = PendingAttentions::powered_on(&[LUN_0, LUN_1]);
    assert_eq!(pending.0, [(LUN_0, POWER_ON), (LUN_1, POWER_ON)]);
    assert_eq!(PendingAttentions::powered_on(&[]).0, []);
}

/// SAM-3 6.2 asks for the most specific code, so a reset takes the place of
/// a pending power on and keeps it.
#[test]
fn a_reset_takes_the_place_of_a_pending_power_on() {
    let mut pending = PendingAttentions::powered_on(&[LUN_0, LUN_1]);
    pending.raise(LUN_0, CHANGED);
    pending.raise(LUN_0, RESET);
    pending.raise(LUN_0, RESET);
    assert_eq!(
        pending.0,
        [(LUN_0, RESET), (LUN_1, POWER_ON), (LUN_0, CHANGED)]
    );
}

#[test]
fn power_on_leaves_a_pending_reset_alone() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, RESET);
    pending.raise(LUN_0, POWER_ON);
    assert_eq!(pending.0, [(LUN_0, RESET)]);
}

/// A status that reported the power on before the reset took its place does
/// not clear the reset, which the initiator has yet to hear of.
#[test]
fn a_reported_power_on_leaves_the_reset_that_took_its_place() {
    let mut pending = PendingAttentions::powered_on(&[LUN_0]);
    pending.raise(LUN_0, RESET);
    pending.clear(Clearing::Reported {
        lun: LUN_0,
        kind: POWER_ON,
    });
    assert_eq!(pending.oldest(LUN_0), Some(RESET));
}

#[test]
fn the_medium_conditions_report_their_sense() {
    assert_eq!(
        UnitAttention::MediumRemoved.sense(),
        SenseData::medium_removed()
    );
    assert_eq!(
        UnitAttention::NotReadyToReadyChange.sense(),
        SenseData::not_ready_to_ready_change()
    );
}

#[test]
fn a_change_of_medium_drops_the_pending_one_the_other_way() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, UnitAttention::MediumRemoved);
    pending.raise(LUN_1, UnitAttention::MediumRemoved);
    pending.raise(LUN_0, CHANGED);
    pending.raise(LUN_0, UnitAttention::NotReadyToReadyChange);
    assert_eq!(
        pending.0,
        vec![
            (LUN_1, UnitAttention::MediumRemoved),
            (LUN_0, CHANGED),
            (LUN_0, UnitAttention::NotReadyToReadyChange),
        ]
    );
    pending.raise(LUN_0, UnitAttention::MediumRemoved);
    assert_eq!(pending.oldest(LUN_0), Some(CHANGED));
    pending.clear(Clearing::Reported {
        lun: LUN_0,
        kind: CHANGED,
    });
    assert_eq!(pending.oldest(LUN_0), Some(UnitAttention::MediumRemoved));
    assert_eq!(pending.0.len(), 2);
}

const INQUIRY: UnitAttention = UnitAttention::InquiryDataHasChanged;

#[test]
fn the_condition_reports_inquiry_data_has_changed() {
    assert_eq!(INQUIRY.sense(), SenseData::inquiry_data_has_changed());
}

/// `lun remove_medium` then `lun insert_medium` with no command between
/// (ADR-0135): the insert drops MEDIUM NOT PRESENT, and the pending change of
/// INQUIRY data keeps its place ahead of NOT READY TO READY CHANGE.
#[test]
fn a_pending_change_of_inquiry_data_keeps_its_place_through_an_insert() {
    let mut pending = PendingAttentions::powered_on(&[LUN_0]);
    pending.raise(LUN_0, UnitAttention::MediumRemoved);
    pending.raise(LUN_0, INQUIRY);
    pending.raise(LUN_0, UnitAttention::NotReadyToReadyChange);
    pending.raise(LUN_0, INQUIRY);
    assert_eq!(
        pending.0,
        vec![
            (LUN_0, POWER_ON),
            (LUN_0, INQUIRY),
            (LUN_0, UnitAttention::NotReadyToReadyChange),
        ]
    );
}

#[test]
fn the_condition_reports_reservations_released() {
    assert_eq!(
        UnitAttention::ReservationsReleased.sense(),
        SenseData::reservations_released()
    );
}

#[test]
fn the_condition_reports_reservations_preempted() {
    assert_eq!(
        UnitAttention::ReservationsPreempted.sense(),
        SenseData::reservations_preempted()
    );
}

const PREEMPTED: UnitAttention = UnitAttention::RegistrationsPreempted {
    aborted_tasks: false,
};
const PREEMPTED_LOST: UnitAttention = UnitAttention::RegistrationsPreempted {
    aborted_tasks: true,
};

#[test]
fn the_condition_reports_registrations_preempted() {
    let sense = SenseData::registrations_preempted();
    assert_eq!(PREEMPTED.sense(), sense);
    assert_eq!(PREEMPTED_LOST.sense(), sense);
}

/// RFC 7143 4.2.2.3.4 a: the first status after a PREEMPT AND ABORT that
/// took a task carries the fence.
#[test]
fn only_a_preemption_that_aborted_tasks_needs_a_fence() {
    let reported = |kind| Clearing::Reported { lun: LUN_0, kind };
    assert!(reported(PREEMPTED_LOST).needs_fence());
    assert!(!reported(PREEMPTED).needs_fence());
}

/// A PREEMPT AND ABORT raises the condition, then marks the lost task on
/// it, and the I_T_L keeps one condition that is first to report.
#[test]
fn an_i_t_l_holds_one_preemption_that_keeps_a_lost_task() {
    let mut pending = PendingAttentions::default();
    pending.raise(LUN_0, PREEMPTED);
    pending.raise(LUN_0, CHANGED);
    pending.raise(LUN_0, PREEMPTED_LOST);
    pending.raise(LUN_0, PREEMPTED);
    assert_eq!(pending.oldest(LUN_0), Some(PREEMPTED_LOST));
    pending.clear(Clearing::Reported {
        lun: LUN_0,
        kind: PREEMPTED,
    });
    assert_eq!(pending.oldest(LUN_0), Some(CHANGED));
}

/// SAM-3 5.3.2: only the reset kinds go before RESERVATION CONFLICT.
#[test]
fn only_power_on_and_a_logical_unit_reset_are_resets() {
    assert!(POWER_ON.is_reset());
    assert!(UnitAttention::LogicalUnitReset.is_reset());
    for kind in [
        UnitAttention::ReportedLunsDataHasChanged,
        UnitAttention::CommandsClearedByAnotherInitiator,
        UnitAttention::MediumRemoved,
        UnitAttention::NotReadyToReadyChange,
        UnitAttention::InquiryDataHasChanged,
        UnitAttention::ReservationsReleased,
        UnitAttention::ReservationsPreempted,
        PREEMPTED,
        PREEMPTED_LOST,
    ] {
        assert!(!kind.is_reset(), "{kind:?}");
    }
}
