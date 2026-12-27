use super::*;

const LUN: [u8; 8] = [0, 1, 0, 0, 0, 0, 0, 0];
const ITT: u32 = 0x77;

#[test]
fn an_acknowledgement_in_the_window_moves_exp_stat_sn() {
    assert_eq!(next_exp_stat_sn(5, 5, 9), 5);
    assert_eq!(next_exp_stat_sn(5, 7, 9), 7);
    assert_eq!(next_exp_stat_sn(5, 9, 9), 9);
}

#[test]
fn a_stale_exp_stat_sn_is_ignored() {
    assert_eq!(next_exp_stat_sn(5, 4, 9), 5);
    assert_eq!(next_exp_stat_sn(5, 0, 9), 5);
}

#[test]
fn only_one_past_stat_sn_is_tolerated_and_it_counts_as_stat_sn() {
    assert_eq!(next_exp_stat_sn(5, 10, 9), 9);
    assert_eq!(next_exp_stat_sn(5, 11, 9), 5);
    assert_eq!(next_exp_stat_sn(5, 0x8000_0000, 9), 5);
}

#[test]
fn the_window_works_across_a_wrap() {
    assert_eq!(next_exp_stat_sn(u32::MAX - 1, u32::MAX, 1), u32::MAX);
    assert_eq!(next_exp_stat_sn(u32::MAX - 1, 0, 1), 0);
    assert_eq!(next_exp_stat_sn(u32::MAX - 1, 1, 1), 1);
    assert_eq!(next_exp_stat_sn(u32::MAX - 1, 2, 1), 1, "one past, clamped");
    assert_eq!(next_exp_stat_sn(u32::MAX - 1, 3, 1), u32::MAX - 1);
    assert_eq!(
        next_exp_stat_sn(u32::MAX - 1, u32::MAX - 2, 1),
        u32::MAX - 1
    );
    assert_eq!(
        next_exp_stat_sn(u32::MAX, 0, u32::MAX),
        u32::MAX,
        "one past"
    );
}

#[test]
fn acknowledged_orders_across_a_wrap() {
    assert!(acknowledged(5, 5, 9));
    assert!(acknowledged(6, 5, 9));
    assert!(!acknowledged(4, 5, 9));
    assert!(acknowledged(1, u32::MAX, 1));
    assert!(acknowledged(0, 0, 1));
    assert!(!acknowledged(u32::MAX, 0, 1));
}

#[test]
fn a_fence_with_no_tasks_waits_for_the_responses_sent_so_far() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), Vec::new());
    assert_eq!(fence.next_step(4, 5, false), FenceStep::Solicit);
    fence.note_solicited();
    assert_eq!(fence.next_step(4, 5, false), FenceStep::AwaitAck);
    assert_eq!(
        fence.next_step(5, 5, false),
        FenceStep::Respond { itt: ITT }
    );
}

#[test]
fn a_fence_with_everything_acknowledged_responds_at_once() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), Vec::new());
    assert_eq!(
        fence.next_step(5, 5, false),
        FenceStep::Respond { itt: ITT }
    );
}

#[test]
fn draining_lasts_until_the_last_affected_task_ends() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), vec![3, 4]);
    assert!(fence.affects(3));
    assert_eq!(fence.next_step(5, 5, false), FenceStep::Drain);
    assert!(!fence.task_ended(3));
    assert!(!fence.affects(3));
    assert_eq!(fence.next_step(5, 5, false), FenceStep::Drain);
    assert!(fence.task_ended(4));
    assert_eq!(
        fence.next_step(5, 5, false),
        FenceStep::Respond { itt: ITT }
    );
}

#[test]
fn draining_lasts_until_the_commands_below_the_function_have_come() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), vec![3]);
    fence.await_commands();
    assert!(!fence.drained());
    assert!(!fence.task_ended(3), "commands are still to come");
    assert!(!fence.drained());
    assert_eq!(fence.next_step(5, 5, false), FenceStep::Drain);
    assert!(fence.commands_received());
    assert!(fence.drained());
    assert_eq!(
        fence.next_step(5, 5, false),
        FenceStep::Respond { itt: ITT }
    );
}

#[test]
fn the_commands_can_come_before_the_last_affected_task_ends() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), vec![3]);
    fence.await_commands();
    assert!(!fence.commands_received(), "a task has not ended");
    assert_eq!(fence.next_step(5, 5, false), FenceStep::Drain);
    assert!(fence.task_ended(3));
    assert_eq!(
        fence.next_step(5, 5, false),
        FenceStep::Respond { itt: ITT }
    );
}

#[test]
fn what_is_sent_after_the_function_completes_is_not_waited_for() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), Vec::new());
    assert_eq!(fence.next_step(5, 6, false), FenceStep::Solicit);
    assert_eq!(
        fence.next_step(6, 9, false),
        FenceStep::Respond { itt: ITT }
    );
}

#[test]
fn the_fence_clears_only_on_the_acknowledgement_of_its_response() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), Vec::new());
    assert_eq!(
        fence.next_step(5, 5, false),
        FenceStep::Respond { itt: ITT }
    );
    fence.response_sent(5);
    assert_eq!(fence.next_step(5, 6, false), FenceStep::Idle);
    assert_eq!(fence.next_step(6, 6, false), FenceStep::Clear);
}

#[test]
fn a_held_status_asks_for_the_acknowledgement_once() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), Vec::new());
    fence.next_step(5, 5, false);
    fence.response_sent(5);
    assert_eq!(fence.next_step(5, 6, true), FenceStep::Solicit);
    fence.note_solicited();
    assert_eq!(fence.next_step(5, 6, true), FenceStep::AwaitAck);
    assert_eq!(fence.next_step(5, 6, false), FenceStep::Idle);
    assert_eq!(fence.next_step(5, 6, true), FenceStep::Solicit, "a new one");
}

#[test]
fn the_response_needs_a_solicit_of_its_own() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), Vec::new());
    assert_eq!(fence.next_step(4, 5, true), FenceStep::Solicit);
    fence.note_solicited();
    assert_eq!(fence.next_step(5, 5, true), FenceStep::Respond { itt: ITT });
    fence.response_sent(5);
    assert_eq!(fence.next_step(5, 6, true), FenceStep::Solicit);
}

#[test]
fn the_tag_is_awaited_until_the_response_goes() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), vec![1]);
    assert!(fence.awaits_response(ITT));
    assert!(!fence.awaits_response(ITT + 1));
    fence.task_ended(1);
    fence.next_step(4, 5, false);
    assert!(fence.awaits_response(ITT));
    fence.response_sent(5);
    assert!(!fence.awaits_response(ITT));
}

#[test]
fn only_its_lu_is_covered() {
    let fence = ResponseFence::new(ITT, LuSet::Lun(LUN), Vec::new());
    assert!(fence.covers(&LUN));
    assert!(!fence.covers(&[0, 2, 0, 0, 0, 0, 0, 0]));
}

#[test]
fn a_target_wide_fence_covers_every_lu() {
    let mut fence = ResponseFence::new(ITT, LuSet::Target, vec![3]);
    assert!(fence.covers(&LUN));
    assert!(fence.covers(&[0; 8]));
    assert_eq!(fence.lus(), LuSet::Target);
    assert!(fence.task_ended(3));
    assert_eq!(
        fence.next_step(5, 5, false),
        FenceStep::Respond { itt: ITT }
    );
}

#[test]
fn a_fence_behind_a_status_starts_fenced_on_its_lu() {
    let mut fence = ResponseFence::behind_status(LUN, 7);
    assert!(fence.covers(&LUN));
    assert!(!fence.covers(&[0; 8]));
    assert!(!fence.awaits_response(ITT));
    assert_eq!(fence.next_step(7, 8, false), FenceStep::Idle);
    assert_eq!(fence.next_step(7, 8, true), FenceStep::Solicit);
    fence.note_solicited();
    assert_eq!(fence.next_step(7, 8, true), FenceStep::AwaitAck);
    assert_eq!(fence.next_step(8, 8, true), FenceStep::Clear);
}

#[test]
fn a_fence_behind_a_status_works_across_a_wrap() {
    let mut fence = ResponseFence::behind_status(LUN, u32::MAX);
    assert_eq!(fence.next_step(u32::MAX, 0, true), FenceStep::Solicit);
    assert_eq!(fence.next_step(0, 0, true), FenceStep::Clear);
}

/// ADR-0118: the status of PREEMPT AND ABORT completes once its tasks have
/// ended, so a status on its LU before then precedes it and passes, and
/// only the acknowledgement of the status holds the LU.
#[test]
fn a_status_fence_holds_its_lu_only_once_the_status_has_gone() {
    let mut fence = ResponseFence::for_status(ITT, LUN, vec![3]);
    assert!(fence.holds_status());
    assert!(!ResponseFence::new(ITT, LuSet::Lun(LUN), Vec::new()).holds_status());
    assert_eq!(fence.lus(), LuSet::Lun(LUN));
    assert!(!fence.covers(&LUN), "draining");
    assert!(fence.awaits_response(ITT));
    assert_eq!(fence.next_step(4, 5, false), FenceStep::Drain);
    assert!(fence.task_ended(3));
    assert_eq!(fence.next_step(4, 5, false), FenceStep::Solicit);
    assert!(!fence.covers(&LUN), "acknowledging");
    assert_eq!(
        fence.next_step(5, 5, false),
        FenceStep::Respond { itt: ITT }
    );
    fence.response_sent(5);
    assert!(fence.covers(&LUN), "fenced");
    assert!(!fence.covers(&[0; 8]));
    assert!(!fence.awaits_response(ITT));
    assert_eq!(fence.next_step(6, 6, false), FenceStep::Clear);
}

#[test]
fn a_fence_says_what_it_waits_for_at_each_stage() {
    let mut fence = ResponseFence::new(ITT, LuSet::Lun(LUN), vec![3]);
    fence.await_commands();
    assert_eq!(fence.waits_for(), Some(FenceWait::Commands));
    assert!(!fence.commands_received());
    assert_eq!(fence.waits_for(), Some(FenceWait::Tasks));
    assert_eq!(fence.affected(), &[3]);
    assert!(fence.task_ended(3));
    assert_eq!(fence.waits_for(), None);
    assert_eq!(fence.next_step(4, 5, false), FenceStep::Solicit);
    assert_eq!(
        fence.waits_for(),
        Some(FenceWait::Acknowledgement { until: 5 })
    );
    assert_eq!(
        fence.next_step(5, 5, false),
        FenceStep::Respond { itt: ITT }
    );
    fence.response_sent(5);
    assert_eq!(
        fence.waits_for(),
        Some(FenceWait::Acknowledgement { until: 6 })
    );
}
