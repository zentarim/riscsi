use super::*;

fn enabled() -> NopPing {
    NopPing::new(NopConfig::from_secs(5, 30).expect("settings"))
}

fn quiet() -> NopPing {
    NopPing::new(NopConfig::from_secs(0, 3).expect("settings"))
}

/// The tick a test starts on.
const START: u64 = 100;

#[test]
fn zero_interval_stays_off_and_still_classifies_an_initiator_ping() {
    let mut ping = NopPing::new(NopConfig::default());
    assert!(ping.is_off());
    ping.observe(START + 1);
    assert_eq!(ping.deadline(), NopDeadline::None);
    assert_eq!(ping.on_deadline(START + 60), NopTick::Wait);
    assert_eq!(
        ping.classify(7, RESERVED_TTT),
        NopOutClass::InitiatorPing { itt: 7 }
    );
    assert_eq!(NopConfig::default().interval_secs(), 0);
    assert_eq!(
        NopConfig::default().response_timeout_secs(),
        DEFAULT_NOP_RESPONSE_TIMEOUT_SECS
    );
}

#[test]
fn response_timeout_rejects_zero() {
    let error = NopConfig::from_secs(5, 0).expect_err("zero timeout");
    assert!(error.contains("at least 1"));
}

#[test]
/// What the clock sees on a tick came after the tick before, so the wait
/// counts from there and lasts at least its seconds and less than one more.
fn the_first_look_starts_the_quiet_wait() {
    let mut ping = enabled();
    assert!(!ping.is_off());
    ping.observe(START + 1);
    assert_eq!(ping.deadline(), NopDeadline::By(START + 6));
}

#[test]
fn a_quiet_connection_sends_one_ping() {
    let mut ping = enabled();
    ping.observe(START + 1);
    assert!(!ping.is_due(START + 5));
    assert!(ping.is_due(START + 6));
    assert_eq!(ping.on_deadline(START + 5), NopTick::Wait);
    assert_eq!(ping.on_deadline(START + 6), NopTick::SendPing);
    assert!(ping.ping_outstanding());
    assert_eq!(ping.deadline(), NopDeadline::By(START + 37));
    assert_eq!(ping.on_deadline(START + 36), NopTick::Wait);
    assert_eq!(ping.on_deadline(START + 37), NopTick::Unanswered);
}

#[test]
fn staying_quiet_keeps_the_tick_it_went_quiet_on() {
    let mut ping = enabled();
    ping.observe(START + 1);
    ping.observe(START + 3);
    assert_eq!(ping.deadline(), NopDeadline::By(START + 6));
}

#[test]
fn a_completion_restarts_the_quiet_wait() {
    let mut ping = enabled();
    ping.observe(START + 1);
    ping.note_moved();
    ping.observe(START + 3);
    assert_eq!(ping.deadline(), NopDeadline::By(START + 8));
    assert_eq!(ping.on_deadline(START + 6), NopTick::Wait);
    assert_eq!(ping.on_deadline(START + 8), NopTick::SendPing);
}

#[test]
fn a_completion_after_the_tick_holds_the_ping_back() {
    let mut ping = enabled();
    ping.observe(START + 1);
    assert!(ping.is_due(START + 6));
    ping.note_moved();
    assert_eq!(ping.on_deadline(START + 6), NopTick::Wait);
    assert!(!ping.ping_outstanding());
    assert_eq!(ping.deadline(), NopDeadline::By(START + 12));
}

#[test]
fn a_completion_restarts_the_full_response_timeout() {
    let mut ping = enabled();
    ping.observe(START + 1);
    assert_eq!(ping.on_deadline(START + 6), NopTick::SendPing);
    ping.note_moved();
    ping.observe(START + 20);
    assert_eq!(ping.deadline(), NopDeadline::By(START + 50));
    assert!(ping.ping_outstanding());
}

#[test]
fn the_send_of_the_ping_does_not_put_off_its_answer() {
    let mut ping = enabled();
    ping.observe(START + 1);
    assert_eq!(ping.on_deadline(START + 6), NopTick::SendPing);
    ping.note_moved();
    ping.observe(START + 7);
    assert_eq!(ping.deadline(), NopDeadline::By(START + 37));
}

#[test]
fn matching_nop_out_restarts_the_quiet_wait() {
    let mut ping = enabled();
    ping.observe(START + 1);
    assert_eq!(ping.on_deadline(START + 6), NopTick::SendPing);
    assert_eq!(
        ping.classify(RESERVED_TTT, NOPIN_PING_TTT),
        NopOutClass::PingAnswer
    );
    ping.on_ping_answered(START + 7);
    assert!(!ping.ping_outstanding());
    assert_eq!(ping.deadline(), NopDeadline::By(START + 13));
}

#[test]
fn unmatched_ttt_is_rejected_and_activity_is_not_a_ping() {
    let mut ping = enabled();
    ping.observe(START + 1);
    assert_eq!(ping.on_deadline(START + 6), NopTick::SendPing);
    assert_eq!(ping.classify(RESERVED_TTT, 99), NopOutClass::Reject);
    assert_eq!(ping.classify(4, 1), NopOutClass::Reject);
    assert_eq!(
        ping.classify(RESERVED_TTT, RESERVED_TTT),
        NopOutClass::Activity
    );
    assert!(ping.ping_outstanding());
}

#[test]
fn a_wait_runs_with_pings_off() {
    let mut ping = quiet();
    ping.observe(START + 1);
    assert_eq!(ping.deadline(), NopDeadline::None);
    ping.begin_wait(START);
    assert!(!ping.is_off());
    assert_eq!(ping.deadline(), NopDeadline::By(START + 4));
    assert_eq!(ping.on_deadline(START + 3), NopTick::Wait);
    assert_eq!(ping.on_deadline(START + 4), NopTick::WaitOver);
}

#[test]
fn nothing_the_initiator_does_restarts_a_wait() {
    let mut ping = enabled();
    ping.observe(START + 1);
    ping.begin_wait(START);
    ping.note_moved();
    ping.observe(START + 1);
    ping.begin_wait(START + 3);
    assert_eq!(ping.deadline(), NopDeadline::By(START + 31));
}

#[test]
fn a_wait_replaces_the_quiet_deadline_and_ending_it_brings_that_back() {
    let mut ping = enabled();
    ping.observe(START + 1);
    ping.begin_wait(START + 1);
    assert_eq!(ping.deadline(), NopDeadline::By(START + 32));
    assert_eq!(ping.on_deadline(START + 6), NopTick::Wait);
    ping.end_wait(START + 10);
    assert_eq!(ping.deadline(), NopDeadline::By(START + 16));
    assert_eq!(ping.on_deadline(START + 16), NopTick::SendPing);
}

#[test]
fn ending_no_wait_changes_nothing() {
    let mut ping = enabled();
    ping.observe(START + 1);
    ping.end_wait(START + 2);
    assert_eq!(ping.deadline(), NopDeadline::By(START + 6));
}

#[test]
fn the_answer_to_a_solicit_needs_no_matching_state() {
    let ping = quiet();
    assert_eq!(
        ping.classify(RESERVED_TTT, NOPIN_SOLICIT_TTT),
        NopOutClass::Activity
    );
}

#[test]
fn a_wait_lasts_at_least_its_seconds() {
    assert_eq!(over(START, Duration::from_secs(5)), START + 6);
    assert_eq!(over(u64::MAX - 1, Duration::from_secs(5)), u64::MAX);
}
