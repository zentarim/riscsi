use super::*;

#[test]
fn clusters_freed_with_no_hold_are_ready_at_once() {
    let mut grace = Grace::new();
    let hold = grace.hold();
    assert!(!grace.let_go(hold), "nothing waited for it");
    assert_eq!(grace.retire(vec![3, 5]), vec![3, 5]);
}

#[test]
fn freed_clusters_wait_for_every_older_hold() {
    let mut grace = Grace::new();
    let first = grace.hold();
    let second = grace.hold();
    assert!(grace.retire(vec![7]).is_empty());
    assert!(!grace.let_go(first));
    assert!(grace.let_go(second));
    assert_eq!(grace.take_ready(), vec![7]);
}

#[test]
fn a_later_hold_does_not_delay_freed_clusters() {
    let mut grace = Grace::new();
    let older = grace.hold();
    assert!(grace.retire(vec![7]).is_empty());
    let later = grace.hold();
    assert!(grace.let_go(older));
    assert_eq!(grace.take_ready(), vec![7]);
    assert!(!grace.let_go(later), "nothing waited for it");
}

#[test]
fn clusters_freed_while_others_wait_also_outlast_the_holds_between() {
    let mut grace = Grace::new();
    let older = grace.hold();
    assert!(grace.retire(vec![7]).is_empty());
    let between = grace.hold();
    assert!(grace.retire(vec![2]).is_empty());
    assert!(grace.let_go(older));
    assert_eq!(grace.take_ready(), vec![7], "cluster 2 may be in use");
    let later = grace.hold();
    assert!(grace.let_go(between));
    assert_eq!(grace.take_ready(), vec![2]);
    assert!(!grace.let_go(later));
    assert_eq!(grace.retire(vec![9]), vec![9]);
}

#[test]
fn queued_clusters_are_ready_with_the_closing_ones_when_no_hold_is_left() {
    let mut grace = Grace::new();
    let older = grace.hold();
    assert!(grace.retire(vec![7]).is_empty());
    assert!(grace.retire(vec![2]).is_empty());
    assert!(grace.let_go(older));
    assert_eq!(grace.take_ready(), vec![2, 7]);
}
