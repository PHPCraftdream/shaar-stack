// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! The walk tracker and the publication table of the overlap diagnostic, driven with an injected
//! key and private counters so no case depends on the process-wide state.

use super::*;

const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const TARGET: [u8; 20] = [0xac; 20];

fn mode() -> &'static State {
    Box::leak(Box::new(State::On(key(KEY))))
}

fn counters() -> &'static ProcessCounters {
    Box::leak(Box::new(ProcessCounters::default()))
}

fn tracker() -> (WalkTracker, &'static ProcessCounters) {
    let counters = counters();
    (WalkTracker::new(mode(), counters), counters)
}

fn endpoint(last: u8, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), port)
}

fn tag_of(to: SocketAddrV4) -> u64 {
    peer_tag(&key(KEY), &TARGET, to)
}

fn text(event: &Captured, name: &str) -> String {
    match field(event, name) {
        Value::Text(text) => text.clone(),
        other => panic!("{name} is not text: {other:?}"),
    }
}

fn number(event: &Captured, name: &str) -> u64 {
    match field(event, name) {
        Value::U64(number) => *number,
        other => panic!("{name} is not a number: {other:?}"),
    }
}

fn suppressed(counters: &ProcessCounters) -> u32 {
    counters.suppressed.load(Ordering::Relaxed)
}

#[test]
fn a_walk_prints_its_departures_replies_and_receipt() {
    let (mut walks, _) = tracker();
    let (first, second) = (endpoint(1, 6881), endpoint(2, 6882));
    let events = capture(|| {
        for tid in 1..=3 {
            walks.admit(tid, 7, TARGET);
        }
        walks.sent(1, first, 0);
        walks.sent(2, second, 1);
        walks.released(1, Some(0), Outcome::Answered);
        walks.released(2, Some(1), Outcome::Expired);
        walks.released(3, None, Outcome::Dropped);
        walks.finish(7, Status::Done, true, 5);
    });
    let messages: Vec<&str> = events.iter().map(|event| event.message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "Overlap get-sent",
            "Overlap get-sent",
            "Overlap get-reply",
            "Overlap get-reply",
            "Overlap walk-end",
        ]
    );
    assert_eq!(number(&events[0], "peer_tag"), tag_of(first));
    assert_eq!(number(&events[1], "peer_tag"), tag_of(second));
    assert_eq!(number(&events[0], "op"), 7);
    assert_eq!(number(&events[0], "sent"), 0);
    assert_eq!(number(&events[1], "sent"), 1);
    assert_eq!(number(&events[2], "peer_tag"), tag_of(first));
    assert_eq!(text(&events[2], "outcome"), "answered");
    assert_eq!(text(&events[3], "outcome"), "expired");
    assert_eq!(text(&events[3], "class"), "none");
    let end = &events[4];
    assert_eq!(text(end, "status"), "done");
    assert_eq!(field(end, "completed"), &Value::Bool(true));
    assert_eq!(number(end, "items"), 5);
    assert_eq!(number(end, "sends"), 2);
    assert_eq!(number(end, "replies"), 2);
    assert_eq!(number(end, "suppressed"), 0);
    assert_eq!(walks.open_walks(), 0);
    assert_eq!(walks.pending_gets(), 0);
    let walk = number(end, "walk");
    assert!(
        events[..4]
            .iter()
            .all(|event| number(event, "walk") == walk)
    );
}

#[test]
fn a_departure_without_a_release_is_reported_open() {
    let (mut walks, _) = tracker();
    let events = capture(|| {
        walks.admit(1, 3, TARGET);
        walks.sent(1, endpoint(1, 6881), 0);
        walks.finish(3, Status::Cancelled, false, 0);
    });
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(text(&events[1], "outcome"), "open");
    assert_eq!(text(&events[1], "class"), "none");
    assert_eq!(text(&events[2], "status"), "cancelled");
    assert_eq!(number(&events[2], "sends"), 1);
    assert_eq!(number(&events[2], "replies"), 0);
}

#[test]
fn requests_that_never_left_print_nothing() {
    let (mut walks, _) = tracker();
    let events = capture(|| {
        walks.admit(1, 3, TARGET);
        walks.released(1, None, Outcome::Dropped);
        walks.finish(3, Status::Done, true, 0);
        walks.finish(99, Status::Done, true, 0);
    });
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(walks.pending_gets(), 0);
    assert_eq!(walks.open_walks(), 0);
}

#[test]
fn a_departure_after_the_walk_ended_begins_a_new_walk() {
    let (mut walks, _) = tracker();
    let events = capture(|| {
        walks.admit(1, 3, TARGET);
        walks.sent(1, endpoint(1, 6881), 0);
        walks.finish(3, Status::Done, true, 1);
        walks.admit(2, 3, TARGET);
        walks.sent(2, endpoint(2, 6881), 1);
        walks.finish(3, Status::Done, true, 1);
    });
    let ends: Vec<&Captured> = events
        .iter()
        .filter(|event| event.message == "Overlap walk-end")
        .collect();
    assert_eq!(ends.len(), 2, "{events:?}");
    assert_ne!(number(ends[0], "walk"), number(ends[1], "walk"));
    assert_eq!(number(ends[0], "op"), number(ends[1], "op"));
}

#[test]
fn a_reply_after_the_walk_ended_prints_nothing() {
    let (mut walks, _) = tracker();
    let events = capture(|| {
        walks.admit(1, 3, TARGET);
        walks.sent(1, endpoint(1, 6881), 0);
        walks.finish(3, Status::Cancelled, false, 0);
        walks.released(1, Some(0), Outcome::Dropped);
    });
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(walks.pending_gets(), 0);
}

#[test]
fn finishing_all_walks_ends_each_with_the_given_status_and_clears_the_tables() {
    let (mut walks, _) = tracker();
    let events = capture(|| {
        for (tid, operation) in [(1, 3), (2, 4)] {
            walks.admit(tid, operation, TARGET);
            walks.sent(tid, endpoint(1, 6881), u64::from(tid));
        }
        walks.admit(3, 5, TARGET);
        walks.finish_all(Status::Failed);
    });
    let ends: Vec<&Captured> = events
        .iter()
        .filter(|event| event.message == "Overlap walk-end")
        .collect();
    assert_eq!(ends.len(), 2, "{events:?}");
    assert!(ends.iter().all(|end| text(end, "status") == "failed"));
    assert!(ends.iter().all(|end| number(end, "items") == 0));
    assert_eq!(walks.open_walks(), 0);
    assert_eq!(walks.pending_gets(), 0);
}

#[test]
fn a_repeated_transaction_id_is_counted_as_suppressed() {
    let (mut walks, counters) = tracker();
    walks.admit(1, 3, TARGET);
    walks.admit(1, 3, TARGET);
    assert_eq!(walks.pending_gets(), 1);
    assert_eq!(suppressed(counters), 1);
}

#[test]
fn pending_gets_are_bounded() {
    let (mut walks, counters) = tracker();
    for tid in 0..130 {
        walks.admit(tid, 3, TARGET);
    }
    assert_eq!(walks.pending_gets(), 128);
    assert_eq!(suppressed(counters), 2);
}

#[test]
fn active_walks_and_process_batches_are_bounded() {
    let (mut walks, counters) = tracker();
    let events = capture(|| {
        for operation in 0..17_u32 {
            walks.admit(operation, u64::from(operation), TARGET);
            walks.sent(operation, endpoint(1, 6881), u64::from(operation));
        }
        assert_eq!(walks.open_walks(), 16);
        walks.finish_all(Status::Done);
    });
    let ends = events
        .iter()
        .filter(|event| event.message == "Overlap walk-end")
        .count();
    assert_eq!(ends, 16, "{events:?}");
    assert_eq!(counters.walks.load(Ordering::Relaxed), 16);
    assert_eq!(suppressed(counters), 1);
}

#[test]
fn walk_batches_beyond_the_process_cap_are_suppressed() {
    let (mut walks, counters) = tracker();
    let events = capture(|| {
        for operation in 0..18_u32 {
            walks.admit(operation, u64::from(operation), TARGET);
            walks.sent(operation, endpoint(1, 6881), u64::from(operation));
            walks.finish(u64::from(operation), Status::Done, true, 0);
        }
    });
    let ends = events
        .iter()
        .filter(|event| event.message == "Overlap walk-end")
        .count();
    assert_eq!(ends, 16, "{events:?}");
    assert_eq!(counters.walks.load(Ordering::Relaxed), 16);
    assert!(suppressed(counters) >= 2);
}

#[test]
fn a_publication_counts_acks_and_prints_them_at_its_end() {
    let counters = counters();
    let mode = mode();
    let mut table = hooks::Table::new();
    let (first, second) = (endpoint(1, 6881), endpoint(2, 6882));
    hooks::begin_in(&mut table, TARGET, 4, 9, mode, counters);
    hooks::ack_in(&mut table, &TARGET, first, mode, 10);
    hooks::ack_in(&mut table, &TARGET, second, mode, 11);
    let log = table.remove(&TARGET).expect("open publication");
    let events = capture(|| log.finish_using(Status::Done, mode, counters));
    let messages: Vec<&str> = events.iter().map(|event| event.message.as_str()).collect();
    assert_eq!(
        messages,
        ["Overlap put-ack", "Overlap put-ack", "Overlap pub-end"]
    );
    assert_eq!(number(&events[0], "peer_tag"), tag_of(first));
    assert_eq!(number(&events[1], "peer_tag"), tag_of(second));
    assert_eq!(number(&events[0], "publication"), 9);
    assert_eq!(number(&events[2], "op"), 4);
    assert_eq!(number(&events[2], "acks"), 2);
    assert_eq!(text(&events[2], "status"), "done");
}

#[test]
fn an_ack_without_an_open_publication_is_ignored() {
    let counters = counters();
    let mode = mode();
    let mut table = hooks::Table::new();
    hooks::ack_in(&mut table, &TARGET, endpoint(1, 6881), mode, 10);
    assert!(table.is_empty());
    hooks::begin_in(&mut table, TARGET, 4, 9, mode, counters);
    hooks::ack_in(&mut table, &[0x11; 20], endpoint(1, 6881), mode, 10);
    let log = table.remove(&TARGET).expect("open publication");
    let events = capture(|| log.finish_using(Status::Done, mode, counters));
    assert_eq!(number(&events[0], "acks"), 0);
}

#[test]
fn publications_are_bounded_and_unique_per_target() {
    let counters = counters();
    let mode = mode();
    let mut table = hooks::Table::new();
    hooks::begin_in(&mut table, TARGET, 1, 1, mode, counters);
    hooks::begin_in(&mut table, TARGET, 2, 2, mode, counters);
    assert_eq!(table.len(), 1);
    assert_eq!(suppressed(counters), 1);
    for value in 0..20_u8 {
        hooks::begin_in(&mut table, [value; 20], 3, 3, mode, counters);
    }
    assert_eq!(table.len(), 16);
}

#[test]
fn a_disabled_switch_opens_nothing() {
    let counters = counters();
    let mut table = hooks::Table::new();
    hooks::begin_in(&mut table, TARGET, 1, 1, &State::Off, counters);
    hooks::begin_in(&mut table, TARGET, 1, 1, &State::Invalid, counters);
    assert!(table.is_empty());
    assert_eq!(suppressed(counters), 0);
    assert!(WalkTracker::enabled().is_none());
    overlap_put_begin(&TARGET, 1);
    overlap_put_ack(&TARGET, endpoint(1, 6881));
    overlap_put_end(&TARGET, Status::Done);
    assert!(hooks::table().is_empty());
}

#[test]
fn the_same_endpoint_has_the_same_peer_tag_in_a_publication_and_a_walk() {
    let counters = counters();
    let mode = mode();
    let to = endpoint(7, 6881);
    let mut table = hooks::Table::new();
    hooks::begin_in(&mut table, TARGET, 4, 9, mode, counters);
    hooks::ack_in(&mut table, &TARGET, to, mode, 10);
    let log = table.remove(&TARGET).expect("open publication");
    let published = capture(|| log.finish_using(Status::Done, mode, counters));
    let (mut walks, _) = tracker();
    let queried = capture(|| {
        walks.admit(1, 3, TARGET);
        walks.sent(1, to, 0);
        walks.finish(3, Status::Done, true, 0);
    });
    assert_eq!(
        number(&published[0], "peer_tag"),
        number(&queried[0], "peer_tag")
    );
    assert_eq!(
        number(&published[0], "target_tag"),
        number(&queried[0], "target_tag")
    );
}
