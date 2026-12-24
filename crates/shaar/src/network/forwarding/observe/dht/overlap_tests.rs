use super::overlap::TARGET;
use super::*;
use std::sync::{Arc, Mutex};

const SINCE_MS: u64 = 42;

/// Renders overlap events with a fixed `t=` by calling the schema directly.
struct Direct(Arc<Mutex<Vec<String>>>);

impl Subscriber for Direct {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &Event<'_>) {
        if let Some(line) = overlap::line_of_event(event, SINCE_MS) {
            self.0.lock().unwrap().push(line);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

fn direct(emit: impl FnOnce()) -> Vec<String> {
    let lines = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Direct(Arc::clone(&lines)), emit);
    let guard = lines.lock().unwrap();
    guard.clone()
}

/// Runs `emit` under the real trace, so the dispatch in `DhtTrace::event` is covered.
fn through_trace(votes: &'static Votes, emit: impl FnOnce()) -> Vec<String> {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let trace = DhtTrace {
        start: Instant::now(),
        sink: move |line: String| sink.lock().unwrap().push(line),
        votes,
        walks: tokio::sync::watch::channel(()).0,
        outcomes: false,
    };
    tracing::subscriber::with_default(trace, emit);
    let guard = lines.lock().unwrap();
    guard.clone()
}

fn fresh_votes() -> &'static Votes {
    Box::leak(Box::new(Votes::new()))
}

#[test]
fn all_seven_events_print_the_exact_grammar() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 0xa1b_u64,
            peer_tag = 0xa1b_u64,
            "Overlap put-ack"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, round = 0_u64, sent = 4_u64,
            target_tag = 0_u64, peer_tag = 0xa1b_u64,
            "Overlap get-sent"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, sent = 4_u64, target_tag = u64::MAX,
            peer_tag = 0xa1b_u64, outcome = "answered", class = "no-value",
            "Overlap get-reply"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, begin_ms = 2_u64, op = 3_u64, walk = 4_u64, target_tag = 5_u64,
            status = "done", items = 6_u64, completed = true, sends = 7_u64, replies = 8_u64,
            suppressed = 9_u64,
            "Overlap walk-end"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            status = "failed", acks = 5_u64, suppressed = 6_u64,
            "Overlap pub-end"
        );
        tracing::debug!(
            target: TARGET,
            walks = 1_u64, pubs = 2_u64, suppressed = 3_u64,
            "Overlap end"
        );
        tracing::debug!(target: TARGET, reason = "invalid-key", "Overlap disabled");
    });
    assert_eq!(
        lines,
        [
            "shaar: dht overlap-put-ack t=42 at_ms=1 op=2 publication=3 \
                target_tag=0000000000000a1b peer_tag=0000000000000a1b",
            "shaar: dht overlap-get-sent t=42 at_ms=1 op=2 walk=3 round=0 sent=4 \
                target_tag=0000000000000000 peer_tag=0000000000000a1b",
            "shaar: dht overlap-get-reply t=42 at_ms=1 op=2 walk=3 sent=4 \
                target_tag=ffffffffffffffff peer_tag=0000000000000a1b \
                outcome=answered class=no-value",
            "shaar: dht overlap-walk-end t=42 at_ms=1 begin_ms=2 op=3 walk=4 \
                target_tag=0000000000000005 status=done items=6 completed=true \
                sends=7 replies=8 suppressed=9",
            "shaar: dht overlap-pub-end t=42 at_ms=1 op=2 publication=3 \
                target_tag=0000000000000004 status=failed acks=5 suppressed=6",
            "shaar: dht overlap-end t=42 walks=1 pubs=2 suppressed=3",
            "shaar: dht overlap-disabled t=42 reason=invalid-key",
        ]
    );
}

#[test]
fn a_legacy_get_sent_without_a_round_prints_without_the_field() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, sent = 4_u64, target_tag = 5_u64,
            peer_tag = 6_u64,
            "Overlap get-sent"
        );
    });
    assert_eq!(
        lines,
        [
            "shaar: dht overlap-get-sent t=42 at_ms=1 op=2 walk=3 sent=4 \
                target_tag=0000000000000005 peer_tag=0000000000000006"
        ]
    );
}

#[test]
fn a_wrong_typed_or_duplicated_round_prints_nothing() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, round = "0", sent = 4_u64,
            target_tag = 5_u64, peer_tag = 6_u64,
            "Overlap get-sent"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, round = 0_u64, round = 1_u64,
            sent = 4_u64, target_tag = 5_u64, peer_tag = 6_u64,
            "Overlap get-sent"
        );
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn every_token_of_the_closed_sets_is_accepted() {
    let lines = direct(|| {
        for outcome in ["answered", "expired", "dropped", "open"] {
            tracing::debug!(
                target: TARGET,
                at_ms = 1_u64, op = 2_u64, walk = 3_u64, sent = 4_u64, target_tag = 5_u64,
                peer_tag = 6_u64, outcome = outcome, class = "none",
                "Overlap get-reply"
            );
        }
        for class in [
            "no-value",
            "sequence-only",
            "read-only",
            "protocol-error",
            "mutable-accepted",
            "mutable-rejected",
            "other",
            "none",
        ] {
            tracing::debug!(
                target: TARGET,
                at_ms = 1_u64, op = 2_u64, walk = 3_u64, sent = 4_u64, target_tag = 5_u64,
                peer_tag = 6_u64, outcome = "open", class = class,
                "Overlap get-reply"
            );
        }
        for status in ["done", "failed", "cancelled"] {
            tracing::debug!(
                target: TARGET,
                at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
                status = status, acks = 5_u64, suppressed = 6_u64,
                "Overlap pub-end"
            );
        }
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, begin_ms = 2_u64, op = 3_u64, walk = 4_u64, target_tag = 5_u64,
            status = "cancelled", items = 6_u64, completed = false, sends = 7_u64,
            replies = 8_u64, suppressed = 9_u64,
            "Overlap walk-end"
        );
    });
    assert_eq!(lines.len(), 4 + 8 + 3 + 1, "{lines:?}");
    assert!(
        lines[0].ends_with(" outcome=answered class=none"),
        "{}",
        lines[0]
    );
    assert!(
        lines[5].ends_with(" outcome=open class=sequence-only"),
        "{}",
        lines[5]
    );
    assert!(
        lines[14].contains(" status=cancelled acks=5 "),
        "{}",
        lines[14]
    );
    assert!(lines[15].contains(" completed=false "), "{}", lines[15]);
}

#[test]
fn tags_keep_sixteen_lowercase_digits_and_join_across_events() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            at_ms = 0_u64, op = 0_u64, publication = 0_u64, target_tag = u64::MAX,
            peer_tag = 0x0a1b_u64,
            "Overlap put-ack"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 0_u64, op = 0_u64, walk = 0_u64, sent = 0_u64, target_tag = 0_u64,
            peer_tag = 0x0a1b_u64,
            "Overlap get-sent"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 0_u64, op = 0_u64, walk = 0_u64, sent = 0_u64, target_tag = 0xABCD_u64,
            peer_tag = u64::MAX, outcome = "open", class = "none",
            "Overlap get-reply"
        );
    });
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].ends_with(" target_tag=ffffffffffffffff peer_tag=0000000000000a1b"));
    assert!(lines[1].ends_with(" target_tag=0000000000000000 peer_tag=0000000000000a1b"));
    assert!(lines[2].contains(" target_tag=000000000000abcd peer_tag=ffffffffffffffff "));
}

#[test]
fn a_foreign_or_nested_target_prints_nothing() {
    let lines = direct(|| {
        tracing::debug!(
            target: "n0_mainline::core::iterative_query",
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            peer_tag = 5_u64,
            "Overlap put-ack"
        );
        tracing::debug!(
            target: "n0_mainline::resource::overlap::child",
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            peer_tag = 5_u64,
            "Overlap put-ack"
        );
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn a_missing_required_field_prints_nothing_for_every_message() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            op = 2_u64, publication = 3_u64, target_tag = 4_u64, peer_tag = 5_u64,
            "Overlap put-ack"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, sent = 4_u64, target_tag = 5_u64,
            "Overlap get-sent"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, sent = 4_u64, target_tag = 5_u64,
            peer_tag = 6_u64, outcome = "answered",
            "Overlap get-reply"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, begin_ms = 2_u64, op = 3_u64, walk = 4_u64, target_tag = 5_u64,
            status = "done", items = 6_u64, completed = true, sends = 7_u64, replies = 8_u64,
            "Overlap walk-end"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            status = "done", acks = 5_u64,
            "Overlap pub-end"
        );
        tracing::debug!(target: TARGET, walks = 1_u64, pubs = 2_u64, "Overlap end");
        tracing::debug!(target: TARGET, "Overlap disabled");
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn a_field_of_the_wrong_type_prints_nothing() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = "4",
            peer_tag = 5_u64,
            "Overlap put-ack"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = ?1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            peer_tag = 5_u64,
            "Overlap put-ack"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, sent = 4_u64, target_tag = 5_u64,
            peer_tag = 6_u64, outcome = 7_u64, class = "other",
            "Overlap get-reply"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, begin_ms = 2_u64, op = 3_u64, walk = 4_u64, target_tag = 5_u64,
            status = "done", items = 6_u64, completed = 1_u64, sends = 7_u64, replies = 8_u64,
            suppressed = 9_u64,
            "Overlap walk-end"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = "3", sent = 4_u64, target_tag = 5_u64,
            peer_tag = 6_u64,
            "Overlap get-sent"
        );
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn a_token_outside_its_closed_set_prints_nothing() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, sent = 4_u64, target_tag = 5_u64,
            peer_tag = 6_u64, outcome = "answered", class = "other-thing",
            "Overlap get-reply"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, sent = 4_u64, target_tag = 5_u64,
            peer_tag = 6_u64, outcome = "", class = "other",
            "Overlap get-reply"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, begin_ms = 2_u64, op = 3_u64, walk = 4_u64, target_tag = 5_u64,
            status = "DONE", items = 6_u64, completed = true, sends = 7_u64, replies = 8_u64,
            suppressed = 9_u64,
            "Overlap walk-end"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            status = "other-thing", acks = 5_u64, suppressed = 6_u64,
            "Overlap pub-end"
        );
        tracing::debug!(target: TARGET, reason = "wrong", "Overlap disabled");
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn a_duplicated_required_field_prints_nothing() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            peer_tag = 5_u64, peer_tag = 6_u64,
            "Overlap put-ack"
        );
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn fields_outside_the_schema_are_ignored_and_never_printed() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            peer_tag = 5_u64, ip = "203.0.113.7", addr = "203.0.113.7:6881", port = 6881_u64,
            node_id = "node", token = "token", value = "value", secret = "secret", key = "key",
            walk = "ignored", walk = 7_u64, status = 8_u64,
            "Overlap put-ack"
        );
    });
    assert_eq!(
        lines,
        [
            "shaar: dht overlap-put-ack t=42 at_ms=1 op=2 publication=3 \
                target_tag=0000000000000004 peer_tag=0000000000000005"
        ]
    );
}

#[test]
fn an_unknown_label_prints_nothing() {
    let lines = through_trace(fresh_votes(), || {
        tracing::debug!(target: TARGET, "Overlap future");
        tracing::debug!(target: TARGET, "Overlap put-ack extra");
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn the_trace_dispatches_overlap_lines_and_keeps_the_old_ones_unchanged() {
    let lines = through_trace(fresh_votes(), || {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            peer_tag = 5_u64,
            "Overlap put-ack"
        );
        tracing::debug!(
            target: "n0_mainline::owner",
            op = 4_u64, total_ms = 3_827_u64, items = 0_usize, completed = 1_u8,
            "Owned GET finished"
        );
    });
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].starts_with("shaar: dht overlap-put-ack t="),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].ends_with(
            " at_ms=1 op=2 publication=3 target_tag=0000000000000004 peer_tag=0000000000000005"
        ),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].starts_with("shaar: dht get-finished t="),
        "{}",
        lines[1]
    );
    assert!(
        lines[1].ends_with(" op=4 total_ms=3827 items=0 completed=1"),
        "{}",
        lines[1]
    );
}

const SKIP_REASONS: &[&str] = &[
    "ineligible-at-creation",
    "no-matched-response",
    "protocol-error",
    "stored-item",
    "round-cap",
    "deadline",
    "cancellation",
    "already-used",
    "no-new-address",
    "no-surviving-candidate",
];

fn reseed_event(decision: impl tracing::field::Value, reason: &str) -> impl FnOnce() {
    move || {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, round = 0_u64, target_tag = 5_u64,
            initial_shortlist = 4_u64, table_size = 9_u64,
            decision = decision, reason = reason,
            "Overlap reseed"
        );
    }
}

#[test]
fn the_reseed_label_prints_the_exact_grammar() {
    let lines = direct(reseed_event(tracing::field::display("parked"), "none"));
    assert_eq!(
        lines,
        [
            "shaar: dht overlap-reseed t=42 at_ms=1 op=2 walk=3 round=0 \
             target_tag=0000000000000005 initial_shortlist=4 table_size=9 \
             decision=parked reason=none"
        ]
    );
    let lines = direct(reseed_event(
        tracing::field::display("skipped:no-new-address"),
        "no-new-address",
    ));
    assert_eq!(
        lines,
        [
            "shaar: dht overlap-reseed t=42 at_ms=1 op=2 walk=3 round=0 \
             target_tag=0000000000000005 initial_shortlist=4 table_size=9 \
             decision=skipped:no-new-address reason=no-new-address"
        ]
    );
}

#[test]
fn every_reseed_decision_and_reason_token_is_accepted() {
    let mut expected = 0;
    let mut lines = Vec::new();
    for decision in ["parked", "released", "offered", "deferred", "scheduled"] {
        expected += 1;
        lines.extend(direct(reseed_event(
            tracing::field::display(decision),
            if decision == "released" {
                "cutoff"
            } else {
                "none"
            },
        )));
    }
    for reason in SKIP_REASONS {
        expected += 1;
        lines.extend(direct(reseed_event(
            tracing::field::display(&format!("skipped:{reason}")),
            reason,
        )));
    }
    for reason in ["table-ready", "other-work-drained", "cutoff", "put-join"] {
        lines.extend(direct(reseed_event(
            tracing::field::display("released"),
            reason,
        )));
        expected += 1;
    }
    assert_eq!(lines.len(), expected, "{lines:?}");
    assert!(
        lines[4].ends_with(" decision=scheduled reason=none"),
        "{}",
        lines[4]
    );
    assert!(
        lines[9].ends_with(" decision=skipped:round-cap reason=round-cap"),
        "{}",
        lines[9]
    );
    assert!(
        lines[18].ends_with(" decision=released reason=put-join"),
        "{}",
        lines[18]
    );
}

#[test]
fn a_malformed_reseed_decision_prints_nothing() {
    let lines = direct(|| {
        // Not a token of the closed decision set.
        reseed_event(tracing::field::display("offer"), "none")();
        // A release reason is not a skip reason behind `skipped:`.
        reseed_event(tracing::field::display("skipped:cutoff"), "cutoff")();
        // An empty skip reason and a bare prefix print nothing.
        reseed_event(tracing::field::display("skipped:"), "none")();
        reseed_event(tracing::field::display("skipped"), "none")();
        // A reason outside the closed set prints nothing even with a valid decision.
        reseed_event(tracing::field::display("parked"), "wrong")();
        // Each label accepts only its own reason subset.
        reseed_event(tracing::field::display("parked"), "invalid-key")();
        // Mismatched decision/reason combinations print nothing.
        reseed_event(tracing::field::display("parked"), "cutoff")();
        reseed_event(tracing::field::display("scheduled"), "put-join")();
        reseed_event(tracing::field::display("offered"), "deadline")();
        reseed_event(tracing::field::display("released"), "none")();
        reseed_event(tracing::field::display("skipped:deadline"), "none")();
        reseed_event(
            tracing::field::display("skipped:no-new-address"),
            "deadline",
        )();
        tracing::debug!(target: TARGET, reason = "none", "Overlap disabled");
        // The decision may only arrive as one text callback.
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, round = 0_u64, target_tag = 5_u64,
            initial_shortlist = 4_u64, table_size = 9_u64,
            decision = tracing::field::display("parked"),
            decision = tracing::field::display("released"),
            reason = "none",
            "Overlap reseed"
        );
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn a_wrong_typed_or_missing_reseed_field_prints_nothing() {
    let lines = direct(|| {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, round = 0_u64, target_tag = 5_u64,
            initial_shortlist = 4_u64, table_size = 9_u64,
            decision = 7_u64, reason = "none",
            "Overlap reseed"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, round = 0_u64, target_tag = 5_u64,
            initial_shortlist = 4_u64, table_size = 9_u64,
            decision = tracing::field::display("parked"),
            "Overlap reseed"
        );
        // The re-seed label keeps `round` strictly required: no legacy tolerance.
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, target_tag = 5_u64,
            initial_shortlist = 4_u64, table_size = 9_u64,
            decision = tracing::field::display("parked"), reason = "none",
            "Overlap reseed"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, walk = 3_u64, round = 0_u64, target_tag = 5_u64,
            decision = tracing::field::display("parked"), reason = "none",
            "Overlap reseed"
        );
    });
    assert!(lines.is_empty(), "{lines:?}");
}

#[test]
fn the_reseed_line_travels_the_real_trace_and_keeps_the_tags() {
    let emit = reseed_event(tracing::field::display("skipped:round-cap"), "round-cap");
    let lines = through_trace(fresh_votes(), emit);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("shaar: dht overlap-reseed t="),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].ends_with(
            " target_tag=0000000000000005 initial_shortlist=4 table_size=9 \
             decision=skipped:round-cap reason=round-cap"
        ),
        "{}",
        lines[0]
    );
}

#[test]
fn overlap_events_never_feed_the_votes() {
    let votes = fresh_votes();
    through_trace(votes, || {
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, op = 2_u64, publication = 3_u64, target_tag = 4_u64,
            peer_tag = 5_u64,
            "Overlap put-ack"
        );
        tracing::debug!(
            target: TARGET,
            at_ms = 1_u64, begin_ms = 2_u64, op = 3_u64, walk = 4_u64, target_tag = 5_u64,
            status = "done", items = 6_u64, completed = true, sends = 7_u64, replies = 8_u64,
            suppressed = 9_u64,
            "Overlap walk-end"
        );
    });
    assert_eq!(votes.latest(), None);
    through_trace(votes, || {
        tracing::debug!(
            target: "n0_mainline::core::iterative_query",
            voted = 7_u32, voted_ports = 2_usize,
            "Done query"
        );
    });
    assert_eq!(votes.latest(), Some((7, 2)));
}
