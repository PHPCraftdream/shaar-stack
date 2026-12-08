// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! The overlap diagnostic as wired into the owned socket: which requests it follows, when a walk
//! begins and ends, and how the three ways a request leaves the table become reply outcomes.

use std::sync::{Arc, Mutex};

use super::*;
use crate::common::GetValueRequestArguments;
use crate::resource::{ReseedDecision, ReseedReason, Status, WalkTracker};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id as SpanId, Record};
use tracing::{Event, Metadata, Subscriber};

const OVERLAP_TARGET: &str = "n0_mainline::resource::overlap";

fn get_request() -> RequestSpecific {
    RequestSpecific {
        requester_id: Id::from([1_u8; 20]),
        request_type: RequestTypeSpecific::GetValue(GetValueRequestArguments {
            target: Id::from([9_u8; 20]),
            seq: None,
            salt: None,
        }),
    }
}

fn traced_socket() -> KrpcSocket {
    let mut socket = owned_socket();
    socket
        .owned
        .as_mut()
        .expect("owned resources")
        .resources
        .install_walk_tracker(WalkTracker::for_test());
    socket
}

fn counts(socket: &KrpcSocket) -> Option<(usize, usize)> {
    socket
        .owned
        .as_ref()
        .expect("owned resources")
        .resources
        .walk_counts()
}

fn with_deadline(socket: &mut KrpcSocket) -> OperationId {
    let operation = new_operation(socket);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    socket.register_owned_deadline(operation, deadline).unwrap();
    operation
}

fn error_reply(transaction_id: u32) -> crate::common::Message {
    crate::common::Message {
        transaction_id,
        version: None,
        requester_ip: None,
        message_type: crate::common::MessageType::Error(ErrorSpecific {
            code: 201,
            description: "generic".into(),
        }),
        read_only: false,
    }
}

#[derive(Default, Debug)]
struct Seen {
    message: String,
    outcome: Option<String>,
    class: Option<String>,
    round: Option<u64>,
    walk: Option<u64>,
    decision: Option<String>,
    reason: Option<String>,
}

impl Visit for Seen {
    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "round" => self.round = Some(value),
            "walk" => self.walk = Some(value),
            _ => {}
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "outcome" => self.outcome = Some(value.to_owned()),
            "class" => self.class = Some(value.to_owned()),
            "decision" => self.decision = Some(value.to_owned()),
            "reason" => self.reason = Some(value.to_owned()),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => self.message = format!("{value:?}"),
            // Production emits `decision = %…`, so tracing delivers it here; the
            // `Debug` impl of the display wrapper prints the display text itself.
            "decision" => self.decision = Some(format!("{value:?}")),
            _ => {}
        }
    }
}

struct Collect(Arc<Mutex<Vec<Seen>>>);

impl Subscriber for Collect {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &Attributes<'_>) -> SpanId {
        SpanId::from_u64(1)
    }

    fn record(&self, _: &SpanId, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &SpanId, _: &SpanId) {}

    fn event(&self, event: &Event<'_>) {
        if event.metadata().target() == OVERLAP_TARGET {
            let mut seen = Seen::default();
            event.record(&mut seen);
            self.0.lock().unwrap().push(seen);
        }
    }

    fn enter(&self, _: &SpanId) {}

    fn exit(&self, _: &SpanId) {}
}

fn seen(run: impl FnOnce()) -> Vec<Seen> {
    let events = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Collect(Arc::clone(&events)), run);
    let mut guard = events.lock().unwrap();
    std::mem::take(&mut *guard)
}

fn reseed_decisions(events: &[Seen]) -> Vec<&Seen> {
    events
        .iter()
        .filter(|event| event.message == "Overlap reseed")
        .collect()
}

fn get_sent(events: &[Seen]) -> Vec<&Seen> {
    events
        .iter()
        .filter(|event| event.message == "Overlap get-sent")
        .collect()
}

#[tokio::test]
async fn a_get_request_is_followed_from_the_queue_to_the_end_of_its_operation() {
    let (_peer, destination) = capture();
    let mut socket = traced_socket();
    let operation = with_deadline(&mut socket);
    socket
        .request_owned(destination, get_request(), operation)
        .unwrap();
    assert_eq!(counts(&socket), Some((1, 0)), "queued: no walk yet");
    socket.flush_owned().await;
    assert_eq!(counts(&socket), Some((1, 1)), "left the socket: walk begun");
    socket.cancel_owned_operation(operation);
    assert_eq!(counts(&socket), Some((0, 0)), "released, walk ended");
}

#[tokio::test]
async fn a_request_that_is_not_a_get_is_not_followed() {
    let (_peer, destination) = capture();
    let mut socket = traced_socket();
    let operation = with_deadline(&mut socket);
    socket
        .request_owned(destination, ping(), operation)
        .unwrap();
    socket.flush_owned().await;
    assert_eq!(counts(&socket), Some((0, 0)));
}

#[tokio::test]
async fn without_the_switch_no_tracker_is_created() {
    let (_peer, destination) = capture();
    let mut socket = owned_socket();
    let operation = with_deadline(&mut socket);
    socket
        .request_owned(destination, get_request(), operation)
        .unwrap();
    socket.flush_owned().await;
    assert_eq!(counts(&socket), None);
}

#[tokio::test]
async fn a_cancelled_queued_get_request_leaves_no_trace() {
    let (_peer, destination) = capture();
    let mut socket = traced_socket();
    let operation = with_deadline(&mut socket);
    for _ in 0..2 {
        socket
            .request_owned(destination, get_request(), operation)
            .unwrap();
    }
    assert_eq!(counts(&socket), Some((2, 0)), "both requests are queued");
    socket.cancel_owned_operation(operation);
    assert_eq!(counts(&socket), Some((0, 0)));
}

#[test]
fn trace_get_follows_the_round_admitted_for_the_operation() {
    let mut resources = super::super::resources::SocketResources::default();
    resources.install_walk_tracker(WalkTracker::for_test());
    let operation = resources.allocate_operation().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    resources.register_owned_deadline(operation, deadline).unwrap();
    let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6881);
    let events = seen(|| {
        assert_eq!(resources.admit_owned_get_round(operation), Ok(1));
        resources.admit_rpc(1, operation, to).unwrap();
        resources.trace_get(1, operation, [9; 20], None);
        assert!(resources.rpc_sent(1));
        assert_eq!(resources.admit_owned_get_round(operation), Ok(2));
        resources.admit_rpc(2, operation, to).unwrap();
        resources.trace_get(2, operation, [9; 20], None);
        assert!(resources.rpc_sent(2));
        resources.finish_owned_walk(operation, Status::Done, true, 0);
    });
    let rounds: Vec<u64> = events
        .iter()
        .filter(|event| event.message == "Overlap get-sent")
        .filter_map(|event| event.round)
        .collect();
    assert_eq!(rounds, [0, 1], "{events:?}");
}

#[test]
fn answer_expiry_and_cancellation_become_the_three_outcomes() {
    let mut resources = super::super::resources::SocketResources::default();
    resources.install_walk_tracker(WalkTracker::for_test());
    let operation = resources.allocate_operation().unwrap();
    let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6881);
    let events = seen(|| {
        for tid in 1..=3 {
            resources.admit_rpc(tid, operation, to).unwrap();
            resources.trace_get(tid, operation, [9; 20], None);
            assert!(resources.rpc_sent(tid));
        }
        assert!(resources.complete_rpc(1, to));
        assert!(resources.expire_rpc(2));
        assert!(resources.rollback_rpc(3));
        resources.finish_owned_walk(operation, Status::Done, true, 0);
    });
    let outcomes: Vec<&str> = events
        .iter()
        .filter(|event| event.message == "Overlap get-reply")
        .filter_map(|event| event.outcome.as_deref())
        .collect();
    assert_eq!(outcomes, ["answered", "expired", "dropped"]);
    let ends = events
        .iter()
        .filter(|event| event.message == "Overlap walk-end")
        .count();
    assert_eq!(ends, 1);
}

#[test]
fn the_class_of_an_answer_reaches_the_departure_through_the_socket_resources() {
    let mut resources = super::super::resources::SocketResources::default();
    resources.install_walk_tracker(WalkTracker::for_test());
    let operation = resources.allocate_operation().unwrap();
    let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6881);
    let events = seen(|| {
        for tid in 1..=2 {
            resources.admit_rpc(tid, operation, to).unwrap();
            resources.trace_get(tid, operation, [9; 20], None);
            assert!(resources.rpc_sent(tid));
        }
        assert!(resources.complete_rpc(1, to));
        resources.classify_reply(&error_reply(1));
        assert!(resources.expire_rpc(2));
        resources.classify_reply(&error_reply(2));
        resources.finish_owned_walk(operation, Status::Done, true, 0);
    });
    let classes: Vec<&str> = events
        .iter()
        .filter(|event| event.message == "Overlap get-reply")
        .filter_map(|event| event.class.as_deref())
        .collect();
    assert_eq!(classes, ["protocol-error", "none"]);
}

#[test]
fn the_scheduled_reseed_ties_to_the_walk_and_round_of_its_get_departures() {
    let mut resources = super::super::resources::SocketResources::default();
    resources.install_walk_tracker(WalkTracker::for_test());
    let operation = resources.allocate_operation().unwrap();
    let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6881);
    let events = seen(|| {
        resources.admit_owned_get_round(operation).unwrap();
        resources.admit_rpc(1, operation, to).unwrap();
        resources.trace_get(1, operation, [9; 20], None);
        assert!(resources.rpc_sent(1));
        // The re-seed offer admits the next batch of the same walk: the decision
        // records that admitted round, counted from 0 like the get-sent rounds.
        let round = resources.admit_owned_get_round(operation).unwrap();
        resources.admit_rpc(2, operation, to).unwrap();
        resources.trace_get(2, operation, [9; 20], None);
        assert!(resources.rpc_sent(2));
        resources.trace_reseed(
            operation,
            ReseedDecision::Scheduled,
            ReseedReason::None,
            round.saturating_sub(1),
            1,
            4,
        );
        resources.finish_owned_walk(operation, Status::Done, true, 0);
    });
    let sent = get_sent(&events);
    assert_eq!(
        sent.iter().filter_map(|event| event.round).collect::<Vec<u64>>(),
        [0, 1],
        "{events:?}"
    );
    let walks: Vec<u64> = sent.iter().filter_map(|event| event.walk).collect();
    assert_eq!(walks.len(), 2, "{events:?}");
    let decisions = reseed_decisions(&events);
    assert_eq!(decisions.len(), 1, "{events:?}");
    assert_eq!(decisions[0].decision.as_deref(), Some("scheduled"));
    assert_eq!(decisions[0].reason.as_deref(), Some("none"));
    assert_eq!(decisions[0].walk, Some(walks[0]), "the decision names the walk");
    assert_eq!(decisions[0].walk, sent[1].walk, "the decision names the offered walk");
    assert_eq!(decisions[0].round, Some(1), "the decision names the offered round");
}

#[test]
fn a_reseed_decision_counts_as_suppressed_without_a_walk_and_prints_nothing() {
    let mut resources = super::super::resources::SocketResources::default();
    let operation = resources.allocate_operation().unwrap();
    let events = seen(|| {
        resources.trace_reseed(
            operation,
            ReseedDecision::Skipped("round-cap"),
            ReseedReason::RoundCap,
            5,
            1,
            2,
        );
    });
    assert!(events.is_empty(), "{events:?}");
}

#[tokio::test]
async fn a_keyed_reseed_decision_sends_no_extra_packet() {
    let (peer, destination) = capture();
    let mut socket = traced_socket();
    let operation = with_deadline(&mut socket);
    socket
        .request_owned(destination, get_request(), operation)
        .unwrap();
    socket.flush_owned().await;
    let mut bytes = [0_u8; 2048];
    assert!(peer.try_recv_from(&mut bytes).is_ok(), "the GET left the socket");
    let (datagrams, byte_count) = {
        let resources = socket.owned.as_ref().expect("owned resources").resources;
        (resources.datagram_count(), resources.byte_count())
    };
    socket.trace_owned_reseed(
        operation,
        ReseedDecision::Skipped("no-new-address"),
        ReseedReason::NoNewAddress,
        0,
        1,
        2,
    );
    socket.flush_owned().await;
    let resources = socket.owned.as_ref().expect("owned resources").resources;
    assert_eq!(resources.datagram_count(), datagrams, "no packet delta");
    assert_eq!(resources.byte_count(), byte_count, "no byte delta");
    assert!(
        matches!(
            peer.try_recv_from(&mut bytes),
            Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
        ),
        "the decision emitted nothing on the wire"
    );
}

fn is_get_for(message: &crate::common::Message, expected: Id) -> bool {
    matches!(
        &message.message_type,
        MessageType::Request(RequestSpecific {
            request_type: RequestTypeSpecific::GetValue(GetValueRequestArguments { target, .. }),
            ..
        }) if *target == expected
    )
}

#[tokio::test]
async fn a_traced_socket_and_a_key_off_socket_send_equivalent_get_packets() {
    let (traced_peer, traced_destination) = capture();
    let (plain_peer, plain_destination) = capture();
    let mut traced = traced_socket();
    let mut plain = owned_socket();
    let traced_operation = with_deadline(&mut traced);
    let plain_operation = with_deadline(&mut plain);
    traced
        .request_owned(traced_destination, get_request(), traced_operation)
        .unwrap();
    plain
        .request_owned(plain_destination, get_request(), plain_operation)
        .unwrap();
    traced.flush_owned().await;
    plain.flush_owned().await;
    let mut traced_bytes = [0_u8; 2048];
    let (traced_length, _) = traced_peer.try_recv_from(&mut traced_bytes).expect("traced GET");
    let mut plain_bytes = [0_u8; 2048];
    let (plain_length, _) = plain_peer.try_recv_from(&mut plain_bytes).expect("untracked GET");
    assert_eq!(traced_length, plain_length, "same payload size on the wire");
    let traced_message = Message::from_bytes(&traced_bytes[..traced_length]).expect("decodes");
    let plain_message = Message::from_bytes(&plain_bytes[..plain_length]).expect("decodes");
    let expected_target = Id::from([9_u8; 20]);
    assert!(is_get_for(&traced_message, expected_target), "traced GET target");
    assert!(is_get_for(&plain_message, expected_target), "untracked GET target");
    assert_eq!(counts(&plain), None, "the key-off socket has no tracker");
    assert_eq!(counts(&traced), Some((1, 1)), "the traced socket followed the GET");
    let traced_resources = traced.owned.as_ref().expect("owned resources").resources;
    let plain_resources = plain.owned.as_ref().expect("owned resources").resources;
    assert_eq!(traced_resources.datagram_count(), 1, "traced sent one datagram");
    assert_eq!(plain_resources.datagram_count(), 1, "untracked sent one datagram");
    assert_eq!(traced_resources.byte_count(), traced_length, "traced byte count");
    assert_eq!(plain_resources.byte_count(), plain_length, "untracked byte count");
    let mut spare = [0_u8; 2048];
    assert!(
        matches!(
            traced_peer.try_recv_from(&mut spare),
            Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
        ),
        "traced sent exactly one datagram"
    );
    assert!(
        matches!(
            plain_peer.try_recv_from(&mut spare),
            Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
        ),
        "untracked sent exactly one datagram"
    );
}
