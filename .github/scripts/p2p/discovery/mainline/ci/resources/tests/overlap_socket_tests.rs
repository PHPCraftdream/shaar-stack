// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! The overlap diagnostic as wired into the owned socket: which requests it follows, when a walk
//! begins and ends, and how the three ways a request leaves the table become reply outcomes.

use std::sync::{Arc, Mutex};

use super::*;
use crate::common::GetValueRequestArguments;
use crate::resource::{Status, WalkTracker};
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
}

impl Visit for Seen {
    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "round" {
            self.round = Some(value);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "outcome" {
            self.outcome = Some(value.to_owned());
        }
        if field.name() == "class" {
            self.class = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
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
