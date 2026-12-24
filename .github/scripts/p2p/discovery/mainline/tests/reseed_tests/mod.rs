// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Conditional re-seed of a still-open GET (admission mode only): a finished empty batch
//! once offers the grown table to the same shortlist, at once or parked until
//! min(deadline, walk start + 10 s).

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use tokio::sync::oneshot;

use super::Actor;
use crate::common::{
    ErrorSpecific, FindNodeResponseArguments, GetMutableResponseArguments, Id, Message,
    MessageType, MutableItem, NoValuesResponseArguments, Node, ResponseSpecific,
};
use crate::resource::{OwnedQueryCompletion, RequestReply, ResourceError};
#[cfg(test)]
#[derive(Default, Debug)]
pub(super) struct Decision {
    decision: Option<String>,
    reason: Option<String>,
    round: Option<u64>,
    outcome: Option<String>,
}

#[cfg(test)]
impl tracing::field::Visit for Decision {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "decision" => self.decision = Some(value.to_owned()),
            "reason" => self.reason = Some(value.to_owned()),
            "outcome" => self.outcome = Some(value.to_owned()),
            _ => {}
        }
    }
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "round" {
            self.round = Some(value);
        }
    }
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "decision" {
            self.decision = Some(format!("{value:?}"));
        }
    }
}

#[cfg(test)]
struct Collect(std::sync::Arc<std::sync::Mutex<Vec<Decision>>>);
#[cfg(test)]
impl tracing::Subscriber for Collect {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool { true }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target() != "n0_mainline::resource::overlap" { return; }
        let mut seen = Decision::default();
        event.record(&mut seen);
        self.0.lock().unwrap().push(seen);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[cfg(test)]
pub(super) fn decisions_of(run: impl FnOnce()) -> Vec<Decision> {
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Collect(std::sync::Arc::clone(&events)), run);
    std::mem::take(&mut *events.lock().unwrap())
}
#[cfg(test)]
fn decision_rows(events: &[Decision]) -> Vec<(&str, &str, u64)> {
    events.iter().filter_map(|event| {
        let decision = event.decision.as_deref()?;
        let reason = event.reason.as_deref().expect("reason record");
        let round = event.round.expect("round record");
        Some((decision, reason, round))
    }).collect()
}
#[cfg(test)]
pub(super) fn assert_reseed_trace(events: &[Decision], expected: &[(&str, &str, u64)]) {
    assert_eq!(decision_rows(events), expected, "{events:?}");
}
#[cfg(test)]
pub(super) fn reply_outcomes(events: &[Decision]) -> Vec<&str> {
    events.iter().filter_map(|event| event.outcome.as_deref()).collect()
}
#[cfg(test)]
pub(super) fn traced_actor(bootstrap: std::net::SocketAddrV4) -> Actor {
    let mut actor = actor(bootstrap);
    actor.owned_enable_reseed_trace_for_test();
    actor.socket.owned_install_walk_tracker_for_test(crate::resource::WalkTracker::for_test());
    actor
}

#[path = "reseed_tests/early_tests.rs"]
mod early_tests;
#[path = "reseed_tests/protocol_tests.rs"]
mod protocol_tests;
#[path = "reseed_tests/silent_tests.rs"]
mod silent_tests;
#[path = "reseed_tests/warm_tests.rs"]
mod warm_tests;

#[cfg(test)]
pub(super) type ChargedReply =
    Result<Result<OwnedQueryCompletion, ResourceError>, oneshot::error::RecvError>;

fn loopback() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
}

#[cfg(test)]
pub(super) fn captured_peer() -> (tokio::net::UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind(loopback()).expect("capture peer bind");
    socket
        .set_nonblocking(true)
        .expect("Tokio requires nonblocking socket");
    let address = match socket.local_addr().expect("capture peer address") {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => unreachable!("IPv4 capture bind"),
    };
    (tokio::net::UdpSocket::from_std(socket).expect("register capture peer"), address)
}

fn captured_peers(count: usize) -> (Vec<tokio::net::UdpSocket>, Vec<SocketAddrV4>) {
    let mut peers = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..count {
        let (peer, address) = captured_peer();
        peers.push(peer);
        addresses.push(address);
    }
    (peers, addresses)
}

#[cfg(test)]
pub(super) fn actor(bootstrap: SocketAddrV4) -> Actor {
    let mut actor = Actor::new_numeric(loopback(), vec![bootstrap].into_boxed_slice())
        .expect("numeric bounded actor");
    actor
        .enable_owned_resources()
        .expect("enable actual actor budget");
    actor.owned_disable_maintenance_for_test = true;
    actor
}

#[cfg(test)]
pub(super) fn target(seed: u8) -> Id {
    let mut bytes = [0; 20];
    bytes[19] = seed;
    Id::from(bytes)
}

#[cfg(test)]
pub(super) fn item(value: &[u8]) -> MutableItem {
    MutableItem::new(&SigningKey::from_bytes(&[0x33; 32]), value, 1, None)
}

#[cfg(test)]
pub(super) fn item_target(item: &MutableItem) -> Id {
    MutableItem::target_from_key(item.key(), None)
}

#[cfg(test)]
pub(super) async fn wait_request(peer: &tokio::net::UdpSocket) -> Message {
    const MAX_POLLS: usize = 3_000;
    let mut bytes = [0_u8; 2048];
    for polls in 0..MAX_POLLS {
        match peer.try_recv_from(&mut bytes) {
            Ok((length, _)) => {
                return Message::from_bytes(&bytes[..length]).expect("decode actual request");
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                tokio::task::yield_now().await;
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(error) => panic!("capture peer receive failed: {error}"),
        }
    }
    panic!("capture peer produced no request after {MAX_POLLS} polls");
}

#[cfg(test)]
pub(super) fn quiet(peer: &tokio::net::UdpSocket) -> bool {
    let mut bytes = [0_u8; 2048];
    matches!(
        peer.try_recv_from(&mut bytes),
        Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
pub(super) fn pin_round_jitter(actor: &mut Actor, target: &Id) {
    if let Some(query) = actor.core.iterative_queries.get_mut(target) {
        query.set_owned_next_jitter(0);
    }
}

fn assert_round_limits(actor: &Actor, operation: crate::resource::OperationId, context: &str) {
    let (_, _bytes, aggregate, round_width) =
        actor.socket.owned_test_state().expect("owned socket state");
    assert!(
        round_width <= 16,
        "{context} round width exceeds the operation cap: {round_width} > 16"
    );
    assert!(
        aggregate <= 128,
        "{context} aggregate in-flight RPCs exceed the socket cap: {aggregate} > 128"
    );
    assert!(
        aggregate >= round_width,
        "{context} aggregate {aggregate} is below its own operation width {round_width}"
    );
    let _ = operation;
}

#[cfg(test)]
pub(super) async fn answer(peer: &tokio::net::UdpSocket, actor: &mut Actor, response: Message) {
    let destination = actor.socket.local_addr();
    peer.send_to(&response.to_bytes().expect("encode response"), destination)
        .await
        .expect("send response");
    let (decoded, from) = actor.socket.recv_from().await.expect("response arrives at actor");
    let transaction_id = decoded.transaction_id;
    actor.process_message(decoded, from);
    actor.owned_note_response(transaction_id);
}

#[cfg(test)]
pub(super) fn empty_get_response(transaction_id: u32) -> Message {
    empty_get_response_from(transaction_id, [0x21; 20])
}

fn empty_get_response_from(transaction_id: u32, responder_id: [u8; 20]) -> Message {
    Message {
        transaction_id,
        version: None,
        requester_ip: None,
        read_only: false,
        message_type: MessageType::Response(ResponseSpecific::NoValues(NoValuesResponseArguments {
            responder_id: Id::from(responder_id),
            token: vec![9, 8].into_boxed_slice(),
            nodes: None,
        })),
    }
}

fn record_get_response(transaction_id: u32, record: &MutableItem) -> Message {
    Message {
        transaction_id,
        version: None,
        requester_ip: None,
        read_only: false,
        message_type: MessageType::Response(ResponseSpecific::GetMutable(
            GetMutableResponseArguments {
            responder_id: Id::from([0x22; 20]),
            token: vec![7, 7].into_boxed_slice(),
            nodes: None,
            v: record.value().to_vec().into_boxed_slice(),
            k: *record.key(),
            seq: record.seq(),
            sig: *record.signature(),
        })),
    }
}

#[cfg(test)]
pub(super) fn referral_get_response(transaction_id: u32, next: &Node) -> Message {
    referral_nodes_response(transaction_id, std::slice::from_ref(next))
}

fn referral_nodes_response(transaction_id: u32, nodes: &[Node]) -> Message {
    Message {
        transaction_id,
        version: None,
        requester_ip: None,
        read_only: false,
        message_type: MessageType::Response(ResponseSpecific::FindNode(FindNodeResponseArguments {
            responder_id: Id::from([0x23; 20]),
            nodes: nodes.to_vec().into_boxed_slice(),
        })),
    }
}

#[cfg(test)]
pub(super) fn get_target(message: &Message) -> Option<Id> {
    match &message.message_type {
        MessageType::Request(crate::common::RequestSpecific {
            request_type: crate::common::RequestTypeSpecific::GetValue(arguments),
            ..
        }) => Some(arguments.target),
        _ => None,
    }
}

#[cfg(test)]
pub(super) fn admit_mode(
    actor: &mut Actor,
    target: Id,
    deadline: Duration,
    reseed: bool,
) -> impl Future<Output = ChargedReply> + use<> {
    let budget = actor.owned_request_budget();
    let (sender, mut reply) = oneshot::channel();
    let lease = budget.acquire().expect("request budget");
    if reseed {
        actor.owned_admission_until_reseeded(
            target,
            sender,
            tokio::time::Instant::now() + deadline,
            lease,
            None,
        );
    } else {
        actor.owned_admission_until_hinted(
            target,
            sender,
            tokio::time::Instant::now() + deadline,
            lease,
            None,
        );
    }
    let RequestReply::Ready(charged) = reply.try_recv().expect("synchronous admission reply") else {
        panic!("free-capacity admission answered ready");
    };
    charged
}

#[cfg(test)]
pub(super) fn admit_reseed(
    actor: &mut Actor,
    seed: u8,
) -> impl Future<Output = ChargedReply> + use<> {
    admit_mode(actor, target(seed), Duration::from_secs(30), true)
}

#[cfg(test)]
pub(super) fn admit_reseed_target(
    actor: &mut Actor,
    record_target: Id,
) -> impl Future<Output = ChargedReply> + use<> {
    admit_mode(actor, record_target, Duration::from_secs(30), true)
}

#[cfg(test)]
pub(super) fn admit_plain(
    actor: &mut Actor,
    target: Id,
) -> impl Future<Output = ChargedReply> + use<> {
    admit_mode(actor, target, Duration::from_secs(30), false)
}

#[cfg(test)]
pub(super) async fn wait_completion(
    completion: impl Future<Output = ChargedReply>,
) -> OwnedQueryCompletion {
    tokio::time::timeout(Duration::from_secs(5), completion)
        .await
        .expect("completion joins")
        .expect("result receiver stays joined")
        .expect("resolve succeeds")
}

#[tokio::test]
async fn parked_empty_batch_reseeds_once_to_the_holder_for_the_same_waiter() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let record = item(b"reseed record");
    let record_target = item_target(&record);
    assert_eq!(
        actor.core.routing_table.nodes().count(),
        0,
        "the walk starts with an empty ordinary table"
    );
    let charged = admit_reseed_target(&mut actor, record_target);
    let mut waiter = tokio::spawn(async move { charged.await });
    let other = admit_plain(&mut actor, target(30)); // non-parked work with an in-flight request
    actor.socket.flush_owned().await;
    let mut record_request = None;
    let mut other_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(record_target) {
            record_request = Some(request);
        } else {
            other_request = Some(request);
        }
    }
    let record_reply = empty_get_response(record_request.expect("record request").transaction_id);
    answer(&bootstrap, &mut actor, record_reply).await;
    actor.tick_owned();
    assert!(actor.owned_reseed_parked(&record_target), "empty batch parks");
    let operation = actor
        .owned_walk_operation(&record_target)
        .expect("parked walk keeps its operation");
    assert!(
        !actor
            .core
            .iterative_queries
            .get(&target(30))
            .expect("other query is present")
            .is_done(&actor.socket),
        "the other non-parked query is still active"
    );
    tokio::time::advance(Duration::from_secs(5)).await;
    // The gap is virtual: re-stamp the silent request so it still counts as in flight.
    actor.socket.set_owned_request_age(
        other_request.as_ref().expect("other request").transaction_id,
        Duration::ZERO,
    );
    let (holder, holder_address) = captured_peer();
    assert!(
        actor.core.routing_table.add(Node::new(Id::from([0x40; 20]), holder_address)),
        "the holder joins the ordinary table"
    );
    assert!(
        actor.core.routing_table.nodes().count() < 16,
        "the table stays below the release threshold"
    );
    pin_round_jitter(&mut actor, &record_target);
    actor.tick_owned();
    assert!(
        actor.owned_reseed_parked(&record_target),
        "one holder below the threshold keeps the park"
    );
    assert!(
        !actor
            .core
            .iterative_queries
            .get(&target(30))
            .expect("other query survives the tick")
            .is_done(&actor.socket),
        "the other non-parked query is still active after the holder joins"
    );
    assert!(!waiter.is_finished(), "parked walk delivers nothing");
    let other_reply = empty_get_response(other_request.expect("other request").transaction_id);
    answer(&bootstrap, &mut actor, other_reply).await;
    pin_round_jitter(&mut actor, &record_target);
    actor.tick_owned();
    assert!(
        !actor.core.iterative_queries.contains_key(&target(30)),
        "the other query finished and drained"
    );
    assert!(
        !actor.owned_reseed_parked(&record_target),
        "draining all other non-parked work releases the park"
    );
    assert_eq!(
        actor.owned_walk_operation(&record_target),
        Some(operation),
        "the released walk keeps the same operation"
    );
    actor.socket.flush_owned().await;
    assert!(quiet(&bootstrap), "the bootstrap is not asked again");
    assert_eq!(
        actor.socket.operation_rpc_len(operation),
        1,
        "the holder GET rides the original operation"
    );
    let holder_request = wait_request(&holder).await;
    assert!(matches!(
        &holder_request.message_type,
        MessageType::Request(crate::common::RequestSpecific {
            request_type: crate::common::RequestTypeSpecific::GetValue(arguments),
            ..
        }) if arguments.target == record_target
    ));
    let record_reply = record_get_response(holder_request.transaction_id, &record);
    answer(&holder, &mut actor, record_reply).await;
    pin_round_jitter(&mut actor, &record_target);
    actor.tick_owned();
    let completion = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("completion joins")
        .expect("waiter task joins")
        .expect("original waiter receives the record")
        .expect("resolve succeeds");
    assert_eq!(completion.items().len(), 1);
    drop(other);
    assert!(!actor.owned_reseed_parked(&record_target));
}

#[tokio::test]
async fn immediate_bootstrap_success_is_never_parked() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let record = item(b"direct record");
    let record_target = item_target(&record);
    let charged = admit_reseed_target(&mut actor, record_target);
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    let reply = record_get_response(request.transaction_id, &record);
    answer(&bootstrap, &mut actor, reply).await;
    actor.tick_owned();
    assert!(!actor.owned_reseed_parked(&record_target));
    let completion = wait_completion(charged).await;
    assert_eq!(completion.items().len(), 1);
}

#[tokio::test]
async fn cap_exhausted_empty_walk_never_parks_and_stays_at_six_rounds() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (peers, addresses) = captured_peers(7);
    let mut actor = actor(addresses[0]);
    let walk_target = target(7);
    let charged = admit_reseed(&mut actor, 7);
    let mut operation = None;
    for round in 0..6_usize {
        actor.socket.flush_owned().await;
        let request = wait_request(&peers[round]).await;
        let response = referral_get_response(
            request.transaction_id,
            &Node::new(Id::from([0xA0 + round as u8 + 1; 20]), addresses[round + 1]),
        );
        assert_eq!(
            actor.owned_walk_rounds(&walk_target),
            Some(round as u8 + 1),
            "the round counter advances with each referral round"
        );
        answer(&peers[round], &mut actor, response).await;
        pin_round_jitter(&mut actor, &walk_target);
        tokio::time::advance(Duration::from_secs(1)).await;
        actor.tick_owned();
        assert!(
            !actor.owned_reseed_parked(&walk_target),
            "a round-consuming walk is never parked mid-walk"
        );
        if operation.is_none() {
            operation = actor.owned_walk_operation(&walk_target);
        }
        assert_round_limits(&actor, operation.expect("walk operation"), "referral round");
    }
    actor.tick_owned();
    assert!(!actor.owned_reseed_parked(&walk_target), "cap exhaustion never parks");
    let completion = wait_completion(charged).await;
    assert!(completion.items().is_empty());
    assert!(quiet(&peers[6]), "no seventh round on the offered socket");
    drop(actor);
}

#[tokio::test]
async fn eight_concurrent_operations_load_the_per_operation_and_socket_caps() {
    let _clock = super::owned_resources::reseed::paused_clock();
    const OPERATIONS: usize = 8;
    const WIDTH: usize = 16;
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let mut charged = Vec::new();
    let mut targets = Vec::new();
    for index in 0..OPERATIONS {
        let seed = 10_u8 + index as u8;
        targets.push(target(seed));
        charged.push(admit_reseed(&mut actor, seed));
    }
    let (holders, holder_addresses) = captured_peers(OPERATIONS * WIDTH);
    actor.socket.flush_owned().await;
    for _ in 0..OPERATIONS {
        let request = wait_request(&bootstrap).await;
        let MessageType::Request(crate::common::RequestSpecific {
            request_type: crate::common::RequestTypeSpecific::GetValue(arguments),
            ..
        }) = &request.message_type else { panic!("bootstrap receives a GetValue"); };
        let index = targets.iter().position(|candidate| candidate == &arguments.target)
            .expect("a known operation asks the bootstrap");
        let nodes: Vec<Node> = holder_addresses[index * WIDTH..(index + 1) * WIDTH]
            .iter()
            .enumerate()
            .map(|(peer, address)| {
                let mut id = [0x80 + index as u8; 20];
                id[1] = peer as u8;
                id[19] = peer as u8;
                Node::new(Id::from(id), *address)
            })
            .collect();
        let response = referral_nodes_response(request.transaction_id, &nodes);
        answer(&bootstrap, &mut actor, response).await;
    }
    for candidate in &targets {
        pin_round_jitter(&mut actor, candidate);
    }
    actor.tick_owned();
    actor.socket.flush_owned().await;
    for (index, candidate) in targets.iter().enumerate() {
        assert!(
            !actor.owned_reseed_parked(candidate),
            "operation {index} is an ordinary non-parked walk"
        );
        let operation = actor.owned_walk_operation(candidate).expect("operation id");
        let per_operation = actor.socket.operation_rpc_len(operation);
        assert!(
            per_operation <= 16,
            "operation {index} exceeds the per-operation cap: {per_operation} > 16"
        );
        assert_eq!(per_operation, 16, "operation {index} holds a full sixteen-wide round");
    }
    let (_datagrams, _bytes, aggregate, inflight) =
        actor.socket.owned_test_state().expect("owned socket state");
    assert_eq!(aggregate, 128, "eight 16-wide rounds load the aggregate ceiling");
    assert_eq!(inflight, 128, "every RPC is live on the socket");
    assert!(quiet(&bootstrap));
    drop((charged, actor, holders));
}

#[tokio::test]
async fn error_walk_never_parks() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let charged = admit_reseed(&mut actor, 8);
    // A second active query: an incorrectly eligible errored walk would park here.
    let other = admit_plain(&mut actor, target(31));
    actor.socket.flush_owned().await;
    let mut walk_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(target(8)) {
            walk_request = Some(request);
        }
    }
    let request = walk_request.expect("walk request");
    let error_reply = Message {
        transaction_id: request.transaction_id,
        version: request.version,
        requester_ip: None,
        read_only: false,
        message_type: MessageType::Error(ErrorSpecific {
            code: 201,
            description: "fixture error".to_owned(),
        }),
    };
    answer(&bootstrap, &mut actor, error_reply).await;
    actor.owned_note_error(request.transaction_id); // as the production wrapper does
    actor.tick_owned();
    assert!(!actor.owned_reseed_parked(&target(8)), "an errored walk never parks");
    let completion = wait_completion(charged).await;
    assert!(completion.items().is_empty(), "the original empty result is delivered");
    drop(other);
}

/// A plain same-target walk is never promoted into a parked re-seed walk by a later
/// opted-in waiter: one walk stays one operation and finishes unparked with the original result.
#[tokio::test]
async fn joining_reseed_waiter_never_promotes_an_ordinary_walk() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let walk_target = target(9);
    let plain = crate::core::iterative_query::GetRequestSpecific::GetValue(
        crate::common::GetValueRequestArguments { target: walk_target, seq: None, salt: None },
    );
    actor.owned_get_until(plain, None, tokio::time::Instant::now() + Duration::from_secs(30))
        .expect("ordinary walk created");
    let operation = actor.owned_walk_operation(&walk_target).expect("one walk operation");
    let charged = admit_mode(&mut actor, walk_target, Duration::from_secs(30), true);
    let mut waiter = tokio::spawn(async move { charged.await });
    assert_eq!(
        actor.owned_walk_operation(&walk_target),
        Some(operation),
        "the opted-in waiter coalesces onto the existing walk"
    );
    // A second active query: an incorrectly promoted walk would park here.
    let other = admit_plain(&mut actor, target(31));
    actor.socket.flush_owned().await;
    let mut walk_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(walk_target) {
            walk_request = Some(request);
        }
    }
    let request = walk_request.expect("walk request");
    answer(&bootstrap, &mut actor, empty_get_response(request.transaction_id)).await;
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    assert!(!actor.owned_reseed_parked(&walk_target), "a joined ordinary walk never parks");
    assert_eq!(actor.owned_walk_operation(&walk_target), None, "the walk finished ordinarily");
    let completion = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("completion joins")
        .expect("waiter task joins")
        .expect("joining waiter receives the original empty result")
        .expect("resolve succeeds");
    assert!(completion.items().is_empty());
    drop(other);
}
