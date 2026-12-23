// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Protocol-error and round-cap skip paths of the conditional re-seed, plus the
//! spent-marker/no-prior-offer `already-used` finish decision (finding 10).

use std::time::Duration;

use crate::OwnedDht;
use crate::actor::owned_resources::reseed::paused_clock;
use crate::common::{ErrorSpecific, Id, Message, MessageType, Node};

use super::{
    admit_plain, admit_reseed, answer, assert_reseed_trace, captured_peer, decisions_of,
    empty_get_response, get_target, pin_round_jitter, quiet, referral_get_response, target,
    traced_actor, wait_completion, wait_request,
};

/// Waits for one request in VIRTUAL time: the paused clock advances 1 ms per poll, so the
/// actor's timers can fire (`wait_request` keeps the runtime busy and never lets time pass).
async fn request_within(peer: &tokio::net::UdpSocket, limit_ms: u32) -> Message {
    let mut bytes = [0_u8; 2048];
    for _ in 0..limit_ms {
        match peer.try_recv_from(&mut bytes) {
            Ok((length, _)) => {
                return Message::from_bytes(&bytes[..length]).expect("decode actual request");
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                tokio::time::advance(Duration::from_millis(1)).await;
                tokio::task::yield_now().await;
            }
            Err(error) => panic!("capture peer receive failed: {error}"),
        }
    }
    panic!("no request within {limit_ms} ms of virtual time");
}

fn get_request(target: Id) -> crate::core::iterative_query::GetRequestSpecific {
    crate::core::iterative_query::GetRequestSpecific::GetValue(
        crate::common::GetValueRequestArguments {
            target,
            seq: None,
            salt: None,
        },
    )
}

/// An Error reply arriving via publication dispatch skips the re-seed with `protocol-error`.
#[tokio::test]
async fn protocol_error_walk_skips_the_reseed_with_protocol_error() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
    let charged = admit_reseed(&mut actor, 19);
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    let error = ErrorSpecific {
        code: 201,
        description: "fixture error".to_owned(),
    };
    let reply = Message {
        transaction_id: request.transaction_id,
        version: None,
        requester_ip: None,
        read_only: false,
        message_type: MessageType::Error(error),
    };
    let bytes = reply.to_bytes().expect("encode error");
    bootstrap
        .send_to(&bytes, actor.socket.local_addr())
        .await
        .expect("send error reply");
    let (decoded, from) = actor.socket.recv_from().await.expect("error reply arrives");
    actor.process_owned_publication_message(decoded, from);
    let operation = actor
        .owned_walk_operation(&target(19))
        .expect("the walk has an operation");
    assert!(
        actor.owned_reseed_trace_traced_for_test(operation),
        "the walk still carries trace metadata before it finishes"
    );
    assert_reseed_trace(
        &decisions_of(|| actor.tick_owned()),
        &[("skipped:protocol-error", "protocol-error", 0)],
    );
    assert!(wait_completion(charged).await.items().is_empty());
    // No shared PUT is active in this scenario: the walk ends alone, so this only
    // proves the ordinary walk-end retirement, not shared-PUT retention (finding 6).
    assert_eq!(
        actor.owned_walk_operation(&target(19)),
        None,
        "the walk ends alone"
    );
    assert!(
        !actor.owned_reseed_trace_traced_for_test(operation),
        "the walk finish retires the trace metadata with its operation"
    );
}

/// A cap-exhausted walk skips with `round-cap`, naming the last admitted round.
#[tokio::test]
async fn cap_exhausted_walk_skips_the_reseed_with_round_cap() {
    let _clock = paused_clock();
    let (peers, addresses): (Vec<_>, Vec<_>) = (0..7).map(|_| captured_peer()).unzip();
    let mut actor = traced_actor(addresses[0]);
    let charged = admit_reseed(&mut actor, 17);
    let mut events = Vec::new();
    for round in 0..6_usize {
        actor.socket.flush_owned().await;
        let request = wait_request(&peers[round]).await;
        let node = Node::new(Id::from([0xB0 + round as u8; 20]), addresses[round + 1]);
        let response = referral_get_response(request.transaction_id, &node);
        answer(&peers[round], &mut actor, response).await;
        pin_round_jitter(&mut actor, &target(17));
        tokio::time::advance(Duration::from_secs(1)).await;
        events.extend(decisions_of(|| actor.tick_owned()));
        // The walk journal is buffered and printed at the finish: the walk stays open until
        // the tick that follows the sixth reply, which is the last of the loop.
        if round < 5 {
            let operation = actor
                .owned_walk_operation(&target(17))
                .expect("the walk is still working");
            assert!(
                actor.owned_reseed_trace_traced_for_test(operation),
                "the walk still carries trace metadata before it finishes"
            );
        }
    }
    assert_eq!(
        actor.owned_walk_operation(&target(17)),
        None,
        "the tick after the sixth reply finishes the walk at the round cap"
    );
    assert_reseed_trace(&events, &[("skipped:round-cap", "round-cap", 5)]);
    assert!(wait_completion(charged).await.items().is_empty());
    assert!(quiet(&peers[6]), "no seventh round on the offered socket");
    drop((peers, actor));
}

/// A park released without any offer — the put-join release removes the park and never
/// offers — leaves the spent marker with no prior offer, so the finishing tick driven by
/// the actual tick producer reports `already-used` exactly once (finding 10).
#[tokio::test]
async fn put_join_release_without_an_offer_reports_already_used_at_the_finish() {
    let _clock = paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
    let walk_target = target(23);
    let charged = admit_reseed(&mut actor, 23);
    let waiter = tokio::spawn(async move { charged.await });
    let other = admit_plain(&mut actor, target(31));
    actor.socket.flush_owned().await;
    let mut walk_request = None;
    let mut other_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(walk_target) {
            walk_request = Some(request);
        } else {
            other_request = Some(request);
        }
    }
    assert_eq!(
        get_target(&other_request.expect("other request")),
        Some(target(31)),
        "the second GET is the other query's bootstrap"
    );
    // The other query's bootstrap request is left unanswered, keeping that query working,
    // so the empty walk parks with the spent marker set and no offer recorded yet.
    let reply = empty_get_response(walk_request.expect("walk request").transaction_id);
    answer(&bootstrap, &mut actor, reply).await;
    actor
        .core
        .iterative_queries
        .get_mut(&target(31))
        .expect("the other query is installed")
        .add_candidate(Node::new(Id::from([0x63; 20]), referred_address));
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    assert!(
        actor.owned_reseed_parked(&walk_target),
        "the working other query parks the walk"
    );
    let operation = actor
        .owned_walk_operation(&walk_target)
        .expect("the walk has an operation");
    // The put-join release is the real production path that removes a park WITHOUT
    // offering the table: the spent marker stays while no prior offer is recorded.
    actor.release_owned_reseed(&walk_target);
    assert!(
        !actor.owned_reseed_parked(&walk_target),
        "the release removes the park"
    );
    pin_round_jitter(&mut actor, &walk_target);
    // The journal is buffered and printed at the finish: it holds the park, the release
    // and the single `already-used` report, in that order.
    assert_reseed_trace(
        &decisions_of(|| actor.tick_owned()),
        &[
            ("parked", "none", 0),
            ("released", "put-join", 0),
            ("skipped:already-used", "already-used", 0),
        ],
    );
    let completion = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("completion joins")
        .expect("waiter task joins")
        .expect("result receiver stays joined")
        .expect("resolve succeeds");
    assert!(completion.items().is_empty());
    assert_eq!(
        actor.owned_walk_operation(&walk_target),
        None,
        "the walk finishes ordinarily after the already-used report"
    );
    drop((other, actor));
}

/// A traced offer leaves no marker behind once its walk has finished: the marker is retired
/// after the trace metadata, whose retirement clears the activity flag with the last walk.
#[tokio::test]
async fn a_traced_offer_marker_is_reclaimed_when_its_walk_finishes() {
    let _clock = paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
    let charged = admit_reseed(&mut actor, 29);
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    answer(
        &bootstrap,
        &mut actor,
        empty_get_response(request.transaction_id),
    )
    .await;
    pin_round_jitter(&mut actor, &target(29));
    assert_reseed_trace(
        &decisions_of(|| actor.tick_owned()),
        &[
            ("offered", "none", 0),
            ("skipped:no-new-address", "no-new-address", 0),
        ],
    );
    assert!(wait_completion(charged).await.items().is_empty());
    assert_eq!(
        actor.owned_reseed_offered_count_for_test(),
        0,
        "the finished walk leaves no offer marker"
    );
    drop((bootstrap, actor));
}

#[tokio::test]
async fn silent_remote_get_expiry_wakes_the_actor_and_sends_the_next_round_in_that_tick() {
    let _clock = paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (referral, referral_address) = captured_peer();
    let mut actor = super::actor(bootstrap_address);
    let walk_target = target(43);
    assert_ne!(walk_target, *actor.core.routing_table.id());
    actor
        .owned_get_until(
            get_request(walk_target),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .expect("walk created");
    {
        let query = actor
            .core
            .iterative_queries
            .get_mut(&walk_target)
            .expect("walk installed");
        query.add_candidate(Node::new(Id::from([0x92; 20]), referral_address));
        query.set_owned_next_jitter(0);
    }
    actor.socket.flush_owned().await;
    let mut owner = OwnedDht::from_actor(actor);
    let bootstrap_request = wait_request(&bootstrap).await;
    assert_eq!(get_target(&bootstrap_request), Some(walk_target));
    let departed = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_millis(900)).await;
    // The first round is silent, so the bootstrap is asked again before the referral.
    let repeat = request_within(&bootstrap, 50).await;
    assert_eq!(get_target(&repeat), Some(walk_target));
    assert_ne!(repeat.transaction_id, bootstrap_request.transaction_id);
    assert!(quiet(&referral));
    let elapsed = tokio::time::Instant::now() - departed;
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed <= Duration::from_millis(950),
        "the repeat leaves at the expiry tick, not at a later maintenance tick: {elapsed:?}"
    );
    owner.close().await.expect("clean shutdown");
}

#[tokio::test]
async fn expiry_tick_schedules_the_jittered_round_and_wakes_again_at_its_deadline() {
    let _clock = paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (referral, referral_address) = captured_peer();
    let mut actor = super::actor(bootstrap_address);
    let walk_target = target(43);
    assert_ne!(walk_target, *actor.core.routing_table.id());
    actor
        .owned_get_until(
            get_request(walk_target),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .expect("walk created");
    {
        let query = actor
            .core
            .iterative_queries
            .get_mut(&walk_target)
            .expect("walk installed");
        query.add_candidate(Node::new(Id::from([0x92; 20]), referral_address));
        query.set_owned_next_jitter(100);
    }
    actor.socket.flush_owned().await;
    let mut owner = OwnedDht::from_actor(actor);
    let bootstrap_request = wait_request(&bootstrap).await;
    assert_eq!(get_target(&bootstrap_request), Some(walk_target));
    let departed = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_millis(900)).await;
    owner.handle().info().await.expect("tick barrier");
    assert!(quiet(&bootstrap));
    let repeat = request_within(&bootstrap, 150).await;
    assert_eq!(get_target(&repeat), Some(walk_target));
    assert!(quiet(&referral));
    let elapsed = tokio::time::Instant::now() - departed;
    assert!(
        elapsed >= Duration::from_millis(1000) && elapsed <= Duration::from_millis(1050),
        "the jittered repeat leaves at its own deadline: {elapsed:?}"
    );
    owner.close().await.expect("clean shutdown");
}

#[tokio::test]
async fn queued_request_has_no_expiry_wake_and_an_idle_actor_sets_no_deadline() {
    let (_bootstrap, bootstrap_address) = captured_peer();
    let mut actor = super::actor(bootstrap_address);
    assert_eq!(actor.owned_next_deadline(), None);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    actor
        .owned_get_until(get_request(target(50)), None, deadline)
        .expect("walk created");
    assert_eq!(actor.socket.owned_next_request_expiry(), None);
    assert_eq!(actor.owned_next_deadline(), Some(deadline));
}
