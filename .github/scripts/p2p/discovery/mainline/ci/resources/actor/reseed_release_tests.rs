// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Conditional re-seed of a still-open GET, release side: the inline offer at an
//! eligible empty completion (no park), the park window with a second active query,
//! the elapsed walk-creation + 10 s cutoff offer, and repeated ticks over a parked
//! walk. Sibling of `reseed_tests`, reusing its helpers.

use std::time::Duration;

use tokio::sync::oneshot;

use super::Actor;
use super::reseed_tests::{
    actor, admit_mode, admit_plain, admit_reseed, admit_reseed_target, answer, captured_peer,
    empty_get_response, get_target, item, item_target, pin_round_jitter, quiet,
    referral_get_response, target, wait_completion, wait_request,
};
use crate::common::{
    FindNodeResponseArguments, Id, Message, MessageType, NoValuesResponseArguments, Node,
    ResponseSpecific,
};
use crate::resource::ResourceError;

/// Keeps the competing query working whatever the real-time expiry of its request: an
/// unvisited candidate means the query is never done (the socket's request timeout runs on
/// the real clock, which a paused Tokio clock does not stop).
fn keep_busy(actor: &mut Actor, other_target: &Id, address: std::net::SocketAddrV4) {
    actor
        .core
        .iterative_queries
        .get_mut(other_target)
        .expect("the competing query is installed")
        .add_candidate(Node::new(Id::from([0x62; 20]), address));
}

/// With no other non-parked work and no newly eligible table node, the ready empty
/// completion offers inline, schedules nothing, and falls through to the ordinary
/// completion in the same tick: the walk is never parked and the original empty
/// result is delivered at once.
#[tokio::test]
async fn empty_finish_without_other_work_or_new_nodes_completes_in_the_same_tick() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let walk_target = target(6);
    let charged = admit_reseed(&mut actor, 6);
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    assert_eq!(get_target(&request), Some(walk_target));
    answer(&bootstrap, &mut actor, empty_get_response(request.transaction_id)).await;
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    assert!(
        !actor.owned_reseed_parked(&walk_target),
        "a ready empty completion never parks"
    );
    assert_eq!(
        actor.owned_walk_operation(&walk_target),
        None,
        "the walk completes in the same tick"
    );
    let completion = wait_completion(charged).await;
    assert!(completion.items().is_empty());
    assert!(quiet(&bootstrap), "the exhausted shortlist is never re-asked");
    drop(actor);
}

/// Regression for the old
/// `full_table_without_unvisited_candidates_stays_parked_until_the_bound`: the
/// routing table reaches the release threshold (16) while every table candidate is
/// already visited and no other work remains. Under the current same-tick semantics
/// the ready empty completion never parks at all: the inline offer finds no newly
/// eligible candidate, so the walk is retired in the same tick and the original
/// empty result is delivered at once. The old park-then-next-tick-release
/// expectations no longer apply.
#[tokio::test]
async fn full_table_without_unvisited_candidates_completes_in_the_same_tick() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let walk_target = target(5);
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut referral_peers = Vec::new();
    let mut referral_addresses = Vec::new();
    for _ in 0..15 {
        let (peer, address) = captured_peer();
        referral_peers.push(peer);
        referral_addresses.push(address);
    }
    let mut actor = actor(bootstrap_address);
    let charged = admit_reseed(&mut actor, 5);
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    // The first bootstrap referral populates the table and the walk's candidate
    // list with all 15 peers at once.
    let referrals: Vec<Node> = referral_addresses
        .iter()
        .enumerate()
        .map(|(index, address)| Node::new(Id::from([0x30 + index as u8; 20]), *address))
        .collect();
    let first_reply = Message {
        transaction_id: request.transaction_id,
        version: None,
        requester_ip: None,
        read_only: false,
        message_type: MessageType::Response(ResponseSpecific::FindNode(
            FindNodeResponseArguments {
                responder_id: Id::from([0x23; 20]),
                nodes: referrals.into_boxed_slice(),
            },
        )),
    };
    answer(&bootstrap, &mut actor, first_reply).await;
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    actor.socket.flush_owned().await;
    for (index, peer) in referral_peers.iter().enumerate() {
        let request = wait_request(peer).await;
        let reply = Message {
            transaction_id: request.transaction_id,
            version: None,
            requester_ip: None,
            read_only: false,
            message_type: MessageType::Response(ResponseSpecific::NoValues(
                NoValuesResponseArguments {
                    responder_id: Id::from([0x40 + index as u8; 20]),
                    token: vec![9, 8].into_boxed_slice(),
                    nodes: None,
                },
            )),
        };
        answer(peer, &mut actor, reply).await;
    }
    assert!(
        actor.core.routing_table.size() >= 16,
        "the table reached the release threshold with every candidate visited"
    );
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    assert!(
        !actor.owned_reseed_parked(&walk_target),
        "a threshold table with no unvisited candidate never parks"
    );
    assert_eq!(
        actor.owned_walk_operation(&walk_target),
        None,
        "the walk is retired in the same tick"
    );
    for (index, peer) in referral_peers.iter().enumerate() {
        assert!(quiet(peer), "visited endpoint {index} is never asked again");
    }
    assert!(quiet(&bootstrap), "the bootstrap is never asked again");
    let completion = wait_completion(charged).await;
    assert!(completion.items().is_empty());
    drop((bootstrap, referral_peers, actor));
}

/// With no other work but one newly eligible table node, the ready empty completion
/// offers inline in the same tick: the offered round keeps the same operation running,
/// the walk stays installed, unparked and not done, and no completion is delivered.
#[tokio::test]
async fn empty_finish_with_one_new_node_offers_in_the_same_tick_without_parking() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (holder, holder_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let walk_target = target(12);
    let charged = admit_reseed(&mut actor, 12);
    let waiter = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    answer(&bootstrap, &mut actor, empty_get_response(request.transaction_id)).await;
    assert!(
        actor
            .core
            .routing_table
            .add(Node::new(Id::from([0x40; 20]), holder_address)),
        "the holder joins the ordinary table"
    );
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    assert!(
        !actor.owned_reseed_parked(&walk_target),
        "a ready completion offers inline instead of parking"
    );
    assert!(
        !actor
            .core
            .iterative_queries
            .get(&walk_target)
            .expect("the offered walk continues")
            .is_done(&actor.socket),
        "the offered round keeps the walk unfinished"
    );
    assert!(
        !waiter.is_finished(),
        "no completion is delivered while the offered round runs"
    );
    actor.socket.flush_owned().await;
    let holder_request = wait_request(&holder).await;
    assert_eq!(get_target(&holder_request), Some(walk_target));
    drop((waiter, holder, actor));
}

/// With another active non-parked query the empty completion is not ready, so it
/// parks; while nothing changes, serving the parks again is a no-op: the walk stays
/// parked, unfinished, and no offer is made.
#[tokio::test]
async fn another_active_query_parks_the_walk_and_unchanged_service_is_a_no_op() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let walk_target = target(13);
    let charged = admit_reseed(&mut actor, 13);
    let waiter = tokio::spawn(async move { charged.await });
    let other = admit_plain(&mut actor, target(31));
    actor.socket.flush_owned().await;
    let mut walk_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(walk_target) {
            walk_request = Some(request);
        }
    }
    answer(
        &bootstrap,
        &mut actor,
        empty_get_response(walk_request.expect("walk request").transaction_id),
    )
    .await;
    keep_busy(&mut actor, &target(31), referred_address);
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    assert!(actor.owned_reseed_parked(&walk_target), "active other work parks the walk");
    actor.service_owned_reseed_parks(tokio::time::Instant::now());
    assert!(
        actor.owned_reseed_parked(&walk_target),
        "an unchanged service pass keeps the park"
    );
    assert!(
        actor.core.iterative_queries.contains_key(&walk_target),
        "the parked walk stays installed"
    );
    assert!(!waiter.is_finished(), "a parked walk delivers nothing");
    assert!(quiet(&bootstrap), "an unchanged service pass makes no offer");
    drop((waiter, other, actor));
}

/// With another active query but the walk-creation + 10 s window elapsed while the
/// original deadline remains future, the completion offers inline at once and never
/// parks.
#[tokio::test]
async fn elapsed_entry_window_with_future_deadline_offers_inline_without_parking() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (holder, holder_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let walk_target = target(14);
    let other_target = target(31);
    let charged = admit_reseed(&mut actor, 14);
    let waiter = tokio::spawn(async move { charged.await });
    let other = admit_plain(&mut actor, other_target);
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
        Some(other_target),
        "the second GET is the other query's bootstrap"
    );
    assert!(
        actor
            .core
            .routing_table
            .add(Node::new(Id::from([0x41; 20]), holder_address)),
        "the holder joins the ordinary table"
    );
    // The other query's bootstrap request is left unanswered. An unvisited candidate keeps
    // that query working whatever the real-time expiry of its request, so the cutoff, and
    // not drained work, is what releases the walk.
    answer(
        &bootstrap,
        &mut actor,
        empty_get_response(walk_request.expect("walk request").transaction_id),
    )
    .await;
    actor
        .core
        .iterative_queries
        .get_mut(&other_target)
        .expect("the other query is installed")
        .add_candidate(Node::new(Id::from([0x61; 20]), referred_address));
    tokio::time::advance(Duration::from_secs(10)).await;
    pin_round_jitter(&mut actor, &walk_target);
    pin_round_jitter(&mut actor, &other_target);
    actor.tick_owned();
    assert!(
        !actor.owned_reseed_parked(&walk_target),
        "an elapsed entry window offers inline instead of parking"
    );
    assert!(
        !actor
            .core
            .iterative_queries
            .get(&walk_target)
            .expect("the offered walk continues")
            .is_done(&actor.socket),
        "the offered round keeps the walk unfinished"
    );
    assert!(
        !actor
            .core
            .iterative_queries
            .get(&other_target)
            .expect("the other query keeps working")
            .is_done(&actor.socket),
        "the non-walk query stays in flight across the cutoff"
    );
    assert!(!waiter.is_finished(), "no completion rides the inline offer");
    actor.socket.flush_owned().await;
    let holder_request = wait_request(&holder).await;
    assert_eq!(get_target(&holder_request), Some(walk_target));
    drop((waiter, other, holder, actor));
}

/// Repeated ticks over a parked walk leave it parked, installed, and unfinished:
/// the park rides the tick without any state change or offer.
#[tokio::test]
async fn repeated_ticks_leave_a_parked_walk_parked_and_unfinished() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let walk_target = target(15);
    let charged = admit_reseed(&mut actor, 15);
    let waiter = tokio::spawn(async move { charged.await });
    let other = admit_plain(&mut actor, target(31));
    actor.socket.flush_owned().await;
    let mut walk_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(walk_target) {
            walk_request = Some(request);
        }
    }
    answer(
        &bootstrap,
        &mut actor,
        empty_get_response(walk_request.expect("walk request").transaction_id),
    )
    .await;
    keep_busy(&mut actor, &target(31), referred_address);
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    assert!(actor.owned_reseed_parked(&walk_target));
    for _ in 0..3 {
        actor.tick_owned();
        assert!(
            actor.owned_reseed_parked(&walk_target),
            "repeated ticks keep the park"
        );
        assert!(
            actor.core.iterative_queries.contains_key(&walk_target),
            "the parked walk stays installed"
        );
        assert!(!waiter.is_finished(), "the parked walk stays unfinished");
    }
    assert!(quiet(&bootstrap), "repeated parked ticks make no offer");
    drop((waiter, other, actor));
}

/// A cancelled waiter releases the park and the operation; the second active query
/// keeps the completion from being ready, so the park is what the cancellation
/// releases.
#[tokio::test]
async fn cancelled_waiter_releases_the_park_and_the_operation() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let walk_target = target(4);
    let charged = admit_reseed(&mut actor, 4);
    let other = admit_plain(&mut actor, target(31));
    actor.socket.flush_owned().await;
    let mut walk_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(walk_target) {
            walk_request = Some(request);
        }
    }
    answer(
        &bootstrap,
        &mut actor,
        empty_get_response(walk_request.expect("walk request").transaction_id),
    )
    .await;
    keep_busy(&mut actor, &target(31), referred_address);
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    assert!(actor.owned_reseed_parked(&walk_target));
    drop(charged);
    actor.tick_owned();
    assert!(!actor.owned_reseed_parked(&walk_target));
    assert_eq!(actor.owned_walk_operation(&walk_target), None);
    drop(other);
}

/// A joining PUT releases the parked walk at once; the second active query is what
/// makes the empty completion park in the first place.
#[tokio::test]
async fn joining_put_releases_the_parked_walk_at_once() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let put_record = item(b"joined put");
    let other = admit_plain(&mut actor, target(31));
    let target = item_target(&put_record);
    let charged = admit_reseed_target(&mut actor, target);
    let waiter = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    let mut walk_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(target) {
            walk_request = Some(request);
        }
    }
    answer(
        &bootstrap,
        &mut actor,
        empty_get_response(walk_request.expect("walk request").transaction_id),
    )
    .await;
    keep_busy(&mut actor, &super::reseed_tests::target(31), referred_address);
    pin_round_jitter(&mut actor, &target);
    actor.tick_owned();
    assert!(actor.owned_reseed_parked(&target));

    let budget = actor.owned_request_budget();
    let (reply, mut reply_rx) = oneshot::channel();
    let (cleanup, _cleanup_rx) = oneshot::channel();
    let (cancel, cancel_rx) = oneshot::channel();
    let now = tokio::time::Instant::now();
    actor.owned_put_admission_until(
        target,
        put_record,
        reply,
        cleanup,
        cancel_rx,
        now + Duration::from_secs(300),
        budget.acquire().expect("request budget"),
    );
    actor.maintain_owned_puts_at(now);
    let charged_put = reply_rx
        .try_recv()
        .expect("PUT admitted")
        .expect("PUT admission succeeded");
    assert!(
        actor.owned_put_joins_active_walk_for_test(&target),
        "the PUT joined the active walk"
    );
    assert!(
        !actor.owned_reseed_parked(&target),
        "the PUT join releases the park at once"
    );
    pin_round_jitter(&mut actor, &target);
    actor.tick_owned();
    let completion = tokio::time::timeout(Duration::from_secs(5), waiter).await
        .expect("completion joins").expect("waiter task joins").expect("original empty result").expect("resolve succeeds");
    assert!(completion.items().is_empty());
    drop((charged_put, cancel, other, actor));
}

/// With no routing-table growth and a second active query keeping the walk not
/// ready, the park returns the original empty result at its bound:
/// min(original deadline, walk creation + 10 s). The first branch holds the
/// response for 3 s after walk creation, so the park is decided at creation + 3 s
/// and must expire 7 s later — not 10 s after the park (old, late-origin behavior).
/// A second parked operation whose ORIGINAL deadline is strictly earlier than
/// walk creation + 10 s instead expires at that deadline and the waiter receives
/// `ResourceError::DeadlineExceeded` with the park and the operation cleaned up.
#[tokio::test]
async fn park_without_growth_returns_the_original_empty_result_at_the_bound() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let other = admit_plain(&mut actor, target(30));
    let charged = admit_reseed(&mut actor, 3);
    actor.socket.flush_owned().await;
    let mut record_request = None;
    let mut other_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(target(3)) {
            record_request = Some(request);
        } else {
            other_request = Some(request);
        }
    }
    let other_reply = referral_get_response(
        other_request.expect("other request").transaction_id,
        &Node::new(Id::from([0x60; 20]), referred_address),
    );
    answer(&bootstrap, &mut actor, other_reply).await;
    let record_reply = empty_get_response(record_request.expect("record request").transaction_id);
    answer(&bootstrap, &mut actor, record_reply).await;
    tokio::time::advance(Duration::from_secs(3)).await;
    pin_round_jitter(&mut actor, &target(3));
    actor.tick_owned();
    assert!(actor.owned_reseed_parked(&target(3)));
    tokio::time::advance(Duration::from_secs(6)).await;
    actor.tick_owned();
    assert!(actor.owned_reseed_parked(&target(3)), "cutoff is walk creation + 10 s, not park + 10 s");
    tokio::time::advance(Duration::from_secs(1)).await;
    actor.tick_owned();
    assert!(!actor.owned_reseed_parked(&target(3)));
    let completion = wait_completion(charged).await;
    assert!(completion.items().is_empty());
    drop(other);

    let other = admit_plain(&mut actor, target(31));
    let charged = admit_mode(&mut actor, target(3), Duration::from_secs(4), true);
    actor.socket.flush_owned().await;
    let mut walk_request = None;
    let mut other_request = None;
    for _ in 0..2 {
        let request = wait_request(&bootstrap).await;
        if get_target(&request) == Some(target(3)) {
            walk_request = Some(request);
        } else {
            other_request = Some(request);
        }
    }
    let other_reply = referral_get_response(
        other_request.expect("other request").transaction_id,
        &Node::new(Id::from([0x61; 20]), referred_address),
    );
    answer(&bootstrap, &mut actor, other_reply).await;
    let record_reply = empty_get_response(walk_request.expect("walk request").transaction_id);
    answer(&bootstrap, &mut actor, record_reply).await;
    pin_round_jitter(&mut actor, &target(3));
    actor.tick_owned();
    assert!(actor.owned_reseed_parked(&target(3)));
    tokio::time::advance(Duration::from_secs(4)).await;
    actor.tick_owned();
    assert!(!actor.owned_reseed_parked(&target(3)), "the park is released");
    let error = tokio::time::timeout(Duration::from_secs(5), charged).await
        .expect("completion joins").expect("result receiver stays joined").expect_err("waiter receives the original deadline error");
    assert!(matches!(error, ResourceError::DeadlineExceeded));
    assert_eq!(actor.owned_walk_operation(&target(3)), None);
    drop(other);
}
