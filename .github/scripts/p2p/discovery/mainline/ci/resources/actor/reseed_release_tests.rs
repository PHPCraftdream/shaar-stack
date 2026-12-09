// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Conditional re-seed of a still-open GET, release side: inline offer, park, cutoff, repeats.
//! Every scenario runs key-on through an injected fixture tracker with an explicit fixed
//! test key and private counters, so the expectations are unconditional and env-independent.

use std::time::Duration;

use tokio::sync::oneshot;

use super::Actor;
use super::reseed_tests::{
    actor, admit_mode, admit_plain, admit_reseed, admit_reseed_target, answer, captured_peer,
    decisions_of, empty_get_response, get_target, item, item_target, pin_round_jitter, quiet,
    assert_reseed_trace, referral_get_response, reply_outcomes, target, traced_actor,
    wait_completion, wait_request,
};
use crate::common::{
    FindNodeResponseArguments, Id, Message, MessageType, NoValuesResponseArguments, Node,
    ResponseSpecific,
};
use crate::resource::ResourceError;

/// Keeps the competing query working whatever the real-time expiry of its request.
fn keep_busy(actor: &mut Actor, other_target: &Id, address: std::net::SocketAddrV4) {
    actor
        .core
        .iterative_queries
        .get_mut(other_target)
        .expect("the competing query is installed")
        .add_candidate(Node::new(Id::from([0x62; 20]), address));
}

/// No other work and no new nodes: the completion offers inline, never parked.
#[tokio::test]
async fn empty_finish_without_other_work_or_new_nodes_completes_in_the_same_tick() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
    let walk_target = target(6);
    let charged = admit_reseed(&mut actor, 6);
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    assert_eq!(get_target(&request), Some(walk_target));
    answer(&bootstrap, &mut actor, empty_get_response(request.transaction_id)).await;
    pin_round_jitter(&mut actor, &walk_target);
    let events = decisions_of(|| actor.tick_owned());
    let expected = [("offered", "none", 0), ("skipped:no-new-address", "no-new-address", 0)];
    assert_reseed_trace(&events, &expected);
    assert!(!actor.owned_reseed_parked(&walk_target), "a ready empty completion never parks");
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

/// The table fills with every candidate visited, so the completion retires unparked.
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
    let mut actor = traced_actor(bootstrap_address);
    let charged = admit_reseed(&mut actor, 5);
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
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
    assert!(actor.core.routing_table.size() >= 16, "the table reached the release threshold");
    let rounds = u64::from(
        actor
            .owned_walk_rounds(&walk_target)
            .expect("the walk keeps its round counter"),
    );
    pin_round_jitter(&mut actor, &walk_target);
    // The offer leg runs even at a threshold table: every candidate is visited, so the
    // buffered pair names the walk's last admitted round, and the walk completes here.
    assert_reseed_trace(
        &decisions_of(|| actor.tick_owned()),
        &[
            ("offered", "none", rounds - 1),
            ("skipped:no-new-address", "no-new-address", rounds - 1),
        ],
    );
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

/// One newly eligible node: the completion offers inline, staying installed and unfinished.
#[tokio::test]
async fn empty_finish_with_one_new_node_offers_in_the_same_tick_without_parking() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (holder, holder_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
    let walk_target = target(12);
    let charged = admit_reseed(&mut actor, 12);
    let waiter = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    answer(&bootstrap, &mut actor, empty_get_response(request.transaction_id)).await;
    assert!(
        actor.core.routing_table.add(Node::new(Id::from([0x40; 20]), holder_address)),
        "the holder joins the ordinary table"
    );
    pin_round_jitter(&mut actor, &walk_target);
    // Buffered pair: the offer tick itself records nothing; the pair prints at finish.
    assert_reseed_trace(&decisions_of(|| actor.tick_owned()), &[]);
    assert!(!actor.owned_reseed_parked(&walk_target), "a ready completion offers inline");
    let query = actor.core.iterative_queries.get(&walk_target).expect("offered walk continues");
    assert!(!query.is_done(&actor.socket), "the offered round keeps the walk unfinished");
    assert!(!waiter.is_finished(), "no completion is delivered while the offered round runs");
    actor.socket.flush_owned().await;
    let holder_request = wait_request(&holder).await;
    assert_eq!(get_target(&holder_request), Some(walk_target));
    answer(&holder, &mut actor, empty_get_response(holder_request.transaction_id)).await;
    pin_round_jitter(&mut actor, &walk_target);
    assert_reseed_trace(
        &decisions_of(|| actor.tick_owned()),
        &[("offered", "none", 0), ("scheduled", "none", 1)],
    );
    drop((waiter, holder, actor));
}

/// Another active query parks the completion; parked ticks and service passes record nothing.
#[tokio::test]
async fn another_active_query_parks_the_walk_and_unchanged_service_is_a_no_op() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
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
    // The park decision stays buffered until the walk finishes; parked ticks record nothing.
    assert_eq!(
        actor.owned_walk_rounds(&walk_target),
        Some(1),
        "exactly one round was admitted, so every buffered decision names round 0"
    );
    assert_reseed_trace(&decisions_of(|| actor.tick_owned()), &[]);
    let unchanged = decisions_of(|| actor.service_owned_reseed_parks(tokio::time::Instant::now()));
    assert_reseed_trace(&unchanged, &[]);
    assert!(actor.owned_reseed_parked(&walk_target), "active other work parks the walk");
    assert!(actor.owned_reseed_parked(&walk_target), "an unchanged service pass keeps the park");
    assert!(
        actor.core.iterative_queries.contains_key(&walk_target),
        "the parked walk stays installed"
    );
    assert!(!waiter.is_finished(), "a parked walk delivers nothing");
    assert!(quiet(&bootstrap), "an unchanged service pass makes no offer");
    tokio::time::advance(Duration::from_secs(10)).await;
    let released = decisions_of(|| actor.tick_owned());
    assert!(!actor.owned_reseed_parked(&walk_target), "the cutoff releases the park");
    assert_reseed_trace(
        &released,
        &[
            ("parked", "none", 0),
            ("released", "cutoff", 0),
            ("offered", "none", 0),
            ("skipped:no-new-address", "no-new-address", 0),
        ],
    );
    // The release actually finishes the walk: a removed-without-finish post-offer path
    // would swallow the decisions and never deliver the completion.
    assert_eq!(
        actor.owned_walk_operation(&walk_target),
        None,
        "the released no-offer walk finishes in the same tick"
    );
    let completion = tokio::time::timeout(Duration::from_secs(5), waiter).await
        .expect("completion joins")
        .expect("waiter task joins").expect("original empty result").expect("resolve succeeds");
    assert!(completion.items().is_empty());
    assert!(quiet(&bootstrap), "a no-new-address cutoff release sends nothing");
    drop((other, actor));
}

/// The creation + 10 s window has elapsed but the deadline is future: offers inline, never parks.
#[tokio::test]
async fn elapsed_entry_window_with_future_deadline_offers_inline_without_parking() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (holder, holder_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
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
        actor.core.routing_table.add(Node::new(Id::from([0x41; 20]), holder_address)),
        "the holder joins the ordinary table"
    );
    // The other query's bootstrap request is left unanswered, keeping that query working.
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
    assert!(!actor.owned_reseed_parked(&walk_target), "an elapsed entry window offers inline");
    let query = actor.core.iterative_queries.get(&walk_target).expect("offered walk continues");
    assert!(!query.is_done(&actor.socket), "the offered round keeps the walk unfinished");
    let other_query = actor.core.iterative_queries.get(&other_target).expect("other query kept");
    assert!(!other_query.is_done(&actor.socket), "the non-walk query stays in flight");
    assert!(!waiter.is_finished(), "no completion rides the inline offer");
    actor.socket.flush_owned().await;
    let holder_request = wait_request(&holder).await;
    assert_eq!(get_target(&holder_request), Some(walk_target));
    drop((waiter, other, holder, actor));
}

/// Repeated ticks over a parked walk leave it parked, installed, and unfinished.
#[tokio::test]
async fn repeated_ticks_leave_a_parked_walk_parked_and_unfinished() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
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
        assert!(actor.owned_reseed_parked(&walk_target), "repeated ticks keep the park");
        assert!(
            actor.core.iterative_queries.contains_key(&walk_target),
            "the parked walk stays installed"
        );
        assert!(!waiter.is_finished(), "the parked walk stays unfinished");
    }
    assert!(quiet(&bootstrap), "repeated parked ticks make no offer");
    drop((waiter, other, actor));
}

/// A cancelled waiter releases the operation; the departed GET is dropped, not answered.
#[tokio::test]
async fn cancelled_waiter_releases_the_park_and_the_operation() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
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
    assert!(walk_request.is_some(), "the walk's bootstrap GET departed");
    keep_busy(&mut actor, &target(31), referred_address);
    // Cancel the waiter while the bootstrap GET is departed and unanswered, so the
    // cancellation records the outbound request as dropped rather than answered.
    drop(charged);
    let cancelled = decisions_of(|| actor.tick_owned());
    assert_reseed_trace(&cancelled, &[("skipped:cancellation", "cancellation", 0)]);
    assert_eq!(
        reply_outcomes(&cancelled),
        ["dropped"],
        "the cancelled-before-response GET records a dropped reply, not an open one"
    );
    assert!(!actor.owned_reseed_parked(&walk_target));
    assert_eq!(actor.owned_walk_operation(&walk_target), None);
    drop(other);
}

/// A joining PUT releases the parked walk at once; the second query forces the park.
#[tokio::test]
async fn joining_put_releases_the_parked_walk_at_once() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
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
    let reply = empty_get_response(walk_request.expect("walk request").transaction_id);
    answer(&bootstrap, &mut actor, reply).await;
    keep_busy(&mut actor, &super::reseed_tests::target(31), referred_address);
    pin_round_jitter(&mut actor, &target);
    actor.tick_owned();
    assert!(actor.owned_reseed_parked(&target));
    let operation = actor.owned_walk_operation(&target).expect("the walk has an operation");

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
    // The put-join release happens here, but the walk's decision log only prints at
    // finish, so the release pass itself records nothing yet (the pair prints below).
    assert_reseed_trace(&decisions_of(|| actor.maintain_owned_puts_at(now)), &[]);
    let charged_put = reply_rx
        .try_recv()
        .expect("PUT admitted")
        .expect("PUT admission succeeded");
    assert!(actor.owned_put_joins_active_walk_for_test(&target), "the PUT joined the active walk");
    assert!(!actor.owned_reseed_parked(&target), "the PUT join releases the park at once");
    pin_round_jitter(&mut actor, &target);
    // The real PUT release path emits the contract `released put-join` token; the walk
    // finishes here, printing the buffered park + release pair exactly.
    assert_reseed_trace(
        &decisions_of(|| actor.tick_owned()),
        &[("parked", "none", 0), ("released", "put-join", 0)],
    );
    let completion = tokio::time::timeout(Duration::from_secs(5), waiter).await
        .expect("completion joins")
        .expect("waiter task joins").expect("original empty result").expect("resolve succeeds");
    assert!(completion.items().is_empty());
    // Finding 6: the GET finish retires the per-walk trace metadata unconditionally,
    // while the active shared PUT keeps the operation itself live. Mutating either
    // half of that split must fail this exact pair.
    assert_eq!(
        actor.owned_walk_operation(&target),
        Some(operation),
        "the active PUT retains the operation after the GET completes"
    );
    assert!(
        !actor.owned_reseed_trace_traced_for_test(operation),
        "the GET completion retires the trace metadata while the PUT keeps the operation"
    );
    drop((charged_put, cancel, other, actor));
}

/// The park returns the original empty result at min(deadline, creation + 10 s); expires there.
#[tokio::test]
async fn park_without_growth_returns_the_original_empty_result_at_the_bound() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (_referred, referred_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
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
    // The park decision stays buffered until the finish; an unchanged parked tick records none.
    decisions_of(|| actor.tick_owned());
    assert!(actor.owned_reseed_parked(&target(3)));
    tokio::time::advance(Duration::from_secs(6)).await;
    assert_reseed_trace(&decisions_of(|| actor.tick_owned()), &[]);
    assert!(
        actor.owned_reseed_parked(&target(3)),
        "cutoff is walk creation + 10 s, not park + 10 s"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let released = decisions_of(|| actor.tick_owned());
    assert!(!actor.owned_reseed_parked(&target(3)), "the cutoff releases the park");
    assert_reseed_trace(
        &released,
        &[
            ("parked", "none", 0),
            ("released", "cutoff", 0),
            ("offered", "none", 0),
            ("skipped:no-new-address", "no-new-address", 0),
        ],
    );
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
        .expect("completion joins").expect("result receiver stays joined")
        .expect_err("waiter receives the original deadline error");
    assert!(matches!(error, ResourceError::DeadlineExceeded));
    assert_eq!(actor.owned_walk_operation(&target(3)), None);
    drop(other);
}

/// A key-on (explicit isolated fixture tracker, no env mutation) and a key-off actor run
/// the identical loopback re-seed scenario, including the offer leg: both send the same
/// packets — one bootstrap GET, then exactly one offer-leg GET to the holder — with the
/// same content semantics. Comparison is by decoded request kind and target, never by
/// raw transaction id (finding 3).
#[tokio::test]
async fn traced_and_key_off_actors_send_equivalent_reseed_packets() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (on_bootstrap, on_bootstrap_address) = captured_peer();
    let (on_holder, on_holder_address) = captured_peer();
    let (off_bootstrap, off_bootstrap_address) = captured_peer();
    let (off_holder, off_holder_address) = captured_peer();
    let walk_target = target(21);
    let mut on = traced_actor(on_bootstrap_address);
    let mut off = actor(off_bootstrap_address);
    let on_charged = admit_reseed(&mut on, 21);
    let off_charged = admit_reseed(&mut off, 21);
    on.socket.flush_owned().await;
    off.socket.flush_owned().await;
    let on_request = wait_request(&on_bootstrap).await;
    let off_request = wait_request(&off_bootstrap).await;
    assert_eq!(get_target(&on_request), Some(walk_target));
    assert_eq!(get_target(&off_request), Some(walk_target));
    answer(&on_bootstrap, &mut on, empty_get_response(on_request.transaction_id)).await;
    answer(&off_bootstrap, &mut off, empty_get_response(off_request.transaction_id)).await;
    assert!(on.core.routing_table.add(Node::new(Id::from([0x44; 20]), on_holder_address)));
    assert!(off.core.routing_table.add(Node::new(Id::from([0x44; 20]), off_holder_address)));
    pin_round_jitter(&mut on, &walk_target);
    pin_round_jitter(&mut off, &walk_target);
    // The offer decisions are buffered on both sides: neither offer tick prints any.
    assert_reseed_trace(&decisions_of(|| on.tick_owned()), &[]);
    assert_reseed_trace(&decisions_of(|| off.tick_owned()), &[]);
    on.socket.flush_owned().await;
    off.socket.flush_owned().await;
    // The offer leg: exactly one further GET per actor, aimed at the holder.
    let on_offer = wait_request(&on_holder).await;
    let off_offer = wait_request(&off_holder).await;
    assert_eq!(get_target(&on_offer), Some(walk_target), "traced offer leg");
    assert_eq!(get_target(&off_offer), Some(walk_target), "key-off offer leg");
    // Packet equivalence by the captured datagrams, never outbox occupancy: each scenario
    // actually departed one bootstrap GET and one offer GET (both received above); the
    // quiet assertions prove there is no extra departure.
    let on_offer_bytes = on_offer.to_bytes().expect("encode traced offer");
    let off_offer_bytes = off_offer.to_bytes().expect("encode key-off offer");
    assert_eq!(
        on_offer_bytes.len(),
        off_offer_bytes.len(),
        "the two offer legs encode to the same length"
    );
    assert_eq!(
        (
            usize::from(quiet(&on_holder)),
            usize::from(quiet(&off_holder)),
        ),
        (1, 1),
        "each actor departs exactly its bootstrap GET plus one offer, no extra packet"
    );
    assert!(quiet(&on_bootstrap), "traced never re-asks the bootstrap");
    assert!(quiet(&off_bootstrap), "key-off never re-asks the bootstrap");
    // The key-off actor has no tracker and records nothing; the traced actor buffered
    // the same decisions on its private fixture counters.
    assert_eq!(
        off.socket.owned_test_walk_counts(),
        None,
        "the key-off actor has no tracker"
    );
    assert!(on.socket.owned_test_walk_counts().is_some(), "the traced actor tracks");
    // The traced walk finishes on the answered offer round and prints its buffered
    // ordered decisions; the key-off actor runs the same finishing tick, silently.
    answer(&on_holder, &mut on, empty_get_response(on_offer.transaction_id)).await;
    answer(&off_holder, &mut off, empty_get_response(off_offer.transaction_id)).await;
    pin_round_jitter(&mut on, &walk_target);
    pin_round_jitter(&mut off, &walk_target);
    let on_events = decisions_of(|| on.tick_owned());
    assert_reseed_trace(
        &on_events,
        &[("offered", "none", 0), ("scheduled", "none", 1)],
    );
    assert_reseed_trace(&decisions_of(|| off.tick_owned()), &[]);
    assert!(wait_completion(on_charged).await.items().is_empty());
    assert!(wait_completion(off_charged).await.items().is_empty());
    assert_eq!(on.owned_walk_operation(&walk_target), None);
    assert_eq!(off.owned_walk_operation(&walk_target), None);
    drop((on_bootstrap, on_holder, off_bootstrap, off_holder, on, off));
}

/// Forced nonzero jitter defers the offer; all three decisions print at the finish.
#[tokio::test]
async fn unpinned_jitter_defers_the_offer_until_the_scheduled_round() {
    let _clock = super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (holder, holder_address) = captured_peer();
    let mut actor = traced_actor(bootstrap_address);
    let walk_target = target(18);
    let charged = admit_reseed(&mut actor, 18);
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    answer(&bootstrap, &mut actor, empty_get_response(request.transaction_id)).await;
    assert!(actor.core.routing_table.add(Node::new(Id::from([0x42; 20]), holder_address)));
    let operation = actor
        .owned_walk_operation(&walk_target)
        .expect("walk operation");
    let rounds_before = actor.socket.owned_get_rounds(operation);
    assert_eq!(
        rounds_before, 1,
        "the bootstrap round was admitted before the offer"
    );
    if let Some(query) = actor.core.iterative_queries.get_mut(&walk_target) {
        query.set_owned_next_jitter(100);
    }
    decisions_of(|| actor.tick_owned());
    actor.tick_owned();
    assert!(
        actor.owned_walk_operation(&walk_target).is_some(),
        "the deferred walk stays installed"
    );
    assert_eq!(
        actor.socket.owned_get_rounds(operation),
        rounds_before,
        "the deferred offer admits no round"
    );
    tokio::time::advance(Duration::from_millis(100)).await;
    actor.tick_owned();
    actor.socket.flush_owned().await;
    let holder_request = wait_request(&holder).await;
    answer(&holder, &mut actor, empty_get_response(holder_request.transaction_id)).await;
    assert_eq!(
        actor.socket.owned_get_rounds(operation),
        rounds_before + 1,
        "the scheduled tick admits exactly one more round"
    );
    let finished = decisions_of(|| actor.tick_owned());
    assert_reseed_trace(
        &finished,
        &[("offered", "none", 0), ("deferred", "none", 0), ("scheduled", "none", 1)],
    );
    drop((charged, holder, actor));
}
