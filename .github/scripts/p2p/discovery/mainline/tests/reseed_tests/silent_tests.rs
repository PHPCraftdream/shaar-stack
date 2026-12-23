// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Silent rounds of a record GET (asked again, twice per walk) and the hand-over of a walk
//! that holds a record at its deadline.

use std::net::SocketAddrV4;
use std::time::Duration;

use crate::actor::Actor;
use crate::common::{
    ErrorSpecific, Id, Message, MessageType, MutableItem, Node, PutImmutableRequestArguments,
    PutRequestSpecific, ResponseSpecific,
};
use crate::resource::{FreshnessHint, RequestReply, ResourceError};

use super::{
    actor, admit_mode, admit_plain, answer, captured_peer, captured_peers, empty_get_response,
    get_target, item, item_target, pin_round_jitter, quiet, record_get_response,
    referral_get_response, referral_nodes_response, target, wait_completion, wait_request,
};

fn node(seed: u8, address: SocketAddrV4) -> Node {
    Node::new(Id::from([seed; 20]), address)
}

/// Runs one actor tick with no jitter and sends what it queued.
async fn step(owner: &mut Actor, walk: &Id) {
    pin_round_jitter(owner, walk);
    owner.tick_owned();
    owner.socket.flush_owned().await;
}

/// Lets the request run out of time and ticks.
async fn drop_reply(owner: &mut Actor, walk: &Id, request: &Message) {
    owner
        .socket
        .set_owned_request_age(request.transaction_id, Duration::from_secs(10));
    step(owner, walk).await;
}

/// The only reply of the round that asks the holder is lost: the same walk asks it again and
/// finds the record, and the late first reply is ignored.
#[tokio::test]
async fn a_silent_holder_round_is_repeated_and_the_same_walk_finds_the_record() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (holder, holder_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let record = item(b"silent round");
    let walk = item_target(&record);
    let charged = admit_plain(&mut owner, walk);
    owner.socket.flush_owned().await;
    let first = wait_request(&bootstrap).await;
    let referral = referral_get_response(first.transaction_id, &node(0xA1, holder_address));
    answer(&bootstrap, &mut owner, referral).await;
    step(&mut owner, &walk).await;
    let lost = wait_request(&holder).await;
    let operation = owner.owned_walk_operation(&walk).expect("walk operation");
    drop_reply(&mut owner, &walk, &lost).await;
    let again = wait_request(&holder).await;
    assert_eq!(get_target(&again), Some(walk));
    assert_ne!(again.transaction_id, lost.transaction_id);
    assert_eq!(owner.owned_walk_operation(&walk), Some(operation));
    assert_eq!(
        owner.owned_walk_rounds(&walk),
        Some(2),
        "a repeat uses no round"
    );

    let late = record_get_response(lost.transaction_id, &record);
    holder
        .send_to(&late.to_bytes().expect("encode"), owner.socket.local_addr())
        .await
        .expect("send late reply");
    assert!(
        owner.socket.recv_from().await.is_none(),
        "late reply is dropped"
    );

    let reply = record_get_response(again.transaction_id, &record);
    answer(&holder, &mut owner, reply).await;
    step(&mut owner, &walk).await;
    assert_eq!(wait_completion(charged).await.items().len(), 1);
    assert!(quiet(&bootstrap) && quiet(&holder));
}

#[tokio::test]
async fn a_partly_answered_round_is_not_repeated() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(2);
    let mut owner = actor(bootstrap_address);
    let walk = target(61);
    let charged = admit_plain(&mut owner, walk);
    owner.socket.flush_owned().await;
    let first = wait_request(&bootstrap).await;
    let nodes = [node(0xA1, addresses[0]), node(0xA2, addresses[1])];
    let referral = referral_nodes_response(first.transaction_id, &nodes);
    answer(&bootstrap, &mut owner, referral).await;
    step(&mut owner, &walk).await;
    let answered = wait_request(&peers[0]).await;
    let lost = wait_request(&peers[1]).await;
    answer(
        &peers[0],
        &mut owner,
        empty_get_response(answered.transaction_id),
    )
    .await;
    drop_reply(&mut owner, &walk, &lost).await;
    assert!(wait_completion(charged).await.items().is_empty());
    assert!(quiet(&peers[0]) && quiet(&peers[1]));
}

/// A dead network: the first ask and two repeats, then nothing is left to ask.
#[tokio::test]
async fn a_dead_network_is_asked_three_times_and_the_walk_ends() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let walk = target(62);
    let charged = admit_plain(&mut owner, walk);
    owner.socket.flush_owned().await;
    for _ in 0..3 {
        let request = wait_request(&bootstrap).await;
        assert_eq!(owner.owned_walk_rounds(&walk), Some(1));
        drop_reply(&mut owner, &walk, &request).await;
    }
    assert_eq!(owner.owned_walk_operation(&walk), None);
    assert!(
        quiet(&bootstrap),
        "a walk of one node sends exactly three requests"
    );
    assert!(wait_completion(charged).await.items().is_empty());
}

/// Both repeats are spent over two rounds; the next silent round is an ordinary one.
#[tokio::test]
async fn the_repeat_budget_belongs_to_the_walk() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (holder, holder_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let walk = target(63);
    let charged = admit_plain(&mut owner, walk);
    owner.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    drop_reply(&mut owner, &walk, &request).await;
    let request = wait_request(&bootstrap).await;
    let referral = referral_get_response(request.transaction_id, &node(0xA1, holder_address));
    answer(&bootstrap, &mut owner, referral).await;
    step(&mut owner, &walk).await;
    for _ in 0..2 {
        let request = wait_request(&holder).await;
        drop_reply(&mut owner, &walk, &request).await;
    }
    assert_eq!(owner.owned_walk_operation(&walk), None);
    assert!(quiet(&bootstrap) && quiet(&holder));
    assert!(wait_completion(charged).await.items().is_empty());
}

#[tokio::test]
async fn a_silent_last_round_is_still_repeated() {
    let (peers, addresses) = captured_peers(6);
    let mut owner = actor(addresses[0]);
    let record = item(b"sixth round");
    let walk = item_target(&record);
    let charged = admit_plain(&mut owner, walk);
    owner.socket.flush_owned().await;
    for round in 0..5_usize {
        let request = wait_request(&peers[round]).await;
        let next = node(0xA1 + round as u8, addresses[round + 1]);
        let referral = referral_get_response(request.transaction_id, &next);
        answer(&peers[round], &mut owner, referral).await;
        step(&mut owner, &walk).await;
    }
    let lost = wait_request(&peers[5]).await;
    assert_eq!(owner.owned_walk_rounds(&walk), Some(6));
    drop_reply(&mut owner, &walk, &lost).await;
    let again = wait_request(&peers[5]).await;
    assert_eq!(owner.owned_walk_rounds(&walk), Some(6));
    let reply = record_get_response(again.transaction_id, &record);
    answer(&peers[5], &mut owner, reply).await;
    step(&mut owner, &walk).await;
    assert_eq!(wait_completion(charged).await.items().len(), 1);
}

/// The flag comes from the actor tick that sees the PUT, not from the test.
#[tokio::test]
async fn a_publication_walk_repeats_no_silent_round() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let walk = target(64);
    let request = PutRequestSpecific::PutImmutable(PutImmutableRequestArguments {
        target: walk,
        v: vec![1, 2, 3].into_boxed_slice(),
    });
    owner.owned_put(request, None).expect("owned PUT admitted");
    owner.socket.flush_owned().await;
    let lost = wait_request(&bootstrap).await;
    assert_eq!(get_target(&lost), Some(walk));
    drop_reply(&mut owner, &walk, &lost).await;
    assert!(!owner.owned_walk_active(&walk));
    assert!(quiet(&bootstrap));
}

#[tokio::test]
async fn an_error_reply_counts_as_an_answer() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let walk = target(65);
    let charged = admit_plain(&mut owner, walk);
    owner.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    let error = Message {
        transaction_id: request.transaction_id,
        version: None,
        requester_ip: None,
        read_only: false,
        message_type: MessageType::Error(ErrorSpecific {
            code: 201,
            description: "fixture error".to_owned(),
        }),
    };
    answer(&bootstrap, &mut owner, error).await;
    step(&mut owner, &walk).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    assert!(quiet(&bootstrap));
    assert!(wait_completion(charged).await.items().is_empty());
}

/// Six rounds do not fit three seconds, so no repeat is started.
#[tokio::test]
async fn a_repeat_that_leaves_no_time_is_not_started() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let walk = target(66);
    let charged = admit_mode(&mut owner, walk, Duration::from_secs(3), false);
    owner.socket.flush_owned().await;
    let lost = wait_request(&bootstrap).await;
    drop_reply(&mut owner, &walk, &lost).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    assert!(quiet(&bootstrap));
    assert!(wait_completion(charged).await.items().is_empty());
}

#[tokio::test]
async fn a_reseed_still_follows_the_repeats_on_a_silent_referral() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (silent, silent_address) = captured_peer();
    let (holder, holder_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let record = item(b"reseed after repeats");
    let walk = item_target(&record);
    let charged = admit_mode(&mut owner, walk, Duration::from_secs(30), true);
    owner.socket.flush_owned().await;
    let first = wait_request(&bootstrap).await;
    let referral = referral_get_response(first.transaction_id, &node(0xA1, silent_address));
    answer(&bootstrap, &mut owner, referral).await;
    step(&mut owner, &walk).await;
    for _ in 0..2 {
        let lost = wait_request(&silent).await;
        drop_reply(&mut owner, &walk, &lost).await;
    }
    let last = wait_request(&silent).await;
    assert!(owner.core.routing_table.add(node(0x44, holder_address)));
    drop_reply(&mut owner, &walk, &last).await;
    let offered = wait_request(&holder).await;
    assert_eq!(get_target(&offered), Some(walk));
    let reply = record_get_response(offered.transaction_id, &record);
    answer(&holder, &mut owner, reply).await;
    step(&mut owner, &walk).await;
    assert_eq!(wait_completion(charged).await.items().len(), 1);
    assert!(quiet(&silent));
}

/// A walk that holds an item repeats nothing, with or without a freshness hint.
#[tokio::test]
async fn a_silent_round_after_a_fresh_item_is_not_repeated() {
    let hint = FreshnessHint::new(|_: &crate::common::MutableItem| true);
    silent_round_after_an_item(Some(hint)).await;
}

#[tokio::test]
async fn a_silent_round_after_an_unhinted_item_is_not_repeated() {
    silent_round_after_an_item(None).await;
}

async fn silent_round_after_an_item(hint: Option<FreshnessHint>) {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (other, other_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let record = item(b"fresh then silent");
    let walk = item_target(&record);
    let budget = owner.owned_request_budget();
    let (sender, mut ready) = tokio::sync::oneshot::channel();
    owner.owned_admission_until_hinted(
        walk,
        sender,
        tokio::time::Instant::now() + Duration::from_secs(30),
        budget.acquire().expect("request budget"),
        hint,
    );
    let RequestReply::Ready(charged) = ready.try_recv().expect("admission reply") else {
        panic!("free-capacity admission answered ready");
    };
    owner.socket.flush_owned().await;
    let first = wait_request(&bootstrap).await;
    let mut found = record_get_response(first.transaction_id, &record);
    if let MessageType::Response(ResponseSpecific::GetMutable(arguments)) = &mut found.message_type
    {
        arguments.nodes = Some(vec![node(0xA1, other_address)].into_boxed_slice());
    }
    answer(&bootstrap, &mut owner, found).await;
    step(&mut owner, &walk).await;
    let lost = wait_request(&other).await;
    drop_reply(&mut owner, &walk, &lost).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    assert!(quiet(&other));
    assert_eq!(wait_completion(charged).await.items().len(), 1);
}

/// The bootstrap refers to `other`, with `found` beside the referral; `other` stays silent.
/// Its request (900 ms at least) outlives the 800 ms walks of these cases.
async fn ask_the_silent_node(
    owner: &mut Actor,
    walk: &Id,
    bootstrap: &tokio::net::UdpSocket,
    other: (&tokio::net::UdpSocket, SocketAddrV4),
    found: Option<&MutableItem>,
) {
    let first = wait_request(bootstrap).await;
    let next = node(0xA1, other.1);
    let mut reply = match found {
        Some(record) => record_get_response(first.transaction_id, record),
        None => referral_get_response(first.transaction_id, &next),
    };
    if let MessageType::Response(ResponseSpecific::GetMutable(arguments)) = &mut reply.message_type
    {
        arguments.nodes = Some(vec![next].into_boxed_slice());
    }
    answer(bootstrap, owner, reply).await;
    step(owner, walk).await;
    wait_request(other.0).await;
}

async fn advance_and_step(owner: &mut Actor, walk: &Id, millis: u64) {
    tokio::time::advance(Duration::from_millis(millis)).await;
    step(owner, walk).await;
}

#[tokio::test]
async fn a_walk_holding_a_record_hands_it_over_before_the_deadline() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (other, other_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let record = item(b"held at the deadline");
    let walk = item_target(&record);
    let start = tokio::time::Instant::now();
    let charged = admit_mode(&mut owner, walk, Duration::from_millis(800), false);
    owner.socket.flush_owned().await;
    let other = (&other, other_address);
    ask_the_silent_node(&mut owner, &walk, &bootstrap, other, Some(&record)).await;
    assert!(owner.owned_walk_active(&walk), "not handed over early");
    let wake = owner.owned_next_deadline().expect("armed wake");
    assert!(wake <= start + Duration::from_millis(550));
    advance_and_step(&mut owner, &walk, 560).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    let done = wait_completion(charged).await;
    assert!(done.is_partial() && done.network_completed());
    assert_eq!(done.items().len(), 1);
}

#[tokio::test]
async fn a_walk_holding_nothing_at_the_deadline_expires() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (other, other_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let walk = target(67);
    let charged = admit_mode(&mut owner, walk, Duration::from_millis(800), false);
    owner.socket.flush_owned().await;
    let other = (&other, other_address);
    ask_the_silent_node(&mut owner, &walk, &bootstrap, other, None).await;
    advance_and_step(&mut owner, &walk, 560).await;
    assert!(owner.owned_walk_active(&walk));
    advance_and_step(&mut owner, &walk, 250).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    let reply = charged.await.expect("waiter is answered");
    assert!(matches!(reply, Err(ResourceError::DeadlineExceeded)));
}

/// The walk is also a PUT's sequence read: a waiter that shares it gets no partial result.
#[tokio::test]
async fn a_publication_walk_holding_a_record_is_not_handed_over() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (other, other_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let record = item(b"held by a publisher");
    let walk = item_target(&record);
    let request = PutRequestSpecific::PutImmutable(PutImmutableRequestArguments {
        target: walk,
        v: vec![1, 2, 3].into_boxed_slice(),
    });
    let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
    owner
        .owned_put_until(request, None, deadline)
        .expect("owned PUT admitted");
    let charged = admit_mode(&mut owner, walk, Duration::from_millis(800), false);
    owner.socket.flush_owned().await;
    let other = (&other, other_address);
    ask_the_silent_node(&mut owner, &walk, &bootstrap, other, Some(&record)).await;
    advance_and_step(&mut owner, &walk, 560).await;
    assert!(owner.owned_walk_active(&walk));
    advance_and_step(&mut owner, &walk, 250).await;
    let reply = charged.await.expect("waiter is answered");
    assert!(matches!(reply, Err(ResourceError::DeadlineExceeded)));
}
