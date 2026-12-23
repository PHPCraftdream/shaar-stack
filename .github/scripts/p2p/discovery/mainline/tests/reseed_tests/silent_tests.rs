// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Silent rounds of a record GET: a round with no reply is asked again, twice per walk.

use std::net::SocketAddrV4;
use std::time::Duration;

use crate::actor::Actor;
use crate::common::{Id, Message, MessageType, Node, ResponseSpecific};
use crate::resource::{FreshnessHint, RequestReply};

use super::{
    actor, admit_plain, answer, captured_peer, captured_peers, empty_get_response, get_target,
    item, item_target, pin_round_jitter, quiet, record_get_response, referral_get_response,
    referral_nodes_response, target, wait_completion, wait_request,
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

/// A dead network: the first ask and two repeats, then the walk ends.
#[tokio::test]
async fn the_third_silent_round_ends_the_walk_of_a_dead_network() {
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

/// Both repeats are spent over two rounds; the next silent round is the third.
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

#[tokio::test]
async fn a_publication_walk_repeats_no_silent_round() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let walk = target(64);
    let charged = admit_plain(&mut owner, walk);
    owner
        .core
        .iterative_queries
        .get_mut(&walk)
        .expect("walk installed")
        .set_owned_publication(true);
    owner.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    drop_reply(&mut owner, &walk, &request).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    assert!(quiet(&bootstrap));
    assert!(wait_completion(charged).await.items().is_empty());
}

/// The extra round after a fresh item is not repeated: the record is already in hand.
#[tokio::test]
async fn a_silent_round_after_a_fresh_item_is_not_repeated() {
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
        Some(FreshnessHint::new(|_: &crate::common::MutableItem| true)),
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
