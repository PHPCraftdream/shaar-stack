// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Leaf LOOKUP-EARLY-RECORD: a walk that opted in hands a usable record over a short time
//! after it arrived; every other walk is unchanged. The clock is paused.

use std::future::Future;
use std::net::SocketAddrV4;
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::actor::Actor;
use crate::common::{Id, MutableItem, Node, PutImmutableRequestArguments, PutRequestSpecific};
use crate::resource::{FreshnessHint, RequestReply};

use super::{
    ChargedReply, SigningKey, actor, admit_plain, answer, captured_peer, captured_peers, item,
    item_target, pin_round_jitter, quiet, record_get_response, referral_nodes_response,
    wait_completion, wait_request,
};

fn newer(value: &[u8]) -> MutableItem {
    MutableItem::new(&SigningKey::from_bytes(&[0x33; 32]), value, 2, None)
}

fn admit_early(
    actor: &mut Actor,
    walk: Id,
    usable: fn(&MutableItem) -> bool,
) -> impl Future<Output = ChargedReply> + use<> {
    let budget = actor.owned_request_budget();
    let (sender, mut ready) = tokio::sync::oneshot::channel();
    let hint = FreshnessHint::new(|_: &MutableItem| true).with_early_handover(usable);
    actor.owned_admission_until_hinted(
        walk,
        sender,
        tokio::time::Instant::now() + Duration::from_secs(30),
        budget.acquire().expect("request budget"),
        Some(hint),
    );
    let RequestReply::Ready(charged) = ready.try_recv().expect("admission reply") else {
        panic!("free-capacity admission answered ready");
    };
    charged
}

async fn step(owner: &mut Actor, walk: &Id) {
    pin_round_jitter(owner, walk);
    owner.tick_owned();
    owner.socket.flush_owned().await;
}

async fn pass(owner: &mut Actor, walk: &Id, millis: u64) {
    tokio::time::advance(Duration::from_millis(millis)).await;
    step(owner, walk).await;
}

/// The bootstrap refers to three nodes and all of them are asked; returns the sockets and
/// the transaction ids of their requests.
async fn second_round(
    owner: &mut Actor,
    walk: &Id,
    bootstrap: &UdpSocket,
    peers: &[UdpSocket],
    addresses: &[SocketAddrV4],
) -> Vec<u32> {
    let first = wait_request(bootstrap).await;
    let nodes: Vec<Node> = (0xA1_u8..)
        .zip(addresses)
        .map(|(seed, address)| Node::new(Id::from([seed; 20]), *address))
        .collect();
    let referral = referral_nodes_response(first.transaction_id, &nodes);
    answer(bootstrap, owner, referral).await;
    step(owner, walk).await;
    let mut asked = Vec::new();
    for peer in peers {
        asked.push(wait_request(peer).await.transaction_id);
    }
    asked
}

#[tokio::test]
async fn a_usable_record_is_handed_over_shortly_although_nodes_stay_silent() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(3);
    let mut owner = actor(bootstrap_address);
    let record = item(b"early");
    let walk = item_target(&record);
    let start = tokio::time::Instant::now();
    let charged = admit_early(&mut owner, walk, |_| true);
    owner.socket.flush_owned().await;
    let asked = second_round(&mut owner, &walk, &bootstrap, &peers, &addresses).await;
    let reply = record_get_response(asked[0], &record);
    answer(&peers[0], &mut owner, reply).await;
    step(&mut owner, &walk).await;
    let wake = owner.owned_next_deadline().expect("armed wake");
    assert!(wake <= start + Duration::from_millis(150));
    pass(&mut owner, &walk, 100).await;
    assert!(owner.owned_walk_active(&walk), "the settle time still runs");
    pass(&mut owner, &walk, 60).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    let done = wait_completion(charged).await;
    assert!(done.is_partial() && done.network_completed());
    assert_eq!(done.items().len(), 1);
    assert!(peers.iter().all(quiet), "nothing more is sent");
}

#[tokio::test]
async fn a_newer_replica_within_the_settle_time_is_delivered_too() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(3);
    let mut owner = actor(bootstrap_address);
    let record = item(b"older");
    let walk = item_target(&record);
    let charged = admit_early(&mut owner, walk, |_| true);
    owner.socket.flush_owned().await;
    let asked = second_round(&mut owner, &walk, &bootstrap, &peers, &addresses).await;
    let reply = record_get_response(asked[0], &record);
    answer(&peers[0], &mut owner, reply).await;
    pass(&mut owner, &walk, 100).await;
    let reply = record_get_response(asked[1], &newer(b"newer"));
    answer(&peers[1], &mut owner, reply).await;
    step(&mut owner, &walk).await;
    pass(&mut owner, &walk, 60).await;
    let done = wait_completion(charged).await;
    assert_eq!(done.items().len(), 2);
    assert_eq!(done.items().iter().map(MutableItem::seq).max(), Some(2));
}

/// A stale or undecodable item starts no time, and a newer one that the caller cannot use
/// holds back an older usable one.
#[tokio::test]
async fn an_unusable_greatest_sequence_is_not_handed_over() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(3);
    let mut owner = actor(bootstrap_address);
    let record = item(b"usable");
    let walk = item_target(&record);
    let _charged = admit_early(&mut owner, walk, |item| item.seq() == 1);
    owner.socket.flush_owned().await;
    let asked = second_round(&mut owner, &walk, &bootstrap, &peers, &addresses).await;
    let reply = record_get_response(asked[0], &newer(b"unusable"));
    answer(&peers[0], &mut owner, reply).await;
    pass(&mut owner, &walk, 160).await;
    assert!(owner.owned_walk_active(&walk), "nothing usable is held");
    let reply = record_get_response(asked[1], &record);
    answer(&peers[1], &mut owner, reply).await;
    pass(&mut owner, &walk, 160).await;
    assert!(
        owner.owned_walk_active(&walk),
        "a newer item stands above it"
    );
}

#[tokio::test]
async fn a_walk_without_a_record_is_unchanged() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(3);
    let mut owner = actor(bootstrap_address);
    let walk = item_target(&item(b"never found"));
    let _charged = admit_early(&mut owner, walk, |_| true);
    owner.socket.flush_owned().await;
    second_round(&mut owner, &walk, &bootstrap, &peers, &addresses).await;
    pass(&mut owner, &walk, 160).await;
    assert!(owner.owned_walk_active(&walk));
}

/// A waiter without the opt-in shares the walk, or a PUT does: no early hand-over.
#[tokio::test]
async fn a_shared_or_publication_walk_is_not_handed_over() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    for publication in [false, true] {
        let (bootstrap, bootstrap_address) = captured_peer();
        let (peers, addresses) = captured_peers(3);
        let mut owner = actor(bootstrap_address);
        let record = item(b"shared");
        let walk = item_target(&record);
        let _charged = admit_early(&mut owner, walk, |_| true);
        let _joined = if publication {
            let request = PutRequestSpecific::PutImmutable(PutImmutableRequestArguments {
                target: walk,
                v: vec![1, 2, 3].into_boxed_slice(),
            });
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            owner
                .owned_put_until(request, None, deadline)
                .expect("owned PUT admitted");
            None
        } else {
            Some(admit_plain(&mut owner, walk))
        };
        owner.socket.flush_owned().await;
        let asked = second_round(&mut owner, &walk, &bootstrap, &peers, &addresses).await;
        let reply = record_get_response(asked[0], &record);
        answer(&peers[0], &mut owner, reply).await;
        pass(&mut owner, &walk, 160).await;
        assert!(owner.owned_walk_active(&walk), "publication={publication}");
    }
}
