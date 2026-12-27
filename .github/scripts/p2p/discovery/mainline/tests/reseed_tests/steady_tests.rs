// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Leaf LOOKUP-NO-ROUNDS: a record GET of the resolver that holds no item does not wait for
//! whole rounds; every other walk does.

use std::future::Future;
use std::net::SocketAddrV4;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::actor::Actor;
use crate::common::{
    Id, Message, MutableItem, Node, PutImmutableRequestArguments, PutRequestSpecific,
};
use crate::resource::{FreshnessHint, RequestReply, ResourceError};

use super::{
    ChargedReply, actor, admit_plain, answer, captured_peer, captured_peers,
    empty_get_response, item, item_target, pin_round_jitter, quiet, record_get_response,
    referral_get_response, referral_nodes_response, wait_completion, wait_request,
};

/// The hint of the resolver; `usable` says whether an item ends the walk early.
fn admit_steady(
    actor: &mut Actor,
    walk: Id,
    deadline: Duration,
    usable: bool,
) -> impl Future<Output = ChargedReply> + use<> {
    let budget = actor.owned_request_budget();
    let (sender, mut ready) = tokio::sync::oneshot::channel();
    let hint = FreshnessHint::new(|_: &MutableItem| true)
        .with_early_handover(move |_: &MutableItem| usable);
    actor.owned_admission_until_hinted(
        walk,
        sender,
        Instant::now() + deadline,
        budget.acquire().expect("request budget"),
        Some(hint),
    );
    let RequestReply::Ready(charged) = ready.try_recv().expect("admission reply") else {
        panic!("free-capacity admission answered ready");
    };
    charged
}

const LONG: Duration = Duration::from_secs(30);

async fn step(owner: &mut Actor, walk: &Id) {
    pin_round_jitter(owner, walk);
    owner.tick_owned();
    owner.socket.flush_owned().await;
}

async fn pass(owner: &mut Actor, walk: &Id, millis: u64) {
    tokio::time::advance(Duration::from_millis(millis)).await;
    step(owner, walk).await;
}

/// A node at distance `[high, low]` from the walk's target; distinct distances keep the
/// per-IP filter of the shortlist from refusing loopback peers.
fn near(walk: &Id, high: u8, low: u8, address: SocketAddrV4) -> Node {
    let mut id = [0_u8; 20];
    id.copy_from_slice(walk.as_bytes());
    id[0] ^= high;
    id[1] ^= low;
    Node::new(Id::from(id), address)
}

/// One node per address, each farther than the one before.
fn ranked(walk: &Id, addresses: &[SocketAddrV4]) -> Vec<Node> {
    (1_u8..)
        .zip(addresses)
        .map(|(rank, address)| near(walk, 1, rank, *address))
        .collect()
}

/// The bootstrap answers with a referral to `nodes`.
async fn refer(owner: &mut Actor, walk: &Id, bootstrap: &UdpSocket, nodes: &[Node]) {
    owner.socket.flush_owned().await;
    let first = wait_request(bootstrap).await;
    let referral = referral_nodes_response(first.transaction_id, nodes);
    answer(bootstrap, owner, referral).await;
    step(owner, walk).await;
}

async fn requests(peers: &[UdpSocket]) -> Vec<Message> {
    let mut asked = Vec::new();
    for peer in peers {
        asked.push(wait_request(peer).await);
    }
    asked
}

#[tokio::test]
async fn a_named_node_is_asked_while_a_node_of_the_same_step_is_silent() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(3);
    let mut owner = actor(bootstrap_address);
    let walk = item_target(&item(b"no round"));
    let _charged = admit_steady(&mut owner, walk, LONG, false);
    let nodes = ranked(&walk, &addresses[..2]);
    refer(&mut owner, &walk, &bootstrap, &nodes).await;
    let asked = requests(&peers[..2]).await;
    let next = near(&walk, 0, 1, addresses[2]);
    let referral = referral_get_response(asked[0].transaction_id, &next);
    answer(&peers[0], &mut owner, referral).await;
    let query = owner.core.iterative_queries.get(&walk).expect("walk");
    assert_eq!(query.owned_depth_of(&addresses[0]), 1);
    assert_eq!(query.owned_depth_of(&addresses[2]), 2);
    step(&mut owner, &walk).await;
    wait_request(&peers[2]).await;
    assert_eq!(owner.owned_walk_rounds(&walk), Some(1));
}

#[tokio::test]
async fn a_place_comes_back_after_one_second_and_the_late_answer_counts() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(13);
    let mut owner = actor(bootstrap_address);
    owner.socket.set_owned_rtt_for_test(Duration::from_millis(1800));
    let record = item(b"late answer");
    let walk = item_target(&record);
    let start = Instant::now();
    let charged = admit_steady(&mut owner, walk, LONG, false);
    let nodes = ranked(&walk, &addresses);
    refer(&mut owner, &walk, &bootstrap, &nodes).await;
    let asked = requests(&peers[..12]).await;
    let operation = owner.owned_walk_operation(&walk).expect("walk operation");
    assert_eq!(owner.socket.operation_rpc_len(operation), 12, "twelve places");
    assert!(quiet(&peers[12]));
    assert_eq!(
        owner.owned_next_deadline(),
        Some(start + Duration::from_secs(1)),
        "the wake at which a place comes back"
    );
    pass(&mut owner, &walk, 999).await;
    assert!(quiet(&peers[12]), "the places are still held");
    pass(&mut owner, &walk, 1).await;
    wait_request(&peers[12]).await;
    assert_eq!(owner.socket.operation_rpc_len(operation), 13);
    let reply = record_get_response(asked[0].transaction_id, &record);
    answer(&peers[0], &mut owner, reply).await;
    pass(&mut owner, &walk, 2000).await;
    assert_eq!(wait_completion(charged).await.items().len(), 1);
    assert!(peers.iter().all(quiet) && quiet(&bootstrap));
}

/// Every answer names one closer node: the walk stops at 96 requests.
#[tokio::test]
async fn an_endless_chain_of_referrals_ends_at_ninety_six_requests() {
    let (peers, addresses) = captured_peers(97);
    let mut owner = actor(addresses[0]);
    let walk = item_target(&item(b"endless chain"));
    let charged = admit_steady(&mut owner, walk, LONG, false);
    owner.socket.flush_owned().await;
    for index in 0..96_u8 {
        let peer = &peers[usize::from(index)];
        let request = wait_request(peer).await;
        let next = near(&walk, 1, 200 - index, addresses[usize::from(index) + 1]);
        let referral = referral_get_response(request.transaction_id, &next);
        answer(peer, &mut owner, referral).await;
        step(&mut owner, &walk).await;
    }
    assert_eq!(owner.owned_walk_operation(&walk), None);
    assert!(wait_completion(charged).await.items().is_empty());
    assert!(quiet(&peers[96]), "no ninety-seventh request");
}

#[tokio::test]
async fn the_walk_ends_when_the_twenty_closest_were_asked() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(22);
    let mut owner = actor(bootstrap_address);
    let walk = item_target(&item(b"twenty closest"));
    let charged = admit_steady(&mut owner, walk, LONG, false);
    let nodes = ranked(&walk, &addresses);
    refer(&mut owner, &walk, &bootstrap, &nodes).await;
    let asked = requests(&peers[..12]).await;
    for (peer, request) in peers.iter().zip(&asked) {
        answer(peer, &mut owner, empty_get_response(request.transaction_id)).await;
    }
    step(&mut owner, &walk).await;
    let asked = requests(&peers[12..20]).await;
    for (peer, request) in peers[12..20].iter().zip(&asked) {
        assert!(owner.owned_walk_active(&walk));
        answer(peer, &mut owner, empty_get_response(request.transaction_id)).await;
    }
    step(&mut owner, &walk).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    assert!(wait_completion(charged).await.items().is_empty());
    assert!(peers.iter().all(quiet), "the two farthest are never asked");
}

/// A publication or a waiter without the hint joins: the walk waits for what is in flight
/// and asks no node twice.
#[tokio::test]
async fn a_walk_that_is_joined_goes_on_in_rounds() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    for publication in [false, true] {
        let (bootstrap, bootstrap_address) = captured_peer();
        let (peers, addresses) = captured_peers(14);
        let mut owner = actor(bootstrap_address);
        owner.socket.set_owned_rtt_for_test(Duration::from_millis(1800));
        let walk = item_target(&item(b"joined"));
        let _charged = admit_steady(&mut owner, walk, LONG, false);
        let nodes = ranked(&walk, &addresses[..13]);
        refer(&mut owner, &walk, &bootstrap, &nodes).await;
        let asked = requests(&peers[..12]).await;
        let _joined = if publication {
            let request = PutRequestSpecific::PutImmutable(PutImmutableRequestArguments {
                target: walk,
                v: vec![1, 2, 3].into_boxed_slice(),
            });
            owner
                .owned_put_until(request, None, Instant::now() + LONG)
                .expect("owned PUT admitted");
            None
        } else {
            Some(admit_plain(&mut owner, walk))
        };
        let next = near(&walk, 0, 1, addresses[13]);
        let referral = referral_get_response(asked[0].transaction_id, &next);
        answer(&peers[0], &mut owner, referral).await;
        pass(&mut owner, &walk, 1000).await;
        assert!(
            quiet(&peers[12]) && quiet(&peers[13]),
            "publication={publication}: a round waits for its silent nodes"
        );
        pass(&mut owner, &walk, 800).await;
        wait_request(&peers[12]).await;
        wait_request(&peers[13]).await;
        assert_eq!(owner.owned_walk_rounds(&walk), Some(2));
        assert!(peers.iter().all(quiet), "publication={publication}: asked once");
        assert!(quiet(&bootstrap));
    }
}

/// A walk without the hint, a publication walk and the lookup of the own ID keep rounds.
#[tokio::test]
async fn other_walks_still_wait_for_their_round() {
    for shape in ["unhinted", "publication", "self-lookup"] {
        let (bootstrap, bootstrap_address) = captured_peer();
        let (peers, addresses) = captured_peers(3);
        let mut owner = actor(bootstrap_address);
        let walk = if shape == "self-lookup" {
            *owner.core.routing_table.id()
        } else {
            item_target(&item(b"rounds"))
        };
        let mut waiters = Vec::new();
        let mut own = None;
        match shape {
            "unhinted" => waiters.push(admit_plain(&mut owner, walk)),
            "publication" => {
                let request = PutRequestSpecific::PutImmutable(PutImmutableRequestArguments {
                    target: walk,
                    v: vec![1, 2, 3].into_boxed_slice(),
                });
                owner.owned_put(request, None).expect("owned PUT admitted");
            }
            _ => own = Some(admit_steady(&mut owner, walk, Duration::from_secs(10), false)),
        }
        let nodes = ranked(&walk, &addresses[..2]);
        refer(&mut owner, &walk, &bootstrap, &nodes).await;
        let asked = requests(&peers[..2]).await;
        let next = near(&walk, 0, 1, addresses[2]);
        let referral = referral_get_response(asked[0].transaction_id, &next);
        answer(&peers[0], &mut owner, referral).await;
        step(&mut owner, &walk).await;
        assert!(quiet(&peers[2]), "{shape}");
        drop((waiters, own));
    }
}

#[tokio::test]
async fn a_usable_record_ends_a_steady_walk_early() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(13);
    let mut owner = actor(bootstrap_address);
    let record = item(b"steady early");
    let walk = item_target(&record);
    let charged = admit_steady(&mut owner, walk, LONG, true);
    let nodes = ranked(&walk, &addresses);
    refer(&mut owner, &walk, &bootstrap, &nodes).await;
    let asked = requests(&peers[..12]).await;
    let reply = record_get_response(asked[0].transaction_id, &record);
    answer(&peers[0], &mut owner, reply).await;
    step(&mut owner, &walk).await;
    pass(&mut owner, &walk, 160).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    let done = wait_completion(charged).await;
    assert!(done.is_partial());
    assert_eq!(done.items().len(), 1);
    assert!(quiet(&peers[12]), "a walk with an item asks in rounds only");
}

#[tokio::test]
async fn a_steady_walk_expires_at_its_deadline() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(1);
    let mut owner = actor(bootstrap_address);
    let walk = item_target(&item(b"deadline"));
    let charged = admit_steady(&mut owner, walk, Duration::from_millis(800), false);
    let nodes = ranked(&walk, &addresses);
    refer(&mut owner, &walk, &bootstrap, &nodes).await;
    wait_request(&peers[0]).await;
    pass(&mut owner, &walk, 850).await;
    assert_eq!(owner.owned_walk_operation(&walk), None);
    let reply = charged.await.expect("waiter is answered");
    assert!(matches!(reply, Err(ResourceError::DeadlineExceeded)));
}

#[tokio::test]
async fn a_silent_steady_walk_is_asked_three_times() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let walk = item_target(&item(b"silent steady"));
    let charged = admit_steady(&mut owner, walk, LONG, false);
    owner.socket.flush_owned().await;
    for _ in 0..3 {
        let request = wait_request(&bootstrap).await;
        owner
            .socket
            .set_owned_request_age(request.transaction_id, Duration::from_secs(10));
        step(&mut owner, &walk).await;
    }
    assert_eq!(owner.owned_walk_operation(&walk), None);
    assert!(quiet(&bootstrap));
    assert!(wait_completion(charged).await.items().is_empty());
}

#[tokio::test]
async fn an_answer_frees_its_place_at_once() {
    let _clock = super::super::owned_resources::reseed::paused_clock();
    let (bootstrap, bootstrap_address) = captured_peer();
    let (peers, addresses) = captured_peers(13);
    let mut owner = actor(bootstrap_address);
    let record = item(b"free place");
    let walk = item_target(&record);
    let _charged = admit_steady(&mut owner, walk, LONG, false);
    let nodes = ranked(&walk, &addresses);
    refer(&mut owner, &walk, &bootstrap, &nodes).await;
    let asked = requests(&peers[..12]).await;
    let operation = owner.owned_walk_operation(&walk).expect("walk operation");
    assert_eq!(
        owner.socket.operation_rpc_len(operation),
        12,
        "twelve places"
    );
    assert!(quiet(&peers[12]));
    let reply = referral_get_response(asked[0].transaction_id, &nodes[1]);
    answer(&peers[0], &mut owner, reply).await;
    step(&mut owner, &walk).await;
    wait_request(&peers[12]).await;
    assert_eq!(owner.owned_walk_rounds(&walk), Some(1));
}

/// The re-seed offer of a steady walk sends without a new round and keeps the walk open.
#[tokio::test]
async fn a_reseeded_steady_walk_waits_for_the_offered_node() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let (holder, holder_address) = captured_peer();
    let mut owner = actor(bootstrap_address);
    let record = item(b"steady reseed");
    let walk = item_target(&record);
    let budget = owner.owned_request_budget();
    let (sender, mut ready) = tokio::sync::oneshot::channel();
    let hint = FreshnessHint::new(|_: &MutableItem| true)
        .with_early_handover(|_: &MutableItem| false);
    owner.owned_admission_until_reseeded(
        walk,
        sender,
        Instant::now() + LONG,
        budget.acquire().expect("request budget"),
        Some(hint),
    );
    let RequestReply::Ready(charged) = ready.try_recv().expect("admission reply") else {
        panic!("free-capacity admission answered ready");
    };
    owner.socket.flush_owned().await;
    let first = wait_request(&bootstrap).await;
    answer(&bootstrap, &mut owner, empty_get_response(first.transaction_id)).await;
    assert!(owner.core.routing_table.add(near(&walk, 1, 1, holder_address)));
    step(&mut owner, &walk).await;
    let offered = wait_request(&holder).await;
    assert!(owner.owned_walk_active(&walk));
    let reply = record_get_response(offered.transaction_id, &record);
    answer(&holder, &mut owner, reply).await;
    step(&mut owner, &walk).await;
    assert_eq!(wait_completion(charged).await.items().len(), 1);
}
