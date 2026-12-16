// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Warm-start leaf tests: the verified-responder ledger, the constructor admission
//! filter, the cold-first-round bootstrap-plus-warm composition and the typed export.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use crate::actor::owned_resources::verified_warm_address;
use crate::actor::Actor;
use crate::common::{
    ErrorSpecific, Id, Message, MessageType, Node, NoValuesResponseArguments, RequestSpecific,
    RequestTypeSpecific, ResponseSpecific,
};
use crate::OwnedDht;

use super::{
    admit_plain, actor, captured_peer, captured_peers, empty_get_response, get_target, item,
    item_target, loopback, pin_round_jitter, quiet, record_get_response, target, wait_request,
};

fn actor_with(bootstraps: &[SocketAddrV4]) -> Actor {
    let mut actor = Actor::new_numeric(loopback(), bootstraps.to_vec().into_boxed_slice())
        .expect("numeric bounded actor");
    actor
        .enable_owned_resources()
        .expect("enable actual actor budget");
    actor.owned_disable_maintenance_for_test = true;
    actor
}

async fn deliver(peer: &tokio::net::UdpSocket, owner: &mut Actor, reply: Message) {
    let destination = owner.socket.local_addr();
    peer.send_to(&reply.to_bytes().expect("encode reply"), destination)
        .await
        .expect("send reply");
    let (decoded, from) = owner.socket.recv_from().await.expect("matched reply arrives");
    owner.process_owned_publication_message(decoded, from);
}

fn no_values_response(transaction_id: u32, responder_id: Id) -> Message {
    Message {
        transaction_id,
        version: None,
        requester_ip: None,
        read_only: false,
        message_type: MessageType::Response(ResponseSpecific::NoValues(
            NoValuesResponseArguments {
                responder_id,
                token: vec![9, 8].into_boxed_slice(),
                nodes: None,
            },
        )),
    }
}

fn error_message(transaction_id: u32) -> Message {
    Message {
        transaction_id,
        version: None,
        requester_ip: None,
        read_only: false,
        message_type: MessageType::Error(ErrorSpecific {
            code: 201,
            description: "fixture error".to_owned(),
        }),
    }
}

/// Pure oracle of the recording predicate: `Id::from_addr` builds a provably BEP42-valid
/// id for a public address, and flipping a full prefix byte proves the insecure variant
/// is rejected (the first eight of the compared twenty-one bits differ).
#[test]
fn verified_warm_address_accepts_only_secure_matched_responses() {
    let public = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 1), 6881);
    let secure = Id::from_addr(&SocketAddr::V4(public));
    assert!(secure.is_valid_for_ip(*public.ip()), "from_addr is valid");
    let raw: [u8; 20] = secure.into();
    let mut insecure_bytes = raw;
    insecure_bytes[0] ^= 0xff;
    let insecure = Id::from(insecure_bytes);
    assert!(!insecure.is_valid_for_ip(*public.ip()), "flipped prefix rejects");
    let loopback_from = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1000);
    assert_eq!(
        verified_warm_address(&no_values_response(1, Id::from([0x22; 20])), loopback_from, true),
        Some(loopback_from)
    );
    assert_eq!(
        verified_warm_address(&no_values_response(2, secure), public, true),
        Some(public)
    );
    assert_eq!(
        verified_warm_address(&no_values_response(3, insecure), public, true),
        None
    );
    assert_eq!(
        verified_warm_address(&no_values_response(4, secure), public, false),
        None
    );
    assert_eq!(verified_warm_address(&error_message(5), public, true), None);
    assert_eq!(
        verified_warm_address(
            &Message {
                transaction_id: 6,
                version: None,
                requester_ip: None,
                read_only: false,
                message_type: MessageType::Request(RequestSpecific {
                    requester_id: Id::from([0x44; 20]),
                    request_type: RequestTypeSpecific::Ping,
                }),
            },
            loopback_from,
            true
        ),
        None
    );
}

/// Admission oracle: port 0, the unspecified address, multicast, broadcast and any
/// bootstrap duplicate are dropped, the given order is kept, and more than 16
/// candidates keep the first 16.
#[test]
fn admitted_warm_drops_invalid_addresses_and_bootstrap_duplicates() {
    let valid = |port: u16| SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), port);
    let bootstrap = valid(9000);
    let warm = [
        valid(1),
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 0),
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3),
        SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), 4),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 5),
        bootstrap,
        valid(6),
    ];
    assert_eq!(
        crate::owned::warm::admitted_warm(&warm, &[bootstrap]),
        vec![valid(1), valid(6)]
    );
}

#[test]
fn admitted_warm_keeps_the_first_sixteen_in_order() {
    let warm: Vec<SocketAddrV4> = (1..=20_u16)
        .map(|port| SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), port))
        .collect();
    let expected: Vec<SocketAddrV4> = (1..=16_u16)
        .map(|port| SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), port))
        .collect();
    assert_eq!(crate::owned::warm::admitted_warm(&warm, &[]), expected);
}

/// Ledger oracle: 65 distinct verifications keep 64 entries, the oldest is evicted, the
/// export is newest-first and capped at 16, and a repeated endpoint refreshes to the
/// front. Derivation: ports 2..=65 remain, so the newest-first export is 65..=50.
#[tokio::test]
async fn ledger_is_bounded_newest_first_and_refreshes() {
    let (_bootstrap, bootstrap_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let entry = |port: u16| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    {
        let owner = actor.owned_resources.as_mut().expect("owned actor initialized");
        for port in 1..=65_u16 {
            owner.warm_ledger_record_for_test(entry(port));
        }
    }
    assert_eq!(
        actor
            .owned_resources
            .as_ref()
            .expect("owned actor initialized")
            .warm_ledger_len_for_test(),
        64
    );
    let export = actor.owned_warm_export();
    assert_eq!(export.len(), 16);
    let expected: Vec<SocketAddrV4> = (1..=65_u16).rev().take(16).map(entry).collect();
    assert_eq!(
        export.iter().map(|entry| entry.address).collect::<Vec<_>>(),
        expected
    );
    {
        let owner = actor.owned_resources.as_mut().expect("owned actor initialized");
        owner.warm_ledger_record_for_test(entry(60));
    }
    let export = actor.owned_warm_export();
    assert_eq!(export[0].address, entry(60), "the refreshed endpoint leads");
    assert_eq!(export[1].address, entry(65), "the former newest follows");
    assert_eq!(export.len(), 16, "the export cap holds");
}

/// Ingress oracle: a valid mutable-value reply takes the ordinary early-return path and
/// is still recorded; a dropped unmatched reply and a matched Error reply are not.
#[tokio::test]
async fn valid_mutable_reply_is_recorded_unmatched_and_error_are_not() {
    let (bootstrap, bootstrap_address) = captured_peer();
    let mut actor = actor(bootstrap_address);
    let record = item(b"warm record");
    let first_target = item_target(&record);
    let charged = admit_plain(&mut actor, first_target);
    let first = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    assert_eq!(get_target(&request), Some(first_target));
    let unmatched = empty_get_response(request.transaction_id.wrapping_add(1));
    let destination = actor.socket.local_addr();
    bootstrap
        .send_to(&unmatched.to_bytes().expect("encode reply"), destination)
        .await
        .expect("send unmatched reply");
    assert!(
        actor.socket.recv_from().await.is_none(),
        "the socket drops an unmatched reply"
    );
    assert!(actor.owned_warm_export().is_empty(), "nothing recorded yet");
    deliver(
        &bootstrap,
        &mut actor,
        record_get_response(request.transaction_id, &record),
    )
    .await;
    let export = actor.owned_warm_export();
    assert_eq!(export.len(), 1, "exactly the responder is recorded");
    assert_eq!(export[0].address, bootstrap_address);
    pin_round_jitter(&mut actor, &first_target);
    actor.tick_owned();
    let completion = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .expect("completion joins")
        .expect("waiter task joins")
        .expect("result receiver stays joined")
        .expect("resolve succeeds");
    assert_eq!(completion.items().len(), 1, "the mutable reply resolved the lookup");
    let second_target = target(22);
    let charged = admit_plain(&mut actor, second_target);
    let second = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    let request = wait_request(&bootstrap).await;
    assert_eq!(get_target(&request), Some(second_target));
    deliver(&bootstrap, &mut actor, error_message(request.transaction_id)).await;
    pin_round_jitter(&mut actor, &second_target);
    actor.tick_owned();
    assert_eq!(actor.owned_warm_export().len(), 1, "an Error adds no record");
    let completion = tokio::time::timeout(Duration::from_secs(5), second)
        .await
        .expect("completion joins")
        .expect("waiter task joins")
        .expect("result receiver stays joined")
        .expect("resolve succeeds");
    assert!(completion.items().is_empty(), "the errored walk still resolves");
}

/// First-round oracle: with one configured bootstrap the cold first round sends exactly
/// four requests — the bootstrap first, then the three warm candidates. Derivation: the
/// operation starts with RPC room 16; bootstraps spend one, the warm loop stops at
/// FIRST_ROUND_MAX = 4, so the fifth peer is never contacted.
#[tokio::test]
async fn one_bootstrap_first_round_visits_three_warm_candidates() {
    let (peers, addresses) = captured_peers(5);
    let mut actor = actor_with(&addresses[..1]);
    actor.owned_set_warm_candidates(vec![addresses[1], addresses[2], addresses[3]]);
    let walk_target = target(23);
    let charged = admit_plain(&mut actor, walk_target);
    let waiter = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    for index in 0..4_usize {
        let request = wait_request(&peers[index]).await;
        assert_eq!(get_target(&request), Some(walk_target), "peer {index} is asked");
    }
    for index in 0..5_usize {
        assert!(quiet(&peers[index]), "peer {index} receives exactly one request");
    }
    drop((waiter, actor, peers));
}

/// Two bootstraps spend two of the four first-round slots, so only the first two warm
/// candidates join; the third warm candidate and the observer stay silent.
#[tokio::test]
async fn two_bootstraps_first_round_visits_two_warm_candidates() {
    let (peers, addresses) = captured_peers(6);
    let mut actor = actor_with(&addresses[..2]);
    actor.owned_set_warm_candidates(vec![addresses[2], addresses[3], addresses[4]]);
    let walk_target = target(26);
    let charged = admit_plain(&mut actor, walk_target);
    let waiter = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    for index in 0..4_usize {
        let request = wait_request(&peers[index]).await;
        assert_eq!(get_target(&request), Some(walk_target), "peer {index} is asked");
    }
    for index in 0..6_usize {
        assert!(quiet(&peers[index]), "peer {index} receives exactly one request");
    }
    drop((waiter, actor, peers));
}

/// Four bootstraps already fill FIRST_ROUND_MAX, so no warm candidate is contacted.
#[tokio::test]
async fn four_bootstraps_first_round_visits_no_warm_candidate() {
    let (peers, addresses) = captured_peers(7);
    let mut actor = actor_with(&addresses[..4]);
    actor.owned_set_warm_candidates(vec![addresses[4], addresses[5]]);
    let walk_target = target(27);
    let charged = admit_plain(&mut actor, walk_target);
    let waiter = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    for index in 0..4_usize {
        let request = wait_request(&peers[index]).await;
        assert_eq!(get_target(&request), Some(walk_target), "peer {index} is asked");
    }
    for index in 0..7_usize {
        assert!(quiet(&peers[index]), "peer {index} receives exactly one request");
    }
    drop((waiter, actor, peers));
}

/// Control: without warm candidates the cold first round is unchanged — exactly one
/// request, to the configured bootstrap, and nothing else is contacted.
#[tokio::test]
async fn no_warm_first_round_matches_the_ordinary_cold_walk() {
    let (peers, addresses) = captured_peers(2);
    let mut actor = actor_with(&addresses[..1]);
    let walk_target = target(28);
    let charged = admit_plain(&mut actor, walk_target);
    let waiter = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    let request = wait_request(&peers[0]).await;
    assert_eq!(get_target(&request), Some(walk_target));
    for index in 0..2_usize {
        assert!(quiet(&peers[index]), "peer {index} receives exactly one request");
    }
    drop((waiter, actor, peers));
}

/// A walk whose shortlist already reaches the bootstrap count has `bootstrap_needed`
/// false: neither bootstrap nor warm candidates are visited — only the table node.
#[tokio::test]
async fn full_shortlist_walk_sends_no_warm_request() {
    let (peers, addresses) = captured_peers(3);
    let mut actor = actor_with(&addresses[..1]);
    actor.owned_set_warm_candidates(vec![addresses[2]]);
    assert!(
        actor
            .core
            .routing_table
            .add(Node::new(Id::from([0x40; 20]), addresses[1])),
        "the table node joins"
    );
    let walk_target = target(29);
    let charged = admit_plain(&mut actor, walk_target);
    let waiter = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    let request = wait_request(&peers[1]).await;
    assert_eq!(get_target(&request), Some(walk_target));
    for index in 0..3_usize {
        assert!(quiet(&peers[index]), "peer {index} receives exactly one request");
    }
    drop((waiter, actor, peers));
}

/// Event-order oracle: the responsive warm candidate is consumed (recorded) while the
/// silent one is still in flight; only after the silent request is expired through the
/// controlled request-age seam does the walk finish — no wall-clock threshold, no sleep.
#[tokio::test]
async fn silent_warm_candidate_does_not_delay_a_responsive_one() {
    let (peers, addresses) = captured_peers(3);
    let mut actor = actor_with(&addresses[..1]);
    actor.owned_set_warm_candidates(vec![addresses[1], addresses[2]]);
    let walk_target = target(25);
    let charged = admit_plain(&mut actor, walk_target);
    let waiter = tokio::spawn(async move { charged.await });
    actor.socket.flush_owned().await;
    let bootstrap_request = wait_request(&peers[0]).await;
    let silent_request = wait_request(&peers[1]).await;
    let responsive_request = wait_request(&peers[2]).await;
    assert!(
        quiet(&peers[0]) && quiet(&peers[1]) && quiet(&peers[2]),
        "every first-round peer receives exactly one request"
    );
    deliver(&peers[0], &mut actor, empty_get_response(bootstrap_request.transaction_id)).await;
    deliver(&peers[2], &mut actor, empty_get_response(responsive_request.transaction_id)).await;
    actor.tick_owned();
    let export = actor.owned_warm_export();
    assert_eq!(export.len(), 2, "bootstrap and responsive responder recorded");
    assert!(export.iter().any(|entry| entry.address == addresses[2]));
    assert!(
        export.iter().all(|entry| entry.address != addresses[1]),
        "the silent candidate is not recorded"
    );
    assert!(
        actor.owned_walk_active(&walk_target),
        "the walk waits for the silent request"
    );
    assert!(!waiter.is_finished(), "nothing is delivered yet");
    actor
        .socket
        .set_owned_request_age(silent_request.transaction_id, Duration::from_secs(10));
    pin_round_jitter(&mut actor, &walk_target);
    actor.tick_owned();
    let completion = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("completion joins")
        .expect("waiter task joins")
        .expect("result receiver stays joined")
        .expect("the walk finishes after the silent expiry");
    assert!(completion.items().is_empty());
    assert!(quiet(&peers[1]), "the silent candidate is not asked again");
}

/// After `close` the export returns the same shutdown error class the neighboring
/// handle methods return: the actor command channel is gone.
#[tokio::test]
async fn export_after_close_returns_the_shutdown_error() {
    let (_bootstrap, bootstrap_address) = captured_peer();
    let mut owner = OwnedDht::new(loopback(), &[bootstrap_address]).expect("bounded owned actor");
    owner.close().await.expect("clean shutdown");
    assert!(owner.warm_export().await.is_err(), "export fails after close");
}
