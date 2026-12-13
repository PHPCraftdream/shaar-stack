// Copyright 2026 PHPCRAFTdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! The growth measurement against an actual DHT actor: a peer that only receives
//! a `nodes` referral and is contacted but never answers does not change the
//! ordinary routing table, while the same peer answering an expected response
//! does. All readings run through the production sampler (`routing_size`); the
//! controlled walks run the owned handle's real resolve API.

use std::net::SocketAddr;
use std::time::Duration;

use iroh_base::{EndpointId, TransportAddr};
use n0_mainline::MutableItem;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::super::lookup::{grew, routing_size};
use crate::identity::Identity;
use crate::native_discovery::runtime::clock::{ClockSample, TestClock};
use crate::native_discovery::runtime::owner::{
    LoopbackPeer, RuntimeOwner, endpoint_key, to_mutable,
};
use crate::native_discovery::runtime::publisher::PublisherState;

/// The wall sample of the fixture record (microseconds), as in the seam fixtures.
const WALL: i64 = 1_700_000_000_000_000;

/// A valid signed record served by the fixture responder (as in the seam fixtures).
fn record_at(seed: u8, sequence: i64, address: SocketAddr) -> MutableItem {
    let identity = Identity::from_seed([seed; 32]);
    let mut publisher = PublisherState::new(endpoint_key(&identity).expect("key"));
    let sample = ClockSample {
        wall_us: sequence,
        monotonic_before_us: 0,
        monotonic_after_us: 0,
    };
    let (_, signed) = publisher
        .replace(&identity, &[TransportAddr::Ip(address)], sample)
        .expect("upstream signed record");
    to_mutable(&signed.expect("signed snapshot")).expect("typed item")
}

/// A peer that only receives a `nodes` referral and is contacted but never
/// answers does not change the ordinary routing table, while the same peer
/// answering an expected response under its own distinct id does: the negative is
/// shown from two actual `info()` readings across a real referral-only walk, the
/// positive from a real controlled GET whose receipt is asserted.
#[tokio::test]
async fn a_real_ordinary_table_grows_only_when_the_referred_peer_answers() {
    let mut peer_a = LoopbackPeer::bind().await;
    let mut peer_c = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap) = peer_a.address else {
        panic!("IPv4 bootstrap");
    };
    let clock = TestClock::new(WALL);
    let mut owner = RuntimeOwner::start_controlled(
        Identity::from_seed([0x5c; 32]),
        "127.0.0.1:0".parse().expect("loopback"),
        &[bootstrap],
        clock.clone(),
    )
    .expect("actual runtime owner");
    // The record exists only at C; the queried key derives from it, so C's
    // fixture record arm matches the queried target.
    let item_c = record_at(0x5d, WALL, "127.0.0.1:9101".parse().expect("address"));
    let key_s = EndpointId::from_bytes(item_c.key()).expect("key");
    let target_s = MutableItem::target_from_key(item_c.key(), None);
    // A: synthetic-target GETs get a referral to the (still silent) C; every
    // other query is answered, so A is a responder and enters the table.
    let (signal_a, _) = oneshot::channel();
    let (signal_b, _) = oneshot::channel();
    let referral = peer_c.address;
    let server_a = tokio::spawn(async move {
        peer_a
            .serve_target_aware_bootstrap(target_s, target_s, referral, signal_a, signal_b)
            .await;
    });
    // Walk one: the referral reaches C, C never answers, the walk ends empty-handed.
    let walked = tokio::time::timeout(
        Duration::from_secs(15),
        owner.resolve_until(key_s, Instant::now() + Duration::from_secs(8)),
    )
    .await
    .expect("bounded first walk");
    assert!(
        walked.is_err(),
        "C never answers, so no record arrives: {walked:?}"
    );
    let contacted =
        tokio::time::timeout(Duration::from_secs(1), peer_c.capture_get(target_s)).await;
    assert!(contacted.is_ok(), "the referral reached C");
    let handle = owner.dht_handle().expect("handle");
    let before = routing_size(&handle, Instant::now() + Duration::from_secs(2)).await;
    assert_eq!(
        before,
        Some(1),
        "only A, the actual responder, is in the table"
    );
    // A second controlled walk: A answers with the same `nodes` referral again.
    // The resolve and the bounded capture of the referred GET are polled
    // concurrently, so the GET is actually sent while the capture waits and the
    // proof comes from this walk, not a stale first-walk packet. If the walk ends
    // before the GET reached C, the case fails with the walk's result; after the
    // handshake the same resolve future is awaited to its deadline/completion.
    let referred = tokio::time::timeout(Duration::from_secs(12), async {
        let bound = Instant::now() + Duration::from_secs(8);
        let walk = handle.resolve_mutable_until(target_s, bound);
        tokio::pin!(walk);
        // The capture arm only asserts the handshake and yields `()`, so the
        // macro drops both arm futures before the resolve is awaited below
        // (no borrow overlap with the pinned `walk`).
        tokio::select! {
            biased;
            contacted = tokio::time::timeout(
                Duration::from_secs(3),
                peer_c.capture_get(target_s),
            ) => {
                assert!(contacted.is_ok(), "the second referral reached C");
            }
            completion = walk.as_mut() => panic!(
                "the walk ended before the referred GET reached C: {completion:?}",
            ),
        }
        walk.as_mut().await
    })
    .await
    .expect("bounded referral walk");
    if let Ok(completion) = referred {
        assert!(
            completion.items().is_empty(),
            "the silent referred peer must yield no record: {completion:?}",
        );
    }
    let after_referral = routing_size(&handle, Instant::now() + Duration::from_secs(2)).await;
    assert_eq!(
        after_referral, before,
        "a `nodes` referral with no answering node changes no ordinary count",
    );
    assert!(
        !grew(before, after_referral),
        "the referral-only change is no strict growth",
    );
    // C now answers the queried target with the valid record under its own id
    // (0x45, distinct from A's stored one); the fixture's synthetic parameter is
    // never queried, so the record arm replies.
    let unqueried = n0_mainline::Id::from([0xff_u8; 20]);
    let server_c = tokio::spawn(async move {
        peer_c
            .serve_referral_holder(&item_c, unqueried, None, [0x45; 20], None, None)
            .await;
    });
    // The third walk is a controlled GET on the real resolve API: A refers C,
    // C's expected record response enters the completion, and C, an actual
    // responder, enters the table; only the receipt and growth are asserted.
    let completion =
        tokio::time::timeout(Duration::from_secs(15), handle.resolve_mutable(target_s))
            .await
            .expect("bounded third walk")
            .expect("the controlled GET completed");
    assert!(
        completion.network_completed(),
        "the walk reached the network"
    );
    assert!(
        !completion.items().is_empty(),
        "C's receipt is in the completion"
    );
    let end = routing_size(&handle, Instant::now() + Duration::from_secs(2)).await;
    assert_eq!(end, Some(2), "the actual responder C entered the table");
    assert!(
        grew(before, end),
        "an actual new responder is strict growth"
    );
    assert!(!grew(end, before), "a shrinking comparison is negative");
    // Both fixture servers are aborted and joined before the close, so no
    // fixture task survives into the owner teardown (joins of the cancelled
    // tasks yield JoinErrors, ignored on purpose).
    server_a.abort();
    server_c.abort();
    let _ = server_a.await;
    let _ = server_c.await;
    owner.close().await.expect("actual joins");
}
