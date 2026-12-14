// Copyright 2026 PHPCRAFTdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! The growth measurement against an actual DHT actor: a peer that only receives
//! a `nodes` referral and is contacted but never answers does not change the
//! ordinary routing table, while the same peer answering an empty expected
//! response does. The single case runs the production path
//! (`RuntimeOwner::resolve_until` through the real `network_lookup`): the
//! routing-table readings go through the production sampler (`routing_size`).

use std::net::SocketAddr;
use std::time::Duration;

use iroh_base::{EndpointId, TransportAddr};
use n0_mainline::MutableItem;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::super::lookup::{grew, routing_size};
use crate::identity::Identity;
use crate::native_discovery::policy::RecordError;
use crate::native_discovery::runtime::clock::{ClockSample, TestClock};
use crate::native_discovery::runtime::owner::{
    LoopbackPeer, ResolveError, RuntimeError, RuntimeOwner, endpoint_key, to_mutable,
};
use crate::native_discovery::runtime::publisher::PublisherState;

/// The wall sample of the fixture record (microseconds), as in the seam fixtures.
const WALL: i64 = 1_700_000_000_000_000;

/// The stable responder id of fixture peer A across ALL of A's replies.
const ID_A: [u8; 20] = [0x41; 20];

/// The stable node id of fixture peer C: the referral's compact entry and every
/// one of C's own replies carry it, so C is not duplicated under several ids.
const ID_C: [u8; 20] = [0x45; 20];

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

/// End to end on the production path (`RuntimeOwner::resolve_until` through the
/// real `network_lookup`, no scripted cutoffs): the same empty walk classifies as
/// the growth-classified miss ONLY while an empty responder joins the ordinary
/// table mid-walk, and as the plain policy miss on the already-learned peers.
///
/// Node ids are stable per peer (parent warning A/C fix): A answers the startup
/// find_node AND its GET/referral replies under the same `ID_A`, and C answers
/// under `ID_C` in both the referral's compact node entry and its own replies —
/// without this, the same IP would enter the table under several ids. The
/// backend may also hold preexisting ids not covered by the fixture helper, so
/// no claim is made about WHICH peers the table contains or how many.
///
/// Derivation from the pinned backend (`Core::handle_response`): A's referral
/// reply and C's empty reply are both EXPECTED responses, so `should_add_node`
/// is true and both responders' `Node::new(author_id, from)` enter the shared
/// ordinary table; neither reply returns a value, so neither exits early.
/// Handshake timing: the post-baseline walks race the pinned `resolve_until`
/// against C's ONE empty handshake in a biased `select!` (handshake arm started
/// first), so C's empty reply provably lands DURING the walk; the `routing_size`
/// reading taken immediately before each walk is a local actor command polled
/// ahead of the GET (biased select in `network_lookup`), so it settles before
/// C's UDP round trip can insert anything; the after reading runs only after the
/// walk consumed C's reply, so C is already counted there. The prewarm walk
/// establishes the same baseline used for subsequent walks; the growth walk
/// strictly increases the sampled size (as observed by the production sampler)
/// and must
/// yield exactly `CacheMissAfterGrowth`; the negative walk on the same learned
/// peers samples an unchanged before/after pair and must yield exactly
/// `Policy(RecordError::CacheMiss)`. Relations (`after > before`, equality) are
/// asserted instead of exact counts where a count is not certain.
#[tokio::test]
async fn resolve_until_classifies_growth_only_while_an_empty_responder_joins_mid_walk() {
    let mut peer_a = LoopbackPeer::bind().await;
    let mut peer_c = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap) = peer_a.address else {
        panic!("IPv4 bootstrap");
    };
    let clock = TestClock::new(WALL);
    let mut owner = RuntimeOwner::start_controlled(
        Identity::from_seed([0x5f; 32]),
        "127.0.0.1:0".parse().expect("loopback"),
        &[bootstrap],
        clock.clone(),
    )
    .expect("actual runtime owner");
    let item = record_at(0x60, WALL, "127.0.0.1:9102".parse().expect("address"));
    let key = EndpointId::from_bytes(item.key()).expect("key");
    let target = MutableItem::target_from_key(item.key(), None);
    let (signal_a, _) = oneshot::channel();
    let (signal_b, _) = oneshot::channel();
    let referral = peer_c.address;
    let server_a = tokio::spawn(async move {
        peer_a
            .serve_target_aware_bootstrap_with_ids(
                target, target, referral, signal_a, signal_b, ID_A, ID_C,
            )
            .await;
    });
    // Prewarm walk: A refers the still-silent C and the walk ends empty-handed,
    // establishing the same baseline used for the subsequent walks. The
    // referral's
    // arrival at C is proven WITHOUT answering it (C stays silent).
    let prewarmed = tokio::time::timeout(
        Duration::from_secs(15),
        owner.resolve_until(key, Instant::now() + Duration::from_secs(8)),
    )
    .await
    .expect("bounded prewarm walk");
    assert!(
        prewarmed.is_err(),
        "C never answers, so no record arrives: {prewarmed:?}"
    );
    let contacted = tokio::time::timeout(
        Duration::from_secs(1),
        peer_c.observe_get_once(target, ID_C),
    )
    .await;
    assert!(contacted.is_ok(), "the prewarm referral reached C");
    let handle = owner.dht_handle().expect("handle");
    let baseline = routing_size(&handle, Instant::now() + Duration::from_secs(2)).await;
    assert!(
        baseline.is_some(),
        "the production `routing_size` sample settles before the walk"
    );
    // The growth walk is proven in-flight: the pinned walk and C's ONE empty
    // handshake under the stable id ID_C run in a biased `select!` — the
    // handshake arm is started (polled) BEFORE the walk arm, and the walk's own
    // baseline reading is biased ahead of its GET inside `network_lookup`, so
    // the ordering baseline -> GET -> C's empty reply is deterministic. The
    // handshake completing proves C was queried and answered DURING the walk;
    // C's expected response joins the ordinary table, and the empty miss must
    // classify as the growth-classified one — exactly. The pre-read is taken
    // immediately before the pinned walk starts, through the production sampler.
    let before_growth = routing_size(&handle, Instant::now() + Duration::from_secs(2)).await;
    assert!(before_growth.is_some(), "the growth pre-read settles");
    let grown = tokio::time::timeout(Duration::from_secs(12), async {
        let bound = Instant::now() + Duration::from_secs(8);
        let walk = owner.resolve_until(key, bound);
        tokio::pin!(walk);
        tokio::select! {
            biased;
            contacted = tokio::time::timeout(
                Duration::from_secs(3),
                peer_c.serve_empty_under_id_once(target, ID_C),
            ) => {
                assert!(contacted.is_ok(), "the growth walk reached C");
            }
            completion = walk.as_mut() => panic!(
                "the walk ended before C's empty reply was captured: {completion:?}",
            ),
        }
        walk.as_mut().await
    })
    .await
    .expect("bounded growth walk");
    assert!(
        matches!(
            grown,
            Err(RuntimeError::Resolve(ResolveError::CacheMissAfterGrowth))
        ),
        "the empty walk with a mid-walk join is growth-typed: {grown:?}",
    );
    let after_growth = routing_size(&handle, Instant::now() + Duration::from_secs(2)).await;
    assert!(after_growth.is_some(), "the growth post-read settles");
    assert!(
        grew(before_growth, after_growth),
        "the empty responder C joined mid-walk: {before_growth:?} -> {after_growth:?}",
    );
    // Negative twin on the same learned peers: the SAME empty handshake shape
    // (another one-shot empty reply under the already-learned stable ID_C) races
    // the walk live again; C is already in the table, so the readings sampled
    // immediately before and after the walk must be EQUAL and the identical
    // empty walk must stay the plain policy miss.
    let before_plain = routing_size(&handle, Instant::now() + Duration::from_secs(2)).await;
    assert!(before_plain.is_some(), "the plain pre-read settles");
    let plain = tokio::time::timeout(Duration::from_secs(12), async {
        let bound = Instant::now() + Duration::from_secs(8);
        let walk = owner.resolve_until(key, bound);
        tokio::pin!(walk);
        tokio::select! {
            biased;
            contacted = tokio::time::timeout(
                Duration::from_secs(3),
                peer_c.serve_empty_under_id_once(target, ID_C),
            ) => {
                assert!(contacted.is_ok(), "the plain walk reached C");
            }
            completion = walk.as_mut() => panic!(
                "the twin walk ended before C's empty reply was captured: {completion:?}",
            ),
        }
        walk.as_mut().await
    })
    .await
    .expect("bounded plain walk");
    assert!(
        matches!(
            plain,
            Err(RuntimeError::Resolve(ResolveError::Policy(
                RecordError::CacheMiss
            )))
        ),
        "the empty walk on an unchanged table is the plain miss: {plain:?}",
    );
    let after_plain = routing_size(&handle, Instant::now() + Duration::from_secs(2)).await;
    assert!(after_plain.is_some(), "the plain post-read settles");
    assert_eq!(
        after_plain, before_plain,
        "a second empty reply from a learned peer changes no ordinary count",
    );
    assert!(
        !grew(before_plain, after_plain),
        "the twin walk is no growth"
    );
    server_a.abort();
    let _ = server_a.await;
    owner.close().await.expect("actual joins");
}
