// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::super::{RuntimeError, RuntimeOwner, endpoint_key, to_mutable};
use super::fixture::LoopbackPeer;
use crate::identity::Identity;
use crate::native_discovery::runtime::clock::TestClock;
use crate::native_discovery::runtime::owner::resolver::ResolvedAddresses;
use crate::native_discovery::runtime::publisher::PublisherState;
use iroh_base::TransportAddr;
use n0_mainline::MutableItem;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::Instant;

const WALL: i64 = 1_700_000_000_000_000;

async fn setup() -> (LoopbackPeer, RuntimeOwner, TestClock) {
    let peer = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap) = peer.address else {
        panic!("IPv4 bootstrap");
    };
    let clock = TestClock::new(WALL);
    let owner = RuntimeOwner::start_controlled(
        Identity::from_seed([0x71; 32]),
        "127.0.0.1:0".parse().expect("loopback"),
        &[bootstrap],
        clock.clone(),
    )
    .await
    .expect("actual runtime owner");
    (peer, owner, clock)
}

fn record(seed: u8, sequence: i64) -> MutableItem {
    let identity = Identity::from_seed([seed; 32]);
    let mut publisher = PublisherState::new(endpoint_key(&identity).expect("key"));
    let sample = crate::native_discovery::runtime::clock::ClockSample {
        wall_us: sequence,
        monotonic_before_us: 0,
        monotonic_after_us: 0,
    };
    let (_, signed) = publisher
        .replace(
            &identity,
            &[TransportAddr::Ip(
                "127.0.0.1:9001".parse().expect("address"),
            )],
            sample,
        )
        .expect("upstream signed record");
    to_mutable(&signed.expect("signed snapshot")).expect("typed item")
}

async fn resolve(
    owner: &mut RuntimeOwner,
    peer: &mut LoopbackPeer,
    item: &MutableItem,
) -> Result<ResolvedAddresses, RuntimeError> {
    let key = iroh_base::EndpointId::from_bytes(item.key()).expect("expected key");
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            result = owner.resolve_until(key, Instant::now() + Duration::from_secs(10)) => result,
            _ = peer.serve_record(item) => unreachable!("server runs until request completes"),
        }
    })
    .await
    .expect("bounded real resolution")
}

#[tokio::test]
async fn real_get_enters_policy_cache_and_expiry_requires_a_new_network_query() {
    let (mut peer, mut owner, clock) = setup().await;
    let item = record(0x72, WALL);
    let key = iroh_base::EndpointId::from_bytes(item.key()).expect("key");
    let first = resolve(&mut owner, &mut peer, &item)
        .await
        .expect("real GET winner");
    assert_eq!(
        first.addresses(),
        &["127.0.0.1:9001".parse::<SocketAddr>().expect("address")]
    );
    drop(first);

    clock.set_wall(WALL + 29_999_999);
    clock.set_monotonic(29_999_999);
    let cached = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::select! {
            result = owner.resolve_until(key, Instant::now() + Duration::from_secs(10)) => result,
            _ = peer.capture_get(MutableItem::target_from_key(item.key(), None)) => {
                panic!("fresh SDK cache must not issue a GET");
            }
        }
    })
    .await
    .expect("cache lookup completes without network")
    .expect("cache hit");
    assert_eq!(
        cached.addresses(),
        &["127.0.0.1:9001".parse::<SocketAddr>().expect("address")]
    );
    drop(cached);

    clock.set_wall(WALL + 30_000_000);
    clock.set_monotonic(30_000_000);
    let refreshed = resolve(&mut owner, &mut peer, &item)
        .await
        .expect("new network receipt");
    assert_eq!(refreshed.addresses().len(), 1);
    drop(refreshed);
    owner
        .close()
        .await
        .expect("actual publisher and socket joins");
}

#[tokio::test]
async fn cancelled_real_get_cannot_cache_a_late_packet_and_later_query_recovers() {
    let (mut peer, mut owner, _) = setup().await;
    let item = record(0x73, WALL);
    let key = iroh_base::EndpointId::from_bytes(item.key()).expect("key");
    let target = MutableItem::target_from_key(item.key(), None);
    let mut request = Box::pin(owner.resolve_until(key, Instant::now() + Duration::from_secs(10)));
    let (source, transaction) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::select! {
            held = peer.capture_get(target) => held,
            result = &mut request => panic!("GET completed before held response: {result:?}"),
        }
    })
    .await
    .expect("actual GET captured");
    drop(request);
    peer.reply_get(source, &transaction, &item).await;

    let mut request = Box::pin(owner.resolve_until(key, Instant::now() + Duration::from_secs(10)));
    let (next_source, next_transaction) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::select! {
            held = peer.capture_get(target) => held,
            result = &mut request => panic!("cancelled query minted a cache hit: {result:?}"),
        }
    })
    .await
    .expect("new GET is required");
    assert_ne!(
        next_transaction, transaction,
        "late response cannot become the new transaction"
    );
    peer.reply_get(next_source, &next_transaction, &item).await;
    let result = tokio::time::timeout(Duration::from_secs(10), request)
        .await
        .expect("new GET completes")
        .expect("new receipt accepted");
    assert_eq!(result.addresses().len(), 1);
    drop(result);
    owner
        .close()
        .await
        .expect("actual joins after cancellation");
}

#[tokio::test]
async fn original_get_deadline_expires_while_a_real_packet_is_held() {
    let (mut peer, mut owner, _) = setup().await;
    let item = record(0x74, WALL);
    let key = iroh_base::EndpointId::from_bytes(item.key()).expect("key");
    assert!(matches!(
        owner.resolve_until(key, Instant::now()).await,
        Err(RuntimeError::DeadlineExceeded)
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut request = Box::pin(owner.resolve_until(key, deadline));
    let (source, transaction) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::select! {
            held = peer.capture_get(MutableItem::target_from_key(item.key(), None)) => held,
            result = &mut request => panic!("unexpected early completion: {result:?}"),
        }
    })
    .await
    .expect("actual GET before original deadline");
    tokio::time::pause();
    tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
    let result = request.await;
    assert!(
        matches!(result, Err(RuntimeError::DeadlineExceeded)),
        "original deadline: {result:?}"
    );
    tokio::time::resume();
    peer.reply_get(source, &transaction, &item).await;
    owner.close().await.expect("actual joins after deadline");
}

#[tokio::test]
async fn resolution_clock_fault_revokes_publication_and_stays_terminal_after_catchup() {
    let (mut peer, mut owner, clock) = setup().await;
    let address = TransportAddr::Ip("127.0.0.1:9001".parse().expect("address"));
    let publication = owner.replace(vec![address]);
    let (published, _) = tokio::join!(publication, peer.serve_until_put());
    published.expect("actual PUT acknowledged");
    let item = record(0x75, WALL);
    let key = iroh_base::EndpointId::from_bytes(item.key()).expect("key");
    drop(
        resolve(&mut owner, &mut peer, &item)
            .await
            .expect("real GET"),
    );

    clock.set_wall(WALL - 1);
    assert!(matches!(
        owner
            .resolve_until(key, Instant::now() + Duration::from_secs(10))
            .await,
        Err(RuntimeError::Publish(
            crate::native_discovery::runtime::publisher::PublishError::ClockFault
        ))
    ));
    assert!(
        !owner
            .barrier()
            .await
            .expect("actual cleanup barrier")
            .active
    );
    // The contract requires the explicit clock error after a terminal fault, not Closed.
    clock.set_wall(WALL + 1);
    assert!(matches!(
        owner
            .resolve_until(key, Instant::now() + Duration::from_secs(10))
            .await,
        Err(RuntimeError::Publish(
            crate::native_discovery::runtime::publisher::PublishError::ClockFault
        ))
    ));
    // A fault found by resolve also stops later publication with the explicit error.
    assert!(matches!(
        owner
            .replace(vec![TransportAddr::Ip(
                "127.0.0.1:9030".parse().expect("address")
            )])
            .await,
        Err(RuntimeError::Publish(
            crate::native_discovery::runtime::publisher::PublishError::ClockFault
        ))
    ));
    owner
        .close()
        .await
        .expect("actual joins after terminal clock fault");
}

#[tokio::test]
async fn delivered_sdk_results_retain_eight_actual_backend_result_leases() {
    let (mut peer, mut owner, _) = setup().await;
    let mut held = Vec::new();
    for seed in 0x80..0x88 {
        held.push(
            resolve(&mut owner, &mut peer, &record(seed, WALL))
                .await
                .expect("charged result"),
        );
    }
    let ninth = record(0x88, WALL);
    let key = iroh_base::EndpointId::from_bytes(ninth.key()).expect("ninth key");
    let deadline = Instant::now() + Duration::from_secs(3);
    let blocked = tokio::select! {
        result = owner.resolve_until(key, deadline) => result,
        _ = peer.capture_get(MutableItem::target_from_key(ninth.key(), None)) => {
            panic!("eight delivered results must prevent a ninth actual GET");
        }
    };
    assert!(
        matches!(blocked, Err(RuntimeError::DeadlineExceeded)),
        "bounded admission: {blocked:?}"
    );
    drop(held.pop());
    let recovered = resolve(&mut owner, &mut peer, &ninth)
        .await
        .expect("released result charge reused");
    assert_eq!(recovered.addresses().len(), 1);
    drop(recovered);
    drop(held);
    owner
        .close()
        .await
        .expect("actual joins with result leases released");
}

#[tokio::test]
async fn real_empty_get_is_a_cache_miss_and_signed_invalid_profile_cannot_poison_recovery() {
    use crate::native_discovery::codec::DecodeError;
    use crate::native_discovery::policy::RecordError;
    use crate::native_discovery::runtime::owner::resolver::ResolveError;
    use crate::native_discovery::runtime::publisher::SignedSnapshot;
    use iroh_dns::endpoint_info::{EndpointData, EndpointInfo};

    let (mut peer, mut owner, _clock) = setup().await;
    let valid = record(0x79, WALL);
    let key = iroh_base::EndpointId::from_bytes(valid.key()).expect("key");
    // The original 10 s caller deadline: the parked walk releases through the
    // drained-other-work condition as soon as its empty batch is processed, so the
    // entry + 10 s park cutoff is only a MAXIMUM and the CacheMiss is returned well
    // inside the original deadline — no product timeout needs widening.
    let mut request = Box::pin(owner.resolve_until(key, Instant::now() + Duration::from_secs(10)));
    // Counts the GETs the peer captured. The count is raised BEFORE the reply is sent, so a
    // walk that ends is always preceded by it; a signal sent after the reply would race with
    // the immediate release of the walk (the walk may end first, which is legitimate).
    let served = std::cell::Cell::new(0_u32);
    async fn empty_server(peer: &mut LoopbackPeer, key: &[u8; 32], served: &std::cell::Cell<u32>) {
        let target = MutableItem::target_from_key(key, None);
        loop {
            let (source, transaction) = peer.capture_get(target).await;
            served.set(served.get() + 1);
            peer.reply_empty_get(source, &transaction).await;
        }
    }
    // Every GET is answered immediately with the empty token-only reply, so the empty
    // batch itself drives the walk to its normal empty completion (nothing is withheld).
    // The product resolve opts into the parked conditional re-seed
    // (`resolve_mutable_until_reseeded` in `network_lookup`), so the empty batch PARKS
    // the walk instead of ending it. The park releases IMMEDIATELY because no other
    // non-parked iterative query is running on this actor: the other-work set is
    // already drained, so the entry + 10 s cutoff is only a MAXIMUM that applies while
    // other work remains. The released walk returns its ORIGINAL empty result,
    // which the product maps to a policy CacheMiss before the original deadline
    // (`prepare_query`: an empty network batch is a miss; only a completion after
    // the original deadline substitutes `DeadlineExceeded`).
    let empty = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            result = &mut request => result,
            _ = empty_server(&mut peer, valid.key(), &served) => {
                unreachable!("serve until completion")
            }
        }
    })
    .await
    .expect("bounded first empty walk");
    assert!(
        served.get() >= 1,
        "the walk must not end before its first empty batch is served: {empty:?}"
    );
    // The walk may carry either miss discriminant, and the variant is NOT
    // derivable with certainty here: this is the owner's FIRST walk, so whether
    // the bootstrap peer already sits in the ordinary routing table before the
    // baseline reading is not pinned. The peer's own empty reply is an expected
    // response and inserts it, so a table of 0 -> 1 classifies as the
    // growth-classified miss while an already-populated 1 -> 1 table stays the
    // plain policy miss; both are correct product behavior for this case.
    assert!(matches!(
        empty,
        Err(RuntimeError::Resolve(
            ResolveError::Policy(RecordError::CacheMiss) | ResolveError::CacheMissAfterGrowth
        ))
    ));
    drop(request);

    let identity = Identity::from_seed([0x79; 32]);
    let data = EndpointData::new(
        [TransportAddr::Ip(
            "0.0.0.0:9001".parse().expect("forbidden IP"),
        )]
        .into_iter()
        .collect(),
    );
    let packet = EndpointInfo::from_parts(key, data)
        .to_pkarr_signed_packet_at(
            &identity.transport_key(),
            30,
            u64::try_from(WALL).expect("timestamp"),
        )
        .expect("upstream signs the deliberately invalid native address");
    let invalid = to_mutable(&SignedSnapshot {
        timestamp_us: WALL,
        bytes: packet.as_bytes().to_vec(),
    })
    .expect("valid signature and typed fields");
    assert!(matches!(
        resolve(&mut owner, &mut peer, &invalid).await,
        Err(RuntimeError::Resolve(ResolveError::Decode(
            DecodeError::InvalidAddress
        )))
    ));
    let recovered = resolve(&mut owner, &mut peer, &record(0x79, WALL + 1))
        .await
        .expect("valid real response after rejection");
    assert_eq!(recovered.addresses().len(), 1);
    drop(recovered);
    owner
        .close()
        .await
        .expect("actual joins after empty and invalid records");
}

#[tokio::test]
async fn completed_real_get_cannot_commit_after_the_original_handoff_deadline() {
    use crate::native_discovery::runtime::clock::ClockSample;
    use crate::native_discovery::runtime::owner::resolver::ResolveError;

    let (mut peer, mut owner, _) = setup().await;
    let item = record(0x7a, WALL);
    let key = iroh_base::EndpointId::from_bytes(item.key()).expect("key");
    let target = MutableItem::target_from_key(item.key(), None);
    let handle = owner.dht_handle().expect("actual actor handle");
    let completion = tokio::select! {
        result = handle.resolve_mutable(target) => result.expect("actual backend completion"),
        _ = peer.serve_record(&item) => unreachable!("serve until completion"),
    };
    assert!(completion.network_completed());
    assert!(!completion.items().is_empty());
    let sample = ClockSample {
        wall_us: WALL,
        monotonic_before_us: 0,
        monotonic_after_us: 0,
    };
    assert!(
        owner
            .resolver
            .begin(key, sample)
            .expect("admit expected key")
            .is_none()
    );
    assert!(matches!(
        owner
            .resolver
            .complete(key, completion, sample, Instant::now())
            .await,
        Err(ResolveError::DeadlineExceeded)
    ));

    let mut request = Box::pin(owner.resolve_until(key, Instant::now() + Duration::from_secs(10)));
    let (source, transaction) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::select! {
            held = peer.capture_get(target) => held,
            result = &mut request => panic!("expired handoff populated usable cache: {result:?}"),
        }
    })
    .await
    .expect("fresh network query required");
    peer.reply_get(source, &transaction, &item).await;
    drop(request.await.expect("fresh response accepted"));
    owner
        .close()
        .await
        .expect("actual joins after rejected handoff");
}

/// OBS-1: a successful resolve through the real loopback fixture yields the
/// stable route-line observation `found` with the actual address count.
#[tokio::test]
async fn the_route_line_observation_reports_found_from_a_real_resolve() {
    let (mut peer, mut owner, _) = setup().await;
    let item = record(0x76, WALL);
    let resolved = resolve(&mut owner, &mut peer, &item)
        .await
        .expect("real GET winner");
    // The dialer classifies the EXISTING resolver result: one signed address.
    let observation =
        crate::network::observe::ResolveObservation::from_answer(Some(resolved.addresses().len()));
    assert_eq!(
        observation.outcome,
        crate::network::observe::ResolveOutcome::Found
    );
    assert_eq!(observation.record, 1);
    assert_eq!(
        crate::network::observe::client_route(
            crate::network::observe::RoutePath::Native,
            observation,
            7
        ),
        "shaar-client: route path=native candidates=record:1,hint:0 resolve=found elapsed_ms=7"
    );
    drop(resolved);
    owner
        .close()
        .await
        .expect("actual publisher and socket joins");
}

/// The conditional re-seed of a PARKED record walk, triggered by a distinct query
/// on the SAME owned actor — a topology the test owns end to end.
///
/// Deterministic product topology (`Core::handle_response`): a `nodes` referral is
/// added ONLY to the answering query's private candidate shortlist; ONLY the
/// actual responder `Node::new(id, from)` of an expected response enters the
/// shared routing table. So peer B must itself ANSWER a request to grow the
/// ordinary table — hence the record walk must query B, not merely see a referral.
///
/// Ordering is dictated by `Actor::tick_owned`: it calls
/// `service_owned_reseed_parks` immediately after waiter pruning at the START of
/// EVERY tick, and `reseed.rs` releases a park as soon as `!other_working` — no
/// OTHER non-parked iterative query is unfinished. A lone parked record walk
/// therefore releases on the very next tick, so another working query MUST already
/// exist on the actor when the empty record reply is processed. The sequence below
/// starts the trigger query FIRST and keeps a request of it genuinely in flight
/// (peer B holds its reply behind a deterministic gate) across the park moment.
///
/// Sequence (Tokio time starts paused; NO packet is ever delayed except peer B's
/// single gated trigger reply, whose hold lasts only as long as task scheduling
/// needs to deliver and process the bootstrap's empty record reply — far below any
/// RPC timeout, so nothing expires):
/// 1. The trigger query starts FIRST via `resolve_mutable` on the same handle
///    (i.e. `resolve_mutable_until`, NO re-seed opt-in — it must be ordinary
///    non-parked other work). The bootstrap promptly answers its synthetic-target
///    GET with the `nodes` referral to distinct peer B (private shortlist only)
///    and `synthetic_served` fires AFTER that send. The actor then walks the
///    referral and sends its GET to B; B HOLDS that reply behind the gate.
/// 2. The record resolve (`owner.resolve_until`, admitted through
///    `resolve_mutable_until_reseeded` in `network_lookup`) starts SECOND. The
///    bootstrap answers its record-target GET with the prompt empty token-only
///    reply and `record_empty` fires AFTER that send. When the actor processes
///    that empty batch, the trigger query is unfinished (a request to B is in
///    flight), so `!other_working` is false and the walk PARKS once, bounded by
///    min(original deadline, entry + 10 s). The signal alone does not prove the
///    park; the proof is that the resolve has NOT completed here and still
///    completes later — with B's record — after the park's release path.
/// 3. With time still paused (the only periodic wake is the 1 s owned maintenance
///    tick on the controlled clock), the empty reply is given scheduling room
///    with `yield_now`s and the record waiter is polled: it must still be
///    PENDING — the park held because the trigger was working.
/// 4. The gate opens and B promptly answers the trigger GET with `r={id, token,
///    nodes -> C}` and NO item — THIS expected response inserts B `(id, source)`
///    into the SHARED ordinary routing table. C promptly answers the second hop
///    empty and the trigger query drains.
/// 5. With the trigger drained, `service_owned_reseed_parks` releases the parked
///    walk (the trigger no longer counts as other working; the table is below the
///    16-node release threshold and the cutoff has not passed). The release offer
///    adds B — newly learned, unvisited for the record target; the bootstrap is
///    already visited — and B promptly answers with the valid signed record. The
///    ORIGINAL record waiter resolves to exactly `127.0.0.1:9001`.
#[tokio::test]
async fn parked_empty_walk_reseeds_from_a_separate_same_actor_query() {
    let (mut peer, mut owner, _clock) = setup().await;
    let item = record(0x7d, WALL);
    let key = iroh_base::EndpointId::from_bytes(item.key()).expect("key");
    let target = MutableItem::target_from_key(item.key(), None);
    let synthetic_key = endpoint_key(&Identity::from_seed([0x7e; 32])).expect("synthetic key");
    let synthetic_target = MutableItem::target_from_key(synthetic_key.as_bytes(), None);
    // The handle is captured BEFORE `owner` is borrowed by the pinned resolve.
    let handle = owner.dht_handle().expect("actual actor handle");
    let mut holder_b = LoopbackPeer::bind().await;
    let mut holder_c = LoopbackPeer::bind().await;
    let (b_address, c_address) = (holder_b.address, holder_c.address);
    let (record_empty_tx, record_empty_rx) = tokio::sync::oneshot::channel::<()>();
    let (synthetic_served_tx, synthetic_served_rx) = tokio::sync::oneshot::channel::<()>();
    // The deterministic gate: peer B holds ONLY its first synthetic-target reply
    // until this fires. No timed sleep anywhere — the hold is bounded by task
    // scheduling of the record query's round trip, not by wall or virtual time.
    // `gate_entered_rx` proves B actually RECEIVED that trigger GET and is holding
    // its reply BEFORE the gate is opened.
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let (gate_entered_tx, gate_entered_rx) = tokio::sync::oneshot::channel::<()>();

    let item_c = item.clone();
    let server_c = tokio::spawn(async move {
        // Peer C: answers the trigger query's GET promptly empty so it drains,
        // and record-target GETs with the valid signed record.
        holder_c
            .serve_referral_holder(&item_c, synthetic_target, None, [0x43; 20], None, None)
            .await;
    });
    let item_b = item.clone();
    let server_b = tokio::spawn(async move {
        // Peer B: its gated synthetic-target response carries the referral to C
        // AND is what inserts B's (id, source) into the shared routing table; it
        // also serves the record to the re-seeded walk.
        holder_b
            .serve_referral_holder(
                &item_b,
                synthetic_target,
                Some(c_address),
                [0x42; 20],
                Some(gate_entered_tx),
                Some(gate_rx),
            )
            .await;
    });
    let fixture = tokio::spawn(async move {
        peer.serve_target_aware_bootstrap(
            target,
            synthetic_target,
            b_address,
            record_empty_tx,
            synthetic_served_tx,
        )
        .await;
    });

    // THE TRIGGER QUERY starts FIRST, so a working iterative query exists on the
    // actor before the record walk's empty batch can park (and be instantly
    // released through the all-other-work-drained branch). The bootstrap promptly
    // returns the referral to peer B and `synthetic_served` fires after that send;
    // the actor then sends its GET to B, which peer B holds behind the gate.
    let mut trigger = Box::pin(tokio::time::timeout(
        Duration::from_secs(30),
        handle.resolve_mutable(synthetic_target),
    ));
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            served = synthetic_served_rx => {
                served.expect("trigger query's bootstrap GET answered with the referral")
            }
            result = &mut trigger => panic!(
                "trigger query must not complete before the record walk starts: {result:?}"
            ),
        }
    })
    .await
    .expect("bounded synthetic referral");

    // WALK 1 starts SECOND: its record-target GET is answered empty and promptly
    // (`record_empty` fires only after that send). At that moment the trigger
    // query has a request in flight to peer B (gated), so the actor's
    // `service_owned_reseed_parks` cannot release the park via `!other_working`.
    let mut request = Box::pin(owner.resolve_until(key, Instant::now() + Duration::from_secs(30)));
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::select! {
            record_empty = record_empty_rx => {
                record_empty.expect("walk 1 empty batch served")
            }
            result = &mut request => panic!(
                "walk must park after its first empty batch, not resolve: {result:?}"
            ),
        }
    })
    .await
    .expect("bounded first empty reply");

    // Prove peer B actually RECEIVED the trigger GET and is still holding its reply
    // behind the gate before any further actor processing is given room: B only sends
    // this signal after the first synthetic-target GET arrived (before awaiting the
    // gate), so once it fires the trigger query has a genuinely in-flight, withheld
    // request — the exact `other working` state that must keep the park held.
    tokio::time::timeout(Duration::from_secs(15), gate_entered_rx)
        .await
        .expect("bounded trigger GET delivery")
        .expect("peer B received the trigger GET and holds its reply");

    // Real time: a paused clock would auto-advance while the runtime waits for
    // real UDP and expire the park bound. The gated trigger query keeps other
    // work in flight, so no maintenance tick can release the park. Give the
    // actor's event loop scheduling room to process the empty reply (and insert
    // the park), then assert the original waiter is STILL PENDING — it did not
    // complete as a CacheMiss through an immediate all-work-drained release.
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let still_pending = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(matches!(
            std::future::Future::poll(std::pin::Pin::new(&mut request), cx),
            std::task::Poll::Pending,
        ))
    })
    .await;
    assert!(
        still_pending,
        "the parked record walk must not complete while the trigger query is gated"
    );

    // Open the gate: peer B answers the trigger GET immediately with the referral
    // to peer C and NO item — this expected response inserts B into the ordinary
    // shared routing table; C's prompt empty reply drains the query.
    let _ = gate_tx.send(());
    let completion = trigger
        .await
        .expect("bounded trigger query")
        .expect("trigger query completion");
    assert!(
        completion.network_completed(),
        "the trigger query walked the network"
    );
    assert!(
        completion.items().is_empty(),
        "the synthetic key deliberately holds no record"
    );

    // With B now in the ordinary routing table and the trigger query drained,
    // the parked record walk releases at the next park-service tick, offers the
    // current table (the bootstrap is already visited; B is newly learned and
    // unvisited for the record target), and B promptly answers with the valid
    // signed record; the ORIGINAL waiter receives it.
    let result = tokio::time::timeout(Duration::from_secs(15), request)
        .await
        .expect("bounded re-seeded walk")
        .expect("the referred holder's record delivered to the original waiter");
    assert_eq!(
        result.addresses(),
        &["127.0.0.1:9001".parse::<SocketAddr>().expect("address")]
    );
    drop(result);

    fixture.abort();
    let _ = fixture.await;
    server_b.abort();
    let _ = server_b.await;
    server_c.abort();
    let _ = server_c.await;
    owner
        .close()
        .await
        .expect("actual publisher and socket joins");
}
