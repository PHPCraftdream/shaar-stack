//! Paused-time clock-jump cases of the live maintenance wake path: one
//! detected sleep/wake raises exactly one actual reflexive self lookup on the
//! wire (a direct own-target GET captured on the loopback DHT peer, never the
//! control epoch watch), two separately sampled jumps with the first lookup
//! still outstanding coalesce into that one probe, and a wake whose walk
//! brings no fresh vote retains the cached address while only the normal
//! cadence retries. The rig is a dial-only maintenance, so there is no active
//! publication anywhere; publication cases live in the `put_rig` half below.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::identity::Identity;
use crate::native_discovery::runtime::owner::{LoopbackPeer, RuntimeOwner, TestClock};
use crate::startup::resources::maintain::handle::TestEndpoints;

use super::super::*;
use super::*;

const WALL: i64 = 1_700_000_000_000_000;
/// One maintenance wake-probe window: the production sampler runs every 5 s,
/// so one 6 s advance always covers one probe tick with margin.
const WINDOW: Duration = Duration::from_secs(6);
/// Real-time bound for waiting on one direct own-target GET capture (the
/// lookup itself runs on real sockets after the paused advance resumes).
const LOOKUP: Duration = Duration::from_secs(5);
/// Real-time bound for asserting that no lookup follows.
const SILENCE: Duration = Duration::from_millis(700);
/// Real-time window in which every query and publication after a wake is
/// served and recorded.
const SERVE: Duration = Duration::from_secs(3);
/// One reflexive cadence window: the sampler retries on the ordinary 60 s
/// schedule, so one 60 s advance covers exactly one further probe tick.
const CADENCE: Duration = Duration::from_secs(60);

/// The DHT lookup target of the rig's own identity: the reflexive self lookup
/// asks the loopback peer for exactly this target.
fn own_target(seed: u8) -> n0_mainline::Id {
    let identity = Identity::from_seed([seed; 32]);
    let id = iroh_base::EndpointId::from_bytes(&identity.public_key_bytes())
        .expect("identity key is an EndpointId");
    n0_mainline::MutableItem::target_from_key(id.as_bytes(), None)
}

/// A publishable endpoint with one loopback candidate on `port`.
fn endpoint_of(seed: u8, port: u16) -> iroh::EndpointAddr {
    let id = iroh_base::EndpointId::from_bytes(&Identity::from_seed([seed; 32]).public_key_bytes())
        .expect("identity key is an EndpointId");
    iroh::EndpointAddr::from_parts(
        id,
        [iroh::TransportAddr::Ip(SocketAddr::from((
            [127, 0, 0, 1],
            port,
        )))],
    )
}

/// An endpoint with NO addresses: the publisher signs nothing, so the loop
/// runs with no active publication at all.
fn empty_endpoint_of(seed: u8) -> iroh::EndpointAddr {
    let id = iroh_base::EndpointId::from_bytes(&Identity::from_seed([seed; 32]).public_key_bytes())
        .expect("identity key is an EndpointId");
    iroh::EndpointAddr::from_parts(id, [] as [iroh::TransportAddr; 0])
}

/// Bounded real-time wait for the wake self GET on the wire: the lookup runs
/// on real sockets after the paused advance resumes.
async fn expect_get(peer: &mut LoopbackPeer, target: n0_mainline::Id) -> (SocketAddr, Vec<u8>) {
    tokio::time::timeout(LOOKUP, peer.capture_get(target))
        .await
        .expect("the wake self lookup arrived within the bounded window")
}

/// Bounded real-time observation that NO own-target GET follows. A violating
/// GET is answered before the failure so the walk does not hang.
async fn assert_no_get(peer: &mut LoopbackPeer, target: n0_mainline::Id, why: &'static str) {
    if let Ok((source, transaction)) = tokio::time::timeout(SILENCE, peer.capture_get(target)).await
    {
        peer.reply_get_vote(source, &transaction, None).await;
        panic!("{why}");
    }
}

/// Bounded real-time wait until the exposed reflexive watch holds the vote.
async fn expect_exposed(exposed: &mut watch::Receiver<Option<IpAddr>>, vote: Ipv4Addr) {
    tokio::time::timeout(
        LOOKUP,
        exposed.wait_for(|current| *current == Some(IpAddr::V4(vote))),
    )
    .await
    .expect("the vote is exposed within the bounded window")
    .expect("the reflexive watch stays alive");
}

/// One LIVE maintenance loop over a controlled-clock owner in dial-only mode
/// (an actual Client: lookups only, never a record): the loopback peer is the
/// only DHT node, the wall clock is the rig's `TestClock` sampled by the
/// owner's own 5 s wake probe, the endpoint sender is retained by the caller,
/// and the exposed reflexive watch is returned for cached-address assertions.
async fn lookup_rig(
    seed: u8,
) -> (
    LoopbackPeer,
    TestClock,
    Maintenance,
    tokio::sync::watch::Sender<iroh::EndpointAddr>,
    watch::Receiver<Option<IpAddr>>,
) {
    let peer = LoopbackPeer::bind().await;
    let bootstrap = match peer.address {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => panic!("IPv4 loopback bootstrap"),
    };
    let identity = Identity::from_seed([seed; 32]);
    let clock = TestClock::new(WALL);
    let owner = RuntimeOwner::start_controlled(
        identity,
        "127.0.0.1:0".parse().expect("loopback Mainline bind"),
        &[bootstrap],
        clock.clone(),
    )
    .await
    .expect("owned runtime owner");
    let (updates, watcher) = watch::channel(empty_endpoint_of(seed));
    let exposed = owner.public_address_watch();
    let maintenance = Maintenance::spawn_dial_only(owner, TestEndpoints(watcher), None);
    // Let the loop arm its first deadlines before any paused advance.
    tokio::task::yield_now().await;
    (peer, clock, maintenance, updates, exposed)
}

async fn teardown_lookup(maintenance: Maintenance, peer: LoopbackPeer) {
    let mut maintenance = maintenance;
    maintenance.signal_stop();
    assert!(maintenance.wait_watcher_stopped().await);
    if let Some(MaintenanceJoin::Exit(mut exit)) = maintenance.join_task().await {
        exit.owner.close().await.expect("owner joined cleanly");
    }
    drop(peer);
}

/// Advances the paused tokio clock by one wake-probe window.
async fn advance_window() {
    super::advance_clock(WINDOW).await;
}

/// Advances the paused tokio clock by one reflexive cadence window.
async fn advance_cadence() {
    super::advance_clock(CADENCE).await;
}

/// Oracle: without any publication, small wall drift raises NO lookup; one
/// >30 s wall gain raises EXACTLY ONE actual self lookup (a captured GET on
/// the wire); the settled clock stays quiet across further probe windows.
#[tokio::test]
async fn a_clock_jump_without_publication_looks_up_reflexive_once() {
    let seed = 0x51;
    let target = own_target(seed);
    let (mut peer, clock, maintenance, updates, _exposed) = lookup_rig(seed).await;
    // Baseline: two quiet windows establish the sampler's previous sample.
    advance_window().await;
    advance_window().await;
    assert_no_get(&mut peer, target, "no clock jump, no reflexive lookup").await;
    // A 2 s wall drift is under the wake gap: still quiet.
    clock.set_wall(WALL + 2_000_000);
    advance_window().await;
    advance_window().await;
    assert_no_get(&mut peer, target, "a small drift is no sleep/wake").await;
    // One >30 s wall gain: exactly one actual self lookup, answered on the wire.
    clock.set_wall(WALL + 40_000_000);
    advance_window().await;
    let (source, transaction) = expect_get(&mut peer, target).await;
    peer.reply_get_vote(source, &transaction, None).await;
    // The settled clock raises no further lookup.
    advance_window().await;
    advance_window().await;
    assert_no_get(
        &mut peer,
        target,
        "exactly one lookup per detected wake, none afterwards",
    )
    .await;
    teardown_lookup(maintenance, peer).await;
    drop(updates);
}

/// Oracle: two separately sampled jumps five seconds apart, the second
/// sampled while the first self GET is still outstanding (its response is
/// held), coalesce into ONE actual self lookup: the probe's completion
/// resample absorbs the overlapping jump, so no later window adds another.
#[tokio::test]
async fn two_sampled_wakes_with_the_first_lookup_outstanding_coalesce_into_one() {
    let seed = 0x52;
    let target = own_target(seed);
    let (mut peer, clock, maintenance, updates, _exposed) = lookup_rig(seed).await;
    advance_window().await;
    assert_no_get(&mut peer, target, "the baseline window is quiet").await;
    // First jump: the probe fires and its GET is captured but NOT answered.
    clock.set_wall(WALL + 40_000_000);
    advance_window().await;
    let (source, transaction) = expect_get(&mut peer, target).await;
    // Second jump, sampled while the lookup runs: the pending floor takes no
    // second probe, and the completion resample absorbs the overlap.
    clock.set_wall(WALL + 80_000_000);
    advance_window().await;
    peer.reply_get_vote(source, &transaction, None).await;
    advance_window().await;
    advance_window().await;
    assert_no_get(
        &mut peer,
        target,
        "two sampled wakes coalesce into the one outstanding lookup",
    )
    .await;
    teardown_lookup(maintenance, peer).await;
    drop(updates);
}

/// Oracle: three probe windows without any wall gain raise no self lookup.
#[tokio::test]
async fn no_clock_jump_raises_no_reflexive_lookup() {
    let seed = 0x53;
    let target = own_target(seed);
    let (mut peer, _clock, maintenance, updates, _exposed) = lookup_rig(seed).await;
    advance_window().await;
    advance_window().await;
    advance_window().await;
    assert_no_get(&mut peer, target, "no jump is quiet").await;
    teardown_lookup(maintenance, peer).await;
    drop(updates);
}

/// Oracle: with the prior address A cached as the exposed value, a wake whose
/// walk brings no vote retains A and is not retried early; a second wake asks
/// again at once although the first probe failed; then only the normal cadence
/// retries. A silent network also brings no vote; the silence itself is not
/// exercised here.
#[tokio::test]
async fn a_wake_without_a_fresh_vote_retains_the_cached_address_and_retries_on_the_cadence() {
    let seed = 0x55;
    let target = own_target(seed);
    let vote: Ipv4Addr = "203.0.113.10".parse().expect("vote address A");
    let (mut peer, clock, maintenance, updates, mut exposed) = lookup_rig(seed).await;
    // Two cadence windows voting the same address cache A as the exposed
    // majority (two agreeing windows are required).
    advance_cadence().await;
    let (source, transaction) = expect_get(&mut peer, target).await;
    peer.reply_get_vote(source, &transaction, Some(vote)).await;
    advance_cadence().await;
    let (source, transaction) = expect_get(&mut peer, target).await;
    peer.reply_get_vote(source, &transaction, Some(vote)).await;
    expect_exposed(&mut exposed, vote).await;
    // One detected wake: the probe runs but no vote arrives.
    clock.set_wall(WALL + 40_000_000);
    advance_window().await;
    let (source, transaction) = expect_get(&mut peer, target).await;
    peer.reply_get_vote(source, &transaction, None).await;
    advance_window().await;
    assert_no_get(
        &mut peer,
        target,
        "the failed wake probe is not retried early",
    )
    .await;
    assert_eq!(
        *exposed.borrow_and_update(),
        Some(IpAddr::V4(vote)),
        "the cached address is retained across the failed wake"
    );
    // A second, distinct wake is not swallowed by the failed first one.
    clock.set_wall(WALL + 80_000_000);
    advance_window().await;
    let (source, transaction) = expect_get(&mut peer, target).await;
    peer.reply_get_vote(source, &transaction, None).await;
    advance_window().await;
    assert_no_get(&mut peer, target, "one lookup per detected wake").await;
    // Only the normal cadence retries.
    advance_cadence().await;
    let (source, transaction) = expect_get(&mut peer, target).await;
    peer.reply_get_vote(source, &transaction, None).await;
    teardown_lookup(maintenance, peer).await;
    drop(updates);
}

/// One live maintenance loop with an ACTIVE publication, born WITHHELD: the
/// loopback peer is the only DHT node and PUT observer, the injected watcher
/// drives the fixed endpoint, the wall clock is the rig's `TestClock`, and the
/// owner's real reflexive watch and punch hint are cloned BEFORE the owner
/// moves into the loop. The wake probe and reflexive cadence belong to the
/// owner, so real loopback GET votes feed both the exposed address and the
/// loop's publication votes even while the publication is withheld.
async fn put_rig(
    seed: u8,
    endpoint: iroh::EndpointAddr,
) -> (
    LoopbackPeer,
    TestClock,
    Maintenance,
    tokio::sync::watch::Sender<iroh::EndpointAddr>,
    watch::Receiver<Option<IpAddr>>,
    watch::Receiver<Option<IpAddr>>,
) {
    let peer = LoopbackPeer::bind().await;
    let bootstrap = match peer.address {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => panic!("IPv4 loopback bootstrap"),
    };
    let identity = Identity::from_seed([seed; 32]);
    let clock = TestClock::new(WALL);
    let owner = RuntimeOwner::start_controlled(
        identity,
        "127.0.0.1:0".parse().expect("loopback Mainline bind"),
        &[bootstrap],
        clock.clone(),
    )
    .await
    .expect("owned runtime owner");
    let (updates, watcher) = watch::channel(endpoint);
    let exposed = owner.public_address_watch();
    let hints = owner.punch_hint_watch();
    let maintenance = Maintenance::spawn_controlled_for_tests(
        owner,
        TestEndpoints(watcher),
        PublishAddress::Plain,
        exposed.clone(),
        true,
    );
    tokio::task::yield_now().await;
    (peer, clock, maintenance, updates, exposed, hints)
}

async fn teardown_put(peer: LoopbackPeer, maintenance: Maintenance) {
    let mut maintenance = maintenance;
    maintenance.signal_stop();
    assert!(maintenance.wait_watcher_stopped().await);
    if let Some(MaintenanceJoin::Exit(mut exit)) = maintenance.join_task().await {
        exit.owner.close().await.expect("owner joined cleanly");
    }
    drop(peer);
}

/// Bounded real-time wait until the punch hint watch holds the vote: the
/// single-source reflexive hint must track the wire votes exactly.
async fn expect_hint(hints: &mut watch::Receiver<Option<IpAddr>>, vote: Ipv4Addr) {
    tokio::time::timeout(
        LOOKUP,
        hints.wait_for(|current| *current == Some(IpAddr::V4(vote))),
    )
    .await
    .expect("the punch hint tracks the vote within the bounded window")
    .expect("the punch hint watch stays alive");
}

/// The published list for the fixed loopback endpoint plus the vote-derived
/// entry (the vote carries the voted IP on the internal port, exactly like the
/// parent rigs' `with_voted`).
fn expected_list(port: u16, vote: Ipv4Addr) -> Vec<SocketAddr> {
    vec![
        SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::from((vote, port)),
    ]
}

/// Captures the next real PUT, ACKs it, and returns the signed record.
async fn acknowledge_next_put(
    peer: &mut LoopbackPeer,
    held: &mut u64,
) -> iroh_dns::pkarr::SignedPacket {
    let (source, transaction, signed, _item) =
        tokio::time::timeout(BUDGET, peer.capture_put_record_after(*held))
            .await
            .expect("the PUT arrived within the bounded window");
    peer.acknowledge(source, &transaction).await;
    *held = sequence_of(&signed);
    signed
}

/// Resumes the withheld publication while concurrently capturing and ACKing
/// the fresh resume PUT, then waits until the status query reads `Published`:
/// the acknowledged PUT is only an asynchronous send, so Published is the
/// settled baseline.
async fn resume_publishes_and_settles(
    maintenance: &Maintenance,
    peer: &mut LoopbackPeer,
    held: &mut u64,
) -> iroh_dns::pkarr::SignedPacket {
    let control = PublicationControl::from_commands(maintenance.commands.clone());
    // The resume command is sent only when its future is polled.
    let (resumed, signed) = tokio::join!(control.resume(), acknowledge_next_put(peer, held));
    resumed.expect("resume completes after its PUT is acknowledged");
    tokio::time::timeout(BUDGET, async {
        loop {
            if let PublicationStatus::Published { .. } =
                Maintenance::query_status(&maintenance.commands)
                    .await
                    .expect("the maintenance loop answers its status query")
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the publication reaches Published within the budget");
    signed
}

/// Seeds the reflexive cache with three agreeing real loopback GET votes for
/// `vote` (one per cadence window), while the withheld publication emits no
/// PUT at all.
async fn seed_three_votes(peer: &mut LoopbackPeer, target: n0_mainline::Id, vote: Ipv4Addr) {
    for _ in 0..3 {
        super::advance_clock(CADENCE).await;
        let (source, transaction) = expect_get(peer, target).await;
        peer.reply_get_vote(source, &transaction, Some(vote)).await;
    }
    peer.assert_no_put_for(QUIET).await;
}

/// Every publication of the window after a wake, as decoded address lists.
async fn served_lists(
    peer: &mut LoopbackPeer,
    seed: u8,
    vote: Ipv4Addr,
    newer_than: u64,
) -> Vec<Vec<SocketAddr>> {
    peer.serve_votes(vote, SERVE)
        .await
        .iter()
        .map(|put| {
            let signed = put.signed_packet();
            assert!(
                sequence_of(&signed) > newer_than,
                "signed after the baseline"
            );
            decode(seed, &signed)
        })
        .collect()
}

/// Oracle: real loopback votes establish A (A,A,A), then one detected wake
/// whose walk brings a FRESH vote B: the punch hint and exposed address move
/// to B and the list with B is the last one published. Before it there is at
/// most the publisher's own wake refresh of the list with A, which stays.
#[tokio::test]
async fn a_wake_with_a_fresh_walk_vote_publishes_the_changed_list_once() {
    let seed = 0x54;
    let port = 9124;
    let vote_a: Ipv4Addr = "203.0.113.10".parse().expect("vote address A");
    let vote_b: Ipv4Addr = "203.0.113.11".parse().expect("vote address B");
    let target = own_target(seed);
    let (mut peer, clock, maintenance, updates, mut exposed, mut hints) =
        put_rig(seed, endpoint_of(seed, port)).await;
    let mut held = 0;
    // Seeding while withheld: three agreeing real GET votes cache A.
    seed_three_votes(&mut peer, target, vote_a).await;
    expect_exposed(&mut exposed, vote_a).await;
    expect_hint(&mut hints, vote_a).await;
    let baseline = resume_publishes_and_settles(&maintenance, &mut peer, &mut held).await;
    assert_eq!(
        decode(seed, &baseline),
        expected_list(port, vote_a),
        "the baseline record holds the fixed endpoint and the voted A entry"
    );
    clock.set_wall(WALL + 40_000_000);
    super::advance_clock(WINDOW).await;
    let lists = served_lists(&mut peer, seed, vote_b, held).await;
    expect_exposed(&mut exposed, vote_b).await;
    expect_hint(&mut hints, vote_b).await;
    let (last, earlier) = lists.split_last().expect("the wake publishes");
    assert_eq!(
        *last,
        expected_list(port, vote_b),
        "the changed list is last"
    );
    assert!(earlier.len() <= 1, "B is published once: {lists:?}");
    assert!(
        earlier
            .iter()
            .all(|list| *list == expected_list(port, vote_a)),
        "only the preserved refresh of A comes first: {lists:?}"
    );
    // `updates` outlives the maintenance teardown.
    teardown_put(peer, maintenance).await;
    drop(updates);
}

/// Oracle: real loopback votes establish A (A,A,A), then one detected wake
/// whose walks bring the UNCHANGED vote A: exactly one publication follows,
/// the publisher's own wake refresh. The reflexive lookup adds none.
#[tokio::test]
async fn a_wake_with_an_unchanged_vote_refreshes_once_and_the_lookup_adds_no_put() {
    let seed = 0x56;
    let port = 9126;
    let vote_a: Ipv4Addr = "203.0.113.10".parse().expect("vote address A");
    let target = own_target(seed);
    let (mut peer, clock, maintenance, updates, mut exposed, mut hints) =
        put_rig(seed, endpoint_of(seed, port)).await;
    let mut held = 0;
    seed_three_votes(&mut peer, target, vote_a).await;
    expect_exposed(&mut exposed, vote_a).await;
    expect_hint(&mut hints, vote_a).await;
    let baseline = resume_publishes_and_settles(&maintenance, &mut peer, &mut held).await;
    assert_eq!(
        decode(seed, &baseline),
        expected_list(port, vote_a),
        "the baseline record holds the fixed endpoint and the voted A entry"
    );
    clock.set_wall(WALL + 40_000_000);
    super::advance_clock(WINDOW).await;
    let lists = served_lists(&mut peer, seed, vote_a, held).await;
    assert_eq!(
        lists,
        vec![expected_list(port, vote_a)],
        "the refresh alone"
    );
    teardown_put(peer, maintenance).await;
    drop(updates);
}
