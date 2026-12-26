// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::super::tests::fixture::LoopbackPeer;
use super::super::{RuntimeOwner, endpoint_key};
use crate::identity::Identity;
use crate::native_discovery::runtime::clock::TestClock;
use crate::native_discovery::runtime::owner::resolver::{
    ReflexiveSinks, ReflexiveTally, reflexive_loop,
};
use n0_mainline::MutableItem;

const WALL: i64 = 1_700_000_000_000_000;

fn fixture_identity(seed: u16) -> Identity {
    let bytes = if let Ok(byte) = u8::try_from(seed) {
        [byte; 32]
    } else {
        let mut wide = [0; 32];
        wide[..2].copy_from_slice(&seed.to_le_bytes());
        wide
    };
    Identity::from_seed(bytes)
}

fn own_target(seed: u16) -> n0_mainline::Id {
    let key = endpoint_key(&fixture_identity(seed)).expect("key");
    MutableItem::target_from_key(key.as_bytes(), None)
}

/// Spawns one answering task: loop `capture_get(own_target)`, count target
/// GETs, reply with the peer's vote (`None` = reply without `ip`).
fn spawn_voter(
    peer: LoopbackPeer,
    target: n0_mainline::Id,
    vote: Option<Ipv4Addr>,
    gets: Arc<AtomicUsize>,
) -> SocketAddr {
    let (_, votes) = tokio::sync::watch::channel(vote);
    spawn_live_voter(peer, target, votes, gets)
}

fn spawn_live_voter(
    mut peer: LoopbackPeer,
    target: n0_mainline::Id,
    votes: tokio::sync::watch::Receiver<Option<Ipv4Addr>>,
    gets: Arc<AtomicUsize>,
) -> SocketAddr {
    let address = peer.address;
    tokio::spawn(async move {
        loop {
            let (source, transaction) = peer.capture_get(target).await;
            let vote = *votes.borrow();
            gets.fetch_add(1, Ordering::Relaxed);
            peer.reply_get_vote(source, &transaction, vote).await;
        }
    });
    address
}

async fn start_owner(
    seed: u16,
    bootstraps: &[SocketAddr],
) -> (RuntimeOwner, tokio::sync::watch::Receiver<Option<IpAddr>>) {
    start_owner_with(seed, bootstraps, false).await
}

/// `fast` selects the production fast start instead of the windowed schedule.
async fn start_owner_with(
    seed: u16,
    bootstraps: &[SocketAddr],
    fast: bool,
) -> (RuntimeOwner, tokio::sync::watch::Receiver<Option<IpAddr>>) {
    let mut binds = Vec::with_capacity(bootstraps.len());
    for address in bootstraps {
        let SocketAddr::V4(bind) = *address else {
            panic!("IPv4 bootstrap");
        };
        binds.push(bind);
    }
    let identity = fixture_identity(seed);
    let bind = "127.0.0.1:0".parse().expect("loopback");
    let owner = if fast {
        RuntimeOwner::start_controlled_fast(identity, bind, &binds, TestClock::new(WALL)).await
    } else {
        RuntimeOwner::start_controlled(identity, bind, &binds, TestClock::new(WALL)).await
    }
    .expect("actual runtime owner");
    let watch = owner.public_address_watch();
    // Let the windowed watcher arm its first deadline before advancing time.
    tokio::task::yield_now().await;
    (owner, watch)
}

/// Drives exactly one 60 s refresh window under a paused clock.
async fn drive_window() {
    advance(60).await;
}

async fn expect_gets(gets: &[Arc<AtomicUsize>], expected: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut poll = tokio::time::interval(Duration::from_millis(10));
        while gets
            .iter()
            .any(|seen| seen.load(Ordering::Relaxed) < expected)
        {
            poll.tick().await;
        }
    })
    .await
    .expect("bounded target GET wait");
}

async fn drive_window_until_gets(gets: &[Arc<AtomicUsize>], expected: usize) {
    drive_window().await;
    expect_gets(gets, expected).await;
}

/// Bounded wait for the watch to change after a window (real clock, 5 s cap).
async fn expect_watch_change(watch: &mut tokio::sync::watch::Receiver<Option<IpAddr>>) {
    tokio::time::timeout(Duration::from_secs(5), watch.changed())
        .await
        .expect("bounded reflexive watch change")
        .expect("watch alive");
}

/// Bounded wait (real clock, 5 s cap) until the punch hint watch holds `expected`.
/// The resolver publishes the hint only after its lookup, `info()` read and tally,
/// so the test must await that value instead of assuming a settle delay covers it.
async fn expect_hint_value(
    watch: &mut tokio::sync::watch::Receiver<Option<IpAddr>>,
    expected: Option<IpAddr>,
) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if *watch.borrow_and_update() == expected {
                return;
            }
            watch.changed().await.expect("hint watch alive");
        }
    })
    .await
    .expect("bounded punch hint publication");
}

async fn assert_get_limit(gets: &[Arc<AtomicUsize>], limit: usize) {
    let extra = async {
        let mut poll = tokio::time::interval(Duration::from_millis(10));
        while gets
            .iter()
            .all(|seen| seen.load(Ordering::Relaxed) <= limit)
        {
            poll.tick().await;
        }
    };
    let unexpected = tokio::time::timeout(Duration::from_millis(250), extra).await;
    assert!(unexpected.is_err(), "unexpected target GET");
}

async fn assert_stays_none(owner: &RuntimeOwner) {
    let mut watch = owner.public_address_watch();
    assert_eq!(*watch.borrow_and_update(), None);
    let exposure = tokio::time::timeout(Duration::from_millis(250), watch.changed()).await;
    assert!(exposure.is_err(), "unexpected exposure or closed watch");
}

// Pure unit tests: sync, no sockets.
#[test]
fn tally_singleton_observation_keeps_none() {
    // Catches a majority filter that exposes a value from one ambiguous window.
    let mut tally = ReflexiveTally::new();
    let a: IpAddr = "203.0.113.5".parse().expect("ip");
    assert_eq!(tally.observe(Some(a)), None);
    assert_eq!(tally.observe(None), None);
}

#[test]
fn tally_two_agreeing_observations_expose() {
    // Catches a filter that never exposes without three agreeing windows.
    let mut tally = ReflexiveTally::new();
    let a: IpAddr = "203.0.113.5".parse().expect("ip");
    assert_eq!(tally.observe(Some(a)), None);
    assert_eq!(tally.observe(Some(a)), Some(a));
    assert_eq!(tally.observe(Some(a)), Some(a));
}

#[test]
fn tally_split_ring_keeps_incumbent() {
    // Catches exposure of a 1-vs-1-vs-empty split window.
    let mut tally = ReflexiveTally::new();
    let a: IpAddr = "203.0.113.5".parse().expect("ip");
    let b: IpAddr = "203.0.113.6".parse().expect("ip");
    assert_eq!(tally.observe(Some(a)), None);
    assert_eq!(tally.observe(Some(a)), Some(a));
    assert_eq!(tally.observe(Some(b)), Some(a));
    assert_eq!(tally.observe(None), Some(a)); // [None,A,B]: no majority
    assert_eq!(tally.observe(Some(b)), Some(b)); // [None,B,B]: two agreeing windows
}

#[test]
fn tally_three_way_tie_keeps_incumbent() {
    // Catches exposure when three distinct candidates tie 1-1-1.
    let mut tally = ReflexiveTally::new();
    let a: IpAddr = "203.0.113.5".parse().expect("ip");
    let b: IpAddr = "203.0.113.6".parse().expect("ip");
    let c: IpAddr = "203.0.113.7".parse().expect("ip");
    assert_eq!(tally.observe(Some(a)), None);
    assert_eq!(tally.observe(Some(a)), Some(a));
    assert_eq!(tally.observe(Some(b)), Some(a));
    assert_eq!(tally.observe(Some(c)), Some(a));
}

#[test]
fn tally_none_never_fabricates() {
    // Catches a filter that invents a value from absence of votes.
    let mut tally = ReflexiveTally::new();
    assert_eq!(tally.observe(None), None);
    assert_eq!(tally.observe(None), None);
    assert_eq!(tally.observe(None), None);
}

#[test]
fn tally_eviction_surfaces_change_after_two_agreeing_windows() {
    // Catches a stuck incumbent: [A,A,A] then B,B,B must flip at [A,B,B].
    let mut tally = ReflexiveTally::new();
    let a: IpAddr = "203.0.113.5".parse().expect("ip");
    let b: IpAddr = "203.0.113.6".parse().expect("ip");
    assert_eq!(tally.observe(Some(a)), None);
    assert_eq!(tally.observe(Some(a)), Some(a));
    assert_eq!(tally.observe(Some(a)), Some(a));
    assert_eq!(tally.observe(Some(b)), Some(a)); // [A,A,B]
    assert_eq!(tally.observe(Some(b)), Some(b)); // [A,B,B]
    assert_eq!(tally.observe(Some(b)), Some(b)); // [B,B,B]
}

// Fixture: three peers vote A, A, B -> two windows expose A; exactly one
// bounded self-lookup per window per peer (the publisher is idle without a
// replace command, so every target GET counted belongs to the reflexive task).
#[tokio::test]
async fn fixture_majority_exposes_after_two_agreeing_windows() {
    let votes = [
        Some("203.0.113.5".parse::<Ipv4Addr>().expect("vote A")),
        Some("203.0.113.5".parse::<Ipv4Addr>().expect("vote A")),
        Some("203.0.113.6".parse::<Ipv4Addr>().expect("vote B")),
    ];
    let target = own_target(0x52);
    let mut voters = Vec::new();
    let mut peers = Vec::new();
    let mut counters = Vec::new();
    for vote in votes {
        let peer = LoopbackPeer::bind().await;
        let gets = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = tokio::sync::watch::channel(vote);
        voters.push(tx);
        peers.push(spawn_live_voter(peer, target, rx, Arc::clone(&gets)));
        counters.push(gets);
    }
    let (mut owner, mut watch) = start_owner(0x52, &peers).await;
    assert_eq!(owner.public_address(), None);
    // Subscribe before window 1 so the hint publication cannot be missed.
    let mut hint_watch = owner.punch_hint_watch();

    // Window 1: single observation, no majority yet; the punch-only hint already holds it.
    drive_window_until_gets(&counters, 1).await;
    let ip_a: IpAddr = "203.0.113.5".parse().expect("ip A");
    expect_hint_value(&mut hint_watch, Some(ip_a)).await;
    // The window-1 tally is done once the hint is out: the majority must not be exposed yet.
    assert_eq!(owner.public_address(), None);
    assert_eq!(
        owner.punch_hint(),
        Some("203.0.113.5".parse::<IpAddr>().expect("ip A")),
        "the hint is known one window before the majority"
    );

    // Window 2: [A,A,empty] majority -> exposed.
    drive_window_until_gets(&counters, 2).await;
    expect_watch_change(&mut watch).await;
    assert_eq!(
        owner.public_address(),
        Some("203.0.113.5".parse::<IpAddr>().expect("ip A"))
    );
    assert_eq!(owner.punch_hint(), owner.public_address());

    // Exactly one bounded self-lookup per window: 2 target GETs per peer.
    for gets in &counters {
        assert_eq!(gets.load(Ordering::Relaxed), 2);
    }
    // Reset while the actor still remembers A. Only B may appear after the clear.
    let b = Ipv4Addr::new(203, 0, 113, 6);
    let start = tokio::time::Instant::now();
    owner.reflexive_control().network_changed();
    assert_eq!(*hint_watch.borrow_and_update(), None);
    assert_eq!(*watch.borrow_and_update(), None);
    for voter in voters {
        voter.send_replace(Some(b));
    }
    expect_watch_change(&mut hint_watch).await;
    assert_eq!(*hint_watch.borrow(), Some(IpAddr::V4(b)));
    advance(1).await;
    expect_watch_change(&mut watch).await;
    assert_eq!(*watch.borrow(), Some(IpAddr::V4(b)));
    assert_eq!(owner.punch_hint(), owner.public_address());
    let window = Duration::from_secs(30);
    assert!(start.elapsed() < window);
    while start.elapsed() < window {
        tokio::time::pause();
        let remaining = window.saturating_sub(start.elapsed());
        tokio::time::advance(remaining.min(Duration::from_secs(5))).await;
        tokio::time::resume();
        assert_get_limit(&counters, 2 + 7).await;
        assert_eq!(owner.punch_hint(), Some(IpAddr::V4(b)));
    }
    for gets in &counters {
        let burst = gets.load(Ordering::Relaxed) - 2;
        assert!((2..=7).contains(&burst), "reset GETs: {burst}");
    }
    owner.close().await.expect("bounded close");
}

// Fixture: 2 peers vote A and B -> a single ambiguous window is never
// exposed (crate-internal per-query ties are unobservable here; see
// iterative_query.rs:129-141 for the nondeterministic tie source).
#[tokio::test]
async fn fixture_conflicting_tie_never_exposes() {
    let votes = [
        Some("203.0.113.5".parse::<Ipv4Addr>().expect("vote A")),
        Some("203.0.113.6".parse::<Ipv4Addr>().expect("vote B")),
    ];
    let target = own_target(0x54);
    let mut peers = Vec::new();
    let mut counters = Vec::new();
    for vote in votes {
        let peer = LoopbackPeer::bind().await;
        let gets = Arc::new(AtomicUsize::new(0));
        let address = spawn_voter(peer, target, vote, Arc::clone(&gets));
        peers.push(address);
        counters.push(gets);
    }
    let (mut owner, _watch) = start_owner(0x54, &peers).await;
    assert_eq!(owner.public_address(), None);
    drive_window_until_gets(&counters, 1).await;
    assert_stays_none(&owner).await;
    owner.close().await.expect("bounded close");
}

// Fixture: one peer replies without `ip` -> absence of votes never exposes;
// no GET is sent before the first window boundary.
#[tokio::test]
async fn fixture_vote_absence_keeps_none_and_first_lookup_is_windowed() {
    let target = own_target(0x56);
    let peer = LoopbackPeer::bind().await;
    let gets = Arc::new(AtomicUsize::new(0));
    let (vote, rx) = tokio::sync::watch::channel(None);
    let address = spawn_live_voter(peer, target, rx, Arc::clone(&gets));
    let (mut owner, _watch) = start_owner(0x56, &[address]).await;
    let counters = std::slice::from_ref(&gets);
    assert_get_limit(counters, 0).await;

    for window in 1..=2 {
        drive_window_until_gets(std::slice::from_ref(&gets), window).await;
        assert_stays_none(&owner).await;
    }
    assert_eq!(gets.load(Ordering::Relaxed), 2);
    // Step through ordinary refresh boundaries so missed ticks cannot hide GETs.
    let control = owner.reflexive_control();
    control.set_idle(true);
    tokio::task::yield_now().await;
    let mut hints = owner.punch_hint_watch();
    let a = Ipv4Addr::new(203, 0, 113, 5);
    vote.send_replace(Some(a));
    for _ in 0..9 {
        drive_window().await;
        assert_get_limit(counters, 2).await;
    }
    drive_window_until_gets(counters, 3).await;
    expect_hint_value(&mut hints, Some(IpAddr::V4(a))).await;
    assert_eq!(gets.load(Ordering::Relaxed), 3);

    // Losing idle status must start another lookup without a clock jump.
    control.set_idle(false);
    expect_gets(counters, 4).await;
    assert_eq!(gets.load(Ordering::Relaxed), 4);
    owner.close().await.expect("bounded close");
}

/// Only jump schedule boundaries; all socket and watch waits use real time.
async fn advance(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

// A walk of the same owner stands in for the self-lookup: it is a window of its own,
// the next lookup is put off, and without further walks the lookups come back.
#[tokio::test]
async fn fixture_another_walk_stands_in_for_the_self_lookup() {
    let target = own_target(0x5C);
    let peer = LoopbackPeer::bind().await;
    let gets = Arc::new(AtomicUsize::new(0));
    let vote = "203.0.113.5".parse::<Ipv4Addr>().expect("vote A");
    let (votes, rx) = tokio::sync::watch::channel(Some(vote));
    let address = spawn_live_voter(peer, target, rx, Arc::clone(&gets));
    let (mut owner, _watch) = start_owner(0x5C, &[address]).await;
    // Replace the owner's watcher by one whose walk signal the test drives.
    owner.reflexive.take().expect("watcher").abort();
    let handle = owner.dht.as_ref().expect("actor").handle();
    let (walks, walk_receiver) = tokio::sync::watch::channel(());
    let (sender, mut watch) = tokio::sync::watch::channel(None);
    let (hint, mut hints) = tokio::sync::watch::channel(None);
    let sinks = ReflexiveSinks { sender, hint };
    let (control, rx) = super::super::resolver::ReflexiveControl::new(&sinks);
    let (stop, stop_receiver) = tokio::sync::oneshot::channel();
    let watcher = tokio::spawn(reflexive_loop(
        handle,
        target,
        rx,
        sinks,
        stop_receiver,
        false,
        walk_receiver,
    ));
    tokio::task::yield_now().await;
    let counters = std::slice::from_ref(&gets);

    // Nothing walked: the lookup runs at the window boundary.
    drive_window_until_gets(counters, 1).await;
    expect_hint_value(&mut hints, Some(IpAddr::V4(vote))).await;
    assert_eq!(gets.load(Ordering::Relaxed), 1);
    assert_eq!(*watch.borrow(), None, "one window is no majority");

    // Another walk: the second agreeing observation, without a lookup.
    advance(50).await;
    walks.send_replace(());
    expect_watch_change(&mut watch).await;
    assert_eq!(*watch.borrow(), Some(IpAddr::V4(vote)));
    assert_eq!(gets.load(Ordering::Relaxed), 1);

    // Past the old boundary and a whole window after the walk: still none.
    advance(65).await;
    assert_get_limit(counters, 1).await;
    // The window and its grace passed without a walk: the lookup is back.
    let b = Ipv4Addr::new(203, 0, 113, 6);
    votes.send_replace(Some(b));
    advance(15).await;
    expect_gets(counters, 2).await;
    // The majority still holds A. The actor records B when the lookup finishes.
    let actor = owner.dht.as_ref().expect("actor").handle();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut poll = tokio::time::interval(Duration::from_millis(10));
        loop {
            poll.tick().await;
            let info = actor.info().await.expect("actor info");
            if info.public_address().is_some_and(|addr| *addr.ip() == b) {
                break;
            }
        }
    })
    .await
    .expect("second lookup recorded B");
    drop(actor);
    assert_eq!(gets.load(Ordering::Relaxed), 2);
    // And keeps the plain rhythm afterwards.
    drive_window_until_gets(counters, 3).await;
    expect_watch_change(&mut watch).await;
    assert_eq!(*watch.borrow(), Some(IpAddr::V4(b)));
    assert_eq!(gets.load(Ordering::Relaxed), 3);

    stop.send(()).expect("watcher listens");
    watcher.await.expect("watcher ends");
    drop(control);
    owner.close().await.expect("bounded close");
}

#[tokio::test]
async fn fixture_reset_before_first_hint_accepts_one_peer() {
    let b = Ipv4Addr::new(203, 0, 113, 6);
    let gets = Arc::new(AtomicUsize::new(0));
    let peer = LoopbackPeer::bind().await;
    let seed = 0xd7e1_u16;
    let address = spawn_voter(peer, own_target(seed), Some(b), Arc::clone(&gets));
    let (mut owner, mut watch) = start_owner(seed, &[address]).await;
    let mut hints = owner.punch_hint_watch();
    assert_eq!(gets.load(Ordering::Relaxed), 0);
    assert_eq!(owner.punch_hint(), None);
    owner.reflexive_control().network_changed();
    assert_eq!(*watch.borrow_and_update(), None);
    expect_hint_value(&mut hints, Some(IpAddr::V4(b))).await;
    advance(1).await;
    expect_watch_change(&mut watch).await;
    assert_eq!(*watch.borrow(), Some(IpAddr::V4(b)));
    assert_eq!(gets.load(Ordering::Relaxed), 2);
    owner.close().await.expect("bounded close");
}

#[tokio::test]
async fn fixture_local_change_revalidates_same_public_address_from_one_peer() {
    let a = Ipv4Addr::new(203, 0, 113, 5);
    let gets = Arc::new(AtomicUsize::new(0));
    let peer = LoopbackPeer::bind().await;
    let seed = 0xd7e2_u16;
    let address = spawn_voter(peer, own_target(seed), Some(a), Arc::clone(&gets));
    let (mut owner, mut watch) = start_owner(seed, &[address]).await;
    let mut hints = owner.punch_hint_watch();
    drive_window().await;
    expect_hint_value(&mut hints, Some(IpAddr::V4(a))).await;
    drive_window().await;
    expect_watch_change(&mut watch).await;
    assert_eq!(*watch.borrow(), Some(IpAddr::V4(a)));
    assert_eq!(gets.load(Ordering::Relaxed), 2);

    owner.reflexive_control().network_changed();
    assert_eq!(*watch.borrow_and_update(), None);
    assert_eq!(*hints.borrow_and_update(), None);
    expect_watch_change(&mut hints).await;
    assert_eq!(*hints.borrow(), Some(IpAddr::V4(a)));
    advance(1).await;
    expect_watch_change(&mut watch).await;
    assert_eq!(*watch.borrow(), Some(IpAddr::V4(a)));
    assert_eq!(gets.load(Ordering::Relaxed), 4);
    owner.close().await.expect("bounded close");
}

#[tokio::test]
async fn fixture_delayed_walk_and_empty_replies_cannot_restore_cached_address() {
    let seed = 0xd7e3_u16;
    let target = own_target(seed);
    let mut peer = LoopbackPeer::bind().await;
    let (mut owner, _) = start_owner(seed, &[peer.address]).await;
    owner.reflexive.take().expect("watcher").abort();
    let actor = owner.dht.as_ref().expect("actor").handle();
    let (_walks, walks) = tokio::sync::watch::channel(());
    let (sender, mut watch) = tokio::sync::watch::channel(None);
    let (hint, mut hints) = tokio::sync::watch::channel(None);
    let sinks = ReflexiveSinks { sender, hint };
    let (control, rx) = super::super::resolver::ReflexiveControl::new(&sinks);
    let (stop, end) = tokio::sync::oneshot::channel();
    let handle = owner.dht.as_ref().expect("actor").handle();
    let mut watcher = Box::pin(reflexive_loop(handle, target, rx, sinks, end, false, walks));
    let a = Ipv4Addr::new(203, 0, 113, 5);
    let b = Ipv4Addr::new(203, 0, 113, 6);
    let deadline = Duration::from_secs(8);
    let mut original = Box::pin(actor.resolve_mutable(target));
    let before = tokio::time::Instant::now();
    let (source, tx) = tokio::select! {
        _ = &mut original => panic!("completed before GET"),
        held = tokio::time::timeout(deadline, peer.capture_get(target)) => held.expect("held GET"),
    };
    let captured = tokio::time::Instant::now();
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(2)).await;
    control.network_changed();
    assert_eq!(*watch.borrow_and_update(), None);
    assert_eq!(*hints.borrow_and_update(), None);
    let mut joined = Box::pin(actor.resolve_mutable(target));
    // Arm the reset deadline, then drive the watcher and the independent waiter
    // before the FIFO Info barrier (three requests, eight result slots).
    tokio::select! {
        biased;
        _ = &mut watcher => panic!("watcher stopped"),
        _ = std::future::ready(()) => {}
    }
    tokio::time::advance(Duration::from_millis(2)).await;
    tokio::time::resume();
    tokio::select! {
        biased;
        _ = &mut watcher => panic!("watcher stopped"),
        _ = &mut joined => panic!("completed before reply"),
        info = tokio::time::timeout(deadline, actor.info()) => {
            info.expect("bounded admission fence").expect("actor info");
        }
    }
    peer.reply_get_vote(source, &tx, Some(a)).await;
    let (first, second) = tokio::join!(original, joined);
    let vote = second.expect("joined completion").walk_vote().expect("A");
    assert_eq!(first.expect("original completion").walk_vote(), Some(vote));
    assert!((before..=captured).contains(&vote.0));
    assert_eq!(*vote.1.ip(), a);
    let watcher = tokio::spawn(watcher);
    for round in 0..=2 {
        let (source, tx) = tokio::time::timeout(deadline, peer.capture_get(target))
            .await
            .expect("next reset GET after previous window");
        let info = tokio::time::timeout(deadline, actor.info()).await;
        let info = info.expect("bounded read").expect("actor info");
        assert_eq!(*info.public_address().expect("cached A").ip(), a);
        // Each new GET fences the previous observation.
        assert!(!hints.has_changed().expect("hint alive"));
        assert!(!watch.has_changed().expect("watch alive"));
        peer.reply_get_vote(source, &tx, (round == 2).then_some(b))
            .await;
    }
    expect_watch_change(&mut hints).await;
    assert_eq!(*hints.borrow(), Some(IpAddr::V4(b)));
    assert_eq!(*watch.borrow(), None);
    advance(1).await;
    let (source, tx) = tokio::time::timeout(deadline, peer.capture_get(target))
        .await
        .expect("confirmation GET");
    peer.reply_get_vote(source, &tx, Some(b)).await;
    expect_watch_change(&mut watch).await;
    assert_eq!(*watch.borrow(), Some(IpAddr::V4(b)));
    stop.send(()).expect("watcher listens");
    watcher.await.expect("watcher ends");
    drop(actor);
    owner.close().await.expect("bounded close");
}

// Fixture: a peer captures but never answers; shutdown cancels the in-flight
// lookup without retry and the close contract stays bounded.
#[tokio::test]
async fn fixture_shutdown_cancels_inflight_lookup() {
    let target = own_target(0x58);
    let peer = LoopbackPeer::bind().await;
    let address = peer.address;
    let gets = Arc::new(AtomicUsize::new(0));
    let captured = Arc::clone(&gets);
    // Silent peer: capture the first GET, then park forever without answering.
    tokio::spawn(async move {
        let mut peer = peer;
        let _ = peer.capture_get(target).await;
        captured.fetch_add(1, Ordering::Relaxed);
        std::future::pending::<()>().await;
    });
    let (mut owner, _watch) = start_owner(0x58, &[address]).await;

    drive_window_until_gets(std::slice::from_ref(&gets), 1).await;

    let closed = tokio::time::timeout(Duration::from_secs(10), owner.close())
        .await
        .expect("bounded close attempt");
    assert!(closed.is_ok(), "close returns Ok: {closed:?}");

    // Cancelled lookup is not retried: no further GET arrives.
    assert_get_limit(std::slice::from_ref(&gets), 1).await;
    assert!(!owner.has_pending_cleanup());
}

// Fast start (production schedule): three peers vote A, A, B; the lookups run at
// once and every 5 s, so the majority is exposed after the second agreeing lookup
// within seconds. The windowed schedule needs two 60 s windows.
#[tokio::test]
async fn fixture_fast_start_exposes_the_majority_within_seconds() {
    let votes = [
        Some("203.0.113.5".parse::<Ipv4Addr>().expect("vote A")),
        Some("203.0.113.5".parse::<Ipv4Addr>().expect("vote A")),
        Some("203.0.113.6".parse::<Ipv4Addr>().expect("vote B")),
    ];
    let target = own_target(0x5A);
    let mut peers = Vec::new();
    let mut counters = Vec::new();
    for vote in votes {
        let peer = LoopbackPeer::bind().await;
        let gets = Arc::new(AtomicUsize::new(0));
        let address = spawn_voter(peer, target, vote, Arc::clone(&gets));
        peers.push(address);
        counters.push(gets);
    }
    let (mut owner, mut watch) = start_owner_with(0x5A, &peers, true).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while owner.public_address().is_none() {
            watch.changed().await.expect("watch alive");
        }
    })
    .await
    .expect("the fast start exposes the vote within seconds, not minutes");
    assert_eq!(
        owner.public_address(),
        Some("203.0.113.5".parse::<IpAddr>().expect("ip A"))
    );
    // Bounded: the fast phase ends at the first exposure (at most seven lookups).
    for gets in &counters {
        let seen = gets.load(Ordering::Relaxed);
        assert!((2..=7).contains(&seen), "bounded fast lookups: {seen}");
    }
    owner.close().await.expect("bounded close");
}

// Fast start without any vote never exposes and stays bounded: one lookup at
// start, then one per 5 s inside the 30 s fast window.
#[tokio::test]
async fn fixture_fast_start_without_votes_stays_none_and_is_bounded() {
    let target = own_target(0x5B);
    let peer = LoopbackPeer::bind().await;
    let gets = Arc::new(AtomicUsize::new(0));
    let address = spawn_voter(peer, target, None, Arc::clone(&gets));
    let (mut owner, mut watch) = start_owner_with(0x5B, &[address], true).await;
    let exposure = tokio::time::timeout(Duration::from_secs(12), watch.changed()).await;
    assert!(exposure.is_err(), "unexpected exposure or closed watch");
    assert_eq!(owner.public_address(), None);
    let seen = gets.load(Ordering::Relaxed);
    assert!((1..=4).contains(&seen), "bounded fast lookups: {seen}");
    owner.close().await.expect("bounded close");
}
