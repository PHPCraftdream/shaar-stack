//! What the lane loop tells the path watch of a key-only lane, over the scripted dialer, when
//! the attempts of a lane make it look its record up again, and how a lane moves to its
//! standby, under paused time.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use super::tests::{Next, Opens, World, open, with_lane, with_standby_lane};
use super::*;
use crate::native_discovery::runtime::owner::RuntimeError;
use crate::startup::role::client::route_link::PhaseRefusals;

mod actions;
mod pause_cases;

/// Turns red if a dialed link is not told, or an owner given up for a refusal stays told.
#[tokio::test(start_paused = true)]
async fn the_path_watch_reports_none_once_the_lane_gives_its_owner_up() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        let mut paths = script.paths.subscribe();
        assert_eq!(*paths.borrow_and_update(), None, "no owner yet");
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        assert_eq!(*paths.borrow_and_update(), Some(StreamPath::Native));
        script.refusals.send_replace(Some(NetworkError::Closed));
        let told = tokio::time::timeout(std::time::Duration::from_secs(5), paths.changed()).await;
        told.expect("told in time").expect("the lane lives");
        assert_eq!(*paths.borrow_and_update(), None);
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!(*paths.borrow_and_update(), Some(StreamPath::Native));
        Some(stop)
    })
    .await;
    assert_eq!(*world.paths.borrow(), None, "the stop gave the owner up");
}

/// What the native dialer of a lane holds.
fn dialer_of(addresses: &LaneAddresses) -> LaneDial {
    LaneDial {
        addresses: addresses.clone(),
        refusals: watch::channel(None).0,
        denied: false,
        informed: false,
    }
}

/// The attempts of one lane, as its native dialer tells of their ends.
fn attempts(addresses: &LaneAddresses) -> PhaseRefusals {
    dialer_of(addresses).phase()
}

async fn pass(seconds: u64) {
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

/// One attempt a second that ends without a link.
async fn failing(attempts: &PhaseRefusals, seconds: u32) {
    for _ in 0..seconds {
        attempts.ended(false);
        pass(1).await;
    }
}

/// The seconds from the start at which `addresses` runs a lookup while `script` does;
/// `answer` gives the answer of each.
async fn looked_up(
    addresses: &LaneAddresses,
    mut answer: impl FnMut(usize) -> Option<Vec<SocketAddr>>,
    script: impl Future<Output = ()>,
) -> Vec<u64> {
    let start = Instant::now();
    let ran = RefCell::new(Vec::new());
    let walk = || {
        let number = ran.borrow().len();
        ran.borrow_mut().push(start.elapsed().as_secs());
        std::future::ready(answer(number))
    };
    tokio::select! {
        biased;
        () = script => {}
        () = addresses.find(RELOOKUP_PAUSE, RELOOKUP_CAP, walk) => {}
    }
    ran.into_inner()
}

async fn listed(addresses: &LaneAddresses) -> Vec<SocketAddr> {
    let mut candidates = Vec::new();
    addresses.list(&mut candidates, Instant::now()).await;
    candidates
}

fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

#[tokio::test(start_paused = true)]
async fn attempts_that_reach_nothing_look_the_record_up_ever_less_often() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let ran = looked_up(&addresses, |_| Some(vec![at(1)]), failing(&attempts, 405)).await;
    assert_eq!(ran, [10, 20, 40, 80, 160, 280, 400]);
}

#[tokio::test(start_paused = true)]
async fn the_loss_of_a_link_that_lasted_starts_the_pause_over() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let script = async {
        failing(&attempts, 50).await;
        attempts.ended(true);
        pass(100).await;
        failing(&attempts, 26).await;
    };
    let ran = looked_up(&addresses, |_| Some(vec![at(1)]), script).await;
    assert_eq!(ran, [10, 20, 40, 153, 163]);
}

/// Turns red if a link that ends at once starts the pause over.
#[tokio::test(start_paused = true)]
async fn the_loss_of_a_short_link_keeps_the_pause() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let script = async {
        failing(&attempts, 50).await;
        attempts.ended(true);
        pass(4).await;
        failing(&attempts, 40).await;
    };
    let ran = looked_up(&addresses, |_| Some(vec![at(1)]), script).await;
    assert_eq!(ran, [10, 20, 40, 80]);
}

/// Turns red if a lookup starts before the attempt that asked for it can end in a punch.
#[tokio::test(start_paused = true)]
async fn a_request_settles_so_that_a_later_success_withdraws_it() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let script = async {
        pass(20).await;
        attempts.ended(false);
        pass(2).await;
        attempts.ended(true);
        pass(8).await;
        attempts.ended(false);
        pass(10).await;
    };
    let ran = looked_up(&addresses, |_| Some(vec![at(1)]), script).await;
    assert_eq!(ran, [33]);
}

#[tokio::test(start_paused = true)]
async fn an_attempt_that_the_peer_denied_asks_for_no_lookup() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let script = async {
        pass(20).await;
        // The direct phase failed; the punch round of the same attempt is denied.
        attempts.ended(false);
        pass(1).await;
        attempts.candidate(NetworkError::AccessDenied);
        attempts.ended(false);
        pass(30).await;
    };
    let ran = looked_up(&addresses, |_| Some(vec![at(1)]), script).await;
    assert!(ran.is_empty(), "{ran:?}");
}

#[tokio::test(start_paused = true)]
async fn a_lost_link_asks_for_a_lookup_and_a_denied_one_does_not() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let mut lane = dialer_of(&addresses);
    let script = async {
        lane.phase().ended(true);
        pass(20).await;
        lane.lost(false);
        pass(10).await;
        assert!(!lane.denied);
        lane.lost(true);
        pass(30).await;
    };
    let ran = looked_up(&addresses, |_| Some(vec![at(1)]), script).await;
    assert_eq!(ran, [23]);
    assert!(lane.denied);
    assert_eq!(
        *lane.refusals.borrow(),
        Some(NetworkError::AccessDenied),
        "the role is told"
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_answer_drops_no_address() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let answer = |number| match number {
        0 => Some(Vec::new()),
        _ => Some(vec![at(2)]),
    };
    let script = async {
        failing(&attempts, 15).await;
        assert_eq!(listed(&addresses).await, [at(1)]);
        failing(&attempts, 10).await;
    };
    let ran = looked_up(&addresses, answer, script).await;
    assert_eq!(ran, [10, 20]);
    assert_eq!(listed(&addresses).await, [at(2)]);
}

/// Turns red if a lookup that did not run waits for another attempt to ask.
#[tokio::test(start_paused = true)]
async fn a_lookup_that_did_not_run_is_asked_again_without_another_attempt() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let answer = |number: usize| (number > 0).then(|| vec![at(1)]);
    let script = async {
        attempts.ended(false);
        pass(40).await;
    };
    let ran = looked_up(&addresses, answer, script).await;
    assert_eq!(ran, [10, 20]);
}

#[tokio::test(start_paused = true)]
async fn a_lookup_that_did_not_run_is_retried_after_the_pause_not_the_grown_gap() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let answer = |number: usize| (number != 3).then(|| vec![at(1)]);
    let ran = looked_up(&addresses, answer, failing(&attempts, 100)).await;
    assert_eq!(ran, [10, 20, 40, 80, 90]);
}

/// Turns red if the request of a lookup that did not run shortens the gap of a later one.
#[tokio::test(start_paused = true)]
async fn a_skipped_lookup_does_not_shorten_the_gap_of_a_later_request() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let answer = |number: usize| (number != 3).then(|| vec![at(1)]);
    let script = async {
        failing(&attempts, 81).await;
        pass(1).await;
        attempts.ended(true);
        pass(3).await;
        attempts.ended(false);
        pass(40).await;
    };
    let ran = looked_up(&addresses, answer, script).await;
    assert_eq!(ran, [10, 20, 40, 80, 120]);
}

#[tokio::test(start_paused = true)]
async fn refresh_walks_wait_out_the_rest_and_a_busy_turn_or_resolver_runs_none() {
    let (turn, refreshes) = (Semaphore::new(1), Refreshes::default());
    let walk = |answer: Result<Vec<SocketAddr>, RuntimeError>| {
        let wanted = std::future::pending();
        refreshes.walk(&turn, wanted, move |_| std::future::ready(answer))
    };
    let start = Instant::now();
    assert_eq!(walk(Err(RuntimeError::ResolveBusy)).await, None);
    let held = turn.try_acquire().expect("the turn is free");
    assert_eq!(walk(Ok(vec![at(1)])).await, None);
    drop(held);
    // Neither of those ran, so neither started a rest.
    assert_eq!(walk(Err(RuntimeError::Closed)).await, Some(Vec::new()));
    assert_eq!(start.elapsed().as_secs(), 0);
    assert_eq!(walk(Ok(vec![at(1)])).await, Some(vec![at(1)]));
    assert_eq!(start.elapsed().as_secs(), 20);

    // A withdrawn request leaves the queue at once.
    let found = |_: Instant| std::future::ready(Ok(vec![at(1)]));
    let gone = refreshes.walk(&turn, std::future::ready(()), found);
    assert_eq!(gone.await, None);
    assert_eq!(start.elapsed().as_secs(), 20);

    // A walk dropped midway frees the turn and the queue, and still rests.
    let endless = |_: Instant| std::future::pending::<Result<Vec<SocketAddr>, RuntimeError>>();
    let dropped = refreshes.walk(&turn, std::future::pending(), endless);
    let dropped = tokio::time::timeout(Duration::from_secs(25), dropped);
    assert!(dropped.await.is_err());
    assert_eq!(turn.available_permits(), 1);
    assert_eq!(walk(Ok(vec![at(1)])).await, Some(vec![at(1)]));
    assert_eq!(start.elapsed().as_secs(), 60);

    // One dropped while it waits, as by a forget or a stop, holds nobody up.
    let waiting = walk(Ok(vec![at(2)]));
    let waiting = tokio::time::timeout(Duration::from_secs(1), waiting);
    assert!(waiting.await.is_err());
    assert_eq!(walk(Ok(vec![at(1)])).await, Some(vec![at(1)]));
    assert_eq!(start.elapsed().as_secs(), 80);

    // A walk that never answers is cut after 10 s, so it keeps nobody waiting for ever.
    let cut = refreshes.walk(&turn, std::future::pending(), endless);
    assert_eq!(cut.await, Some(Vec::new()));
    assert_eq!(start.elapsed().as_secs(), 110);
}

/// One lane's refresh lookups as its role runs them; each walk is noted with its second.
async fn refreshing(
    lane: &LaneAddresses,
    name: char,
    (turn, refreshes): (&Semaphore, &Refreshes),
    (start, ran): (Instant, &RefCell<Vec<(char, u64)>>),
) {
    let walk = || {
        refreshes.walk(turn, lane.withdrawn(), move |_| {
            ran.borrow_mut().push((name, start.elapsed().as_secs()));
            std::future::ready(Ok(Vec::new()))
        })
    };
    lane.find(RELOOKUP_PAUSE, RELOOKUP_CAP, walk).await;
}

/// The walks of two lanes of one Peer in a minute: `a` has no record and asks every second,
/// `b` asks once at 12 and may reach its peer at `reached`.
async fn two_lanes(reached: Option<u32>) -> Vec<(char, u64)> {
    let a = LaneAddresses::looking();
    a.found(Vec::new());
    let b = LaneAddresses::from(vec![at(1)]);
    let (turn, refreshes) = (Semaphore::new(1), Refreshes::default());
    let (start, ran) = (Instant::now(), RefCell::new(Vec::new()));
    let script = async {
        let attempts = attempts(&b);
        for second in 0..60 {
            assert!(listed(&a).await.is_empty());
            if second == 12 {
                attempts.ended(false);
            }
            if reached == Some(second) {
                attempts.ended(true);
            }
            pass(1).await;
        }
    };
    tokio::select! {
        biased;
        () = script => {}
        () = refreshing(&a, 'a', (&turn, &refreshes), (start, &ran)) => {}
        () = refreshing(&b, 'b', (&turn, &refreshes), (start, &ran)) => {}
    }
    ran.into_inner()
}

/// Turns red if a lane that keeps asking can shut another out of the refresh walks.
#[tokio::test(start_paused = true)]
async fn a_lane_that_asks_once_is_served_beside_one_that_keeps_asking() {
    assert_eq!(two_lanes(None).await, [('a', 10), ('b', 30), ('a', 50)]);
}

/// Turns red if a lane walks although it reached its peer while it waited in the queue.
#[tokio::test(start_paused = true)]
async fn a_lane_that_reaches_its_peer_while_queued_gives_its_place_up() {
    assert_eq!(two_lanes(Some(18)).await, [('a', 10), ('a', 30), ('a', 50)]);
}

#[tokio::test(start_paused = true)]
async fn a_lane_without_addresses_keeps_the_shortest_pause() {
    let addresses = LaneAddresses::looking();
    addresses.found(Vec::new());
    let script = async {
        for _ in 0..35 {
            assert!(listed(&addresses).await.is_empty());
            pass(1).await;
        }
    };
    let ran = looked_up(&addresses, |_| Some(Vec::new()), script).await;
    assert_eq!(ran, [10, 20, 30]);
}

#[tokio::test(start_paused = true)]
async fn a_dropped_lane_drops_its_running_lookup_and_frees_the_turn() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    attempts(&addresses).ended(false);
    let (turn, started) = (Semaphore::new(1), Cell::new(false));
    let (held, ran) = (&turn, &started);
    let finding = addresses.find(RELOOKUP_PAUSE, RELOOKUP_CAP, move || async move {
        let Ok(_turn) = held.try_acquire() else {
            return None;
        };
        ran.set(true);
        std::future::pending::<Option<Vec<SocketAddr>>>().await
    });
    let ended = tokio::time::timeout(Duration::from_secs(60), finding).await;
    assert!(ended.is_err(), "it runs for the life of the lane");
    assert!(started.get(), "the lookup was running");
    assert_eq!(turn.available_permits(), 1);
    assert_eq!(listed(&addresses).await, [at(1)]);
}

/// Turns red if the standby that native replaced is cut while a stream holds it, dialed
/// beside native, or kept once its streams are gone.
#[tokio::test(start_paused = true)]
async fn a_replaced_standby_is_kept_for_its_streams_and_then_let_go() {
    let (native, standby) = (World::new(Next::Fail), World::new(Next::Link));
    let (script_native, script_standby) = (Rc::clone(&native), Rc::clone(&standby));
    with_standby_lane(&native, &standby, |opens, _| async move {
        let (native, standby) = (script_native, script_standby);
        // The first native attempt has failed: the standby serves.
        assert_eq!(open(&opens).await, Ok((1, PathKind::Yggdrasil)));
        native.next.set(Next::Link);
        // Virtual time, long past the backoff and the hold.
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(standby.live_links(), 1, "its stream is open");
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!((native.live_links(), standby.live_links()), (1, 1));
        assert_eq!(standby.dials(), 1, "no standby beside native");
        standby.users.borrow_mut().clear();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!((native.live_links(), standby.live_links()), (1, 0));
    })
    .await;
}

/// Turns red if a full pool drops an owner whose standby holds a link, or fails an open that
/// the standby serves.
#[tokio::test(start_paused = true)]
async fn a_full_pool_beside_a_standby_link_drops_nothing_and_fails_no_open() {
    let (native, standby) = (World::new(Next::Fail), World::new(Next::Link));
    let script_native = Rc::clone(&native);
    let script_standby = Rc::clone(&standby);
    with_standby_lane(&native, &standby, |opens, _| async move {
        let (native, standby) = (script_native, script_standby);
        assert_eq!(open(&opens).await, Ok((1, PathKind::Yggdrasil)));
        // The standby has the last slot: every further native attempt finds none.
        native.next.set(Next::Refuse(NetworkError::Capacity));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(native.dials() > 1, "native attempts went on");
        assert_eq!(open(&opens).await, Ok((1, PathKind::Yggdrasil)));
        assert_eq!((native.closes(), standby.dials()), (0, 1), "one owner");
    })
    .await;
}

/// Turns red if `taken` is before `due`, or well after it.
fn assert_at(taken: Duration, due: Duration, case: &str) {
    let late = due + Duration::from_millis(100);
    assert!(taken >= due && taken < late, "{case}: {taken:?}");
}

/// The standby carries nothing before native is judged missing, after the policy's loss grace,
/// and answers as that ends.
fn assert_grace(taken: Duration, case: &str) {
    let grace = Duration::from_millis(PolicyConfig::default().loss_grace);
    assert_at(taken, grace, case);
}

/// One open that fails its case, and does not hang it, when nothing answers.
async fn answered(opens: &Opens) -> Result<(u32, PathKind), ForwardError> {
    tokio::time::timeout(DIAL_BUDGET * 2, open(opens))
        .await
        .expect("the lane answers the open")
}

/// Turns red if an open that took a silent native link stays on it, or if the standby
/// carries it before the loss grace is over.
#[tokio::test(start_paused = true)]
async fn an_open_on_a_silent_native_link_moves_to_the_standby_after_the_loss_grace() {
    let (native, standby) = (World::new(Next::Link), World::new(Next::Link));
    let (script, side) = (Rc::clone(&native), Rc::clone(&standby));
    with_standby_lane(&native, &standby, |opens, _| async move {
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Native)));
        assert_eq!(side.dials(), 0, "no standby beside a healthy path");
        script.next.set(Next::Silent);
        script.lose_paths();
        let before = tokio::time::Instant::now();
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Yggdrasil)));
        assert_grace(before.elapsed(), "silent");
        let told = *script.paths.borrow();
        assert_eq!(told, Some(StreamPath::YggdrasilStandby));
    })
    .await;
}

/// Turns red if a link that ends silently under an open fails it, before or after the owner
/// has seen the loss.
#[tokio::test(start_paused = true)]
async fn an_open_whose_native_link_ends_silently_is_made_again_on_the_standby() {
    for seen in [false, true] {
        let (native, standby) = (World::new(Next::Link), World::new(Next::Link));
        let script = Rc::clone(&native);
        with_standby_lane(&native, &standby, |opens, _| async move {
            assert_eq!(answered(&opens).await, Ok((1, PathKind::Native)));
            script.next.set(Next::Silent);
            let gone = ForwardError::PathUnavailable;
            script.refuse_open.set(Some(gone));
            if seen {
                script.lose_paths();
            }
            let before = tokio::time::Instant::now();
            let closing = async {
                if seen {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    script.close_link(1);
                }
            };
            let (answer, ()) = tokio::join!(answered(&opens), closing);
            assert_eq!(answer, Ok((1, PathKind::Yggdrasil)), "seen {seen}");
            assert_grace(before.elapsed(), "ended");
        })
        .await;
    }
}

/// Turns red if a denial of the peer is taken for a silent loss and tried over the standby.
#[tokio::test(start_paused = true)]
async fn a_denied_open_is_answered_and_not_tried_over_the_standby() {
    let (native, standby) = (World::new(Next::Link), World::new(Next::Link));
    let (script, side) = (Rc::clone(&native), Rc::clone(&standby));
    with_standby_lane(&native, &standby, |opens, _| async move {
        script.denied.set(1);
        script.refuse_open.set(Some(ForwardError::AccessDenied));
        assert_eq!(answered(&opens).await, Err(ForwardError::AccessDenied));
        assert_eq!(side.dials(), 0);
    })
    .await;
}

/// Turns red if an open made again is not cut at the dial deadline of its call.
#[tokio::test(start_paused = true)]
async fn an_open_made_again_ends_at_the_dial_deadline_of_its_call() {
    let (native, standby) = (World::new(Next::Link), World::new(Next::Link));
    let (script, side) = (Rc::clone(&native), Rc::clone(&standby));
    with_standby_lane(&native, &standby, |opens, _| async move {
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Native)));
        script.next.set(Next::Silent);
        script.lose_paths();
        side.mute.set(true);
        let before = tokio::time::Instant::now();
        assert_eq!(answered(&opens).await, Err(ForwardError::Deadline));
        assert_at(before.elapsed(), DIAL_BUDGET, "made again");
    })
    .await;
}

/// Turns red if a link given up, and so its slot, is held while the next route is awaited.
#[tokio::test(start_paused = true)]
async fn a_link_given_up_is_let_go_before_the_next_route_is_awaited() {
    let (native, standby) = (World::new(Next::Link), World::new(Next::Link));
    let script = Rc::clone(&native);
    with_standby_lane(&native, &standby, |opens, _| async move {
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Native)));
        script.next.set(Next::Silent);
        script.refuse_open.set(Some(ForwardError::PathUnavailable));
        let waiting = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(script.live_links(), 0, "held over the wait");
        };
        let (answer, ()) = tokio::join!(answered(&opens), waiting);
        assert_eq!(answer, Ok((1, PathKind::Yggdrasil)));
    })
    .await;
}

/// Turns red if a refusal that an attempt notes while an open is pending is spent with the
/// next route.
#[tokio::test(start_paused = true)]
async fn a_refusal_noted_while_an_open_is_pending_answers_it() {
    let (native, standby) = (World::new(Next::Link), World::new(Next::Link));
    let script = Rc::clone(&native);
    // The standby's link is closed from the start, so no open link outlives the denial.
    standby.close_link(1);
    with_standby_lane(&native, &standby, |opens, _| async move {
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Native)));
        script.next.set(Next::Refuse(NetworkError::AccessDenied));
        script.lose_paths();
        let before = tokio::time::Instant::now();
        assert_eq!(answered(&opens).await, Err(ForwardError::AccessDenied));
        // Noted by the attempt at the first backoff, answered as the open is given up.
        assert_grace(before.elapsed(), "refused");
    })
    .await;
}

/// Turns red if a denial of one path drops the owner that holds the other one's open link.
#[tokio::test(start_paused = true)]
async fn a_denial_beside_an_open_standby_link_keeps_the_owner() {
    let (native, standby) = (World::new(Next::Link), World::new(Next::Link));
    let (script, side) = (Rc::clone(&native), Rc::clone(&standby));
    with_standby_lane(&native, &standby, |opens, _| async move {
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Native)));
        script.next.set(Next::Refuse(NetworkError::AccessDenied));
        script.lose_paths();
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Yggdrasil)));
        // The native path is redialed and refused under the standby's stream.
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(script.dials() > 1, "the native path was refused again");
        assert_eq!((script.closes(), side.closes()), (0, 0));
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Yggdrasil)));
    })
    .await;
}

/// Turns red if an open on a silent native link answers that link's error when the kept owner
/// is already denied, instead of dialing with a new owner.
#[tokio::test(start_paused = true)]
async fn an_open_on_a_silent_link_of_a_denied_owner_is_made_again_with_a_new_one() {
    let (native, standby) = (World::new(Next::Link), World::new(Next::Link));
    let (script, side) = (Rc::clone(&native), Rc::clone(&standby));
    with_standby_lane(&native, &standby, |opens, _| async move {
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Native)));
        side.key_denied.set(true);
        script.mute.set(true);
        let falling = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            script.mute.set(false);
            script.silent.set(true);
            script.lose_paths();
        };
        let (answer, ()) = tokio::join!(answered(&opens), falling);
        assert_eq!(answer, Ok((2, PathKind::Native)));
        assert_eq!(side.closes(), 1, "the denied owner was closed");
    })
    .await;
}

/// Turns red if the same open answers the link's error when the paths go first and the
/// connection closes only later, as a session does at its idle timeout.
#[tokio::test(start_paused = true)]
async fn an_open_that_outlives_the_paths_of_a_denied_owner_is_made_again_when_the_link_closes() {
    let (native, standby) = (World::new(Next::Link), World::new(Next::Link));
    let (script, side) = (Rc::clone(&native), Rc::clone(&standby));
    with_standby_lane(&native, &standby, |opens, _| async move {
        assert_eq!(answered(&opens).await, Ok((1, PathKind::Native)));
        side.key_denied.set(true);
        script.mute.set(true);
        let falling = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            script.mute.set(false);
            script.lose_paths();
            // The owner reported its denial when the paths went; the link is still open.
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert_eq!(script.dials(), 1, "the open link is not given up yet");
            script.dead.set(1);
            script.close_link(1);
        };
        let (answer, ()) = tokio::join!(answered(&opens), falling);
        assert_eq!(answer, Ok((2, PathKind::Native)));
        assert_eq!(side.closes(), 1, "the denied owner was closed");
    })
    .await;
}
