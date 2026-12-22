//! What the lane loop tells the path watch of a key-only lane, over the scripted dialer, and
//! when the attempts of a lane make it look its record up again, under paused time.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::tests::{Next, World, open, with_lane};
use super::*;
use crate::startup::role::client::route_link::PhaseRefusals;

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
        script
            .refusals
            .send_replace(Some(NetworkError::AccessDenied));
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

/// The attempts of one lane, as its native dialer tells of their ends.
fn attempts(addresses: &LaneAddresses) -> PhaseRefusals {
    LaneDial {
        addresses: addresses.clone(),
        refusals: watch::channel(None).0,
        denied: false,
        informed: false,
    }
    .phase()
}

/// One attempt a second that ends without a link.
async fn failing(attempts: &PhaseRefusals, seconds: u32) {
    for _ in 0..seconds {
        attempts.ended(false);
        tokio::time::sleep(Duration::from_secs(1)).await;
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
async fn a_reached_link_ends_the_lookups_and_its_loss_asks_at_once() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let script = async {
        failing(&attempts, 50).await;
        attempts.ended(true);
        tokio::time::sleep(Duration::from_secs(100)).await;
        failing(&attempts, 26).await;
    };
    let ran = looked_up(&addresses, |_| Some(vec![at(1)]), script).await;
    assert_eq!(ran, [10, 20, 40, 150, 160]);
}

#[tokio::test(start_paused = true)]
async fn a_failed_answer_drops_no_address_and_a_lookup_not_run_is_asked_again() {
    let addresses = LaneAddresses::from(vec![at(1)]);
    let attempts = attempts(&addresses);
    let answer = |number| match number {
        0 => None,
        1 => Some(Vec::new()),
        _ => Some(vec![at(2)]),
    };
    let script = async {
        failing(&attempts, 25).await;
        assert_eq!(listed(&addresses).await, [at(1)]);
        failing(&attempts, 10).await;
    };
    let ran = looked_up(&addresses, answer, script).await;
    assert_eq!(ran, [10, 20, 30]);
    assert_eq!(listed(&addresses).await, [at(2)]);
}

#[tokio::test(start_paused = true)]
async fn a_lane_without_addresses_keeps_the_shortest_pause() {
    let addresses = LaneAddresses::looking();
    addresses.found(Vec::new());
    let script = async {
        for _ in 0..35 {
            assert!(listed(&addresses).await.is_empty());
            tokio::time::sleep(Duration::from_secs(1)).await;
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
