//! Contract of the Client's easy side of the birthday trial (leaf BDAY-1b-4b, slice 4b-2): an easy
//! Client opens a spray socket, offers its endpoint, starts its side on a hard Answer, and a peer
//! that would refuse the Offer anyway costs it no socket.

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use super::super::spray::SprayDial;
use super::{EASY, Fake, HARD, Link, PEER, PUBLIC_IP, Peer, later, settle};
use crate::identity::{Identity, PeerKey};
use crate::network::signaling::punch::EndReason;
use crate::network::signaling::spray::{Agreement, DEFAULT_PROBES, Kind, MIN_EXCHANGE, Role};
use crate::network::{AdmissionGate, Allowlist};
use crate::startup::role::client::route_link::{LaneOffers, LaneTrials};
use crate::startup::role::server_close::TrialBook;

/// An easy Client whose spray socket learns `endpoint` (or nothing).
fn easy_dial(
    endpoint: Option<SocketAddrV4>,
) -> (
    SprayDial<Fake>,
    mpsc::UnboundedReceiver<Agreement>,
    Arc<AtomicUsize>,
) {
    let (started, receiver) = mpsc::unbounded_channel();
    let opened = Arc::new(AtomicUsize::new(0));
    let ground = Fake {
        role: Some(Role::Easy),
        ip: None,
        endpoint,
        slow: Duration::ZERO,
        opened: Arc::clone(&opened),
        started,
    };
    (SprayDial::new(ground), receiver, opened)
}

#[tokio::test(start_paused = true)]
async fn an_easy_client_offers_the_endpoint_of_its_spray_socket_and_starts_its_side_on_an_answer() {
    let (mut dial, mut started, opened) = easy_dial(Some(EASY));
    let mut link = Link::new(Peer::Hard);
    assert!(
        dial.attempt(&mut link, PEER, 7, later(), EndReason::Probe)
            .await
    );
    let offers = link.offers();
    assert_eq!(offers.len(), 1, "the Answer came before the first resend");
    let offer = &offers[0];
    assert_eq!(
        (offer.kind, offer.epoch, offer.role),
        (Kind::Offer, 7, Role::Easy)
    );
    assert_eq!(offer.address, EASY);
    assert_eq!(usize::from(offer.planned), usize::from(DEFAULT_PROBES));
    settle().await;
    let agreement = started.try_recv().expect("one trial started");
    assert_eq!((agreement.role, agreement.peer), (Role::Easy, HARD));
    assert_eq!((agreement.epoch, agreement.token), (7, offer.token));
    assert!(started.try_recv().is_err());
    assert_eq!(opened.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn an_easy_client_whose_peer_answers_as_easy_too_starts_nothing() {
    let (mut dial, mut started, _) = easy_dial(Some(EASY));
    let mut link = Link::new(Peer::Easy);
    assert!(
        !dial
            .attempt(&mut link, PEER, 7, later(), EndReason::Probe)
            .await
    );
    settle().await;
    assert!(started.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn a_second_epoch_inside_the_cooldown_opens_no_socket() {
    let (mut dial, mut started, opened) = easy_dial(Some(EASY));
    let mut link = Link::new(Peer::Hard);
    assert!(
        dial.attempt(&mut link, PEER, 1, later(), EndReason::Probe)
            .await
    );
    assert!(
        !dial
            .attempt(&mut link, PEER, 2, later(), EndReason::Probe)
            .await
    );
    settle().await;
    assert_eq!(
        opened.load(Ordering::SeqCst),
        1,
        "no socket for a refused Offer"
    );
    assert_eq!(link.offers().len(), 1);
    assert!(started.try_recv().is_ok());
    assert!(started.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn an_easy_client_that_cannot_learn_its_endpoint_offers_nothing_and_books_nothing() {
    let (mut dial, mut started, opened) = easy_dial(None);
    let mut link = Link::new(Peer::Hard);
    for _ in 0..2 {
        assert!(
            !dial
                .attempt(&mut link, PEER, 1, later(), EndReason::Probe)
                .await
        );
    }
    assert!(link.offers().is_empty());
    assert_eq!(
        opened.load(Ordering::SeqCst),
        2,
        "nothing was booked against the peer"
    );
    settle().await;
    assert!(started.try_recv().is_err());
}

/// The timeline of a 3 s attempt: the punch exchange of 1.5 s, then a socket that is slow to
/// open. A second spent on the record before the punch leaves too little for the Offer.
#[tokio::test(start_paused = true)]
async fn the_offer_fits_an_attempt_only_without_a_wait_for_the_record() {
    for (waited, offered) in [(Duration::ZERO, true), (Duration::from_secs(1), false)] {
        let (started, _receiver) = mpsc::unbounded_channel();
        let mut dial = SprayDial::new(Fake {
            role: Some(Role::Easy),
            ip: None,
            endpoint: Some(EASY),
            slow: Duration::from_millis(400),
            opened: Arc::new(AtomicUsize::new(0)),
            started,
        });
        let mut link = Link::new(Peer::Hard);
        let deadline = Instant::now() + Duration::from_secs(3);
        tokio::time::advance(waited + Duration::from_millis(1500)).await;
        let began = dial
            .attempt(&mut link, PEER, 1, deadline, EndReason::Probe)
            .await;
        assert_eq!((began, !link.offers().is_empty()), (offered, offered));
    }
}

/// An easy (or other) Client whose socket takes 450 ms to open.
fn slow_ground(
    role: Option<Role>,
    endpoint: Option<SocketAddrV4>,
) -> (Fake, mpsc::UnboundedReceiver<Agreement>, Arc<AtomicUsize>) {
    let (started, receiver) = mpsc::unbounded_channel();
    let opened = Arc::new(AtomicUsize::new(0));
    let ground = Fake {
        role,
        ip: Some(PUBLIC_IP),
        endpoint,
        slow: Duration::from_millis(450),
        opened: Arc::clone(&opened),
        started,
    };
    (ground, receiver, opened)
}

/// A punch round that lasts `millis` and ends as told.
async fn punched(millis: u64, session: Option<()>, reason: EndReason) -> (Option<()>, EndReason) {
    tokio::time::sleep(Duration::from_millis(millis)).await;
    (session, reason)
}

#[tokio::test(start_paused = true)]
async fn the_socket_opens_beside_the_punch_round_and_the_offer_follows_the_round_at_once() {
    // A slow round hides the open; a fast one is followed by what is left of the open.
    for (round, sent_at) in [(600, 600), (100, 450)] {
        let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
        let mut dial = SprayDial::new(ground);
        let mut link = Link::new(Peer::Hard);
        let began = Instant::now();
        let ((_, reason), early) = dial
            .beside(PEER, 1, later(), punched(round, None, EndReason::Probe))
            .await;
        assert!(
            dial.attempt_with(&mut link, PEER, 1, later(), reason, early)
                .await
        );
        let elapsed = began.elapsed();
        let expected = Duration::from_millis(sent_at);
        assert!(elapsed >= expected && elapsed < expected + Duration::from_millis(10));
        assert_eq!(link.offers().len(), 1);
        assert_eq!(opened.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn nothing_is_opened_beside_the_round_unless_the_role_is_easy_and_time_is_left() {
    let short = MIN_EXCHANGE - Duration::from_millis(1);
    for (role, left) in [
        (None, Duration::from_secs(20)),
        (Some(Role::Hard), Duration::from_secs(20)),
        (Some(Role::Easy), short),
    ] {
        let (ground, _started, opened) = slow_ground(role, Some(EASY));
        let mut dial = SprayDial::new(ground);
        let deadline = Instant::now() + left;
        let (_, early) = dial
            .beside(PEER, 1, deadline, punched(600, None, EndReason::Probe))
            .await;
        assert!(early.is_none());
        assert_eq!(opened.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_inside_the_cooldown_or_refused_by_the_lane_costs_no_early_socket() {
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut dial = SprayDial::new(ground);
    let mut link = Link::new(Peer::Hard);
    assert!(
        dial.attempt(&mut link, PEER, 1, later(), EndReason::Probe)
            .await
    );
    let (_, early) = dial
        .beside(PEER, 2, later(), punched(1, None, EndReason::Probe))
        .await;
    assert!(early.is_none());
    assert_eq!(opened.load(Ordering::SeqCst), 1);

    let other = PeerKey::of(&Identity::from_seed([9; 32]));
    let offers = LaneOffers::new(
        TrialBook::default(),
        Allowlist::new(&[other]).expect("the allowlist builds"),
        AdmissionGate::new(),
        LaneTrials::new(),
    );
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut dial = SprayDial::for_lane(ground, offers);
    let (_, early) = dial
        .beside(PEER, 1, later(), punched(1, None, EndReason::Probe))
        .await;
    assert!(early.is_none());
    assert_eq!(opened.load(Ordering::SeqCst), 0);

    // A lane that serves the key opens beside the round, as an own dialer does.
    let offers = LaneOffers::new(
        TrialBook::default(),
        Allowlist::new(&[other]).expect("the allowlist builds"),
        AdmissionGate::new(),
        LaneTrials::new(),
    );
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut dial = SprayDial::for_lane(ground, offers);
    let round = punched(1, None, EndReason::Probe);
    let (_, early) = dial.beside(*other.as_bytes(), 1, later(), round).await;
    assert!(early.is_some());
    assert_eq!(opened.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_round_that_ends_without_a_trial_or_is_cancelled_drops_the_running_open() {
    for (session, reason) in [
        (Some(()), EndReason::Probe),
        (None, EndReason::NoAnswer),
        (None, EndReason::Deadline),
    ] {
        let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
        let mut dial = SprayDial::new(ground);
        let began = Instant::now();
        let (_, early) = dial
            .beside(PEER, 1, later(), punched(100, session, reason))
            .await;
        assert!(early.is_none());
        assert!(
            began.elapsed() < Duration::from_millis(450),
            "not waited for"
        );
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        // The case and the ground: the open holds nothing any more.
        assert_eq!(Arc::strong_count(&opened), 2);
    }
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut dial = SprayDial::new(ground);
    let cut = tokio::time::timeout(
        Duration::from_millis(100),
        dial.beside(PEER, 1, later(), punched(600, None, EndReason::Probe)),
    )
    .await;
    assert!(cut.is_err());
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    assert_eq!(Arc::strong_count(&opened), 2);
}

#[tokio::test(start_paused = true)]
async fn an_early_open_that_learned_no_endpoint_is_not_repeated_after_the_round() {
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), None);
    let mut dial = SprayDial::new(ground);
    let mut link = Link::new(Peer::Hard);
    let ((_, reason), early) = dial
        .beside(PEER, 1, later(), punched(600, None, EndReason::Probe))
        .await;
    assert!(
        !dial
            .attempt_with(&mut link, PEER, 1, later(), reason, early)
            .await
    );
    assert!(link.offers().is_empty());
    assert_eq!(opened.load(Ordering::SeqCst), 1);
}
