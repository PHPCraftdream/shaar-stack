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
use super::{EASY, Fake, HARD, Link, PEER, Peer, later, settle};
use crate::network::signaling::punch::EndReason;
use crate::network::signaling::spray::{Agreement, DEFAULT_PROBES, Kind, Role};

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
