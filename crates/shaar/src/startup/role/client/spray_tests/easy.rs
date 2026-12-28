//! Contract of the Client's easy side of the birthday trial (leaf BDAY-1b-4b, slice 4b-2): an easy Client opens a spray socket,
//! offers its endpoint, starts its side on a hard Answer, and a peer that would refuse the Offer anyway costs it no socket.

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
        hint: None,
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
    // A second round of the same dial pings nothing; the next dial does.
    for opens in [1, 1, 2] {
        if opens == 2 {
            dial.new_dial();
        }
        assert!(
            !dial
                .attempt(&mut link, PEER, 1, later(), EndReason::Probe)
                .await
        );
        assert_eq!(opened.load(Ordering::SeqCst), opens);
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
            hint: None,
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
        hint: None,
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
        let (_, reason) = dial
            .beside(PEER, 1, later(), punched(round, None, EndReason::Probe))
            .await;
        assert!(dial.attempt(&mut link, PEER, 1, later(), reason).await);
        let elapsed = began.elapsed();
        let expected = Duration::from_millis(sent_at);
        assert!(elapsed >= expected && elapsed < expected + Duration::from_millis(10));
        assert_eq!(link.offers().len(), 1);
        assert_eq!(opened.load(Ordering::SeqCst), 1);
    }
}

/// With no votes the discovery starts anyway, and its two nodes give the role in time for the
/// first round that got an Answer; a second round starts nothing.
#[tokio::test(start_paused = true)]
async fn an_unknown_role_is_learned_beside_the_round_and_the_offer_goes_at_its_end() {
    let (mut ground, _started, opened) = slow_ground(None, Some(EASY));
    ground.hint = Some(Role::Easy);
    ground.slow = Duration::from_millis(1500);
    let mut dial = SprayDial::new(ground);
    let mut link = Link::new(Peer::Hard);
    let began = Instant::now();
    let deadline = began + Duration::from_secs(5);
    let (_, reason) = dial
        .beside(PEER, 1, deadline, punched(2500, None, EndReason::Probe))
        .await;
    assert!(dial.attempt(&mut link, PEER, 1, deadline, reason).await);
    assert_eq!(began.elapsed(), Duration::from_millis(2500));
    assert_eq!(link.offers()[0].role, Role::Easy);
    let (_, reason) = dial
        .beside(PEER, 2, later(), punched(600, None, EndReason::Probe))
        .await;
    assert!(!dial.attempt(&mut link, PEER, 2, later(), reason).await);
    assert_eq!(opened.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn an_unknown_role_holds_the_round_no_longer_than_one_lost_ping() {
    let (mut ground, _started, opened) = slow_ground(None, Some(EASY));
    ground.slow = Duration::from_secs(3);
    let mut dial = SprayDial::new(ground);
    let began = Instant::now();
    dial.beside(PEER, 1, later(), punched(100, None, EndReason::Probe))
        .await;
    assert_eq!(began.elapsed(), Duration::from_millis(800));
    settle().await;
    assert_eq!(Arc::strong_count(&opened), 3, "the discovery goes on");
}

#[tokio::test(start_paused = true)]
async fn an_unknown_role_that_the_discovery_does_not_show_offers_nothing() {
    let (ground, _started, opened) = slow_ground(None, Some(EASY));
    let mut dial = SprayDial::new(ground);
    let mut link = Link::new(Peer::Hard);
    let (_, reason) = dial
        .beside(PEER, 1, later(), punched(600, None, EndReason::Probe))
        .await;
    assert!(!dial.attempt(&mut link, PEER, 1, later(), reason).await);
    assert!(link.offers().is_empty());
    // The socket is kept: once the votes say easy, it carries the Offer.
    dial.ground_mut().role = Some(Role::Easy);
    assert!(dial.attempt(&mut link, PEER, 2, later(), reason).await);
    assert_eq!(opened.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn the_votes_win_over_the_role_that_the_discovery_showed() {
    let (mut ground, _started, _) = slow_ground(None, Some(EASY));
    ground.hint = Some(Role::Easy);
    let mut dial = SprayDial::new(ground);
    let mut link = Link::new(Peer::Easy);
    let (_, reason) = dial
        .beside(PEER, 1, later(), punched(600, None, EndReason::Probe))
        .await;
    dial.ground_mut().role = Some(Role::Hard);
    assert!(dial.attempt(&mut link, PEER, 1, later(), reason).await);
    let offer = &link.offers()[0];
    assert_eq!(offer.role, Role::Hard);
    assert_eq!(offer.address, SocketAddrV4::new(PUBLIC_IP, 0));
}

#[tokio::test(start_paused = true)]
async fn a_discovery_that_outlasts_the_dial_is_left_running_for_the_next_one() {
    let (mut ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
    ground.slow = Duration::from_secs(2);
    let mut dial = SprayDial::new(ground);
    let mut link = Link::new(Peer::Hard);
    let began = Instant::now();
    let deadline = began + Duration::from_millis(2500);
    let (_, reason) = dial
        .beside(PEER, 1, deadline, punched(100, None, EndReason::Probe))
        .await;
    assert!(!dial.attempt(&mut link, PEER, 1, deadline, reason).await);
    assert_eq!(
        began.elapsed(),
        Duration::from_millis(2500) - MIN_EXCHANGE,
        "not waited for past the last instant an Offer can go"
    );
    assert!(link.offers().is_empty());
    let (_, reason) = dial
        .beside(PEER, 2, later(), punched(600, None, EndReason::Probe))
        .await;
    assert!(dial.attempt(&mut link, PEER, 2, later(), reason).await);
    assert_eq!(began.elapsed(), Duration::from_millis(2100));
    assert_eq!(opened.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_kept_socket_serves_a_later_dial_only_while_it_outlasts_a_round() {
    // Twenty seconds of life, five of them kept in reserve for the round.
    for (age, opens) in [(14, 1), (16, 2)] {
        let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
        let mut dial = SprayDial::new(ground);
        dial.beside(PEER, 1, later(), punched(600, None, EndReason::NoAnswer))
            .await;
        // The discovery ended at 450 ms of the round's 600.
        tokio::time::advance(Duration::from_secs(age)).await;
        dial.new_dial();
        dial.beside(PEER, 2, later(), punched(600, None, EndReason::NoAnswer))
            .await;
        assert_eq!(opened.load(Ordering::SeqCst), opens, "{age} s");
    }
}

#[tokio::test(start_paused = true)]
async fn nothing_is_opened_beside_the_round_for_a_hard_role_or_without_time() {
    let short = MIN_EXCHANGE - Duration::from_millis(1);
    for (role, left) in [
        (Some(Role::Hard), Duration::from_secs(20)),
        (None, short),
        (Some(Role::Easy), short),
    ] {
        let (ground, _started, opened) = slow_ground(role, Some(EASY));
        let mut dial = SprayDial::new(ground);
        let deadline = Instant::now() + left;
        dial.beside(PEER, 1, deadline, punched(600, None, EndReason::Probe))
            .await;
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
    dial.beside(PEER, 2, later(), punched(1, None, EndReason::Probe))
        .await;
    assert_eq!(opened.load(Ordering::SeqCst), 1);

    let other = PeerKey::of(&Identity::from_seed([9; 32]));
    let lane = |book: &TrialBook| {
        LaneOffers::new(
            book.clone(),
            Allowlist::new(&[other]).expect("the allowlist builds"),
            AdmissionGate::new(),
            LaneTrials::new(),
        )
    };
    let book = TrialBook::default();
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut dial = SprayDial::for_lane(ground, lane(&book));
    dial.beside(PEER, 1, later(), punched(1, None, EndReason::Probe))
        .await;
    assert_eq!(opened.load(Ordering::SeqCst), 0);

    // A lane that serves the key opens beside the round, as an own dialer does. While that
    // discovery runs another lane of the composition opens none; after it, one may.
    let (ground, _started, first) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut running = SprayDial::for_lane(ground, lane(&book));
    let (ground, _started, second) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut waiting = SprayDial::for_lane(ground, lane(&book));
    let key = *other.as_bytes();
    running
        .beside(key, 1, later(), punched(1, None, EndReason::NoAnswer))
        .await;
    waiting
        .beside(key, 1, later(), punched(1, None, EndReason::NoAnswer))
        .await;
    assert_eq!(first.load(Ordering::SeqCst), 1);
    assert_eq!(second.load(Ordering::SeqCst), 0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    waiting
        .beside(key, 2, later(), punched(1, None, EndReason::NoAnswer))
        .await;
    assert_eq!(second.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_round_that_made_a_session_drops_the_running_open() {
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut dial = SprayDial::new(ground);
    let began = Instant::now();
    dial.beside(PEER, 1, later(), punched(100, Some(()), EndReason::Probe))
        .await;
    assert_eq!(
        began.elapsed(),
        Duration::from_millis(100),
        "not waited for"
    );
    settle().await;
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    // The case and the ground: the open holds nothing any more.
    assert_eq!(Arc::strong_count(&opened), 2);
}

#[tokio::test(start_paused = true)]
async fn a_round_without_an_answer_or_a_cancelled_one_keeps_the_open_for_the_next() {
    for reason in [EndReason::NoAnswer, EndReason::Deadline] {
        let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
        let mut dial = SprayDial::new(ground);
        let began = Instant::now();
        dial.beside(PEER, 1, later(), punched(100, None, reason))
            .await;
        assert_eq!(
            began.elapsed(),
            Duration::from_millis(100),
            "not waited for"
        );
        dial.beside(PEER, 1, later(), punched(600, None, EndReason::Probe))
            .await;
        assert_eq!(opened.load(Ordering::SeqCst), 1);
    }
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut dial = SprayDial::new(ground);
    let cut = tokio::time::timeout(
        Duration::from_millis(100),
        dial.beside(PEER, 1, later(), punched(600, None, EndReason::Probe)),
    )
    .await;
    assert!(cut.is_err());
    settle().await;
    assert_eq!(Arc::strong_count(&opened), 3, "still running");
    // The dial that goes takes its task with it.
    drop(dial);
    settle().await;
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    assert_eq!(Arc::strong_count(&opened), 1);
}

#[tokio::test(start_paused = true)]
async fn a_discarded_discovery_is_aborted() {
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), Some(EASY));
    let mut dial = SprayDial::new(ground);
    dial.beside(PEER, 1, later(), punched(100, None, EndReason::NoAnswer))
        .await;
    dial.discard_early();
    settle().await;
    assert_eq!(Arc::strong_count(&opened), 2);
}

#[tokio::test(start_paused = true)]
async fn an_early_open_that_learned_no_endpoint_is_not_repeated_after_the_round() {
    let (ground, _started, opened) = slow_ground(Some(Role::Easy), None);
    let mut dial = SprayDial::new(ground);
    let mut link = Link::new(Peer::Hard);
    let (_, reason) = dial
        .beside(PEER, 1, later(), punched(600, None, EndReason::Probe))
        .await;
    assert!(!dial.attempt(&mut link, PEER, 1, later(), reason).await);
    assert!(link.offers().is_empty());
    assert_eq!(opened.load(Ordering::SeqCst), 1);
}

mod pause_tests {
    use crate::path::{DialError, Dialer, PolicyConfig};
    use crate::startup::role::client::run_loop::run_parts;
    use crate::startup::role::client::*;

    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Instant, advance};

    const WALL_BOUND: Duration = Duration::from_secs(15);

    #[derive(Default)]
    struct Counters {
        dials: AtomicUsize,
        new_rounds: AtomicUsize,
        forwards: AtomicUsize,
        readiness: tokio::sync::Notify,
        release: tokio::sync::Notify,
        close_gate: Option<CloseGate>,
    }

    struct ByteLink {
        counters: Arc<Counters>,
    }

    impl RouteLink for ByteLink {
        fn forward(
            &self,
            input: LocalForward,
        ) -> Pin<Box<dyn Future<Output = Result<ForwardStats, ForwardError>> + Send + '_>> {
            let counters = Arc::clone(&self.counters);
            Box::pin(async move {
                match input {
                    LocalForward::Tcp(mut stream) => {
                        counters.forwards.fetch_add(1, Ordering::SeqCst);
                        stream.write_all(b"x").await.unwrap();
                        Err(ForwardError::PathUnavailable)
                    }
                    LocalForward::Tracked { reply, .. } => {
                        let _ = reply.send(Err(ForwardError::PathUnavailable));
                        Err(ForwardError::PathUnavailable)
                    }
                }
            })
        }
    }

    struct ScriptedDialer {
        gated: bool,
        success_after_round: bool,
        fail: bool,
        counters: Arc<Counters>,
    }

    impl Dialer for ScriptedDialer {
        type Link = ByteLink;

        async fn dial(&mut self, _: tokio::time::Instant) -> Result<Self::Link, DialError> {
            dial_started(&self.counters);
            if self.gated {
                self.counters.release.notified().await;
            }
            let reset = self.counters.new_rounds.load(Ordering::SeqCst) > 0;
            if self.fail || (self.success_after_round && !reset) {
                return Err(DialError);
            }
            Ok(ByteLink {
                counters: Arc::clone(&self.counters),
            })
        }

        fn new_round(&mut self) {
            self.counters.new_rounds.fetch_add(1, Ordering::SeqCst);
        }

        async fn ready(&mut self) {
            self.counters.readiness.notified().await;
        }

        async fn lost(&mut self, _: &Self::Link) {
            std::future::pending::<()>().await;
        }

        async fn close(&mut self) -> Result<(), DialError> {
            close_scripted(&self.counters).await
        }
    }

    fn scripted_owner(
        gated: bool,
        success_after_round: bool,
        counters: &Arc<Counters>,
    ) -> StandbyOwner<ScriptedDialer, MissingYggDialer> {
        StandbyOwner::new(
            ScriptedDialer {
                gated,
                success_after_round,
                fail: false,
                counters: Arc::clone(counters),
            },
            MissingYggDialer,
            Mode::Signal,
            PolicyConfig::default(),
        )
        .unwrap()
    }
    fn live_parts(
        owner: StandbyOwner<ScriptedDialer, MissingYggDialer>,
        listener: TcpListener,
    ) -> LiveParts {
        LiveParts {
            owner: Some(Box::new(owner)),
            payload: None,
            listener: Some(listener),
            waiting: None,
            lease: None,
            workers: JoinSet::new(),
            openings: None,
            actions: None,
            path_observer: None,
            pump_finished: false,
            outcome: None,
            events: None,
        }
    }

    async fn expect_shutdown(mut client: TcpStream, early: bool) {
        let mut byte = [0_u8; 1];
        let count = client.read(&mut byte).await.unwrap();
        if early {
            assert_eq!(count, 0, "the unserved stream closed the connection");
        } else {
            assert_eq!(count, 1, "exactly the scripted byte");
            assert_eq!(byte[0], b'x');
        }
    }

    async fn bounded<T>(run: Pin<&mut impl Future<Output = T>>) -> T {
        let started = std::time::Instant::now();
        let mut run = run;
        loop {
            tokio::select! {
                biased;
                result = run.as_mut() => return result,
                () = tokio::task::yield_now() => {
                    assert!(started.elapsed() < WALL_BOUND, "wall-clock bound");
                }
            }
        }
    }

    async fn scenario(busy: bool, elapsed: Duration, early: bool) {
        let started = Instant::now();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let counters = Arc::new(Counters::default());
        let mut owner = scripted_owner(busy, !busy, &counters);
        if busy {
            tokio::select! {
                biased;
                result = owner.follow() => panic!("unexpected {result:?}"),
                () = std::future::ready(()) => {}
            }
        }
        let mut rounds = Rounds::new(PolicyConfig::default());
        if busy {
            rounds.pause();
        } else {
            for _ in 0..4 {
                rounds.pause();
                rounds.resumed();
            }
            rounds.pause();
            assert_eq!(
                rounds.resume_at(),
                Some(Instant::now() + Duration::from_secs(60)),
                "the maintenance pause lasts 60 s"
            );
        }
        advance(elapsed).await;
        counters.release.notify_one();
        let mut parts = live_parts(owner, listener);
        let (listening, _bound) = tokio::sync::watch::channel(None);
        let (client_idle, mut idle_receiver) = tokio::sync::watch::channel(false);
        let mut shutdown = std::pin::pin!(async {
            let client = TcpStream::connect(address).await.unwrap();
            expect_shutdown(client, early).await
        });
        let result = bounded(std::pin::pin!(run_parts(
            &mut parts,
            None,
            &listening,
            Some(&mut rounds),
            Some(client_idle),
            None,
            &mut shutdown,
        )))
        .await;
        result.unwrap();
        assert_eq!(*idle_receiver.borrow_and_update(), !early);
        assert_eq!(Instant::now() - started, elapsed);
        assert_eq!(
            rounds.resume_at().is_some(),
            early,
            "pause remains iff early"
        );
        assert!(parts.waiting.is_none(), "no stream parked");
        assert_eq!(
            parts.lease.as_ref().map(|(kind, _)| *kind),
            (!early).then_some(PathKind::Native)
        );
        assert_eq!(counters.dials.load(Ordering::SeqCst), usize::from(!early));
        assert_eq!(
            counters.forwards.load(Ordering::SeqCst),
            usize::from(!early)
        );
        assert_eq!(
            counters.new_rounds.load(Ordering::SeqCst),
            usize::from(!busy && !early)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_completing_during_a_pause_installs_the_lease_and_serves_tcp() {
        scenario(true, Duration::from_secs(1), false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_demand_after_ten_seconds_resets_the_fifth_pause_and_dials_once() {
        scenario(false, Duration::from_secs(10), false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_demand_before_the_window_closes_without_a_reset_or_a_dial() {
        scenario(false, Duration::from_millis(3999), true).await;
    }

    include!("pause_cycle.rs");
}
