//! Contract of the Client's side of the birthday trial (leaf BDAY-1b, slice 4a-3): when it offers,
//! what it starts, and that a silent or unfit peer costs the dial its window once in ten minutes.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

mod easy;

use super::spray::{Ground, Opening, SprayDial, offer_line};
use crate::identity::Identity;
use crate::network::signaling::punch::{EndReason, PunchLink, PunchMessage, SendError};
use crate::network::signaling::spray::{
    self, Agreement, DEFAULT_SOCKETS, Found, HardGate, HardRight, Kind, MIN_EXCHANGE, MIN_INTERVAL,
    Role, SprayMessage,
};
use crate::network::{Handover, HitDirection, HitSink, Limits, Session};

const PEER: [u8; 32] = [7; 32];
const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
/// The external endpoint of the easy peer's spray socket.
const EASY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 40_000);
/// The public address of a model hard peer.
const HARD: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 0);
/// The window of the exchange, as the cases measure it.
const WINDOW: Duration = Duration::from_secs(3);

/// How the model peer reacts to an Offer.
#[derive(Clone, Copy, PartialEq)]
enum Peer {
    /// Answers as an easy side.
    Easy,
    /// Answers as a hard side (a pair that needs no trial).
    Hard,
    /// Says nothing.
    Silent,
}

/// A punch link to a model peer: an Offer sent through it is answered as `peer` says.
struct Link {
    peer: Peer,
    sent: Mutex<Vec<SprayMessage>>,
    inbox: Mutex<VecDeque<Vec<u8>>>,
    wake: Notify,
    closed: bool,
}

impl Link {
    fn new(peer: Peer) -> Self {
        Self {
            peer,
            sent: Mutex::new(Vec::new()),
            inbox: Mutex::new(VecDeque::new()),
            wake: Notify::new(),
            closed: false,
        }
    }

    fn offers(&self) -> Vec<SprayMessage> {
        self.sent.lock().unwrap().clone()
    }
}

impl PunchLink for Link {
    async fn send(&self, _: &PunchMessage, _: Duration) -> Result<(), SendError> {
        Err(SendError::Closed)
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(bytes) = self.inbox.lock().unwrap().pop_front() {
                return Some(bytes);
            }
            if self.closed {
                return None;
            }
            self.wake.notified().await;
        }
    }

    async fn send_raw(&self, bytes: &[u8], _: Duration) -> Result<(), SendError> {
        let Some(offer) = spray::decode(bytes) else {
            return Ok(());
        };
        self.sent.lock().unwrap().push(offer.clone());
        let (role, address) = match self.peer {
            Peer::Easy => (Role::Easy, EASY),
            Peer::Hard => (Role::Hard, HARD),
            Peer::Silent => return Ok(()),
        };
        let answer = spray::encode(&SprayMessage {
            kind: Kind::Answer,
            epoch: offer.epoch,
            token: offer.token,
            role,
            address,
            planned: 100,
        })
        .expect("an Answer the codec accepts");
        self.inbox.lock().unwrap().push_back(answer);
        self.wake.notify_one();
        Ok(())
    }
}

struct Fake {
    role: Option<Role>,
    ip: Option<Ipv4Addr>,
    /// The endpoint a fresh spray socket would learn, if any.
    endpoint: Option<SocketAddrV4>,
    /// The role that the discovery's two nodes show, if they show one.
    hint: Option<Role>,
    /// How long opening a spray socket takes.
    slow: Duration,
    /// How many spray sockets were opened.
    opened: Arc<AtomicUsize>,
    started: mpsc::UnboundedSender<Agreement>,
}

impl Ground for Fake {
    type Port = ();

    fn role(&self) -> Option<Role> {
        self.role
    }

    fn open(&mut self) -> Opening<()> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        // Held while the open runs, so the cases see it dropped.
        let running = Arc::clone(&self.opened);
        let (slow, endpoint, role) = (self.slow, self.endpoint, self.hint);
        Box::pin(async move {
            let _running = running;
            tokio::time::sleep(slow).await;
            endpoint.map(|endpoint| ((), Found { endpoint, role }))
        })
    }

    fn run_easy(
        &self,
        agreement: Agreement,
        _: (),
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        self.run(agreement)
    }

    fn public_ip(&self) -> Option<Ipv4Addr> {
        self.ip
    }

    fn offer_right(&self, peer: [u8; 32]) -> Option<HardRight> {
        HardGate::default().offer([0; 32], peer)
    }

    fn run(&self, agreement: Agreement) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let started = self.started.clone();
        Box::pin(async move {
            let _ = started.send(agreement);
        })
    }
}

fn dial(
    role: Option<Role>,
    ip: Option<Ipv4Addr>,
) -> (SprayDial<Fake>, mpsc::UnboundedReceiver<Agreement>) {
    let (started, receiver) = mpsc::unbounded_channel();
    let ground = Fake {
        role,
        ip,
        endpoint: None,
        hint: None,
        slow: Duration::ZERO,
        opened: Arc::new(AtomicUsize::new(0)),
        started,
    };
    (SprayDial::new(ground), receiver)
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_hard_client_offers_with_its_public_address_and_starts_its_side_on_an_answer() {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Easy);
    assert!(
        dial.attempt(&mut link, PEER, 7, later(), EndReason::Probe)
            .await
    );
    let offers = link.offers();
    assert_eq!(offers.len(), 1, "the Answer came before the first resend");
    let offer = &offers[0];
    assert_eq!(
        (offer.kind, offer.epoch, offer.role),
        (Kind::Offer, 7, Role::Hard)
    );
    assert_eq!(offer.address, SocketAddrV4::new(PUBLIC_IP, 0));
    assert_eq!(usize::from(offer.planned), usize::from(DEFAULT_SOCKETS));
    settle().await;
    let agreement = started.try_recv().expect("one trial started");
    assert_eq!((agreement.role, agreement.peer), (Role::Hard, EASY));
    assert_eq!((agreement.epoch, agreement.token), (7, offer.token));
    assert!(started.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn nothing_is_offered_unless_the_role_is_hard_and_a_public_address_is_known() {
    for (role, ip) in [
        (None, Some(PUBLIC_IP)),
        (Some(Role::Easy), Some(PUBLIC_IP)),
        (Some(Role::Hard), None),
    ] {
        let (mut dial, mut started) = dial(role, ip);
        let mut link = Link::new(Peer::Easy);
        assert!(
            !dial
                .attempt(&mut link, PEER, 1, later(), EndReason::Probe)
                .await
        );
        assert!(link.offers().is_empty());
        settle().await;
        assert!(started.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_peer_costs_the_window_and_the_next_dial_inside_the_retry_gap_offers_nothing() {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Silent);
    let began = Instant::now();
    assert!(
        !dial
            .attempt(&mut link, PEER, 1, later(), EndReason::Probe)
            .await
    );
    assert_eq!(Instant::now() - began, WINDOW);
    let first = link.offers().len();
    assert!(first >= 2, "the Offer is repeated inside the window");
    // The next dial, another epoch, inside the retry gap: no Offer and no wait.
    let again = Instant::now();
    assert!(
        !dial
            .attempt(&mut link, PEER, 2, later(), EndReason::Probe)
            .await
    );
    assert_eq!(Instant::now(), again);
    assert_eq!(link.offers().len(), first);
    // Long after, the Offer goes out again.
    tokio::time::advance(MIN_INTERVAL).await;
    assert!(
        !dial
            .attempt(&mut link, PEER, 3, later(), EndReason::Probe)
            .await
    );
    assert!(link.offers().len() > first);
    settle().await;
    assert!(started.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn the_deadline_of_the_dial_cuts_the_window_short() {
    let (mut dial, _started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Silent);
    let began = Instant::now();
    // Above the floor, so the Offer goes out, and well under the exchange window of 3 s.
    let left = MIN_EXCHANGE + Duration::from_millis(200);
    let deadline = began + left;
    assert!(
        !dial
            .attempt(&mut link, PEER, 1, deadline, EndReason::Probe)
            .await
    );
    assert!(!link.offers().is_empty(), "the Offer went out");
    assert!(Instant::now() - began <= left);
}

#[tokio::test(start_paused = true)]
async fn an_answer_of_a_hard_peer_starts_no_trial() {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Hard);
    assert!(
        !dial
            .attempt(&mut link, PEER, 1, later(), EndReason::Probe)
            .await
    );
    settle().await;
    assert!(started.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn a_closed_link_ends_the_attempt_at_once() {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Silent);
    link.closed = true;
    let began = Instant::now();
    assert!(
        !dial
            .attempt(&mut link, PEER, 1, later(), EndReason::Probe)
            .await
    );
    assert!(Instant::now() - began < Duration::from_millis(500));
    settle().await;
    assert!(started.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn after_a_round_without_an_answer_nothing_is_offered_nothing_is_waited_for_and_nothing_is_booked()
 {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Easy);
    let began = Instant::now();
    for (epoch, reason) in [
        (1, EndReason::NoAnswer),
        (2, EndReason::Deadline),
        (3, EndReason::Closed),
    ] {
        assert!(!dial.attempt(&mut link, PEER, epoch, later(), reason).await);
    }
    assert!(link.offers().is_empty());
    assert_eq!(Instant::now(), began, "no window was spent");
    settle().await;
    assert!(started.try_recv().is_err());
    // The cooldown was not booked: the next round that got an Answer back offers at once.
    assert!(
        dial.attempt(&mut link, PEER, 4, later(), EndReason::Probe)
            .await
    );
    assert_eq!(link.offers().len(), 1);
    settle().await;
    assert_eq!(started.try_recv().map(|agreement| agreement.epoch), Ok(4));
}

#[tokio::test(start_paused = true)]
async fn with_less_than_the_least_exchange_left_nothing_is_offered_waited_for_or_booked() {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Easy);
    let began = Instant::now();
    // A millisecond short of the floor: the Server would start its trial on an Offer that this
    // dial cannot wait the Answer for.
    let short = began + MIN_EXCHANGE - Duration::from_millis(1);
    assert!(
        !dial
            .attempt(&mut link, PEER, 1, short, EndReason::Probe)
            .await
    );
    assert!(link.offers().is_empty());
    assert_eq!(Instant::now(), began, "no window was spent");
    settle().await;
    assert!(started.try_recv().is_err());
    // The cooldown was not booked: the next round with time left offers at once.
    assert!(
        dial.attempt(&mut link, PEER, 2, later(), EndReason::Probe)
            .await
    );
    assert_eq!(link.offers().len(), 1);
    settle().await;
    assert_eq!(started.try_recv().map(|agreement| agreement.epoch), Ok(2));
}

#[tokio::test(start_paused = true)]
async fn exactly_the_least_exchange_left_is_enough_for_an_offer() {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Easy);
    let deadline = Instant::now() + MIN_EXCHANGE;
    assert!(
        dial.attempt(&mut link, PEER, 1, deadline, EndReason::Probe)
            .await
    );
    assert_eq!(link.offers().len(), 1);
    settle().await;
    assert!(started.try_recv().is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_deadline_that_has_passed_is_no_time_at_all() {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Easy);
    let passed = Instant::now();
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(
        !dial
            .attempt(&mut link, PEER, 1, passed, EndReason::Probe)
            .await
    );
    assert!(link.offers().is_empty());
    settle().await;
    assert!(started.try_recv().is_err());
}

/// The gap after an Offer that nobody answered, as the cases measure it (a second more than the
/// constant of the dial, which they cannot name).
const GAP: Duration = Duration::from_secs(16);

#[tokio::test(start_paused = true)]
async fn after_a_no_answer_the_next_offer_waits_the_gap_and_then_starts_the_trial_if_it_is_answered()
 {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Silent);
    assert!(
        !dial
            .attempt(&mut link, PEER, 1, later(), EndReason::Probe)
            .await
    );
    let first = link.offers().len();
    // Inside the gap: nothing is sent and no time is spent, though the cooldown was forgotten.
    let at = Instant::now();
    assert!(
        !dial
            .attempt(&mut link, PEER, 2, later(), EndReason::Probe)
            .await
    );
    assert_eq!((Instant::now(), link.offers().len()), (at, first));
    // After the gap, with a peer that now answers (its role became known), the Offer goes out
    // again with its own epoch and starts the trial.
    tokio::time::advance(GAP).await;
    link.peer = Peer::Easy;
    assert!(
        dial.attempt(&mut link, PEER, 3, later(), EndReason::Probe)
            .await
    );
    assert!(link.offers().len() > first);
    settle().await;
    assert_eq!(started.try_recv().map(|agreement| agreement.epoch), Ok(3));
}

#[tokio::test(start_paused = true)]
async fn the_fourth_silent_offer_in_a_row_keeps_the_pause_of_ten_minutes() {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Silent);
    for epoch in 1..=4 {
        assert!(
            !dial
                .attempt(&mut link, PEER, epoch, later(), EndReason::Probe)
                .await
        );
        tokio::time::advance(GAP).await;
    }
    let held = link.offers().len();
    // The peer would answer now, but the fourth silence booked the pause: nothing goes out.
    link.peer = Peer::Easy;
    assert!(
        !dial
            .attempt(&mut link, PEER, 5, later(), EndReason::Probe)
            .await
    );
    assert_eq!(link.offers().len(), held);
    settle().await;
    assert!(started.try_recv().is_err());
    // After the pause it offers again.
    tokio::time::advance(MIN_INTERVAL).await;
    assert!(
        dial.attempt(&mut link, PEER, 6, later(), EndReason::Probe)
            .await
    );
    assert!(link.offers().len() > held);
}

#[tokio::test(start_paused = true)]
async fn an_answer_resets_the_count_of_silent_offers() {
    let (mut dial, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let mut link = Link::new(Peer::Silent);
    // Three silent Offers, then an answered one.
    for epoch in 1..=3 {
        assert!(
            !dial
                .attempt(&mut link, PEER, epoch, later(), EndReason::Probe)
                .await
        );
        tokio::time::advance(GAP).await;
    }
    link.peer = Peer::Easy;
    assert!(
        dial.attempt(&mut link, PEER, 4, later(), EndReason::Probe)
            .await
    );
    settle().await;
    assert!(started.try_recv().is_ok());
    // Ten minutes on, one silent Offer: had the count carried over it would be the fourth and
    // book the pause, so that the Offer after the gap would not go out.
    tokio::time::advance(MIN_INTERVAL).await;
    link.peer = Peer::Silent;
    assert!(
        !dial
            .attempt(&mut link, PEER, 5, later(), EndReason::Probe)
            .await
    );
    let offers = link.offers().len();
    tokio::time::advance(GAP).await;
    assert!(
        !dial
            .attempt(&mut link, PEER, 6, later(), EndReason::Probe)
            .await
    );
    assert!(link.offers().len() > offers, "the count was reset");
}

#[test]
fn the_offer_line_names_the_outcome_and_the_times_and_a_skip_is_noted_once_per_reason() {
    let left = Duration::from_millis(1234);
    assert_eq!(
        offer_line(
            "answered",
            left,
            Duration::from_millis(87),
            Some(Role::Hard)
        ),
        "shaar: spray offer outcome=answered left_ms=1234 waited_ms=87 role=hard"
    );
    assert_eq!(
        offer_line(
            "no-answer",
            Duration::ZERO,
            Duration::from_millis(3000),
            Some(Role::Easy)
        ),
        "shaar: spray offer outcome=no-answer left_ms=0 waited_ms=3000 role=easy"
    );
    assert_eq!(
        offer_line("skipped:role", left, Duration::ZERO, None),
        "shaar: spray offer outcome=skipped:role left_ms=1234 waited_ms=0 role=unknown"
    );
    let (mut dial, _started) = dial(None, None);
    assert_eq!(
        dial.note_skip("role", left).as_deref(),
        Some("shaar: spray offer outcome=skipped:role left_ms=1234 waited_ms=0 role=unknown")
    );
    // The same reason again says nothing; another reason is a new fact.
    assert_eq!(dial.note_skip("role", left), None);
    assert!(
        dial.note_skip("address", left)
            .is_some_and(|line| line.contains("outcome=skipped:address"))
    );
    assert!(dial.note_skip("role", left).is_some());
}

/// Two sessions over loopback sockets, made the way a hit makes them: the Client's and the
/// Server's, in real time (the cases above run on a paused clock and need none of this).
async fn hit_pair() -> (Session, Session) {
    let identity = |seed: u8| Identity::from_seed([seed; 32]);
    let key = |seed: u8| identity(seed).transport_key().public();
    let handover = |seed: u8, allowed: u8| {
        Handover::new(
            &identity(seed),
            &[key(allowed)],
            Limits::new(2).unwrap(),
            crate::network::AdmissionSlots::of(2),
        )
    };
    let (client_socket, client_address) = loopback().await;
    let (server_socket, server_address) = loopback().await;
    let (sink, mut sessions) = HitSink::channel(handover(0xE2, 0xE1));
    let client = handover(0xE1, 0xE2);
    let (dialed, delivered) = tokio::join!(
        client.open(
            client_socket,
            server_address,
            HitDirection::Dial(key(0xE2)),
            Duration::from_secs(15)
        ),
        sink.deliver(server_socket, client_address, HitDirection::Accept),
    );
    assert!(delivered);
    (dialed.unwrap(), sessions.try_recv().unwrap())
}

async fn loopback() -> (tokio::net::UdpSocket, SocketAddrV4) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let std::net::SocketAddr::V4(address) = socket.local_addr().unwrap() else {
        unreachable!("bound to an IPv4 address");
    };
    (socket, address)
}

#[tokio::test]
async fn the_dial_takes_the_open_session_of_a_hit_once_and_drops_one_that_closed_while_it_waited() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (clients, servers) = hit_pair().await;
        let (mailbox, receiver) = mpsc::channel(1);
        let (dial, _started) = dial(None, None);
        let mut dial = dial.with_mailbox(receiver);
        // An empty mailbox is a normal answer.
        assert!(dial.take_session().is_none());
        // An open session is taken once.
        mailbox.send(clients).await.unwrap();
        let taken = dial.take_session().expect("the open session of the hit");
        assert!(dial.take_session().is_none());
        // The peer closes while the session waits again: it is dropped, not returned.
        drop(servers);
        tokio::time::timeout(Duration::from_secs(10), async {
            while taken.is_open() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the close of the peer is seen");
        mailbox.send(taken).await.unwrap();
        assert!(dial.take_session().is_none());
    })
    .await
    .expect("mailbox deadline");
}

/// A session of a hit that waits in the mailbox makes the dial ready, and the next dial takes that
/// very session. Turns red if `ready` resolves with an empty mailbox, or if the session is lost
/// between `ready` and `take_session`.
#[tokio::test]
async fn a_hit_session_in_the_mailbox_makes_the_dial_ready_and_is_kept_for_the_next_dial() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (clients, _servers) = hit_pair().await;
        let (mailbox, receiver) = mpsc::channel(1);
        let (dial, _started) = dial(None, None);
        let mut dial = dial.with_mailbox(receiver);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), dial.ready())
                .await
                .is_err(),
            "an empty mailbox is not ready"
        );
        mailbox.send(clients).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), dial.ready())
            .await
            .expect("the dial becomes ready");
        let taken = dial
            .take_session()
            .expect("the session that made the dial ready");
        assert!(taken.is_open());
        assert!(dial.take_session().is_none());
    })
    .await
    .expect("ready deadline");
}

/// A session that closed while it waited does not make the dial ready; the next open one does.
/// Turns red if a closed session is announced as a link in hand.
#[tokio::test]
async fn a_session_that_closed_in_the_mailbox_does_not_make_the_dial_ready() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (closed, closed_peer) = hit_pair().await;
        drop(closed_peer);
        tokio::time::timeout(Duration::from_secs(10), async {
            while closed.is_open() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the close of the peer is seen");
        let (open, _open_peer) = hit_pair().await;
        let (mailbox, receiver) = mpsc::channel(2);
        let (dial, _started) = dial(None, None);
        let mut dial = dial.with_mailbox(receiver);
        mailbox.send(closed).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), dial.ready())
                .await
                .is_err(),
            "a closed session is not a link in hand"
        );
        mailbox.send(open).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), dial.ready())
            .await
            .expect("the open session makes the dial ready");
        assert!(dial.take_session().is_some_and(|session| session.is_open()));
    })
    .await
    .expect("ready deadline");
}
