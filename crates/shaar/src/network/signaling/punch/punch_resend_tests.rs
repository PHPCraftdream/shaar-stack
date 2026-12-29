//! Offer retransmission inside one exchange window (leaf L4): a lost first
//! datagram is repeated, and the repetition is bounded by the window. Owns a
//! tiny fake `PunchLink`; time is paused, so every oracle is exact.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{
    EXCHANGE_BUDGET, Kind, NetworkError, OFFER_RESEND, PROBE_WINDOW, PunchLink, PunchMessage,
    SendError, UNHEARD_BUDGET, client_attempt, decode, encode,
};

const BOUND: Duration = EXCHANGE_BUDGET.saturating_add(PROBE_WINDOW);

struct FakeLink {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}

impl PunchLink for FakeLink {
    async fn send(&self, message: &PunchMessage, _budget: Duration) -> Result<(), SendError> {
        self.tx
            .send(encode(message).ok_or(SendError::Closed)?)
            .await
            .map_err(|_| SendError::Closed)
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

/// Refuses the first `refusals` sends (cold path), then delivers like `FakeLink`.
struct FlakyLink {
    inner: FakeLink,
    refusals: usize,
    sent: AtomicUsize,
}

impl PunchLink for FlakyLink {
    async fn send(&self, message: &PunchMessage, budget: Duration) -> Result<(), SendError> {
        if self.sent.fetch_add(1, Ordering::SeqCst) < self.refusals {
            return Err(SendError::Refused);
        }
        self.inner.send(message, budget).await
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.inner.recv_raw().await
    }
}

fn link_pair() -> (FakeLink, FakeLink) {
    let (a_tx, b_rx) = mpsc::channel(16);
    let (b_tx, a_rx) = mpsc::channel(16);
    (
        FakeLink { tx: a_tx, rx: a_rx },
        FakeLink { tx: b_tx, rx: b_rx },
    )
}

/// Connect seam that records the probed address and fails at once.
fn recording(
    calls: Arc<Mutex<Vec<SocketAddr>>>,
) -> impl Fn(SocketAddr) -> std::future::Ready<Result<crate::network::Session, NetworkError>> {
    move |address| {
        calls.lock().expect("calls lock").push(address);
        std::future::ready(Err(NetworkError::InvalidAddress))
    }
}

/// The first Offer copy is lost (cold Yggdrasil path, peer not registered
/// yet); the retransmitted copy is answered and the answered candidate is
/// probed, inside the one exchange window.
#[tokio::test(start_paused = true)]
async fn lost_first_offer_is_retransmitted_and_answered() {
    let (mut client_link, mut peer_link) = link_pair();
    let answered: SocketAddr = "10.0.0.2:1".parse().unwrap();
    let server = tokio::spawn(async move {
        let _lost = peer_link.recv_raw().await.expect("first offer");
        let raw = peer_link.recv_raw().await.expect("retransmitted offer");
        let offer = decode(&raw).expect("valid offer");
        assert_eq!(offer.kind, Kind::Offer);
        let answer = PunchMessage {
            kind: Kind::Answer,
            epoch: offer.epoch,
            candidates: vec![answered],
        };
        peer_link
            .send(&answer, EXCHANGE_BUDGET)
            .await
            .expect("answer sent");
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let started = Instant::now();
    let result = client_attempt(
        &mut client_link,
        recording(Arc::clone(&calls)),
        vec![],
        8,
        started + BOUND,
        "client",
    )
    .await;
    server.await.expect("server task");
    assert!(
        result.is_none(),
        "the recording seam never completes a session"
    );
    assert_eq!(*calls.lock().expect("calls lock"), vec![answered]);
    assert!(
        started.elapsed() >= OFFER_RESEND && started.elapsed() < EXCHANGE_BUDGET,
        "answered on the second copy, inside the window: {:?}",
        started.elapsed()
    );
}

/// The address that an answering peer has behind another router is not dialed beside its public
/// one; the address in the network of this host is.
#[tokio::test(start_paused = true)]
async fn the_answered_address_of_another_private_network_is_not_dialed() {
    // A private network that this host is not in, and an address beside it when it has one.
    let home = crate::network::home_address();
    let inside_ten = home.is_some_and(|home| home.octets()[0] == 10);
    let foreign = if inside_ten {
        "172.31.254.9:1"
    } else {
        "10.254.254.9:1"
    };
    let public: SocketAddr = "198.51.100.9:1".parse().unwrap();
    let mut expected = vec![public];
    if let Some(home) = home.filter(std::net::Ipv4Addr::is_private) {
        let [a, b, c, _] = home.octets();
        expected.push(SocketAddr::from(([a, b, c, 77], 1)));
    }
    let mut offered = expected.clone();
    offered.insert(1, foreign.parse().unwrap());
    let (mut client_link, mut peer_link) = link_pair();
    let server = tokio::spawn(async move {
        let raw = peer_link.recv_raw().await.expect("the offer");
        let answer = PunchMessage {
            kind: Kind::Answer,
            epoch: decode(&raw).expect("valid offer").epoch,
            candidates: offered,
        };
        let sent = peer_link.send(&answer, EXCHANGE_BUDGET).await;
        assert_eq!(sent, Ok(()));
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dial = recording(Arc::clone(&calls));
    let deadline = Instant::now() + BOUND;
    let result = client_attempt(&mut client_link, dial, vec![], 8, deadline, "client").await;
    server.await.expect("server task");
    assert!(result.is_none());
    let mut dialed = calls.lock().expect("calls lock").clone();
    dialed.sort();
    expected.sort();
    assert_eq!(dialed, expected);
}

/// Without any answer the peer sees one copy per resend interval and the
/// attempt ends exactly at the end of the exchange window.
#[tokio::test(start_paused = true)]
async fn retransmission_is_bounded_by_the_exchange_window() {
    let (mut client_link, mut peer_link) = link_pair();
    let started = Instant::now();
    let result = client_attempt(
        &mut client_link,
        recording(Arc::new(Mutex::new(Vec::new()))),
        vec![],
        9,
        started + BOUND,
        "client",
    )
    .await;
    assert!(result.is_none());
    assert_eq!(started.elapsed(), EXCHANGE_BUDGET, "exact virtual time");
    let mut copies = 0u128;
    while let Ok(raw) = peer_link.rx.try_recv() {
        let offer = decode(&raw).expect("every copy is the same valid offer");
        assert_eq!((offer.kind, offer.epoch), (Kind::Offer, 9));
        copies += 1;
    }
    assert_eq!(
        copies,
        EXCHANGE_BUDGET.as_millis() / OFFER_RESEND.as_millis(),
        "one copy per resend interval"
    );
}

/// A refused first copy is not a closed link: the next copy follows after one
/// resend interval, is answered, and the answered candidate is probed.
#[tokio::test(start_paused = true)]
async fn refused_first_offer_is_retried_inside_the_window() {
    let (client_half, mut peer_link) = link_pair();
    let mut client_link = FlakyLink {
        inner: client_half,
        refusals: 1,
        sent: AtomicUsize::new(0),
    };
    let answered: SocketAddr = "10.0.0.3:1".parse().unwrap();
    let server = tokio::spawn(async move {
        let raw = peer_link
            .recv_raw()
            .await
            .expect("the first delivered offer");
        let offer = decode(&raw).expect("valid offer");
        let answer = PunchMessage {
            kind: Kind::Answer,
            epoch: offer.epoch,
            candidates: vec![answered],
        };
        peer_link
            .send(&answer, EXCHANGE_BUDGET)
            .await
            .expect("answer sent");
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let started = Instant::now();
    let result = client_attempt(
        &mut client_link,
        recording(Arc::clone(&calls)),
        vec![],
        10,
        started + BOUND,
        "client",
    )
    .await;
    server.await.expect("server task");
    assert!(result.is_none());
    assert_eq!(*calls.lock().expect("calls lock"), vec![answered]);
    assert_eq!(
        started.elapsed(),
        OFFER_RESEND,
        "the delivered copy is the second one"
    );
}

/// Every copy refused: nothing reaches the peer and the attempt still ends
/// exactly at the end of the exchange window (bounded, not an instant return).
#[tokio::test(start_paused = true)]
async fn all_copies_refused_end_at_the_window_without_delivery() {
    let (client_half, mut peer_link) = link_pair();
    let mut client_link = FlakyLink {
        inner: client_half,
        refusals: usize::MAX,
        sent: AtomicUsize::new(0),
    };
    let started = Instant::now();
    let result = client_attempt(
        &mut client_link,
        recording(Arc::new(Mutex::new(Vec::new()))),
        vec![],
        11,
        started + BOUND,
        "client",
    )
    .await;
    assert!(result.is_none());
    assert_eq!(started.elapsed(), EXCHANGE_BUDGET, "exact virtual time");
    assert!(peer_link.rx.try_recv().is_err(), "no copy was delivered");
}

/// A path that has delivered nothing yet: its exchange may take the whole attempt.
struct ColdLink(FakeLink);

impl PunchLink for ColdLink {
    async fn send(&self, message: &PunchMessage, budget: Duration) -> Result<(), SendError> {
        self.0.send(message, budget).await
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.0.recv_raw().await
    }

    fn exchange_budget(&self) -> Duration {
        UNHEARD_BUDGET
    }
}

/// The path carries the first copy only after the ordinary window has passed.
#[tokio::test(start_paused = true)]
async fn a_link_that_asks_for_longer_takes_a_late_answer() {
    let (client_link, mut peer_link) = link_pair();
    let mut client_link = ColdLink(client_link);
    let answered: SocketAddr = "10.0.0.2:1".parse().unwrap();
    let started = Instant::now();
    let server = tokio::spawn(async move {
        let offer = loop {
            let raw = peer_link.recv_raw().await.expect("an offer copy");
            if started.elapsed() >= Duration::from_millis(2600) {
                break decode(&raw).expect("valid offer");
            }
        };
        let answer = PunchMessage {
            kind: Kind::Answer,
            epoch: offer.epoch,
            candidates: vec![answered],
        };
        peer_link
            .send(&answer, EXCHANGE_BUDGET)
            .await
            .expect("answer sent");
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let result = client_attempt(
        &mut client_link,
        recording(Arc::clone(&calls)),
        vec![],
        8,
        started + Duration::from_secs(5),
        "client",
    )
    .await;
    // Without the long window no copy is answered: the wait is bounded, so that it fails.
    tokio::time::timeout(BOUND, server)
        .await
        .expect("a late copy was sent")
        .expect("server task");
    assert!(
        result.is_none(),
        "the recording seam never completes a session"
    );
    assert_eq!(*calls.lock().expect("calls lock"), vec![answered]);
    assert!(
        started.elapsed() > EXCHANGE_BUDGET,
        "{:?}",
        started.elapsed()
    );
}
