//! Contract of the birthday trial of an attached lane (leaf PDN-4): the lane's side of the
//! round and the responder's side over one composition's book, with scripted Grounds.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh_base::PublicKey;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, advance, timeout};

use super::super::spray::{Ground as Answering, Spray};
use super::DeskHandle;
use super::book::{PAIRS, TrialBook};
use crate::identity::{Identity, PeerKey};
use crate::network::signaling::punch::{EndReason, PunchLink, PunchMessage, SendError};
use crate::network::signaling::spray::{
    self, Agreement, Found, HardGate, HardRight, Kind, MIN_INTERVAL, Role, SprayMessage,
};
use crate::network::{
    AdmissionGate, AdmissionSlots, Allowlist, Handover, HitDirection, HitSink, KeyAccess, Limits,
};
use crate::startup::role::client::route_link::{LaneOffers, LaneTrials};
use crate::startup::role::client::spray::{Ground, Opening, SprayDial};

mod gate;
mod glare;
// Responder order contract of the Answer release (issue 958), kept beside the
// other live responder tests to respect the directory size limit.
mod order;

/// The own key of a scripted device: each has a gate of its own.
const OWN: [u8; 32] = [0; 32];
/// The external endpoint of a model spray socket.
const ENDPOINT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 40_000);
/// The public address of a model hard side.
const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
const WAIT: Duration = Duration::from_secs(60);

type Run = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
/// What one side's trial does.
type Script = Arc<dyn Fn() -> Run + Send + Sync>;

/// One side of a pair as a case scripts it.
#[derive(Clone)]
struct Scripted {
    role: Role,
    started: Arc<AtomicUsize>,
    script: Script,
    /// The responder's book and own key; `None` for the lane's side.
    pairs: Option<(TrialBook, [u8; 32])>,
    /// Shared by the two halves of one device, where a case gives them one.
    hard: HardGate,
}

impl Scripted {
    fn new(role: Role, script: Script) -> Self {
        Self {
            role,
            started: Arc::new(AtomicUsize::new(0)),
            script,
            pairs: None,
            hard: HardGate::default(),
        }
    }

    fn start(&self) -> Run {
        self.started.fetch_add(1, Ordering::SeqCst);
        (self.script)()
    }

    fn starts(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }
}

impl Ground for Scripted {
    type Port = ();

    fn role(&self) -> Option<Role> {
        Some(self.role)
    }

    fn public_ip(&self) -> Option<Ipv4Addr> {
        Some(PUBLIC_IP)
    }

    fn offer_right(&self, peer: [u8; 32]) -> Option<HardRight> {
        self.hard.offer(OWN, peer)
    }

    fn run(&self, _: Agreement) -> Run {
        self.start()
    }

    fn open(&mut self) -> Opening<()> {
        let found = Found {
            endpoint: ENDPOINT,
            role: None,
        };
        Box::pin(async move { Some(((), found)) })
    }

    fn run_easy(&self, _: Agreement, _: ()) -> Run {
        self.start()
    }
}

impl Answering for Scripted {
    type Port = ();

    fn role(&self) -> Option<Role> {
        Some(self.role)
    }

    async fn open(&mut self) -> Option<((), SocketAddrV4)> {
        Some(((), ENDPOINT))
    }

    fn run(&self, _: Agreement, _: ()) -> Run {
        self.start()
    }

    fn public_ip(&self) -> Option<Ipv4Addr> {
        Some(PUBLIC_IP)
    }

    fn contest(&self, peer: [u8; 32], book: bool) -> Option<&'static str> {
        let (pairs, own) = self.pairs.as_ref()?;
        pairs.may_answer(*own, peer, book, Instant::now())
    }

    fn answer_right(&self, peer: [u8; 32]) -> Option<HardRight> {
        self.hard.answer(OWN, peer)
    }

    fn run_hard(&self, _: Agreement, _: [u8; 32]) -> Run {
        self.start()
    }
}

/// The control link of one side: what it sends goes to `out`, what it reads comes from `inbound`.
struct Link {
    out: mpsc::UnboundedSender<Vec<u8>>,
    inbound: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl PunchLink for Link {
    async fn send(&self, _: &PunchMessage, _: Duration) -> Result<(), SendError> {
        Err(SendError::Closed)
    }

    async fn send_raw(&self, bytes: &[u8], _: Duration) -> Result<(), SendError> {
        self.out.send(bytes.to_vec()).map_err(|_| SendError::Closed)
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.inbound.recv().await
    }
}

/// A lane's link to a peer that answers every Offer as the other role, or says nothing.
struct Model {
    answers: bool,
    offers: AtomicUsize,
    queue: Mutex<Vec<Vec<u8>>>,
    wake: Notify,
}

impl Model {
    fn new(answers: bool) -> Self {
        Self {
            answers,
            offers: AtomicUsize::new(0),
            queue: Mutex::new(Vec::new()),
            wake: Notify::new(),
        }
    }

    fn offers(&self) -> usize {
        self.offers.load(Ordering::SeqCst)
    }
}

impl PunchLink for Model {
    async fn send(&self, _: &PunchMessage, _: Duration) -> Result<(), SendError> {
        Err(SendError::Closed)
    }

    async fn send_raw(&self, bytes: &[u8], _: Duration) -> Result<(), SendError> {
        let offer = spray::decode(bytes).expect("a lane sends trial messages only");
        self.offers.fetch_add(1, Ordering::SeqCst);
        if self.answers {
            let answer = spray::encode(&SprayMessage {
                kind: Kind::Answer,
                role: Role::Easy,
                address: ENDPOINT,
                planned: 100,
                ..offer
            })
            .expect("an Answer the codec accepts");
            self.queue.lock().unwrap().push(answer);
            self.wake.notify_one();
        }
        Ok(())
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(bytes) = self.queue.lock().unwrap().pop() {
                return Some(bytes);
            }
            self.wake.notified().await;
        }
    }
}

/// An Offer of a hard plain Client.
fn client_offer(epoch: u32) -> Vec<u8> {
    spray::encode(&SprayMessage {
        kind: Kind::Offer,
        epoch,
        token: [5; 16],
        role: Role::Hard,
        address: SocketAddrV4::new(PUBLIC_IP, 0),
        planned: 3000,
    })
    .expect("an Offer the codec accepts")
}

fn identity(tag: u8) -> Identity {
    Identity::from_seed([tag; 32])
}

fn public(identity: &Identity) -> PublicKey {
    identity.transport_key().public()
}

fn members(keys: &[[u8; 32]]) -> Allowlist {
    let keys: Vec<PeerKey> = keys
        .iter()
        .map(|key| PeerKey::from_iroh(PublicKey::from_bytes(key).expect("a key")))
        .collect();
    Allowlist::new(&keys).expect("the allowlist builds")
}

/// Sets its flag as the trial future that holds it is dropped.
struct Ended(Arc<AtomicBool>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A trial that runs until it is dropped, and the flag of the drop.
fn endless() -> (Script, Arc<AtomicBool>) {
    let ended = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&ended);
    let script: Script = Arc::new(move || {
        let held = Ended(Arc::clone(&flag));
        Box::pin(async move {
            let _held = held;
            std::future::pending::<()>().await;
        })
    });
    (script, ended)
}

fn instant_trial() -> Script {
    Arc::new(|| Box::pin(async {}))
}

async fn until(mut done: impl FnMut() -> bool) {
    // Counted, not timed: a yielding loop keeps a paused clock from advancing.
    for _ in 0..100_000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the condition never held");
}

/// The dialer of one lane of a composition with `book`; each call is a rebuilt lane.
fn lane(
    book: &TrialBook,
    members: &Allowlist,
    gate: &AdmissionGate,
    trials: LaneTrials,
    script: Script,
) -> SprayDial<Scripted> {
    let offers = LaneOffers::new(book.clone(), members.clone(), gate.clone(), trials);
    SprayDial::for_lane(Scripted::new(Role::Hard, script), offers)
}

async fn attempt<L: PunchLink + Send>(
    dial: &mut SprayDial<Scripted>,
    link: &mut L,
    peer: [u8; 32],
    epoch: u32,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    dial.attempt(link, peer, epoch, deadline, EndReason::Probe)
        .await
}

async fn loopback() -> (Arc<Mutex<Option<UdpSocket>>>, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a socket");
    let std::net::SocketAddr::V4(address) = socket.local_addr().expect("its address") else {
        unreachable!("an IPv4 socket");
    };
    (Arc::new(Mutex::new(Some(socket))), address)
}

/// A trial that hands the hit over, as the real sides do once the hit is found.
fn delivering(
    sink: HitSink,
    socket: Arc<Mutex<Option<UdpSocket>>>,
    peer: SocketAddrV4,
    dial: Option<PublicKey>,
) -> Script {
    Arc::new(move || {
        let socket = socket.lock().unwrap().take().expect("one trial only");
        let sink = sink.clone();
        let direction = dial.map_or(HitDirection::Accept, HitDirection::Dial);
        Box::pin(async move {
            assert!(sink.deliver(socket, peer, direction).await, "handed over");
        })
    })
}

fn handover(own: &Identity, peer: PublicKey) -> Handover {
    let limits = Limits::new(2).expect("limits");
    Handover::new(own, &[peer], limits, AdmissionSlots::of(2))
}

#[tokio::test(start_paused = true)]
async fn a_second_contact_waits_for_the_single_slot() {
    let (first, second) = (
        *public(&identity(1)).as_bytes(),
        *public(&identity(2)).as_bytes(),
    );
    let book = TrialBook::default();
    let (allowed, gate) = (members(&[first, second]), AdmissionGate::new());
    let release = Arc::new(Notify::new());
    let held = Arc::clone(&release);
    let waits: Script = Arc::new(move || {
        let release = Arc::clone(&held);
        Box::pin(async move { release.notified().await })
    });
    let mut one = lane(&book, &allowed, &gate, LaneTrials::new(), waits);
    let mut two = lane(&book, &allowed, &gate, LaneTrials::new(), instant_trial());
    let (mut to_one, mut to_two) = (Model::new(true), Model::new(true));
    assert!(attempt(&mut one, &mut to_one, first, 1).await);
    assert!(!attempt(&mut two, &mut to_two, second, 1).await);
    assert_eq!(to_two.offers(), 0, "no Offer while the slot is taken");
    release.notify_one();
    until(|| book.is_free()).await;
    assert!(attempt(&mut two, &mut to_two, second, 2).await);
}

#[tokio::test(start_paused = true)]
async fn one_trial_in_ten_minutes_per_contact_outlasts_the_lane() {
    let (first, second) = (
        *public(&identity(1)).as_bytes(),
        *public(&identity(2)).as_bytes(),
    );
    let book = TrialBook::default();
    let (allowed, gate) = (members(&[first, second]), AdmissionGate::new());
    let rebuilt = || lane(&book, &allowed, &gate, LaneTrials::new(), instant_trial());
    let mut link = Model::new(true);
    assert!(attempt(&mut rebuilt(), &mut link, first, 1).await);
    until(|| book.is_free()).await;
    assert!(!attempt(&mut rebuilt(), &mut link, first, 2).await);
    assert_eq!(link.offers(), 1, "a forgotten contact offers no sooner");
    let mut other = Model::new(true);
    assert!(attempt(&mut rebuilt(), &mut other, second, 3).await);
    until(|| book.is_free()).await;
    advance(MIN_INTERVAL - Duration::from_secs(1)).await;
    assert!(!attempt(&mut rebuilt(), &mut link, first, 4).await);
    advance(Duration::from_secs(1)).await;
    assert!(attempt(&mut rebuilt(), &mut link, first, 5).await);
}

#[tokio::test(start_paused = true)]
async fn a_silent_contact_gets_four_offers_then_waits_ten_minutes_across_lanes() {
    let peer = *public(&identity(1)).as_bytes();
    let book = TrialBook::default();
    let (allowed, gate) = (members(&[peer]), AdmissionGate::new());
    let rebuilt = || lane(&book, &allowed, &gate, LaneTrials::new(), instant_trial());
    let mut silent = Model::new(false);
    for epoch in 0..4 {
        let mut link = Model::new(false);
        assert!(!attempt(&mut rebuilt(), &mut link, peer, epoch).await);
        assert!(link.offers() > 0, "Offer {epoch} goes out");
        advance(Duration::from_secs(15)).await;
    }
    assert!(!attempt(&mut rebuilt(), &mut silent, peer, 4).await);
    assert_eq!(silent.offers(), 0, "the fifth is held");
    advance(MIN_INTERVAL).await;
    assert!(!attempt(&mut rebuilt(), &mut silent, peer, 5).await);
    assert!(silent.offers() > 0);
}

#[tokio::test(start_paused = true)]
async fn a_full_book_refuses_new_offers_until_an_entry_ends() {
    let book = TrialBook::default();
    for at in 0..PAIRS {
        let mut peer = [0; 32];
        peer[..8].copy_from_slice(&at.to_le_bytes());
        assert_eq!(book.may_answer([9; 32], peer, true, Instant::now()), None);
    }
    let refused = book.offer([0xff; 32], Instant::now()).err();
    assert_eq!(refused, Some("full"));
    advance(MIN_INTERVAL).await;
    assert!(book.offer([0xff; 32], Instant::now()).is_ok());
}

#[tokio::test(start_paused = true)]
async fn forget_during_a_trial_leaves_no_task() {
    let key = PeerKey::of(&identity(1));
    let peer = *key.as_bytes();
    let (allowed, gate) = (members(&[peer]), AdmissionGate::new());
    // What a stopping role does, then what a dropped one leaves to its claim.
    for joined in [true, false] {
        let book = TrialBook::default();
        let claim = DeskHandle::default().claim(key);
        let trials = claim.trials();
        let (script, ended) = endless();
        let mut dial = lane(&book, &allowed, &gate, trials.clone(), script);
        assert!(attempt(&mut dial, &mut Model::new(true), peer, 1).await);
        tokio::task::yield_now().await;
        assert_eq!(trials.running(), 1);
        if joined {
            trials.close().await;
            assert!(ended.load(Ordering::SeqCst), "joined with its trial");
        }
        drop(claim);
        until(|| ended.load(Ordering::SeqCst) && book.is_free()).await;
        assert_eq!(trials.running(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_pause_or_a_lost_admission_ends_the_trial_and_allows_none() {
    let key = PeerKey::of(&identity(1));
    let peer = *key.as_bytes();
    let (allowed, gate) = (members(&[peer]), AdmissionGate::new());
    let pause: fn(&Allowlist, &AdmissionGate, PeerKey) = |_, gate, _| gate.close();
    let remove: fn(&Allowlist, &AdmissionGate, PeerKey) =
        |keys, _, key| keys.remove(key, false).expect("removed");
    let refuse: fn(&Allowlist, &AdmissionGate, PeerKey) = |keys, _, key| {
        keys.set_access(key, KeyAccess::Refused).expect("refused");
    };
    for (end, restored) in [(pause, true), (refuse, true), (remove, false)] {
        let book = TrialBook::default();
        let (script, ended) = endless();
        let mut dial = lane(&book, &allowed, &gate, LaneTrials::new(), script);
        assert!(attempt(&mut dial, &mut Model::new(true), peer, 1).await);
        tokio::task::yield_now().await;
        assert!(!ended.load(Ordering::SeqCst), "the trial runs");
        end(&allowed, &gate, key);
        until(|| ended.load(Ordering::SeqCst) && book.is_free()).await;
        advance(MIN_INTERVAL).await;
        let mut link = Model::new(true);
        assert!(!attempt(&mut dial, &mut link, peer, 2).await);
        assert_eq!(link.offers(), 0);
        if restored {
            gate.open();
            allowed
                .set_access(key, KeyAccess::Active)
                .expect("admitted again");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_plain_clients_trial_is_still_answered() {
    let own = [1; 32];
    let (client, contact) = (
        *public(&identity(1)).as_bytes(),
        *public(&identity(2)).as_bytes(),
    );
    let book = TrialBook::default();
    // A lane of this composition has an Offer to another contact outstanding.
    let outstanding = book.offer(contact, Instant::now()).expect("the slot");
    let mut answers = Scripted::new(Role::Easy, instant_trial());
    answers.pairs = Some((book.clone(), own));
    let mut responder = Spray::new(answers.clone());
    let (out, mut sent) = mpsc::unbounded_channel();
    let mut link = Link {
        out,
        inbound: mpsc::unbounded_channel().1,
    };
    responder.handle(&client_offer(1), client, &mut link).await;
    tokio::task::yield_now().await;
    assert_eq!(answers.starts(), 1);
    let answer = sent.try_recv().expect("an Answer");
    responder.handle(&client_offer(1), client, &mut link).await;
    assert_eq!(sent.try_recv().expect("the Answer again"), answer);
    assert_eq!(answers.starts(), 1, "a copy starts nothing");
    drop(outstanding);
    // The pair has had its trial, whichever side offers next.
    let refused = book.offer(client, Instant::now()).err();
    assert_eq!(refused, Some("cooldown"));
    advance(MIN_INTERVAL).await;
    responder.handle(&client_offer(2), client, &mut link).await;
    tokio::task::yield_now().await;
    assert_eq!(answers.starts(), 2, "as before after ten minutes");
}

/// A denial that a trial reported after its dialer had gone does not deny the dialer that the
/// claim builds next: the key may be allowed again by then.
#[tokio::test]
async fn a_rebuilt_lane_reads_no_denial_that_an_earlier_one_left() {
    let (own, contact) = (identity(1), public(&identity(2)));
    let trials = LaneTrials::new();
    // The connect refuses a key that the handover does not admit, which the sink reports.
    let other = Handover::new(
        &own,
        &[public(&identity(3))],
        Limits::new(2).expect("two sessions fit"),
        AdmissionSlots::of(2),
    );
    let sink = HitSink::over(other, trials.sender()).reporting(trials.denial());
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a socket");
    let (_peer, address) = loopback().await;
    let direction = HitDirection::Dial(contact);
    assert!(!sink.deliver(socket, address, direction).await);
    timeout(WAIT, trials.denial().reported())
        .await
        .expect("the denial is reported");
    let book = TrialBook::default();
    let allowed = members(&[*contact.as_bytes()]);
    let dial = lane(
        &book,
        &allowed,
        &AdmissionGate::new(),
        trials,
        instant_trial(),
    );
    assert!(!dial.denial().take());
}

#[tokio::test(start_paused = true)]
async fn asking_whether_an_offer_could_go_out_takes_nothing() {
    let book = TrialBook::default();
    let (peer, other) = ([1; 32], [2; 32]);
    let now = Instant::now();
    assert!(book.could_offer(peer, now));
    assert!(book.is_free(), "no slot is taken");
    let offer = book.offer(peer, now).expect("the slot is free");
    // One slot for the composition.
    assert!(!book.could_offer(peer, now));
    assert!(!book.could_offer(other, now));
    offer.unanswered();
    assert!(!book.could_offer(peer, now), "the retry gap");
    assert!(book.early_right(peer, now).is_none());
    let right = book.early_right(other, now).expect("free");
    assert!(
        book.early_right(other, now).is_none(),
        "one early open at a time"
    );
    assert!(book.is_free(), "the Offer's slot is not taken");
    drop(right);
    assert!(book.early_right(other, now).is_some());
}
