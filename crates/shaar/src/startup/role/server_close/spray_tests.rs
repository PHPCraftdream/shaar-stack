//! Contract of the Server's side of the birthday trial (leaf BDAY-1b, slice 4a-2): which datagrams
//! it takes, when it answers, what it starts, and that it never starts a second trial at once.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;

use super::punch::{Gated, drive_workers, serve_peer_with};
use super::spray::{Ground, Memory, Spray};
use crate::identity::{Identity, PeerKey};
use crate::network::signaling::punch::{Kind as PunchKind, encode};
use crate::network::signaling::punch::{PunchLink, PunchMessage, SendError};
use crate::network::signaling::spray::{
    self, Agreement, DEFAULT_PROBES, DEFAULT_SOCKETS, HardGate, HardRight, Kind, MIN_INTERVAL,
    Role, SprayMessage,
};
use crate::network::{Allowlist, KeyAccess};

#[path = "spray_gate_tests.rs"]
mod gate;

const PEER: [u8; 32] = [7; 32];
const OWN: [u8; 32] = [3; 32];
const TOKEN: [u8; 16] = [5; 16];
/// The external endpoint of the model spray socket.
const ENDPOINT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 40_000);
/// The public address of the model hard peer (port zero: a hard side cannot tell its port).
const HARD_PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 0);

/// A link that records what the responder sends.
struct Link {
    sent: Mutex<Vec<Vec<u8>>>,
}

impl Link {
    fn new() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
        }
    }

    fn sent(&self) -> Vec<Vec<u8>> {
        self.sent.lock().unwrap().clone()
    }
}

impl PunchLink for Link {
    async fn send(&self, _: &PunchMessage, _: Duration) -> Result<(), SendError> {
        Err(SendError::Closed)
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        None
    }

    async fn send_raw(&self, bytes: &[u8], _: Duration) -> Result<(), SendError> {
        self.sent.lock().unwrap().push(bytes.to_vec());
        Ok(())
    }
}

/// The world as the cases set it: a role, an endpoint that can be learned or not, and trials that
/// run until the case releases them.
struct Fake {
    role: Option<Role>,
    endpoint: Option<SocketAddrV4>,
    public_ip: Option<Ipv4Addr>,
    opened: Arc<AtomicUsize>,
    started: mpsc::UnboundedSender<Agreement>,
    release: Arc<Notify>,
    /// Run once, as an endpoint is being learned.
    on_open: Option<Box<dyn FnOnce() + Send>>,
    hard: HardGate,
}

impl Ground for Fake {
    type Port = ();

    fn role(&self) -> Option<Role> {
        self.role
    }

    async fn open(&mut self) -> Option<((), SocketAddrV4)> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        if let Some(run) = self.on_open.take() {
            run();
        }
        self.endpoint.map(|endpoint| ((), endpoint))
    }

    fn run(
        &self,
        agreement: Agreement,
        _: (),
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let started = self.started.clone();
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            let _ = started.send(agreement);
            release.notified().await;
        })
    }

    fn public_ip(&self) -> Option<Ipv4Addr> {
        self.public_ip
    }

    fn answer_right(&self, peer: [u8; 32]) -> Option<HardRight> {
        self.hard.answer(OWN, peer)
    }

    fn run_hard(
        &self,
        agreement: Agreement,
        _: [u8; 32],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        self.run(agreement, ())
    }
}

struct Rig {
    spray: Spray<Fake>,
    link: Link,
    opened: Arc<AtomicUsize>,
    started: mpsc::UnboundedReceiver<Agreement>,
    release: Arc<Notify>,
}

fn rig(role: Option<Role>, endpoint: Option<SocketAddrV4>) -> Rig {
    rig_with(role, endpoint, Some(*HARD_PEER.ip()))
}

fn rig_with(
    role: Option<Role>,
    endpoint: Option<SocketAddrV4>,
    public_ip: Option<Ipv4Addr>,
) -> Rig {
    let opened = Arc::new(AtomicUsize::new(0));
    let (tx, started) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let ground = Fake {
        role,
        endpoint,
        public_ip,
        opened: Arc::clone(&opened),
        started: tx,
        release: Arc::clone(&release),
        on_open: None,
        hard: HardGate::default(),
    };
    Rig {
        spray: Spray::new(ground),
        link: Link::new(),
        opened,
        started,
        release,
    }
}

fn message(kind: Kind, epoch: u32, role: Role, address: SocketAddrV4) -> Vec<u8> {
    spray::encode(&SprayMessage {
        kind,
        epoch,
        token: TOKEN,
        role,
        address,
        planned: 100,
    })
    .expect("a message the codec accepts")
}

fn hard_offer(epoch: u32) -> Vec<u8> {
    message(Kind::Offer, epoch, Role::Hard, HARD_PEER)
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_easy_device_answers_a_hard_peer_with_the_endpoint_it_learned_and_starts_one_trial() {
    let mut rig = rig(Some(Role::Easy), Some(ENDPOINT));
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    let sent = rig.link.sent();
    assert_eq!(sent.len(), 1);
    let answer = spray::decode(&sent[0]).expect("an Answer");
    assert_eq!(
        (answer.kind, answer.epoch, answer.token),
        (Kind::Answer, 7, TOKEN)
    );
    assert_eq!((answer.role, answer.address), (Role::Easy, ENDPOINT));
    assert_eq!(usize::from(answer.planned), usize::from(DEFAULT_PROBES));
    settle().await;
    let agreement = rig.started.try_recv().expect("one trial started");
    assert_eq!((agreement.role, agreement.peer), (Role::Easy, HARD_PEER));
    assert_eq!((agreement.epoch, agreement.token), (7, TOKEN));
    assert!(rig.started.try_recv().is_err());
    assert_eq!(rig.spray.running(), 1);
    assert_eq!(rig.opened.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_repeated_copy_gets_the_same_answer_and_starts_nothing() {
    let mut rig = rig(Some(Role::Easy), Some(ENDPOINT));
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    let sent = rig.link.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the same Answer again");
    settle().await;
    assert!(rig.started.try_recv().is_ok());
    assert!(rig.started.try_recv().is_err(), "one trial per epoch");
    assert_eq!(
        rig.opened.load(Ordering::SeqCst),
        1,
        "no second socket for a copy"
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_epoch_is_refused_while_a_trial_runs_and_inside_the_cooldown_after_it() {
    let mut rig = rig(Some(Role::Easy), Some(ENDPOINT));
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    settle().await;
    assert_eq!(rig.spray.running(), 1);
    // While the trial runs: silent.
    assert!(rig.spray.handle(&hard_offer(8), PEER, &mut rig.link).await);
    assert_eq!(rig.link.sent().len(), 1);
    // After it ended, inside the cooldown: silent.
    rig.release.notify_one();
    settle().await;
    assert_eq!(rig.spray.running(), 0);
    assert!(rig.spray.handle(&hard_offer(8), PEER, &mut rig.link).await);
    assert_eq!(rig.link.sent().len(), 1);
    // After the cooldown: answered, and a second trial starts.
    tokio::time::advance(MIN_INTERVAL).await;
    assert!(rig.spray.handle(&hard_offer(9), PEER, &mut rig.link).await);
    assert_eq!(rig.link.sent().len(), 2);
    settle().await;
    assert_eq!(rig.started.try_recv().map(|a| a.epoch), Ok(7));
    assert_eq!(rig.started.try_recv().map(|a| a.epoch), Ok(9));
}

#[tokio::test(start_paused = true)]
async fn a_device_that_is_not_easy_stays_silent_and_learns_nothing() {
    for role in [None, Some(Role::Hard)] {
        let mut rig = rig(role, Some(ENDPOINT));
        assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
        assert!(rig.link.sent().is_empty());
        assert_eq!(rig.opened.load(Ordering::SeqCst), 0);
        assert_eq!(rig.spray.running(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn an_offer_of_another_easy_side_is_not_answered_and_costs_no_socket() {
    let mut rig = rig(Some(Role::Easy), Some(ENDPOINT));
    let easy_offer = message(Kind::Offer, 7, Role::Easy, ENDPOINT);
    assert!(rig.spray.handle(&easy_offer, PEER, &mut rig.link).await);
    assert!(rig.link.sent().is_empty());
    assert_eq!(rig.opened.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_that_cannot_be_learned_books_nothing_and_the_next_copy_tries_again() {
    let mut rig = rig(Some(Role::Easy), None);
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    assert!(rig.link.sent().is_empty());
    assert_eq!(rig.spray.running(), 0);
    // The same epoch again: tried again, still nothing booked against the peer.
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    assert_eq!(rig.opened.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn an_offer_that_is_dropped_prints_one_line_for_its_reason_however_many_copies_come() {
    for (role, reason, word) in [
        (None, "role-unknown", "unknown"),
        (Some(Role::Hard), "role-hard", "hard"),
    ] {
        let mut rig = rig(role, Some(ENDPOINT));
        for _ in 0..3 {
            assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
        }
        assert!(rig.link.sent().is_empty());
        assert_eq!(
            rig.spray.said,
            [format!(
                "shaar: spray offer-in outcome=dropped:{reason} role={word}"
            )]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_epoch_inside_the_cooldown_and_an_unknown_endpoint_name_their_own_reasons() {
    let mut rig = rig(Some(Role::Easy), Some(ENDPOINT));
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    assert!(rig.spray.handle(&hard_offer(8), PEER, &mut rig.link).await);
    assert_eq!(
        rig.spray.said,
        [
            "shaar: spray offer-in outcome=answered role=easy",
            "shaar: spray offer-in outcome=dropped:cooldown role=easy"
        ]
    );
    let mut rig = self::rig(Some(Role::Easy), None);
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    assert_eq!(
        rig.spray.said,
        ["shaar: spray offer-in outcome=dropped:endpoint role=easy"]
    );
}

#[tokio::test(start_paused = true)]
async fn each_answered_offer_prints_a_line_and_a_copy_of_it_prints_none() {
    let mut rig = rig(Some(Role::Easy), Some(ENDPOINT));
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    assert_eq!(rig.spray.said.len(), 1);
    // After the trial and the cooldown another Offer is answered and printed again.
    rig.release.notify_one();
    settle().await;
    tokio::time::advance(MIN_INTERVAL).await;
    assert!(rig.spray.handle(&hard_offer(9), PEER, &mut rig.link).await);
    assert_eq!(
        rig.spray.said,
        [
            "shaar: spray offer-in outcome=answered role=easy",
            "shaar: spray offer-in outcome=answered role=easy"
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn what_is_no_message_of_the_trial_is_left_to_the_punch_code() {
    let mut rig = rig(Some(Role::Easy), Some(ENDPOINT));
    let punch_offer = crate::network::signaling::punch::encode(&PunchMessage {
        kind: crate::network::signaling::punch::Kind::Offer,
        epoch: 1,
        candidates: vec!["10.0.0.1:4433".parse().unwrap()],
    })
    .unwrap();
    for raw in [punch_offer, b"garbage".to_vec(), Vec::new()] {
        assert!(!rig.spray.handle(&raw, PEER, &mut rig.link).await);
    }
    assert!(rig.link.sent().is_empty());
    // A message of the trial that is no Offer is taken and left unanswered.
    let hit = message(Kind::Hit, 7, Role::Hard, ENDPOINT);
    assert!(rig.spray.handle(&hit, PEER, &mut rig.link).await);
    let answer = message(Kind::Answer, 7, Role::Hard, HARD_PEER);
    assert!(rig.spray.handle(&answer, PEER, &mut rig.link).await);
    assert!(rig.link.sent().is_empty());
    assert_eq!(rig.opened.load(Ordering::SeqCst), 0);
}

fn easy_offer(epoch: u32) -> Vec<u8> {
    message(Kind::Offer, epoch, Role::Easy, ENDPOINT)
}

#[tokio::test(start_paused = true)]
async fn a_hard_device_answers_an_easy_peer_with_its_public_address_and_starts_one_hard_run() {
    let mut rig = rig(Some(Role::Hard), None);
    assert!(rig.spray.handle(&easy_offer(7), PEER, &mut rig.link).await);
    let sent = rig.link.sent();
    assert_eq!(sent.len(), 1);
    let answer = spray::decode(&sent[0]).expect("an Answer");
    assert_eq!(
        (answer.kind, answer.epoch, answer.token),
        (Kind::Answer, 7, TOKEN)
    );
    assert_eq!(
        (answer.role, answer.address),
        (Role::Hard, SocketAddrV4::new(*HARD_PEER.ip(), 0))
    );
    assert_eq!(
        usize::from(answer.planned),
        usize::from(DEFAULT_SOCKETS),
        "the plan of the hard run"
    );
    settle().await;
    let agreement = rig.started.try_recv().expect("one hard run started");
    assert_eq!((agreement.role, agreement.peer), (Role::Hard, ENDPOINT));
    assert_eq!((agreement.epoch, agreement.token), (7, TOKEN));
    assert!(rig.started.try_recv().is_err());
    assert_eq!(rig.spray.running(), 1);
    assert_eq!(rig.opened.load(Ordering::SeqCst), 0, "no spray socket");
    assert_eq!(
        rig.spray.said,
        ["shaar: spray offer-in outcome=answered role=hard"]
    );
}

#[tokio::test(start_paused = true)]
async fn a_repeated_easy_offer_gets_the_same_answer_from_a_hard_device_and_starts_nothing() {
    let mut rig = rig(Some(Role::Hard), None);
    assert!(rig.spray.handle(&easy_offer(7), PEER, &mut rig.link).await);
    assert!(rig.spray.handle(&easy_offer(7), PEER, &mut rig.link).await);
    let sent = rig.link.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the same Answer again");
    settle().await;
    assert!(rig.started.try_recv().is_ok());
    assert!(rig.started.try_recv().is_err(), "one hard run per epoch");
}

#[tokio::test(start_paused = true)]
async fn a_hard_device_that_does_not_know_its_public_address_stays_silent_and_says_why() {
    let mut rig = rig_with(Some(Role::Hard), None, None);
    assert!(rig.spray.handle(&easy_offer(7), PEER, &mut rig.link).await);
    assert!(rig.link.sent().is_empty());
    assert_eq!(rig.spray.running(), 0);
    assert_eq!(
        rig.spray.said,
        ["shaar: spray offer-in outcome=dropped:address role=hard"]
    );
}

#[tokio::test(start_paused = true)]
async fn a_key_removed_before_its_trial_starts_gets_no_trial_and_no_send() {
    let key = PeerKey::of(&Identity::from_seed([0x5D; 32]));
    let peer = *key.as_bytes();
    for removed in [false, true] {
        let allowlist = Allowlist::new(&[key]).expect("list builds");
        let (tx, mut started) = mpsc::unbounded_channel();
        let ground = easy(tx, Arc::default());
        let mut spray = Spray::new(Gated::new(ground, allowlist.clone(), peer));
        let mut link = Link::new();
        assert!(spray.handle(&hard_offer(7), peer, &mut link).await);
        assert_eq!(link.sent().len(), 1, "answered while Active");
        // The trial task is spawned and has not run yet.
        if removed {
            allowlist.remove(key, false).unwrap();
        }
        settle().await;
        assert_eq!(started.try_recv().is_ok(), !removed);
        assert_eq!(spray.running(), usize::from(!removed));

        let gated = Gated::new(Link::new(), allowlist, peer);
        let sent = gated.send_raw(b"copy", Duration::from_secs(1)).await;
        let expected = if removed {
            Err(SendError::Refused)
        } else {
            Ok(())
        };
        assert_eq!(sent, expected);
    }
}

/// The world of an easy device with a fresh spray socket to give.
fn easy(started: mpsc::UnboundedSender<Agreement>, opened: Arc<AtomicUsize>) -> Fake {
    Fake {
        role: Some(Role::Easy),
        endpoint: Some(ENDPOINT),
        public_ip: None,
        opened,
        started,
        release: Arc::default(),
        on_open: None,
        hard: HardGate::default(),
    }
}

/// A table holding one key, that key and its bytes.
fn member() -> (Allowlist, PeerKey, [u8; 32]) {
    let key = PeerKey::of(&Identity::from_seed([0x5E; 32]));
    let allowlist = Allowlist::new(&[key]).expect("list builds");
    (allowlist, key, *key.as_bytes())
}

/// A link fed by the case. It counts what goes out and, when told to, removes
/// the key as something does.
struct Feed {
    inbound: mpsc::Receiver<Vec<u8>>,
    sent: Arc<AtomicUsize>,
    removes: Option<(Allowlist, PeerKey)>,
}

impl Feed {
    fn goes_out(&self) -> Result<(), SendError> {
        self.sent.fetch_add(1, Ordering::SeqCst);
        if let Some((allowlist, key)) = &self.removes {
            allowlist.remove(*key, false).unwrap();
        }
        Ok(())
    }
}

impl PunchLink for Feed {
    async fn send(&self, _: &PunchMessage, _: Duration) -> Result<(), SendError> {
        self.goes_out()
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.inbound.recv().await
    }

    async fn send_raw(&self, _: &[u8], _: Duration) -> Result<(), SendError> {
        self.goes_out()
    }
}

#[tokio::test(start_paused = true)]
async fn a_key_refused_while_the_endpoint_is_learned_gets_no_answer_and_no_cooldown() {
    let (allowlist, key, peer) = member();
    let (tx, mut started) = mpsc::unbounded_channel();
    let mut ground = easy(tx, Arc::default());
    let table = allowlist.clone();
    ground.on_open = Some(Box::new(move || {
        table.set_access(key, KeyAccess::Refused).unwrap();
    }));
    let mut spray = Spray::new(Gated::new(ground, allowlist.clone(), peer));
    // A plain link: only the ground can hold the Answer back here.
    let mut link = Link::new();
    assert!(spray.handle(&hard_offer(7), peer, &mut link).await);
    assert!(link.sent().is_empty());
    assert_eq!(spray.running(), 0);

    allowlist.set_access(key, KeyAccess::Active).unwrap();
    // The same Offer is answered afresh and starts its trial: nothing was booked.
    assert!(spray.handle(&hard_offer(7), peer, &mut link).await);
    assert_eq!(link.sent().len(), 1);
    settle().await;
    assert!(started.try_recv().is_ok());
}

/// The send gate would refuse the Answer too, so the proof is that no socket was
/// opened: the Offer never reached the trial.
#[tokio::test]
async fn an_offer_of_a_removed_key_reaches_neither_the_trial_nor_the_link() {
    let (allowlist, key, peer) = member();
    for removed in [false, true] {
        if removed {
            allowlist.remove(key, false).unwrap();
        }
        let (offers, inbound) = mpsc::channel(1);
        let sent = Arc::new(AtomicUsize::new(0));
        let opened = Arc::new(AtomicUsize::new(0));
        let feed = Feed {
            inbound,
            sent: Arc::clone(&sent),
            removes: None,
        };
        let link = Gated::new(feed, allowlist.clone(), peer);
        let (tx, _started) = mpsc::unbounded_channel();
        let ground = easy(tx, Arc::clone(&opened));
        let spray = Spray::new(Gated::new(ground, allowlist.clone(), peer));
        offers.try_send(hard_offer(7)).unwrap();
        drop(offers);
        let (batches, _queued) = mpsc::channel(1);
        let worker = serve_peer_with(peer, |_| Vec::new(), batches, link, Some(spray));
        timeout(Duration::from_secs(1), worker)
            .await
            .expect("the worker ends with its link");
        let reached = usize::from(!removed);
        assert_eq!(opened.load(Ordering::SeqCst), reached);
        assert_eq!(sent.load(Ordering::SeqCst), reached);
    }
}

/// The workers as `drive_links` wires them: a key removed as its Answer goes out
/// gets neither its queued burst nor its trial.
#[tokio::test]
async fn the_workers_gate_the_queued_burst_and_the_trial() {
    let punch_offer = encode(&PunchMessage {
        kind: PunchKind::Offer,
        epoch: 1,
        candidates: vec!["10.0.0.1:4433".parse().unwrap()],
    })
    .unwrap();
    let trial_offer = hard_offer(7);
    for (offer, bursts, trials) in [(&punch_offer, 1, 0), (&trial_offer, 0, 1)] {
        for removed in [false, true] {
            let (allowlist, key, peer) = member();
            let (offers, inbound) = mpsc::channel(1);
            let sent = Arc::new(AtomicUsize::new(0));
            let link = Feed {
                inbound,
                sent: Arc::clone(&sent),
                removes: removed.then(|| (allowlist.clone(), key)),
            };
            let (tx, mut started) = mpsc::unbounded_channel();
            let probed = Arc::new(AtomicUsize::new(0));
            let log = Arc::clone(&probed);
            let workers = tokio::spawn(drive_workers(
                vec![(peer, link)],
                |_| vec!["198.51.100.9:4433".parse().unwrap()],
                allowlist,
                move |_| easy(tx.clone(), Arc::default()),
                move |_| {
                    log.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(())
                },
            ));
            offers.try_send(offer.clone()).unwrap();
            timeout(Duration::from_secs(1), async {
                while sent.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("an Answer goes out");
            // The link stays open meanwhile, so the trial task is not aborted.
            settle().await;
            let kept = usize::from(!removed);
            assert_eq!(probed.load(Ordering::SeqCst), bursts * kept);
            assert_eq!(
                std::iter::from_fn(|| started.try_recv().ok()).count(),
                trials * kept
            );
            drop(offers);
            timeout(Duration::from_secs(1), workers)
                .await
                .expect("the workers end with their link")
                .expect("no panic");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_responder_built_again_keeps_the_cooldown_of_its_peer() {
    let memory = Memory::default();
    let (tx, _started) = mpsc::unbounded_channel();
    let mut link = Link::new();
    let ground = easy(tx.clone(), Arc::default());
    let mut first = Spray::recalling(ground, memory.clone());
    assert!(first.handle(&hard_offer(7), PEER, &mut link).await);
    assert_eq!(link.sent().len(), 1);
    drop(first);
    let mut again = Spray::recalling(easy(tx, Arc::default()), memory);
    assert!(again.handle(&hard_offer(8), PEER, &mut link).await);
    assert_eq!(link.sent().len(), 1, "inside the cooldown");
    tokio::time::advance(MIN_INTERVAL).await;
    assert!(again.handle(&hard_offer(9), PEER, &mut link).await);
    assert_eq!(link.sent().len(), 2);
}

#[tokio::test]
async fn a_responder_built_again_keeps_the_burst_pace_of_its_peer() {
    let memory = Memory::default();
    let (batches, mut queued) = mpsc::channel(4);
    for epoch in [1, 2] {
        let offer = encode(&PunchMessage {
            kind: PunchKind::Offer,
            epoch,
            candidates: vec!["10.0.0.1:4433".parse().unwrap()],
        })
        .unwrap();
        let (offers, inbound) = mpsc::channel(1);
        let link = Feed {
            inbound,
            sent: Arc::default(),
            removes: None,
        };
        let (tx, _started) = mpsc::unbounded_channel();
        let spray = Spray::recalling(easy(tx, Arc::default()), memory.clone());
        offers.try_send(offer).unwrap();
        drop(offers);
        let provider = |_: &[SocketAddr]| vec!["198.51.100.9:4433".parse().unwrap()];
        let worker = serve_peer_with(PEER, provider, batches.clone(), link, Some(spray));
        timeout(Duration::from_secs(1), worker)
            .await
            .expect("the worker ends with its link");
    }
    assert!(queued.try_recv().is_ok(), "the first epoch starts a burst");
    assert!(
        queued.try_recv().is_err(),
        "the next is inside the interval"
    );
}
