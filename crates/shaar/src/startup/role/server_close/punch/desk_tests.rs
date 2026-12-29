//! Contract of the punch desk (leaf PDN-2 D1): which keys it links, where a
//! datagram of a link goes, and what a claim gets, on real loopback bridges.

use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};

use shaar_ygg::{DatagramError, YggConfig, YggError, YggTransport};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::*;
use crate::identity::Identity;
use crate::network::KeyAccess;
use crate::network::signaling::spray::{Agreement, HardGate, HardRight, Role, SprayMessage};

#[path = "desk_table_tests.rs"]
mod table;

const BUDGET: Duration = Duration::from_secs(10);
/// One wait for a datagram before it is sent again.
const RESEND: Duration = Duration::from_millis(500);
/// How long silence is watched for.
const QUIET: Duration = Duration::from_secs(2);

/// A world with no birthday trial.
struct NoTrial;

impl Ground for NoTrial {
    type Port = ();

    fn role(&self) -> Option<Role> {
        None
    }

    async fn open(&mut self) -> Option<((), SocketAddrV4)> {
        None
    }

    fn run(&self, _: Agreement, _: ()) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        Box::pin(async {})
    }

    fn public_ip(&self) -> Option<Ipv4Addr> {
        None
    }

    fn answer_right(&self, peer: [u8; 32]) -> Option<HardRight> {
        HardGate::default().answer([0; 32], peer)
    }

    fn run_hard(
        &self,
        _: Agreement,
        _: [u8; 32],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        Box::pin(async {})
    }
}

/// Seeds of a prefix of their own: a transport claims its key process-wide.
fn seed(tag: u16) -> [u8; 32] {
    let mut seed = [0xD1; 32];
    seed[..4].copy_from_slice(b"d1dk");
    seed[4..6].copy_from_slice(&tag.to_le_bytes());
    seed
}

fn key(tag: u16) -> PeerKey {
    PeerKey::of(&Identity::from_seed(seed(tag)))
}

fn config(tag: u16, listen: Vec<String>, peers: Vec<String>) -> YggConfig {
    YggConfig {
        seed: seed(tag),
        listen,
        peers,
        allowed_public_keys: Vec::new(),
        group_password: None,
    }
}

async fn listener(tag: u16) -> (YggTransport, String) {
    for _ in 0..50 {
        let socket = TcpListener::bind(("127.0.0.1", 0)).expect("loopback port");
        let port = socket.local_addr().expect("bound address").port();
        drop(socket);
        let uri = format!("tcp://127.0.0.1:{port}");
        match YggTransport::start(config(tag, vec![uri.clone()], Vec::new())).await {
            Ok(transport) => return (transport, uri),
            Err(YggError::Start { .. }) => sleep(Duration::from_millis(20)).await,
            Err(error) => panic!("listener start failed: {error}"),
        }
    }
    panic!("no listener port available");
}

fn provider(_: &[SocketAddr]) -> Vec<SocketAddr> {
    vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 9))]
}

fn start_desk(bridge: &Arc<YggBridge>, members: Allowlist) -> (DeskHandle, JoinHandle<()>) {
    let desk = DeskHandle::default();
    let owner = tokio::spawn(desk.clone().run(
        Arc::clone(bridge),
        members,
        provider,
        |_| NoTrial,
        |_| std::future::ready(()),
    ));
    (desk, owner)
}

/// A bridge with no network: registrations need none.
async fn lone_bridge(tag: u16) -> Arc<YggBridge> {
    let transport = YggTransport::start(config(tag, Vec::new(), Vec::new()))
        .await
        .expect("the transport starts");
    Arc::new(YggBridge::new(transport, []))
}

async fn wait_linked(desk: &DeskHandle, expected: &[[u8; 32]]) {
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    timeout(BUDGET, async {
        loop {
            let mut linked = desk.linked();
            linked.sort_unstable();
            if linked == expected {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the desk links the expected keys");
}

/// Why the bridge refuses another registration for `peer`. With a full table
/// the probe changes nothing.
async fn refusal(bridge: &YggBridge, peer: [u8; 32]) -> Option<DatagramError> {
    PunchChannel::open(bridge, peer).await.err()
}

async fn stop(owner: JoinHandle<()>, bridge: &YggBridge) {
    owner.abort();
    let _ = owner.await;
    bridge.close().await.expect("the bridge closes");
}

#[test]
fn claimed_keys_come_first_then_the_places_and_at_most_sixteen_in_all() {
    let keys: Vec<[u8; 32]> = (0..20).map(|tag| [tag; 32]).collect();
    let places = &keys[..16];
    assert!(wanted(&[], &[]).is_empty());
    assert_eq!(wanted(&[], places), places.to_vec());
    assert_eq!(wanted(&keys[18..19], &[]), keys[18..19].to_vec());
    // A claimed key outside the places displaces the last one.
    let mut expected = vec![keys[18]];
    expected.extend_from_slice(&keys[..15]);
    assert_eq!(wanted(&[keys[18]], places), expected);
    // A claimed place holder counts once.
    let mut expected = vec![keys[3], keys[17]];
    expected.extend(keys[..15].iter().filter(|key| **key != keys[3]));
    assert_eq!(wanted(&[keys[3], keys[17]], places), expected);
    assert_eq!(wanted(&keys[..17], places), keys[..16].to_vec());
}

#[test]
fn offers_go_to_the_responder_and_answers_to_the_claim() {
    let punch_of = |kind| {
        let message = PunchMessage {
            kind,
            epoch: 1,
            candidates: Vec::new(),
        };
        punch::encode(&message).expect("a punch message")
    };
    let spray_of = |kind, port| {
        let message = SprayMessage {
            kind,
            epoch: 1,
            token: [5; 16],
            role: Role::Hard,
            address: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), port),
            planned: 100,
        };
        spray::encode(&message).expect("a trial message")
    };
    assert_eq!(route(&punch_of(Kind::Offer)), Some(Queue::Worker));
    assert_eq!(route(&punch_of(Kind::Answer)), Some(Queue::Claim));
    assert_eq!(route(&spray_of(spray::Kind::Offer, 0)), Some(Queue::Worker));
    assert_eq!(route(&spray_of(spray::Kind::Answer, 0)), Some(Queue::Claim));
    assert_eq!(route(&spray_of(spray::Kind::Hit, 9)), None);
    assert_eq!(route(b"not a punch datagram"), None);
    assert_eq!(route(&[]), None);
}

#[test]
fn the_book_keeps_the_state_of_a_key_over_links_and_never_drops_a_claimed_one() {
    let desk = DeskHandle::default();
    let claim = desk.claim(key(100));
    let link = claim.link();
    assert_eq!(link.next_epoch(), 1);
    assert_eq!(link.scan_epoch().ring(5), 1);
    drop((link, claim));
    // A new claim goes on where the last one stopped.
    let claim = desk.claim(key(100));
    let link = claim.link();
    assert_eq!(link.next_epoch(), 2);
    assert_eq!(link.scan_epoch().ring(6), 2);
    for tag in 0..64 {
        desk.claim(key(200 + tag)).link().next_epoch();
    }
    assert_eq!(link.next_epoch(), 3, "a claimed key keeps its page");
    // Released, it goes as the least used one.
    drop((link, claim));
    for tag in 0..64 {
        desk.claim(key(300 + tag)).link().next_epoch();
    }
    assert_eq!(desk.claim(key(100)).link().next_epoch(), 1);
}

#[tokio::test]
async fn a_claim_takes_the_link_of_the_last_place_until_it_is_released() {
    let mut keys: Vec<PeerKey> = (11..28).map(key).collect();
    keys.sort_unstable();
    let allowlist = Allowlist::new(&keys).expect("list builds");
    let places: Vec<[u8; 32]> = allowlist
        .places()
        .iter()
        .map(|key| *key.as_bytes())
        .collect();
    let outside = keys[16];
    let (last, outside_bytes) = (places[15], *outside.as_bytes());
    let server = lone_bridge(1).await;
    let (desk, owner) = start_desk(&server, allowlist);
    wait_linked(&desk, &places).await;

    let claim = desk.claim(outside);
    let mut displaced = places[..15].to_vec();
    displaced.push(outside_bytes);
    wait_linked(&desk, &displaced).await;
    assert_eq!(
        refusal(&server, outside_bytes).await,
        Some(DatagramError::AlreadyRegistered)
    );
    assert_eq!(refusal(&server, last).await, Some(DatagramError::Busy));

    drop(claim);
    wait_linked(&desk, &places).await;
    assert_eq!(
        refusal(&server, last).await,
        Some(DatagramError::AlreadyRegistered)
    );
    assert_eq!(
        refusal(&server, outside_bytes).await,
        Some(DatagramError::Busy)
    );
    stop(owner, &server).await;
}

#[tokio::test]
async fn an_empty_list_registers_a_claim_and_a_stopped_desk_closes_its_link() {
    let server = lone_bridge(2).await;
    let (desk, owner) = start_desk(&server, Allowlist::default());
    let claim = desk.claim(key(30));
    let linked = *key(30).as_bytes();
    wait_linked(&desk, &[linked]).await;
    assert_eq!(
        refusal(&server, linked).await,
        Some(DatagramError::AlreadyRegistered)
    );
    let mut link = claim.link();
    owner.abort();
    let _ = owner.await;
    let received = timeout(BUDGET, link.recv_raw()).await;
    assert_eq!(received.expect("the queue closes"), None);
    let sent = link.send_raw(b"late", BUDGET).await;
    assert_eq!(sent, Err(SendError::Closed));
    let mut later = claim.link();
    let received = timeout(BUDGET, later.recv_raw()).await;
    assert_eq!(received.expect("a later queue is closed"), None);
    server.close().await.expect("the bridge closes");
}

fn message(kind: Kind, epoch: u32) -> PunchMessage {
    PunchMessage {
        kind,
        epoch,
        candidates: Vec::new(),
    }
}

/// Sends `message` until a datagram that `wanted` accepts arrives at `receive`.
async fn exchange(
    sender: &mut PunchChannel,
    message: &PunchMessage,
    wanted: impl Fn(&PunchMessage) -> bool,
) {
    loop {
        let _ = sender.send(message, BUDGET).await;
        if let Ok(raw) = timeout(RESEND, sender.recv_raw()).await {
            let raw = raw.expect("the channel stays open");
            if punch::decode(&raw).is_some_and(|got| wanted(&got)) {
                return;
            }
        }
    }
}

/// Sends `message` from the peer until the claim's queue gives the epoch of it,
/// and returns the kinds that arrived up to then.
async fn answer_claim(
    peer: &PunchChannel,
    message: &PunchMessage,
    claim: &mut DeskLink,
) -> Vec<Kind> {
    let mut kinds = Vec::new();
    loop {
        let _ = peer.send(message, BUDGET).await;
        if let Ok(raw) = timeout(RESEND, claim.recv_raw()).await {
            let got = punch::decode(&raw.expect("the queue stays open")).expect("punch");
            kinds.push(got.kind);
            if got.epoch == message.epoch {
                return kinds;
            }
        }
    }
}

#[tokio::test]
async fn an_answer_reaches_the_claim_and_a_refused_key_gets_no_answer() {
    timeout(Duration::from_secs(60), async {
        let (transport, uri) = listener(3).await;
        let dialer = YggTransport::start(config(4, Vec::new(), vec![uri]))
            .await
            .expect("the dialer starts");
        let (server_key, peer_key) = (*key(3).as_bytes(), key(4));
        let server = Arc::new(YggBridge::new(transport, [*peer_key.as_bytes()]));
        let peer = YggBridge::new(dialer, [server_key]);
        peer.probe(server_key, BUDGET)
            .await
            .expect("the path warms");
        let allowlist = Allowlist::new(&[peer_key]).expect("list builds");
        let (desk, owner) = start_desk(&server, allowlist.clone());
        let claim = desk.claim(peer_key);
        let mut link = claim.link();
        let mut channel = PunchChannel::open(&peer, server_key)
            .await
            .expect("the peer's channel opens");
        // Nothing of the peer was read yet: the path may still be cold.
        assert_eq!(channel.exchange_budget(), punch::UNHEARD_BUDGET);

        // The responder answers the peer's Offer, which never reaches the claim.
        let offer = message(Kind::Offer, 1);
        exchange(&mut channel, &offer, |got| {
            got.kind == Kind::Answer && got.epoch == 1
        })
        .await;
        assert_eq!(channel.exchange_budget(), punch::EXCHANGE_BUDGET);
        // The responder paces its bursts in the page of the key.
        timeout(BUDGET, async {
            let peer = *peer_key.as_bytes();
            while desk.page(peer, |page| page.memory.lock().pace.last_epoch) != Some(1) {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the responder uses the memory of the page");
        let kinds = answer_claim(&channel, &message(Kind::Answer, 7), &mut link).await;
        assert!(kinds.iter().all(|kind| *kind == Kind::Answer));

        // The claim's link sends over the same registration.
        let dialed = message(Kind::Offer, 9);
        loop {
            let _ = link.send(&dialed, BUDGET).await;
            if let Ok(raw) = timeout(RESEND, channel.recv_raw()).await {
                let raw = raw.expect("the channel stays open");
                if punch::decode(&raw).as_ref() == Some(&dialed) {
                    break;
                }
            }
        }

        // Claimed and refused: no Answer to its Offers, its Answers still arrive.
        allowlist
            .set_access(peer_key, KeyAccess::Refused)
            .expect("the key is listed");
        let offer = message(Kind::Offer, 2);
        let answered = timeout(
            QUIET,
            exchange(&mut channel, &offer, |got| {
                got.kind == Kind::Answer && got.epoch == 2
            }),
        )
        .await;
        assert!(answered.is_err(), "a refused key was answered");
        answer_claim(&channel, &message(Kind::Answer, 8), &mut link).await;

        drop(channel);
        peer.close().await.expect("the peer closes");
        stop(owner, &server).await;
    })
    .await
    .expect("the desk exchange finishes");
}

async fn wait_failures(desk: &DeskHandle, at_least: usize) {
    timeout(Duration::from_secs(120), async {
        while desk.failures() < at_least {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the registration fails that often");
}

#[tokio::test]
async fn an_abort_before_the_first_poll_closes_the_claim_queues() {
    let server = lone_bridge(5).await;
    let desk = DeskHandle::default();
    let claim = desk.claim(key(31));
    let mut link = claim.link();
    let owner = tokio::spawn(desk.clone().run(
        Arc::clone(&server),
        Allowlist::default(),
        provider,
        |_| NoTrial,
        |_| std::future::ready(()),
    ));
    // Nothing yields between the spawn and the abort: the task is never polled.
    owner.abort();
    assert!(owner.await.is_err());
    let received = timeout(BUDGET, link.recv_raw()).await;
    assert_eq!(received.expect("the queue closes"), None);
    assert_eq!(link.send_raw(b"late", BUDGET).await, Err(SendError::Closed));
    server.close().await.expect("the bridge closes");
}

#[tokio::test]
async fn a_place_whose_registration_failed_is_tried_again_on_time() {
    let server = lone_bridge(6).await;
    let linked = *key(32).as_bytes();
    let held = PunchChannel::open(&server, linked)
        .await
        .expect("the capability is taken first");
    let members = Allowlist::new(&[key(32)]).expect("list builds");
    let (desk, owner) = start_desk(&server, members);
    wait_failures(&desk, 1).await;
    drop(held);
    wait_linked(&desk, &[linked]).await;
    stop(owner, &server).await;
}

#[tokio::test]
async fn timed_retries_end_and_a_new_dialer_link_retries_once_more() {
    let server = lone_bridge(7).await;
    let linked = *key(33).as_bytes();
    let held = PunchChannel::open(&server, linked)
        .await
        .expect("the capability is taken first");
    // The waits between the retries pass without being slept.
    tokio::time::pause();
    let (desk, owner) = start_desk(&server, Allowlist::default());
    let claim = desk.claim(key(33));
    // The first attempt and every timed retry fail; the claim may add one more.
    wait_failures(&desk, 1 + RETRIES as usize).await;
    sleep(Duration::from_secs(300)).await;
    let attempts = desk.failures();
    assert!(attempts <= 2 + RETRIES as usize, "{attempts} attempts");
    sleep(Duration::from_secs(300)).await;
    assert_eq!(desk.failures(), attempts, "the timed retries are bounded");
    drop(held);
    sleep(Duration::from_secs(1)).await;
    assert!(
        desk.linked().is_empty(),
        "nothing retries by itself any more"
    );
    let _link = claim.link();
    wait_linked(&desk, &[linked]).await;
    stop(owner, &server).await;
}

#[tokio::test]
async fn a_dead_link_is_removed_and_its_claim_stays() {
    let server = lone_bridge(8).await;
    let (desk, owner) = start_desk(&server, Allowlist::default());
    let claim = desk.claim(key(34));
    let linked = *key(34).as_bytes();
    wait_linked(&desk, &[linked]).await;
    let mut link = claim.link();
    // The bridge revokes every registration.
    server.close().await.expect("the bridge closes");
    wait_linked(&desk, &[]).await;
    let sent = link.send_raw(b"nobody", BUDGET).await;
    assert_eq!(sent, Err(SendError::Refused));
    let queued = timeout(RESEND, link.recv_raw()).await;
    assert!(queued.is_err(), "the claim's queue stays open");
    stop(owner, &server).await;
}
