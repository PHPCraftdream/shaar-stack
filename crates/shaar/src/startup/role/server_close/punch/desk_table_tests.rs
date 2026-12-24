//! The desk follows the live table (leaf L3c-2): a key added at run time is served without
//! a restart, a removed or refused one loses its responder and trial, a claim keeps its
//! link, and no change ever takes the bridge past its sixteen registrations.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::network::{RotationOffer, RotationPhase};

/// The running trials of a world, counted until each one is dropped.
#[derive(Clone, Default)]
struct Trials(Arc<AtomicUsize>);

struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// An easy device whose trial runs until it is aborted.
impl Ground for Trials {
    type Port = ();

    fn role(&self) -> Option<Role> {
        Some(Role::Easy)
    }

    async fn open(&mut self) -> Option<((), SocketAddrV4)> {
        Some(((), SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 40_000)))
    }

    fn run(&self, _: Agreement, _: ()) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let running = Running(Arc::clone(&self.0));
        Box::pin(async move {
            let _running = running;
            std::future::pending::<()>().await;
        })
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

async fn wait_until(what: &str, done: impl Fn() -> bool) {
    timeout(BUDGET, async {
        while !done() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(what);
}

/// Sends the Offer of a hard side until the trial Answer arrives.
async fn offer_trial(channel: &mut PunchChannel) {
    let offer = spray::encode(&SprayMessage {
        kind: spray::Kind::Offer,
        epoch: 1,
        token: [5; 16],
        role: Role::Hard,
        address: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 0),
        planned: 100,
    })
    .expect("a trial message");
    loop {
        let _ = channel.send_raw(&offer, BUDGET).await;
        if let Ok(raw) = timeout(RESEND, channel.recv_raw()).await {
            let raw = raw.expect("the channel stays open");
            if spray::decode(&raw).is_some_and(|got| got.kind == spray::Kind::Answer) {
                return;
            }
        }
    }
}

async fn answered(channel: &mut PunchChannel, epoch: u32) {
    exchange(channel, &message(Kind::Offer, epoch), |got| {
        got.kind == Kind::Answer && got.epoch == epoch
    })
    .await;
}

fn places(table: &Allowlist) -> Vec<[u8; 32]> {
    table.places().iter().map(|key| *key.as_bytes()).collect()
}

#[tokio::test]
async fn a_key_is_served_while_the_table_admits_it_and_a_claim_outlives_that() {
    timeout(Duration::from_secs(60), async {
        let (transport, uri) = listener(40).await;
        let dialer = YggTransport::start(config(41, Vec::new(), vec![uri]))
            .await
            .expect("the dialer starts");
        let (server_key, peer_key) = (*key(40).as_bytes(), key(41));
        let peer_bytes = *peer_key.as_bytes();
        let server = Arc::new(YggBridge::new(transport, [peer_bytes]));
        let peer = YggBridge::new(dialer, [server_key]);
        peer.probe(server_key, BUDGET)
            .await
            .expect("the path warms");
        let table = Allowlist::default();
        let trials = Trials::default();
        let desk = DeskHandle::default();
        let ground = trials.clone();
        let owner = tokio::spawn(desk.clone().run(
            Arc::clone(&server),
            table.clone(),
            provider,
            move |_| ground.clone(),
            |_| std::future::ready(()),
        ));
        let mut channel = PunchChannel::open(&peer, server_key)
            .await
            .expect("the peer's channel opens");

        // Added at run time: served without a restart.
        table.allow(peer_key).expect("the table takes the key");
        wait_until("the added key is served", || {
            desk.responding() == [peer_bytes]
        })
        .await;
        answered(&mut channel, 1).await;
        offer_trial(&mut channel).await;
        wait_until("a trial runs", || trials.0.load(Ordering::SeqCst) == 1).await;

        // Removed while claimed: the responder and its trial go, the link stays.
        let claim = desk.claim(peer_key);
        let mut link = claim.link();
        table.remove(peer_key, false).expect("the key is removed");
        wait_until("the trial is aborted", || {
            trials.0.load(Ordering::SeqCst) == 0
        })
        .await;
        assert!(desk.responding().is_empty());
        assert_eq!(desk.linked(), [peer_bytes]);
        let silent = timeout(QUIET, answered(&mut channel, 2)).await;
        assert!(silent.is_err(), "a removed key was answered");
        answer_claim(&channel, &message(Kind::Answer, 8), &mut link).await;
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
        drop((link, claim));
        wait_until("the link is released", || desk.linked().is_empty()).await;

        table
            .allow(peer_key)
            .expect("the table takes the key again");
        wait_until("the key is served again", || {
            desk.responding() == [peer_bytes]
        })
        .await;
        answered(&mut channel, 3).await;
        table
            .set_access(peer_key, KeyAccess::Refused)
            .expect("the key is listed");
        wait_until("a refused key holds no link", || desk.linked().is_empty()).await;

        drop(channel);
        peer.close().await.expect("the peer closes");
        stop(owner, &server).await;
    })
    .await
    .expect("the desk exchange finishes");
}

#[tokio::test]
async fn the_links_follow_the_places_and_never_pass_sixteen() {
    let keys: Vec<PeerKey> = (1000..1117).map(key).collect();
    let table = Allowlist::new(&keys[..17]).expect("list builds");
    let server = lone_bridge(42).await;
    let (desk, owner) = start_desk(&server, table.clone());
    let first = table.places();
    wait_linked(&desk, &places(&table)).await;

    // A refused key frees its place for the next in rank; reopened, it takes it back.
    table
        .set_access(first[2], KeyAccess::Refused)
        .expect("the key is listed");
    assert!(!table.places().contains(&first[2]));
    wait_linked(&desk, &places(&table)).await;
    table
        .set_access(first[2], KeyAccess::Active)
        .expect("the key is listed");
    assert_eq!(table.places(), first);
    wait_linked(&desk, &places(&table)).await;

    // A moved contact ranks last and leaves its link to the seventeenth key.
    let offer = RotationOffer {
        rotation_id: [1; 16],
        target: key(2000),
        window_end: 0,
    };
    table
        .restore_rotation(first[0], offer, RotationPhase::Moved, 0)
        .expect("the contact is marked moved");
    assert!(!table.places().contains(&first[0]));
    wait_linked(&desk, &places(&table)).await;

    for added in &keys[17..] {
        table
            .remove(table.places()[0], false)
            .expect("a place holder is removed");
        table.allow(*added).expect("the table takes the key");
        wait_linked(&desk, &places(&table)).await;
    }
    // A seventeenth registration would have been refused and counted.
    assert_eq!(desk.failures(), 0);
    stop(owner, &server).await;
}
