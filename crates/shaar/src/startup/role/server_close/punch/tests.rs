use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::network::KeyAccess;
use crate::network::signaling::punch::{Kind, encode};

/// Fake link over bounded mpsc channels: `tx` carries datagrams the
/// server sends, `rx` carries datagrams the test feeds the server.
struct FakeLink {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}

impl PunchLink for FakeLink {
    async fn send(&self, message: &PunchMessage, _budget: Duration) -> Result<(), SendError> {
        let bytes = encode(message).ok_or(SendError::Closed)?;
        self.tx.send(bytes).await.map_err(|_| SendError::Closed)
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

const PEER: [u8; 32] = [7u8; 32];

/// The candidates every `offer` claims: a documentation address, which the
/// probe gate admits. A batch carries THESE (the peer's
/// claimed addresses), never the provider's own candidates.
fn offered() -> Vec<SocketAddr> {
    vec!["203.0.113.1:4433".parse().unwrap()]
}

fn offer(epoch: u32) -> Vec<u8> {
    encode(&PunchMessage {
        kind: Kind::Offer,
        epoch,
        candidates: offered(),
    })
    .unwrap()
}

fn answer(raw: Option<Vec<u8>>) -> PunchMessage {
    let raw = raw.expect("answer datagram");
    let message = punch::decode(&raw).expect("decoded answer");
    assert_eq!(message.kind, Kind::Answer);
    message
}

async fn no_batch(batches: &mut mpsc::Receiver<OfferBatch>) {
    assert!(
        timeout(Duration::from_millis(50), batches.recv())
            .await
            .is_err()
    );
}

async fn no_answer(rx: &mut mpsc::Receiver<Vec<u8>>) {
    assert!(timeout(Duration::from_millis(50), rx.recv()).await.is_err());
}

/// Starts `serve_peer` over a fake link; returns the handles the test
/// drives: feeding datagrams in, reading answers out, reading batches.
async fn serve_with(
    candidates: Vec<SocketAddr>,
    capacity: usize,
) -> (
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
    mpsc::Receiver<OfferBatch>,
) {
    let (in_tx, in_rx) = mpsc::channel(16);
    // Room for every answer of the longest test: a full answer queue would
    // block the responder in `send` and starve later offers.
    let (out_tx, out_rx) = mpsc::channel(16);
    let (batch_tx, batch_rx) = mpsc::channel(capacity);
    let link = FakeLink {
        tx: out_tx,
        rx: in_rx,
    };
    tokio::spawn(serve_peer(
        PEER,
        move |_| candidates.clone(),
        batch_tx,
        link,
    ));
    (in_tx, out_rx, batch_rx)
}

#[tokio::test]
async fn valid_offer_yields_answer_and_batch() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    let (in_tx, mut out_rx, mut batches) = serve_with(candidates.clone(), 4).await;
    in_tx.send(offer(1)).await.unwrap();
    let answer = answer(
        timeout(Duration::from_secs(1), out_rx.recv())
            .await
            .unwrap(),
    );
    assert_eq!(answer.epoch, 1);
    assert_eq!(answer.candidates, candidates);
    let batch = timeout(Duration::from_secs(1), batches.recv())
        .await
        .unwrap()
        .expect("batch");
    assert_eq!(batch.peer, PEER);
    assert_eq!(batch.candidates, offered());
    // Exactly one batch for one offer.
    no_batch(&mut batches).await;
}

fn offer_with(epoch: u32, candidates: Vec<SocketAddr>) -> Vec<u8> {
    encode(&PunchMessage {
        kind: Kind::Offer,
        epoch,
        candidates,
    })
    .unwrap()
}

/// Finding 2: an offer whose candidates are all special-range (v4 and v6
/// link-local) is still ANSWERED with the provider's candidates but
/// starts NO probe batch. Fails on the code that forwarded every offered
/// candidate.
#[tokio::test]
async fn link_local_offers_are_answered_but_start_no_batch() {
    let provider: Vec<SocketAddr> = vec!["10.0.0.9:4433".parse().unwrap()];
    let (in_tx, mut out_rx, mut batches) = serve_with(provider.clone(), 4).await;
    let claimed = vec![
        "169.254.9.9:4433".parse().unwrap(),
        "[fe80::1]:4433".parse().unwrap(),
    ];
    in_tx.send(offer_with(1, claimed)).await.unwrap();
    let reply = answer(
        timeout(Duration::from_secs(1), out_rx.recv())
            .await
            .unwrap(),
    );
    assert_eq!(reply.epoch, 1);
    assert_eq!(reply.candidates, provider);
    no_batch(&mut batches).await;
}

/// The address that an offering peer has behind another router is not probed beside its public
/// one; the address in the network of this host is.
#[tokio::test]
async fn the_offered_address_of_another_private_network_is_not_probed() {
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
    let (in_tx, _out_rx, mut batches) = serve_with(vec![public], 4).await;
    in_tx.send(offer_with(1, offered)).await.unwrap();
    let batch = timeout(Duration::from_secs(1), batches.recv()).await;
    assert_eq!(batch.unwrap().expect("batch").candidates, expected);
}

#[tokio::test(start_paused = true)]
async fn same_epoch_forwards_one_batch_new_epoch_a_second() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    let (in_tx, _out_rx, mut batches) = serve_with(candidates.clone(), 4).await;
    in_tx.send(offer(1)).await.unwrap();
    let first = timeout(Duration::from_secs(1), batches.recv())
        .await
        .unwrap()
        .expect("batch");
    assert_eq!(first.candidates, offered());
    // Same epoch again: answered, but no second batch.
    in_tx.send(offer(1)).await.unwrap();
    no_batch(&mut batches).await;
    // A new epoch AFTER the burst interval forwards exactly one more
    // batch (Finding 1a rate limit).
    tokio::time::advance(punch::BURST_MIN_INTERVAL).await;
    in_tx.send(offer(2)).await.unwrap();
    let second = timeout(Duration::from_secs(1), batches.recv())
        .await
        .unwrap()
        .expect("batch");
    assert_eq!(second.peer, PEER);
}

/// Leaf SET-1d: the batches of one peer carry rising walk numbers, which pick the slice of the
/// peer's port set that each burst walks; an offer suppressed inside the interval takes no number.
#[tokio::test(start_paused = true)]
async fn the_batches_of_one_peer_carry_rising_burst_numbers() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    let (in_tx, _out_rx, mut batches) = serve_with(candidates, 4).await;
    let mut numbers = Vec::new();
    for epoch in 1..=3u32 {
        in_tx.send(offer(epoch)).await.unwrap();
        let batch = timeout(Duration::from_secs(1), batches.recv())
            .await
            .unwrap()
            .expect("batch");
        numbers.push(batch.burst);
        in_tx.send(offer(epoch + 100)).await.unwrap();
        no_batch(&mut batches).await;
        tokio::time::advance(punch::WALK_MIN_INTERVAL).await;
    }
    assert_eq!(numbers, [1, 2, 3]);
}

/// Leaf BURST-1 (live attempt 24: a walk cost 1.8 to 2.6 MB of uplink on a phone): bursts that
/// follow each other every `BURST_MIN_INTERVAL` walk only once per `WALK_MIN_INTERVAL`; the
/// bursts in between carry number 0 (candidates only) and take no slice.
#[tokio::test(start_paused = true)]
async fn a_walk_follows_only_one_burst_per_walk_interval() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    let (in_tx, mut out_rx, mut batches) = serve_with(candidates, 16).await;
    let bursts_per_walk = punch::WALK_MIN_INTERVAL.as_secs() / punch::BURST_MIN_INTERVAL.as_secs();
    let mut numbers = Vec::new();
    for epoch in 1..=(2 * bursts_per_walk + 1) as u32 {
        in_tx.send(offer(epoch)).await.unwrap();
        let batch = timeout(Duration::from_secs(1), batches.recv())
            .await
            .unwrap()
            .expect("batch");
        numbers.push(batch.burst);
        // Read the answer: more offers than the answer queue holds would block the responder.
        answer(out_rx.recv().await);
        tokio::time::advance(punch::BURST_MIN_INTERVAL).await;
    }
    let walks: Vec<u32> = numbers.iter().copied().filter(|n| *n != 0).collect();
    assert_eq!(walks, [1, 2, 3], "the third walk starts the third interval");
    assert_eq!(numbers[0], 1, "the first burst walks at once");
    assert!(
        numbers[1..bursts_per_walk as usize].iter().all(|n| *n == 0),
        "no walk inside the walk interval: {numbers:?}"
    );
}

/// Leaf BURST-1: a peer is walked over the whole set once per Server run; after
/// `WALKS_PER_RUN` walks every later burst carries number 0, however long the peer keeps offering.
#[tokio::test(start_paused = true)]
async fn a_peer_is_walked_over_the_set_once_per_run() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    let (in_tx, _out_rx, mut batches) = serve_with(candidates, 4).await;
    let mut numbers = Vec::new();
    for epoch in 1..=(punch::WALKS_PER_RUN + 3) {
        in_tx.send(offer(epoch)).await.unwrap();
        let batch = timeout(Duration::from_secs(1), batches.recv())
            .await
            .unwrap()
            .expect("batch");
        numbers.push(batch.burst);
        tokio::time::advance(punch::WALK_MIN_INTERVAL).await;
    }
    let walked: Vec<u32> = (1..=punch::WALKS_PER_RUN).collect();
    let (first, later) = numbers.split_at(walked.len());
    assert_eq!(
        first, walked,
        "every slice of the set is walked once, in turn"
    );
    assert_eq!(later, [0, 0, 0], "the set is walked once");
}

/// Finding 1a: a flood of fresh epochs yields at most one batch per
/// `punch::BURST_MIN_INTERVAL`, even though every epoch is new. Pre-fix
/// code produced a batch per fresh epoch, so the `no_batch` assertions
/// fail there.
#[tokio::test(start_paused = true)]
async fn fresh_epoch_flood_yields_at_most_one_batch_per_interval() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    let (in_tx, _out_rx, mut batches) = serve_with(candidates, 4).await;
    for epoch in 1..=3u32 {
        in_tx.send(offer(epoch)).await.unwrap();
    }
    let first = timeout(Duration::from_secs(1), batches.recv())
        .await
        .unwrap()
        .expect("batch");
    assert_eq!(first.peer, PEER);
    no_batch(&mut batches).await;
    // Just inside the interval: still suppressed.
    tokio::time::advance(Duration::from_millis(4_900)).await;
    in_tx.send(offer(4)).await.unwrap();
    no_batch(&mut batches).await;
    // Past the interval: exactly one more batch.
    tokio::time::advance(Duration::from_millis(200)).await;
    in_tx.send(offer(5)).await.unwrap();
    let second = timeout(Duration::from_secs(1), batches.recv())
        .await
        .unwrap()
        .expect("batch");
    assert_eq!(second.peer, PEER);
    // Immediately after: suppressed again.
    in_tx.send(offer(6)).await.unwrap();
    no_batch(&mut batches).await;
}

/// #1002: a peer that knows no outer address yet offers its home address alone. That burst takes
/// neither the interval nor a walk from the public address of the next Offer.
#[tokio::test(start_paused = true)]
async fn a_burst_to_private_addresses_alone_does_not_hold_back_the_public_one() {
    let (in_tx, _out_rx, mut batches) = serve_with(offered(), 4).await;
    let private: Vec<SocketAddr> = vec!["10.254.254.9:1".parse().unwrap()];
    for (epoch, candidates, burst) in [
        (1, private.clone(), Some(0)),
        (2, offered(), Some(1)),
        (3, private, None),
        (4, offered(), None),
    ] {
        in_tx
            .send(offer_with(epoch, candidates.clone()))
            .await
            .unwrap();
        let Some(burst) = burst else {
            no_batch(&mut batches).await;
            continue;
        };
        let batch = timeout(Duration::from_secs(1), batches.recv()).await;
        let batch = batch.unwrap().expect("batch");
        assert_eq!((batch.candidates, batch.burst), (candidates, burst));
    }
}

/// Finding 1a: offers inside the suppressed interval are STILL ANSWERED —
/// only the burst handover is throttled. Pre-fix code answered too, but
/// also batched per epoch, which the `no_batch` assertion rejects.
#[tokio::test(start_paused = true)]
async fn offers_inside_the_interval_are_still_answered() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    let (in_tx, mut out_rx, mut batches) = serve_with(candidates.clone(), 4).await;
    for epoch in 1..=3u32 {
        in_tx.send(offer(epoch)).await.unwrap();
        let reply = answer(
            timeout(Duration::from_secs(1), out_rx.recv())
                .await
                .unwrap(),
        );
        assert_eq!(reply.epoch, epoch);
        assert_eq!(reply.candidates, candidates);
    }
    // Only the epoch-1 batch was handed over; the other epochs were
    // answered without a burst.
    let batch = timeout(Duration::from_secs(1), batches.recv())
        .await
        .unwrap()
        .expect("batch");
    assert_eq!(batch.peer, PEER);
    no_batch(&mut batches).await;
}

/// Finding 1c: `run_batches` never runs more than
/// `punch::BURST_CONCURRENCY_CAP` bursts concurrently, drains the channel
/// (backpressure), and on channel end joins shutdown by cancelling the
/// in-flight bursts cleanly (counter back to 0). Fails pre-fix:
/// `run_batches` does not exist.
#[tokio::test(start_paused = true)]
async fn run_batches_caps_concurrent_bursts_and_drains_the_channel() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Decrements the running counter when (and only when) the burst
    /// future is dropped, including cancellation-by-drop.
    struct Guard(std::sync::Arc<AtomicUsize>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    let running = std::sync::Arc::new(AtomicUsize::new(0));
    let started = std::sync::Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel::<OfferBatch>(8);
    let burst_running = std::sync::Arc::clone(&running);
    let burst_started = std::sync::Arc::clone(&started);
    let handle = tokio::spawn(run_batches(rx, move |batch: OfferBatch| {
        let running = std::sync::Arc::clone(&burst_running);
        let started = std::sync::Arc::clone(&burst_started);
        async move {
            let _peer = &batch.peer;
            started.fetch_add(1, Ordering::SeqCst);
            let _guard = Guard(std::sync::Arc::clone(&running));
            running.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }));
    for _ in 0..5u32 {
        tx.send(OfferBatch {
            peer: PEER,
            candidates: Vec::new(),
            burst: 1,
        })
        .await
        .unwrap();
    }
    // Bounded polling on the paused clock: every batch is consumed off
    // the channel while no more than the cap runs concurrently.
    for _ in 0..200u32 {
        tokio::time::advance(Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        assert!(running.load(Ordering::SeqCst) <= punch::BURST_CONCURRENCY_CAP);
        if started.load(Ordering::SeqCst) == 5 {
            break;
        }
    }
    assert_eq!(started.load(Ordering::SeqCst), 5);
    assert!(running.load(Ordering::SeqCst) > 0);
    // Dropping the sender ends the loop; in-flight bursts are dropped
    // (decrementing the counter) and the join completes.
    drop(tx);
    timeout(Duration::from_secs(60), handle)
        .await
        .expect("run_batches joins after channel end")
        .unwrap();
    assert_eq!(running.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn garbage_bytes_yield_neither_and_never_panic() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    let (in_tx, mut out_rx, mut batches) = serve_with(candidates, 4).await;
    in_tx.send(vec![0xde, 0xad, 0xbe, 0xef]).await.unwrap();
    in_tx.send(vec![b'p'; 4096]).await.unwrap();
    no_answer(&mut out_rx).await;
    no_batch(&mut batches).await;
}

#[tokio::test]
async fn empty_provider_yields_neither() {
    let (in_tx, mut out_rx, mut batches) = serve_with(Vec::new(), 4).await;
    in_tx.send(offer(1)).await.unwrap();
    no_answer(&mut out_rx).await;
    no_batch(&mut batches).await;
}

#[tokio::test(start_paused = true)]
async fn full_batches_channel_skips_without_panic() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    // Capacity 1, never drained while sending: the batch is skipped, the
    // answers are still sent, the worker stays alive.
    let (in_tx, mut out_rx, mut batches) = serve_with(candidates.clone(), 1).await;
    in_tx.send(offer(1)).await.unwrap();
    let first = answer(
        timeout(Duration::from_secs(1), out_rx.recv())
            .await
            .unwrap(),
    );
    assert_eq!(first.epoch, 1);
    // Cross the burst interval so the new epoch is burst-eligible; the
    // full (undrained) channel still skips the batch, no panic.
    tokio::time::advance(punch::BURST_MIN_INTERVAL).await;
    in_tx.send(offer(2)).await.unwrap();
    let second = answer(
        timeout(Duration::from_secs(1), out_rx.recv())
            .await
            .unwrap(),
    );
    assert_eq!(second.epoch, 2);
    // Exactly one batch was queued (the first); the second was skipped.
    let queued = timeout(Duration::from_secs(1), batches.recv())
        .await
        .unwrap()
        .expect("batch");
    assert_eq!(queued.peer, PEER);
    no_batch(&mut batches).await;
}

#[tokio::test]
async fn answer_kind_datagram_is_ignored() {
    let candidates = vec!["198.51.100.9:4433".parse().unwrap()];
    let (in_tx, mut out_rx, mut batches) = serve_with(candidates, 4).await;
    let datagram = encode(&PunchMessage {
        kind: Kind::Answer,
        epoch: 9,
        candidates: vec!["203.0.113.7:4433".parse().unwrap()],
    })
    .unwrap();
    in_tx.send(datagram).await.unwrap();
    no_answer(&mut out_rx).await;
    no_batch(&mut batches).await;
}

/// Refuses the first `refusals` sends (cold Yggdrasil path), then delivers.
struct RefusingLink {
    inner: FakeLink,
    refusals: usize,
    sent: AtomicUsize,
}

impl PunchLink for RefusingLink {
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

/// A refused Answer must not end the worker: the peer's next Offer copy is
/// answered and starts the one burst of that epoch.
#[tokio::test]
async fn refused_answer_is_retried_by_the_next_offer_copy() {
    let (in_tx, in_rx) = mpsc::channel(16);
    let (out_tx, mut out_rx) = mpsc::channel(16);
    let (batch_tx, mut batches) = mpsc::channel(4);
    let link = RefusingLink {
        inner: FakeLink {
            tx: out_tx,
            rx: in_rx,
        },
        refusals: 1,
        sent: AtomicUsize::new(0),
    };
    let provider: Vec<SocketAddr> = vec!["198.51.100.9:4433".parse().unwrap()];
    tokio::spawn(serve_peer(PEER, move |_| provider.clone(), batch_tx, link));
    in_tx.send(offer(1)).await.unwrap();
    no_answer(&mut out_rx).await;
    no_batch(&mut batches).await;
    in_tx.send(offer(1)).await.unwrap();
    let answer = answer(
        timeout(Duration::from_secs(1), out_rx.recv())
            .await
            .unwrap(),
    );
    assert_eq!(answer.epoch, 1);
    let batch = timeout(Duration::from_secs(1), batches.recv())
        .await
        .unwrap()
        .expect("batch");
    assert_eq!(batch.candidates, offered());
    no_batch(&mut batches).await;
}

/// A closed link still ends the worker (peer punching disabled).
#[tokio::test]
async fn closed_answer_link_ends_the_worker() {
    let (in_tx, in_rx) = mpsc::channel(16);
    let (out_tx, out_rx) = mpsc::channel(16);
    let (batch_tx, _batches) = mpsc::channel(4);
    // Answers can no longer be delivered once the receiving half is gone.
    drop(out_rx);
    let link = FakeLink {
        tx: out_tx,
        rx: in_rx,
    };
    let provider: Vec<SocketAddr> = vec!["198.51.100.9:4433".parse().unwrap()];
    let worker = tokio::spawn(serve_peer(PEER, move |_| provider.clone(), batch_tx, link));
    in_tx.send(offer(1)).await.unwrap();
    timeout(Duration::from_secs(1), worker)
        .await
        .expect("the worker ends")
        .expect("no panic");
}

/// A table holding one key, that key and its bytes.
fn member() -> (Allowlist, PeerKey, [u8; 32]) {
    let key = PeerKey::of(&Identity::from_seed([0x5C; 32]));
    let allowlist = Allowlist::new(&[key]).expect("list builds");
    (allowlist, key, *key.as_bytes())
}

/// Returns once the worker has taken every queued datagram. On the one test
/// thread it has then checked them too, for no await lies between.
async fn wait_taken(sender: &mpsc::Sender<Vec<u8>>) {
    timeout(Duration::from_secs(1), async {
        while sender.capacity() < sender.max_capacity() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the worker takes the datagram");
}

#[tokio::test]
async fn the_gate_drops_the_offers_of_a_key_that_is_not_active() {
    let (allowlist, key, peer) = member();
    let (in_tx, in_rx) = mpsc::channel(16);
    let (out_tx, mut out_rx) = mpsc::channel(16);
    let (batch_tx, _batches) = mpsc::channel(4);
    let link = FakeLink {
        tx: out_tx,
        rx: in_rx,
    };
    let provider = |_: &[SocketAddr]| vec!["198.51.100.9:4433".parse().unwrap()];
    let gated = Gated::new(link, allowlist.clone(), peer);
    tokio::spawn(serve_peer(peer, provider, batch_tx, gated));

    allowlist.set_access(key, KeyAccess::Refused).unwrap();
    in_tx.send(offer(1)).await.unwrap();
    wait_taken(&in_tx).await;
    allowlist.set_access(key, KeyAccess::Active).unwrap();
    in_tx.send(offer(2)).await.unwrap();
    let sent = timeout(Duration::from_secs(1), out_rx.recv()).await;
    assert_eq!(answer(sent.expect("an Answer")).epoch, 2);

    allowlist.remove(key, false).unwrap();
    in_tx.send(offer(3)).await.unwrap();
    wait_taken(&in_tx).await;
    allowlist.allow(key).unwrap();
    in_tx.send(offer(4)).await.unwrap();
    let sent = timeout(Duration::from_secs(1), out_rx.recv()).await;
    assert_eq!(answer(sent.expect("an Answer")).epoch, 4);

    drop(in_tx);
    let rest = timeout(Duration::from_secs(1), out_rx.recv()).await;
    assert_eq!(rest.expect("the worker ends"), None, "two Answers only");
}

#[tokio::test]
async fn a_key_removed_while_its_offer_is_handled_gets_no_answer_and_no_batch() {
    let (allowlist, key, peer) = member();
    let (in_tx, in_rx) = mpsc::channel(16);
    let (out_tx, mut out_rx) = mpsc::channel(16);
    let (batch_tx, mut batches) = mpsc::channel(4);
    let link = FakeLink {
        tx: out_tx,
        rx: in_rx,
    };
    let gated = Gated::new(link, allowlist.clone(), peer);
    // The provider runs after the Offer passed the gate and before the Answer.
    let provider = move |_: &[SocketAddr]| {
        allowlist.remove(key, false).unwrap();
        vec!["198.51.100.9:4433".parse().unwrap()]
    };
    let worker = tokio::spawn(serve_peer(peer, provider, batch_tx, gated));
    in_tx.send(offer(1)).await.unwrap();
    drop(in_tx);
    timeout(Duration::from_secs(1), worker)
        .await
        .expect("the worker ends")
        .expect("no panic");
    assert_eq!(out_rx.recv().await, None, "no Answer");
    assert!(batches.recv().await.is_none(), "no burst");
}

#[tokio::test]
async fn a_queued_batch_of_a_removed_or_refused_key_probes_nothing() {
    let keys: Vec<PeerKey> = (1..=3u8)
        .map(|tag| PeerKey::of(&Identity::from_seed([tag; 32])))
        .collect();
    let allowlist = Allowlist::new(&keys).expect("list builds");
    let (batches, queue) = mpsc::channel(4);
    for key in &keys {
        let batch = OfferBatch {
            peer: *key.as_bytes(),
            candidates: offered(),
            burst: 0,
        };
        assert!(batches.try_send(batch).is_ok(), "the queue has room");
    }
    drop(batches);
    allowlist.remove(keys[0], false).unwrap();
    allowlist.set_access(keys[1], KeyAccess::Refused).unwrap();
    let probed = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&probed);
    let burst = rechecked(allowlist, move |batch: OfferBatch| {
        log.lock().unwrap().push(batch.peer);
        std::future::ready(())
    });
    timeout(Duration::from_secs(1), run_batches(queue, burst))
        .await
        .expect("the queue drains");
    assert_eq!(*probed.lock().unwrap(), vec![*keys[2].as_bytes()]);
}
