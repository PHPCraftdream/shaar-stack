//! Responder order contract of the Answer release (issue 958): the batch is
//! handed over while the Answer is still unacknowledged, a late refusal starts
//! no second batch of its epoch, a paced next epoch is still answered and a
//! full batch channel skips the batch.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use super::super::serve_peer;
use crate::network::signaling::punch::{
    BURST_MIN_INTERVAL, Kind, OfferBatch, PunchLink, PunchMessage, SendError, encode,
};

const PEER: [u8; 32] = [9u8; 32];

fn provider(_: &[SocketAddr]) -> Vec<SocketAddr> {
    vec!["198.51.100.9:4433".parse().unwrap()]
}

fn offer(epoch: u32, candidates: &[&str]) -> Vec<u8> {
    encode(&PunchMessage {
        kind: Kind::Offer,
        epoch,
        candidates: candidates.iter().map(|c| c.parse().unwrap()).collect(),
    })
    .unwrap()
}

/// Scripted link: `recv_raw` pops the offers (ending the worker when done);
/// `send` records answered epochs, refusing once. A held `filler` receiver
/// removes a queued batch on the second `recv_raw`; the final one asserts the
/// queue stays empty.
struct Scripted {
    offers: VecDeque<Vec<u8>>,
    refused: AtomicBool,
    epochs: Arc<Mutex<Vec<u32>>>,
    calls: usize,
    filler: Option<mpsc::Receiver<OfferBatch>>,
}

impl PunchLink for Scripted {
    async fn send(&self, message: &PunchMessage, _budget: Duration) -> Result<(), SendError> {
        if self.refused.swap(false, AtomicOrdering::SeqCst) {
            return Err(SendError::Refused);
        }
        self.epochs.lock().unwrap().push(message.epoch);
        Ok(())
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.calls += 1;
        if self.calls == 2
            && let Some(rx) = self.filler.as_mut()
        {
            assert!(rx.try_recv().expect("the filler").candidates.is_empty());
        }
        if let Some(raw) = self.offers.pop_front() {
            return Some(raw);
        }
        if let Some(mut rx) = self.filler.take() {
            assert!(rx.try_recv().is_err(), "no batch may remain");
        }
        None
    }
}

/// A refusal known at once is free: the retry of the same epoch starts exactly
/// one batch with its own candidates, and the paced epoch right after is
/// answered but starts no batch.
#[tokio::test(start_paused = true)]
async fn a_refused_first_send_costs_nothing_and_the_retry_starts_one_batch() {
    let epochs = Arc::new(Mutex::new(Vec::new()));
    let (batch_tx, mut batch_rx) = mpsc::channel(4);
    let link = Scripted {
        offers: VecDeque::from([
            offer(1, &["203.0.113.1:4433"]),
            offer(1, &["203.0.113.2:4433"]),
            offer(2, &["203.0.113.3:4433"]),
        ]),
        refused: AtomicBool::new(true),
        epochs: Arc::clone(&epochs),
        calls: 0,
        filler: None,
    };
    serve_peer(PEER, provider, batch_tx, link).await;
    let answered = epochs.lock().unwrap().clone();
    assert_eq!(answered, [1, 2], "the refused send left no record");
    let retry = batch_rx.try_recv().expect("the batch of the retry");
    assert_eq!(retry.peer, PEER);
    assert_eq!(retry.burst, 1);
    let second: SocketAddr = "203.0.113.2:4433".parse().unwrap();
    assert_eq!(retry.candidates, vec![second]);
    assert!(
        batch_rx.try_recv().is_err(),
        "the paced epoch was suppressed"
    );
}

/// A link whose send is taken at once and acknowledged only when the test says
/// so, like a carrier whose acknowledgement is a round trip away.
struct Unacknowledged {
    offers: mpsc::Receiver<Vec<u8>>,
    started: mpsc::Sender<u32>,
    outcomes: tokio::sync::Mutex<mpsc::Receiver<Result<(), SendError>>>,
}

impl PunchLink for Unacknowledged {
    async fn send(&self, message: &PunchMessage, _budget: Duration) -> Result<(), SendError> {
        self.started
            .send(message.epoch)
            .await
            .expect("the test listens");
        self.outcomes.lock().await.recv().await.expect("an outcome")
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.offers.recv().await
    }
}

/// The peer acts on the Answer before its acknowledgement is back, so the batch
/// must not wait for it. A late refusal does not give the epoch a second batch.
#[tokio::test(start_paused = true)]
async fn the_batch_leaves_before_the_answer_is_acknowledged_and_only_once() {
    let (offers, inbound) = mpsc::channel(4);
    let (started_tx, mut started) = mpsc::channel(4);
    let (outcomes, outcome_rx) = mpsc::channel(4);
    let (batch_tx, mut batches) = mpsc::channel(4);
    let link = Unacknowledged {
        offers: inbound,
        started: started_tx,
        outcomes: tokio::sync::Mutex::new(outcome_rx),
    };
    let worker = tokio::spawn(serve_peer(PEER, provider, batch_tx, link));

    offers.send(offer(1, &["203.0.113.1:4433"])).await.unwrap();
    assert_eq!(started.recv().await, Some(1));
    let batch = tokio::time::timeout(Duration::from_secs(1), batches.recv())
        .await
        .expect("no acknowledgement is needed")
        .expect("the worker lives");
    let offered: SocketAddr = "203.0.113.1:4433".parse().unwrap();
    assert_eq!(batch.candidates, vec![offered]);

    outcomes.send(Err(SendError::Refused)).await.unwrap();
    // Past the pacing interval, so only the epoch holds a second batch back.
    tokio::time::sleep(BURST_MIN_INTERVAL).await;
    offers.send(offer(1, &["203.0.113.1:4433"])).await.unwrap();
    assert_eq!(started.recv().await, Some(1), "the copy is answered again");
    outcomes.send(Ok(())).await.unwrap();
    drop(offers);
    worker.await.expect("no panic");
    assert!(batches.try_recv().is_err(), "one batch per epoch");
}

/// Full batch channel (issue 958): the handover skips, both Offers are still
/// answered, and the worker ends with the queue the link left — empty.
#[tokio::test(start_paused = true)]
async fn a_full_batch_channel_skips_the_batch_and_ends_with_an_empty_queue() {
    let epochs = Arc::new(Mutex::new(Vec::new()));
    let (batch_tx, batch_rx) = mpsc::channel(1);
    batch_tx
        .try_send(OfferBatch {
            peer: PEER,
            candidates: vec![],
            burst: 0,
        })
        .expect("the queue takes the filler");
    let link = Scripted {
        offers: VecDeque::from([
            offer(1, &["203.0.113.1:4433"]),
            offer(2, &["203.0.113.2:4433"]),
        ]),
        refused: AtomicBool::new(false),
        epochs: Arc::clone(&epochs),
        calls: 0,
        filler: Some(batch_rx),
    };
    serve_peer(PEER, provider, batch_tx, link).await;
    let answered = epochs.lock().unwrap().clone();
    assert_eq!(answered, [1, 2], "both offers were answered");
    // The final recv_raw of the link asserted the queue held no batch.
}
