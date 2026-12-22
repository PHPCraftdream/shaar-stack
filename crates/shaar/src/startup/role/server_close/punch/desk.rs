//! The punch desk (leaf PDN-2 D1): the one owner of the Yggdrasil control
//! registrations of a relay-less composition. It links the keys that dialers
//! claim, then the keys of the fallback places, at most 16 in all, and routes
//! each datagram of a link by its kind: an Offer to the responder of that key,
//! an Answer to the key's claim.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use futures::future::join_all;
use iroh_base::PublicKey;
use shaar_ygg::{PeerDatagrams, YggBridge};
use tokio::sync::{Notify, mpsc};

use super::super::spray::Ground;
use super::{BATCH_CHANNEL_CAPACITY, rechecked, responder, run_batches};
use crate::identity::PeerKey;
use crate::network::observe;
use crate::network::signaling::punch::{
    self, ChannelSender, Kind, OfferBatch, PunchChannel, PunchLink, PunchMessage, ScanEpoch,
    SendError,
};
use crate::network::signaling::spray;
use crate::network::{Allowlist, FALLBACK_PLACES};

/// The most links, the size of a bridge's control table.
const MAX_LINKS: usize = FALLBACK_PLACES;
/// Datagrams queued for the responder of a link, and for its claim; a full queue
/// drops, and the sender repeats its message.
const QUEUE: usize = 8;
/// Peers whose dial state is kept; the one used longest ago is dropped.
const BOOK: usize = 64;

#[derive(Default)]
struct State {
    /// The claimed keys, the oldest claim first.
    claims: Vec<Claim>,
    /// The send halves of the open registrations.
    links: Vec<([u8; 32], ChannelSender)>,
    /// Dial state that outlives a claim, the least recently used first.
    book: VecDeque<Page>,
    /// The owner task has ended.
    stopped: bool,
}

struct Claim {
    peer: [u8; 32],
    holders: usize,
    answers: Option<mpsc::Sender<Vec<u8>>>,
}

struct Page {
    peer: [u8; 32],
    epoch: u32,
    scan: ScanEpoch,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    changed: Notify,
}

/// The handle of one desk; clones share it. Its lock covers short state only and
/// is never held across an await.
#[derive(Clone, Default)]
pub(in crate::startup::role) struct DeskHandle {
    shared: Arc<Shared>,
}

impl DeskHandle {
    fn state(&self) -> MutexGuard<'_, State> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The owner task, run until it is aborted: it alone opens and closes the
    /// registrations and serves every link. The places of `members` are read once.
    pub(super) async fn run<P, G, F, Fut>(
        self,
        bridge: Arc<YggBridge>,
        members: Allowlist,
        provider: P,
        ground: impl Fn(PublicKey) -> G,
        burst: F,
    ) where
        P: Fn() -> Vec<SocketAddr> + Clone + Send + 'static,
        G: Ground,
        F: Fn(OfferBatch) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let _stop = Stop(self.clone());
        // Read once: a later change of the table does not change the links.
        let places: Vec<[u8; 32]> = members.places().iter().map(|k| *k.as_bytes()).collect();
        let (batches, batch_rx) = mpsc::channel::<OfferBatch>(BATCH_CHANNEL_CAPACITY);
        // It never ends while `batches` is held here.
        let mut bursts = std::pin::pin!(run_batches(batch_rx, rechecked(members.clone(), burst)));
        let mut links: Vec<Link> = Vec::with_capacity(MAX_LINKS);
        loop {
            let wanted = wanted(&self.claimed(), &places);
            // Close before open, so the bridge table never holds more than the wanted set.
            self.state().links.retain(|(peer, _)| wanted.contains(peer));
            links.retain(|link| wanted.contains(&link.peer));
            let missing: Vec<[u8; 32]> = wanted
                .into_iter()
                .filter(|peer| links.iter().all(|link| link.peer != *peer))
                .collect();
            let bridge = &bridge;
            let mut opening =
                std::pin::pin!(join_all(missing.into_iter().map(|peer| async move {
                    (peer, PunchChannel::open(bridge, peer).await)
                })));
            let opened = loop {
                tokio::select! {
                    opened = &mut opening => break opened,
                    () = drive(&self, &mut links) => {}
                    () = &mut bursts => return,
                }
            };
            let mut failed = false;
            for (peer, channel) in opened {
                let (Ok(channel), Ok(key)) = (channel, PublicKey::from_bytes(&peer)) else {
                    failed = true;
                    continue;
                };
                let (sender, datagrams) = channel.split();
                self.state().links.push((peer, sender.clone()));
                let (queue, inbound) = mpsc::channel(QUEUE);
                let link = WorkerLink { sender, inbound };
                let worker = responder(
                    peer,
                    provider.clone(),
                    batches.clone(),
                    link,
                    ground(key),
                    &members,
                );
                let pump = pump(self.clone(), peer, datagrams, queue);
                // Dropping it releases the registration and aborts the trial.
                let serve = Box::pin(async move {
                    tokio::select! {
                        () = pump => {}
                        () = worker => {}
                    }
                });
                links.push(Link { peer, serve });
            }
            if failed {
                observe::emit_str("shaar: punch registration unavailable");
            }
            loop {
                tokio::select! {
                    () = self.shared.changed.notified() => break,
                    () = drive(&self, &mut links) => {}
                    () = &mut bursts => return,
                }
            }
        }
    }

    fn claimed(&self) -> Vec<[u8; 32]> {
        self.state().claims.iter().map(|claim| claim.peer).collect()
    }

    /// Queues an Answer for the claim of `peer`, if one listens.
    fn answer(&self, peer: &[u8; 32], raw: Vec<u8>) {
        let state = self.state();
        let claim = state.claims.iter().find(|claim| claim.peer == *peer);
        if let Some(queue) = claim.and_then(|claim| claim.answers.as_ref()) {
            let _ = queue.try_send(raw);
        }
    }

    /// A registration that is still opening reads as a transient refusal.
    fn sender(&self, peer: &[u8; 32]) -> Result<ChannelSender, SendError> {
        let state = self.state();
        if state.stopped {
            return Err(SendError::Closed);
        }
        let link = state.links.iter().find(|(linked, _)| linked == peer);
        link.map(|(_, sender)| sender.clone())
            .ok_or(SendError::Refused)
    }

    /// Reads or updates the dial state of `peer`, which becomes the last used.
    fn page<T>(&self, peer: [u8; 32], with: impl FnOnce(&mut Page) -> T) -> T {
        let mut state = self.state();
        let held = state.book.iter().position(|page| page.peer == peer);
        let mut page = held
            .and_then(|at| state.book.remove(at))
            .unwrap_or_else(|| Page {
                peer,
                epoch: 0,
                scan: ScanEpoch::new(),
            });
        let value = with(&mut page);
        if state.book.len() == BOOK {
            state.book.pop_front();
        }
        state.book.push_back(page);
        value
    }

    #[cfg(test)]
    fn linked(&self) -> Vec<[u8; 32]> {
        self.state().links.iter().map(|(peer, _)| *peer).collect()
    }
}

/// The dialer's side of the desk.
#[cfg_attr(not(test), expect(dead_code, reason = "D2 dials over the desk"))]
impl DeskHandle {
    /// Links `peer` for as long as the claim is held; never refused. A claimed key
    /// comes before the places, so a claim may take the link of the last of them.
    pub(in crate::startup::role) fn claim(&self, peer: PeerKey) -> DeskClaim {
        let peer = *peer.as_bytes();
        {
            let mut state = self.state();
            match state.claims.iter_mut().find(|claim| claim.peer == peer) {
                Some(claim) => claim.holders += 1,
                None => state.claims.push(Claim {
                    peer,
                    holders: 1,
                    answers: None,
                }),
            }
        }
        self.shared.changed.notify_one();
        DeskClaim {
            desk: self.clone(),
            peer,
        }
    }
}

/// One dialer's hold on the link of a key, released on drop.
pub(in crate::startup::role) struct DeskClaim {
    desk: DeskHandle,
    peer: [u8; 32],
}

#[cfg_attr(not(test), expect(dead_code, reason = "D2 dials over the desk"))]
impl DeskClaim {
    /// A punch link for one dialer, with a fresh Answer queue; an earlier link of
    /// the key reads as closed.
    pub(in crate::startup::role) fn link(&self) -> DeskLink {
        let (queue, answers) = mpsc::channel(QUEUE);
        let mut state = self.desk.state();
        let listening = (!state.stopped).then_some(queue);
        if let Some(claim) = state.claims.iter_mut().find(|c| c.peer == self.peer) {
            claim.answers = listening;
        }
        drop(state);
        DeskLink {
            desk: self.desk.clone(),
            peer: self.peer,
            answers,
        }
    }
}

impl Drop for DeskClaim {
    fn drop(&mut self) {
        let mut state = self.desk.state();
        if let Some(at) = state.claims.iter().position(|c| c.peer == self.peer) {
            state.claims[at].holders -= 1;
            if state.claims[at].holders == 0 {
                state.claims.remove(at);
            }
        }
        drop(state);
        self.desk.shared.changed.notify_one();
    }
}

/// A dialer's punch link over the desk: it sends over the registration of the key
/// and receives the Answers only.
pub(in crate::startup::role) struct DeskLink {
    desk: DeskHandle,
    peer: [u8; 32],
    answers: mpsc::Receiver<Vec<u8>>,
}

#[cfg_attr(not(test), expect(dead_code, reason = "D2 dials over the desk"))]
impl DeskLink {
    /// The epoch of the next punch attempt with this key; it rises across links.
    pub(in crate::startup::role) fn next_epoch(&self) -> u32 {
        self.desk.page(self.peer, |page| {
            page.epoch = page.epoch.wrapping_add(1);
            page.epoch
        })
    }

    /// The scan state of this key, shared by its links.
    pub(in crate::startup::role) fn scan_epoch(&self) -> ScanEpoch {
        self.desk.page(self.peer, |page| page.scan.clone())
    }
}

impl PunchLink for DeskLink {
    async fn send(&self, message: &PunchMessage, budget: Duration) -> Result<(), SendError> {
        let bytes = punch::encode(message).ok_or(SendError::Closed)?;
        self.send_raw(&bytes, budget).await
    }

    async fn send_raw(&self, bytes: &[u8], budget: Duration) -> Result<(), SendError> {
        let sender = self.desk.sender(&self.peer)?;
        sender.send(bytes, budget).await
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.answers.recv().await
    }
}

/// Closes the queues as the owner task is dropped.
struct Stop(DeskHandle);

impl Drop for Stop {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.stopped = true;
        state.links.clear();
        for claim in &mut state.claims {
            claim.answers = None;
        }
    }
}

/// One open registration: its pump and its responder.
struct Link {
    peer: [u8; 32],
    serve: Pin<Box<dyn Future<Output = ()> + Send>>,
}

/// The responder's side of one link.
struct WorkerLink {
    sender: ChannelSender,
    inbound: mpsc::Receiver<Vec<u8>>,
}

impl PunchLink for WorkerLink {
    async fn send(&self, message: &PunchMessage, budget: Duration) -> Result<(), SendError> {
        let bytes = punch::encode(message).ok_or(SendError::Closed)?;
        self.sender.send(&bytes, budget).await
    }

    async fn send_raw(&self, bytes: &[u8], budget: Duration) -> Result<(), SendError> {
        self.sender.send(bytes, budget).await
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.inbound.recv().await
    }
}

/// The keys to link: the claimed ones, then the places, each once, at most 16.
fn wanted(claimed: &[[u8; 32]], places: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut wanted: Vec<[u8; 32]> = Vec::with_capacity(MAX_LINKS);
    for peer in claimed.iter().chain(places) {
        if wanted.len() < MAX_LINKS && !wanted.contains(peer) {
            wanted.push(*peer);
        }
    }
    wanted
}

/// Where a datagram of a link goes.
#[derive(Debug, PartialEq, Eq)]
enum Queue {
    Worker,
    Claim,
}

/// An Offer of either exchange is the responder's and an Answer the claim's;
/// anything else is dropped.
fn route(raw: &[u8]) -> Option<Queue> {
    if let Some(message) = spray::decode(raw) {
        return match message.kind {
            spray::Kind::Offer => Some(Queue::Worker),
            spray::Kind::Answer => Some(Queue::Claim),
            spray::Kind::Hit => None,
        };
    }
    Some(match punch::decode(raw)?.kind {
        Kind::Offer => Queue::Worker,
        Kind::Answer => Queue::Claim,
    })
}

/// Reads one registration and routes its datagrams until it is revoked or closed.
async fn pump(
    desk: DeskHandle,
    peer: [u8; 32],
    mut datagrams: PeerDatagrams,
    worker: mpsc::Sender<Vec<u8>>,
) {
    while let Ok(raw) = datagrams.recv().await {
        match route(&raw) {
            Some(Queue::Worker) => {
                let _ = worker.try_send(raw);
            }
            Some(Queue::Claim) => desk.answer(&peer, raw),
            None => {}
        }
    }
}

/// Polls every link until one ends, then removes it and its registration. Pending
/// while none ends; at most 16 are polled.
async fn drive(desk: &DeskHandle, links: &mut Vec<Link>) {
    let ended = poll_fn(|context| {
        for (at, link) in links.iter_mut().enumerate() {
            if link.serve.as_mut().poll(context).is_ready() {
                return Poll::Ready(at);
            }
        }
        Poll::Pending
    })
    .await;
    let link = links.swap_remove(ended);
    desk.state().links.retain(|(peer, _)| *peer != link.peer);
}

#[cfg(test)]
#[path = "desk_tests.rs"]
mod tests;
