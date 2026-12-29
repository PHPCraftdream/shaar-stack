//! The punch desk (leaf PDN-2 D1): the one owner of the Yggdrasil control
//! registrations of a relay-less composition. It links the keys that dialers
//! claim, then the keys of the fallback places, at most 16 in all, and routes
//! each datagram of a link by its kind: an Offer to the responder of that key,
//! an Answer to the key's claim. It follows the live table (leaf L3c-2): the
//! places as they are now, and a responder only while its key is Active.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use iroh_base::PublicKey;
use shaar_ygg::{PeerDatagrams, YggBridge};
use tokio::sync::{Notify, mpsc};

use super::super::spray::{Ground, Memory};
use super::{BATCH_CHANNEL_CAPACITY, TrialBook, rechecked, responder, run_batches};
use crate::identity::PeerKey;
use crate::network::observe::{self, SignalLog};
use crate::network::signaling::punch::{
    self, ChannelSender, Kind, OfferBatch, PunchChannel, PunchLink, PunchMessage, ScanEpoch,
    SendError,
};
use crate::network::signaling::spray;
use crate::network::{Allowlist, FALLBACK_PLACES};
use crate::startup::role::client::route_link::{LaneTrials, TrialKit};
use crate::startup::role::client::spray::{Real, SprayDial};

/// The most links, the size of a bridge's control table.
const MAX_LINKS: usize = FALLBACK_PLACES;
/// Datagrams queued for the responder of a link, and for its claim; a full queue
/// drops, and the sender repeats its message.
const QUEUE: usize = 8;
/// Peers whose dial state is kept; the one used longest ago that is neither
/// claimed nor linked is dropped.
const BOOK: usize = 64;
/// The wait before the first timed retry of a key that is not linked; it doubles.
const RETRY_FIRST: Duration = Duration::from_secs(1);
/// Timed retries until every wanted key was linked again; a claim, its release
/// and each new dialer link retry besides.
const RETRIES: u32 = 5;

#[derive(Default)]
struct State {
    /// The claimed keys, the oldest claim first.
    claims: Vec<Claim>,
    /// The open registrations.
    links: Vec<Registration>,
    /// Dial and responder state that outlives a link, the least recently used first.
    book: VecDeque<Page>,
    /// No owner task will serve the desk any more.
    stopped: bool,
    /// Registrations that could not be opened, for the cases.
    #[cfg(test)]
    failures: usize,
}

impl State {
    /// Whether `peer` is claimed or linked.
    fn holds(&self, peer: &[u8; 32]) -> bool {
        self.claims.iter().any(|claim| claim.peer == *peer)
            || self.links.iter().any(|link| link.peer == *peer)
    }
}

struct Registration {
    peer: [u8; 32],
    sender: ChannelSender,
    /// The queue of the key's responder; `None` while none runs.
    offers: Option<mpsc::Sender<Vec<u8>>>,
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
    /// The responder's cooldown and burst pace.
    memory: Memory,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    changed: Notify,
    /// The trials of the composition's pairs, both directions.
    book: TrialBook,
    /// What a lane's trial needs; set with the responders.
    kit: OnceLock<TrialKit>,
}

/// The handle of one desk; clones share it. Its lock covers short state only and
/// is never held across an await.
#[derive(Clone, Default)]
pub(in crate::startup) struct DeskHandle {
    shared: Arc<Shared>,
}

impl DeskHandle {
    fn state(&self) -> MutexGuard<'_, State> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(in crate::startup) fn book(&self) -> TrialBook {
        self.shared.book.clone()
    }

    pub(in crate::startup::role) fn arm(&self, kit: TrialKit) {
        let _ = self.shared.kit.set(kit);
    }

    /// The owner task, run until it is aborted: it alone opens and closes the
    /// registrations and serves every link, following the places of `members`
    /// and each key's access. The queues close when the future is dropped, also
    /// before its first poll.
    pub(super) fn run<P, G, F, Fut>(
        self,
        bridge: Arc<YggBridge>,
        members: Allowlist,
        provider: P,
        ground: impl Fn(PublicKey) -> G,
        burst: F,
    ) -> impl Future<Output = ()>
    where
        P: Fn(&[SocketAddr]) -> Vec<SocketAddr> + Clone + Send + 'static,
        G: Ground,
        F: Fn(OfferBatch) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let stop = Stop(self.clone());
        let serve = self.serve(bridge, members, provider, ground, burst);
        async move {
            let _stop = stop;
            serve.await;
        }
    }

    async fn serve<P, G, F, Fut>(
        self,
        bridge: Arc<YggBridge>,
        members: Allowlist,
        provider: P,
        ground: impl Fn(PublicKey) -> G,
        burst: F,
    ) where
        P: Fn(&[SocketAddr]) -> Vec<SocketAddr> + Clone + Send + 'static,
        G: Ground,
        F: Fn(OfferBatch) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        // Subscribed before the first read of the places, so no change is missed.
        let mut changes = members.changes();
        let (batches, batch_rx) = mpsc::channel::<OfferBatch>(BATCH_CHANNEL_CAPACITY);
        // It never ends while `respond` holds `batches` here.
        let mut bursts = std::pin::pin!(run_batches(batch_rx, rechecked(members.clone(), burst)));
        // A new responder of a linked key; the key's page keeps what the last one knew.
        let respond = {
            let (desk, members) = (self.clone(), members.clone());
            move |peer: [u8; 32], key: PublicKey, sender: ChannelSender| -> Responder {
                let (queue, inbound) = mpsc::channel(QUEUE);
                desk.listen(&peer, Some(queue));
                let memory = desk.page(peer, |page| page.memory.clone());
                Box::pin(responder(
                    peer,
                    provider.clone(),
                    batches.clone(),
                    WorkerLink { sender, inbound },
                    ground(key),
                    &members,
                    memory,
                ))
            }
        };
        let mut links: Vec<Link> = Vec::with_capacity(MAX_LINKS);
        let mut retries = 0;
        loop {
            let places: Vec<[u8; 32]> = members.places().iter().map(|k| *k.as_bytes()).collect();
            let wanted = wanted(&self.claimed(), &places);
            // Close before open, so the bridge table never holds more than the wanted set.
            self.state()
                .links
                .retain(|link| wanted.contains(&link.peer));
            links.retain(|link| wanted.contains(&link.peer));
            // Dropping a responder aborts its trial; a claim keeps the link all the same.
            for link in &mut links {
                match (members.contains_bytes(&link.peer), link.worker.is_some()) {
                    (false, true) => {
                        link.worker = None;
                        self.listen(&link.peer, None);
                    }
                    (true, false) => {
                        link.worker = Some(respond(link.peer, link.key, link.sender.clone()));
                    }
                    _ => {}
                }
            }
            let mut failed = false;
            // One registration at a time: the bridge queues at most 16 requests.
            for &peer in &wanted {
                if links.iter().any(|link| link.peer == peer) {
                    continue;
                }
                let mut opening = std::pin::pin!(PunchChannel::open(&bridge, peer));
                let opened = loop {
                    tokio::select! {
                        opened = &mut opening => break opened,
                        () = drive(&self, &mut links) => {}
                        () = &mut bursts => return,
                    }
                };
                let (Ok(channel), Ok(key)) = (opened, PublicKey::from_bytes(&peer)) else {
                    failed = true;
                    #[cfg(test)]
                    {
                        self.state().failures += 1;
                    }
                    continue;
                };
                let (sender, datagrams) = channel.split();
                self.state().links.push(Registration {
                    peer,
                    sender: sender.clone(),
                    offers: None,
                });
                let worker = members
                    .contains_bytes(&peer)
                    .then(|| respond(peer, key, sender.clone()));
                let log = sender.log();
                links.push(Link {
                    peer,
                    key,
                    sender,
                    pump: Box::pin(pump(self.clone(), peer, datagrams, log)),
                    worker,
                });
            }
            if failed {
                observe::emit_str("shaar: punch registration unavailable");
            }
            loop {
                let missing = wanted.len() > links.len();
                if !missing {
                    retries = 0;
                }
                tokio::select! {
                    () = self.shared.changed.notified() => break,
                    Ok(()) = changes.changed() => break,
                    () = tokio::time::sleep(RETRY_FIRST * (1 << retries)),
                        if missing && retries < RETRIES =>
                    {
                        retries += 1;
                        break;
                    }
                    () = drive(&self, &mut links) => {}
                    () = &mut bursts => return,
                }
            }
        }
    }

    /// Closes the queues: no owner serves this desk any more.
    pub(in crate::startup::role) fn stop(&self) {
        let mut state = self.state();
        state.stopped = true;
        state.links.clear();
        for claim in &mut state.claims {
            claim.answers = None;
        }
    }

    fn claimed(&self) -> Vec<[u8; 32]> {
        self.state().claims.iter().map(|claim| claim.peer).collect()
    }

    /// Sets the Offer queue of the link of `peer`.
    fn listen(&self, peer: &[u8; 32], offers: Option<mpsc::Sender<Vec<u8>>>) {
        let mut state = self.state();
        if let Some(link) = state.links.iter_mut().find(|link| link.peer == *peer) {
            link.offers = offers;
        }
    }

    /// Queues an Offer for the responder of `peer`, if one runs.
    fn offer(&self, peer: &[u8; 32], raw: Vec<u8>) {
        let state = self.state();
        let link = state.links.iter().find(|link| link.peer == *peer);
        if let Some(queue) = link.and_then(|link| link.offers.as_ref()) {
            let _ = queue.try_send(raw);
        }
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
        let link = state.links.iter().find(|link| link.peer == *peer);
        link.map(|link| link.sender.clone())
            .ok_or(SendError::Refused)
    }

    /// Reads or updates the state of `peer`, which becomes the last used. The page
    /// of a claimed or linked key is never dropped.
    fn page<T>(&self, peer: [u8; 32], with: impl FnOnce(&mut Page) -> T) -> T {
        let mut state = self.state();
        let held = state.book.iter().position(|page| page.peer == peer);
        let mut page = held
            .and_then(|at| state.book.remove(at))
            .unwrap_or_else(|| Page {
                peer,
                epoch: 0,
                scan: ScanEpoch::new(),
                memory: Memory::default(),
            });
        let value = with(&mut page);
        if state.book.len() >= BOOK {
            let spare = state.book.iter().position(|old| !state.holds(&old.peer));
            if let Some(at) = spare {
                state.book.remove(at);
            }
        }
        state.book.push_back(page);
        value
    }

    #[cfg(test)]
    fn linked(&self) -> Vec<[u8; 32]> {
        self.state().links.iter().map(|link| link.peer).collect()
    }

    /// The linked keys that have a responder.
    #[cfg(test)]
    fn responding(&self) -> Vec<[u8; 32]> {
        let state = self.state();
        let with = state.links.iter().filter(|link| link.offers.is_some());
        with.map(|link| link.peer).collect()
    }

    #[cfg(test)]
    fn failures(&self) -> usize {
        self.state().failures
    }
}

/// The dialer's side of the desk.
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
            trials: LaneTrials::new(),
        }
    }
}

/// One dialer's hold on the link of a key, released on drop.
pub(in crate::startup) struct DeskClaim {
    desk: DeskHandle,
    peer: [u8; 32],
    /// The dial-side trials of this hold, ended with it.
    trials: LaneTrials,
}

impl DeskClaim {
    /// A punch link for one dialer, with a fresh Answer queue; an earlier link of
    /// the key reads as closed. A key whose registration failed is tried again.
    pub(in crate::startup::role) fn link(&self) -> DeskLink {
        let (queue, answers) = mpsc::channel(QUEUE);
        let mut state = self.desk.state();
        let listening = (!state.stopped).then_some(queue);
        if let Some(claim) = state.claims.iter_mut().find(|c| c.peer == self.peer) {
            claim.answers = listening;
        }
        drop(state);
        self.desk.shared.changed.notify_one();
        DeskLink {
            desk: self.desk.clone(),
            peer: self.peer,
            answers,
            trials: self.trials.clone(),
        }
    }

    pub(in crate::startup) fn trials(&self) -> LaneTrials {
        self.trials.clone()
    }
}

impl Drop for DeskClaim {
    fn drop(&mut self) {
        self.trials.abort();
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
pub(in crate::startup) struct DeskLink {
    desk: DeskHandle,
    peer: [u8; 32],
    answers: mpsc::Receiver<Vec<u8>>,
    trials: LaneTrials,
}

impl DeskLink {
    /// The birthday trial of a lane over this link; `None` before the responders started.
    pub(in crate::startup::role) fn spray(&self, peer: PublicKey) -> Option<SprayDial<Real>> {
        let kit = self.desk.shared.kit.get()?;
        Some(kit.dial(peer, self.desk.book(), self.trials.clone()))
    }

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

/// Closes the queues as the owner's future is dropped.
struct Stop(DeskHandle);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// The task of one responder.
type Responder = Pin<Box<dyn Future<Output = ()> + Send>>;

/// One open registration: its pump, and its responder, which a change of the
/// table drops while the claim goes on receiving.
struct Link {
    peer: [u8; 32],
    key: PublicKey,
    sender: ChannelSender,
    pump: Pin<Box<dyn Future<Output = ()> + Send>>,
    worker: Option<Responder>,
}

impl Link {
    /// Ready once the registration or the responder's send half is gone.
    fn poll(&mut self, context: &mut Context<'_>) -> Poll<()> {
        if self.pump.as_mut().poll(context).is_ready() {
            return Poll::Ready(());
        }
        match self.worker.as_mut() {
            Some(worker) => worker.as_mut().poll(context),
            None => Poll::Pending,
        }
    }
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
async fn pump(desk: DeskHandle, peer: [u8; 32], mut datagrams: PeerDatagrams, log: SignalLog) {
    while let Ok(raw) = datagrams.recv().await {
        log.received(&raw);
        match route(&raw) {
            Some(Queue::Worker) => desk.offer(&peer, raw),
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
            if link.poll(context).is_ready() {
                return Poll::Ready(at);
            }
        }
        Poll::Pending
    })
    .await;
    let link = links.swap_remove(ended);
    desk.state().links.retain(|held| held.peer != link.peer);
}

#[cfg(test)]
#[path = "desk_tests.rs"]
mod tests;
