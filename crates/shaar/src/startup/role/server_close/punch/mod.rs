//! The leaf L4 punch responder: answers authenticated punch offers from
//! allowlisted peers over the retained Yggdrasil bridge and runs the bounded,
//! rate-limited probe bursts itself (Finding 1): bursts live inside the
//! responder task, capped by [`punch::BURST_CONCURRENCY_CAP`] and rate-limited
//! per peer by [`punch::BURST_MIN_INTERVAL`], so the accept loop never runs
//! one. Present only for relay-less compositions, where the punch desk owns the
//! control registrations; with relay fields the server behavior is unchanged.

mod book;
mod desk;

pub(in crate::startup) use book::{Offer, TrialBook};
pub(in crate::startup) use desk::{DeskClaim, DeskHandle, DeskLink};

use std::future::poll_fn;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use futures::future::{Either, Ready, ready, select_all};
use futures::{StreamExt, stream::FuturesUnordered};
use iroh_base::PublicKey;
use tokio::sync::mpsc;

use super::spray::{Ground, Memory, Pace, Real, Spray};
use crate::config::address_scope::only_private;
use crate::identity::{Identity, PeerKey};
use crate::network::observe::SinkContext;
use crate::network::signaling::punch::{
    self, Kind, OfferBatch, PunchLink, PunchMessage, SendError,
};
use crate::network::signaling::spray::{Agreement, HardRight, KnownNodes, Role};
use crate::network::{Allowlist, Handover, HitSink, Limits};
use crate::startup::facade::WorkLane;
use crate::startup::role::client::route_link::TrialKit;
use crate::startup::role::server::ServerParts;

/// Bounded batch backlog; a full channel skips the batch, never queues
/// without bound.
const BATCH_CHANNEL_CAPACITY: usize = 4;

/// Injected candidates per server native port, so concurrent role tests never share a seam.
#[cfg(test)]
static PUNCH_CANDIDATES_FOR_TESTS: std::sync::Mutex<Vec<(u16, Vec<SocketAddr>)>> =
    std::sync::Mutex::new(Vec::new());

/// Test seam: injects the externally mapped candidates an Answer should carry for the server
/// bound to `port`; the exchange and probes stay production code. Set it after the bind.
#[cfg(test)]
pub(crate) fn set_punch_candidates_for_tests(port: u16, candidates: Vec<SocketAddr>) {
    let mut seams = PUNCH_CANDIDATES_FOR_TESTS
        .lock()
        .expect("punch test candidates lock");
    seams.retain(|(bound, _)| *bound != port);
    seams.push((port, candidates));
}

/// Native endpoints take the ports of one fixed set (leaf SET-1b), so Servers of different cases
/// share ports: a newly bound endpoint drops what was injected for an earlier holder of its port.
#[cfg(test)]
pub(crate) fn forget_punch_candidates_for_tests(port: u16) {
    PUNCH_CANDIDATES_FOR_TESTS
        .lock()
        .expect("punch test candidates lock")
        .retain(|(bound, _)| *bound != port);
}

#[cfg(test)]
pub(crate) fn punch_candidates_for_tests(port: u16) -> Option<Vec<SocketAddr>> {
    PUNCH_CANDIDATES_FOR_TESTS
        .lock()
        .expect("punch test candidates lock")
        .iter()
        .find(|(bound, _)| *bound == port)
        .map(|(_, candidates)| candidates.clone())
}

/// Test seam (Finding 4): opt-in, per-port capture registry for the
/// production `HitSink` clones that `spawn_responders` builds. A test requests
/// its server's native port BEFORE the first `ServerRole::run` poll; only
/// requested ports are captured, a port holds at most one entry, and
/// `take_production_hit_sink_for_tests` removes the captured item. Parallel
/// tests therefore never overwrite each other and unrelated role tests never
/// retain a closed role's channel sender. The production receiver stays
/// installed in `ServerParts::hits`.
#[cfg(test)]
static CAPTURED_HIT_SINKS_FOR_TESTS: std::sync::Mutex<Vec<(u16, Option<HitSink>)>> =
    std::sync::Mutex::new(Vec::new());

/// Test seam: opts the server native `port` into capture of the production
/// `HitSink` that `spawn_responders` will build; idempotent, and capture never
/// happens without this request.
#[cfg(test)]
pub(crate) fn request_production_hit_sink_capture_for_tests(port: u16) {
    let mut captures = CAPTURED_HIT_SINKS_FOR_TESTS
        .lock()
        .expect("production hit sink capture lock");
    if !captures.iter().any(|(bound, _)| *bound == port) {
        captures.push((port, None));
    }
}

/// Test seam: takes (and removes) the production `HitSink` that
/// `spawn_responders` built for the server bound to `port`; `None` before the
/// responders of that server ran. Driving THIS sink drives the real
/// production receiver; a local `Handover` never takes its place.
#[cfg(test)]
pub(crate) fn take_production_hit_sink_for_tests(port: u16) -> Option<HitSink> {
    let mut captures = CAPTURED_HIT_SINKS_FOR_TESTS
        .lock()
        .expect("production hit sink capture lock");
    let index = captures.iter().position(|(bound, _)| *bound == port)?;
    let captured = captures[index].1.take();
    if captured.is_some() {
        captures.remove(index);
    }
    captured
}

/// Builds the candidate provider of the spawned responder: what the Answer to an Offer names.
pub(super) fn candidate_provider(
    local: SocketAddr,
    resources: crate::startup::resources::SharedResources,
) -> impl Fn(&[SocketAddr]) -> Vec<SocketAddr> + Clone + Send + 'static {
    move |offered| {
        #[cfg(test)]
        if let Some(candidates) = punch_candidates_for_tests(local.port()) {
            return candidates;
        }
        resources.answer_candidates(local, offered)
    }
}

/// Starts the responder of the composition (Yggdrasil without a pinned relay, the carrier with one)
/// together with the channel on which the sessions of birthday-trial hits reach the accept loop
/// (leaf BDAY-2c-2). The pool of those sessions is the already-bound pool of the live native
/// endpoint (B1). Without a responder the sink is dropped and the loop disables its hit arm.
pub(in crate::startup::role) fn spawn_responders(
    parts: &mut ServerParts,
    identity: &Identity,
    allowlist: &crate::network::Allowlist,
    limits: Limits,
    settings: crate::ConnectionSettings,
) {
    // Live-role invariant (B1): the hit sessions of the composition share the already-bound
    // admission pool of the live native endpoint. A second pool here would let hits through past
    // the role's real capacity, so a live server without its endpoint fails loudly instead.
    // The handover holds a clone of the ROLE's own live allowlist (the
    // same allocation the dispatcher ingress authenticates against), so the
    // hit endpoints it binds never rebuild a separate storage per open.
    let pool = parts
        .endpoint
        .as_ref()
        .expect("the live server holds its native endpoint in its parts")
        .admission_slots();
    let handover =
        Handover::with_allowlist(identity, allowlist.clone(), limits, pool).with_settings(settings);
    // Leaf L4a: when a control context is attached, the hit endpoints it binds
    // admit control handshakes too; their connections reach the accept loop
    // through `hit_controls`.
    let handover = match &parts.control {
        Some(control) => handover.with_control(control.clone()),
        None => handover,
    };
    let (sink, hits, hit_controls) = HitSink::channel_with_control(handover);
    parts.hits = Some(hits);
    parts.hit_controls = Some(hit_controls);
    parts.hits_down = false;
    parts.hit_controls_down = false;
    #[cfg(test)]
    {
        let port = parts
            .endpoint
            .as_ref()
            .expect("the live server holds its native endpoint in its parts")
            .local_addr()
            .port();
        // Only requested ports are captured (Finding 4); an unrequested sink
        // is never retained and simply moves into the responder.
        let mut captures = CAPTURED_HIT_SINKS_FOR_TESTS
            .lock()
            .expect("production hit sink capture lock");
        if let Some(entry) = captures.iter_mut().find(|(bound, _)| *bound == port) {
            entry.1 = Some(sink.clone());
        }
    }
    if parts.relay_addr.is_none() {
        let own = *PeerKey::of(identity).as_bytes();
        spawn_responder(parts, allowlist, Some(sink), own);
        if let Some(desk) = &parts.desk
            && let Some(kit) = TrialKit::of(parts, identity, allowlist, limits, settings)
        {
            desk.arm(kit);
        }
    } else {
        super::carrier_punch::spawn_carrier_responder(parts, allowlist, Some(sink));
    }
}

/// Silences what a responder does for its one peer while that key is not Active
/// in the live table: datagrams in and out, and the birthday trial. Each check is
/// one synchronous table read, never held across an await.
pub(super) struct Gated<T> {
    inner: T,
    allowlist: Allowlist,
    peer: [u8; 32],
}

impl<T> Gated<T> {
    pub(super) fn new(inner: T, allowlist: Allowlist, peer: [u8; 32]) -> Self {
        Self {
            inner,
            allowlist,
            peer,
        }
    }

    fn admits(&self) -> bool {
        self.allowlist.contains_bytes(&self.peer)
    }

    /// A trial that does nothing when the key is not Active as it starts.
    fn trial(
        &self,
        run: Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        let (allowlist, peer) = (self.allowlist.clone(), self.peer);
        Box::pin(async move {
            if allowlist.contains_bytes(&peer) {
                run.await;
            }
        })
    }
}

/// A refused send reads as transient, so the worker lives on and the key is
/// served again once it is Active.
impl<L: PunchLink + Send + Sync> PunchLink for Gated<L> {
    async fn send(&self, message: &PunchMessage, budget: Duration) -> Result<(), SendError> {
        if !self.admits() {
            return Err(SendError::Refused);
        }
        self.inner.send(message, budget).await
    }

    async fn send_raw(&self, bytes: &[u8], budget: Duration) -> Result<(), SendError> {
        if !self.admits() {
            return Err(SendError::Refused);
        }
        self.inner.send_raw(bytes, budget).await
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        loop {
            let raw = self.inner.recv_raw().await?;
            if self.admits() {
                return Some(raw);
            }
        }
    }
}

impl<G: Ground> Ground for Gated<G> {
    type Port = G::Port;

    fn role(&self) -> Option<Role> {
        self.inner.role()
    }

    fn open(
        &mut self,
    ) -> impl std::future::Future<Output = Option<(G::Port, SocketAddrV4)>> + Send {
        self.inner.open()
    }

    fn run(
        &self,
        agreement: Agreement,
        port: G::Port,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>> {
        self.trial(self.inner.run(agreement, port))
    }

    fn admitted(&self) -> bool {
        self.admits()
    }

    fn contest(&self, peer: [u8; 32], book: bool) -> Option<&'static str> {
        self.inner.contest(peer, book)
    }

    fn public_ip(&self) -> Option<std::net::Ipv4Addr> {
        self.inner.public_ip()
    }

    fn answer_right(&self, peer: [u8; 32]) -> Option<HardRight> {
        self.inner.answer_right(peer)
    }

    fn run_hard(
        &self,
        agreement: Agreement,
        peer: [u8; 32],
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>> {
        self.trial(self.inner.run_hard(agreement, peer))
    }
}

/// `burst` for the batches whose peer is still Active as they leave the queue.
fn rechecked<F, Fut>(
    allowlist: Allowlist,
    burst: F,
) -> impl Fn(OfferBatch) -> Either<Fut, Ready<()>>
where
    F: Fn(OfferBatch) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    move |batch| {
        if allowlist.contains_bytes(&batch.peer) {
            Either::Left(burst(batch))
        } else {
            Either::Right(ready(()))
        }
    }
}

/// Starts the punch desk when the composition is relay-less and retained a
/// Yggdrasil bridge; otherwise a no-op. It also starts with no key in a place: a
/// claim or a later change of the table links one.
fn spawn_responder(
    parts: &mut ServerParts,
    allowlist: &crate::network::Allowlist,
    sink: Option<HitSink>,
    own: [u8; 32],
) {
    // A composition with a desk retained its bridge.
    let Some(desk) = parts.desk.clone() else {
        return;
    };
    let Some(bridge) = parts.resources.ygg_bridge() else {
        // Closing: no owner will run, so claims end now.
        desk.stop();
        return;
    };
    let local = parts
        .endpoint
        .as_ref()
        .expect("server holds the native endpoint while live")
        .local_addr();
    let provider = candidate_provider(local, parts.resources.clone());
    let pairs = Some((desk.book(), own));
    let ground = real_ground(sink, parts.resources.clone(), parts.nodes.clone(), pairs);
    // Slotless probe capability (Finding 3): a cloneable handle over the same
    // native socket — no admission slot, no allowlist, no `Session` built;
    // the accept loop keeps exclusive `&mut` ownership of the endpoint.
    let probes = parts
        .endpoint
        .as_ref()
        .expect("server holds the native endpoint while live")
        .probe_handle();
    let burst = move |batch| probe_batch(probes.clone(), batch);
    let members = allowlist.clone();
    let context = SinkContext::capture();
    let task = tokio::spawn(context.wrap_gated(
        desk.run(bridge, members, provider, ground, burst),
        WorkLane::Worker,
    ));
    parts.punch_task = Some(task);
}

/// The production burst of one batch: a sequential probe burst through the probe
/// handle (the responder is aborted and joined before the composition closes the
/// endpoint).
async fn probe_batch(probes: crate::network::ProbeHandle, batch: OfferBatch) {
    let Ok(peer) = PublicKey::from_bytes(&batch.peer) else {
        return;
    };
    punch::probe_burst(&probes, peer, &batch.candidates, batch.burst, "server").await;
}

/// The production trial of one peer.
fn real_ground(
    sink: Option<HitSink>,
    resources: crate::startup::resources::SharedResources,
    nodes: KnownNodes,
    pairs: Option<(TrialBook, [u8; 32])>,
) -> impl Fn(PublicKey) -> Real + Send + 'static {
    move |peer| Real {
        sink: sink.clone(),
        resources: resources.clone(),
        nodes: nodes.clone(),
        peer,
        pairs: pairs.clone(),
    }
}

/// The punch responder of the carrier: one worker per link together with the burst
/// loop. The Yggdrasil responder is the desk's.
pub(super) async fn drive_links<L, P>(
    channels: Vec<([u8; 32], L)>,
    provider: P,
    probes: crate::network::ProbeHandle,
    sink: Option<HitSink>,
    resources: crate::startup::resources::SharedResources,
    nodes: KnownNodes,
    members: Allowlist,
) where
    L: PunchLink + Send + Sync + 'static,
    P: Fn(&[SocketAddr]) -> Vec<SocketAddr> + Clone + Send + 'static,
{
    let burst = move |batch| probe_batch(probes.clone(), batch);
    let ground = real_ground(sink, resources, nodes, None);
    drive_workers(channels, provider, members, ground, burst).await;
}

/// The responder of one peer, with its link and its trial gated by `members`; it
/// goes on from `memory`.
fn responder<L, P, G>(
    peer: [u8; 32],
    provider: P,
    batches: mpsc::Sender<OfferBatch>,
    link: L,
    ground: G,
    members: &Allowlist,
    memory: Memory,
) -> impl std::future::Future<Output = ()> + use<L, P, G>
where
    L: PunchLink + Send + Sync,
    P: Fn(&[SocketAddr]) -> Vec<SocketAddr> + Send,
    G: Ground,
{
    serve_peer_with(
        peer,
        provider,
        batches,
        Gated::new(link, members.clone(), peer),
        Some(Spray::recalling(
            Gated::new(ground, members.clone(), peer),
            memory,
        )),
    )
}

/// The workers and the burst loop of [`drive_links`], with every link, trial and
/// queued burst gated by `members`; `ground` gives the trial of one peer and
/// `burst` probes. The future ends when EVERY worker has ended AND the burst loop
/// has ended (the burst loop ends once every worker dropped its batch sender).
pub(super) async fn drive_workers<L, P, G, F, Fut>(
    channels: Vec<([u8; 32], L)>,
    provider: P,
    members: Allowlist,
    ground: impl Fn(PublicKey) -> G,
    burst: F,
) where
    L: PunchLink + Send + Sync + 'static,
    P: Fn(&[SocketAddr]) -> Vec<SocketAddr> + Clone + Send + 'static,
    G: Ground,
    F: Fn(OfferBatch) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (batches, batch_rx) = mpsc::channel::<OfferBatch>(BATCH_CHANNEL_CAPACITY);
    // One owned worker per channel, driven concurrently together with the burst loop.
    let mut items: Vec<Pin<Box<dyn std::future::Future<Output = ()> + Send>>> = channels
        .into_iter()
        .filter_map(|(peer, channel)| {
            // Fail closed (B1): a channel whose bytes are not a valid key serves punches but no
            // birthday trial, so the easy side can never accept an unbound identity.
            let key = match PublicKey::from_bytes(&peer) {
                Ok(key) => key,
                Err(_) => return None,
            };
            Some(Box::pin(responder(
                peer,
                provider.clone(),
                batches.clone(),
                channel,
                ground(key),
                &members,
                Memory::default(),
            ))
                as Pin<Box<dyn std::future::Future<Output = ()> + Send>>)
        })
        .collect();
    let burst = rechecked(members.clone(), burst);
    items.push(Box::pin(run_batches(batch_rx, burst)));
    loop {
        if items.len() == 1 {
            // Only the burst loop remains: every worker ended, so drop
            // the last batch sender; the loop drains the channel and
            // ends (channel end also drops in-flight bursts).
            drop(batches);
            items.pop().expect("burst loop present").await;
            return;
        }
        let (_, _, rest) = select_all(items).await;
        items = rest;
    }
}

/// Serves one peer channel: decodes offers, answers with the provider's
/// candidates, and forwards at most one batch per peer per
/// [`punch::BURST_MIN_INTERVAL`] (Finding 1a). Offer candidates are
/// probe-gated (`probed_candidates`, Finding 2) before the batch
/// decision; the Answer still carries the provider's own candidates
/// regardless of what the peer offered. Offers INSIDE the interval are
/// STILL ANSWERED — only the burst handover is suppressed. Malformed or
/// hostile input is silently discarded; a closed link ends the worker (peer
/// punching disabled), while a refused Answer is left to the peer's next Offer
/// copy. The batch is handed over once the carrier has taken the Answer, not
/// once the peer has acknowledged it.
#[cfg(test)]
async fn serve_peer<L, P>(
    peer: [u8; 32],
    provider: P,
    batches: mpsc::Sender<OfferBatch>,
    channel: L,
) where
    L: PunchLink + Send,
    P: Fn(&[SocketAddr]) -> Vec<SocketAddr> + Send,
{
    serve_peer_with(peer, provider, batches, channel, None::<Spray<Real>>).await;
}

/// [`serve_peer`] with the birthday trial (leaf BDAY-1b): a datagram of the trial is handled by
/// `spray` first, anything else is read as a punch message as before.
pub(super) async fn serve_peer_with<L, P, G>(
    peer: [u8; 32],
    provider: P,
    batches: mpsc::Sender<OfferBatch>,
    mut channel: L,
    mut spray: Option<Spray<G>>,
) where
    L: PunchLink + Send,
    P: Fn(&[SocketAddr]) -> Vec<SocketAddr> + Send,
    G: Ground,
{
    // The burst and walk state of this peer: the trial's memory, so that a key
    // linked again goes on from it.
    let memory = spray.as_ref().map(Spray::memory).unwrap_or_default();
    loop {
        let Some(raw) = channel.recv_raw().await else {
            // Link died: this peer's punching is disabled.
            return;
        };
        if let Some(spray) = spray.as_mut()
            && spray.handle(&raw, peer, &mut channel).await
        {
            continue;
        }
        // Malformed, hostile or Answer-kind datagrams: silently discarded.
        let Some(offer) = punch::decode(&raw) else {
            continue;
        };
        if offer.kind != Kind::Offer {
            continue;
        }
        let candidates = provider(&offer.candidates);
        // Nothing to answer: skip without touching the epoch state.
        if candidates.is_empty() {
            punch::trace_offer(offer.candidates.len(), "none");
            continue;
        }
        punch::trace_ports("server", &candidates, &offer.candidates);
        let answer = PunchMessage {
            kind: Kind::Answer,
            epoch: offer.epoch,
            candidates: candidates.clone(),
        };
        // Probe-gate the peer-claimed candidates (Finding 2); the Answer
        // always carries the provider's own candidates unfiltered.
        let batch_candidates = punch::probed_candidates(&offer.candidates);
        let mut sending = std::pin::pin!(channel.send(&answer, punch::EXCHANGE_BUDGET));
        // The first poll gives the Answer to the carrier. The send ends only
        // when the peer's carrier has it, so a flight started then comes after
        // the peer's and meets a closed mapping (issue 958). A refusal known
        // at once spends nothing; a later one may still have been delivered.
        let first = poll_fn(|cx| Poll::Ready(sending.as_mut().poll(cx))).await;
        if !matches!(first, Poll::Ready(Err(_))) {
            hand_over(
                &mut memory.lock().pace,
                peer,
                offer.epoch,
                batch_candidates,
                &batches,
            );
        }
        let sent = match first {
            Poll::Ready(sent) => sent,
            Poll::Pending => sending.await,
        };
        match sent {
            Ok(()) => punch::trace_offer(offer.candidates.len(), "sent"),
            // Transient: the next Offer copy is answered again.
            Err(SendError::Refused) => punch::trace_offer(offer.candidates.len(), "refused"),
            Err(SendError::Closed) => return,
        }
    }
}

/// One burst per peer per [`punch::BURST_MIN_INTERVAL`] (Finding 1a); a full
/// channel skips the batch. Special-range offers start no batch (nothing safe to
/// probe), but they still reset the epoch tracking. Walk budget (leaf BURST-1): a
/// walk of the next slice of the peer's port set costs megabytes of uplink, so it
/// runs once per [`punch::WALK_MIN_INTERVAL`] and at most
/// [`punch::WALKS_PER_RUN`] times; the bursts in between probe the offered
/// candidates only. An Offer of a peer that knows no outer address yet names private
/// addresses alone: its burst keeps an interval of its own and spends no walk, so
/// that the public address of the next Offer is probed at once.
fn hand_over(
    pace: &mut Pace,
    peer: [u8; 32],
    epoch: u32,
    candidates: Vec<SocketAddr>,
    batches: &mpsc::Sender<OfferBatch>,
) {
    if pace.last_epoch == Some(epoch) {
        // The retries of one epoch start one burst only.
        return;
    }
    let private = only_private(&candidates);
    let last = if private {
        &mut pace.last_private
    } else {
        &mut pace.last_batch
    };
    // The tokio (pausable) monotonic clock.
    let early = last.is_some_and(|started| started.elapsed() < punch::BURST_MIN_INTERVAL);
    // A suppressed burst still tracks the epoch.
    pace.last_epoch = Some(epoch);
    if candidates.is_empty() || early {
        return;
    }
    // Stamp BEFORE the handover: at most one burst per interval per peer, even
    // when the channel is full and the batch is skipped.
    let now = tokio::time::Instant::now();
    *last = Some(now);
    // Number 0 walks nothing; like the stamp above, a walk slot is spent here.
    let walk = !private
        && pace.walks < punch::WALKS_PER_RUN
        && pace
            .last_walk
            .is_none_or(|at| at.elapsed() >= punch::WALK_MIN_INTERVAL);
    if walk {
        pace.walks += 1;
        pace.last_walk = Some(now);
    }
    let _ = batches.try_send(OfferBatch {
        peer,
        candidates,
        burst: if walk { pace.walks } else { 0 },
    });
}

/// Consumes bounded probe batches and runs at most
/// [`punch::BURST_CONCURRENCY_CAP`] bursts concurrently (Finding 1c). The
/// receiver end lives inside the responder task, so the accept loop never
/// runs a burst; the recv-arm select guard gives backpressure (at cap, only
/// completions are reaped). When the channel ends (every worker dropped its
/// sender) the loop breaks and the `FuturesUnordered` is DROPPED: dropping
/// cancels in-flight burst futures, which is safe because production bursts
/// are self-bounded by the per-candidate `punch::PROBE_SLICE` slices anyway
/// and close aborts the whole responder task with a bounded join (Finding
/// 1c).
async fn run_batches<F, Fut>(mut batches: mpsc::Receiver<OfferBatch>, burst: F)
where
    F: Fn(OfferBatch) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut running: FuturesUnordered<Pin<Box<dyn std::future::Future<Output = ()> + Send>>> =
        FuturesUnordered::new();
    loop {
        tokio::select! {
            batch = batches.recv(), if running.len() < punch::BURST_CONCURRENCY_CAP => {
                match batch {
                    Some(batch) => running.push(Box::pin(burst(batch))),
                    None => break,
                }
            }
            _ = running.next(), if !running.is_empty() => {}
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod trial_tests;
