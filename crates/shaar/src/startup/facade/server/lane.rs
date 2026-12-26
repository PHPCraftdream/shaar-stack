//! The destination lanes of a messenger peer: one lazily built lane per
//! distinct destination key, driven by one control task with a bounded open
//! queue and a separate stop signal.
//!
//! A Direct lane whose Client role ended on its own (the destination went
//! away) clears its handle and answers [`PeerError::PeerDown`] to the open
//! and every queued one (a session closed as denied answers
//! [`SdkError::AccessDenied`] instead); the next open rebuilds the lane,
//! so a destination that returns under the same key is reachable again. A key-only (attached)
//! lane needs no rebuild because its role dials a lost path again, at the latest
//! at the next open; its errors stay forwarding errors. A stop request of the
//! Server, also one through its control, ends every lane as a stop of the Peer
//! does.
//!
//! A lane leaves the map in two ways: `Peer::forget` retires and joins it, or
//! the last [`Claim`] of a lane that never got a handle or task drops it.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::task::Poll;
use std::time::Duration;

use iroh_base::EndpointId;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;

use super::attached::{AttachedClient, Search, no_route, unanswered, unfound_answer};
use crate::identity::Identity;
use crate::native_discovery::RecordError;
use crate::native_discovery::runtime::owner::{
    LOOKUP_BOUND, ResolveError, ResolvedAddresses, RuntimeError,
};
use crate::network::{ForwardError, NetworkError};
use crate::startup::facade::{
    Client, Network, OpenedStream, PeerKey, RunningClient, SdkError, StreamPath,
};
use crate::startup::resources::SharedResources;

mod handle;
pub(super) use handle::LaneHandle;
use handle::gone_error;

/// The first and the longest pause before a held resolver is asked again.
const BUSY_PAUSE: Duration = Duration::from_millis(20);
const BUSY_PAUSE_CAP: Duration = Duration::from_millis(500);

/// The most Open commands one lane queues before a later `connect` waits for
/// room. The queue is bounded so pending opens of one destination cannot grow
/// without limit; the stop signal is separate, so a full queue never delays
/// `Peer::request_stop`.
pub(super) const LANE_QUEUE: usize = 8;

/// Why a [`Peer`](super::Peer) refused a connect or could not resolve a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerError {
    /// A Direct Peer has no Mainline lookup for [`Peer::resolve`](super::Peer::resolve).
    NotComposed,
    /// The looked-up key has no published address record.
    NotFound,
    /// The address record lookup ended without an answer.
    LookupFailed,
    /// The destination peer could not be reached by this open.
    PeerDown,
    /// The Peer already holds as many distinct destination Clients as its limit.
    LimitReached {
        /// The limit this Peer was started with.
        limit: usize,
    },
}

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotComposed => f.write_str("a Direct Peer has no Mainline lookup"),
            Self::NotFound => f.write_str("no address record was found for the key"),
            Self::LookupFailed => f.write_str("the address record lookup failed"),
            Self::PeerDown => f.write_str("the destination peer could not be reached"),
            Self::LimitReached { limit } => {
                write!(
                    f,
                    "the Peer holds at most {limit} distinct destination Clients"
                )
            }
        }
    }
}

impl std::error::Error for PeerError {}

/// The registered destinations of a Peer, in registration order.
pub(super) struct Lanes {
    pub(super) by_key: HashMap<PeerKey, Arc<Lane>>,
    pub(super) order: Vec<Arc<Lane>>,
    /// The most destinations `by_key` takes.
    pub(super) limit: usize,
}

impl Lanes {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            by_key: HashMap::new(),
            order: Vec::new(),
            limit,
        }
    }

    /// The lane of `key`, registered under the limit. A full map first lets go of the lanes
    /// that ended for want of a record and whose caller did not stay to free them.
    pub(super) fn register(&mut self, key: PeerKey) -> Result<Arc<Lane>, SdkError> {
        if let Some(lane) = self.by_key.get(&key) {
            return Ok(Arc::clone(lane));
        }
        let limit = self.limit;
        if self.by_key.len() >= limit {
            self.by_key.retain(|_, lane| !lane.has_gone());
            self.order.retain(|lane| !lane.has_gone());
        }
        if self.by_key.len() >= limit {
            return Err(SdkError::Peer(PeerError::LimitReached { limit }));
        }
        let lane = Arc::new(Lane::new());
        self.by_key.insert(key, Arc::clone(&lane));
        self.order.push(Arc::clone(&lane));
        Ok(lane)
    }

    /// Drops `lane` from both maps, only while `key` still maps to that lane.
    fn remove(&mut self, key: PeerKey, lane: &Arc<Lane>) {
        if self
            .by_key
            .get(&key)
            .is_some_and(|held| Arc::ptr_eq(held, lane))
        {
            self.by_key.remove(&key);
            self.order
                .retain(|registered| !Arc::ptr_eq(registered, lane));
        }
    }
}

/// One `connect` or `forget` call's hold of a registered lane. Both keep their
/// clone only here, so the last call to leave a lane without a handle or task
/// frees its slot, also when that call is dropped at an await.
pub(super) struct Claim<'a> {
    lanes: &'a Mutex<Lanes>,
    key: PeerKey,
    /// `Some` until the drop.
    lane: Option<Arc<Lane>>,
}

impl<'a> Claim<'a> {
    /// Takes over `lane`, the clone just read from `lanes` for `key`.
    pub(super) fn new(lanes: &'a Mutex<Lanes>, key: PeerKey, lane: Arc<Lane>) -> Self {
        Self {
            lanes,
            key,
            lane: Some(lane),
        }
    }

    pub(super) fn lane(&self) -> &Arc<Lane> {
        self.lane.as_ref().expect("a claim holds its lane")
    }

    /// Frees the slot, unless the key already maps to another lane.
    pub(super) fn remove(&self) {
        self.lanes
            .lock()
            .expect("the peer lane map lock")
            .remove(self.key, self.lane());
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        // Declared after the guard, so this clone is released under the map
        // lock: two calls leaving together cannot both count each other.
        let Some(lane) = self.lane.take() else {
            return;
        };
        // Three holders: the two map entries and this claim.
        if Arc::strong_count(&lane) == 3 && lane.unused() {
            lanes.remove(self.key, &lane);
        }
    }
}

/// One destination: its built lane handle, the lock serializing builds and
/// retirement, the join of the lane task that owns the mutable Client handle,
/// the retirement mark and the test-only successful-build counter.
pub(super) struct Lane {
    handle: Mutex<Option<LaneHandle>>,
    pub(super) starting: tokio::sync::Mutex<()>,
    retired: AtomicBool,
    /// Retired by its own task: it found no record and no route.
    unfound: AtomicBool,
    pub(super) join: Mutex<Option<JoinHandle<Result<(), SdkError>>>>,
    /// The dialing Peer's key and this lane's destination key, for the probe
    /// only; the events carry redacted categories, never an address or cause.
    #[cfg(feature = "peer-probe")]
    probe: OnceLock<(PeerKey, PeerKey)>,
    #[cfg(test)]
    pub(super) builds: std::sync::atomic::AtomicUsize,
}

/// One queued open: the caller's answer channel.
pub(super) type OpenReply = oneshot::Sender<Result<OpenedStream, SdkError>>;

/// One destination lane's running client: a Direct Client or the live
/// Server's attached Client role for a key-only destination.
pub(super) enum LaneClient {
    Direct(RunningClient),
    Attached(AttachedClient),
}

impl LaneClient {
    /// The published denial evidence of this Direct Client generation.
    pub(super) fn direct_denial(&self) -> Option<Arc<AtomicBool>> {
        match self {
            Self::Direct(client) => Some(client.denial_evidence()),
            Self::Attached(_) => None,
        }
    }

    /// The path watch of a key-only lane; a Direct lane has none.
    pub(super) fn paths(&self) -> Option<watch::Receiver<Option<StreamPath>>> {
        match self {
            Self::Direct(_) => None,
            Self::Attached(client) => Some(client.paths()),
        }
    }

    async fn open(&mut self) -> Result<OpenedStream, SdkError> {
        match self {
            Self::Direct(client) => RunningClient::connect_with_path(client).await,
            Self::Attached(client) => AttachedClient::open(client).await,
        }
    }

    fn request_stop(&mut self) {
        match self {
            Self::Direct(client) => RunningClient::request_stop(client),
            Self::Attached(client) => AttachedClient::request_stop(client),
        }
    }

    async fn wait(&mut self) -> Result<(), SdkError> {
        match self {
            Self::Direct(client) => RunningClient::wait(client).await,
            Self::Attached(client) => AttachedClient::wait(client).await,
        }
    }
}

impl Lane {
    pub(super) fn new() -> Self {
        Self {
            handle: Mutex::new(None),
            starting: tokio::sync::Mutex::new(()),
            retired: AtomicBool::new(false),
            unfound: AtomicBool::new(false),
            join: Mutex::new(None),
            #[cfg(feature = "peer-probe")]
            probe: OnceLock::new(),
            #[cfg(test)]
            builds: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// The currently installed lane handle, cloned under the handle lock.
    pub(super) fn current(&self) -> Option<LaneHandle> {
        self.handle
            .lock()
            .expect("the peer lane handle lock")
            .clone()
    }

    /// Installs a freshly built lane handle, replacing any old one.
    pub(super) fn install(&self, handle: LaneHandle) {
        *self.handle.lock().expect("the peer lane handle lock") = Some(handle);
    }

    /// Asks the installed lane task, if any, to stop.
    pub(super) fn stop(&self) {
        if let Some(handle) = self.current() {
            let _ = handle.stop.send(true);
        }
    }

    /// Marks the lane as forgotten and asks its task to stop. No new open uses
    /// it; a builder that installs a handle later must see the mark and stop it.
    pub(super) fn retire(&self) {
        self.retired.store(true, Ordering::SeqCst);
        self.stop();
    }

    pub(super) fn is_retired(&self) -> bool {
        self.retired.load(Ordering::SeqCst)
    }

    /// Retires a lane that found neither a record nor a route: its destination place is free
    /// for another, and the next open of its key builds a new lane.
    pub(super) fn unfound(&self) {
        self.unfound.store(true, Ordering::SeqCst);
        self.retire();
    }

    pub(super) fn is_unfound(&self) -> bool {
        self.unfound.load(Ordering::SeqCst)
    }

    /// Remembers the dialing Peer and the destination, for the probe only.
    #[cfg(feature = "peer-probe")]
    pub(super) fn note_probe_keys(&self, caller: PeerKey, target: PeerKey) {
        let _ = self.probe.set((caller, target));
    }

    /// The remembered pair of keys, for the probe only.
    #[cfg(feature = "peer-probe")]
    fn probe_keys(&self) -> Option<(PeerKey, PeerKey)> {
        self.probe.get().copied()
    }

    /// Whether an unfound lane's task has ended, so that nothing is left to join.
    fn has_gone(&self) -> bool {
        let join = self.join.lock().expect("the peer lane join lock");
        self.is_unfound() && join.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Whether the lane has neither a handle nor a task.
    fn unused(&self) -> bool {
        self.current().is_none() && self.join.lock().expect("the peer lane join lock").is_none()
    }

    /// Joins the lane task, if any, in place: the join handle leaves the lane
    /// only once the task has ended, so a cancelled caller leaves it for the
    /// next one. A join handle keeps one waker: call this only while holding
    /// `starting`. cancel-safe: YES.
    pub(super) async fn joined(&self) -> Result<(), JoinError> {
        std::future::poll_fn(|cx| {
            let mut slot = self.join.lock().expect("the peer lane join lock");
            let Some(join) = slot.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let ended = std::task::ready!(Pin::new(join).poll(cx));
            *slot = None;
            Poll::Ready(ended.map(drop))
        })
        .await
    }
}

/// Whether a Direct-lane failure means the destination did not answer: only
/// the timeout, connection, handshake and native-path network failures.
/// Denials, key mismatches, a full pool, `Closed`, forwarding failures (an
/// attached role's errors included) and Peer or setup errors stay as they are.
pub(super) fn peer_down(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Network(
            NetworkError::Deadline
                | NetworkError::Connect { .. }
                | NetworkError::Handshake { .. }
                | NetworkError::NativePath { .. }
        )
    )
}

/// Whether an open error means the lane's client can no longer serve: its role
/// ended (`Closed`) and, for a Direct lane whose single session is gone, the
/// peer's close, its access denial or a lost path. An attached role re-dials
/// lazily, so only its `Closed` ends the lane; a stream failure never does.
fn session_gone(direct: bool, error: &SdkError) -> bool {
    match error {
        SdkError::Closed => true,
        SdkError::AccessDenied
        | SdkError::Forward(ForwardError::PeerClosed | ForwardError::PathUnavailable) => direct,
        _ => false,
    }
}

/// Builds and starts one Direct Client with a clone of the Peer identity. A stop
/// request of the Server cuts the start short with [`SdkError::Closed`].
/// cancel-safe: NO — as `Client::start`.
pub(super) async fn start_client(
    identity: &Identity,
    key: PeerKey,
    address: SocketAddr,
    server_stopped: watch::Receiver<bool>,
) -> Result<RunningClient, SdkError> {
    let client = Client::builder(identity.clone(), key)
        .server_address(address)
        .network(Network::Direct)
        .build()?;
    unless_stopped(server_stopped, client.start()).await?
}

/// What `work` gave, or [`SdkError::Closed`] once a stop of the Server is requested, also
/// one that arrived as `work` ended. A stop drops `work`.
pub(super) async fn unless_stopped<T>(
    mut server_stopped: watch::Receiver<bool>,
    work: impl Future<Output = T>,
) -> Result<T, SdkError> {
    let done = tokio::select! {
        biased;
        () = stop_requested(&mut server_stopped) => return Err(SdkError::Closed),
        done = work => done,
    };
    if *server_stopped.borrow() {
        return Err(SdkError::Closed);
    }
    Ok(done)
}

/// One record lookup of a Peer within the lookup bound. The lookups of one Peer take turns
/// in the order they asked, since its Server's composition resolves one key at a time. A
/// resolver that is still held (a dropped lookup winding down) is asked again until the
/// bound ends. cancel-safe: NO — a dropped lookup is abandoned; its turn is freed.
pub(super) async fn lookup(
    turn: &Semaphore,
    resources: &SharedResources,
    key: EndpointId,
    fresh: bool,
) -> Result<ResolvedAddresses, RuntimeError> {
    // The turn is never closed.
    let _turn = turn.acquire().await.map_err(|_| RuntimeError::Closed)?;
    let deadline = Instant::now() + LOOKUP_BOUND;
    while_busy(deadline, || resources.resolve_until(key, fresh, deadline)).await
}

/// One lookup of `key`'s record in the Peer's turn, and what it is to a caller of the Peer:
/// the addresses in record order, or the typed reason there are none. A stop of the Server
/// ends it. cancel-safe: NO — see [`lookup`].
pub(super) async fn record_addresses(
    turn: &Semaphore,
    resources: &SharedResources,
    key: PeerKey,
    fresh: bool,
    server_stop: watch::Receiver<bool>,
) -> Result<Vec<SocketAddr>, SdkError> {
    let endpoint = EndpointId::from_bytes(key.as_bytes()).expect("a PeerKey is an endpoint key");
    let looked = lookup(turn, resources, endpoint, fresh);
    match unless_stopped(server_stop, looked).await? {
        Ok(resolved) => {
            let addresses: Vec<SocketAddr> = resolved.addresses().to_vec();
            if addresses.is_empty() {
                Err(SdkError::Peer(PeerError::NotFound))
            } else {
                Ok(addresses)
            }
        }
        Err(RuntimeError::Closed) => Err(SdkError::Closed),
        Err(RuntimeError::Resolve(
            ResolveError::Policy(RecordError::CacheMiss) | ResolveError::CacheMissAfterGrowth,
        )) => Err(SdkError::Peer(PeerError::NotFound)),
        Err(_) => Err(SdkError::Peer(PeerError::LookupFailed)),
    }
}

/// Asks `resolve` again while it answers that the resolver is busy, until `deadline`.
async fn while_busy<T, Fut>(
    deadline: Instant,
    mut resolve: impl FnMut() -> Fut,
) -> Result<T, RuntimeError>
where
    Fut: Future<Output = Result<T, RuntimeError>>,
{
    let mut pause = BUSY_PAUSE;
    loop {
        match resolve().await {
            Err(RuntimeError::ResolveBusy) if Instant::now() + pause < deadline => {
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(BUSY_PAUSE_CAP);
            }
            answer => return answer,
        }
    }
}

/// Resolves once the lane is asked to stop, or when the Peer is dropped.
async fn stop_requested(stopped: &mut watch::Receiver<bool>) {
    if !*stopped.borrow_and_update() {
        let _ = stopped.changed().await;
    }
}

/// Resolves once the lane or its Server is asked to stop.
async fn either_stop(lane: &mut watch::Receiver<bool>, server: &mut watch::Receiver<bool>) {
    tokio::select! {
        () = stop_requested(lane) => {}
        () = stop_requested(server) => {}
    }
}

/// What `open` gave, or `None` once its caller has given up, which drops `open`.
async fn wanted<T, R>(reply: &mut oneshot::Sender<T>, open: impl Future<Output = R>) -> Option<R> {
    tokio::select! {
        biased;
        () = reply.closed() => None,
        outcome = open => Some(outcome),
    }
}

/// One open of the client, beside the lane's record lookup while that runs. An open that finds
/// no route before the lookup has answered waits for the answer and, when it gave addresses, is
/// made once more. cancel-safe: NO — the open is abandoned on drop; the lookup stays.
async fn open_beside(
    client: &mut LaneClient,
    search: &mut Option<Search>,
) -> Result<OpenedStream, SdkError> {
    let Some(search) = search else {
        return client.open().await;
    };
    loop {
        let outcome = {
            let mut open = std::pin::pin!(client.open());
            loop {
                tokio::select! {
                    outcome = &mut open => break outcome,
                    () = search.answered() => {}
                }
            }
        };
        let too_early = match &outcome {
            Ok(_) => {
                search.route_found();
                false
            }
            Err(error) => search.is_looking() && unanswered(error),
        };
        if too_early {
            search.answered().await;
            if search.found() {
                continue;
            }
        }
        return outcome;
    }
}

/// Ends a lane that is to hold no place (`gone`) once no caller waits for it.
fn leave(gone: bool, commands: &mpsc::Receiver<OpenReply>, lane: &Weak<Lane>) -> bool {
    let leaves = gone && commands.is_empty();
    if leaves && let Some(lane) = lane.upgrade() {
        lane.unfound();
    }
    leaves
}

/// Owns one started destination client: opens streams in arrival order, answers
/// every queued open, stops on the lane stop signal or a stop request of the
/// Server, clears the lane handle when the client role ended on its own, ends a
/// lane that found neither a record nor a route, and joins the client. A denial
/// that ends the lane is kept in `denial` for the opens it no longer takes.
pub(super) async fn run_lane(
    mut client: LaneClient,
    mut search: Option<Search>,
    mut commands: mpsc::Receiver<OpenReply>,
    mut stopped: watch::Receiver<bool>,
    mut server_stopped: watch::Receiver<bool>,
    lane: Weak<Lane>,
    denial: Arc<OnceLock<NetworkError>>,
) -> Result<(), SdkError> {
    let direct = matches!(&client, LaneClient::Direct(_));
    loop {
        let command = tokio::select! {
            biased;
            () = either_stop(&mut stopped, &mut server_stopped) => break,
            command = commands.recv() => command,
            () = async {
                match &mut search {
                    Some(search) => search.answered().await,
                    None => std::future::pending().await,
                }
            } => {
                // An open was answered before the lookup found no record.
                let gone = search.as_ref().is_some_and(Search::failed_without_record);
                if leave(gone, &commands, &lane) {
                    break;
                }
                continue;
            }
        };
        let Some(mut reply) = command else { break };
        // A caller that gave up while its open waited costs nothing.
        if reply.is_closed() {
            let gone = search.as_ref().is_some_and(Search::forsaken);
            if leave(gone, &commands, &lane) {
                break;
            }
            continue;
        }
        let outcome = tokio::select! {
            biased;
            () = either_stop(&mut stopped, &mut server_stopped) => {
                let _ = reply.send(Err(SdkError::Closed));
                break;
            }
            outcome = wanted(&mut reply, open_beside(&mut client, &mut search)) => outcome,
        };
        let Some(outcome) = outcome else {
            // A first dial that its caller gave up holds no place without a record.
            let gone = search.as_ref().is_some_and(Search::forsaken);
            if leave(gone, &commands, &lane) {
                break;
            }
            continue;
        };
        match outcome {
            Ok(opened) => {
                let _ = reply.send(Ok(opened));
            }
            Err(error) if session_gone(direct, &error) => {
                // The client role or its session ended on its own: the lane is dead.
                // The client is joined first, so its outcome (a denial) types the
                // answers and the next build never overlaps this wind-down.
                if let Some(lane) = lane.upgrade() {
                    *lane.handle.lock().expect("the peer lane handle lock") = None;
                }
                client.request_stop();
                let joined = client.wait().await;
                // Probe: redacted categories only; never an address or cause.
                #[cfg(feature = "peer-probe")]
                if let Some((caller, target)) = lane.upgrade().as_deref().and_then(Lane::probe_keys)
                {
                    let open = match &error {
                        SdkError::AccessDenied => "access-denied",
                        SdkError::Forward(ForwardError::PeerClosed) => "peer-closed",
                        SdkError::Forward(ForwardError::PathUnavailable) => "path-unavailable",
                        SdkError::Closed => "closed",
                        _ => "other",
                    };
                    let joined = match &joined {
                        Ok(()) => "ok",
                        Err(SdkError::Closed) => "closed",
                        Err(SdkError::AccessDenied) => "access-denied",
                        Err(SdkError::Network(NetworkError::Closed)) => "network-closed",
                        Err(_) => "other",
                    };
                    crate::network::refusal_probe::record(
                        caller,
                        target,
                        format_args!("lane gone: open={open} joined={joined}"),
                    );
                }
                // Recorded, then the queue closed: a later open still learns why.
                match gone_error(direct, &error, &joined) {
                    SdkError::AccessDenied => {
                        let _ = denial.set(NetworkError::AccessDenied);
                    }
                    SdkError::Network(reason) => {
                        let _ = denial.set(reason);
                    }
                    _ => {}
                }
                commands.close();
                let _ = reply.send(Err(gone_error(direct, &error, &joined)));
                while let Ok(queued) = commands.try_recv() {
                    let _ = queued.send(Err(gone_error(direct, &error, &joined)));
                }
                return joined;
            }
            Err(error) => {
                let missed = search.as_ref().and_then(Search::missed);
                let Some(missed) = missed.filter(|_| no_route(&error)) else {
                    if let Some(search) = search.as_mut().filter(|_| no_route(&error)) {
                        search.open_failed();
                    }
                    let _ = reply.send(Err(error));
                    continue;
                };
                // No record and no route: the lane goes, and the lookup's answer stands.
                if let Some(lane) = lane.upgrade() {
                    lane.unfound();
                }
                client.request_stop();
                let joined = client.wait().await;
                commands.close();
                let _ = reply.send(Err(unfound_answer(&error, missed)));
                while let Ok(queued) = commands.try_recv() {
                    let _ = queued.send(Err(unfound_answer(&error, missed)));
                }
                return joined;
            }
        }
    }
    client.request_stop();
    client.wait().await
}

#[cfg(test)]
mod tests;
