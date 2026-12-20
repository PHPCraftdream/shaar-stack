//! The messenger facade: one started [`Server`] plus one lazily started dial
//! lane for each distinct destination, with a single joined stop.
//!
//! [`Peer::start`] starts the caller's Server through the shared generation and
//! keeps its identity privately. [`Peer::connect`] builds one destination lane
//! for a distinct [`PeerTarget`] with a clone of that identity: a Direct
//! target builds and starts one Direct Client through the same generation and
//! opens every stream through [`RunningClient::connect_with_path`], so a Direct
//! open proves the remote Server admitted the stream (the reported path is
//! [`StreamPath::Native`](crate::startup::facade::StreamPath::Native)); a
//! key-only target starts one attached Client role over the live Server's
//! native stack. A destination's lane is created once and reused; concurrent
//! opens of the same destination share it. Outbound targets are never added to
//! the inbound allowlist of the Server: the Server has already started with
//! the caller's list, which this module never reads or edits.
//!
//! A composed Server is accepted: its Direct targets dial through the Direct
//! Clients above, and [`Peer::resolve`] looks a key's address record up through
//! the Server's own live composition, returning the record's native candidate
//! addresses as Direct targets. A key-only target resolves the record once
//! through that composition and dials its candidate addresses natively through
//! the live Server's native stack: native only, with no key-directed punching,
//! relay negotiation or Yggdrasil standby on the dialed leg. A Direct Peer has
//! no network object, so [`Peer::resolve`] and a key-only target answer
//! [`PeerError::NotComposed`]; a Direct target is unchanged.
//!
//! A control task per destination owns the mutable join handle of its lane,
//! so callers may open streams to different destinations concurrently while
//! `request_stop` stays synchronous. Its open queue is bounded and its stop
//! signal is separate, so a full queue never delays a stop.
//!
//! Error selection: the Peer-level outcomes (the destination limit, a Direct
//! Peer asked to resolve, a lookup without a record and a lookup that ended
//! without an answer) share ONE carried type, [`PeerError`], reachable as
//! [`SdkError::Peer`]. They are Peer-level outcomes, not configuration, network
//! or forwarding failures, and a caller must be able to tell them apart from a
//! failed open; one small enum keeps that decision explicit without adding a
//! second error carrier.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{OnceCell, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use super::Server;
use super::attached::AttachedClient;
use crate::identity::Identity;
use crate::native_discovery::RecordError;
use crate::native_discovery::runtime::owner::{LOOKUP_BOUND, ResolveError, RuntimeError};
use crate::network::ForwardError;
use crate::startup::facade::{
    Client, Network, OpenedStream, PeerKey, RunningClient, RunningServer, SdkError,
};
use crate::startup::role::server::dispatch::attached::AttachedStack;
use iroh_base::EndpointId;

/// The most distinct destination Clients one Peer holds.
///
/// The limit is checked when a destination is first registered, before its
/// Client is built or started, so reaching it performs no network I/O.
pub const MAX_PEERS: usize = 16;

/// Why a [`Peer`] refused a connect or could not resolve a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerError {
    /// A Direct Peer has no Mainline lookup for [`Peer::resolve`].
    NotComposed,
    /// The looked-up key has no published address record.
    NotFound,
    /// The address record lookup ended without an answer.
    LookupFailed,
    /// The Peer already holds [`MAX_PEERS`] distinct destination Clients.
    LimitReached {
        /// The bound that was reached; always [`MAX_PEERS`].
        limit: usize,
    },
}

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotComposed => f.write_str("a Direct Peer has no Mainline lookup"),
            Self::NotFound => f.write_str("no address record was found for the key"),
            Self::LookupFailed => f.write_str("the address record lookup failed"),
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

/// One destination: the Server's key and, for a Direct target, its reachable
/// native address. A key-only target has no stored address; a composed Peer
/// resolves it through its own Server composition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerTarget {
    key: PeerKey,
    address: Option<SocketAddr>,
}

impl PeerTarget {
    /// A Direct destination at `address` that must present `key`.
    pub const fn direct(key: PeerKey, address: SocketAddr) -> Self {
        Self {
            key,
            address: Some(address),
        }
    }

    /// A key-only destination that must present `key`; only a composed Peer
    /// accepts it ([`PeerError::NotComposed`] otherwise).
    pub const fn by_key(key: PeerKey) -> Self {
        Self { key, address: None }
    }

    /// The destination Server's key.
    pub const fn key(self) -> PeerKey {
        self.key
    }

    /// The destination Server's native address, when the target is Direct.
    pub const fn address(self) -> Option<SocketAddr> {
        self.address
    }
}

impl From<(PeerKey, SocketAddr)> for PeerTarget {
    fn from((key, address): (PeerKey, SocketAddr)) -> Self {
        Self::direct(key, address)
    }
}

/// One started Server acting as a messenger peer.
///
/// `connect` takes `&self`, so distinct destinations may be opened concurrently.
/// `request_stop` and `wait` take `&mut self`, so they never race a shared open.
/// The lane control tasks are spawned on the caller's Tokio runtime; the Server
/// and every destination Client run through the shared generation as usual.
pub struct Peer {
    address: PeerKey,
    identity: Identity,
    direct: bool,
    server: Option<RunningServer>,
    /// The composed Server's attach seam; `None` for a Direct Server.
    stack: Option<AttachedStack>,
    lanes: Mutex<Lanes>,
    stopping: AtomicBool,
    /// The lane join currently awaited by `wait`, kept across cancellation so a
    /// resumed wait continues instead of losing the handle.
    cursor: Option<JoinHandle<Result<(), SdkError>>>,
    /// The first lane-join failure `wait` observed, kept across cancellation so
    /// a resumed wait still reports it.
    failure: Option<SdkError>,
    /// The index of the next lane to take from `Lanes::order`.
    next: usize,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("address", &self.address)
            .field("direct", &self.direct)
            .finish_non_exhaustive()
    }
}

impl Peer {
    /// Starts `server` through the shared generation and keeps its identity.
    ///
    /// Nothing else starts here: a destination Client starts on its first
    /// [`Peer::connect`]. cancel-safe: NO — startup cancellation follows
    /// [`Server::start`].
    pub async fn start(server: Server) -> Result<Self, SdkError> {
        let address = server.address();
        let identity = server.identity.clone();
        let direct = server.config().network().is_none();
        let server = server.start().await?;
        let stack = server.attached_stack();
        Ok(Self {
            address,
            identity,
            direct,
            server: Some(server),
            stack,
            lanes: Mutex::new(Lanes::default()),
            stopping: AtomicBool::new(false),
            cursor: None,
            failure: None,
            next: 0,
        })
    }

    /// The address clients use to find this Peer's Server.
    pub fn address(&self) -> PeerKey {
        self.address
    }

    /// The native (QUIC) socket address of the Server, when it is up.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.server.as_ref().and_then(RunningServer::local_addr)
    }

    /// Opens one stream to `target` and proves its admission.
    ///
    /// The first call for a distinct key builds and starts one destination
    /// lane; later calls reuse it, and a later target with the same key keeps
    /// the first registered lane. Concurrent calls for the same destination
    /// share that one lane. A Direct target builds one Direct Client with a
    /// clone of this Peer's identity and is accepted by both Direct and
    /// composed Peers. A key-only target is accepted only by a composed Peer
    /// ([`PeerError::NotComposed`] for a Direct Peer, before any destination is
    /// registered), requires the live attach stack ([`SdkError::Closed`] when
    /// the Server has ended), and dials the key's record candidates natively
    /// through the live Server's native stack, native only. A new destination
    /// beyond [`MAX_PEERS`] is refused with [`PeerError::LimitReached`] before
    /// its lane starts. A stop request refuses new opens with
    /// [`SdkError::Closed`], and an open waiting for room in a lane's bounded
    /// queue ends with [`SdkError::Closed`] when the stop arrives.
    /// cancel-safe: NO — cancellation abandons the caller's result; the
    /// destination may still observe the open.
    pub async fn connect(&self, target: PeerTarget) -> Result<OpenedStream, SdkError> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(SdkError::Closed);
        }
        if target.address().is_none() {
            if self.direct {
                return Err(SdkError::Peer(PeerError::NotComposed));
            }
            if self.stack.is_none() || self.server.as_ref().is_some_and(RunningServer::ended) {
                return Err(SdkError::Closed);
            }
        }
        let lane = self.lane(target.key())?;
        let slot = Arc::clone(&lane);
        let handle = lane
            .cell
            .get_or_try_init(move || async move {
                let client = match target.address() {
                    Some(address) => LaneClient::Direct(
                        start_client(&self.identity, target.key(), address).await?,
                    ),
                    None => {
                        let addresses = self.resolve_addresses(target.key()).await?;
                        let stack = self.stack.clone().ok_or(SdkError::Closed)?;
                        LaneClient::Attached(
                            AttachedClient::start(stack, self.address, target.key(), addresses)
                                .await?,
                        )
                    }
                };
                let (opens, commands) = mpsc::channel(LANE_QUEUE);
                let (stop, stopped) = watch::channel(false);
                let join = tokio::spawn(run_lane(client, commands, stopped));
                slot.join
                    .lock()
                    .expect("the peer lane join lock")
                    .replace(join);
                Ok::<_, SdkError>(LaneHandle { opens, stop })
            })
            .await?
            .clone();
        let (reply, answer) = oneshot::channel();
        handle
            .opens
            .send(reply)
            .await
            .map_err(|_| SdkError::Closed)?;
        answer.await.map_err(|_| SdkError::Closed)?
    }

    /// Resolves `key`'s address record through this Peer's own Server composition.
    ///
    /// A composed Peer asks the Mainline lookup of its Server's live composition
    /// once, with one absolute deadline at the existing lookup bound, and returns
    /// the record's native candidate addresses as Direct targets in record order;
    /// private and loopback addresses are returned like any other. A Direct Peer
    /// has no network object and answers [`PeerError::NotComposed`]; a key without
    /// a record answers [`PeerError::NotFound`]; a lookup that ends without an
    /// answer answers [`PeerError::LookupFailed`]; a stopped Peer or a closed
    /// Server answers [`SdkError::Closed`]. The lookup registers no destination
    /// lane, holds no lock across an await and never publishes or withdraws a
    /// record. The returned targets are Direct targets; a key-only target for
    /// the same key dials only the native stack: key-directed punching, relay
    /// negotiation and Yggdrasil standby for the dialed leg are not part of
    /// this step. cancel-safe: NO — cancellation abandons the caller's result.
    pub async fn resolve(&self, key: PeerKey) -> Result<Vec<PeerTarget>, SdkError> {
        let addresses = self.resolve_addresses(key).await?;
        Ok(addresses
            .into_iter()
            .map(|address| PeerTarget::direct(key, address))
            .collect())
    }

    /// Resolves `key`'s native candidate addresses through this Peer's own
    /// Server composition, in record order, with one absolute deadline at the
    /// existing lookup bound; shared by [`Peer::resolve`] and the key-only
    /// lane's one lookup. A Direct Peer answers [`PeerError::NotComposed`]; a
    /// key without a record answers [`PeerError::NotFound`]; a lookup that ends
    /// without an answer answers [`PeerError::LookupFailed`]; a stopped Peer or
    /// a closed Server answers [`SdkError::Closed`]. cancel-safe: NO —
    /// cancellation abandons the caller's result.
    async fn resolve_addresses(&self, key: PeerKey) -> Result<Vec<SocketAddr>, SdkError> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(SdkError::Closed);
        }
        if self.direct {
            return Err(SdkError::Peer(PeerError::NotComposed));
        }
        if self.server.as_ref().is_some_and(RunningServer::ended) {
            return Err(SdkError::Closed);
        }
        let Some(resources) = self
            .server
            .as_ref()
            .and_then(RunningServer::resources)
            .cloned()
        else {
            return Err(SdkError::Closed);
        };
        let endpoint =
            EndpointId::from_bytes(key.as_bytes()).expect("a PeerKey is an endpoint key");
        let deadline = tokio::time::Instant::now() + LOOKUP_BOUND;
        match resources.resolve_until(endpoint, false, deadline).await {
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

    /// Asks the Server and every destination Client to stop, synchronously and
    /// idempotently. Combine with [`Peer::wait`] to observe the outcome.
    ///
    /// The request travels on each lane's own stop signal, never through that
    /// lane's bounded open queue, so it cannot wait for room. A lane that has
    /// not started its Client has nothing to stop. Queued and in-progress
    /// opens of a stopped lane end with [`SdkError::Closed`].
    /// cancel-safe: not applicable — this never awaits.
    pub fn request_stop(&mut self) {
        if self.stopping.swap(true, Ordering::SeqCst) {
            return;
        }
        let lanes = self.lanes.lock().expect("the peer lane map lock");
        for lane in &lanes.order {
            if let Some(handle) = lane.cell.get() {
                let _ = handle.stop.send(true);
            }
        }
        drop(lanes);
        if let Some(server) = self.server.as_mut() {
            server.request_stop();
        }
    }

    /// Resolves when the stopped Server and every destination Client are
    /// joined, exactly once. It sends the stop request first (idempotent), so
    /// a wait on a started Peer is itself a joined stop.
    ///
    /// The Server's outcome is returned (a later call yields
    /// [`SdkError::Closed`], as for [`RunningServer::wait`]). Destination
    /// Client outcomes are joined but not surfaced: a destination going away
    /// is not a failure of this Peer's own shutdown. A destination control
    /// task that panicked is reported as [`ForwardError::TaskFailure`].
    /// The pending join handle and any lane-join failure are retained across
    /// cancellation, so a cancelled wait can be resumed. cancel-safe: YES.
    pub async fn wait(&mut self) -> Result<(), SdkError> {
        self.request_stop();
        loop {
            if self.cursor.is_none() {
                let Some(lane) = self.advance() else {
                    break;
                };
                let join = lane.join.lock().expect("the peer lane join lock").take();
                let Some(join) = join else {
                    continue;
                };
                self.cursor = Some(join);
            }
            let cursor = self.cursor.as_mut().expect("a lane cursor was set");
            let joined = cursor.await;
            self.cursor = None;
            if joined.is_err() && self.failure.is_none() {
                self.failure = Some(SdkError::Forward(ForwardError::TaskFailure));
            }
        }
        let outcome = match self.server.as_mut() {
            Some(server) => server.wait().await,
            None => Err(SdkError::Closed),
        };
        match self.failure.take() {
            Some(error) => Err(error),
            None => outcome,
        }
    }

    /// The registered destination lane of `key`, created under the limit.
    fn lane(&self, key: PeerKey) -> Result<Arc<Lane>, SdkError> {
        let mut lanes = self.lanes.lock().expect("the peer lane map lock");
        if let Some(lane) = lanes.by_key.get(&key) {
            return Ok(Arc::clone(lane));
        }
        if lanes.by_key.len() >= MAX_PEERS {
            return Err(SdkError::Peer(PeerError::LimitReached { limit: MAX_PEERS }));
        }
        let lane = Arc::new(Lane::new());
        lanes.by_key.insert(key, Arc::clone(&lane));
        lanes.order.push(Arc::clone(&lane));
        Ok(lane)
    }

    /// Takes the next registered lane, if any; the index advances before the
    /// lane's join is awaited, so a resumed wait never reconciles it twice.
    fn advance(&mut self) -> Option<Arc<Lane>> {
        let lane = {
            let lanes = self.lanes.lock().expect("the peer lane map lock");
            lanes.order.get(self.next).cloned()
        };
        if lane.is_some() {
            self.next += 1;
        }
        lane
    }

    /// The number of registered destinations (test oracle only).
    #[cfg(test)]
    pub(crate) fn destination_count(&self) -> usize {
        self.lanes
            .lock()
            .expect("the peer lane map lock")
            .by_key
            .len()
    }

    /// The attach-gate count of this Peer's composed Server (test oracle only).
    #[cfg(test)]
    pub(crate) fn attach_count(&self) -> Option<usize> {
        self.stack.as_ref().map(|stack| stack.gate.count())
    }

    /// Registers one destination without starting a Client (test oracle only).
    #[cfg(test)]
    pub(crate) fn reserve_destination(&self, key: PeerKey) -> Result<(), SdkError> {
        self.lane(key).map(|_| ())
    }
}

/// Builds and starts one Direct Client with a clone of the Peer identity.
async fn start_client(
    identity: &Identity,
    key: PeerKey,
    address: SocketAddr,
) -> Result<RunningClient, SdkError> {
    Client::builder(identity.clone(), key)
        .server_address(address)
        .network(Network::Direct)
        .build()?
        .start()
        .await
}

/// The most Open commands one lane queues before a later `connect` waits for
/// room. The queue is bounded so pending opens of one destination cannot grow
/// without limit; the stop signal is separate, so a full queue never delays
/// [`Peer::request_stop`].
const LANE_QUEUE: usize = 8;

/// The registered destinations of a Peer, in registration order.
#[derive(Default)]
struct Lanes {
    by_key: HashMap<PeerKey, Arc<Lane>>,
    order: Vec<Arc<Lane>>,
}

/// One destination: its lazily built Client command channel and stop signal,
/// plus the join of the lane task that owns the mutable Client handle.
struct Lane {
    cell: OnceCell<LaneHandle>,
    join: Mutex<Option<JoinHandle<Result<(), SdkError>>>>,
}

/// The two per-lane signals of one started destination: the bounded open queue
/// and the stop signal that never travels through that queue.
#[derive(Clone)]
struct LaneHandle {
    opens: mpsc::Sender<OpenReply>,
    stop: watch::Sender<bool>,
}

/// One queued open: the caller's answer channel.
type OpenReply = oneshot::Sender<Result<OpenedStream, SdkError>>;

/// One destination lane's running client: a Direct Client or the live
/// Server's attached Client role for a key-only destination.
enum LaneClient {
    Direct(RunningClient),
    Attached(AttachedClient),
}

impl LaneClient {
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
    fn new() -> Self {
        Self {
            cell: OnceCell::new(),
            join: Mutex::new(None),
        }
    }
}

/// Resolves once the lane is asked to stop, or when the Peer is dropped.
async fn stop_requested(stopped: &mut watch::Receiver<bool>) {
    if !*stopped.borrow_and_update() {
        let _ = stopped.changed().await;
    }
}

/// Owns one started destination client: opens streams in arrival order, answers
/// every queued open, stops on the lane stop signal, and joins the client.
async fn run_lane(
    mut client: LaneClient,
    mut commands: mpsc::Receiver<OpenReply>,
    mut stopped: watch::Receiver<bool>,
) -> Result<(), SdkError> {
    loop {
        let command = tokio::select! {
            biased;
            () = stop_requested(&mut stopped) => break,
            command = commands.recv() => command,
        };
        let Some(reply) = command else { break };
        let outcome = tokio::select! {
            biased;
            () = stop_requested(&mut stopped) => Err(SdkError::Closed),
            outcome = client.open() => outcome,
        };
        let _ = reply.send(outcome);
    }
    client.request_stop();
    client.wait().await
}
