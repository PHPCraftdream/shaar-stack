//! The messenger facade: one started [`Server`] plus one lazily started dial
//! lane for each distinct destination, with a single joined stop.
//!
//! [`Peer::start`] starts the caller's Server through the shared generation and
//! keeps its identity privately. [`Peer::connect`] builds one destination lane
//! for a distinct [`PeerTarget`] with a clone of that identity: a Direct
//! target builds and starts one Direct Client through the same generation and
//! opens every stream through `RunningClient::connect_with_path`, so a Direct
//! open proves the remote Server admitted the stream (the reported path is
//! [`StreamPath::Native`](crate::startup::facade::StreamPath::Native)); a
//! key-only target starts one attached Client role over the live Server's
//! native stack. A destination's lane is created once and reused; concurrent
//! opens of the same destination share it. Outbound targets are never added to
//! the inbound allowlist of the Server: the Server has already started with
//! the caller's list. The one thing read from it is the pause of a contact: a
//! paused one is not dialed.
//!
//! A composed Server is accepted: its Direct targets dial through the Direct
//! Clients above, and [`Peer::resolve`] looks a key's address record up through
//! the Server's own live composition, returning the record's native candidate
//! addresses as Direct targets. A key-only target resolves the record once
//! through that composition and dials its candidate addresses natively through
//! the live Server's native stack, punching over the Server's punch desk where
//! it runs one (relay-less, with Yggdrasil) and then the birthday trial, with no relay
//! negotiation; where the Server holds a Yggdrasil payload endpoint (`standby`),
//! the lane stands by over it while the native path is missing. A
//! Direct Peer has no network object, so [`Peer::resolve`] and a key-only target answer
//! [`PeerError::NotComposed`]; a Direct target is unchanged.
//!
//! The lane machinery lives in the sibling `lane` module: one control task
//! per destination owns the mutable handle and join of its lane, so callers
//! may open streams to different destinations concurrently while
//! `request_stop` stays synchronous. Its open queue is bounded and its stop
//! signal is separate, so a full queue never delays a stop. A Direct lane
//! whose destination went away answers [`PeerError::PeerDown`] and is rebuilt
//! on the next open. [`Peer::forget`] releases one destination lane.
//!
//! A Peer also asks a destination whether it moved to another key and accepts that
//! move (`flex::rotation::client`), over the same routes and the Yggdrasil standby,
//! outside the lanes.
//!
//! Error selection: the Peer-level outcomes (the destination limit, a Direct
//! Peer asked to resolve, a lookup without a record and a lookup that ended
//! without an answer) share ONE carried type, [`PeerError`], reachable as
//! [`SdkError::Peer`]. They are Peer-level outcomes, not configuration, network
//! or forwarding failures, and a caller must be able to tell them apart from a
//! failed open; one small enum keeps that decision explicit without adding a
//! second error carrier.

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Semaphore, mpsc, watch};

use super::Server;
use super::attached::{AttachedClient, Search};
pub use super::lane::PeerError;
use super::lane::{
    Claim, LANE_QUEUE, Lane, LaneActions, LaneClient, LaneEnd, LaneHandle, LaneOpenReply, Lanes,
    peer_down, record_addresses, run_lane, start_client,
};
use crate::identity::Identity;
use crate::network::ForwardError;
use crate::startup::facade::{PeerKey, RunningServer, SdkError, ServerControl, ServingState};
use crate::startup::role::LaneAddresses;
use crate::startup::role::server::dispatch::attached::AttachedStack;

/// The default number of distinct destination Clients one Peer holds;
/// [`Peer::start_with_limit`] chooses another.
///
/// The limit is checked when a destination is first registered, before its
/// Client is built or started, so reaching it performs no network I/O.
pub const MAX_PEERS: usize = 16;

/// The highest destination limit of a Peer: a live key-only destination holds at
/// least one of the 32 session slots of the Peer's Server, so no more can be live.
pub const HARD_PEER_LIMIT: usize = 32;

/// The most rotation requests of one Peer that run at once; a further one waits. Each
/// holds at most one connection, so a sweep over many contacts leaves the connections of
/// the Server's endpoint to its sessions.
const ROTATION_REQUESTS: usize = 4;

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
/// `connect` and `request_stop` take `&self`, so distinct destinations may be opened concurrently
/// and a stop can be requested without exclusive access. `wait` takes `&mut self` to retain its
/// cancellation-safe join cursor; it observes completion without initiating shutdown. Destination
/// lane tasks are spawned on the shared runtime captured by the started Server; the Server and
/// every destination Client run through the shared generation as usual.
pub struct Peer {
    address: PeerKey,
    identity: Identity,
    direct: bool,
    pub(in crate::startup::facade) connection: crate::ConnectionSettings,
    server: Option<RunningServer>,
    /// The composed Server's attach seam; `None` for a Direct Server.
    pub(in crate::startup::facade) stack: Option<AttachedStack>,
    lanes: Arc<Mutex<Lanes>>,
    /// The retry values of single contacts, kept until they are cleared or forgotten.
    retries: Mutex<retry_api::Retries>,
    stopping: AtomicBool,
    /// `true` after a stop request of the Server, also one through its control.
    server_stop: watch::Receiver<bool>,
    /// The lane join currently awaited by `wait`, kept across cancellation so a
    /// resumed wait continues instead of losing the handle.
    cursor: Option<LaneEnd>,
    /// The first lane-join failure `wait` observed, kept across cancellation so
    /// a resumed wait still reports it.
    failure: Option<SdkError>,
    /// The index of the next lane to take from `Lanes::order`.
    next: usize,
    /// The [`ROTATION_REQUESTS`] slots of the rotation requests.
    rotation_slots: Semaphore,
    /// The one turn of the record lookups, taken in the order they asked.
    lookup_turn: Arc<Semaphore>,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("address", &self.address)
            .field("direct", &self.direct)
            .finish_non_exhaustive()
    }
}
mod actions;
mod retry_api;
pub use retry_api::ContactRetry;
#[cfg(test)]
mod lane_tests;
#[path = "watch.rs"]
mod observation;
#[cfg(test)]
mod tests;

impl Peer {
    /// Starts `server` through the shared generation and keeps its identity.
    ///
    /// Nothing else starts here: a destination Client starts on its first
    /// [`Peer::connect`]. cancel-safe: NO — startup cancellation follows
    /// [`Server::start`].
    pub async fn start(server: Server) -> Result<Self, SdkError> {
        Self::start_with_limit(server, MAX_PEERS).await
    }

    /// [`Peer::start`] for at most `destinations` distinct destinations,
    /// `1..=HARD_PEER_LIMIT`. A value outside that range is
    /// [`SdkError::Setup`] before anything is bound or leased.
    ///
    /// Key-only destinations share the session slots of this Server with its
    /// inbound sessions, so a high limit can leave none for inbound clients.
    /// cancel-safe: NO — as [`Peer::start`].
    pub async fn start_with_limit(server: Server, destinations: usize) -> Result<Self, SdkError> {
        if !(1..=HARD_PEER_LIMIT).contains(&destinations) {
            return Err(SdkError::Setup("peer destination limit must be 1..=32"));
        }
        let address = server.key();
        let identity = server.identity.clone();
        let direct = server.config().network().is_none();
        let connection = server.config().connection();
        if direct {
            connection.validate_direct().map_err(SdkError::Config)?;
        }
        let sink = server.log_sink.sink();
        let server = server.start().await?;
        let lookup_turn = Arc::new(Semaphore::new(1));
        let turn = Arc::clone(&lookup_turn);
        let stack = server.attached_stack().map(|stack| AttachedStack {
            sink,
            turn,
            ..stack
        });
        let server_stop = server.stop_requests();
        Ok(Self {
            address,
            identity,
            direct,
            connection,
            server: Some(server),
            stack,
            lanes: Arc::new(Mutex::new(Lanes::new(destinations))),
            retries: Mutex::default(),
            stopping: AtomicBool::new(false),
            server_stop,
            cursor: None,
            failure: None,
            next: 0,
            rotation_slots: Semaphore::new(ROTATION_REQUESTS),
            lookup_turn,
        })
    }

    /// The public key clients use to find this Peer's Server.
    pub fn key(&self) -> PeerKey {
        self.address
    }

    /// The native (QUIC) socket address of the Server, when it is up.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.server.as_ref().and_then(RunningServer::local_addr)
    }

    /// The relay of this Peer's Server while it listens; [`ServerControl::node`] tells why there
    /// is none.
    pub fn relay(&self) -> Option<&crate::RelayStatus> {
        self.server.as_ref().and_then(RunningServer::relay)
    }

    /// A cloneable handle to this Peer's Server lifecycle state, events and
    /// stop request; it observes the same Server as [`Peer::request_stop`] and
    /// [`Peer::wait`].
    pub fn server_control(&self) -> ServerControl {
        self.server
            .as_ref()
            .expect("a started Peer holds its Server")
            .control()
    }

    /// Stops and joins the destination lane of `key` and frees its slot, so the
    /// next [`Peer::connect`] of that key builds a new lane (a key-only target
    /// looks its record up again). `Ok(true)` when a lane was registered at the
    /// call, `Ok(false)` when there was none; [`SdkError::Closed`] once this
    /// Peer or its Server was asked to stop. The Server, its allowlist and the other lanes
    /// are not touched. The retry values of the contact go too.
    ///
    /// Forgetting cuts the streams already opened through the lane, Direct and
    /// key-only alike: the lane's QUIC connection closes, later I/O on them
    /// fails (bytes already received may still be read) and bytes not yet
    /// delivered are lost. Finish a stream before forgetting its key.
    ///
    /// An open of that lane still waiting for its answer ends with
    /// [`SdkError::Closed`], also the one whose build is in flight; `forget`
    /// waits for that build to end first. A `connect` still waiting behind the
    /// build goes to a new lane. A panicked lane task answers
    /// [`ForwardError::TaskFailure`] after the slot is freed.
    ///
    /// cancel-safe: YES for the state, not for the completion: a dropped call
    /// leaves the lane retired, taking no new opens, its task asked to stop.
    /// It may keep its slot until a later `forget` or `connect` of the key
    /// finishes the job; [`Peer::wait`] joins it otherwise.
    pub async fn forget(&self, key: PeerKey) -> Result<bool, SdkError> {
        if self.stop_asked() {
            return Err(SdkError::Closed);
        }
        self.drop_retry(key);
        let registered = self
            .lanes
            .lock()
            .expect("the peer lane map lock")
            .by_key
            .get(&key)
            .cloned();
        let Some(lane) = registered else {
            return Ok(false);
        };
        let claim = Claim::new(&self.lanes, key, lane);
        claim.lane().retire();
        let _starting = claim.lane().starting.lock().await;
        self.discard(&claim).await?;
        Ok(true)
    }

    /// The claimed lane's handle, building the lane when it has none; `None`
    /// when the lane was forgotten, so the caller claims the key again.
    async fn lane_handle(
        &self,
        claim: &Claim<'_>,
        target: PeerTarget,
    ) -> Result<Option<LaneHandle>, SdkError> {
        let lane = claim.lane();
        if !lane.is_retired()
            && let Some(handle) = lane.current()
            && !handle.opens.is_closed()
        {
            return Ok(Some(handle));
        }
        let _starting = lane.starting.lock().await;
        if lane.is_retired() {
            // Also finishes a dropped `forget`: a panicked old task has nobody to be reported to.
            let _ = self.discard(claim).await;
            return Ok(None);
        }
        if let Some(handle) = lane.current()
            && !handle.opens.is_closed()
        {
            return Ok(Some(handle));
        }
        // A lane that ended is joined before its replacement starts.
        let _ = lane.joined().await;
        let (client, search) = self.build_lane_client(target).await?;
        let direct_denial = client.direct_denial();
        let paths = client.paths();
        let (opens, commands) = mpsc::channel::<LaneOpenReply>(LANE_QUEUE);
        let (stop, stopped) = watch::channel(false);
        let server_stop = self.server_stop.clone();
        let weak = Arc::downgrade(lane);
        let observer = client.observer();
        let mut handle = LaneHandle::new(opens, stop, paths, observer, direct_denial);
        handle.actions = match &client {
            LaneClient::Direct(client) => {
                let (sender, disconnected) = client.direct_action_target();
                Some(LaneActions::Direct {
                    sender,
                    disconnected,
                })
            }
            LaneClient::Attached(attached) => Some(LaneActions::Attached(attached.actions.clone())),
        };
        #[cfg(test)]
        if let LaneClient::Attached(attached) = &client {
            lane.policy
                .lock()
                .expect("the peer lane policy lock")
                .replace(attached.policy);
        }
        let denial = handle.denial();
        #[cfg(feature = "peer-probe")]
        lane.note_probe_keys(self.key(), target.key());
        let lane_task = run_lane(client, search, commands, stopped, server_stop, weak, denial);
        let join = self
            .server
            .as_ref()
            .ok_or(SdkError::Closed)?
            .lane_runtime()
            .spawn(lane_task);
        lane.join
            .lock()
            .expect("the peer lane join lock")
            .replace(LaneEnd::Task(join));
        lane.install(handle.clone());
        #[cfg(test)]
        lane.builds.fetch_add(1, Ordering::SeqCst);
        // Read after the install: a `forget` that missed the handle is seen here.
        if lane.is_retired() || self.stopping.load(Ordering::SeqCst) {
            let _ = handle.stop.send(true);
        }
        Ok(Some(handle))
    }

    /// Joins a retired lane's task and frees its slot. The caller holds the
    /// lane's `starting` lock.
    async fn discard(&self, claim: &Claim<'_>) -> Result<(), SdkError> {
        let joined = claim.lane().joined().await;
        claim.remove();
        joined.map_err(|_| SdkError::Forward(ForwardError::TaskFailure))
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
    /// record. The returned targets are Direct targets, which never punch; a
    /// key-only target for the same key may. cancel-safe: NO — cancellation
    /// abandons the caller's result.
    pub async fn resolve(&self, key: PeerKey) -> Result<Vec<PeerTarget>, SdkError> {
        let addresses = self.resolve_addresses(key, false).await?;
        Ok(addresses
            .into_iter()
            .map(|address| PeerTarget::direct(key, address))
            .collect())
    }

    /// Resolves `key`'s native candidate addresses through this Peer's own
    /// Server composition, in record order, with one absolute deadline at the
    /// existing lookup bound; shared by [`Peer::resolve`] and the key-only
    /// lane's one lookup, which is `fresh` (never served from the cache, so a
    /// forgotten lane sees a changed record). The lookups of one Peer take turns,
    /// and a stop ends both the wait and the lookup. A Direct Peer answers
    /// [`PeerError::NotComposed`]; a key without a record answers
    /// [`PeerError::NotFound`]; a lookup that ends without an answer answers
    /// [`PeerError::LookupFailed`]; a stopped Peer or a closed Server answers
    /// [`SdkError::Closed`]. cancel-safe: NO —
    /// cancellation abandons the caller's result.
    pub(in crate::startup::facade) async fn resolve_addresses(
        &self,
        key: PeerKey,
        fresh: bool,
    ) -> Result<Vec<SocketAddr>, SdkError> {
        if self.stop_asked() {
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
        let stop = self.server_stop.clone();
        record_addresses(&self.lookup_turn, &resources, key, fresh, stop).await
    }

    /// The identity this Peer dials and signs with.
    pub(in crate::startup::facade) fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The slots one rotation request takes one of while it runs.
    pub(in crate::startup::facade) fn rotation_slots(&self) -> &Semaphore {
        &self.rotation_slots
    }

    /// Asks the Server and every destination Client to stop, synchronously and
    /// idempotently. Combine with [`Peer::wait`] to observe the outcome.
    ///
    /// The request travels on each lane's own stop signal, never through that
    /// lane's bounded open queue, so it cannot wait for room. A lane that has
    /// not started its Client has nothing to stop. Queued and in-progress
    /// opens of a stopped lane end with [`SdkError::Closed`].
    /// cancel-safe: not applicable — this never awaits.
    pub fn request_stop(&self) {
        if self.stopping.swap(true, Ordering::SeqCst) {
            return;
        }
        let lanes = self.lanes.lock().expect("the peer lane map lock");
        for lane in &lanes.order {
            lane.stop();
        }
        drop(lanes);
        if let Some(server) = self.server.as_ref() {
            server.request_stop();
        }
    }

    /// Waits for the end of the Server, by a stop request or by itself, then joins it and every
    /// destination Client; a Server that ended by itself takes its lanes with it.
    /// Until then nothing is touched: waiting asks nothing to stop, and a dropped wait leaves
    /// the Peer as it was. The Server's outcome is returned (a later call
    /// yields [`SdkError::Closed`], as for [`RunningServer::wait`]). Destination
    /// Client outcomes are joined but not surfaced: a destination going away
    /// is not a failure of this Peer's own shutdown. A destination control
    /// task that panicked is reported as [`ForwardError::TaskFailure`].
    /// The pending join and any lane-join failure are retained across
    /// cancellation, so a cancelled wait can be resumed. cancel-safe: YES.
    pub async fn wait(&mut self) -> Result<(), SdkError> {
        self.over().await;
        // The lanes of a Server that ended by itself have nothing to serve either.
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
            let joined = cursor.joined().await;
            self.cursor = None;
            if joined.is_err() && self.failure.is_none() {
                self.failure = Some(SdkError::Forward(ForwardError::TaskFailure));
            }
        }
        // The lanes are joined: nothing prints through the stack's sink any more.
        if let Some(stack) = self.stack.as_mut() {
            stack.sink = None;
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

    /// Stops and joins the Server and all destination Clients as in [`Peer::wait`].
    /// cancel-safe: NO — this consumes the Peer. Prefer `request_stop()` followed by
    /// `wait()` when a cancellation-safe joined stop is needed.
    pub async fn shutdown(mut self) -> Result<(), SdkError> {
        self.request_stop();
        self.wait().await
    }

    /// Resolves once this Peer or its Server was asked to stop, or the Server has ended.
    /// Changes nothing. cancel-safe: YES.
    async fn over(&self) {
        let Some(server) = self.server.as_ref().filter(|_| !self.stop_asked()) else {
            return;
        };
        let mut state = server.control().status();
        // An error is a Server that is gone.
        let _ = state
            .wait_for(|state| matches!(state, ServingState::Stopping | ServingState::Stopped))
            .await;
    }

    /// Whether this Peer or its Server was asked to stop.
    pub(in crate::startup::facade) fn stop_asked(&self) -> bool {
        self.stopping.load(Ordering::SeqCst) || *self.server_stop.borrow()
    }

    /// The registered destination lane of `key`, created under the limit.
    fn lane(&self, key: PeerKey) -> Result<Arc<Lane>, SdkError> {
        let mut lanes = self.lanes.lock().expect("the peer lane map lock");
        lanes.register(key)
    }

    /// A claim on the destination lane of `key`, created under the limit.
    fn claim(&self, key: PeerKey) -> Result<Claim<'_>, SdkError> {
        Ok(Claim::new(&self.lanes, key, self.lane(key)?))
    }

    /// Builds the lane client of a first-time target: a Direct Client for a Direct target, or
    /// the attached Client role for a key-only target. A lane that can stand by is built at
    /// once, its record lookup handed back to run beside it; another one after its lookup.
    async fn build_lane_client(
        &self,
        target: PeerTarget,
    ) -> Result<(LaneClient, Option<Search>), SdkError> {
        let key = target.key();
        let settings = self.connection_of(key);
        if let Some(address) = target.address() {
            let stop = self.server_stop.clone();
            let (own, history) = (&self.identity, self.close_history(key));
            let client = start_client(own, key, address, settings, history, stop)
                .await
                .map_err(|error| {
                    if peer_down(&error) {
                        #[cfg(feature = "peer-probe")]
                        LaneHandle::record_start(self.key(), key, &error);
                        SdkError::Peer(PeerError::PeerDown)
                    } else {
                        error
                    }
                })?;
            return Ok((LaneClient::Direct(client), None));
        }
        let stands_by = self.stack.as_ref().is_some_and(|stack| {
            let dial = stack.standby.as_ref();
            dial.is_some_and(|dial| dial.admits(key))
        });
        let resources = self.server.as_ref().and_then(RunningServer::resources);
        let (addresses, search) = match resources.filter(|_| stands_by) {
            Some(resources) => {
                let addresses = LaneAddresses::looking();
                let (turn, resources) = (Arc::clone(&self.lookup_turn), resources.clone());
                let stop = self.server_stop.clone();
                let lookup =
                    Box::pin(
                        async move { record_addresses(&turn, &resources, key, true, stop).await },
                    );
                (addresses.clone(), Some(Search::new(addresses, lookup)))
            }
            None => (self.resolve_addresses(key, true).await?.into(), None),
        };
        let mut stack = self.stack.clone().ok_or(SdkError::Closed)?;
        stack.policy = settings.policy();
        let client = AttachedClient::start(stack, self.address, key, addresses).await?;
        Ok((LaneClient::Attached(client), search))
    }

    /// Takes the next registered lane, if any; the index advances before the
    /// lane's join is awaited, so a resumed wait never reconciles it twice.
    /// No removal can shift the index: removals happen in `connect` and
    /// `forget`, which cannot overlap `wait` and, after a stop, claim nothing.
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

    /// Holds the composed Server's close, as a live role does (test seam only).
    #[cfg(test)]
    pub(crate) fn hold_close(
        &self,
    ) -> Option<crate::startup::role::server::dispatch::attached::AttachGuard> {
        self.stack.as_ref().map(|stack| stack.gate.attach())
    }

    /// The composition of this Peer's Server (test seam only).
    #[cfg(test)]
    pub(crate) fn composition(&self) -> Option<crate::startup::resources::SharedResources> {
        let server = self.server.as_ref();
        server.and_then(RunningServer::resources).cloned()
    }

    /// The attach-gate count of this Peer's composed Server (test oracle only).
    #[cfg(test)]
    pub(crate) fn attach_count(&self) -> Option<usize> {
        self.stack.as_ref().map(|stack| stack.gate.count())
    }

    /// The number of successful lane builds for `key` (test oracle only).
    #[cfg(test)]
    pub(crate) fn lane_builds(&self, key: PeerKey) -> usize {
        self.lanes
            .lock()
            .expect("the peer lane map lock")
            .by_key
            .get(&key)
            .map_or(0, |lane| lane.builds.load(Ordering::SeqCst))
    }

    /// Registers one destination without starting a Client (test oracle only).
    #[cfg(test)]
    pub(crate) fn reserve_destination(&self, key: PeerKey) -> Result<(), SdkError> {
        self.lane(key).map(|_| ())
    }
}
