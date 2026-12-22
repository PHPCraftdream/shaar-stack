//! The type-erased route handle and standby owner seam of the retained client role, the
//! native socket and attached-lane seams, the punch phase and the fallback dialers (moved out
//! of `dialers.rs`, which holds the native dial sequence).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use iroh_base::PublicKey;
use shaar_p2p::RelayAddr;
use tokio::time::{Instant, timeout_at};

use crate::identity::PeerKey;
use crate::native_discovery::runtime::owner::RuntimeError;
use crate::network::observe::{ResolveObservation, RoutePath, client_route, elapsed_ms, emit};
use crate::network::signaling::RelayOperations;
use crate::network::signaling::punch::{
    self, EndReason, PunchChannel, PunchLink, PunchMessage, ScanEpoch, SendError,
};
use crate::network::{
    DialSlot, ForwardError, ForwardStats, LocalForward, NativeDial, NetworkError, ProbeHandle,
    Session, SignaledEndpoint, YggDial, YggEndpoint,
};
use crate::path::{DialError, Dialer, PathKind, Route, StandbyError, StandbyOwner};
use crate::startup::role::server_close::DeskLink;

/// The native socket a `NativeDialer` works over: the Client's own endpoint, or the dial
/// handle that a live Server lends to its attached role, which has no signaling carrier.
pub(crate) trait NativePort: Clone + 'static {
    /// What the candidates of one dial share of the admission pool.
    type Slot: Clone + 'static;
    /// Reserves that share before the first candidate starts.
    fn reserve(&self) -> Result<Self::Slot, NetworkError>;
    /// One native connect to `peer` at `address`.
    /// cancel-safe: NO — the endpoint's outbound contract is inherited.
    async fn dial_native(
        &self,
        slot: &Self::Slot,
        peer: PublicKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError>;
    /// The slotless punch probe over the same socket.
    fn probes(&self) -> ProbeHandle;
    /// The bound address of the socket.
    fn bound(&self) -> SocketAddr;
    /// The endpoint with its signaling carrier, which the relay phase needs.
    fn carrier(&self) -> Option<&Arc<SignaledEndpoint>>;
}

impl NativePort for Arc<SignaledEndpoint> {
    /// Nothing is shared: every candidate of the Client takes its own slot, as before.
    type Slot = ();

    fn reserve(&self) -> Result<(), NetworkError> {
        Ok(())
    }

    async fn dial_native(
        &self,
        _slot: &(),
        peer: PublicKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError> {
        SignaledEndpoint::connect(self, peer, address).await
    }

    fn probes(&self) -> ProbeHandle {
        SignaledEndpoint::probe_handle(self)
    }

    fn bound(&self) -> SocketAddr {
        SignaledEndpoint::local_addr(self)
    }

    fn carrier(&self) -> Option<&Arc<SignaledEndpoint>> {
        Some(self)
    }
}

impl NativePort for NativeDial {
    type Slot = DialSlot;

    fn reserve(&self) -> Result<DialSlot, NetworkError> {
        NativeDial::reserve(self)
    }

    async fn dial_native(
        &self,
        slot: &DialSlot,
        peer: PublicKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError> {
        self.dial_in(slot, PeerKey::from_iroh(peer), address).await
    }

    fn probes(&self) -> ProbeHandle {
        self.probe_handle()
    }

    fn bound(&self) -> SocketAddr {
        self.local_addr()
    }

    fn carrier(&self) -> Option<&Arc<SignaledEndpoint>> {
        None
    }
}

/// The candidate addresses of a lane: those of its record lookup, awaited by the first native
/// attempts while it still runs, and then those of the lookups that the lane's attempts ask
/// for. Clones share them.
#[derive(Clone)]
pub(crate) struct LaneAddresses {
    /// `None` while the lane's first lookup runs.
    known: tokio::sync::watch::Sender<Option<Arc<[SocketAddr]>>>,
    asked: tokio::sync::watch::Sender<Asked>,
}

/// What the native attempts of a lane ask of its lookups.
#[derive(Clone, Copy, Default)]
struct Asked {
    lookup: bool,
    /// How many times a link was reached.
    reached: u32,
}

impl From<Vec<SocketAddr>> for LaneAddresses {
    fn from(addresses: Vec<SocketAddr>) -> Self {
        let lane = Self::looking();
        lane.found(addresses);
        lane
    }
}

impl LaneAddresses {
    /// Those of a lane that is built while its record lookup still runs.
    pub(crate) fn looking() -> Self {
        Self {
            known: tokio::sync::watch::Sender::new(None),
            asked: tokio::sync::watch::Sender::new(Asked::default()),
        }
    }

    /// Takes a lookup's answer, empty for a first one that found none. Addresses withdraw
    /// a request made before them.
    pub(crate) fn found(&self, addresses: Vec<SocketAddr>) {
        if !addresses.is_empty() {
            self.asked.send_modify(|asked| asked.lookup = false);
        }
        self.known.send_replace(Some(addresses.into()));
    }

    /// A native attempt has ended, or a native link was lost: without a link a lookup is
    /// asked for; a reached one withdraws that and starts the pause between lookups over.
    pub(crate) fn attempted(&self, reached: bool) {
        self.asked.send_modify(|asked| {
            asked.lookup = !reached;
            asked.reached = asked.reached.wrapping_add(u32::from(reached));
        });
    }

    /// Whether no address is known, not yet or not at all.
    pub(crate) fn is_missing(&self) -> bool {
        self.known.borrow().as_ref().is_none_or(|a| a.is_empty())
    }

    /// Resolves once the first lookup has answered. cancel-safe: YES — it only watches.
    async fn answered(&self) {
        // The sender lives in `self`: the wait cannot fail.
        let _ = self.known.subscribe().wait_for(Option::is_some).await;
    }

    /// Adds the known addresses to `candidates`, waiting until `budget` for a first lookup
    /// that still runs; with none, asks for another lookup. `false` when the first lookup had
    /// not answered.
    pub(crate) async fn list(&self, candidates: &mut Vec<SocketAddr>, budget: Instant) -> bool {
        let mut answer = self.known.subscribe();
        let _ = timeout_at(budget, answer.wait_for(Option::is_some)).await;
        let known = self.known.borrow();
        match known.as_deref() {
            None | Some([]) => self.attempted(false),
            Some(known) => candidates.extend_from_slice(known),
        }
        known.is_some()
    }

    /// Runs the lookups that attempts ask for, one at a time, for the life of the lane. One
    /// starts no sooner than `pause` after the one before; while addresses are known that
    /// gap doubles up to `cap`, until a link is reached. An answer without addresses drops
    /// none. A `walk` that gives `None` did not run and is asked for again.
    /// cancel-safe: YES — a dropped lookup frees what it holds.
    pub(crate) async fn find<F>(&self, pause: Duration, cap: Duration, mut walk: impl FnMut() -> F)
    where
        F: std::future::Future<Output = Option<Vec<SocketAddr>>>,
    {
        let mut asks = self.asked.subscribe();
        let (mut last, mut wait, mut links) = (Instant::now(), Duration::ZERO, 0);
        loop {
            let Asked { lookup, reached } = *asks.borrow_and_update();
            if std::mem::replace(&mut links, reached) != reached {
                wait = Duration::ZERO;
            }
            let missing = self.is_missing();
            let due = last + if missing { pause } else { wait.max(pause) };
            if !lookup || Instant::now() < due {
                // The sender lives in `self`: the wait cannot fail.
                tokio::select! {
                    _ = asks.changed() => {}
                    () = tokio::time::sleep_until(due), if lookup => {}
                }
                continue;
            }
            self.asked.send_modify(|asked| asked.lookup = false);
            match walk().await {
                Some(found) => {
                    // Not `found`: a request made during the walk, as by a loss, stays.
                    if !found.is_empty() {
                        self.known.send_replace(Some(found.into()));
                    }
                    if !missing {
                        wait = (wait * 2).clamp(pause, cap);
                    }
                }
                None => self.attempted(false),
            }
            last = Instant::now();
        }
    }
}

/// What the attached role gives its dialer: the addresses of the lane, listed again at every
/// attempt and never looked up here, and where a refusal is told.
pub(crate) struct LaneDial {
    pub(crate) addresses: LaneAddresses,
    pub(crate) refusals: tokio::sync::watch::Sender<Option<NetworkError>>,
    /// The peer ended a link of this dialer with its access denial: it dials no more.
    pub(crate) denied: bool,
    /// The last attempt listed its candidates once the lane's lookup had answered, or that
    /// answer has been announced since ([`Self::record_arrived`]).
    pub(crate) informed: bool,
}

impl LaneDial {
    /// Resolves once when the lookup answers after an attempt that listed without it, so that
    /// the owner dials at once (leaf PDN-3). cancel-safe: YES — the mark changes only as this
    /// resolves.
    pub(crate) async fn record_arrived(&mut self) {
        if self.informed {
            return std::future::pending().await;
        }
        self.addresses.answered().await;
        self.informed = true;
    }

    /// Tells the role at once what no later candidate or attempt can help.
    pub(crate) fn tell(&self, error: NetworkError) {
        self.refusals.send_replace(Some(error));
    }

    /// A lost link: one that the peer ended with its access denial stops the dialer, any
    /// other asks for a lookup, since the peer may have moved.
    pub(crate) fn lost(&mut self, link: &Session) {
        if link.is_denied() {
            self.denied = true;
            self.tell(NetworkError::AccessDenied);
        } else {
            self.addresses.attempted(false);
        }
    }

    /// The refusals of one candidate phase.
    pub(crate) fn phase(&self) -> PhaseRefusals {
        PhaseRefusals {
            refusals: self.refusals.clone(),
            full: Arc::new(AtomicBool::new(false)),
            addresses: self.addresses.clone(),
        }
    }
}

/// The refusals of the candidates of one attempt: a denial and a closed endpoint are told at
/// once, a full pool only after every candidate ended without a session, since one of the
/// others may still connect.
#[derive(Clone)]
pub(crate) struct PhaseRefusals {
    refusals: tokio::sync::watch::Sender<Option<NetworkError>>,
    full: Arc<AtomicBool>,
    addresses: LaneAddresses,
}

impl PhaseRefusals {
    /// The failure of one candidate.
    pub(crate) fn candidate(&self, error: NetworkError) {
        match error {
            NetworkError::AccessDenied | NetworkError::Closed => {
                self.refusals.send_replace(Some(error));
            }
            NetworkError::Capacity => self.full.store(true, Ordering::Release),
            _ => {}
        }
    }

    /// The end of a candidate list or of a punch round.
    pub(crate) fn ended(&self, connected: bool) {
        self.addresses.attempted(connected);
        if !connected && self.full.load(Ordering::Acquire) {
            self.refusals.send_replace(Some(NetworkError::Capacity));
        }
    }
}

/// L0 seam: the relay negotiation target of one attempt. `None` — no relay
/// is configured, so the negotiation phase does not exist for this dialer
/// and the attempt ends typed instead of dialing unconfigured
/// infrastructure or hanging.
pub(in crate::startup::role) fn negotiation_target(
    relay: &Option<(RelayAddr, RelayOperations)>,
) -> Option<RelayAddr> {
    relay.as_ref().map(|(relay_addr, _)| *relay_addr)
}

/// The punch link of a dialer: the Client's own registration, or a lane's claim on the
/// punch desk of its Server.
pub(in crate::startup::role) enum DialLink {
    Own(PunchChannel),
    Desk(DeskLink),
}

impl DialLink {
    /// The epoch and scan state of the next attempt: the desk keeps them for a lane's peer,
    /// the Client counts its own.
    pub(in crate::startup::role) fn next_round(
        &self,
        own_epoch: &mut u32,
        own_scan: &ScanEpoch,
    ) -> (u32, ScanEpoch) {
        match self {
            Self::Own(_) => {
                *own_epoch = own_epoch.wrapping_add(1);
                (*own_epoch, own_scan.clone())
            }
            Self::Desk(link) => (link.next_epoch(), link.scan_epoch()),
        }
    }
}

impl PunchLink for DialLink {
    async fn send(&self, message: &PunchMessage, budget: Duration) -> Result<(), SendError> {
        match self {
            Self::Own(link) => link.send(message, budget).await,
            Self::Desk(link) => link.send(message, budget).await,
        }
    }

    async fn send_raw(&self, bytes: &[u8], budget: Duration) -> Result<(), SendError> {
        match self {
            Self::Own(link) => link.send_raw(bytes, budget).await,
            Self::Desk(link) => link.send_raw(bytes, budget).await,
        }
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Own(link) => link.recv_raw().await,
            Self::Desk(link) => link.recv_raw().await,
        }
    }
}

/// One punch attempt over `link` (leaf L4): the exchange, then the probes and the dial of
/// what answered. A lane's refused dial is told like that of a direct candidate.
/// cancel-safe: NO — handshakes may complete after cancellation.
#[allow(clippy::too_many_arguments)]
pub(in crate::startup::role) async fn punch_round<P: NativePort>(
    link: &mut DialLink,
    endpoint: P,
    slot: P::Slot,
    peer: PublicKey,
    (epoch, scan): (u32, ScanEpoch),
    reflexive: Option<IpAddr>,
    deadline: Instant,
    refusals: Option<&PhaseRefusals>,
) -> (Option<Session>, EndReason) {
    let candidates = punch::local_candidates(endpoint.bound(), reflexive);
    let told = refusals.cloned();
    let (session, reason) = punch::client_attempt_reasoned(
        link,
        move |address| {
            let endpoint = endpoint.clone();
            let slot = slot.clone();
            let scan = scan.clone();
            let told = told.clone();
            async move {
                let connected = punch::scan_then_connect(
                    address,
                    peer.as_bytes(),
                    scan.ring(epoch),
                    |probe_addresses| {
                        let probes = endpoint.probes();
                        async move { probes.probe_any(peer, probe_addresses).await }
                    },
                    |dial_address| endpoint.dial_native(&slot, peer, dial_address),
                )
                .await;
                if let (Some(told), Err(error)) = (&told, &connected) {
                    told.candidate(*error);
                }
                connected
            }
        },
        candidates,
        epoch,
        deadline,
        "client",
    )
    .await;
    if let Some(refusals) = refusals {
        refusals.ended(session.is_some());
    }
    (session, reason)
}

/// `RuntimeError` redaction: any failure maps to the bare dial failure; no
/// upstream text is carried.
impl From<RuntimeError> for DialError {
    fn from(_: RuntimeError) -> Self {
        DialError
    }
}

/// Type-erased forwarding handle for the active route lease. Both link types
/// are shared as `Arc`, so forward workers keep running across route
/// switches: a new route never aborts in-flight streams — the "no stale
/// snapshot replaces ongoing policy work" property. `Send + Sync` bounds are
/// required because forward workers are spawned into a capped `JoinSet`.
pub(crate) trait RouteLink: Send + Sync + 'static {
    fn forward(
        &self,
        input: LocalForward,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ForwardStats, ForwardError>> + Send + '_>,
    >;
}

impl RouteLink for Session {
    fn forward(
        &self,
        input: LocalForward,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ForwardStats, ForwardError>> + Send + '_>,
    > {
        Box::pin(self.forward_input(input))
    }
}

/// The `Mode::Signal` placeholder link is never routed (standby gate), so
/// this arm is unreachable in practice; it exists only to satisfy the trait.
impl RouteLink for () {
    fn forward(
        &self,
        input: LocalForward,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ForwardStats, ForwardError>> + Send + '_>,
    > {
        // A tracked request must always receive its classified failure.
        if let LocalForward::Tracked { reply, .. } = input {
            let _ = reply.send(Err(ForwardError::PathUnavailable));
        }
        Box::pin(std::future::ready(Err(ForwardError::PathUnavailable)))
    }
}

/// Erases the fallback link type of one active route into a shared handle.
fn shared_lease<N, F>(route: Route<N, F>) -> std::sync::Arc<dyn RouteLink>
where
    N: RouteLink,
    F: RouteLink,
{
    match route {
        Route::Native(link) => link as std::sync::Arc<dyn RouteLink>,
        Route::Yggdrasil(link) => link as std::sync::Arc<dyn RouteLink>,
    }
}

/// Object-safe seam over [`StandbyOwner`] so the retained client role needs no
/// generic parameter. The owner's boxed futures are NOT `Send`: the owner is
/// polled inline by the role waiter, never spawned, so this trait carries no
/// `Send` bound and its implementors are intentionally non-`Send`.
pub(crate) trait ErasedClientOwner {
    /// One policy advance; all state lives in the owner, so this is
    /// cancel-safe.
    fn follow<'a>(
        &'a mut self,
        lease: &'a mut Option<(PathKind, Arc<dyn RouteLink>)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<PathKind, StandbyError>> + 'a>>;
    /// A lease on the active route, erased into a shared handle.
    fn route(&self) -> Option<std::sync::Arc<dyn RouteLink>>;
    /// Joined close of both dial sides; the native dialer releases its owned
    /// relay lease here. cancel-safe: YES — resumable by another call.
    fn close(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), DialError>> + '_>>;
}

impl<D, F> ErasedClientOwner for StandbyOwner<D, F>
where
    D: Dialer + 'static,
    D::Link: RouteLink,
    F: Dialer + 'static,
    F::Link: RouteLink,
{
    fn follow<'a>(
        &'a mut self,
        lease: &'a mut Option<(PathKind, Arc<dyn RouteLink>)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<PathKind, StandbyError>> + 'a>>
    {
        // Keep the full waiter alive: its owned timers must survive Pending polls.
        Box::pin(self.follow_observing_route(move |route| {
            if route.is_none() {
                *lease = None;
            }
        }))
    }

    fn route(&self) -> Option<std::sync::Arc<dyn RouteLink>> {
        StandbyOwner::route(self).map(shared_lease)
    }

    fn close(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), DialError>> + '_>> {
        Box::pin(StandbyOwner::close(self))
    }
}

/// Yggdrasil fallback dialer over the transferred payload endpoint. As with
/// the native side, dialing only uses `&self`; the role unwraps the [`Arc`]
/// after the standby owner has been joined to close the endpoint exclusively.
pub(crate) struct YggDialer {
    endpoint: Arc<YggEndpoint>,
    peer: PublicKey,
    /// Receives the native dialer's last resolve observation for the route line.
    note: tokio::sync::watch::Receiver<Option<ResolveObservation>>,
}

impl YggDialer {
    pub(crate) fn new(
        endpoint: Arc<YggEndpoint>,
        peer: PublicKey,
        note: tokio::sync::watch::Receiver<Option<ResolveObservation>>,
    ) -> Self {
        Self {
            endpoint,
            peer,
            note,
        }
    }
}

impl Dialer for YggDialer {
    type Link = Session;

    /// One bounded dial of the pinned service key through the Yggdrasil
    /// custom transport. cancel-safe: NO — the handshake may complete after
    /// cancellation; the abandoned session closes on drop.
    async fn dial(&mut self, deadline: Instant) -> Result<Self::Link, DialError> {
        if Instant::now() >= deadline {
            return Err(DialError);
        }
        let started = std::time::Instant::now();
        match timeout_at(deadline, self.endpoint.connect(self.peer)).await {
            Ok(Ok(session)) => {
                // The standby fallback never consults the record itself: its
                // line reports the last native resolve observation, or none.
                let observation =
                    (*self.note.borrow()).unwrap_or_else(|| ResolveObservation::cached(0, 0));
                emit(client_route(
                    RoutePath::YggStandby,
                    observation,
                    elapsed_ms(started),
                ));
                Ok(session)
            }
            Ok(Err(_)) => Err(DialError),
            Err(_) => Err(DialError),
        }
    }

    /// cancel-safe: yes — level-triggered loss observation.
    async fn lost(&mut self, link: &Self::Link) {
        let _ = link.closed().await;
    }

    /// The endpoint is closed by the role; nothing is owned here.
    async fn close(&mut self) -> Result<(), DialError> {
        Ok(())
    }
}

/// The Yggdrasil fallback of a lane: its peer over the payload binding of the live Server's
/// endpoint. Without a dial side it is the fallback of a signal-mode lane and is never dialed.
pub(crate) struct LaneYgg {
    dial: Option<YggDial>,
    peer: PublicKey,
    /// Where the peer's denial is told.
    refusals: tokio::sync::watch::Sender<Option<NetworkError>>,
    /// The peer ended a link of this dialer with its access denial: it dials no more.
    denied: bool,
}

impl LaneYgg {
    pub(crate) fn new(
        dial: Option<YggDial>,
        peer: PublicKey,
        refusals: tokio::sync::watch::Sender<Option<NetworkError>>,
    ) -> Self {
        Self {
            dial,
            peer,
            refusals,
            denied: false,
        }
    }
}

impl Dialer for LaneYgg {
    type Link = Session;

    /// A free slot beside the one of this dial, for the native attempt.
    fn spare(&self) -> bool {
        self.dial.as_ref().is_some_and(|dial| dial.free_slots() > 1)
    }

    /// One bounded dial, which also waits for the binding of the key. A key that this Server
    /// does not admit fails at once. cancel-safe: NO — the handshake may complete after
    /// cancellation; the abandoned session closes on drop.
    async fn dial(&mut self, deadline: Instant) -> Result<Session, DialError> {
        let Some(dial) = self.dial.as_ref().filter(|_| !self.denied) else {
            return Err(DialError);
        };
        let started = std::time::Instant::now();
        match timeout_at(deadline, dial.connect(self.peer)).await {
            Ok(Ok(session)) => {
                // A lane keeps no resolve observation for this line.
                emit(client_route(
                    RoutePath::YggStandby,
                    ResolveObservation::cached(0, 0),
                    elapsed_ms(started),
                ));
                Ok(session)
            }
            Ok(Err(_)) | Err(_) => Err(DialError),
        }
    }

    /// Also lost once the Server no longer admits the key: the link takes no new stream, and
    /// what runs on it goes on until a `CloseLive` removal closes it.
    /// cancel-safe: yes — both observations are level-triggered.
    async fn lost(&mut self, link: &Session) {
        let Some(dial) = self.dial.as_ref() else {
            return std::future::pending().await;
        };
        tokio::select! {
            biased;
            _ = link.closed() => {}
            () = dial.unadmitted(self.peer) => {}
        }
        if link.is_denied() {
            self.denied = true;
            self.refusals.send_replace(Some(NetworkError::AccessDenied));
        }
    }

    /// Nothing is owned here: the endpoint stays with the Server.
    async fn close(&mut self) -> Result<(), DialError> {
        Ok(())
    }
}

/// Placeholder fallback for `Mode::Signal`.
///
/// Unreachable by construction: the standby owner never dials the fallback
/// in `Mode::Signal` (path/standby/follow.rs standby gate). Its link type is
/// the unit type, so no session could even be routed if the gate were bypassed.
pub(crate) struct MissingYggDialer;

impl Dialer for MissingYggDialer {
    type Link = ();

    async fn dial(&mut self, _deadline: Instant) -> Result<Self::Link, DialError> {
        Err(DialError)
    }

    async fn lost(&mut self, _link: &Self::Link) {}

    async fn close(&mut self) -> Result<(), DialError> {
        Ok(())
    }
}
