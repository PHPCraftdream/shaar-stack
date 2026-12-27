//! The type-erased route handle and standby owner seam of the retained client role, the
//! native socket seam, the punch phase and the fallback dialers (moved out of the `dialers` module,
//! which holds the native dial sequence). What a lane knows and asks of its lookups is in
//! `lane`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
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
    Session, SignaledEndpoint, YggEndpoint,
};
use crate::path::{DialError, Dialer, PathKind, Route, StandbyError, StandbyOwner};
use crate::startup::role::client::spray::{Real, SprayDial};
use crate::startup::role::server_close::DeskLink;

mod denial;
mod held;
mod lane;
mod relay;
mod trial;
pub(in crate::startup) use denial::Denial;
pub(in crate::startup::role) use held::{HELD_SESSIONS, Held, LaneLink, LaneStream, state_of};
pub(crate) use lane::{LaneAddresses, LaneDial, LaneYgg, PhaseRefusals, Refreshes};
pub(in crate::startup::role) use relay::{negotiated, reserve_once};
pub(in crate::startup) use trial::{LaneOffers, LaneTrials, TrialKit};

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
    #[cfg(test)]
    Scripted(ScriptedLink),
}

/// The punch link of the paused-clock cases: silent, instantly answering, or losing the
/// first punch Offer copy and answering later ones after a delay; offers observed in `outgoing`.
#[cfg(test)]
pub(in crate::startup::role) struct ScriptedLink {
    answers: bool,
    /// When `Some`, the first punch Offer copy is lost; later copies answer after this delay.
    pub(in crate::startup::role) delay: Option<Duration>,
    /// Every Offer seen go out: `(is_spray, epoch, Instant::now())`, clonable
    /// before the dialer is moved into an owner.
    pub(in crate::startup::role) outgoing: Arc<std::sync::Mutex<Vec<(bool, u32, Instant)>>>,
    sent: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    inbox: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

#[cfg(test)]
impl ScriptedLink {
    /// A silent (`answers == false`) or instantly answering link.
    pub(in crate::startup::role) fn new(answers: bool) -> Self {
        let (sent, inbox) = tokio::sync::mpsc::unbounded_channel();
        Self {
            answers,
            delay: None,
            outgoing: Arc::new(std::sync::Mutex::new(Vec::new())),
            sent,
            inbox,
        }
    }

    /// Records a decoded Offer in `outgoing` and reports it; no lock across an `await`.
    fn observe_raw(&self, bytes: &[u8]) -> Option<(bool, u32)> {
        let decoded = punch::decode(bytes)
            .map(|message| (false, message.epoch))
            .or_else(|| {
                crate::network::signaling::spray::decode(bytes).map(|message| (true, message.epoch))
            });
        if let Some((is_spray, epoch)) = decoded {
            let mut outgoing = self
                .outgoing
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            outgoing.push((is_spray, epoch, Instant::now()));
        }
        decoded
    }

    /// The scripted reply to one decoded Offer: a punch Offer is dropped when it is the
    /// first copy and a delay is staged; any answered Offer is replied after `delay`
    /// (punch only — the trial exchange must not wait on a spray answer). The copy count
    /// is read off `outgoing`, extended by `observe_raw` before this is called.
    async fn reply(&self, offer: (bool, u32), bytes: &[u8]) {
        if !offer.0 && self.delay.is_some() {
            let punch_seen = self
                .outgoing
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|(is_spray, ..)| !*is_spray)
                .count();
            if punch_seen == 1 {
                return; // the first copy is lost: nothing comes back.
            }
            tokio::time::sleep(self.delay.unwrap_or_default()).await;
        }
        self.answer(bytes);
    }

    /// The allowed public centre of a delayed scripted punch Answer (TEST-NET-3).
    fn scripted_centre() -> std::net::SocketAddr {
        std::net::SocketAddr::from(([203, 0, 113, 9], 40_000))
    }

    fn answer(&self, offer: &[u8]) {
        use crate::network::signaling::spray;
        let answer = if let Some(mut message) = punch::decode(offer) {
            message.kind = punch::Kind::Answer;
            // Only the delayed (second-copy) link answers with the scripted centre.
            message.candidates.clear();
            if self.delay.is_some() {
                message.candidates.push(Self::scripted_centre());
            }
            punch::encode(&message)
        } else {
            spray::decode(offer).and_then(|mut message| {
                message.kind = spray::Kind::Answer;
                message.role = spray::Role::Easy;
                message.address = std::net::SocketAddrV4::new([203, 0, 113, 9].into(), 40_000);
                message.planned = 100;
                spray::encode(&message)
            })
        };
        if let Some(answer) = answer {
            let _ = self.sent.send(answer);
        }
    }
}

impl DialLink {
    /// The birthday trial that a lane's link carries; the Client has its own.
    pub(in crate::startup::role) fn lane_spray(&self, peer: PublicKey) -> Option<SprayDial<Real>> {
        match self {
            Self::Own(_) => None,
            Self::Desk(link) => link.spray(peer),
            #[cfg(test)]
            Self::Scripted(_) => None,
        }
    }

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
            #[cfg(test)]
            Self::Scripted(_) => {
                *own_epoch = own_epoch.wrapping_add(1);
                (*own_epoch, own_scan.clone())
            }
        }
    }
}

impl PunchLink for DialLink {
    async fn send(&self, message: &PunchMessage, budget: Duration) -> Result<(), SendError> {
        match self {
            Self::Own(link) => link.send(message, budget).await,
            Self::Desk(link) => link.send(message, budget).await,
            #[cfg(test)]
            Self::Scripted(_) => match punch::encode(message) {
                Some(bytes) => self.send_raw(&bytes, budget).await,
                None => Err(SendError::Closed),
            },
        }
    }

    async fn send_raw(&self, bytes: &[u8], budget: Duration) -> Result<(), SendError> {
        match self {
            Self::Own(link) => link.send_raw(bytes, budget).await,
            Self::Desk(link) => link.send_raw(bytes, budget).await,
            #[cfg(test)]
            Self::Scripted(link) => {
                if let Some(offer) = link.observe_raw(bytes)
                    && link.answers
                {
                    link.reply(offer, bytes).await;
                }
                Ok(())
            }
        }
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Own(link) => link.recv_raw().await,
            Self::Desk(link) => link.recv_raw().await,
            #[cfg(test)]
            Self::Scripted(link) => link.inbox.recv().await,
        }
    }

    fn exchange_budget(&self) -> Duration {
        match self {
            Self::Own(link) => link.exchange_budget(),
            _ => punch::EXCHANGE_BUDGET,
        }
    }
}

/// One punch attempt over `link` (leaf L4): the exchange, then the probes and the dial
/// of what answered. A refused dial is noted, and a lane's is told like a direct one.
/// cancel-safe: NO — handshakes may complete after cancellation.
#[allow(clippy::too_many_arguments)]
pub(in crate::startup::role) async fn punch_round<P: NativePort, L: PunchLink>(
    link: &mut L,
    endpoint: P,
    slot: P::Slot,
    peer: PublicKey,
    (epoch, scan): (u32, ScanEpoch),
    reflexive: Option<IpAddr>,
    deadline: Instant,
    refusals: Option<&PhaseRefusals>,
    denial: &Denial,
    #[cfg(test)] scripted: bool,
) -> (Option<Session>, EndReason) {
    let candidates = punch::local_candidates(endpoint.bound(), reflexive);
    let told = refusals.cloned();
    let denial = denial.clone();
    let (session, reason) = punch::client_attempt_reasoned(
        link,
        move |address| {
            let endpoint = endpoint.clone();
            let slot = slot.clone();
            let scan = scan.clone();
            let told = told.clone();
            let denial = denial.clone();
            async move {
                let endpoint = &endpoint;
                let connected = punch::scan_then_connect(
                    address,
                    peer.as_bytes(),
                    scan.ring(epoch),
                    |probe_addresses| {
                        let probes = endpoint.probes();
                        async move {
                            // cfg(test): only the scripted link's own centre is
                            // stubbed; other cfg(test) links dial it for real.
                            #[cfg(test)]
                            if scripted
                                && probe_addresses.first() == Some(&ScriptedLink::scripted_centre())
                            {
                                return std::future::pending().await;
                            }
                            probes.probe_any(peer, probe_addresses).await
                        }
                    },
                    |dial_address| async move {
                        // cfg(test): the scripted centre is never connected to.
                        #[cfg(test)]
                        if scripted && dial_address == ScriptedLink::scripted_centre() {
                            return Err(NetworkError::Deadline);
                        }
                        endpoint.dial_native(&slot, peer, dial_address).await
                    },
                )
                .await;
                if let Err(error) = &connected {
                    denial.note(*error);
                    if let Some(told) = &told {
                        told.candidate(*error);
                    }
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

/// Resolves once a hit waits for the next dial or a lane's record arrived after an attempt
/// without it; never without either. cancel-safe: YES — both halves are.
pub(in crate::startup::role) async fn woken(
    spray: Option<&mut SprayDial<Real>>,
    lane: Option<&mut LaneDial>,
) {
    let hit = async {
        match spray {
            Some(spray) => spray.ready().await,
            None => std::future::pending().await,
        }
    };
    let record = async {
        match lane {
            Some(lane) => lane.record_arrived().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = hit => {}
        () = record => {}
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

    /// Whether the peer ended the held session with its access denial: a
    /// synchronous, level-triggered fact read at the shutdown of the role.
    /// The `()` placeholder is never routed, so the default is `false`.
    fn reports_denial(&self) -> bool {
        false
    }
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

    fn reports_denial(&self) -> bool {
        Session::is_denied(self)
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
    #[cfg(test)]
    fn follow<'a>(
        &'a mut self,
        lease: &'a mut Option<(PathKind, Arc<dyn RouteLink>)>,
        client_idle: Option<&'a tokio::sync::watch::Sender<bool>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<PathKind, StandbyError>> + 'a>>
    {
        self.follow_with_path(lease, client_idle, None)
    }
    fn follow_with_path<'a>(
        &'a mut self,
        lease: &'a mut Option<(PathKind, Arc<dyn RouteLink>)>,
        client_idle: Option<&'a tokio::sync::watch::Sender<bool>>,
        observe: Option<&'a dyn Fn(Option<PathKind>)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<PathKind, StandbyError>> + 'a>>;
    /// [`StandbyOwner::wait_for_ready`]: resolves once the pause is over, so a
    /// fresh budget round can start immediately; returns the kind of a route
    /// installed along the way, if any.
    fn wait_for_ready(
        &mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<PathKind>, StandbyError>> + '_>,
    >;
    /// [`StandbyOwner::stream_opened`].
    fn stream_opened(&mut self);
    /// [`StandbyOwner::new_round`].
    fn new_round(&mut self);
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
    fn follow_with_path<'a>(
        &'a mut self,
        lease: &'a mut Option<(PathKind, Arc<dyn RouteLink>)>,
        client_idle: Option<&'a tokio::sync::watch::Sender<bool>>,
        observe: Option<&'a dyn Fn(Option<PathKind>)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<PathKind, StandbyError>> + 'a>>
    {
        // Keep the full waiter alive: its owned timers must survive Pending polls.
        Box::pin(self.follow_observing_dials(move |route, dialing| {
            if let Some(observe) = observe {
                observe(route);
            }
            // The lease still names the native link when that link goes away.
            let lost =
                matches!(lease, Some((PathKind::Native, _))) && route != Some(PathKind::Native);
            if let Some(sender) = client_idle {
                // Enter discovery rest only between dials. Once resting, a
                // fallback retry is not native loss, even across follow calls.
                let reported = sender.send_if_modified(|resting| {
                    let native = route == Some(PathKind::Native);
                    let eligible = native && !dialing;
                    let next = eligible || (native && *resting);
                    std::mem::replace(resting, next) != next
                });
                // A loss before the first rest changes no value, yet the resolver must probe.
                if lost && !reported {
                    sender.send_modify(|_| {});
                }
            }
            if route.is_none() || lost {
                *lease = None;
            }
        }))
    }

    fn wait_for_ready(
        &mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<PathKind>, StandbyError>> + '_>,
    > {
        Box::pin(StandbyOwner::wait_for_ready(self))
    }

    fn stream_opened(&mut self) {
        StandbyOwner::stream_opened(self);
    }

    fn new_round(&mut self) {
        StandbyOwner::new_round(self);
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
    /// The peer refused this key: it dials no more.
    denied: bool,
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
            denied: false,
        }
    }
}

impl Dialer for YggDialer {
    type Link = Session;

    /// One bounded dial of the pinned service key through the Yggdrasil
    /// custom transport. cancel-safe: NO — the handshake may complete after
    /// cancellation; the abandoned session closes on drop.
    async fn dial(&mut self, deadline: Instant) -> Result<Self::Link, DialError> {
        if Instant::now() >= deadline || self.denied {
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
            Ok(Err(error)) => {
                self.denied |= error == NetworkError::AccessDenied;
                Err(DialError)
            }
            Err(_) => Err(DialError),
        }
    }

    fn denied(&self) -> bool {
        self.denied
    }

    /// cancel-safe: yes — level-triggered loss observation.
    async fn lost(&mut self, link: &Self::Link) {
        self.denied |= link.closed().await == NetworkError::AccessDenied;
    }

    /// The endpoint is closed by the role; nothing is owned here.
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
