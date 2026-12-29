//! The hit endpoint (leaf BDAY-2b): a private custom-only iroh endpoint whose one transport is the
//! hit transport, so that QUIC runs over the UDP socket a birthday-trial hit gave a NAT mapping.
//!
//! It has the shape of the Yggdrasil endpoint: the allowlist, the admission slots shared with the
//! main endpoints, the checks of the peer key and of the source address, a `Session` out. It is
//! bound when a hit arrives and closed with its session, so no transport sits idle at any start.
//! Its one custom path is the hit peer's, which is why the common application-data filter (custom
//! paths only) cannot confuse it with the signaling path of the main endpoint.

use std::{io, net::SocketAddrV4, sync::Arc, time::Duration};

use iroh::{
    EndpointAddr, TransportAddr,
    endpoint::{IncomingAddr, VarInt},
};
use shaar_p2p::{
    HitCounts, HitHandle, HitSilence, HitTransport, Reject, hit_custom_addr, hit_endpoint,
};
use tokio::net::UdpSocket;
#[cfg(test)]
use tokio::sync::Notify;
use tokio::sync::Semaphore;

use super::policy::KeyLookup;
use super::policy::pending::Answered;
use super::ygg::custom_only_builder;
use crate::identity::{Identity, PeerKey};
use crate::network::{
    ALPN, Accepted, AdmissionPermit, AdmissionSlots, Allowlist, CONTROL_ALPN, ControlContext,
    ControlPort, FailureKind, Limits, NetworkError, Offer, OfferFailure, Session, classify_control,
    session::ACCESS_DENIED,
};

#[cfg(test)]
mod control_tests;
pub(crate) mod handover;
#[cfg(test)]
mod handover_tests;
#[cfg(test)]
#[path = "tests/program_close.rs"]
pub(crate) mod program_close;
#[cfg(test)]
mod tests;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Most refused hit endpoints that stay attached at once to send their close.
static REFUSAL_FLUSHES: Semaphore = Semaphore::const_new(8);
/// Most hit endpoints that stay attached at once to send the close that the program asked for.
/// Apart from the refusals, which strangers can cause.
const CLOSE_PLACES: u32 = 32;
static CLOSE_FLUSHES: Semaphore = Semaphore::const_new(CLOSE_PLACES as usize);
/// Longest a hit endpoint stays attached to send its close.
const FLUSH_BOUND: Duration = Duration::from_secs(1);

/// Test-only pause between the accept's peer checks and its `admit()` (finding 2 regression):
/// one gate per endpoint, so parallel tests never share it. The test arms it, waits for the
/// accept side to signal arrival, saturates the pool, then releases.
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct AcceptGate {
    armed: Arc<AtomicBool>,
    arrived: Arc<Notify>,
    release: Arc<Notify>,
}
#[cfg(test)]
impl AcceptGate {
    fn armed() -> Self {
        Self {
            armed: Arc::new(AtomicBool::new(true)),
            arrived: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        }
    }

    /// Test seam: resolves after the accept side reached the gate.
    pub(crate) async fn wait_arrived(&self) {
        self.arrived.notified().await;
    }

    /// Lets the parked accept continue. `notify_one` stores a permit, so the release is never
    /// lost even if the accept side has not polled `notified` yet.
    pub(crate) fn release(&self) {
        self.armed.store(false, Ordering::Release);
        self.release.notify_one();
    }
}

/// What a hit session leaves for a resume (leaf RESUME-1): the socket that holds the NAT mapping,
/// and the endpoint of the peer on it. The socket is shared, so it outlives the endpoint of the
/// session; a later endpoint is attached over it with [`HitEndpoint::attach_shared`].
#[derive(Clone)]
pub(crate) struct HitResume {
    pub(crate) socket: Arc<UdpSocket>,
    pub(crate) peer: SocketAddrV4,
    /// The handover that made the session: it makes the next one.
    pub(crate) handover: Arc<handover::Handover>,
}

/// One endpoint serves one hit peer; a new hit is a new endpoint.
pub(crate) struct HitEndpoint {
    inner: iroh::Endpoint,
    handle: HitHandle,
    peer: Option<SocketAddrV4>,
    allowlist: Allowlist,
    slots: AdmissionSlots,
    // Test observation of the built QUIC transport, before it is moved into the builder.
    #[cfg(test)]
    transport_debug: String,
    // Only the policy's bounded answer history is used; hit handshakes never park.
    answers: std::sync::Mutex<Box<Answered>>,
    control: Option<ControlPort>,
    #[cfg(test)]
    gate: Option<AcceptGate>,
}

impl HitEndpoint {
    /// Binds with no socket attached: nothing is sent or received until [`Self::attach_shared`].
    /// `slots` is the admission pool shared with the main endpoints; it is never closed here.
    /// cancel-safe: NO — cancellation does not prove bind completion.
    #[cfg(test)]
    pub(crate) async fn bind(
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        slots: AdmissionSlots,
    ) -> Result<Self, NetworkError> {
        Self::bind_with_settings(
            identity,
            allowlist,
            limits,
            slots,
            crate::ConnectionSettings::default(),
        )
        .await
    }

    pub(crate) async fn bind_with_settings(
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        slots: AdmissionSlots,
        settings: crate::ConnectionSettings,
    ) -> Result<Self, NetworkError> {
        let (hit_transport, handle) = HitTransport::new();
        let quic = super::ygg::custom_transport_with_settings(true, settings);
        #[cfg(test)]
        let transport_debug = format!("{quic:?}");
        let inner = custom_only_builder(identity, limits, quic)
            .add_custom_transport(hit_transport)
            .bind()
            .await
            .map_err(|error| NetworkError::Bind {
                kind: FailureKind::from_bind(&error),
            })?;
        if !inner.bound_sockets().is_empty() {
            inner.close().await;
            return Err(NetworkError::InvalidAddress);
        }
        Ok(Self {
            inner,
            handle,
            peer: None,
            allowlist,
            slots,
            answers: std::sync::Mutex::new(Box::new(Answered::new())),
            control: None,
            #[cfg(test)]
            transport_debug,
            #[cfg(test)]
            gate: None,
        })
    }

    pub(crate) fn id(&self) -> PeerKey {
        PeerKey::from_iroh(self.inner.id())
    }

    /// Test seam: installs an armed accept gate and returns it for the test.
    #[cfg(test)]
    pub(crate) fn install_accept_gate_for_tests(&mut self) -> AcceptGate {
        let gate = AcceptGate::armed();
        self.gate = Some(gate.clone());
        gate
    }

    /// Installs the control-pool context shared with the other endpoints.
    pub(crate) fn attach_control(&mut self, control: ControlContext) {
        self.control = Some(ControlPort::new(&self.inner, control));
    }

    /// The datagrams that passed through the hit socket so far, in each direction.
    pub(crate) fn counts(&self) -> HitCounts {
        self.handle.counts()
    }

    /// How long the hit path was silent (leaf SILENCE-1).
    pub(crate) fn silence(&self) -> HitSilence {
        self.handle.silence()
    }

    /// What a resume keeps of this endpoint (leaf RESUME-1): the socket and the peer's endpoint
    /// that the transport serves now; `None` without a socket.
    pub(crate) fn resume(&self, handover: Arc<handover::Handover>) -> Option<HitResume> {
        Some(HitResume {
            socket: self.handle.socket()?,
            peer: self.handle.peer()?,
            handover,
        })
    }

    /// [`Self::attach_shared`] for an owned socket.
    #[cfg(test)]
    pub(crate) fn attach(
        &mut self,
        socket: UdpSocket,
        peer: SocketAddrV4,
        reject: Reject,
    ) -> Result<(), NetworkError> {
        self.attach_shared(Arc::new(socket), peer, reject)
    }

    /// Hands the hit socket and the hit peer's endpoint to the endpoint, once: from now on the
    /// QUIC packets for `peer` leave through `socket`, and what arrives on it from `peer`, except
    /// what `reject` names (the trial's own datagrams), goes to QUIC. The socket is shared, so it
    /// may be that of a lost hit session, which still holds the NAT mapping (leaf RESUME-1).
    pub(crate) fn attach_shared(
        &mut self,
        socket: Arc<UdpSocket>,
        peer: SocketAddrV4,
        reject: Reject,
    ) -> Result<(), NetworkError> {
        if self.peer.is_some() {
            return Err(NetworkError::InvalidAddress);
        }
        self.handle
            .attach_shared(socket.clone(), peer, reject)
            .map_err(|error| match error.kind() {
                io::ErrorKind::InvalidInput => NetworkError::InvalidAddress,
                io::ErrorKind::BrokenPipe => NetworkError::Closed,
                _ => NetworkError::native_path(error),
            })?;
        // Only the winning socket, after successful attachment. Either request may be
        // capped or refused by the OS without invalidating the path.
        #[cfg(any(unix, windows))]
        {
            const BYTES: usize = 1024 * 1024;
            let buffers = iroh::endpoint::CustomUdpSocketRef::from(socket.as_ref());
            let _ = buffers.set_recv_buffer_size(BYTES);
            let _ = buffers.set_send_buffer_size(BYTES);
        }
        self.peer = Some(peer);
        Ok(())
    }

    fn admit(&self) -> Result<AdmissionPermit, NetworkError> {
        if self.inner.is_closed() {
            return Err(NetworkError::Closed);
        }
        self.slots.try_admit().map_err(|_| NetworkError::Capacity)
    }

    /// Read-only saturation preflight: it takes and drops no permit. A full data pool offers
    /// control alone.
    fn offer(&self) -> Option<Offer> {
        if self.inner.is_closed() {
            return None;
        }
        Offer::of(&self.slots, self.control.as_ref())
    }

    /// Dials the hit peer, which must hold `peer` as its key.
    /// cancel-safe: NO — a connection attempt may be completed remotely after cancellation.
    pub(crate) async fn connect(&self, peer: PeerKey) -> Result<Session, NetworkError> {
        if !self.allowlist.contains(&peer) {
            return Err(NetworkError::AccessDenied);
        }
        let peer = peer.to_iroh();
        let endpoint = self.peer.ok_or(NetworkError::InvalidAddress)?;
        let admission = self.admit()?;
        let remote =
            EndpointAddr::from_parts(peer, [TransportAddr::Custom(hit_custom_addr(endpoint))]);
        let handshake = async {
            let connection = self
                .inner
                .connect(remote, ALPN)
                .await
                .map_err(NetworkError::from_connect)?;
            if connection.remote_id() != peer {
                connection.close(VarInt::from_u32(2), b"");
                return Err(NetworkError::PeerMismatch);
            }
            Self::session(self.origin(), connection, admission)
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .map_err(|_| NetworkError::Deadline)?
    }

    /// Accepts the next data handshake from the hit peer (tests only).
    /// cancel-safe: NO — a received Initial may be consumed before cancellation;
    /// it is not replayed.
    #[cfg(test)]
    pub(crate) async fn accept(&self) -> Result<Session, NetworkError> {
        self.accept_any().await?.into_data_or_refuse()
    }

    /// Accepts the next handshake (data or control by ALPN).
    /// cancel-safe: NO — a received Initial may be consumed before cancellation;
    /// it is not replayed.
    pub(crate) async fn accept_any(&self) -> Result<Accepted, NetworkError> {
        self.accept_inner(None).await
    }

    /// [`Self::accept_any`] for a peer bound by key: the TLS `remote_id` must equal `expected`
    /// even when another allowed key would also pass the allowlist.
    /// cancel-safe: NO — a received Initial may be consumed before cancellation;
    /// it is not replayed.
    pub(crate) async fn accept_any_expected(
        &self,
        expected: PeerKey,
    ) -> Result<Accepted, NetworkError> {
        self.accept_inner(Some(expected)).await
    }

    /// [`Self::accept_any`] bound by key, returning data sessions only (tests only).
    #[cfg(test)]
    pub(crate) async fn accept_expected(&self, expected: PeerKey) -> Result<Session, NetworkError> {
        self.accept_inner(Some(expected))
            .await?
            .into_data_or_refuse()
    }

    /// The shared accept path: the source is checked, a saturated pool is refused read-only
    /// before any TLS work, then the handshake is awaited under the deadline, then the allowlist
    /// and the optional expected key are verified — and only then is a session permit taken, so a
    /// parked handshake holds none.
    async fn accept_inner(&self, expected: Option<PeerKey>) -> Result<Accepted, NetworkError> {
        let (incoming, offer) = loop {
            let incoming = self.inner.accept().await.ok_or(NetworkError::Closed)?;
            // Check and record under one lock across concurrent accepts. Neither the
            // next accept nor the handshake runs with the lock held.
            let mut answers = self
                .answers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(incoming) = answers.fresh(incoming) else {
                continue;
            };
            if !self.is_peer(&incoming.remote_addr()) {
                answers.refuse(incoming);
                return Err(NetworkError::PeerMismatch);
            }
            let Some(offer) = self.offer() else {
                answers.refuse(incoming);
                return Err(NetworkError::Capacity);
            };
            break (incoming, offer);
        };
        let connection = tokio::time::timeout(HANDSHAKE_TIMEOUT, offer.handshake(incoming))
            .await
            .map_err(|_| NetworkError::Deadline)?
            .map_err(|failure| match failure {
                OfferFailure::NoDataSlot => NetworkError::Capacity,
                OfferFailure::Handshake(error) => NetworkError::Handshake {
                    kind: FailureKind::from_connecting(&error),
                },
            })?;
        let remote = PeerKey::from_iroh(connection.remote_id());
        if expected.is_some_and(|key| key != remote) {
            connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
            return Err(NetworkError::PeerMismatch);
        }
        // #963.2: the hit path records the MINIMAL expected-peer case only —
        // an authenticated key the table does not hold, bound to exactly the
        // expected peer of this exchange, closed first as always, observed
        // only on the data ALPN. An unbound accept records nothing.
        match self.allowlist.lookup(&remote) {
            KeyLookup::Active => {}
            refusal @ (KeyLookup::Refused | KeyLookup::Paused | KeyLookup::Absent) => {
                connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
                if refusal == KeyLookup::Absent
                    && expected == Some(remote)
                    && connection.alpn() == ALPN
                {
                    self.allowlist.record_unlisted(remote);
                }
                return Err(NetworkError::AccessDenied);
            }
        }
        // Test seam: pause here, authenticated and allowlisted, but holding no permit yet.
        #[cfg(test)]
        if let Some(gate) = &self.gate
            && gate.armed.load(Ordering::Acquire)
        {
            gate.arrived.notify_one();
            while gate.armed.load(Ordering::Acquire) {
                gate.release.notified().await;
            }
        }
        if connection.alpn() == CONTROL_ALPN {
            let own = self.id();
            return classify_control(
                connection,
                remote,
                own,
                &self.allowlist,
                self.control.as_ref().map(ControlPort::context),
            )
            .map(Accepted::Control);
        }
        if connection.alpn() != ALPN {
            connection.close(VarInt::from_u32(2), b"");
            return Err(NetworkError::Protocol);
        }
        let admission = match self.admit() {
            Ok(admission) => admission,
            Err(error) => {
                connection.close(VarInt::from_u32(2), b"");
                return Err(error);
            }
        };
        Self::session(self.origin(), connection, admission).map(Accepted::Data)
    }

    /// Lets the transport follow the source of the first QUIC datagram when the hit peer has said
    /// nothing (leaf HANDOVER-2); the side that accepts the handshake calls it before `accept`.
    pub(crate) fn follow_first_source(&self) {
        self.handle.follow_first_source();
    }

    /// Whether a source is the peer that the transport serves now (the hit peer, or the source it
    /// followed) and nothing else.
    fn is_peer(&self, source: &IncomingAddr) -> bool {
        match (source, self.handle.peer()) {
            (IncomingAddr::Custom(address), Some(peer)) => hit_endpoint(address) == Some(peer),
            _ => false,
        }
    }

    /// The local provenance recorded in every session this endpoint admits:
    /// the hit endpoint's own key and the shared admission pool it binds.
    fn origin(&self) -> super::super::session::Origin {
        super::super::session::Origin::new(PeerKey::from_iroh(self.inner.id()), &self.slots)
    }

    /// The session of this endpoint counts its custom path as the direct path.
    fn session(
        origin: super::super::session::Origin,
        connection: iroh::endpoint::Connection,
        admission: AdmissionPermit,
    ) -> Result<Session, NetworkError> {
        let mut session = super::Endpoint::session(origin, connection, admission)?;
        session.direct_custom = true;
        session.established = Some(std::time::Instant::now());
        Ok(session)
    }

    /// Releases the hit socket and closes the endpoint after the drain of its connections. The
    /// shared admission pool stays open: it belongs to the main endpoints.
    /// cancel-safe: NO — cancellation drops the owner but does not finish the async drain.
    pub(crate) async fn close(self) {
        self.handle.detach();
        self.inner.close().await;
    }

    /// The end of the endpoint of a refused session: the close frame leaves over the hit
    /// socket before the socket is detached, in a task of its own, so the caller does not
    /// wait. No resume may follow on this socket. Above [`REFUSAL_FLUSHES`], or with no
    /// runtime, the socket is detached at once and the peer learns by its idle timeout.
    pub(in crate::network) fn close_after_flush(self) {
        self.flush_within(&REFUSAL_FLUSHES);
    }

    /// [`Self::close_after_flush`] for a connection that this side has closed itself, so that the
    /// peer gets the reason. Above [`CLOSE_PLACES`] the peer learns by its idle timeout.
    pub(in crate::network) fn close_after_own_close(self) {
        self.flush_within(&CLOSE_FLUSHES);
    }

    fn flush_within(self, places: &'static Semaphore) {
        let (Ok(place), Ok(runtime)) =
            (places.try_acquire(), tokio::runtime::Handle::try_current())
        else {
            return self.close_in_background();
        };
        // The role's joined close waits for this task through the lease.
        let queue = crate::network::cleanup::current();
        let lease = crate::network::cleanup::acquire_lease(queue.as_ref());
        runtime.spawn(async move {
            let _held = (place, lease);
            let _ = tokio::time::timeout(FLUSH_BOUND, self.inner.close()).await;
            self.handle.detach();
        });
    }

    /// The close of an endpoint that a session owned, started from the session's drop. A drop
    /// inside a role runtime — on the role thread or on one of its wrapped blocking closures,
    /// both of which run under the role's composite context — hands the close future to that
    /// role's cleanup facility, which the role drains to completion before its joined
    /// acknowledgement. A drop inside any other runtime detaches the spawned close on that
    /// runtime unjoined; a drop on a foreign thread with no role context and no runtime
    /// abandons the close outright, and the endpoint is dropped instead.
    pub(in crate::network) fn close_in_background(self) {
        // Detached before anything yields: a resume attaches a new endpoint to the same socket and
        // the two must never read it together.
        self.handle.detach();
        if let Err(close) = crate::network::cleanup::submit(self.close())
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(close);
        }
    }
}

/// Waits until the closes that the program asked for have left, at most [`FLUSH_BOUND`]. For a
/// role that runs without a cleanup queue, as in the command line programs: its runtime ends
/// with it, and a task that still sends would end too. Elsewhere the queue waits for them.
/// cancel-safe: YES.
pub(crate) async fn closes_sent() {
    if crate::network::cleanup::current().is_none() {
        let _ = tokio::time::timeout(FLUSH_BOUND, CLOSE_FLUSHES.acquire_many(CLOSE_PLACES)).await;
    }
}
