//! Bounded native QUIC admission and separately owned signaling carrier construction.
//!
//! A session authenticates the TLS peer, not a target TCP connection. Forwarding
//! is a separate layer. No raw endpoint/connection handle or early-data API is exposed.

mod admission;
mod error;
mod forwarding;
pub(crate) mod session;
pub(crate) mod signaling;
use crate::identity::Identity;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) use admission::AllowlistObserver;
pub use admission::{Allowlist, Endpoint, KeyAccess, Limits};
pub(crate) use admission::{INITIAL_RTT, connection_defaults};
// The live allowlist mutations and their typed refusal (L3a/L3b) stay crate-private.
pub(crate) use admission::AccessError;
pub(crate) use admission::Refusal;
pub(crate) use admission::{FALLBACK_PLACES, KeyPause};
// The #963.2 refusal observer: public through `ServerControl::refusal_observer`.
pub use admission::{RefusalReceiver, UnlistedRefusal};
pub use session::MAX_SESSIONS_PER_KEY;
#[cfg(any(feature = "peer-probe", test))]
pub use session::refusal_probe;
// Narrow crate-private re-export: the composed startup builds the custom-only
// payload endpoint from the admitted bridge (a production consumer exists).
pub(crate) use admission::ygg::YggEndpoint;
// The dial side of that endpoint, lent to the lanes of a live Server (PDN-3).
pub(crate) use admission::ygg::{YggClaim, YggDial};
// The native packet gate that the lane standby cases block and open.
#[cfg(test)]
pub(crate) use admission::ygg::NativeGate;
// The failure-only native accept-progress probe of the acceptor fairness
// diagnostics (Task 959): armed per endpoint address by the live-role case.
#[cfg(test)]
pub(crate) use admission::{
    arm_native_accept_probe_for_tests, native_accept_probe_report_for_tests,
};
// The slotless punch probe capability the server-side responders drive and
// the native dial handle of a live Server (MES-1a): both live with the
// endpoint family in the signaling subtree.
pub(crate) use signaling::{NativeDial, ProbeHandle};
// The encapsulated shared admission-pool handle, flowed across every
// endpoint/accessor/hand-over/provenance boundary (ADAPTER-B4). Defined here
// (not in `admission`) so the module stays under its line cap; the raw
// semaphore stays encapsulated.
/// The ONE shared final-admission pool the Server hands across every admission
/// boundary (native endpoint, hit handover, Yggdrasil endpoint, adapter acceptance
/// and carrier handshake). A newtype over the raw pool `Arc`, wrapped EXACTLY once
/// at construction (`of`): every further share is a plain `Clone` with the same pointer
/// identity (`pool_token`); no raw pool access or permit acquire is exposed beyond `try_admit`.
#[derive(Clone)]
pub(crate) struct AdmissionSlots(std::sync::Arc<Semaphore>, session::observe::Histories);

impl AdmissionSlots {
    /// One fresh pool with `sessions` final admission permits: the single
    /// wrap point of the raw semaphore `Arc`.
    pub(crate) fn of(sessions: usize) -> Self {
        Self(
            std::sync::Arc::new(Semaphore::new(sessions)),
            Default::default(),
        )
    }
    /// The non-queued final admission: no unbounded waiter queue through it.
    pub(crate) fn try_admit(&self) -> Result<AdmissionPermit, tokio::sync::TryAcquireError> {
        std::sync::Arc::clone(&self.0)
            .try_acquire_owned()
            .map(|permit| AdmissionPermit::of_raw(permit, self.1.clone()))
    }
    pub(crate) fn available_permits(&self) -> usize {
        self.0.available_permits()
    }
    /// Test oracle only: whether the pool was closed (`close`); not part of
    /// the admission API, so it stays under `cfg(test)`.
    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
    pub(crate) fn pool_token(&self) -> usize {
        std::sync::Arc::as_ptr(&self.0) as *const u8 as usize
    }
}

/// One admission slot for the candidates of one outbound dial: the candidate whose session it
/// becomes takes it, so a dial holds one slot however many addresses it tries.
#[derive(Clone)]
pub(crate) struct DialSlot(std::sync::Arc<std::sync::Mutex<Option<AdmissionPermit>>>);

impl DialSlot {
    fn of(permit: AdmissionPermit) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(Some(permit))))
    }
    /// The lock is held for the take alone, never across an await.
    fn take(&self) -> Option<AdmissionPermit> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// The slot of a Client's candidates that are being dialed at this moment. The first of them takes
/// it from the pool, those that start beside it share it, and it is back in the pool when the last
/// has ended without a session: a pool of one place must stay free between the phases of a dial,
/// where a birthday-trial hit or the relay negotiation takes it.
#[derive(Clone, Default)]
pub(crate) struct RunningSlot(
    std::sync::Arc<std::sync::Mutex<std::sync::Weak<std::sync::Mutex<Option<AdmissionPermit>>>>>,
);

impl RunningSlot {
    /// The lock is held for the look alone, never across an await.
    fn join(&self, dial: &NativeDial) -> Result<DialSlot, NetworkError> {
        let mut running = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = running.upgrade() {
            return Ok(DialSlot(slot));
        }
        let slot = dial.reserve()?;
        *running = std::sync::Arc::downgrade(&slot.0);
        Ok(slot)
    }

    /// One candidate of the Client's dial.
    /// cancel-safe: NO — see [`NativeDial::dial_in`].
    pub(crate) async fn dial(
        &self,
        endpoint: &SignaledEndpoint,
        peer: iroh_base::PublicKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError> {
        let dial = endpoint.native_dial();
        let slot = self.join(&dial)?;
        dial.dial_in(&slot, crate::identity::PeerKey::from_iroh(peer), address)
            .await
    }
}

/// The IPv4 address of this host toward its router: the source that the system picks for a
/// foreign address. The socket is only connected, so nothing is sent. Asked anew each time, it
/// follows a change of the network; `None` without a route.
pub(crate) fn home_address() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // TEST-NET-1: routed as any foreign address, owned by nobody.
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

// The ownership of one admitted slot: a Session holds exactly one for its
// lifetime; the raw permit never leaves the admission subtree.
/// The ownership of one admitted session slot: a newtype over the raw tokio
/// permit, held for the lifetime of one authenticated [`Session`] (dropping it
/// releases the slot). No raw permit accessor is exposed — the permit moves
/// straight into a `Session` at construction.
pub(crate) struct AdmissionPermit {
    _permit: OwnedSemaphorePermit,
    histories: session::observe::Histories,
}

impl AdmissionPermit {
    /// Wraps the raw owned permit exactly once, at acquisition. Private to the
    /// `network` module subtree: only the admission acquisition paths wrap one.
    fn of_raw(permit: OwnedSemaphorePermit, histories: session::observe::Histories) -> Self {
        Self {
            _permit: permit,
            histories,
        }
    }
}
// The handover of a birthday-trial hit into a session (leaf BDAY-2c), used by both roles.
pub(crate) use admission::budget::{
    Activation, Budget as RegistryBudget, BudgetError as RegistryBudgetError, Registration,
};
pub(crate) use admission::hit::handover::{
    Direction as HitDirection, Handover, HitDenial, HitSink, RESUME_WINDOW, ResumeReport,
    keep_resume, may_resume, resume_window,
};
#[cfg(test)]
pub(crate) use admission::hit::program_close::{hit_pair, told};
pub(crate) use admission::hit::{HitResume, closes_sent};
#[doc(hidden)]
pub use error::RefusalLines;
pub use error::{FailureKind, NetworkError};
pub(crate) use forwarding::LocalForward;
pub(crate) use forwarding::StreamGate;
pub use forwarding::{
    DEFAULT_MAX_FRAME, ForwardError, ForwardStats, FrameError, FrameReader, FrameWriter, Framed,
    SendStart, ServeReport, ServiceStream, observe,
};
pub use session::Session;
pub use session::observe::{
    ConnectionActionError, ConnectionObserver, ConnectionSnapshot, ConnectionState,
};
pub(crate) use session::observe::{History, RouteLinks};
// The FLEX-L4a control channel: admission, serve loop and shared context.
pub(crate) use session::control::{
    Accepted, AdmissionGate, CONTROL_CONNECTIONS, ControlConnection, ControlContext, ControlPort,
    ControlSlots, Offer, OfferFailure, classify_control, spawn_control,
};
// FLEX-L4b: the rotation state of the live table and what the Server's desk answers with.
pub(crate) use session::control::{
    Acceptance, Answer, AnswerFuture, Confirmation, Flight, Gone, OuterAnswer, Request,
    RotationAnswers,
};
pub use session::control::{RotationOffer, RotationOfferError, RotationPhase};
// The tests drive the exchange and the serve loop directly.
#[cfg(test)]
pub(crate) use session::control::{exchange, exchange_on, serve_control};
// The local provenance of one session, read by the Server ingress.
pub(crate) use session::Origin;
// Crate-visible re-export of the private session cleanup facility for runtime consumers.
pub(crate) use session::cleanup;
pub(crate) use signaling::SignaledEndpoint;
pub use signaling::ports;

/// Exact protocol identifier; no compatibility with historical draft protocols.
/// `/2` adds the stream-budget refusal status 3 of the forwarding exchange.
pub const ALPN: &[u8] = b"shaar/tcp/2";

/// Separate control-channel ALPN (FLEX-L4a); never carries payload.
pub(crate) const CONTROL_ALPN: &[u8] = b"shaar/control/1";

const STREAM_LIMIT: u8 = 16;

/// QUIC-level concurrent bidi stream window advertised to the peer. quinn
/// queues `MAX_STREAMS` credit only once the unannounced share exceeds
/// `window / 8` (`queue_max_stream_id`), so the peer's announced budget can
/// trail freed streams by up to `window / 8`. Advertising the bare
/// `STREAM_LIMIT` therefore denied a peer its promised 16 concurrent streams
/// after drain history (P14 finding 12); this window keeps
/// `window - window / 8 >= STREAM_LIMIT`, so 16 concurrent opens always fit.
const STREAM_TRANSPORT_LIMIT: u8 = STREAM_LIMIT + 2;

/// The addresses a bind tries, in order (leaf SET-1b). With a port of zero on an address that is
/// not loopback, the ports of the fixed set in the order of the endpoint's own key come first, so
/// that the port is known to anyone who knows the key; a busy one is skipped, and the address
/// itself (an ephemeral port) is the last attempt. An explicit port, and any loopback address, are
/// tried as they are.
pub(crate) fn bind_attempts(identity: &Identity, address: SocketAddr) -> Vec<SocketAddr> {
    if address.port() != 0 || address.ip().is_loopback() {
        return vec![address];
    }
    ports::order(&identity.public_key_bytes())
        .into_iter()
        .map(|port| SocketAddr::new(address.ip(), port))
        .chain(std::iter::once(address))
        .collect()
}

/// [`bind_attempts`] without the ports of the set whose loopback address another socket holds.
/// Windows lets a socket on the unspecified address share such a port, and every datagram to
/// `127.0.0.1` then goes to the other socket.
pub(crate) fn free_attempts(
    identity: &Identity,
    address: SocketAddr,
) -> impl Iterator<Item = SocketAddr> + use<> {
    bind_attempts(identity, address)
        .into_iter()
        .filter(move |attempt| *attempt == address || !loopback_taken(*attempt))
}

/// The address itself is held during the look, so a port in use is never touched on loopback.
fn loopback_taken(attempt: SocketAddr) -> bool {
    if !cfg!(windows) || attempt.ip() != Ipv4Addr::UNSPECIFIED {
        return false;
    }
    let Ok(_held) = UdpSocket::bind(attempt) else {
        // Busy: the bind of the endpoint says so.
        return false;
    };
    UdpSocket::bind((Ipv4Addr::LOCALHOST, attempt.port())).is_err()
}

// Re-exported only for the cfg(test)-only startup resources regression suite
// (chunk 2b).
#[cfg(test)]
pub(crate) use admission::negotiation_frames::RoleFrames;
#[cfg(test)]
pub(crate) use error::raw_connect_trail;
// The hit endpoint's armed accept seam is driven by the dispatch ingress race test (L3a).
#[cfg(test)]
pub(crate) use admission::hit::HitEndpoint;
#[cfg(test)]
pub(crate) use signaling::RelayFixture;

impl NetworkError {
    /// See [`SdkError::may_pass`](crate::SdkError::may_pass).
    pub(crate) fn may_pass(&self) -> bool {
        match self {
            Self::InvalidLimits
            | Self::AllowlistTooLarge
            | Self::InvalidAddress
            | Self::InvalidConnectionSetting { .. } => false,
            Self::Capacity
            | Self::Closed
            | Self::Deadline
            | Self::AccessDenied
            | Self::PeerMismatch
            | Self::Protocol
            | Self::Bind { .. }
            | Self::Connect { .. }
            | Self::Handshake { .. }
            | Self::Signaling { .. }
            | Self::SignalingOperation { .. }
            | Self::NativePath { .. } => true,
        }
    }
}

#[cfg(test)]
mod port_tests {
    use super::*;

    /// Regression: on Windows the endpoint took a port whose loopback address another socket
    /// held, and nothing sent to it on loopback arrived.
    #[tokio::test]
    async fn a_port_that_another_socket_holds_on_loopback_is_skipped() {
        // The first port of the order of some key that nobody else holds now.
        let (who, port, holder) = (0..=u8::MAX)
            .find_map(|seed| {
                let mut bytes = *b"loopback port held by another..!";
                bytes[31] = seed;
                let who = Identity::from_seed(bytes);
                let port = ports::order(&who.public_key_bytes())[0];
                drop(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).ok()?);
                let holder = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
                Some((who, port, holder))
            })
            .expect("a port of the set is free");
        let endpoint = Endpoint::bind(
            &who,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            Allowlist::default(),
            Limits::new(1).expect("one session is a valid limit"),
        )
        .await
        .expect("the endpoint binds");
        assert_ne!(endpoint.local_addr().port(), port);
        endpoint.close().await;
        drop(holder);
    }
}

#[cfg(test)]
mod running_slot_tests {
    use super::*;

    /// Candidates beside each other hold one place together, another dial finds the pool full, and
    /// the place is free again between the phases of a dial.
    #[tokio::test]
    async fn running_candidates_share_one_place_and_give_it_back() {
        let identity = Identity::generate();
        let peer = Identity::generate().transport_key().public();
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let one = Limits::new(1).expect("one session is a valid limit");
        let client = SignaledEndpoint::bind(&identity, loopback, loopback, &[peer], one)
            .await
            .expect("the client binds");
        let dial = client.native_dial();
        let (running, other) = (RunningSlot::default(), RunningSlot::default());

        let first = running.join(&dial).expect("the pool is free");
        let second = running.clone().join(&dial).expect("the place is shared");
        assert!(matches!(other.join(&dial), Err(NetworkError::Capacity)));
        drop(first);
        assert!(matches!(other.join(&dial), Err(NetworkError::Capacity)));
        drop(second);

        let held = other.join(&dial).expect("the last one gave it back");
        assert!(matches!(running.join(&dial), Err(NetworkError::Capacity)));

        // The candidate that connects takes the place with it; one that joins later gets none.
        let taken = held.take().expect("the place is there");
        assert!(other.join(&dial).expect("still running").take().is_none());
        drop((held, taken));
        assert!(running.join(&dial).is_ok());
        drop(dial);
        client.close().await.expect("the client closes");
    }
}
