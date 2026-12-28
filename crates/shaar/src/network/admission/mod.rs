use std::{net::SocketAddr, sync::Arc, time::Duration};

use super::{
    ALPN, AdmissionPermit, AdmissionSlots, CONTROL_ALPN, CONTROL_CONNECTIONS, ControlContext,
    ControlPort, DialSlot, FailureKind, NetworkError, Offer, STREAM_LIMIT, STREAM_TRANSPORT_LIMIT,
    Session, signaling::ProbeHandle,
};
use crate::identity::{Identity, PeerKey};
use iroh::endpoint::{
    BindOpts, NetReportConfig, PortmapperConfig, QuicTransportConfig, QuicTransportConfigBuilder,
    VarInt, presets,
};
use iroh::{EndpointAddr, TransportAddr, endpoint::IncomingAddr};
use iroh_base::PublicKey;
use shaar_p2p::SignalingTransport;
use tokio::sync::Semaphore;

// The `AdmissionSlots`/`AdmissionPermit` newtypes are defined in the parent
// `network` module (imported above) to keep this file under its line cap.
// Pool close stays restricted to the admission subtree: only the endpoint
// owners inside `network::admission` close the pool.
impl AdmissionSlots {
    pub(in crate::network::admission) fn close(&self) {
        self.0.close();
    }
}
pub(in crate::network) mod policy;
pub(crate) use policy::AccessError;
pub(crate) use policy::AllowlistObserver;
pub(crate) use policy::FALLBACK_PLACES;
pub(crate) use policy::Refusal;
pub(super) use policy::dial_address;
pub(super) use policy::native_ip;
#[cfg(test)]
use policy::pending::PendingHandshake;
use policy::pending::{HandshakeOutcome, Pending};
pub use policy::{Allowlist, KeyAccess, Limits};
pub use policy::{RefusalReceiver, UnlistedRefusal};
pub(crate) mod budget;
pub(crate) mod hit;
pub(crate) mod ygg;

/// The ONE shared peer endpoint TLS policy (PQ-S1): every peer-facing endpoint starts from
/// the ring provider and replaces the key-exchange groups with ONLY the AWS-LC post-quantum
/// hybrid `X25519MLKEM768`. The provider stays per endpoint and is wrapped in an `Arc` for
/// the iroh builder; no process-global provider is installed. Mixing ring cipher suites,
/// random and keys with the AWS-LC hybrid group is an allowed cross-provider composition
/// (rustls `crypto::CryptoProvider` field docs). Boundary note: the iroh builder feeds this
/// provider into ALL of the endpoint's TLS roles, including the default DNS resolver client
/// config and the relay/pkarr HTTPS paths built at bind; under the Minimal preset no such
/// lookup traffic runs; the explicit-ring secure-DNS and pkarr HTTP clients stay untouched.
pub(in crate::network) fn pq_peer_builder(identity: &Identity) -> iroh::endpoint::Builder {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    iroh::Endpoint::builder(presets::Minimal)
        .crypto_provider(Arc::new(provider))
        .secret_key(identity.transport_key())
}

#[cfg(test)]
#[path = "tests/hybrid.rs"]
mod hybrid_tests;
#[cfg(test)]
#[path = "tests/base.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/native_path/mod.rs"]
mod native_path_tests;
#[cfg(test)]
pub(crate) mod negotiation_frames;
#[cfg(test)]
#[path = "tests/negotiation.rs"]
mod negotiation_tests;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
fn udp_transport() -> QuicTransportConfigBuilder {
    QuicTransportConfig::builder()
        .initial_rtt(Duration::from_millis(100))
        .max_idle_timeout(Some(VarInt::from_u32(NATIVE_IDLE_TIMEOUT_MS).into()))
        .default_path_max_idle_timeout(NATIVE_PATH_IDLE_TIMEOUT)
        .default_path_keep_alive_interval(NATIVE_PATH_KEEPALIVE)
}

fn native_transport() -> QuicTransportConfigBuilder {
    udp_transport().application_data_filter(|path| policy::native_ip(path.remote().ip()))
}

/// Receive window of one stream on every data endpoint. The connection window stays 1 MiB, so
/// one stream with a stopped reader leaves 256 KiB to the others and two leave nothing.
const STREAM_RECEIVE_WINDOW: u32 = 768 * 1024;
// First post-RX eliciting send can reset idle within the 1.5 s keepalive.
// 5 s idle + 1.5 s keepalive + default 2 s grace leaves payload headroom.
// The SDK handshake limit stays 10 s; backend idle timeout can expire first.
const NATIVE_IDLE_TIMEOUT_MS: u32 = 5_000;
// Retire a silent path before connection idle can kill a usable backup.
const NATIVE_PATH_IDLE_TIMEOUT: Duration = Duration::from_secs(4);
const NATIVE_PATH_KEEPALIVE: Duration = Duration::from_millis(1500);
// A received PING restarts the keep-alive of the side that got it, and its ACK leaves on the
// selected path. So on a spare path one side sends, and the other only one interval later:
// both must hear each other before the path idles, also when the selected path just died.
const _: () = assert!(
    2 * NATIVE_PATH_KEEPALIVE.as_millis() < NATIVE_PATH_IDLE_TIMEOUT.as_millis(),
    "two keep-alive intervals must fit into the path idle timeout"
);
const _: () = assert!(
    NATIVE_PATH_IDLE_TIMEOUT.as_millis() < NATIVE_IDLE_TIMEOUT_MS as u128,
    "path idle must precede connection idle"
);

/// Native sockets and immutable admission policy. Not Clone.
/// No SDK task is spawned: callers own/poll handshakes and shutdown themselves.
pub struct Endpoint {
    inner: iroh::Endpoint,
    address: SocketAddr,
    allowlist: Allowlist,
    slots: AdmissionSlots,
    custom: Option<Arc<SignalingTransport>>,
    /// The shared control-channel state, attached when a Server opens its
    /// control channel; `None` endpoints accept no control connection.
    control: Option<ControlPort>,
    /// Concurrent inbound handshakes allowed before authentication.
    pending_cap: usize,
    pending: Pending,
}

/// Test oracle for the native saturation preflight (Finding 3), in
/// `tests/preflight_oracle.rs`: armed by `tests/base.rs`, it signals the
/// read-only probe and counts successful `admit()` calls while armed.
#[cfg(test)]
#[path = "tests/preflight_oracle.rs"]
mod preflight_oracle;
#[cfg(test)]
use preflight_oracle::count_admit_for_tests;
#[cfg(test)]
pub(crate) use preflight_oracle::{
    arm_native_accept_probe_for_tests, native_accept_probe_report_for_tests,
};

/// The fewest pending places of a native endpoint. A failed attempt keeps its place until the
/// engine lets its connection go, so a smaller set would let one refused stranger shut every
/// other peer out for that time.
const MIN_PENDING: usize = 8;

fn pending_places(limits: Limits) -> usize {
    limits.sessions.max(MIN_PENDING)
}

impl Endpoint {
    /// Narrow crate-private view of the already-bound admission pool, so
    /// other components can share it instead of building a second pool. The
    /// raw semaphore stays encapsulated in the `AdmissionSlots` handle.
    pub(crate) fn admission_slots(&self) -> AdmissionSlots {
        self.slots.clone()
    }

    /// Slotless NAT-punch probe capability over the same native socket: no
    /// admission slot, no allowlist consult, no `Session` is built.
    pub(in crate::network) fn probe_handle(&self) -> ProbeHandle {
        ProbeHandle::new(self.inner.clone())
    }

    /// The shared live allowlist of this endpoint: the ONE table every
    /// inbound check reads. Mutations stay behind the Server's access
    /// control; tests use it to install the #963.2 refusal observer.
    #[cfg(test)]
    pub(crate) fn allowlist(&self) -> &Allowlist {
        &self.allowlist
    }

    /// The native dial handle of a live endpoint (MES-1a): the socket clone, local address, ONE
    /// admission pool and custom-transport view, without taking the endpoint. As with the probe
    /// handle, close does not depend on remaining clones.
    pub(crate) fn dial_handle(&self) -> super::signaling::NativeDial {
        super::signaling::NativeDial::new(
            self.inner.clone(),
            self.address,
            self.slots.clone(),
            self.custom.clone(),
        )
    }

    /// Binds without n0, relays, port mapping or external address lookup. With a port of zero on an
    /// address that is not loopback, the first free port of the endpoint's key-ordered port set is
    /// taken (leaf SET-1b), and an ephemeral port only when the whole set is busy.
    /// cancel-safe: NO — a cancelled bind must not be treated as successful startup.
    pub async fn bind(
        identity: &Identity,
        address: SocketAddr,
        allowlist: Allowlist,
        limits: Limits,
    ) -> Result<Self, NetworkError> {
        Self::bind_custom(identity, address, allowlist, limits, None).await
    }

    pub(in crate::network) fn validate_bind(address: SocketAddr) -> Result<(), NetworkError> {
        if !policy::native_ip(address.ip()) || address.ip().is_multicast() {
            return Err(NetworkError::InvalidAddress);
        }
        Ok(())
    }

    /// cancel-safe: NO — cancellation does not prove completed backend startup or drain.
    pub(in crate::network) async fn bind_custom(
        identity: &Identity,
        address: SocketAddr,
        allowlist: Allowlist,
        limits: Limits,
        custom: Option<Arc<SignalingTransport>>,
    ) -> Result<Self, NetworkError> {
        // Fresh per-endpoint admission pool; a shared pool opts in explicitly.
        Self::bind_custom_shared(
            identity,
            address,
            allowlist,
            limits,
            custom,
            AdmissionSlots::of(limits.sessions),
            false,
        )
        .await
    }

    /// One bind of the native endpoint on `address`.
    /// cancel-safe: NO — cancellation does not prove completed backend startup or drain.
    async fn bind_endpoint(
        identity: &Identity,
        address: SocketAddr,
        limits: Limits,
        custom: Option<&Arc<SignalingTransport>>,
        dual_stack: bool,
    ) -> Result<iroh::Endpoint, NetworkError> {
        let transport = native_transport()
            .max_concurrent_bidi_streams(VarInt::from_u32(u32::from(STREAM_TRANSPORT_LIMIT)))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW))
            .receive_window(VarInt::from_u32(1024 * 1024))
            .send_window(1024 * 1024)
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0)
            .build();
        let builder = pq_peer_builder(identity)
            .alpns(vec![ALPN.to_vec(), CONTROL_ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(address)
            .map_err(|_| NetworkError::InvalidAddress)?;
        let builder = if dual_stack {
            builder
                .bind_addr_with_opts(
                    SocketAddr::from(([0_u16; 8], 0)),
                    BindOpts::default().set_is_required(false),
                )
                .map_err(|_| NetworkError::InvalidAddress)?
        } else {
            builder
        };
        let builder = builder
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .incoming_limits(limits.sessions, 16 * 1024, 512 * 1024)
            .connection_limit(limits.sessions + pending_places(limits) + CONTROL_CONNECTIONS)
            .transport_config(transport);
        let builder = match custom {
            Some(factory) => builder.add_custom_transport(factory.clone()),
            None => builder,
        };
        builder.bind().await.map_err(|error| NetworkError::Bind {
            kind: FailureKind::from_bind(&error),
        })
    }

    /// Binds over a caller-provided admission pool. The shared pool bounds LIVE
    /// admission (outbound handshakes, authenticated sessions and live handles)
    /// across every endpoint built over it; the numeric iroh incoming/connection
    /// limits stay per endpoint as transport-level guards.
    /// Inbound handshakes are bounded per endpoint by the pending cap before authentication.
    /// cancel-safe: NO — cancellation does not prove completed backend startup or drain.
    pub(in crate::network) async fn bind_custom_shared(
        identity: &Identity,
        address: SocketAddr,
        allowlist: Allowlist,
        limits: Limits,
        custom: Option<Arc<SignalingTransport>>,
        slots: AdmissionSlots,
        dual_stack: bool,
    ) -> Result<Self, NetworkError> {
        Self::validate_bind(address)?;
        if dual_stack && address != SocketAddr::from(([0, 0, 0, 0], 0)) {
            return Err(NetworkError::InvalidAddress);
        }
        let attempts = super::bind_attempts(identity, address);
        let last = attempts.len() - 1;
        let mut bound = None;
        for (index, attempt) in attempts.into_iter().enumerate() {
            match Self::bind_endpoint(identity, attempt, limits, custom.as_ref(), dual_stack).await
            {
                Ok(inner) => {
                    bound = Some(inner);
                    break;
                }
                Err(error) if index == last => return Err(error),
                // A busy port of the set: the next one of the order is tried.
                Err(_) => {}
            }
        }
        let Some(inner) = bound else {
            return Err(NetworkError::InvalidAddress);
        };
        let address = match inner
            .bound_sockets()
            .into_iter()
            .find(|bound| !dual_stack || bound.is_ipv4())
        {
            Some(address) => address,
            None => {
                inner.close().await;
                return Err(NetworkError::InvalidAddress);
            }
        };
        Ok(Self {
            inner,
            address,
            allowlist,
            slots,
            custom,
            control: None,
            pending_cap: pending_places(limits),
            pending: Pending::new(),
        })
    }

    pub fn id(&self) -> PeerKey {
        PeerKey::from_iroh(self.inner.id())
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// The pending places still held, those of drained attempts included.
    #[cfg(test)]
    pub(crate) fn parked_places(&mut self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    pub(crate) fn bound_native_sockets(&self) -> Vec<SocketAddr> {
        self.inner.bound_sockets()
    }

    #[cfg(test)]
    pub(crate) fn native_packet_gate(&self) -> Arc<iroh::endpoint::NativePacketGate> {
        self.inner.native_packet_gate()
    }

    pub(crate) fn native_addr_watcher(&self) -> impl iroh::Watcher<Value = EndpointAddr> + use<> {
        self.inner.watch_addr()
    }

    fn admit(&self) -> Result<AdmissionPermit, NetworkError> {
        admit_slot(&self.inner, self.address, &self.slots)
    }

    /// Read-only saturation preflight: it takes and drops no permit, so a
    /// refused attempt cannot perturb the pool nor race a peer's admission.
    fn offer(&self) -> Option<Offer> {
        if self.inner.is_closed() {
            return None;
        }
        Offer::of(&self.slots, self.control.as_ref())
    }

    /// Attaches the shared control-channel state; once attached, the endpoint
    /// advertises the control ALPN and admits control connections.
    pub(crate) fn attach_control(&mut self, control: ControlContext) {
        self.control = Some(ControlPort::new(&self.inner, control));
    }

    /// Test-only raw endpoint view for the control fixtures.
    #[cfg(test)]
    pub(crate) fn raw_endpoint(&self) -> &iroh::Endpoint {
        &self.inner
    }
    /// Pins the exact TLS identity at a native address; does not enable early data.
    /// This authenticates the server, not its acceptance of a later TCP request.
    /// cancel-safe: NO — dropping the future abandons the attempt, releases its SDK
    /// slot and drops its connection handles; protocol metadata may remain until drain.
    pub async fn connect(
        &self,
        peer: PeerKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError> {
        if !policy::dial_address(address) {
            return Err(NetworkError::InvalidAddress);
        }
        self.connect_route(peer, TransportAddr::Ip(address)).await
    }

    /// cancel-safe: NO — a cancelled handshake is abandoned, not replayed.
    pub(in crate::network) async fn connect_custom(
        &self,
        peer: PeerKey,
        address: iroh_base::CustomAddr,
    ) -> Result<Session, NetworkError> {
        self.connect_route(peer, TransportAddr::Custom(address))
            .await
    }

    /// cancel-safe: NO — a completed handshake may retain bounded metadata until drain.
    async fn connect_route(
        &self,
        peer: PeerKey,
        address: TransportAddr,
    ) -> Result<Session, NetworkError> {
        dial_route(
            &self.inner,
            self.address,
            &self.slots,
            self.custom.as_ref(),
            peer,
            address,
        )
        .await
    }

    /// cancel-safe: NO — an unpublished session closes on failure or cancellation, not drain.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "tests call this finish; live path shares finish_dial (MES-1a)"
        )
    )]
    async fn finish_connect(
        &self,
        connection: iroh::endpoint::Connection,
        admission: AdmissionPermit,
        peer: PublicKey,
        source: IncomingAddr,
    ) -> Result<Session, NetworkError> {
        finish_dial(
            &self.inner,
            &self.slots,
            self.custom.as_ref(),
            connection,
            admission,
            peer,
            source,
        )
        .await
    }

    /// The local provenance recorded in every session this endpoint admits:
    /// this endpoint's own key and the exact admission pool it shares.
    pub(crate) fn origin(&self) -> super::session::Origin {
        super::session::Origin::new(self.id(), &self.slots)
    }

    fn session(
        origin: super::session::Origin,
        connection: iroh::endpoint::Connection,
        admission: AdmissionPermit,
    ) -> Result<Session, NetworkError> {
        if connection.alpn() != ALPN {
            connection.close(VarInt::from_u32(2), b"");
            return Err(NetworkError::Protocol);
        }
        let observer = super::session::observe::ConnectionObserver::attach(&connection);
        Ok(Session {
            lease: None,
            connection,
            observer,
            streams: Semaphore::new(usize::from(STREAM_LIMIT)),
            _admission: admission,
            direct_custom: false,
            established: None,
            owner: None,
            resume: None,
            origin: Some(origin),
        })
    }

    /// Closes all connections, waits for the backend drain boundary and drops the
    /// only SDK endpoint owner. Sessions do not hold endpoint clones.
    /// cancel-safe: NO — cancellation drops the owner but does not finish async drain.
    pub async fn close(self) {
        self.slots.close();
        self.inner.close().await;
    }
}

/// One non-queued admission against the shared pool while the socket is open;
/// the test oracle counts against the bound endpoint's local address.
pub(in crate::network) fn admit_slot(
    inner: &iroh::Endpoint,
    address: SocketAddr,
    slots: &AdmissionSlots,
) -> Result<AdmissionPermit, NetworkError> {
    if inner.is_closed() {
        return Err(NetworkError::Closed);
    }
    // Non-queued acquisition: callers cannot create an unbounded waiter queue.
    let permit = slots.try_admit().map_err(|_| NetworkError::Capacity)?;
    #[cfg(test)]
    count_admit_for_tests(address);
    #[cfg(not(test))]
    let _ = address;
    Ok(permit)
}

/// One outbound route of [`Endpoint::connect`], under a slot of its own.
/// cancel-safe: NO — a cancelled handshake is abandoned, not replayed.
pub(in crate::network) async fn dial_route(
    inner: &iroh::Endpoint,
    address: SocketAddr,
    slots: &AdmissionSlots,
    custom: Option<&Arc<SignalingTransport>>,
    peer: PeerKey,
    transport: TransportAddr,
) -> Result<Session, NetworkError> {
    let peer = peer.to_iroh();
    let source = match &transport {
        TransportAddr::Ip(address) => IncomingAddr::Ip(*address),
        TransportAddr::Custom(address) => IncomingAddr::Custom(address.clone()),
        _ => return Err(NetworkError::InvalidAddress),
    };
    let admission = admit_slot(inner, address, slots)?;
    #[cfg(feature = "peer-probe")]
    crate::network::refusal_probe::record(
        PeerKey::from_iroh(inner.id()),
        PeerKey::from_iroh(peer),
        format_args!("dial start: local port={}", address.port()),
    );
    let remote = EndpointAddr::from_parts(peer, [transport]);
    let connect = async {
        let connection = match inner.connect(remote, ALPN).await {
            Ok(connection) => connection,
            Err(error) => {
                // Probe: the transport close code only; no raw error, no keys.
                #[cfg(feature = "peer-probe")]
                {
                    use iroh::endpoint::{ConnectError, ConnectWithOptsError, ConnectingError};
                    match &error {
                        ConnectError::Connection { source, .. }
                        | ConnectError::Connecting {
                            source: ConnectingError::ConnectionError { source, .. },
                            ..
                        } => {
                            super::session::record_close(
                                PeerKey::from_iroh(inner.id()),
                                PeerKey::from_iroh(peer),
                                "connect error",
                                source,
                            );
                        }
                        // Non-connection failures carry no close code; record
                        // the redacted category once, never the raw error.
                        other => {
                            let category = match other {
                                ConnectError::Connect {
                                    source: ConnectWithOptsError::NoAddress { .. },
                                    ..
                                } => "no-address",
                                ConnectError::Connect {
                                    source: ConnectWithOptsError::LocallyRejected { .. },
                                    ..
                                } => "locally-rejected",
                                ConnectError::Connect {
                                    source: ConnectWithOptsError::EndpointClosed { .. },
                                    ..
                                } => "endpoint-closed",
                                ConnectError::Connect {
                                    source: ConnectWithOptsError::InvalidAlpn { .. },
                                    ..
                                } => "invalid-alpn",
                                _ => "other",
                            };
                            crate::network::refusal_probe::record(
                                PeerKey::from_iroh(inner.id()),
                                PeerKey::from_iroh(peer),
                                format_args!("connect error: {category}"),
                            );
                        }
                    }
                }
                return Err(NetworkError::from_connect(error));
            }
        };
        finish_dial(inner, slots, custom, connection, admission, peer, source).await
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, connect)
        .await
        .map_err(|_| NetworkError::Deadline)?
}

/// One candidate of a dial handle: [`dial_route`] under the slot that the candidates of the
/// dial share. The checks and the path setup come before the session takes the slot, so a
/// candidate that fails leaves it to the others, and a denial that surfaces during the path
/// setup stays a denial.
/// cancel-safe: NO — a cancelled handshake is abandoned, not replayed.
pub(in crate::network) async fn dial_reserved(
    inner: &iroh::Endpoint,
    slots: &AdmissionSlots,
    custom: Option<&Arc<SignalingTransport>>,
    slot: &DialSlot,
    peer: PeerKey,
    address: SocketAddr,
) -> Result<Session, NetworkError> {
    let peer = peer.to_iroh();
    let remote = EndpointAddr::from_parts(peer, [TransportAddr::Ip(address)]);
    let connect = async {
        let connection = inner
            .connect(remote, ALPN)
            .await
            .map_err(NetworkError::from_connect)?;
        check_remote(custom, &connection, &IncomingAddr::Ip(address), &peer)?;
        if custom.is_some()
            && let Err(error) = connection.ensure_native_path(address).await
        {
            return Err(path_failure(&connection, error));
        }
        // No await from here: the candidate that takes the slot is the answer of the dial.
        let admission = slot.take().ok_or(NetworkError::Capacity)?;
        let origin = super::session::Origin::new(PeerKey::from_iroh(inner.id()), slots);
        Endpoint::session(origin, connection, admission)
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, connect)
        .await
        .map_err(|_| NetworkError::Deadline)?
}

/// Why a dial got no native path: a denial that had arrived is the answer, not the path.
fn path_failure(connection: &iroh::endpoint::Connection, error: std::io::Error) -> NetworkError {
    if super::session::denied(connection) {
        NetworkError::AccessDenied
    } else {
        NetworkError::native_path(error)
    }
}

/// Refuses, and closes, a connection whose remote key or source is not the dialed one.
fn check_remote(
    custom: Option<&Arc<SignalingTransport>>,
    connection: &iroh::endpoint::Connection,
    source: &IncomingAddr,
    peer: &PublicKey,
) -> Result<(), NetworkError> {
    if connection.remote_id() != *peer || !source_matches_custom(custom, source, peer) {
        connection.close(VarInt::from_u32(2), b"");
        return Err(NetworkError::PeerMismatch);
    }
    Ok(())
}

/// Finishes one outbound handshake: the identity/source check, the session
/// provenance and the custom-path pruning retention.
async fn finish_dial(
    inner: &iroh::Endpoint,
    slots: &AdmissionSlots,
    custom: Option<&Arc<SignalingTransport>>,
    connection: iroh::endpoint::Connection,
    admission: AdmissionPermit,
    peer: PublicKey,
    source: IncomingAddr,
) -> Result<Session, NetworkError> {
    check_remote(custom, &connection, &source, &peer)?;
    // An unpublished Session closes the new connection if path setup fails or is cancelled.
    let origin = super::session::Origin::new(PeerKey::from_iroh(inner.id()), slots);
    let session = Endpoint::session(origin, connection, admission)?;
    if let IncomingAddr::Ip(address) = source
        && custom.is_some()
    {
        // Reused paths need the same pruning retention as newly admitted paths.
        if let Err(error) = session.connection.ensure_native_path(address).await {
            return Err(path_failure(&session.connection, error));
        }
    }
    Ok(session)
}

/// The source check shared by the inbound finish and the outbound finish: a
/// native IP source, or an authenticated link of the custom transport.
fn source_matches_custom(
    custom: Option<&Arc<SignalingTransport>>,
    source: &IncomingAddr,
    peer: &PublicKey,
) -> bool {
    match source {
        IncomingAddr::Ip(address) => policy::native_ip(address.ip()),
        IncomingAddr::Custom(address) => custom.is_some_and(|factory| {
            let Ok(peer) = super::signaling::peer_id(peer) else {
                return false;
            };
            factory
                .authenticated_link(address)
                .is_ok_and(|link| link.peer == peer)
        }),
        _ => false,
    }
}
