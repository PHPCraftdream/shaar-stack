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
pub(crate) use policy::Refusal;
pub(super) use policy::dial_address;
pub(super) use policy::native_ip;
#[cfg(test)]
use policy::pending::PendingHandshake;
use policy::pending::{HandshakeOutcome, Pending};
pub use policy::{Allowlist, KeyAccess, Limits};
pub(crate) use policy::{FALLBACK_PLACES, KeyPause};
pub use policy::{RefusalReceiver, UnlistedRefusal};
pub(crate) mod budget;
pub(crate) mod hit;
pub(crate) mod ygg;

/// TLS policy: ring with AWS-LC X25519MLKEM768; the per-endpoint provider
/// serves all roles. Minimal performs no lookup; explicit-ring clients stay untouched.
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
/// The round trip a new connection assumes; its first flight is repeated after three of them.
pub(crate) const INITIAL_RTT: Duration = Duration::from_millis(100);
fn udp_transport_with_settings(settings: crate::ConnectionSettings) -> QuicTransportConfigBuilder {
    QuicTransportConfig::builder()
        .initial_rtt(INITIAL_RTT)
        .max_idle_timeout(Some(VarInt::from_u32(settings.idle_ms as u32).into()))
        .default_path_max_idle_timeout(Duration::from_millis(settings.path_idle_ms))
        .default_path_keep_alive_interval(Duration::from_millis(settings.check_interval_ms))
}

fn native_transport(settings: crate::ConnectionSettings) -> QuicTransportConfigBuilder {
    udp_transport_with_settings(settings)
        .application_data_filter(|path| policy::native_ip(path.remote().ip()))
}

/// Receive window per data stream. A stopped reader leaves 256 KiB for others;
/// two stopped readers exhaust the 1 MiB connection window.
const STREAM_RECEIVE_WINDOW: u32 = 768 * 1024;
// Idle windows leave time for keep-alive and payload.
const NATIVE_IDLE_TIMEOUT_MS: u32 = 5_000;
// Retire a silent path before connection idle can kill a usable backup.
const NATIVE_PATH_IDLE_TIMEOUT: Duration = Duration::from_secs(4);
const NATIVE_PATH_KEEPALIVE: Duration = Duration::from_millis(1500);
const _: () = assert!(
    2 * NATIVE_PATH_KEEPALIVE.as_millis() < NATIVE_PATH_IDLE_TIMEOUT.as_millis(),
    "two keep-alive intervals must fit into the path idle timeout"
);
const _: () = assert!(
    NATIVE_PATH_IDLE_TIMEOUT.as_millis() < NATIVE_IDLE_TIMEOUT_MS as u128,
    "path idle must precede connection idle"
);

/// The native connection timing defaults, in check/path-idle/connection-idle order.
pub(crate) fn connection_defaults() -> (u64, u64, u64) {
    (
        NATIVE_PATH_KEEPALIVE.as_millis() as u64,
        NATIVE_PATH_IDLE_TIMEOUT.as_millis() as u64,
        u64::from(NATIVE_IDLE_TIMEOUT_MS),
    )
}

/// Native endpoint with immutable admission policy. Not Clone; callers own tasks.
pub struct Endpoint {
    inner: iroh::Endpoint,
    address: SocketAddr,
    allowlist: Allowlist,
    slots: AdmissionSlots,
    custom: Option<Arc<SignalingTransport>>,
    /// Shared control-channel state; `None` endpoints accept no control connection.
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

/// Least pending places; failed attempts hold a place until released.
const MIN_PENDING: usize = 8;

fn pending_places(limits: Limits) -> usize {
    limits.sessions.max(MIN_PENDING)
}

impl Endpoint {
    /// Crate-private view of the bound admission pool; raw semaphore remains encapsulated.
    pub(crate) fn admission_slots(&self) -> AdmissionSlots {
        self.slots.clone()
    }

    /// Slotless NAT-punch probe on the native socket; it takes no admission slot.
    pub(in crate::network) fn probe_handle(&self) -> ProbeHandle {
        ProbeHandle::new(self.inner.clone())
    }

    /// Shared live allowlist; mutations stay behind Server access control.
    #[cfg(test)]
    pub(crate) fn allowlist(&self) -> &Allowlist {
        &self.allowlist
    }

    /// Dial handle with socket clone, address, shared pool and custom transport.
    pub(crate) fn dial_handle(&self) -> super::signaling::NativeDial {
        super::signaling::NativeDial::new(
            self.inner.clone(),
            self.address,
            self.slots.clone(),
            self.custom.clone(),
        )
    }

    /// Native-only bind; non-loopback zero ports try the key-ordered set first.
    /// cancel-safe: NO — cancellation cannot prove startup.
    pub async fn bind(
        identity: &Identity,
        address: SocketAddr,
        allowlist: Allowlist,
        limits: Limits,
    ) -> Result<Self, NetworkError> {
        Self::bind_with_settings(
            identity,
            address,
            allowlist,
            limits,
            crate::ConnectionSettings::default(),
        )
        .await
    }

    /// Binds with caller-provided native connection timing settings.
    /// cancel-safe: NO — cancellation does not prove completed startup or drain.
    pub async fn bind_with_settings(
        identity: &Identity,
        address: SocketAddr,
        allowlist: Allowlist,
        limits: Limits,
        settings: crate::ConnectionSettings,
    ) -> Result<Self, NetworkError> {
        Self::bind_custom_shared_with_settings(
            identity,
            address,
            allowlist,
            limits,
            None,
            AdmissionSlots::of(limits.sessions),
            false,
            settings,
        )
        .await
    }

    pub(in crate::network) fn validate_bind(address: SocketAddr) -> Result<(), NetworkError> {
        if !policy::native_ip(address.ip()) || address.ip().is_multicast() {
            return Err(NetworkError::InvalidAddress);
        }
        Ok(())
    }

    /// One native endpoint bind at `address`.
    /// cancel-safe: NO — cancellation does not prove completed startup or drain.
    async fn bind_endpoint(
        identity: &Identity,
        address: SocketAddr,
        limits: Limits,
        custom: Option<&Arc<SignalingTransport>>,
        dual_stack: bool,
        settings: crate::ConnectionSettings,
    ) -> Result<iroh::Endpoint, NetworkError> {
        let transport = native_transport(settings)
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
        // Boxed: the state of the backend's start would sit in every caller's frame, and a
        // program that embeds the SDK may have a main thread of 1 MiB.
        Box::pin(builder.bind())
            .await
            .map_err(|error| NetworkError::Bind {
                kind: FailureKind::from_bind(&error),
            })
    }

    /// Shared pool bounds live admission; other limits are per endpoint.
    /// cancel-safe: NO — cancellation does not prove completed backend startup or drain.
    #[expect(
        clippy::too_many_arguments,
        reason = "every public binder is a thin shape over this one constructor"
    )]
    pub(in crate::network) async fn bind_custom_shared_with_settings(
        identity: &Identity,
        address: SocketAddr,
        allowlist: Allowlist,
        limits: Limits,
        custom: Option<Arc<SignalingTransport>>,
        slots: AdmissionSlots,
        dual_stack: bool,
        settings: crate::ConnectionSettings,
    ) -> Result<Self, NetworkError> {
        settings
            .validate_timing()
            .map_err(|field| NetworkError::InvalidConnectionSetting {
                field: field.rsplit('.').next().unwrap_or(field),
            })?;
        Self::validate_bind(address)?;
        if dual_stack && address != SocketAddr::from(([0, 0, 0, 0], 0)) {
            return Err(NetworkError::InvalidAddress);
        }
        let mut attempts = super::free_attempts(identity, address).peekable();
        let mut bound = None;
        while let Some(attempt) = attempts.next() {
            let custom = custom.as_ref();
            let bind = Self::bind_endpoint(identity, attempt, limits, custom, dual_stack, settings);
            match Box::pin(bind).await {
                Ok(inner) => {
                    bound = Some(inner);
                    break;
                }
                Err(error) if attempts.peek().is_none() => return Err(error),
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

    /// Read-only saturation preflight: takes no permit and cannot perturb or race admission.
    fn offer(&self) -> Option<Offer> {
        if self.inner.is_closed() {
            return None;
        }
        Offer::of(&self.slots, self.control.as_ref())
    }

    /// Attaches control-channel state and enables the control ALPN.
    pub(crate) fn attach_control(&mut self, control: ControlContext) {
        self.control = Some(ControlPort::new(&self.inner, control));
    }

    /// Test-only raw endpoint view for the control fixtures.
    #[cfg(test)]
    pub(crate) fn raw_endpoint(&self) -> &iroh::Endpoint {
        &self.inner
    }
    /// Pins the TLS identity at a native address; early data is disabled.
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

    /// Local provenance recorded in each admitted session: this endpoint's key
    /// and its exact shared admission pool.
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
            socket_kept: std::sync::atomic::AtomicBool::new(false),
            origin: Some(origin),
        })
    }

    /// Closes connections and waits for backend drain; sessions hold no endpoint clone.
    /// cancel-safe: NO — cancellation drops the owner but does not finish async drain.
    pub async fn close(self) {
        self.slots.close();
        self.inner.close().await;
    }
}

/// Admission against the shared pool while open.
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

/// One outbound route under its own slot.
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

/// One dial candidate under the shared slot; failed candidates leave it available.
/// A surfaced denial remains a denial. cancel-safe: NO — abandoned, not replayed.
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

/// Why a dial got no native path: an arrived denial wins over the path.
fn path_failure(connection: &iroh::endpoint::Connection, error: std::io::Error) -> NetworkError {
    if super::session::denied(connection) {
        NetworkError::AccessDenied
    } else {
        NetworkError::native_path(error)
    }
}

/// Refuses and closes mismatched remote identity or source.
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

/// Finish outbound handshake: identity/source check, provenance and custom-path retention.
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

/// Native IP or authenticated custom link source check.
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
