use std::{net::IpAddr, sync::Arc, time::Duration};

use crate::identity::{Identity, PeerKey};
use iroh::endpoint::{NetReportConfig, PortmapperConfig, QuicTransportConfig, VarInt, presets};
use iroh::{EndpointAddr, TransportAddr, endpoint::IncomingAddr};
use iroh_base::{CustomAddr, PublicKey};
use shaar_ygg::{YggBridge, YggCarrier, YggPump};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[cfg(test)]
use super::PendingHandshake;
use super::{Pending, park_handshake};
use crate::network::{
    ALPN, Allowlist, FailureKind, Limits, NetworkError, STREAM_TRANSPORT_LIMIT, Session,
    session::ACCESS_DENIED,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Private custom-only endpoint; native and signaling endpoint construction is unchanged.
pub(crate) struct YggEndpoint {
    inner: iroh::Endpoint,
    carrier: Arc<YggCarrier>,
    allowlist: Allowlist,
    slots: Arc<Semaphore>,
    /// Concurrent inbound handshakes allowed before authentication.
    pending_cap: usize,
    pending: Pending,
    /// Test mirror of the parked-handshake count, updated on every pending
    /// mutation so tests can wait on it event-driven (never by polling).
    #[cfg(test)]
    parked: Arc<tokio::sync::watch::Sender<usize>>,
    /// Test-only release gate for parked handshakes: while set, every newly
    /// parked handshake awaits the release before its completion is polled.
    #[cfg(test)]
    gate: Option<tokio::sync::watch::Receiver<bool>>,
    closed: bool,
}

impl YggEndpoint {
    /// cancel-safe: NO — cancellation does not prove capability revocation and bind completion.
    pub(crate) async fn bind(
        identity: &Identity,
        bridge: &YggBridge,
        allowlist: Allowlist,
        limits: Limits,
    ) -> Result<(Self, YggPump), NetworkError> {
        // Fresh per-endpoint admission pool; a shared pool opts in explicitly.
        Self::bind_shared_slots(
            identity,
            bridge,
            allowlist,
            limits,
            Arc::new(Semaphore::new(limits.sessions)),
        )
        .await
    }

    /// Binds over a caller-provided admission pool shared with the native and
    /// signaling endpoint, so live admission is bounded across both paths.
    /// Identity/bridge guard and all validation are identical to `bind`.
    /// cancel-safe: NO — cancellation does not prove capability revocation and bind completion.
    pub(crate) async fn bind_shared_slots(
        identity: &Identity,
        bridge: &YggBridge,
        allowlist: Allowlist,
        limits: Limits,
        slots: Arc<Semaphore>,
    ) -> Result<(Self, YggPump), NetworkError> {
        let local_key = identity.public_key_bytes();
        if bridge.public_key() != local_key {
            return Err(NetworkError::PeerMismatch);
        }
        let peer_keys: Vec<PeerKey> = allowlist.keys().collect();
        if peer_keys.len() > shaar_ygg::MAX_DATAGRAM_PEERS {
            return Err(NetworkError::Capacity);
        }
        let sessions = limits.sessions;
        let peers: Vec<[u8; 32]> = peer_keys.iter().map(|key| *key.as_bytes()).collect();
        let (carrier, pump) = YggCarrier::attach(bridge, local_key, &peers, HANDSHAKE_TIMEOUT)
            .await
            .map_err(NetworkError::signaling_operation)?;
        let builder =
            custom_only_builder(identity, limits, false).add_custom_transport(carrier.clone());
        let inner = builder.bind().await.map_err(|error| NetworkError::Bind {
            kind: FailureKind::from_bind(&error),
        })?;
        if !inner.bound_sockets().is_empty() {
            inner.close().await;
            return Err(NetworkError::InvalidAddress);
        }
        Ok((
            Self {
                inner,
                carrier,
                allowlist,
                slots,
                pending_cap: sessions,
                pending: Pending::new(),
                #[cfg(test)]
                parked: Arc::new(tokio::sync::watch::channel(0_usize).0),
                #[cfg(test)]
                gate: None,
                closed: false,
            },
            pump,
        ))
    }

    pub(crate) fn id(&self) -> PublicKey {
        self.inner.id()
    }

    pub(crate) fn peer_address(&self, peer: &PublicKey) -> Result<CustomAddr, NetworkError> {
        self.carrier
            .peer_address(peer.as_bytes())
            .map_err(NetworkError::signaling_operation)
    }

    fn admit(&self) -> Result<OwnedSemaphorePermit, NetworkError> {
        if self.closed || self.inner.is_closed() {
            return Err(NetworkError::Closed);
        }
        self.slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| NetworkError::Capacity)
    }

    /// cancel-safe: NO — connection attempts may be completed remotely after cancellation.
    pub(crate) async fn connect(&self, peer: PublicKey) -> Result<Session, NetworkError> {
        if !self.allowlist.contains(&PeerKey::from_iroh(peer)) {
            return Err(NetworkError::AccessDenied);
        }
        let address = self.peer_address(&peer)?;
        let source = IncomingAddr::Custom(address.clone());
        let admission = self.admit()?;
        let remote = EndpointAddr::from_parts(peer, [TransportAddr::Custom(address)]);
        let handshake = async {
            let connection = self
                .inner
                .connect(remote, ALPN)
                .await
                .map_err(NetworkError::from_connect)?;
            if connection.remote_id() != peer
                || !self.source_matches(&source, &connection.remote_id())
            {
                connection.close(VarInt::from_u32(2), b"");
                return Err(NetworkError::PeerMismatch);
            }
            super::Endpoint::session(self.origin(), connection, admission)
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .map_err(|_| NetworkError::Deadline)?
    }

    /// The local provenance recorded in every session this endpoint admits:
    /// the payload endpoint's own key and the shared admission pool it binds.
    fn origin(&self) -> super::super::session::Origin {
        super::super::session::Origin::new(PeerKey::from_iroh(self.inner.id()), &self.slots)
    }

    /// Clone of the admission pool, for slot accounting assertions in tests.
    #[cfg(test)]
    pub(crate) fn slots_for_tests(&self) -> Arc<Semaphore> {
        self.slots.clone()
    }

    /// Test receiver of the parked-handshake mirror; the sender updates it on
    /// every pending-set mutation, so waits are event-driven and readable
    /// while an accept future holds `&mut self` on the endpoint.
    #[cfg(test)]
    pub(crate) fn parked_for_tests(&self) -> tokio::sync::watch::Receiver<usize> {
        self.parked.subscribe()
    }

    #[cfg(test)]
    fn note_pending_change(&mut self) {
        self.parked.send_replace(self.pending.len());
    }

    /// Installs the pending-handshake release gate: every handshake parked
    /// AFTER the installation awaits the receiver's release before its
    /// completion is polled, so a test makes a parked handshake's completion
    /// deterministic. Purely test state; no production behavior changes.
    #[cfg(test)]
    pub(crate) fn install_release_gate_for_tests(
        &mut self,
        gate: tokio::sync::watch::Receiver<bool>,
    ) {
        self.gate = Some(gate);
    }

    /// Accepts one fully handshaken, allowlisted Yggdrasil peer, bounded like
    /// the native endpoint.
    ///
    /// Inbound handshakes are driven concurrently and bounded by their own cap
    /// (`pending_cap`, the configured session limit, exactly as on the native
    /// endpoint): a silent or unauthenticated Initial parks in the pending set
    /// without holding a session slot, so it never delays or displaces another
    /// peer's admission and cannot exhaust the authenticated session pool. An
    /// attempt beyond the cap is refused immediately, and so is one that
    /// arrives while the session pool is saturated ([`NetworkError::Capacity`],
    /// before any handshake work; that saturated-pool check reads the pool
    /// without taking a permit — the slot is charged only at the
    /// authenticated admission); a peer that authenticates after the pool
    /// filled up meanwhile is closed with the same error. Parked handshakes
    /// progress only while this future is polled; the endpoint retains them
    /// across calls, and `pending + live` stays within the transport's
    /// `connection_limit` headroom.
    ///
    /// cancel-safe: YES — dropping or losing the select race on this future
    /// parks the polled attempt in the pending set (or leaves it queued in the
    /// transport), and a later call completes the SAME handshake; an attempt is
    /// always either parked or refused, never silently consumed. The session
    /// slot is acquired only after the handshake completed and passed the
    /// allowlist and carrier source checks. Each failed handshake is returned
    /// as its own error as soon as it completes ([`NetworkError::Deadline`] for
    /// the 10 s handshake deadline) while the other parked handshakes stay in
    /// place; after [`Self::close`] the call answers [`NetworkError::Closed`].
    pub(crate) async fn accept(&mut self) -> Result<Session, NetworkError> {
        loop {
            if self.closed || self.inner.is_closed() {
                return Err(NetworkError::Closed);
            }
            tokio::select! {
                biased;
                completed = self.pending.next(), if !self.pending.is_empty() => {
                    // The arm is disabled while the set is empty, so `None` cannot occur.
                    let Some(outcome) = completed else { continue };
                    #[cfg(test)]
                    self.note_pending_change();
                    return self.finish_inbound(outcome);
                }
                incoming = self.inner.accept() => match incoming {
                    Some(incoming) => {
                        // A saturated pool refuses before any handshake work, as on
                        // the native endpoint. This is an availability check: it
                        // reads the pool WITHOUT taking a permit, so a parked
                        // handshake never briefly charges the slot a concurrent
                        // dial would see as free; the permit is acquired only at
                        // the authenticated admission in `finish_inbound`.
                        if self.slots.available_permits() == 0 {
                            incoming.refuse();
                            return Err(NetworkError::Capacity);
                        }
                        if self.pending.len() >= self.pending_cap {
                            incoming.refuse();
                            continue;
                        }
                        let handshake = park_handshake(incoming);
                        // Test gate: the parked future awaits the release
                        // (receiver cloned per accepted handshake) before
                        // polling its completion; while gated, the handshake
                        // deadline has not started because the wrapped future
                        // is not polled past the gate.
                        #[cfg(test)]
                        let handshake = match self.gate.as_ref() {
                            Some(gate) => {
                                let mut gate = gate.clone();
                                Box::pin(async move {
                                    let _ = gate.wait_for(|open| *open).await;
                                    handshake.await
                                }) as PendingHandshake
                            }
                            None => handshake,
                        };
                        self.pending.push(handshake);
                        #[cfg(test)]
                        self.note_pending_change();
                        crate::network::observe::emit_str("shaar: ygg accept parked");
                    }
                    None => return Err(NetworkError::Closed),
                },
            }
        }
    }

    /// Authenticates one completed handshake and charges the session slot only now.
    fn finish_inbound(&self, outcome: super::HandshakeOutcome) -> Result<Session, NetworkError> {
        let connection = match outcome.connection {
            Ok(connection) => connection,
            Err(super::HandshakeFailure::Deadline) => return Err(NetworkError::Deadline),
            Err(super::HandshakeFailure::Handshake(error)) => {
                return Err(NetworkError::from_handshake(error));
            }
        };
        let peer = connection.remote_id();
        if !self.allowlist.contains(&PeerKey::from_iroh(peer)) {
            connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
            return Err(NetworkError::AccessDenied);
        }
        if !self.source_matches(&outcome.source, &peer) {
            connection.close(VarInt::from_u32(2), b"");
            return Err(NetworkError::PeerMismatch);
        }
        let admission = match self.admit() {
            Ok(admission) => admission,
            Err(error) => {
                connection.close(VarInt::from_u32(2), b"");
                return Err(error);
            }
        };
        // The operator line means ENDPOINT-LEVEL completion only: the peer
        // authenticated against this endpoint's allowlist and the endpoint
        // session was built. It does NOT mean role admission: the role
        // ingress (local provenance, the immutable allowed-key storage, the
        // live-session pool) still runs in the accept loop, and a ROLE
        // admission is reported by the subsequent `SessionAdmitted` event.
        let session = super::Endpoint::session(self.origin(), connection, admission)?;
        crate::network::observe::emit_str("shaar: ygg accept completed");
        Ok(session)
    }

    fn source_matches(&self, source: &IncomingAddr, peer: &PublicKey) -> bool {
        let IncomingAddr::Custom(address) = source else {
            return false;
        };
        self.carrier.authenticated_peer(address).ok().as_ref() == Some(peer.as_bytes())
    }

    /// cancel-safe: yes — both owners retain shutdown progress across cancellation.
    /// The returned pump must be the pump returned with this endpoint by the same bind.
    /// Keep both owners alive across close cancellation; retries resume in each owner.
    /// Still-parked inbound handshakes are dropped, not replayed.
    pub(crate) async fn close(&mut self, pump: &mut YggPump) -> Result<(), NetworkError> {
        self.closed = true;
        self.slots.close();
        self.pending.clear();
        #[cfg(test)]
        self.note_pending_change();
        self.inner.close().await;
        pump.close()
            .await
            .map_err(NetworkError::signaling_operation)
    }
}

/// The builder of every custom-only endpoint (the Yggdrasil one and the hit one): no IP transport,
/// no port mapping, application data only on custom paths, and the stream and admission limits of
/// the product. The caller adds its one custom transport.
/// `keep_alive` gives the path of the endpoint the idle timers and the keep-alive of the native
/// endpoint, for a carrier that is a UDP path whose NAT mapping must be held open; the Yggdrasil
/// carrier is a TCP link and passes `false`.
pub(super) fn custom_only_builder(
    identity: &Identity,
    limits: Limits,
    keep_alive: bool,
) -> iroh::endpoint::Builder {
    let transport = QuicTransportConfig::builder()
        .application_data_filter(|path| custom_mapped(path.remote()))
        .max_concurrent_bidi_streams(VarInt::from_u32(u32::from(STREAM_TRANSPORT_LIMIT)))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(256 * 1024))
        .receive_window(VarInt::from_u32(1024 * 1024))
        .send_window(1024 * 1024)
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0);
    let transport = if keep_alive {
        transport
            .max_idle_timeout(Some(VarInt::from_u32(super::NATIVE_IDLE_TIMEOUT_MS).into()))
            .keep_alive_interval(super::NATIVE_PATH_KEEPALIVE)
            .default_path_max_idle_timeout(super::NATIVE_PATH_IDLE_TIMEOUT)
            .default_path_keep_alive_interval(super::NATIVE_PATH_KEEPALIVE)
    } else {
        transport
    }
    .build();
    iroh::Endpoint::builder(presets::Minimal)
        .secret_key(identity.transport_key())
        .alpns(vec![ALPN.to_vec()])
        .clear_ip_transports()
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .incoming_limits(limits.sessions, 16 * 1024, 512 * 1024)
        .connection_limit(limits.sessions * 2)
        .transport_config(transport)
}

fn custom_mapped(address: std::net::SocketAddr) -> bool {
    match address.ip() {
        IpAddr::V6(ip) => ip.octets()[..8] == [0xfd, 0x15, 0x07, 0x0a, 0x51, 0x0b, 0, 3],
        IpAddr::V4(_) => false,
    }
}

#[cfg(test)]
mod accept_tests;
mod fallback;
#[cfg(test)]
mod standby_tests;
#[cfg(test)]
pub(in crate::network) use standby_tests::block::NativeGate;
#[cfg(test)]
mod tests;
