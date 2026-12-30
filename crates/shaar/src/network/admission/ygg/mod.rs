use std::{net::IpAddr, sync::Arc, time::Duration};

use crate::identity::{Identity, PeerKey};
use iroh::endpoint::{NetReportConfig, PortmapperConfig, QuicTransportConfig, VarInt};
use iroh::{EndpointAddr, TransportAddr, endpoint::IncomingAddr};
use iroh_base::{CustomAddr, PublicKey};
use shaar_ygg::{YggBridge, YggCarrier, YggPump};

use fallback::Bindings;

#[cfg(test)]
use super::PendingHandshake;
use super::policy::KeyLookup;
use super::policy::pending::{park_keyed_handshake, per_source};
use super::{AdmissionPermit, Pending};
use crate::network::{
    ALPN, Accepted, AdmissionSlots, Allowlist, CONTROL_ALPN, CONTROL_CONNECTIONS, ControlContext,
    ControlPort, FailureKind, Limits, NetworkError, Offer, RefusalLines, STREAM_TRANSPORT_LIMIT,
    Session, classify_control, session::ACCESS_DENIED,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Private custom-only endpoint; native and signaling endpoint construction is unchanged.
pub(crate) struct YggEndpoint {
    inner: iroh::Endpoint,
    carrier: Arc<YggCarrier>,
    allowlist: Allowlist,
    slots: AdmissionSlots,
    /// The claims and connections that the bindings are kept for ([`Self::follow_table`]).
    bindings: Bindings,
    control: Option<ControlPort>,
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
    /// Test-only signal of a per-key refusal: the exact refused key.
    #[cfg(test)]
    refused_key: Option<tokio::sync::oneshot::Sender<[u8; 32]>>,
    closed: bool,
    /// A stranger drives the parked line: it is printed before the allowlist check.
    parked_lines: RefusalLines,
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
            AdmissionSlots::of(limits.sessions),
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
        slots: AdmissionSlots,
    ) -> Result<(Self, YggPump), NetworkError> {
        let local_key = identity.public_key_bytes();
        if bridge.public_key() != local_key {
            return Err(NetworkError::PeerMismatch);
        }
        let sessions = limits.sessions;
        // Payload bindings follow the fallback places, not the whole table; a Server's follow
        // them as they change ([`Self::follow_table`]).
        let peers: Vec<[u8; 32]> = allowlist
            .places()
            .iter()
            .map(|key| *key.as_bytes())
            .collect();
        let (carrier, pump) = YggCarrier::attach(bridge, local_key, &peers, HANDSHAKE_TIMEOUT)
            .await
            .map_err(NetworkError::signaling_operation)?;
        let quic = custom_transport_with_settings(false, crate::ConnectionSettings::default());
        let builder =
            custom_only_builder(identity, limits, quic).add_custom_transport(carrier.clone());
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
                bindings: Bindings::default(),
                control: None,
                pending_cap: sessions,
                pending: Pending::new(),
                #[cfg(test)]
                parked: Arc::new(tokio::sync::watch::channel(0_usize).0),
                #[cfg(test)]
                gate: None,
                #[cfg(test)]
                refused_key: None,
                closed: false,
                parked_lines: RefusalLines::of("ygg accept parked"),
            },
            pump,
        ))
    }

    #[cfg(test)]
    pub(crate) fn id(&self) -> PublicKey {
        self.inner.id()
    }

    pub(crate) fn peer_address(&self, peer: &PublicKey) -> Result<CustomAddr, NetworkError> {
        self.carrier
            .peer_address(peer.as_bytes())
            .map_err(NetworkError::signaling_operation)
    }

    fn admit(&self) -> Result<AdmissionPermit, NetworkError> {
        if self.closed || self.inner.is_closed() {
            return Err(NetworkError::Closed);
        }
        self.slots.try_admit().map_err(|_| NetworkError::Capacity)
    }

    /// Installs the control-pool context shared with the other endpoints.
    pub(crate) fn attach_control(&mut self, control: ControlContext) {
        self.control = Some(ControlPort::new(&self.inner, control));
    }

    /// cancel-safe: NO — connection attempts may be completed remotely after cancellation.
    pub(crate) async fn connect(&self, peer: PublicKey) -> Result<Session, NetworkError> {
        if !self.allowlist.contains(&PeerKey::from_iroh(peer)) {
            return Err(NetworkError::AccessDenied);
        }
        let address = self.peer_address(&peer)?;
        let admission = self.admit()?;
        handshake(
            &self.inner,
            &self.carrier,
            self.origin(),
            admission,
            peer,
            address,
        )
        .await
    }

    /// The local provenance recorded in every session this endpoint admits:
    /// the payload endpoint's own key and the shared admission pool it binds.
    fn origin(&self) -> super::super::session::Origin {
        super::super::session::Origin::new(PeerKey::from_iroh(self.inner.id()), &self.slots)
            .for_path(crate::path::PathKind::Yggdrasil)
    }

    /// Clone of the admission pool handle, for slot accounting assertions in tests.
    #[cfg(test)]
    pub(crate) fn slots_for_tests(&self) -> AdmissionSlots {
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

    /// Installs the per-key-refusal signal: the next per-key refusal sends
    /// the exact refused key through the returned receiver. Purely test
    /// state; no production behavior changes.
    #[cfg(test)]
    pub(crate) fn refused_key_for_tests(&mut self) -> tokio::sync::oneshot::Receiver<[u8; 32]> {
        let (signal, receiver) = tokio::sync::oneshot::channel();
        self.refused_key = Some(signal);
        receiver
    }

    /// Accepts the next handshake (data or control by ALPN) and returns it
    /// unauthenticated-route-classified. See [`Self::accept_any`].
    ///
    /// cancel-safe: YES — see [`Self::accept_any`].
    #[cfg(test)]
    pub(crate) async fn accept(&mut self) -> Result<Session, NetworkError> {
        self.accept_any().await?.into_data_or_refuse()
    }

    /// Accepts one fully handshaken, allowlisted Yggdrasil peer, bounded like
    /// the native endpoint.
    ///
    /// Inbound handshakes are driven concurrently and bounded by their own cap
    /// (`pending_cap`): a silent or unauthenticated Initial parks in the
    /// pending set without holding a session slot. A full data pool still
    /// admits a control handshake and a full control pool still admits data;
    /// otherwise the attempt is refused before any handshake work. Parked
    /// handshakes progress only while this future is polled.
    ///
    /// cancel-safe: YES — dropping or losing the select race on this future
    /// parks the polled attempt in the pending set, and a later call completes
    /// the SAME handshake; an attempt is always either parked or refused,
    /// never silently consumed. The session slot is acquired only after the
    /// handshake completed and passed the allowlist and carrier source checks.
    /// After [`Self::close`] the call answers [`NetworkError::Closed`].
    pub(crate) async fn accept_any(&mut self) -> Result<Accepted, NetworkError> {
        loop {
            if self.closed || self.inner.is_closed() {
                return Err(NetworkError::Closed);
            }
            tokio::select! {
                biased;
                completed = self.pending.next(), if !self.pending.none_running() => {
                    // The arm is disabled while the set is empty, so `None` cannot occur.
                    let Some(outcome) = completed else { continue };
                    #[cfg(test)]
                    self.note_pending_change();
                    return self.finish_inbound(outcome);
                }
                incoming = self.inner.accept() => match incoming {
                    Some(incoming) => {
                        let Some(incoming) = self.pending.fresh(incoming) else {
                            continue;
                        };
                        // It takes no pending place from the admitted keys.
                        if self.dialed_only(&incoming.remote_addr()) {
                            self.pending.refuse(incoming);
                            continue;
                        }
                        // Read-only: a full data pool offers control alone, and
                        // with nothing free the attempt is refused before any
                        // handshake work.
                        let Some(offer) = Offer::of(&self.slots, self.control.as_ref()) else {
                            self.pending.refuse(incoming);
                            return Err(NetworkError::Capacity);
                        };
                        if self.pending.len() >= self.pending_cap {
                            self.pending.refuse(incoming);
                            continue;
                        }
                        // Only a Custom source with a carrier-authenticated key parks; any other
                        // transport or an unauthenticated address is refused outright.
                        let Some(key) = (match &incoming.remote_addr() {
                            IncomingAddr::Custom(address) => {
                                self.carrier.authenticated_peer(address).ok()
                            }
                            _ => None,
                        }) else {
                            incoming.refuse();
                            continue;
                        };
                        // Fairness: a carrier-authenticated key holds at most
                        // the shared per-source share of the pending places;
                        // beyond it the attempt is refused, however free the
                        // set is.
                        if self.pending.holds(key) >= per_source(self.pending_cap) {
                            incoming.refuse();
                            #[cfg(test)]
                            if let Some(signal) = self.refused_key.take() {
                                let _ = signal.send(key);
                            }
                            continue;
                        }
                        let handshake = park_keyed_handshake(incoming, offer, key);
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
                        self.pending.push_keyed(handshake, key);

                        #[cfg(test)]
                        self.note_pending_change();
                        self.parked_lines.refused("shaar: ygg accept parked");
                    }
                    None => return Err(NetworkError::Closed),
                },
            }
        }
    }

    /// Whether `source` is a key that is bound for a control request of this side alone:
    /// claimed for it and not admitted.
    fn dialed_only(&self, source: &IncomingAddr) -> bool {
        let IncomingAddr::Custom(address) = source else {
            return false;
        };
        self.carrier.authenticated_peer(address).is_ok_and(|key| {
            self.bindings.is_dial_only(&key) && !self.allowlist.contains_bytes(&key)
        })
    }

    /// A peer that completed its handshake and is then refused stays counted while the engine
    /// keeps the closing connection.
    fn finish_inbound(
        &mut self,
        outcome: super::HandshakeOutcome,
    ) -> Result<Accepted, NetworkError> {
        let place = self.pending.completed(&outcome);
        let accepted = self.authenticate(outcome);
        if let Some(place) = place {
            self.pending.settle(place, accepted.is_err());
        }
        accepted
    }

    /// Authenticates one completed handshake and routes it by ALPN; the
    /// session slot is charged only on the data path.
    ///
    /// #963.2: an authenticated key the table does not hold is closed first
    /// with the access-denied code, as before; only a data ALPN handshake
    /// whose carrier source matched is then handed to the shared refusal
    /// observer. No control-only attempts, mismatches or explicit refusals
    /// are recorded.
    fn authenticate(&self, outcome: super::HandshakeOutcome) -> Result<Accepted, NetworkError> {
        let connection = outcome.connection?;
        let peer = connection.remote_id();
        let key = PeerKey::from_iroh(peer);
        match self.allowlist.lookup(&key) {
            KeyLookup::Active => {}
            refusal @ (KeyLookup::Refused | KeyLookup::Paused | KeyLookup::Absent) => {
                connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
                if refusal == KeyLookup::Absent
                    && connection.alpn() == ALPN
                    && source_matches(&self.carrier, &outcome.source, &peer)
                {
                    self.allowlist.record_unlisted(key);
                }
                return Err(NetworkError::AccessDenied);
            }
        }
        if !source_matches(&self.carrier, &outcome.source, &peer) {
            connection.close(VarInt::from_u32(2), b"");
            return Err(NetworkError::PeerMismatch);
        }
        if connection.alpn() == CONTROL_ALPN {
            let own = PeerKey::from_iroh(self.inner.id());
            let carried = connection.clone();
            let control = classify_control(
                connection,
                PeerKey::from_iroh(peer),
                own,
                &self.allowlist,
                self.control.as_ref().map(ControlPort::context),
            )?;
            self.bindings.carry(*peer.as_bytes(), carried);
            return Ok(Accepted::Control(control));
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
        // The operator line means ENDPOINT-LEVEL completion only: the peer
        // authenticated against this endpoint's allowlist and the endpoint
        // session was built. It does NOT mean role admission: the role
        // ingress still runs in the accept loop, and a ROLE admission is
        // reported by the subsequent `SessionAdmitted` event.
        let session = super::Endpoint::session(self.origin(), connection, admission)?;
        self.bindings
            .carry(*peer.as_bytes(), session.close_handle());
        crate::network::observe::emit_str("shaar: ygg accept completed");
        Ok(Accepted::Data(session))
    }

    /// cancel-safe: yes — both owners retain shutdown progress across cancellation.
    /// The returned pump must be the pump returned with this endpoint by the same bind.
    /// Keep both owners alive across close cancellation; retries resume in each owner.
    /// Still-parked inbound handshakes are dropped, not replayed.
    pub(crate) async fn close(&mut self, pump: &mut YggPump) -> Result<(), NetworkError> {
        self.closed = true;
        self.parked_lines.flush();
        self.slots.close();
        self.pending.clear();
        #[cfg(test)]
        self.note_pending_change();
        self.bindings.clear();
        self.inner.close().await;
        pump.close()
            .await
            .map_err(NetworkError::signaling_operation)
    }
}

/// One outbound handshake with `peer` at its carrier `address`, under an admitted slot.
/// cancel-safe: NO — connection attempts may be completed remotely after cancellation.
async fn handshake(
    inner: &iroh::Endpoint,
    carrier: &YggCarrier,
    origin: super::super::session::Origin,
    admission: AdmissionPermit,
    peer: PublicKey,
    address: CustomAddr,
) -> Result<Session, NetworkError> {
    let source = IncomingAddr::Custom(address.clone());
    let remote = EndpointAddr::from_parts(peer, [TransportAddr::Custom(address)]);
    let attempt = async {
        let connection = inner
            .connect(remote, ALPN)
            .await
            .map_err(NetworkError::from_connect)?;
        if connection.remote_id() != peer
            || !source_matches(carrier, &source, &connection.remote_id())
        {
            connection.close(VarInt::from_u32(2), b"");
            return Err(NetworkError::PeerMismatch);
        }
        super::Endpoint::session(origin, connection, admission)
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt)
        .await
        .map_err(|_| NetworkError::Deadline)?
}

/// Whether `source` is the carrier address of `peer`.
fn source_matches(carrier: &YggCarrier, source: &IncomingAddr, peer: &PublicKey) -> bool {
    let IncomingAddr::Custom(address) = source else {
        return false;
    };
    carrier.authenticated_peer(address).ok().as_ref() == Some(peer.as_bytes())
}

#[cfg(test)]
pub(super) fn custom_transport(keep_alive: bool) -> QuicTransportConfig {
    custom_transport_with_settings(keep_alive, crate::ConnectionSettings::default())
}

pub(super) fn custom_transport_with_settings(
    keep_alive: bool,
    settings: crate::ConnectionSettings,
) -> QuicTransportConfig {
    let transport = if keep_alive {
        super::udp_transport_with_settings(settings)
            .keep_alive_interval(Duration::from_millis(settings.check_interval_ms))
    } else {
        QuicTransportConfig::builder()
    };
    transport
        .application_data_filter(|path| custom_mapped(path.remote()))
        .max_concurrent_bidi_streams(VarInt::from_u32(u32::from(STREAM_TRANSPORT_LIMIT)))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(super::STREAM_RECEIVE_WINDOW))
        .receive_window(VarInt::from_u32(1024 * 1024))
        .send_window(1024 * 1024)
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .build()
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
    transport: QuicTransportConfig,
) -> iroh::endpoint::Builder {
    super::pq_peer_builder(identity)
        .alpns(vec![ALPN.to_vec(), CONTROL_ALPN.to_vec()])
        .clear_ip_transports()
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .incoming_limits(limits.sessions, 16 * 1024, 512 * 1024)
        .connection_limit(limits.sessions * 2 + CONTROL_CONNECTIONS)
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
#[cfg(test)]
mod control_tests;
mod fallback;
pub(crate) use fallback::{YggClaim, YggDial};
#[cfg(test)]
mod partial_trace;
#[cfg(test)]
mod standby_tests;
#[cfg(test)]
pub(crate) use standby_tests::block::NativeGate;
#[cfg(test)]
mod tests;
