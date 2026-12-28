use std::{fmt, net::SocketAddr, sync::Arc};

use iroh::{EndpointAddr, TransportAddr, endpoint::VarInt};
use iroh_base::PublicKey;
use shaar_p2p::{RelayAddr, RelayLease, SignalingTransport};
#[cfg(test)]
use tokio::sync::watch;

use crate::{
    identity::Identity,
    network::{
        ALPN, AdmissionSlots, Allowlist, Answer, DialSlot, Endpoint, FailureKind, Limits,
        NetworkError, Request, Session,
        admission::{admit_slot, dial_address, dial_reserved},
        session::control::exchange,
    },
};

#[cfg(test)]
use super::DiscoveredRelay;
use super::{DiscoveryConfig, check_peers, owner::Owned, peer_id};
use crate::identity::PeerKey;

#[cfg(test)]
#[path = "tests/discovery_tests.rs"]
mod discovery_tests;
#[cfg(test)]
#[path = "tests/probe_slice_tests.rs"]
mod probe_slice_tests;
#[cfg(test)]
#[path = "tests/owned_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) use tests::relay_fixture::RelayFixture;

/// Native QUIC endpoint, with one retained signaling coordinator of the same identity when a
/// relay is configured. Explicit close joins both backends. Drop/cancel is abort-only.
pub(crate) struct SignaledEndpoint {
    endpoint: Endpoint,
    /// The carrier and its TCP address; `None` without a relay, the only thing that can use it.
    signaling: Option<(Owned, SocketAddr)>,
}

impl fmt::Debug for SignaledEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignaledEndpoint(..)")
    }
}

/// Cloneable signaling command capability that owns no sockets.
#[derive(Clone)]
pub(crate) struct RelayOperations {
    handle: super::CarrierHandle,
}

impl RelayOperations {
    pub(crate) async fn reserve(&self, relay: RelayAddr) -> Result<RelayLease, NetworkError> {
        self.handle
            .reserve(relay)
            .await
            .map_err(NetworkError::signaling_operation)
    }

    pub(crate) fn has_reservation(&self, relay: RelayAddr) -> bool {
        self.handle
            .relay_leases()
            .borrow()
            .iter()
            .any(|lease| lease.relay() == relay)
    }

    pub(crate) async fn release(&self, relay: RelayAddr) -> Result<(), NetworkError> {
        self.handle
            .release_relay(relay.peer_id())
            .await
            .map_err(NetworkError::signaling_operation)
    }
}

/// Slotless probe capability for NAT-hole-punch bursts (leaf L4 review
/// Finding 3): shares the endpoint's UDP socket through a clone of the
/// underlying iroh handle; takes no admission slot, consults no
/// allowlist and never builds a `Session`. Burst volume is bounded by
/// the responder's `BURST_CONCURRENCY_CAP` and the per-peer interval.
///
/// Cloning the handle keeps the iroh endpoint object alive, but
/// `Endpoint::close` does not depend on remaining clones (it closes the
/// shared socket state); the responder is aborted AND joined before the
/// composition closes the endpoint, so no handle outlives the close.
#[derive(Clone)]
pub(crate) struct ProbeHandle {
    inner: iroh::Endpoint,
}

// Compile-time auto-trait guarantees for the spawned responder closures.
const _: () = {
    const fn assert_probe_traits<T: Clone + Send + Sync>() {}
    assert_probe_traits::<ProbeHandle>();
};

impl ProbeHandle {
    /// Wraps one clone of the underlying iroh handle; the endpoint owners
    /// build handles, every further share is a plain clone.
    pub(in crate::network) fn new(inner: iroh::Endpoint) -> Self {
        Self { inner }
    }

    /// One bounded punch probe of the peer-claimed `addresses` of one peer (leaf BURST-2): the
    /// addresses that pass the dial policy are offered to ONE connect of the raw inner endpoint
    /// under [`crate::network::signaling::punch::PROBE_SLICE`], which sends its first flight once
    /// to each of them and keeps the path that answers first, and any completed connection is
    /// closed at once with application code 0. Returns the address on which the handshake
    /// completed (the NAT mapping opened), `None` when none did. One connect per address would
    /// make every connect send its flight to the addresses of all the others, so the datagrams
    /// would grow with the square of the number of addresses.
    pub(crate) async fn probe_any(
        &self,
        peer: PublicKey,
        addresses: Vec<SocketAddr>,
    ) -> Option<SocketAddr> {
        let offered: Vec<TransportAddr> = addresses
            .into_iter()
            .filter(|address| dial_address(*address))
            .map(TransportAddr::Ip)
            .collect();
        if offered.is_empty() {
            return None;
        }
        let remote = EndpointAddr::from_parts(peer, offered);
        let connection =
            tokio::time::timeout(super::punch::PROBE_SLICE, self.inner.connect(remote, ALPN))
                .await
                .ok()?
                .ok()?;
        let answered = answered_address(&connection);
        connection.close(VarInt::from_u32(0), b"");
        answered
    }
}

/// The remote address of the path a completed probe ended on: the selected path, else the first IP
/// path, in the canonical form of the addresses that were offered.
fn answered_address(connection: &iroh::endpoint::Connection) -> Option<SocketAddr> {
    let paths = connection.paths();
    let mut first = None;
    for path in paths.iter() {
        if let TransportAddr::Ip(address) = path.remote_addr() {
            let address = SocketAddr::new(address.ip().to_canonical(), address.port());
            if path.is_selected() {
                return Some(address);
            }
            first.get_or_insert(address);
        }
    }
    first
}

/// The native dial handle of a live Server (MES-1a): a cheap `Clone + Send +
/// Sync` value over the endpoint's socket clone, its local address, its ONE
/// admission pool and its custom-transport view. It never takes the
/// `SignaledEndpoint` and no `Arc<SignaledEndpoint>` is created: the Server
/// keeps the endpoint by value and its close does not depend on remaining
/// handle clones (the [`ProbeHandle`] contract). A dial after the Server's
/// close answers the typed [`NetworkError::Closed`].
#[derive(Clone)]
pub(crate) struct NativeDial {
    pub(super) inner: iroh::Endpoint,
    address: SocketAddr,
    slots: AdmissionSlots,
    custom: Option<Arc<SignalingTransport>>,
}

// Compile-time auto-trait guarantees for the attached dial handle.
const _: () = {
    const fn assert_native_dial_traits<T: Clone + Send + Sync>() {}
    assert_native_dial_traits::<NativeDial>();
};

impl NativeDial {
    /// Wraps the live endpoint's cloned socket, local address, admission pool
    /// and custom-transport view; only the endpoint owner builds one.
    pub(in crate::network) fn new(
        inner: iroh::Endpoint,
        address: SocketAddr,
        slots: AdmissionSlots,
        custom: Option<Arc<SignalingTransport>>,
    ) -> Self {
        Self {
            inner,
            address,
            slots,
            custom,
        }
    }

    /// The slotless NAT-punch probe over the same socket.
    pub(crate) fn probe_handle(&self) -> ProbeHandle {
        ProbeHandle::new(self.inner.clone())
    }

    /// The bound native address of the socket.
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Test-only bound socket addresses of the wrapped endpoint, collected
    /// only on a failure path.
    #[cfg(test)]
    pub(crate) fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.inner.bound_sockets()
    }

    /// Reserves the one slot of the shared pool that the candidates of one dial share;
    /// refused at once, without a queue, when the pool is full or the endpoint closed.
    pub(crate) fn reserve(&self) -> Result<DialSlot, NetworkError> {
        admit_slot(&self.inner, self.address, &self.slots).map(DialSlot::of)
    }

    /// One outbound connect equal to the endpoint's own path (MES-1a) under a reserved
    /// slot: the dial-address policy, the ALPN, the remote identity and source check, the
    /// shared handshake timeout.
    /// cancel-safe: NO — the endpoint's outbound contract is inherited.
    pub(crate) async fn dial_in(
        &self,
        slot: &DialSlot,
        peer: PeerKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError> {
        if !dial_address(address) {
            return Err(NetworkError::InvalidAddress);
        }
        dial_reserved(
            &self.inner,
            &self.slots,
            self.custom.as_ref(),
            slot,
            peer,
            address,
        )
        .await
    }

    /// One dial of one address under its own slot, for the cases of the handle.
    /// cancel-safe: NO — see [`Self::dial_in`].
    #[cfg(test)]
    pub(crate) async fn dial(
        &self,
        peer: PeerKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError> {
        let slot = self.reserve()?;
        self.dial_in(&slot, peer, address).await
    }

    /// One control request to `peer` at `address` (FLEX-L4c) under the dial-address
    /// policy, with TLS pinned to `peer`; no session slot is taken.
    /// cancel-safe: NO — a request already sent may be acted on.
    pub(crate) async fn control_exchange(
        &self,
        peer: PeerKey,
        address: SocketAddr,
        request: &Request,
    ) -> Result<Answer, NetworkError> {
        if !dial_address(address) {
            return Err(NetworkError::InvalidAddress);
        }
        exchange(&self.inner, peer, TransportAddr::Ip(address), request).await
    }
}

enum NativeBind {
    #[cfg(test)]
    Single(SocketAddr),
    Composed,
}

impl SignaledEndpoint {
    /// Binds native UDP plus signaling TCP and retains their joined owner.
    /// cancel-safe: NO — cancellation does not prove joined destruction.
    #[cfg(test)]
    pub(crate) async fn bind(
        identity: &Identity,
        native: SocketAddr,
        signaling: SocketAddr,
        peers: &[PublicKey],
        limits: Limits,
    ) -> Result<Self, NetworkError> {
        Self::bind_configured(
            identity,
            NativeBind::Single(native),
            Some(signaling),
            peers,
            None,
            limits,
            None,
            None,
        )
        .await
    }

    /// Binds composed native IPv4 plus optional IPv6, preserving one admission pool.
    /// cancel-safe: NO — cancellation does not prove joined destruction.
    #[cfg(test)]
    pub(crate) async fn bind_composed(
        identity: &Identity,
        signaling: SocketAddr,
        peers: &[PublicKey],
        limits: Limits,
        slots: Option<AdmissionSlots>,
    ) -> Result<Self, NetworkError> {
        Self::bind_configured(
            identity,
            NativeBind::Composed,
            Some(signaling),
            peers,
            None,
            limits,
            None,
            slots,
        )
        .await
    }

    /// Binds composed native IPv4 plus optional IPv6 using the caller's immutable allowlist
    /// backing, preserving that exact storage in native authentication. `signaling` starts the
    /// carrier, which admits only the keys that hold a fallback place; `None` starts none.
    /// cancel-safe: NO — cancellation does not prove joined backend destruction.
    pub(crate) async fn bind_composed_with_allowlist(
        identity: &Identity,
        signaling: Option<SocketAddr>,
        allowlist: Allowlist,
        limits: Limits,
        slots: Option<AdmissionSlots>,
    ) -> Result<Self, NetworkError> {
        let peers: Vec<PublicKey> = allowlist
            .places()
            .into_iter()
            .map(PeerKey::to_iroh)
            .collect();
        Self::bind_configured(
            identity,
            NativeBind::Composed,
            signaling,
            &peers,
            Some(allowlist),
            limits,
            None,
            slots,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) fn bound_native_sockets_for_tests(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_native_sockets()
    }

    #[cfg(test)]
    pub(crate) async fn bind_native_for_tests_with_allowlist(
        identity: &Identity,
        native: SocketAddr,
        signaling: Option<SocketAddr>,
        allowlist: Allowlist,
        limits: Limits,
        slots: Option<AdmissionSlots>,
    ) -> Result<Self, NetworkError> {
        let peers: Vec<PublicKey> = allowlist
            .places()
            .into_iter()
            .map(PeerKey::to_iroh)
            .collect();
        Self::bind_configured(
            identity,
            NativeBind::Single(native),
            signaling,
            &peers,
            Some(allowlist),
            limits,
            None,
            slots,
        )
        .await
    }

    /// Starts with validated in-memory discovery settings.
    /// cancel-safe: NO — cancellation does not prove joined destruction.
    #[cfg(test)]
    pub(crate) async fn bind_with_discovery(
        identity: &Identity,
        native: SocketAddr,
        signaling: SocketAddr,
        peers: &[PublicKey],
        limits: Limits,
        discovery: DiscoveryConfig,
    ) -> Result<Self, NetworkError> {
        Self::bind_configured(
            identity,
            NativeBind::Single(native),
            Some(signaling),
            peers,
            None,
            limits,
            Some(discovery),
            None,
        )
        .await
    }

    /// cancel-safe: NO — cancellation does not prove completed backend startup.
    #[expect(
        clippy::too_many_arguments,
        reason = "every public binder is a thin shape over this one constructor"
    )]
    async fn bind_configured(
        identity: &Identity,
        native: NativeBind,
        signaling: Option<SocketAddr>,
        peers: &[PublicKey],
        allowlist: Option<Allowlist>,
        limits: Limits,
        discovery: Option<DiscoveryConfig>,
        slots: Option<AdmissionSlots>,
    ) -> Result<Self, NetworkError> {
        let (native, dual_stack) = match native {
            #[cfg(test)]
            NativeBind::Single(address) => (address, false),
            NativeBind::Composed => (SocketAddr::from(([0, 0, 0, 0], 0)), true),
        };
        Endpoint::validate_bind(native)?;
        check_peers(peers)?;
        let allowlist = match allowlist {
            Some(allowlist) => allowlist,
            None => {
                let allow_peers: Vec<PeerKey> =
                    peers.iter().map(|key| PeerKey::from_iroh(*key)).collect();
                Allowlist::new(&allow_peers)?
            }
        };
        let signaling = match signaling {
            Some(address) => {
                let owner = Owned::start(identity, address, peers, discovery)?;
                match owner.ready().await {
                    Ok(address) => Some((owner, address)),
                    Err(error) => {
                        owner.close().await?;
                        return Err(error);
                    }
                }
            }
            None => None,
        };
        let slots = slots.unwrap_or_else(|| AdmissionSlots::of(limits.sessions));
        // Without a carrier no custom transport is attached: UDP segmentation stays the socket's.
        let endpoint_result = Endpoint::bind_custom_shared(
            identity,
            native,
            allowlist,
            limits,
            signaling.as_ref().map(|(owner, _)| owner.factory.clone()),
            slots,
            dual_stack,
        )
        .await;
        let endpoint = match endpoint_result {
            Ok(endpoint) => endpoint,
            Err(error) => {
                if let Some((owner, _)) = signaling {
                    owner.close().await?;
                }
                return Err(error);
            }
        };
        Ok(Self {
            endpoint,
            signaling,
        })
    }

    /// The retained carrier; an endpoint without a relay has none.
    fn signaling_owner(&self) -> Result<&Owned, NetworkError> {
        self.signaling
            .as_ref()
            .map(|(owner, _)| owner)
            .ok_or(NetworkError::SignalingOperation {
                kind: FailureKind::Protocol,
            })
    }

    #[cfg(test)]
    pub(crate) async fn discover_relays(&self) -> Result<Vec<DiscoveredRelay>, NetworkError> {
        self.signaling_owner()?
            .handle
            .discover_relays()
            .await
            .map_err(NetworkError::signaling_operation)
    }

    #[cfg(test)]
    pub(crate) fn id(&self) -> PublicKey {
        self.endpoint.id().to_iroh()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr()
    }

    #[cfg(test)]
    pub(crate) fn native_packet_gate(&self) -> std::sync::Arc<iroh::endpoint::NativePacketGate> {
        self.endpoint.native_packet_gate()
    }

    pub(crate) fn native_addr_watcher(
        &self,
    ) -> impl iroh::Watcher<Value = iroh::EndpointAddr> + use<> {
        self.endpoint.native_addr_watcher()
    }

    /// `None` without a carrier.
    pub(crate) fn relay_operations(&self) -> Option<RelayOperations> {
        self.signaling.as_ref().map(|(owner, _)| RelayOperations {
            handle: owner.handle.clone(),
        })
    }

    /// The bound address of the carrier's TCP listener; `None` without a carrier.
    pub(crate) fn carrier_address(&self) -> Option<SocketAddr> {
        self.signaling.as_ref().map(|(_, address)| *address)
    }

    #[cfg(test)]
    pub(crate) fn signaling_addr(&self) -> SocketAddr {
        self.carrier_address().expect("the endpoint has a carrier")
    }

    pub(crate) async fn connect(
        &self,
        peer: PublicKey,
        native: SocketAddr,
    ) -> Result<Session, NetworkError> {
        self.endpoint
            .connect(PeerKey::from_iroh(peer), native)
            .await
    }

    /// Negotiates through direct signaling; payload remains native QUIC.
    /// cancel-safe: NO — handshakes may complete after waiter cancellation.
    #[cfg(test)]
    pub(crate) async fn connect_signaling(
        &self,
        peer: PublicKey,
        address: SocketAddr,
    ) -> Result<Session, NetworkError> {
        let remote = peer_id(&peer).map_err(NetworkError::signaling_operation)?;
        let signaling = self.signaling_owner()?;
        signaling
            .handle
            .connect(remote, address)
            .await
            .map_err(NetworkError::signaling_operation)?;
        let address = signaling
            .factory
            .peer_address(remote)
            .map_err(NetworkError::signaling_operation)?;
        self.endpoint
            .connect_custom(PeerKey::from_iroh(peer), address)
            .await
    }

    /// Negotiates via the pinned relay without enabling circuit payload fallback.
    /// cancel-safe: NO — admitted circuit work may continue after cancellation.
    pub(crate) async fn connect_via(
        &self,
        peer: PublicKey,
        relay: RelayAddr,
    ) -> Result<Session, NetworkError> {
        self.link_via(peer, relay).await?;
        self.connect_linked(peer).await
    }

    /// Brings up only the authenticated carrier link to `peer` through the pinned relay.
    /// cancel-safe: NO — an admitted circuit dial can finish after waiter cancellation.
    pub(crate) async fn link_via(
        &self,
        peer: PublicKey,
        relay: RelayAddr,
    ) -> Result<(), NetworkError> {
        let remote = peer_id(&peer).map_err(NetworkError::signaling_operation)?;
        self.signaling_owner()?
            .handle
            .connect_via(remote, relay)
            .await
            .map_err(NetworkError::signaling_operation)?;
        Ok(())
    }

    /// Negotiates over the carrier link that [`Self::link_via`] brought up.
    /// cancel-safe: NO — handshakes may complete after waiter cancellation.
    pub(crate) async fn connect_linked(&self, peer: PublicKey) -> Result<Session, NetworkError> {
        let remote = peer_id(&peer).map_err(NetworkError::signaling_operation)?;
        let address = self
            .signaling_owner()?
            .factory
            .peer_address(remote)
            .map_err(NetworkError::signaling_operation)?;
        self.endpoint
            .connect_custom(PeerKey::from_iroh(peer), address)
            .await
    }

    /// Brings up the carrier link over direct signaling, without a QUIC session on it.
    #[cfg(test)]
    pub(crate) async fn link_direct_for_tests(
        &self,
        peer: PublicKey,
        address: SocketAddr,
    ) -> Result<(), NetworkError> {
        let remote = peer_id(&peer).map_err(NetworkError::signaling_operation)?;
        self.signaling_owner()?
            .handle
            .connect(remote, address)
            .await
            .map_err(NetworkError::signaling_operation)?;
        Ok(())
    }

    /// Takes the punch side channel of the carrier link once (leaf L4b); `None` without a carrier.
    pub(crate) fn punch_port(&self) -> Option<shaar_p2p::PunchPort> {
        self.signaling.as_ref()?.0.factory.punch_port()
    }

    /// cancel-safe: NO — admitted reservation is reconciled by the carrier.
    #[cfg(test)]
    pub(crate) async fn reserve_relay(&self, relay: RelayAddr) -> Result<RelayLease, NetworkError> {
        self.signaling_owner()?
            .handle
            .reserve(relay)
            .await
            .map_err(NetworkError::signaling_operation)
    }

    #[cfg(test)]
    pub(crate) fn relay_leases(&self) -> watch::Receiver<Vec<RelayLease>> {
        self.signaling_owner()
            .expect("the endpoint has a carrier")
            .handle
            .relay_leases()
    }

    /// cancel-safe: YES — inherits the native admission contract: in-flight
    /// handshakes are retained by the endpoint across cancellation and completed
    /// by a later call; failed attempts are reported once no attempt remains.
    pub(crate) async fn accept_any(&mut self) -> Result<crate::network::Accepted, NetworkError> {
        self.endpoint.accept_any().await
    }

    /// Installs the control-pool context shared with the other endpoints.
    pub(crate) fn attach_control(&mut self, control: crate::network::ControlContext) {
        self.endpoint.attach_control(control);
    }

    /// Data-session accept, tests only.
    /// cancel-safe: YES — see [`Self::accept_any`].
    #[cfg(test)]
    pub(crate) async fn accept(&mut self) -> Result<Session, NetworkError> {
        self.endpoint.accept().await
    }

    /// Narrow crate-private view of the already-bound native/Ygg admission pool.
    pub(crate) fn admission_slots(&self) -> AdmissionSlots {
        self.endpoint.admission_slots()
    }

    /// Slotless NAT-punch probe capability over the same native socket (no
    /// admission slot, no allowlist, no `Session`).
    pub(crate) fn probe_handle(&self) -> ProbeHandle {
        self.endpoint.probe_handle()
    }

    /// The native dial handle of the live endpoint (MES-1a): shares the
    /// socket and the ONE admission pool without taking the endpoint; close
    /// does not depend on remaining handle clones (the probe contract).
    pub(crate) fn native_dial(&self) -> NativeDial {
        self.endpoint.dial_handle()
    }

    /// Keeps signaling alive during QUIC drain, then joins carrier and pump, if any.
    /// cancel-safe: NO — only successful return proves both shutdown barriers.
    pub async fn close(self) -> Result<(), NetworkError> {
        let Self {
            endpoint,
            signaling,
        } = self;
        endpoint.close().await;
        match signaling {
            Some((owner, _)) => owner.close().await,
            None => Ok(()),
        }
    }
}
