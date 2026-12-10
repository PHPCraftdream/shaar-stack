use std::{fmt, net::SocketAddr};

use iroh_base::PublicKey;
use shaar_p2p::{RelayAddr, RelayLease};
use tokio::sync::Semaphore;
#[cfg(test)]
use tokio::sync::watch;

use crate::{
    identity::Identity,
    network::{Allowlist, Endpoint, Limits, NetworkError, Session},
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

/// Native QUIC endpoint with one retained signaling coordinator and shared identity.
/// Explicit close joins both backends. Drop/cancel is abort-only.
pub(crate) struct SignaledEndpoint {
    endpoint: Endpoint,
    signaling: Owned,
    signaling_address: SocketAddr,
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
            signaling,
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
        slots: Option<std::sync::Arc<Semaphore>>,
    ) -> Result<Self, NetworkError> {
        Self::bind_configured(
            identity,
            NativeBind::Composed,
            signaling,
            peers,
            None,
            limits,
            None,
            slots,
        )
        .await
    }

    /// Binds composed native IPv4 plus optional IPv6 using the caller's immutable allowlist
    /// backing, preserving that exact storage in native authentication.
    /// cancel-safe: NO — cancellation does not prove joined backend destruction.
    pub(crate) async fn bind_composed_with_allowlist(
        identity: &Identity,
        signaling: SocketAddr,
        allowlist: Allowlist,
        limits: Limits,
        slots: Option<std::sync::Arc<Semaphore>>,
    ) -> Result<Self, NetworkError> {
        let peers: Vec<PublicKey> = allowlist.keys().map(PeerKey::to_iroh).collect();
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
    /// Binds the controlled fixture's only native family through the same owner.
    /// cancel-safe: NO — cancellation does not prove joined destruction.
    pub(crate) async fn bind_native_for_tests(
        identity: &Identity,
        native: SocketAddr,
        signaling: SocketAddr,
        peers: &[PublicKey],
        limits: Limits,
        slots: Option<std::sync::Arc<Semaphore>>,
    ) -> Result<Self, NetworkError> {
        Self::bind_configured(
            identity,
            NativeBind::Single(native),
            signaling,
            peers,
            None,
            limits,
            None,
            slots,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn bind_native_for_tests_with_allowlist(
        identity: &Identity,
        native: SocketAddr,
        signaling: SocketAddr,
        allowlist: Allowlist,
        limits: Limits,
        slots: Option<std::sync::Arc<Semaphore>>,
    ) -> Result<Self, NetworkError> {
        let peers: Vec<PublicKey> = allowlist.keys().map(PeerKey::to_iroh).collect();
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
            signaling,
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
        signaling: SocketAddr,
        peers: &[PublicKey],
        allowlist: Option<Allowlist>,
        limits: Limits,
        discovery: Option<DiscoveryConfig>,
        slots: Option<std::sync::Arc<Semaphore>>,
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
        let owner = Owned::start(identity, signaling, peers, discovery)?;
        let signaling_address = match owner.ready().await {
            Ok(address) => address,
            Err(error) => {
                owner.close().await?;
                return Err(error);
            }
        };
        let slots = slots.unwrap_or_else(|| std::sync::Arc::new(Semaphore::new(limits.sessions)));
        let endpoint_result = Endpoint::bind_custom_shared(
            identity,
            native,
            allowlist,
            limits,
            Some(owner.factory.clone()),
            slots,
            dual_stack,
        )
        .await;
        let endpoint = match endpoint_result {
            Ok(endpoint) => endpoint,
            Err(error) => {
                owner.close().await?;
                return Err(error);
            }
        };
        Ok(Self {
            endpoint,
            signaling: owner,
            signaling_address,
        })
    }

    #[cfg(test)]
    pub(crate) async fn discover_relays(&self) -> Result<Vec<DiscoveredRelay>, NetworkError> {
        self.signaling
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

    pub(crate) fn relay_operations(&self) -> RelayOperations {
        RelayOperations {
            handle: self.signaling.handle.clone(),
        }
    }

    pub fn signaling_addr(&self) -> SocketAddr {
        self.signaling_address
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
        self.signaling
            .handle
            .connect(remote, address)
            .await
            .map_err(NetworkError::signaling_operation)?;
        let address = self
            .signaling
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
        self.signaling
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
            .signaling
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
        self.signaling
            .handle
            .connect(remote, address)
            .await
            .map_err(NetworkError::signaling_operation)?;
        Ok(())
    }

    /// Takes the punch side channel of the carrier link once (leaf L4b).
    pub(crate) fn punch_port(&self) -> Option<shaar_p2p::PunchPort> {
        self.signaling.factory.punch_port()
    }

    /// cancel-safe: NO — admitted reservation is reconciled by the carrier.
    #[cfg(test)]
    pub(crate) async fn reserve_relay(&self, relay: RelayAddr) -> Result<RelayLease, NetworkError> {
        self.signaling
            .handle
            .reserve(relay)
            .await
            .map_err(NetworkError::signaling_operation)
    }

    #[cfg(test)]
    pub(crate) fn relay_leases(&self) -> watch::Receiver<Vec<RelayLease>> {
        self.signaling.handle.relay_leases()
    }

    /// cancel-safe: YES — inherits the native admission contract: in-flight
    /// handshakes are retained by the endpoint across cancellation and completed
    /// by a later call; failed attempts are reported once no attempt remains.
    pub async fn accept(&mut self) -> Result<Session, NetworkError> {
        self.endpoint.accept().await
    }

    /// Narrow crate-private view of the already-bound native/Ygg admission pool.
    pub(crate) fn admission_slots(&self) -> std::sync::Arc<Semaphore> {
        self.endpoint.admission_slots()
    }

    /// Slotless NAT-punch probe capability over the same native socket (no
    /// admission slot, no allowlist, no `Session`).
    pub(crate) fn probe_handle(&self) -> crate::network::admission::ProbeHandle {
        self.endpoint.probe_handle()
    }

    /// Keeps signaling alive during QUIC drain, then joins carrier and pump.
    /// cancel-safe: NO — only successful return proves both shutdown barriers.
    pub async fn close(self) -> Result<(), NetworkError> {
        let Self {
            endpoint,
            signaling,
            ..
        } = self;
        endpoint.close().await;
        signaling.close().await
    }
}
