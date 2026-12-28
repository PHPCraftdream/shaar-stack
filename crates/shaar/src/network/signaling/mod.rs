mod endpoint;
mod owner;
#[cfg(test)]
pub(crate) use owner::CoordinatorFixture;
pub mod ports;
pub(crate) use endpoint::SignaledEndpoint;
// The slotless probe handle and the native dial handle (MES-1a) live with the
// endpoint family; the network module re-exports both crate-wide.
pub(crate) use endpoint::{NativeDial, ProbeHandle};

use std::{io, net::SocketAddr};

use iroh_base::PublicKey;
use libp2p_identity::{PeerId, PublicKey as SignalingKey, ed25519};
#[cfg(test)]
pub(crate) use shaar_p2p::DiscoveredRelay;
pub(crate) use shaar_p2p::DiscoveryConfig;
use shaar_p2p::{Carrier, CarrierHandle, Received};
use tokio::sync::mpsc;

use crate::identity::Identity;

use super::{FailureKind, NetworkError};

/// The most application peers one carrier admits. A Server hands it the keys of
/// its fallback places only, never its whole allowed-key table.
pub(crate) const MAX_SIGNALING_PEERS: usize = 16;

/// Constructs a caller-driven signaling carrier using the same identity as native QUIC.
/// Accepts at most [`MAX_SIGNALING_PEERS`] entries, before deduplication; requires a Tokio runtime.
/// No root task is spawned. The caller must drive and await `Carrier::run` for joined cleanup.
/// This does not install an Iroh custom transport or make Endpoint::close own this carrier.
pub(crate) fn bind_signaling(
    identity: &Identity,
    address: SocketAddr,
    peers: &[PublicKey],
) -> Result<(Carrier, CarrierHandle, mpsc::Receiver<Received>), NetworkError> {
    bind_configured(identity, address, peers, None)
}

/// Constructs an owned carrier from validated in-memory discovery inputs and the same identity.
/// Does not load configuration, query DNS, bootstrap or reserve a relay during construction.
/// The caller must drive and join `Carrier::run` as for the unconfigured constructor.
pub(crate) fn bind_signaling_with_discovery(
    identity: &Identity,
    address: SocketAddr,
    peers: &[PublicKey],
    discovery: DiscoveryConfig,
) -> Result<(Carrier, CarrierHandle, mpsc::Receiver<Received>), NetworkError> {
    bind_configured(identity, address, peers, Some(discovery))
}

fn bind_configured(
    identity: &Identity,
    address: SocketAddr,
    peers: &[PublicKey],
    discovery: Option<DiscoveryConfig>,
) -> Result<(Carrier, CarrierHandle, mpsc::Receiver<Received>), NetworkError> {
    check_peers(peers)?;
    let peers = peers
        .iter()
        .map(peer_id)
        .collect::<io::Result<Vec<_>>>()
        .map_err(NetworkError::signaling)?;
    let key = identity.signaling_key().map_err(NetworkError::signaling)?;
    match discovery {
        Some(discovery) => Carrier::bind_with_discovery(key, address, peers, discovery),
        None => Carrier::bind(key, address, peers),
    }
    .map_err(NetworkError::signaling)
}

fn check_peers(peers: &[PublicKey]) -> Result<(), NetworkError> {
    if peers.len() > MAX_SIGNALING_PEERS {
        return Err(NetworkError::Signaling {
            kind: FailureKind::Rejected,
        });
    }
    Ok(())
}

/// Shared with the startup preflight for identity-role conflict checks.
pub(crate) fn peer_id(key: &PublicKey) -> io::Result<PeerId> {
    let key = ed25519::PublicKey::try_from_bytes(key.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid signaling peer key"))?;
    Ok(SignalingKey::from(key).to_peer_id())
}

pub(crate) mod punch;

// The birthday trial (leaf BDAY-1): the engine, its control messages and the exchange, used by the
// Server's responder and the Client's dial.
pub(crate) mod spray;

#[cfg(test)]
#[path = "tests/tests.rs"]
mod tests;

// Re-exported only for the cfg(test)-only startup resources regression suite
// (chunk 2b); the fixture is #[cfg(test)]-only and invisible otherwise.
#[cfg(test)]
pub(crate) use endpoint::RelayFixture;

// Shared with the retained-composition and role layers for relay reserve and
// release after the endpoint itself has been transferred.
pub(crate) use endpoint::RelayOperations;

#[cfg(test)]
impl NativeDial {
    /// The gate that drops every native IP datagram of the wrapped endpoint.
    pub(crate) fn native_packet_gate(&self) -> std::sync::Arc<iroh::endpoint::NativePacketGate> {
        self.inner.native_packet_gate()
    }
}
