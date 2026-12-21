use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use iroh::endpoint::{IncomingAddr, VarInt};
use iroh_base::PublicKey;

use crate::identity::PeerKey;
use crate::network::session::ACCESS_DENIED;

#[cfg(test)]
use super::preflight_oracle::signal_preflight_probe_for_tests;
use super::{
    Endpoint, HandshakeFailure, HandshakeOutcome, NetworkError, Session, park_handshake,
    source_matches_custom,
};

/// Immutable allowlist. At most 256 input entries, including duplicates.
/// Construction costs O(n log n); each authenticated lookup costs O(log n).
/// Every clone shares this ONE immutable backing allocation, so every
/// consumer holding a clone (the Server ingress, the hit handover, the direct
/// SDK endpoint and its dispatcher) authenticates against the same storage
/// instance, never a per-consumer copy.
#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    keys: Arc<[PeerKey]>,
}

impl Allowlist {
    pub fn new(keys: &[PeerKey]) -> Result<Self, NetworkError> {
        if keys.len() > 256 {
            return Err(NetworkError::AllowlistTooLarge);
        }
        let mut keys = keys.to_vec();
        keys.sort_unstable();
        keys.dedup();
        Ok(Self {
            keys: Arc::from(keys),
        })
    }

    pub(crate) fn contains(&self, key: &PeerKey) -> bool {
        self.keys.binary_search(key).is_ok()
    }

    /// The shared immutable backing of this allowlist: clones of the
    /// allowlist and ingress storages built from it hold this one allocation.
    pub(crate) fn backing(&self) -> &Arc<[PeerKey]> {
        &self.keys
    }

    /// Crate-visible key iteration for the composed role loops; the
    /// allowlist already ran inside `accept`, so this stays read-only.
    pub(crate) fn keys(&self) -> impl Iterator<Item = PeerKey> + '_ {
        self.keys.iter().copied()
    }
}

/// Cap shared by pending outbound handshakes, accepted handshakes and live handles.
/// Closed handles retain their slot until dropped; protocol drain has a separate cap.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub(crate) sessions: usize,
}

impl Limits {
    pub fn new(sessions: usize) -> Result<Self, NetworkError> {
        if !(1..=32).contains(&sessions) {
            return Err(NetworkError::InvalidLimits);
        }
        Ok(Self { sessions })
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self { sessions: 32 }
    }
}

pub(crate) fn native_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(_) => true,
        // Conservative denial only, never custom-transport authorization.
        IpAddr::V6(ip) => ip.octets()[..6] != [0xfd, 0x15, 0x07, 0x0a, 0x51, 0x0b],
    }
}

pub(crate) fn dial_address(address: SocketAddr) -> bool {
    let ip = address.ip().to_canonical();
    address.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
        && native_ip(ip)
}

impl Endpoint {
    /// Accepts one fully handshaken, allowlisted peer.
    ///
    /// Inbound handshakes are driven concurrently and bounded by their own cap
    /// (`pending_cap`, the configured session limit kept separate from the slot
    /// pool): a silent or unauthenticated Initial parks without a session slot,
    /// so it never delays or displaces another peer's admission and cannot
    /// exhaust the authenticated session pool. An attempt beyond the cap is
    /// refused immediately, and so is one that arrives while the session pool is
    /// saturated ([`NetworkError::Capacity`], before any handshake work); a peer
    /// that authenticates after the pool filled up meanwhile is closed with the
    /// same error. Initials that arrive while no accept poll is pending
    /// queue inside the transport under its own limits.
    /// Parked handshakes progress only while this future is polled; the
    /// endpoint retains them across calls, and `pending + live` stays within
    /// the transport's `connection_limit` headroom.
    ///
    /// cancel-safe: YES — dropping or losing the select race on this future
    /// parks the polled attempt in the pending set (or leaves it queued in the
    /// transport), and a later call completes the same handshake; an attempt is
    /// always either parked or refused, never silently consumed. Each failed
    /// handshake is returned as its own error as soon as it completes
    /// ([`NetworkError::Deadline`] for the 10 s handshake deadline) while the
    /// other parked handshakes stay in place; after [`Self::close`] the call
    /// answers [`NetworkError::Closed`].
    pub async fn accept(&mut self) -> Result<Session, NetworkError> {
        loop {
            if self.inner.is_closed() {
                return Err(NetworkError::Closed);
            }
            tokio::select! {
                biased;
                completed = self.pending.next(), if !self.pending.is_empty() => {
                    // The arm is disabled while the set is empty, so `None` cannot occur.
                    let Some(outcome) = completed else { continue };
                    return self.finish_inbound(outcome);
                }
                incoming = self.inner.accept() => match incoming {
                    Some(incoming) => {
                        // A saturated pool refuses before any handshake work, as before;
                        // the check is read-only, so it takes and drops no permit and
                        // parked handshakes still hold none.
                        if !self.has_capacity() {
                            incoming.refuse();
                            return Err(NetworkError::Capacity);
                        }
                        #[cfg(test)]
                        signal_preflight_probe_for_tests(self.address);
                        if self.pending.len() >= self.pending_cap {
                            incoming.refuse();
                            continue;
                        }
                        self.pending.push(park_handshake(incoming));
                    }
                    None => return Err(NetworkError::Closed),
                },
            }
        }
    }

    /// Authenticates one completed handshake and charges the session slot only now.
    fn finish_inbound(&self, outcome: HandshakeOutcome) -> Result<Session, NetworkError> {
        let connection = match outcome.connection {
            Ok(connection) => connection,
            Err(HandshakeFailure::Deadline) => return Err(NetworkError::Deadline),
            Err(HandshakeFailure::Handshake(error)) => {
                return Err(NetworkError::from_handshake(error));
            }
        };
        if !self
            .allowlist
            .contains(&PeerKey::from_iroh(connection.remote_id()))
        {
            connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
            return Err(NetworkError::AccessDenied);
        }
        if !self.source_matches(&outcome.source, &connection.remote_id()) {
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
        Self::session(self.origin(), connection, admission)
    }

    fn source_matches(&self, source: &IncomingAddr, peer: &PublicKey) -> bool {
        source_matches_custom(self.custom.as_ref(), source, peer)
    }
}
