use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use crate::identity::PeerKey;

use super::NetworkError;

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
