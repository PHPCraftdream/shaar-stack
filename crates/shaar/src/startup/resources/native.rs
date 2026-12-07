//! Native endpoint construction; family restriction exists only in controlled tests.

#![forbid(unsafe_code)]

use std::{net::SocketAddr, path::Path, path::PathBuf, sync::Arc};

use iroh_base::PublicKey;
use tokio::sync::Semaphore;

use crate::{
    identity::Identity,
    identity::PeerKey,
    identity::address_key::AddressKey,
    network::{Limits, NetworkError, SignaledEndpoint},
};

/// Where the composed startup takes the address key from: the facade
/// builder's in-memory key, or the configured key file (the same owner-only
/// load the binary uses). `Memory` takes precedence, matching the facade
/// builder's either/or validation. `Debug` is fully redacted: no key, no path.
pub(crate) enum AddressKeySource {
    None,
    Memory(AddressKey),
    File(PathBuf),
}

impl std::fmt::Debug for AddressKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AddressKeySource(..)")
    }
}

impl AddressKeySource {
    /// Combines the configured key file and the builder's in-memory key;
    /// the in-memory key wins when both are somehow present.
    pub(crate) fn from_parts(file: Option<&Path>, memory: Option<&AddressKey>) -> Self {
        match (memory, file) {
            (Some(key), _) => Self::Memory(key.duplicate()),
            (None, Some(path)) => Self::File(path.to_path_buf()),
            (None, None) => Self::None,
        }
    }
}

/// Resolves the source to a key before anything binds, so a bad key fails the
/// start cleanly. Errors carry no path and no key material.
/// cancel-safe: NO — an already-running OS read continues after cancellation.
pub(crate) async fn load_address_key(source: AddressKeySource) -> Result<Option<AddressKey>, ()> {
    match source {
        AddressKeySource::None => Ok(None),
        AddressKeySource::Memory(key) => Ok(Some(key)),
        AddressKeySource::File(path) => {
            tokio::task::spawn_blocking(move || AddressKey::load_blocking(&path))
                .await
                .map_err(|_| ())?
                .map(Some)
                .map_err(|_| ())
        }
    }
}

/// cancel-safe: NO — the retained startup owner must join construction cleanup.
pub(super) async fn bind(
    identity: &Identity,
    signaling: SocketAddr,
    peers: &[PeerKey],
    limits: Limits,
    slots: Option<Arc<Semaphore>>,
    #[cfg(test)] native: Option<SocketAddr>,
) -> Result<SignaledEndpoint, NetworkError> {
    // The signaling admission keeps its backend key type; conversion at the edge.
    let peers: Vec<PublicKey> = peers.iter().map(|key| key.to_iroh()).collect();
    let peers = &peers;
    #[cfg(test)]
    if let Some(native) = native {
        return SignaledEndpoint::bind_native_for_tests(
            identity, native, signaling, peers, limits, slots,
        )
        .await;
    }
    SignaledEndpoint::bind_composed(identity, signaling, peers, limits, slots).await
}

#[cfg(test)]
impl super::SharedResourcesStart {
    pub(crate) fn start_ipv6_only_for_tests(
        identity: &Identity,
        plan: &crate::startup::preflight::ComposedStartupPlan<'_>,
        limits: Limits,
        shared_admission: bool,
    ) -> Self {
        Self::start_seamed(
            identity,
            plan,
            limits,
            false,
            false,
            shared_admission,
            Some(super::test_access::StageGates {
                after_bridge: None,
                after_native_close: None,
                native_bind: Some(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))),
            }),
        )
    }
}
