//! Composed-startup preflight: pure validation before any network I/O.
//!
//! Requires the shared network object (no silent direct-only fallback),
//! bounds the raw application-peer input like signaling admission, and
//! rejects identity-role conflicts by exact PeerId-bytes equality — no
//! prefix or address heuristics. For the client role the configured service
//! key is part of the role boundary, independent of the caller-supplied
//! peer slice. The plan carries validated borrows only; resource
//! composition belongs to later leaves.

use std::path::Path;

use iroh_base::PublicKey;
use libp2p_identity::PeerId;

use crate::config::{ClientConfig, Fallback, NetworkSettings, PublishAddress, ServerConfig};
use crate::identity::{AddressKey, Identity, PeerKey};

use super::StartupError;

pub(crate) mod resolve;

// Secure wire/transport leaf (DNS-WIRE-TLS-2); PREFLIGHT wiring is a later leaf.
#[allow(dead_code)]
mod secure;

// The verified bootstrap failure class is re-exported publicly: it is the
// typed payload of the public `StartupError::BootstrapDns`.
pub use secure::BootstrapDnsFailure;

/// The most raw application-peer entries of a composed start: the bound of the
/// live key table. Punch, Yggdrasil and the signaling carrier serve only its
/// fallback places.
pub const MAX_STARTUP_APP_PEERS: usize = 256;

/// Validated composed-startup inputs; borrows the caller's data.
#[derive(Debug)]
pub(crate) struct ComposedStartupPlan<'a> {
    network: &'a NetworkSettings,
    app_peers: &'a [PeerKey],
    /// Configured fallback transport selection, captured verbatim from the
    /// role config; decides whether the Yggdrasil payload endpoint is built
    /// (`Standby`) or the bridge stays control-only (`Signal`).
    mode: Fallback,
    /// Opt-in publication of the NAT-observed public address (Server only).
    publish: PublishAddress,
    /// Whether the composition publishes its own record at all: a plain Client never does.
    publishes: bool,
    /// Key file that seals (Server) or opens (Client) an encrypted address record.
    address_key_file: Option<&'a Path>,
    /// In-memory key installed by the facade builder, sealing/opening instead of the file.
    in_memory_address_key: Option<&'a AddressKey>,
}

impl<'a> ComposedStartupPlan<'a> {
    /// Validated shared infrastructure settings.
    pub(crate) fn network(&self) -> &NetworkSettings {
        self.network
    }

    /// Raw application peers in input order; duplicates included.
    pub(crate) fn app_peers(&self) -> &[PeerKey] {
        self.app_peers
    }

    /// The configured fallback transport selection.
    pub(crate) fn fallback(&self) -> Fallback {
        self.mode
    }

    /// Whether the published record also carries the observed public address.
    pub(crate) fn publish_address(&self) -> PublishAddress {
        self.publish
    }

    /// Whether this composition publishes its own record.
    pub(crate) fn publishes(&self) -> bool {
        self.publishes
    }

    /// The address key file, when configured.
    pub(crate) fn address_key_file(&self) -> Option<&Path> {
        self.address_key_file
    }

    /// The builder's in-memory address key, when installed; it takes
    /// precedence over `address_key_file` in the startup settings.
    pub(crate) fn in_memory_address_key(&self) -> Option<&AddressKey> {
        self.in_memory_address_key
    }

    /// Installs (or clears) the in-memory key the facade builder holds.
    pub(crate) fn install_in_memory_address_key(&mut self, key: Option<&'a AddressKey>) {
        self.in_memory_address_key = key;
    }
}

/// Preflight for the composed server role (no configured remote service key).
pub(crate) fn preflight_server<'a>(
    config: &'a ServerConfig,
    identity: &Identity,
    app_peers: &'a [PeerKey],
) -> Result<ComposedStartupPlan<'a>, StartupError> {
    preflight_shared(
        config.network(),
        &[],
        config.fallback(),
        config.publish_address(),
        config.address_key_file(),
        identity,
        app_peers,
    )
}

/// Preflight for the composed client role; the pinned server key is a
/// configured service identity even when the peer slice omits it.
pub(crate) fn preflight_client<'a>(
    config: &'a ClientConfig,
    identity: &Identity,
    app_peers: &'a [PeerKey],
) -> Result<ComposedStartupPlan<'a>, StartupError> {
    // The configured key already passed Ed25519 point decompression at config
    // parse (client.rs FromStr path), so this rebuild cannot fail.
    let service_key = PublicKey::from_bytes(config.server_key_bytes())
        .expect("configured service key is a valid Ed25519 public key");
    let mut plan = preflight_shared(
        config.network(),
        &[service_key],
        config.fallback(),
        PublishAddress::Off,
        config.address_key_file(),
        identity,
        app_peers,
    )?;
    // Nobody resolves the record of a Client that only dials.
    plan.publishes = false;
    Ok(plan)
}

fn preflight_shared<'a>(
    network: Option<&'a NetworkSettings>,
    service_keys: &[PublicKey],
    mode: Fallback,
    publish: PublishAddress,
    address_key_file: Option<&'a Path>,
    identity: &Identity,
    app_peers: &'a [PeerKey],
) -> Result<ComposedStartupPlan<'a>, StartupError> {
    let network = network.ok_or(StartupError::NetworkRequired)?;
    // Raw-entry bound before any identity work; duplicates are counted so
    // deduplication can never evade the cap (dedup happens later, in the
    // key table).
    if app_peers.len() > MAX_STARTUP_APP_PEERS {
        return Err(StartupError::TooManyAppPeers {
            count: app_peers.len(),
        });
    }
    let signaling = network.signaling().ok_or(StartupError::NetworkRequired)?;
    let local_peer_id = PeerId::from_bytes(&identity.peer_id_bytes())
        .expect("local identity multihash is a valid PeerId");
    // Relay-optional startup (L0): the relay conflicts are checked only when
    // a relay is pinned; a relay-less composition pins no infrastructure.
    let relay_peer_id = signaling.relay_peer_id();
    if let Some(relay_peer_id) = relay_peer_id
        && relay_peer_id == local_peer_id
    {
        return Err(StartupError::IdentityConflict { role: "relay" });
    }
    for key in service_keys {
        let peer = peer_id_of(key);
        if let Some(relay_peer_id) = relay_peer_id
            && peer == relay_peer_id
        {
            return Err(StartupError::IdentityConflict { role: "relay" });
        }
        if peer == local_peer_id {
            return Err(StartupError::IdentityConflict { role: "service" });
        }
    }
    // Exact role boundary: an application peer is never the local identity
    // and never pinned infrastructure; the configured service key IS a
    // legitimate application peer.
    for key in app_peers {
        let peer = peer_id_of(&key.to_iroh());
        if peer == local_peer_id {
            return Err(StartupError::IdentityConflict {
                role: "application",
            });
        }
        if let Some(relay_peer_id) = relay_peer_id
            && peer == relay_peer_id
        {
            return Err(StartupError::IdentityConflict {
                role: "application",
            });
        }
    }
    Ok(ComposedStartupPlan {
        network,
        app_peers,
        mode,
        publish,
        publishes: true,
        address_key_file,
        in_memory_address_key: None,
    })
}

/// The helper only fails on non-Ed25519 keys, which the typed
/// `iroh_base::PublicKey` structurally excludes.
fn peer_id_of(key: &PublicKey) -> PeerId {
    crate::network::signaling::peer_id(key).expect("Ed25519 public keys always derive a PeerId")
}
