//! Optional shared network settings schema (ktav 0.9.*) for both roles.
//!
//! One optional `network` object may appear in either the server or the
//! client file. Its absence keeps the legacy direct-only contract and is
//! NOT an error at parse level (composed startup in a later leaf requires
//! it). Parsing provides no default peers and contacts nothing; validation is
//! pure, happens before any network I/O, and never echoes rejected values.
//! Public defaults exist only in the files written by `init` (see
//! `identity::provision::public_network_text`).

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;

use serde::Deserialize;

use super::error::{ConfigError, ValidationKind};
use super::raw::{parse_socket_addr, require_dial_destination};
use crate::native_discovery::runtime::publisher::relay::{MAX_RELAYS, RelayUrl};

mod bootstrap;
mod own_relay;
pub(crate) use bootstrap::BootstrapStartNote;
pub use bootstrap::{
    BootstrapDns, BootstrapDnsDowngrade, BootstrapDnsDowngradeReason, BootstrapHost,
};
pub(crate) use own_relay::OwnRelayFile;
pub use own_relay::OwnRelayNetwork;

/// The libp2p peer identity of the configured signaling relay, as the base58 text of
/// the configuration. The backend identity type is reachable only inside the crate.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RelayPeerId(libp2p_identity::PeerId);

impl RelayPeerId {
    pub(crate) fn as_peer_id(&self) -> libp2p_identity::PeerId {
        self.0
    }
}

impl fmt::Display for RelayPeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl fmt::Debug for RelayPeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelayPeerId({self})")
    }
}

/// Why relay peer-id text could not be parsed; a fixed string that never
/// carries or echoes the rejected input.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RelayPeerIdError;

impl fmt::Debug for RelayPeerIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid relay peer id")
    }
}

impl fmt::Display for RelayPeerIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid relay peer id")
    }
}

impl std::error::Error for RelayPeerIdError {}

impl FromStr for RelayPeerId {
    type Err = RelayPeerIdError;

    fn from_str(text: &str) -> Result<Self, RelayPeerIdError> {
        libp2p_identity::PeerId::from_str(text)
            .map(RelayPeerId)
            .map_err(|_| RelayPeerIdError)
    }
}

/// Matches `native_discovery/runtime/owner/options.rs`: bootstrap
/// accepts 1..=4 raw entries (counted before deduplication).
const MAX_BOOTSTRAP: usize = 4;
// ---------------------------------------------------------------------------
// Raw file shapes (crate-private, unvalidated)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkFile {
    #[serde(default)]
    pub(crate) mainline: Option<MainlineFile>,
    /// How bootstrap host names are resolved; omitted means `auto`.
    #[serde(default)]
    pub(crate) bootstrap_dns: Option<String>,
    #[serde(default)]
    pub(crate) signaling: Option<SignalingFile>,
    #[serde(default)]
    pub(crate) ygg: Option<YggFile>,
    #[serde(default)]
    pub(crate) own_relay: Option<OwnRelayFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MainlineFile {
    #[serde(default)]
    pub(crate) bind: Option<String>,
    #[serde(default)]
    pub(crate) bootstrap: Option<Vec<String>>,
    /// Public pkarr relays that the Server mirrors its signed record to (leaf PKARR-2).
    #[serde(default)]
    pub(crate) pkarr_relays: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignalingFile {
    #[serde(default)]
    pub(crate) bind: Option<String>,
    #[serde(default)]
    pub(crate) relay: Option<String>,
    #[serde(default)]
    pub(crate) relay_address: Option<String>,
}

// ---------------------------------------------------------------------------
// Validated public types
// ---------------------------------------------------------------------------

/// Validated shared network settings.
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkSettings {
    mainline: Option<MainlineNetwork>,
    signaling: Option<SignalingNetwork>,
    ygg: Option<ygg::YggNetwork>,
    own_relay: Option<OwnRelayNetwork>,
    /// Bootstrap resolution mode; `Auto` retries unagreed names through the
    /// system resolver once, `Verified` never touches the system resolver.
    bootstrap_dns: BootstrapDns,
    /// Typed downgrade markers of the `Auto` last resort: one per downgraded
    /// name (at most the bootstrap bound), in configuration order; empty
    /// unless the system stage was attempted for at least one name.
    downgrades: Vec<BootstrapDnsDowngrade>,
    /// Given-up names and a warm start, at most one per configured name.
    start_notes: Vec<BootstrapStartNote>,
}

impl fmt::Debug for NetworkSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Peer URIs and public key texts can carry sensitive material: counts only.
        f.debug_struct("NetworkSettings")
            .field("mainline", &self.mainline)
            .field("signaling", &self.signaling)
            .field("ygg", &self.ygg)
            .field("own_relay", &self.own_relay)
            .field("bootstrap_dns", &self.bootstrap_dns)
            .field("downgrades", &self.downgrades.len())
            .finish()
    }
}

impl NetworkSettings {
    /// Mainline (DHT discovery) settings, when present.
    pub fn mainline(&self) -> Option<&MainlineNetwork> {
        self.mainline.as_ref()
    }

    /// Signaling relay settings, when present.
    pub fn signaling(&self) -> Option<&SignalingNetwork> {
        self.signaling.as_ref()
    }

    /// Yggdrasil peer settings, when present.
    pub fn ygg(&self) -> Option<&YggNetwork> {
        self.ygg.as_ref()
    }

    /// Own-relay listener configuration, when present.
    pub fn own_relay(&self) -> Option<&OwnRelayNetwork> {
        self.own_relay.as_ref()
    }

    /// How bootstrap host names are resolved (`auto` by default).
    pub fn bootstrap_dns(&self) -> BootstrapDns {
        self.bootstrap_dns
    }

    /// The typed markers of the `Auto` last resort: one per downgraded
    /// bootstrap name, in configuration order (at most the bootstrap bound);
    /// always empty in the strict `verified` and exclusive `system` modes.
    pub fn bootstrap_dns_downgrades(&self) -> &[BootstrapDnsDowngrade] {
        &self.downgrades
    }

    /// How many names were downgraded to the system last resort. Test-only:
    /// production paths read the typed markers through
    /// [`NetworkSettings::bootstrap_dns_downgrades`] instead.
    #[cfg(test)]
    pub(crate) fn bootstrap_dns_downgraded_count(&self) -> usize {
        self.downgrades.len()
    }

    /// The same settings with another Mainline section (bootstrap resolution).
    pub(crate) fn with_mainline(&self, mainline: MainlineNetwork) -> NetworkSettings {
        NetworkSettings {
            mainline: Some(mainline),
            signaling: self.signaling.clone(),
            ygg: self.ygg.clone(),
            own_relay: self.own_relay.clone(),
            bootstrap_dns: self.bootstrap_dns,
            downgrades: self.downgrades.clone(),
            start_notes: self.start_notes.clone(),
        }
    }

    /// The same settings carrying the typed downgrade markers of the `Auto`
    /// system last resort: one per downgraded name, in configuration order.
    pub(crate) fn with_downgrades(mut self, downgrades: Vec<BootstrapDnsDowngrade>) -> Self {
        self.downgrades = downgrades;
        self
    }

    /// What the composed start gave up or replaced; empty on a full resolution.
    pub(crate) fn bootstrap_start_notes(&self) -> &[BootstrapStartNote] {
        &self.start_notes
    }

    pub(crate) fn with_start_notes(mut self, notes: Vec<BootstrapStartNote>) -> Self {
        self.start_notes = notes;
        self
    }
}

/// Validated Mainline discovery settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainlineNetwork {
    bind: SocketAddrV4,
    bootstrap: Vec<SocketAddrV4>,
    hosts: Vec<BootstrapHost>,
    pkarr_relays: Vec<RelayUrl>,
}

impl MainlineNetwork {
    /// Mainline bind address (IPv4 only); port 0 requests an OS port.
    pub fn bind(&self) -> SocketAddrV4 {
        self.bind
    }

    /// Numeric bootstrap node endpoints. Together with [`Self::hosts`] the
    /// configured list has 1..=4 entries; after the composed startup has
    /// resolved the host names this holds every usable endpoint.
    pub fn bootstrap(&self) -> &[SocketAddrV4] {
        &self.bootstrap
    }

    /// Bootstrap host names not yet resolved; empty once resolved.
    pub fn hosts(&self) -> &[BootstrapHost] {
        &self.hosts
    }

    /// Public pkarr relays the Server mirrors its signed record to; empty (the default) means
    /// none. The Client ignores them.
    pub(crate) fn pkarr_relays(&self) -> &[RelayUrl] {
        &self.pkarr_relays
    }

    /// Replaces the host names by their resolved endpoints, keeping the
    /// numeric entries first and dropping duplicates.
    pub(crate) fn with_resolved(&self, resolved: &[SocketAddrV4]) -> MainlineNetwork {
        let mut bootstrap = self.bootstrap.clone();
        for address in resolved {
            if !bootstrap.contains(address) {
                bootstrap.push(*address);
            }
        }
        MainlineNetwork {
            bind: self.bind,
            bootstrap,
            hosts: Vec::new(),
            pkarr_relays: self.pkarr_relays.clone(),
        }
    }
}

/// Validated signaling settings for the composed startup. The signaling
/// bind is always present (default `0.0.0.0:0`); the relay pair is optional
/// (leaf L0): both `network.signaling.relay*` fields together or neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalingNetwork {
    bind: SocketAddr,
    relay: Option<(RelayPeerId, SocketAddr)>,
}

impl SignalingNetwork {
    /// Signaling bind address; port 0 requests an OS port.
    pub fn bind(&self) -> SocketAddr {
        self.bind
    }

    /// The configured relay pair (public relay peer id, numeric relay
    /// address), when both `network.signaling.relay*` fields are present.
    pub fn relay(&self) -> Option<&(RelayPeerId, SocketAddr)> {
        self.relay.as_ref()
    }

    /// The configured relay as the foreign peer identity, for crate-internal
    /// dialing and identity comparisons; the public surface stays foreign-free.
    pub(crate) fn relay_peer_id(&self) -> Option<libp2p_identity::PeerId> {
        self.relay.as_ref().map(|(peer, _)| peer.as_peer_id())
    }
}

// ---------------------------------------------------------------------------
// Pure validation (no network I/O; values are never echoed)
// ---------------------------------------------------------------------------

/// Parse an IPv4-only socket address for `field` (a v6 spelling is
/// rejected as `InvalidAddress`).
fn parse_socket_addr_v4(field: &'static str, value: &str) -> Result<SocketAddrV4, ConfigError> {
    match SocketAddrV4::from_str(value) {
        Ok(addr) => Ok(addr),
        Err(_) => Err(ConfigError::validation(
            field,
            ValidationKind::InvalidAddress,
        )),
    }
}

/// Field path of the bootstrap resolution mode; errors name it, never the value.
const FIELD_BOOTSTRAP_DNS: &str = "network.bootstrap_dns";

/// Validate the shared network object; `None` keeps the legacy
/// direct-only contract.
pub(crate) fn parse(raw: Option<NetworkFile>) -> Result<Option<NetworkSettings>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let bootstrap_dns = match raw.bootstrap_dns.as_deref() {
        Some(text) => bootstrap::parse_bootstrap_dns(FIELD_BOOTSTRAP_DNS, text)?,
        None => BootstrapDns::Auto,
    };
    let mainline = match raw.mainline {
        Some(mainline) => Some(parse_mainline(mainline)?),
        None => {
            return Err(ConfigError::validation(
                "network.mainline",
                ValidationKind::MissingRequired,
            ));
        }
    };
    let signaling = match raw.signaling {
        Some(signaling) => Some(parse_signaling(signaling)?),
        None => {
            return Err(ConfigError::validation(
                "network.signaling",
                ValidationKind::MissingRequired,
            ));
        }
    };
    let ygg = match raw.ygg {
        Some(ygg) => Some(ygg::parse_ygg(ygg)?),
        None => {
            return Err(ConfigError::validation(
                "network.ygg",
                ValidationKind::MissingRequired,
            ));
        }
    };
    let own_relay = raw.own_relay.map(own_relay::parse_own_relay).transpose()?;
    Ok(Some(NetworkSettings {
        mainline,
        signaling,
        ygg,
        own_relay,
        bootstrap_dns,
        downgrades: Vec::new(),
        start_notes: Vec::new(),
    }))
}

fn parse_mainline(raw: MainlineFile) -> Result<MainlineNetwork, ConfigError> {
    const FIELD_BIND: &str = "network.mainline.bind";
    const FIELD_BOOTSTRAP: &str = "network.mainline.bootstrap";

    let bind = match &raw.bind {
        Some(text) => parse_socket_addr_v4(FIELD_BIND, text)?,
        // Port 0 and the wildcard address are allowed here.
        None => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
    };

    let entries = raw
        .bootstrap
        .as_ref()
        .ok_or_else(|| ConfigError::validation(FIELD_BOOTSTRAP, ValidationKind::MissingRequired))?;
    if entries.is_empty() {
        return Err(ConfigError::validation(
            FIELD_BOOTSTRAP,
            ValidationKind::TooFew,
        ));
    }
    if entries.len() > MAX_BOOTSTRAP {
        return Err(ConfigError::validation(
            FIELD_BOOTSTRAP,
            ValidationKind::TooMany,
        ));
    }
    let mut bootstrap = Vec::with_capacity(entries.len());
    let mut hosts = Vec::new();
    for entry in entries {
        match bootstrap::parse_entry(FIELD_BOOTSTRAP, entry)? {
            bootstrap::Entry::Addr(addr) => bootstrap.push(addr),
            bootstrap::Entry::Host(host) => hosts.push(host),
        }
    }
    let pkarr_relays = parse_pkarr_relays(raw.pkarr_relays.as_deref().unwrap_or_default())?;
    Ok(MainlineNetwork {
        bind,
        bootstrap,
        hosts,
        pkarr_relays,
    })
}

/// 0..=4 relay base URLs (`https://` with a domain name, or `http://` to a loopback IPv4
/// literal); a repeated entry is kept once. Values are never echoed.
fn parse_pkarr_relays(entries: &[String]) -> Result<Vec<RelayUrl>, ConfigError> {
    const FIELD: &str = "network.mainline.pkarr_relays";
    if entries.len() > MAX_RELAYS {
        return Err(ConfigError::validation(FIELD, ValidationKind::TooMany));
    }
    let mut relays = Vec::with_capacity(entries.len());
    for entry in entries {
        let relay = RelayUrl::parse(entry)
            .map_err(|_| ConfigError::validation(FIELD, ValidationKind::InvalidUri))?;
        if !relays.contains(&relay) {
            relays.push(relay);
        }
    }
    Ok(relays)
}

fn parse_signaling(raw: SignalingFile) -> Result<SignalingNetwork, ConfigError> {
    const FIELD_BIND: &str = "network.signaling.bind";
    const FIELD_RELAY: &str = "network.signaling.relay";
    const FIELD_RELAY_ADDRESS: &str = "network.signaling.relay_address";

    let bind = match &raw.bind {
        Some(text) => parse_socket_addr(FIELD_BIND, text)?,
        None => SocketAddr::from_str("0.0.0.0:0").expect("static wildcard literal parses"),
    };

    // Relay-optional pair (L0): both fields or neither; exactly one present
    // names the missing one by its own field. Values are validated only when
    // the pair is present and never echoed.
    let relay = match (raw.relay.as_deref(), raw.relay_address.as_deref()) {
        (None, None) => None,
        (Some(_), None) => {
            return Err(ConfigError::validation(
                FIELD_RELAY_ADDRESS,
                ValidationKind::MissingRequired,
            ));
        }
        (None, Some(_)) => {
            return Err(ConfigError::validation(
                FIELD_RELAY,
                ValidationKind::MissingRequired,
            ));
        }
        (Some(relay_text), Some(address_text)) => {
            let relay_peer_id = RelayPeerId::from_str(relay_text)
                .map_err(|_| ConfigError::validation(FIELD_RELAY, ValidationKind::InvalidKey))?;
            let relay_address = parse_socket_addr(FIELD_RELAY_ADDRESS, address_text)?;
            require_dial_destination(FIELD_RELAY_ADDRESS, relay_address)?;
            Some((relay_peer_id, relay_address))
        }
    };

    Ok(SignalingNetwork { bind, relay })
}

pub(crate) use ygg::YggFile;
pub use ygg::YggNetwork;
mod ygg;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod guide_examples_tests;

#[cfg(test)]
mod bootstrap_tests;

#[cfg(test)]
#[path = "own_relay/relay_tests.rs"]
mod relay_tests;
