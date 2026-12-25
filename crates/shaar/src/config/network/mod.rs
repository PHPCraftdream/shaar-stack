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
use url::Url;

use super::error::{ConfigError, ValidationKind};
use super::raw::{parse_socket_addr, require_dial_destination};
use crate::native_discovery::runtime::publisher::relay::{MAX_RELAYS, RelayUrl};

mod bootstrap;
pub(crate) use bootstrap::BootstrapStartNote;
pub use bootstrap::{
    BootstrapDns, BootstrapDnsDowngrade, BootstrapDnsDowngradeReason, BootstrapHost,
};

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
/// Yggdrasil peer list bound, mirroring the bootstrap bound above.
const MAX_YGG_PEERS: usize = 4;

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct YggFile {
    #[serde(default)]
    pub(crate) peers: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// Validated public types
// ---------------------------------------------------------------------------

/// Validated shared network settings.
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkSettings {
    mainline: Option<MainlineNetwork>,
    signaling: Option<SignalingNetwork>,
    ygg: Option<YggNetwork>,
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
        // Yggdrasil peer URIs can carry secrets: render only a count.
        f.debug_struct("NetworkSettings")
            .field("mainline", &self.mainline)
            .field("signaling", &self.signaling)
            .field("ygg", &self.ygg.as_ref().map(|y| y.peers.len()))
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

/// Validated Yggdrasil peer settings; URIs are pre-checked only and are
/// never echoed in diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct YggNetwork {
    peers: Vec<String>,
}

impl fmt::Debug for YggNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Peer URIs can carry secrets: render only the count.
        write!(f, "YggNetwork {{ peers: {} }}", self.peers.len())
    }
}

impl YggNetwork {
    /// Supported Yggdrasil peer URIs (1..=4 entries).
    pub fn peers(&self) -> &[String] {
        &self.peers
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
        Some(ygg) => Some(parse_ygg(ygg)?),
        None => {
            return Err(ConfigError::validation(
                "network.ygg",
                ValidationKind::MissingRequired,
            ));
        }
    };
    Ok(Some(NetworkSettings {
        mainline,
        signaling,
        ygg,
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

/// Composed-infrastructure peer-URI validation using the SAME URL parser the
/// pinned backend uses (`url::Url`, locked 2.5.8): a full URL parse, scheme
/// `tcp`/`tls`, a required nonempty host, and an explicit nonzero port — the
/// backend's `port_or_known_default()` is `None` for these schemes and port 0
/// can never be dialed. Query options are checked on DECODED `query_pairs()`
/// values, exactly what the backend's `parse_link_options` observes: names and
/// values are percent-decoded, `+` becomes a space, valueless keys arrive as
/// empty values, and fragments never enter the query. Only backend-internal
/// DNS resolution of the host stays out of scope. This layer is deliberately
/// stricter than the backend on raw whitespace/control characters (the URL
/// parser would strip or encode them silently) and on empty hosts. Values
/// never reach diagnostics.
fn peer_uri_wellformed(uri: &str) -> bool {
    if uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    if !matches!(parsed.scheme(), "tcp" | "tls") {
        return false;
    }
    match parsed.host_str() {
        Some(host) if !host.is_empty() => {}
        _ => return false,
    }
    match parsed.port() {
        Some(port) if port != 0 => {}
        _ => return false,
    }
    parsed
        .query_pairs()
        .all(|(key, value)| query_option_wellformed(&key, &value))
}

/// One decoded `query_pairs()` pair, mirroring the pinned backend's
/// `parse_link_options`: `key` must hex-decode to exactly 32 bytes (64 hex
/// chars), `priority` parses as u8, `password` is at most 64 UTF-8 BYTES (the
/// backend checks `String::len`, not character count), `maxbackoff` follows
/// the backend duration grammar with the 5-second minimum, `sni` takes any
/// value, and unknown keys are ignored. A valueless known key arrives as an
/// empty value and is rejected like any other invalid value.
fn query_option_wellformed(key: &str, value: &str) -> bool {
    match key {
        "key" => {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f' | b'A'..=b'F'))
        }
        "priority" => value.parse::<u8>().is_ok(),
        "password" => value.len() <= 64,
        "maxbackoff" => {
            matches!(duration_seconds_wellformed(value), Some(seconds) if seconds >= 5)
        }
        "sni" => true,
        _ => true,
    }
}

/// Mirror of the backend's `parse_duration_string` grammar: a plain whole-string u64 of seconds (a leading `+` is accepted, as by `u64::from_str`), or a composition of `[0-9]+` runs each followed by one of
/// `h`/`m`/`s` (a trailing digit-run without a unit is invalid, e.g. `5m30`),
/// accumulated with u64 checked arithmetic. Returns the total seconds, or
/// `None` if the value is malformed or overflows.
fn duration_seconds_wellformed(value: &str) -> Option<u64> {
    // Plain whole-string seconds first, exactly like the backend's
    // `parse_duration_string` (this also accepts a leading `+`).
    if let Ok(secs) = value.parse::<u64>() {
        return Some(secs);
    }
    if value.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    let mut digits_start = 0;
    let mut bytes = value.as_bytes();
    while !bytes.is_empty() {
        let digit_run = bytes
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(bytes.len());
        if digit_run == 0 {
            return None; // unit without digits
        }
        let amount: u64 = value[digits_start..digits_start + digit_run].parse().ok()?;
        let unit = *bytes.get(digit_run)?;
        let factor = match unit {
            b'h' => 3600,
            b'm' => 60,
            b's' => 1,
            _ => return None,
        };
        let consumed = digit_run + 1;
        total = total.checked_add(amount.checked_mul(factor)?)?;
        digits_start += consumed;
        bytes = &bytes[consumed..];
    }
    Some(total)
}

fn parse_ygg(raw: YggFile) -> Result<YggNetwork, ConfigError> {
    const FIELD_PEERS: &str = "network.ygg.peers";

    let entries = raw
        .peers
        .as_ref()
        .ok_or_else(|| ConfigError::validation(FIELD_PEERS, ValidationKind::MissingRequired))?;
    if entries.is_empty() {
        return Err(ConfigError::validation(FIELD_PEERS, ValidationKind::TooFew));
    }
    if entries.len() > MAX_YGG_PEERS {
        return Err(ConfigError::validation(
            FIELD_PEERS,
            ValidationKind::TooMany,
        ));
    }
    for uri in entries {
        // Structural pre-check against the pinned backend grammar; never a connection attempt.
        if !peer_uri_wellformed(uri) {
            return Err(ConfigError::validation(
                FIELD_PEERS,
                ValidationKind::InvalidUri,
            ));
        }
    }
    Ok(YggNetwork {
        peers: entries.clone(),
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod uri_tests;

#[cfg(test)]
mod guide_examples_tests;

#[cfg(test)]
mod bootstrap_tests;

#[cfg(test)]
mod relay_tests;
