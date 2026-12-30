use std::net::IpAddr;
use url::Url;

use crate::config::raw::address_scope::valid_ygg_advertisement;
use crate::identity::PeerKey;

use super::{ConfigError, ValidationKind};

/// Unvalidated Yggdrasil settings from the network file.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct YggFile {
    #[serde(default)]
    pub(crate) peers: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) listen: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) listen_keys: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) advertise: Option<Vec<String>>,
}

/// Validated Yggdrasil peer settings; URIs are pre-checked only and are never echoed.
#[derive(Clone, PartialEq, Eq)]
pub struct YggNetwork {
    peers: Vec<String>,
    listen: Vec<String>,
    listen_keys: Option<Vec<[u8; 32]>>,
    advertise: Vec<String>,
}

impl std::fmt::Debug for YggNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YggNetwork")
            .field("peers", &self.peers.len())
            .field("listen", &self.listen.len())
            .field("listen_keys", &self.listen_keys.as_ref().map(Vec::len))
            .field("advertise", &self.advertise.len())
            .finish()
    }
}

impl YggNetwork {
    /// Supported Yggdrasil peer URIs (1..=4 entries, or empty when listening).
    pub fn peers(&self) -> &[String] {
        &self.peers
    }

    /// Yggdrasil listener bind URIs (0..=4 entries).
    pub fn listen(&self) -> &[String] {
        &self.listen
    }

    /// Explicit inbound key allowlist; with `None` the listeners follow the allowlist
    /// of the running Server.
    pub fn listen_keys(&self) -> Option<&[[u8; 32]]> {
        self.listen_keys.as_deref()
    }

    /// Public TCP/TLS numeric listener addresses advertised to pinned clients.
    pub fn advertise(&self) -> &[String] {
        &self.advertise
    }
}

const MAX_YGG_PEERS: usize = 4;
const MAX_YGG_ADVERTISE: usize = 2;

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
    if !matches!(parsed.host_str(), Some(host) if !host.is_empty()) {
        return false;
    }
    if !matches!(parsed.port(), Some(port) if port != 0) {
        return false;
    }
    parsed
        .query_pairs()
        .all(|(key, value)| query_option_wellformed(&key, &value))
}

fn peer_uri_has_numeric_authority(uri: &str) -> bool {
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    parsed
        .host_str()
        .is_some_and(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok())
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

pub(crate) fn parse_ygg(raw: YggFile) -> Result<YggNetwork, ConfigError> {
    const FIELD_PEERS: &str = "network.ygg.peers";
    const FIELD_LISTEN: &str = "network.ygg.listen";
    const FIELD_KEYS: &str = "network.ygg.listen_keys";
    const FIELD_ADVERTISE: &str = "network.ygg.advertise";

    let listen = raw.listen.unwrap_or_default();
    if listen.len() > MAX_YGG_PEERS {
        return Err(ConfigError::validation(
            FIELD_LISTEN,
            ValidationKind::TooMany,
        ));
    }
    for uri in &listen {
        if !peer_uri_wellformed(uri) || !peer_uri_has_numeric_authority(uri) {
            return Err(ConfigError::validation(
                FIELD_LISTEN,
                ValidationKind::InvalidUri,
            ));
        }
    }
    let advertise = raw.advertise.unwrap_or_default();
    if advertise.len() > MAX_YGG_ADVERTISE {
        return Err(ConfigError::validation(
            FIELD_ADVERTISE,
            ValidationKind::TooMany,
        ));
    }
    if !advertise.is_empty() && listen.is_empty() {
        return Err(ConfigError::validation(
            FIELD_ADVERTISE,
            ValidationKind::NotApplicable,
        ));
    }
    for uri in &advertise {
        if !valid_ygg_advertisement(uri) {
            return Err(ConfigError::validation(
                FIELD_ADVERTISE,
                ValidationKind::InvalidUri,
            ));
        }
    }

    let entries = match raw.peers {
        Some(peers) => peers,
        None if !listen.is_empty() => Vec::new(),
        None => {
            return Err(ConfigError::validation(
                FIELD_PEERS,
                ValidationKind::MissingRequired,
            ));
        }
    };
    if entries.is_empty() && listen.is_empty() {
        return Err(ConfigError::validation(FIELD_PEERS, ValidationKind::TooFew));
    }
    if entries.len() > MAX_YGG_PEERS {
        return Err(ConfigError::validation(
            FIELD_PEERS,
            ValidationKind::TooMany,
        ));
    }
    for uri in &entries {
        if !peer_uri_wellformed(uri) {
            return Err(ConfigError::validation(
                FIELD_PEERS,
                ValidationKind::InvalidUri,
            ));
        }
    }
    let listen_keys = match raw.listen_keys {
        Some(entries) => {
            let mut keys = Vec::with_capacity(entries.len());
            for text in entries {
                let key = PeerKey::parse_hex_key(&text).ok_or_else(|| {
                    ConfigError::validation(FIELD_KEYS, ValidationKind::InvalidKey)
                })?;
                keys.push(*key.as_bytes());
            }
            Some(keys)
        }
        None => None,
    };
    if !listen.is_empty() && listen_keys.as_ref().is_some_and(Vec::is_empty) {
        return Err(ConfigError::validation(FIELD_KEYS, ValidationKind::TooFew));
    }
    Ok(YggNetwork {
        peers: entries,
        listen,
        listen_keys,
        advertise,
    })
}

#[cfg(test)]
mod tests;
