//! The Server-only `network.own_relay` settings: a relay for the keys of its owner.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::config::error::{ConfigError, ValidationKind};
use crate::config::raw::{RawInteger, parse_socket_addr};

// ---------------------------------------------------------------------------
// Raw file shape (crate-private, unvalidated)
// ---------------------------------------------------------------------------

/// Unvalidated own-relay settings from the network file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnRelayFile {
    #[serde(default)]
    pub(crate) key_file: Option<String>,
    #[serde(default)]
    pub(crate) listen: Option<String>,
    #[serde(default)]
    pub(crate) keys: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) max_reservations: RawInteger,
}

// ---------------------------------------------------------------------------
// Validated public type
// ---------------------------------------------------------------------------

/// Validated settings for a Server's own relay listener.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnRelayNetwork {
    key_file: PathBuf,
    listen: SocketAddr,
    keys: Option<Vec<crate::identity::PeerKey>>,
    max_reservations: Option<usize>,
}

impl fmt::Debug for OwnRelayNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnRelayNetwork")
            .field("key_file", &"present")
            .field("listen", &"present")
            .field("keys", &self.keys.as_ref().map(Vec::len))
            .field("max_reservations", &self.max_reservations.is_some())
            .finish()
    }
}

impl OwnRelayNetwork {
    /// Path to the key file used by the relay listener.
    pub fn key_file(&self) -> &Path {
        &self.key_file
    }

    /// Concrete numeric unicast address and nonzero port for the listener.
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Explicit allowed peer keys; `None` leaves the listener to use its configured allowlist.
    pub fn keys(&self) -> Option<&[crate::identity::PeerKey]> {
        self.keys.as_deref()
    }

    /// Maximum number of relay reservations, when configured.
    pub fn max_reservations(&self) -> Option<usize> {
        self.max_reservations
    }
}

/// Parse the own-relay section without I/O; rejected values are never echoed.
pub(crate) fn parse_own_relay(raw: OwnRelayFile) -> Result<OwnRelayNetwork, ConfigError> {
    const KEY: &str = "network.own_relay.key_file";
    const LISTEN: &str = "network.own_relay.listen";
    const KEYS: &str = "network.own_relay.keys";
    const MAX: &str = "network.own_relay.max_reservations";
    let key_file = match raw.key_file {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        Some(_) => return Err(ConfigError::validation(KEY, ValidationKind::EmptyPath)),
        None => {
            return Err(ConfigError::validation(
                KEY,
                ValidationKind::MissingRequired,
            ));
        }
    };
    let text = raw
        .listen
        .as_deref()
        .ok_or_else(|| ConfigError::validation(LISTEN, ValidationKind::MissingRequired))?;
    let listen = parse_socket_addr(LISTEN, text)?;
    require_concrete_unicast_listen(LISTEN, listen)?;
    let keys = raw
        .keys
        .map(|entries| {
            entries
                .into_iter()
                .map(|text| {
                    crate::identity::PeerKey::parse_hex_key(&text)
                        .ok_or_else(|| ConfigError::validation(KEYS, ValidationKind::InvalidKey))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    if keys.as_ref().is_some_and(Vec::is_empty) {
        return Err(ConfigError::validation(KEYS, ValidationKind::TooFew));
    }
    let max_reservations = match raw.max_reservations {
        RawInteger::Missing => None,
        RawInteger::Valid(value) => Some(value as usize),
        RawInteger::OutOfRange => {
            return Err(ConfigError::validation(MAX, ValidationKind::OutOfRange));
        }
        RawInteger::InvalidInteger => {
            return Err(ConfigError::validation(MAX, ValidationKind::InvalidInteger));
        }
    };
    if max_reservations == Some(0) {
        return Err(ConfigError::validation(MAX, ValidationKind::OutOfRange));
    }
    Ok(OwnRelayNetwork {
        key_file,
        listen,
        keys,
        max_reservations,
    })
}

/// A relay listener must be a concrete numeric unicast address and port.
fn require_concrete_unicast_listen(
    field: &'static str,
    addr: SocketAddr,
) -> Result<(), ConfigError> {
    let ip = addr.ip();
    let unicast = !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST);
    if addr.port() != 0 && unicast {
        Ok(())
    } else {
        Err(ConfigError::validation(
            field,
            ValidationKind::InvalidAddress,
        ))
    }
}
