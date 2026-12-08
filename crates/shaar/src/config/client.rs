//! Client configuration schema, merge, and validation.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::error::{ConfigError, ValidationKind};
use super::network::NetworkSettings;
use super::raw::{
    Fallback, merge, parse_fallback, parse_socket_addr, require_dial_destination, require_loopback,
    require_nonempty_path,
};
use super::server::DEFAULT_KEY_FILE;

/// Parse and validate a server endpoint public key string for the given
/// schema field.
///
/// Control characters (which would break the single-line ktav config
/// values) are rejected as [`ValidationKind::InvalidKey`] before the real
/// upstream parse (`FromStr` → hex/base32 decode → Ed25519 point
/// decompression). The rejected value is never echoed back.
fn parse_server_key(field: &'static str, value: &str) -> Result<iroh_base::PublicKey, ConfigError> {
    if value.chars().any(char::is_control) {
        return Err(ConfigError::validation(field, ValidationKind::InvalidKey));
    }
    // Turbofish form: `FromStr` stays out of scope by design.
    value
        .parse::<iroh_base::PublicKey>()
        .map_err(|_| ConfigError::validation(field, ValidationKind::InvalidKey))
}

/// Parse and validate a numeric server destination string for the given
/// schema field.
///
/// Control characters are rejected as [`ValidationKind::InvalidAddress`]
/// before the real address parse and dial-destination rules; the rejected
/// value is never echoed back.
fn parse_server_address(
    field: &'static str,
    value: &str,
) -> Result<std::net::SocketAddr, ConfigError> {
    if value.chars().any(char::is_control) {
        return Err(ConfigError::validation(
            field,
            ValidationKind::InvalidAddress,
        ));
    }
    let address = parse_socket_addr(field, value)?;
    require_dial_destination(field, address)?;
    Ok(address)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientFile {
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    server_address: Option<String>,
    #[serde(default)]
    listen: Option<String>,
    #[serde(default)]
    key_file: Option<String>,
    /// Unvalidated raw file value; enum validation happens after the
    /// CLI override has had its chance to replace it (`parse_fallback`).
    #[serde(default)]
    fallback: Option<String>,
    /// File with the key that opens an encrypted address record of the Server.
    #[serde(default)]
    address_key_file: Option<String>,
    #[serde(default)]
    network: Option<super::network::NetworkFile>,
}

/// Explicit client CLI overrides; supplied values win over file values
/// and defaults, and are merged before semantic validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientOverrides {
    /// Override for the server endpoint public key (hex or base32).
    pub server: Option<String>,
    /// Override for the loopback listen address.
    pub listen: Option<String>,
    /// Override for the identity key file path.
    pub key_file: Option<PathBuf>,
    /// Override for the fallback transport selection.
    pub fallback: Option<Fallback>,
}
/// Optional endpoint override kept separate to preserve exhaustive legacy override literals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientEndpointOverrides {
    /// Override for the numeric server destination address.
    pub server_address: Option<String>,
}

/// Validated client startup configuration.
///
/// The server endpoint key is validated at construction via the real
/// upstream parse path (`"…".parse::<iroh_base::PublicKey>()`, i.e.
/// `FromStr` → hex/base32 decode → Ed25519 point-decompression check)
/// and stored as raw bytes; no unstable iroh networking type appears
/// in this public API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    server_key: [u8; 32],
    listen: SocketAddr,
    server_address: Option<SocketAddr>,
    key_file: PathBuf,
    fallback: Fallback,
    address_key_file: Option<PathBuf>,
    network: Option<NetworkSettings>,
}

impl ClientConfig {
    /// Server endpoint public key (32 raw bytes).
    pub fn server_key_bytes(&self) -> &[u8; 32] {
        &self.server_key
    }

    /// Loopback listen address; port 0 means an OS ephemeral port.
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Optional numeric server destination; present values must be usable by the SDK dial boundary.
    pub fn server_address(&self) -> Option<SocketAddr> {
        self.server_address
    }

    /// Identity key file path (borrowed view).
    pub fn key_file(&self) -> &Path {
        &self.key_file
    }

    /// Fallback transport selection.
    pub fn fallback(&self) -> Fallback {
        self.fallback
    }

    /// Key file that opens an encrypted address record of the Server; without it such a record
    /// yields no address and the other paths are used.
    pub fn address_key_file(&self) -> Option<&Path> {
        self.address_key_file.as_deref()
    }

    /// Optional shared network settings; absence keeps the legacy
    /// direct-only contract.
    pub fn network(&self) -> Option<&NetworkSettings> {
        self.network.as_ref()
    }

    /// Swaps in network settings derived from the validated ones (resolved
    /// bootstrap host names); never called with unvalidated settings.
    pub(crate) fn set_network(&mut self, network: NetworkSettings) {
        self.network = Some(network);
    }

    /// Validates optional first-run server pin values with exactly the
    /// rules [`ClientConfig::from_text`]-style parsing applies, so SDK
    /// provisioning and config parsing cannot diverge.
    ///
    /// `None` stays `None` (both fields remain optional). A rejected value
    /// yields `ConfigError::Validation { field: "server",
    /// kind: InvalidKey }` or `ConfigError::Validation { field:
    /// "server_address", kind: InvalidAddress }`; the value itself is
    /// never echoed back.
    pub(crate) fn validate_provision_server_fields(
        server_key: Option<&str>,
        server_address: Option<&str>,
    ) -> Result<(), ConfigError> {
        if let Some(key) = server_key {
            parse_server_key("server", key)?;
        }
        if let Some(address) = server_address {
            parse_server_address("server_address", address)?;
        }
        Ok(())
    }

    /// Merge file values with legacy and endpoint overrides before validation.
    /// Syntax and schema errors are rejected before merging.
    pub fn from_text(text: &str, over: &ClientOverrides) -> Result<ClientConfig, ConfigError> {
        Self::from_text_with_endpoint_overrides(text, over, &ClientEndpointOverrides::default())
    }

    pub fn from_text_with_endpoint_overrides(
        text: &str,
        over: &ClientOverrides,
        endpoint_overrides: &ClientEndpointOverrides,
    ) -> Result<ClientConfig, ConfigError> {
        if text.len() > super::MAX_CONFIG_BYTES {
            // Same byte bound as file loading; the path is empty
            // because the text never came from a file.
            return Err(ConfigError::loading(
                PathBuf::new(),
                super::LoadKind::TooLarge,
            ));
        }
        let file: ClientFile = ktav::from_str(text).map_err(|e| ConfigError::from_ktav(&e))?;
        let server_raw = merge(file.server, over.server.clone());
        let listen_raw = merge(file.listen, over.listen.clone());
        let server_address_raw = merge(
            file.server_address,
            endpoint_overrides.server_address.clone(),
        );
        let key_raw = merge(file.key_file.map(PathBuf::from), over.key_file.clone());
        let fallback = parse_fallback(file.fallback.as_deref(), over.fallback)?;

        let server_text = server_raw
            .ok_or_else(|| ConfigError::validation("server", ValidationKind::MissingRequired))?;
        let key = parse_server_key("server", &server_text)?;

        let listen_text: &str = listen_raw.as_deref().unwrap_or("127.0.0.1:2222");
        let listen = parse_socket_addr("listen", listen_text)?;
        require_loopback("listen", listen)?;

        let server_address = server_address_raw
            .map(|value| parse_server_address("server_address", &value))
            .transpose()?;

        let key_file = key_raw.unwrap_or_else(|| PathBuf::from(DEFAULT_KEY_FILE));
        require_nonempty_path("key_file", &key_file)?;

        let network = super::network::parse(file.network)?;
        let address_key_file = file.address_key_file.map(PathBuf::from);
        if let Some(path) = &address_key_file {
            require_nonempty_path("address_key_file", path)?;
            // Records are resolved only by the composed startup.
            if network.is_none() {
                return Err(ConfigError::validation(
                    "address_key_file",
                    ValidationKind::NotApplicable,
                ));
            }
        }

        Ok(ClientConfig {
            server_key: *key.as_bytes(),
            listen,
            server_address,
            key_file,
            fallback,
            address_key_file,
            network,
        })
    }
}
