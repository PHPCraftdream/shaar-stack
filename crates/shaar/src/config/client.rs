//! Client configuration schema, merge, and validation.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::error::{ConfigError, ValidationKind};
use super::network::{NetworkFile, NetworkSettings};
use super::raw::connection::ConnectionFile;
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

/// Parse a numeric server destination string for the given schema field.
///
/// Control characters are rejected as [`ValidationKind::InvalidAddress`]
/// before the real address parse; the rejected value is never echoed back.
/// The dial-destination rule is applied to the parsed value by the caller.
fn parse_numeric_address(
    field: &'static str,
    value: &str,
) -> Result<std::net::SocketAddr, ConfigError> {
    if value.chars().any(char::is_control) {
        return Err(ConfigError::validation(
            field,
            ValidationKind::InvalidAddress,
        ));
    }
    parse_socket_addr(field, value)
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
    #[serde(default)]
    connection: Option<ConnectionFile>,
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

/// Typed values of one Client configuration after the key and listen address were read.
pub(crate) struct ClientParts {
    pub server_key: [u8; 32],
    pub listen: Option<SocketAddr>,
    /// A conversion that failed is reported after the listen rule.
    pub server_address: Result<Option<SocketAddr>, ConfigError>,
    /// `None`: the identity is held in memory.
    pub key_file: Option<PathBuf>,
    pub fallback: Fallback,
    pub address_key_file: Option<PathBuf>,
    pub network: Option<NetworkFile>,
    pub connection: crate::ConnectionSettings,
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
    listen: Option<SocketAddr>,
    server_address: Option<SocketAddr>,
    key_file: Option<PathBuf>,
    fallback: Fallback,
    address_key_file: Option<PathBuf>,
    network: Option<NetworkSettings>,
    connection: crate::ConnectionSettings,
}

impl ClientConfig {
    /// Server endpoint public key (32 raw bytes).
    pub fn server_key_bytes(&self) -> &[u8; 32] {
        &self.server_key
    }

    /// Optional loopback listener; port 0 requests an OS-selected port.
    pub fn listen(&self) -> Option<SocketAddr> {
        self.listen
    }

    /// Optional numeric server destination; present values must be usable by the SDK dial boundary.
    pub fn server_address(&self) -> Option<SocketAddr> {
        self.server_address
    }

    /// Identity key file path; empty when the identity is held in memory (a
    /// built Client); see [`ClientConfig::identity_key_file`].
    pub fn key_file(&self) -> &Path {
        self.identity_key_file().unwrap_or_else(|| Path::new(""))
    }

    /// The file the identity is loaded from, when there is one.
    pub fn identity_key_file(&self) -> Option<&Path> {
        self.key_file.as_deref()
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

    pub fn connection(&self) -> crate::ConnectionSettings {
        self.connection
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
            let address = parse_numeric_address("server_address", address)?;
            require_dial_destination("server_address", address)?;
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
        // The defaults of a file; a bad address is reported after the listen rule.
        ClientConfig::from_parts(ClientParts {
            server_key: *key.as_bytes(),
            listen: Some(listen),
            server_address: server_address_raw
                .map(|value| parse_numeric_address("server_address", &value))
                .transpose(),
            key_file: Some(key_raw.unwrap_or_else(|| PathBuf::from(DEFAULT_KEY_FILE))),
            fallback,
            address_key_file: file.address_key_file.map(PathBuf::from),
            network: file.network,
            connection: file
                .connection
                .map(ConnectionFile::settings)
                .transpose()?
                .unwrap_or_default(),
        })
    }

    /// The one typed constructor: the file loader and the SDK builder both
    /// end here, so every rule on typed values lives once.
    pub(crate) fn from_parts(parts: ClientParts) -> Result<ClientConfig, ConfigError> {
        if let Some(listen) = parts.listen {
            require_loopback("listen", listen)?;
        }

        let server_address = parts.server_address?;
        if let Some(address) = server_address {
            require_dial_destination("server_address", address)?;
        }

        if let Some(path) = &parts.key_file {
            require_nonempty_path("key_file", path)?;
        }

        if parts
            .network
            .as_ref()
            .is_some_and(|network| network.own_relay.is_some())
        {
            return Err(ConfigError::validation(
                "network.own_relay",
                ValidationKind::NotApplicable,
            ));
        }
        if let Some(ygg) = parts
            .network
            .as_ref()
            .and_then(|network| network.ygg.as_ref())
        {
            if ygg.listen.is_some() {
                return Err(ConfigError::validation(
                    "network.ygg.listen",
                    ValidationKind::NotApplicable,
                ));
            }
            if ygg.listen_keys.is_some() {
                return Err(ConfigError::validation(
                    "network.ygg.listen_keys",
                    ValidationKind::NotApplicable,
                ));
            }
            if ygg.advertise.is_some() {
                return Err(ConfigError::validation(
                    "network.ygg.advertise",
                    ValidationKind::NotApplicable,
                ));
            }
        }
        let network = super::network::parse(parts.network)?;
        let connection = parts.connection;
        if network.is_some() {
            connection
                .validate(parts.fallback == Fallback::Standby)
                .map_err(|field| ConfigError::validation(field, ValidationKind::OutOfRange))?;
        } else {
            connection.validate_direct()?;
        }
        let address_key_file = parts.address_key_file;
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
            server_key: parts.server_key,
            listen: parts.listen,
            server_address,
            key_file: parts.key_file,
            fallback: parts.fallback,
            address_key_file,
            network,
            connection,
        })
    }
}
