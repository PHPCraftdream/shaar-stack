//! Server configuration schema, merge, and validation.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::error::{ConfigError, ValidationKind};
use super::network::{NetworkFile, NetworkSettings};
use super::raw::{
    Fallback, PublishAddress, RawInteger, merge, parse_count, parse_fallback,
    parse_publish_address, parse_socket_addr, require_loopback, require_nonempty_path,
};

mod scan;

use scan::{RawRate, parse_rate, scan_raw_integers};

/// Default key file path used when the schema field is absent.
pub const DEFAULT_KEY_FILE: &str = "shaar.key";
/// Default allowlist path used when the schema field is absent.
pub const DEFAULT_ALLOWLIST_PATH: &str = "allowed.txt";
/// What [`ServerConfig::target`] reports for a Server without a forward target.
const NO_TARGET: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServerFile {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    bind: Option<String>,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    allowlist_path: Option<String>,
    /// Unvalidated raw file value; enum validation happens after the
    /// CLI override has had its chance to replace it (`parse_fallback`).
    #[serde(default)]
    fallback: Option<String>,
    /// Unvalidated raw value of the opt-in public-address publication (`off|plain|encrypted`).
    #[serde(default)]
    publish_address: Option<String>,
    /// File with the key that seals the published address (`publish_address: encrypted`).
    #[serde(default)]
    address_key_file: Option<String>,
    #[serde(default)]
    network: Option<super::network::NetworkFile>,
    /// Unvalidated raw file value of the program stream slot count.
    /// Absent is `Missing`; a present `null` is wrong-shaped, not missing.
    #[serde(default)]
    program_streams: RawInteger,
    /// Unvalidated raw file value of the program thread count.
    #[serde(default)]
    program_threads: RawInteger,
    /// Unvalidated raw file value of the scheduling weight (default 1).
    #[serde(default)]
    weight: RawInteger,
    /// Unvalidated raw file value of the soft unpaced running-stream share.
    #[serde(default)]
    soft_streams: RawInteger,
    /// Unvalidated raw file value of the paced band's aggregate byte rate,
    /// classified against the full positive `u64` range (not `RawInteger`).
    #[serde(default)]
    slow_bytes_per_second: RawRate,
}

/// Explicit server CLI overrides; supplied values win over file values
/// and defaults, and are merged before semantic validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerOverrides {
    /// Override for the loopback forward target address.
    pub target: Option<String>,
    /// Override for the identity key file path.
    pub key_file: Option<PathBuf>,
    /// Override for the allowlist file path.
    pub allowlist_path: Option<PathBuf>,
    /// Override for the fallback transport selection.
    pub fallback: Option<Fallback>,
}

/// Optional bind override kept separate to preserve exhaustive legacy override literals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerEndpointOverrides {
    /// Override for the server bind address.
    pub bind: Option<String>,
}

/// Typed, not yet validated values of one Server configuration. A conversion
/// that failed travels as `Err` and is reported in the order of the fields.
pub(crate) struct ServerParts {
    pub fallback: Fallback,
    pub publish_address: PublishAddress,
    pub address_key_file: Option<PathBuf>,
    /// The address key is held in memory, so no key file is needed.
    pub memory_address_key: bool,
    /// `Ok(None)`: streams go to an application handler.
    pub target: Result<Option<SocketAddr>, ConfigError>,
    /// An explicitly given bind address.
    pub bind: Result<Option<SocketAddr>, ConfigError>,
    /// `None`: the identity is held in memory.
    pub key_file: Option<PathBuf>,
    /// `None`: the allowlist is held in memory.
    pub allowlist_path: Option<PathBuf>,
    pub network: Option<NetworkFile>,
    pub program_streams: Result<Option<NonZeroU32>, ConfigError>,
    pub program_threads: Result<Option<NonZeroU32>, ConfigError>,
    pub weight: Result<Option<NonZeroU32>, ConfigError>,
    pub soft_streams: Result<Option<NonZeroU32>, ConfigError>,
    pub slow_bytes_per_second: Result<Option<NonZeroU64>, ConfigError>,
}

/// Validated server startup configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    target: Option<SocketAddr>,
    bind: SocketAddr,
    key_file: Option<PathBuf>,
    allowlist_path: Option<PathBuf>,
    fallback: Fallback,
    publish_address: PublishAddress,
    address_key_file: Option<PathBuf>,
    network: Option<NetworkSettings>,
    program_streams: Option<NonZeroU32>,
    program_threads: Option<NonZeroU32>,
    weight: Option<NonZeroU32>,
    soft_streams: Option<NonZeroU32>,
    slow_bytes_per_second: Option<NonZeroU64>,
}

/// Validates a parsed target address with the one shared rule set (loopback
/// only, non-zero port), for configuration files and replacement targets alike.
fn validate_target(target: SocketAddr) -> Result<SocketAddr, ConfigError> {
    require_loopback("target", target)?;
    if target.port() == 0 {
        return Err(ConfigError::validation(
            "target",
            ValidationKind::InvalidPort,
        ));
    }
    Ok(target)
}

impl ServerConfig {
    /// Loopback address the forwarded traffic is directed at. A Server with a
    /// handler has none and reports the unspecified `0.0.0.0:0`; see
    /// [`ServerConfig::forward_target`].
    pub fn target(&self) -> SocketAddr {
        self.target.unwrap_or(NO_TARGET)
    }

    /// The fixed forward target; `None` when streams go to a handler.
    pub fn forward_target(&self) -> Option<SocketAddr> {
        self.target
    }

    /// Server bind address; port zero requests an OS-selected port.
    pub fn bind(&self) -> SocketAddr {
        self.bind
    }

    /// Identity key file path; empty when the identity is held in memory (a
    /// built Server); see [`ServerConfig::identity_key_file`].
    pub fn key_file(&self) -> &Path {
        self.identity_key_file().unwrap_or_else(|| Path::new(""))
    }

    /// The file the identity is loaded from, when there is one.
    pub fn identity_key_file(&self) -> Option<&Path> {
        self.key_file.as_deref()
    }

    /// Allowlist file path; empty when the list is held in memory (a built
    /// Server); see [`ServerConfig::allowlist_file`].
    pub fn allowlist_path(&self) -> &Path {
        self.allowlist_file().unwrap_or_else(|| Path::new(""))
    }

    /// The file the allowlist is read from, when there is one.
    pub fn allowlist_file(&self) -> Option<&Path> {
        self.allowlist_path.as_deref()
    }

    /// Fallback transport selection.
    pub fn fallback(&self) -> Fallback {
        self.fallback
    }

    /// Whether the DHT record also carries the NAT-observed public
    /// address, and whether it is sealed.
    pub fn publish_address(&self) -> PublishAddress {
        self.publish_address
    }

    /// Key file that seals the published address; absent exactly when the key is
    /// held in memory (the facade builder's `address_key`) or publication is not `encrypted`.
    pub fn address_key_file(&self) -> Option<&Path> {
        self.address_key_file.as_deref()
    }

    /// Optional shared network settings; absence keeps the legacy
    /// direct-only contract.
    pub fn network(&self) -> Option<&NetworkSettings> {
        self.network.as_ref()
    }

    /// Configured program stream slot count, when the schema field is present.
    pub fn program_streams(&self) -> Option<NonZeroU32> {
        self.program_streams
    }

    /// Configured program thread count, when the schema field is present.
    pub fn program_threads(&self) -> Option<NonZeroU32> {
        self.program_threads
    }

    /// Scheduling weight; defaults to 1 when the schema field is absent.
    pub fn weight(&self) -> NonZeroU32 {
        self.weight.unwrap_or(NonZeroU32::MIN)
    }

    /// Whether the schema field `weight` was named; a named weight 1 is explicit.
    pub fn weight_named(&self) -> bool {
        self.weight.is_some()
    }

    /// Soft unpaced running-stream share of the slowdown pair, when both
    /// fields of the pair are present.
    pub fn soft_streams(&self) -> Option<NonZeroU32> {
        self.soft_streams
    }

    /// Aggregate byte rate of the paced band, when both fields of the
    /// slowdown pair are present.
    pub fn slow_bytes_per_second(&self) -> Option<NonZeroU64> {
        self.slow_bytes_per_second
    }

    /// Replaces the forward target with one that passed the shared target
    /// validation. Crate-private: only the facade's service replacement
    /// calls it, before any networking starts.
    pub(crate) fn set_target(&mut self, target: SocketAddr) -> Result<(), ConfigError> {
        // A configuration without a target that is asked to serve none.
        if target == NO_TARGET && self.target.is_none() {
            return Err(ConfigError::validation(
                "target",
                ValidationKind::MissingRequired,
            ));
        }
        self.target = Some(validate_target(target)?);
        Ok(())
    }

    /// Records a service replacement: the new target if it is valid, none for
    /// a handler. The start still validates the replacement itself.
    pub(crate) fn replace_target(&mut self, target: Option<SocketAddr>) {
        self.target = target.and_then(|target| validate_target(target).ok());
    }

    /// Swaps in network settings derived from the validated ones (resolved
    /// bootstrap host names); never called with unvalidated settings.
    pub(crate) fn set_network(&mut self, network: NetworkSettings) {
        self.network = Some(network);
    }

    /// Test seam: an encrypted configuration that carries no key source.
    #[cfg(test)]
    pub(crate) fn set_in_memory_address_publish(&mut self) {
        self.publish_address = PublishAddress::Encrypted;
    }

    /// Merge file values (already deserialized from `text`) with
    /// overrides, then validate. Syntax and schema errors are rejected
    /// before merging, even when overrides supply every required field.
    pub fn from_text(text: &str, over: &ServerOverrides) -> Result<ServerConfig, ConfigError> {
        Self::from_text_with_endpoint_overrides(text, over, &ServerEndpointOverrides::default())
    }

    pub fn from_text_with_endpoint_overrides(
        text: &str,
        over: &ServerOverrides,
        endpoint_overrides: &ServerEndpointOverrides,
    ) -> Result<ServerConfig, ConfigError> {
        if text.len() > super::MAX_CONFIG_BYTES {
            // Same byte bound as file loading; the path is empty
            // because the text never came from a file.
            return Err(ConfigError::loading(
                PathBuf::new(),
                super::LoadKind::TooLarge,
            ));
        }
        let file: ServerFile = ktav::from_str(text).map_err(|e| ConfigError::from_ktav(&e))?;
        // The scan classifies the original event stream directly, so it
        // can tell an unquoted integer token from quoted text even where
        // deserialization's `visit_str` cannot; its classifications
        // replace the fields' conservative deserialization results.
        let scan = scan_raw_integers(text)?;
        let mut file = file;
        file.program_streams = scan.program_streams;
        file.program_threads = scan.program_threads;
        file.weight = scan.weight;
        file.soft_streams = scan.soft_streams;
        file.slow_bytes_per_second = scan.slow_bytes_per_second;
        let target_raw = merge(file.target, over.target.clone());
        let bind_raw = merge(file.bind, endpoint_overrides.bind.clone());
        let key_raw = merge(file.key_file.map(PathBuf::from), over.key_file.clone());
        let allow_raw = merge(
            file.allowlist_path.map(PathBuf::from),
            over.allowlist_path.clone(),
        );
        let fallback = parse_fallback(file.fallback.as_deref(), over.fallback)?;
        let publish_address = parse_publish_address(file.publish_address.as_deref())?;
        // The defaults of a file; conversion errors are deferred to the
        // constructor, which keeps the order of the reported errors.
        ServerConfig::from_parts(ServerParts {
            fallback,
            publish_address,
            address_key_file: file.address_key_file.map(PathBuf::from),
            memory_address_key: false,
            target: target_raw
                .ok_or_else(|| ConfigError::validation("target", ValidationKind::MissingRequired))
                .and_then(|text| parse_socket_addr("target", &text))
                .map(Some),
            bind: bind_raw
                .map(|text| parse_socket_addr("bind", &text))
                .transpose(),
            key_file: Some(key_raw.unwrap_or_else(|| PathBuf::from(DEFAULT_KEY_FILE))),
            allowlist_path: Some(
                allow_raw.unwrap_or_else(|| PathBuf::from(DEFAULT_ALLOWLIST_PATH)),
            ),
            network: file.network,
            program_streams: parse_count("program_streams", file.program_streams),
            program_threads: parse_count("program_threads", file.program_threads),
            weight: parse_count("weight", file.weight),
            soft_streams: parse_count("soft_streams", file.soft_streams),
            // The paced rate accepts the full positive `u64` range; the
            // gate contract stores it directly as `NonZeroU64`.
            slow_bytes_per_second: parse_rate("slow_bytes_per_second", file.slow_bytes_per_second),
        })
    }

    /// The one typed constructor: the file loader and the SDK builder both
    /// end here, so every rule on typed values lives once.
    pub(crate) fn from_parts(parts: ServerParts) -> Result<ServerConfig, ConfigError> {
        let publish_address = parts.publish_address;
        let address_key_file = parts.address_key_file;
        if let Some(path) = &address_key_file {
            require_nonempty_path("address_key_file", path)?;
        }
        match (publish_address, &address_key_file) {
            (PublishAddress::Encrypted, None) if !parts.memory_address_key => {
                return Err(ConfigError::validation(
                    "address_key_file",
                    ValidationKind::MissingRequired,
                ));
            }
            (PublishAddress::Encrypted, _) | (_, None) => {}
            (_, Some(_)) => {
                return Err(ConfigError::validation(
                    "address_key_file",
                    ValidationKind::NotApplicable,
                ));
            }
        }

        let target = parts.target?.map(validate_target).transpose()?;

        let bind = parts.bind?;
        // The composed startup binds its own native sockets (IPv4 wildcard
        // plus optional IPv6); an explicit `bind` there would be ignored.
        if parts.network.is_some() && bind.is_some() {
            return Err(ConfigError::validation(
                "bind",
                ValidationKind::NotApplicable,
            ));
        }
        let bind =
            bind.unwrap_or_else(|| SocketAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));

        if let Some(path) = &parts.key_file {
            require_nonempty_path("key_file", path)?;
        }
        if let Some(path) = &parts.allowlist_path {
            require_nonempty_path("allowlist_path", path)?;
        }

        let network = super::network::parse(parts.network)?;
        let program_streams = parts.program_streams?;
        let program_threads = parts.program_threads?;
        let weight = parts.weight?;
        let soft_streams = parts.soft_streams?;
        let slow_bytes_per_second = parts.slow_bytes_per_second?;
        // The slowdown is a pair: both fields together or neither; a lone
        // field reports the missing partner's field name.
        match (soft_streams, &slow_bytes_per_second) {
            (None, Some(_)) => {
                return Err(ConfigError::validation(
                    "soft_streams",
                    ValidationKind::MissingRequired,
                ));
            }
            (Some(_), None) => {
                return Err(ConfigError::validation(
                    "slow_bytes_per_second",
                    ValidationKind::MissingRequired,
                ));
            }
            (None, None) | (Some(_), Some(_)) => {}
        }

        Ok(ServerConfig {
            target,
            bind,
            key_file: parts.key_file,
            allowlist_path: parts.allowlist_path,
            fallback: parts.fallback,
            publish_address,
            address_key_file,
            network,
            program_streams,
            program_threads,
            weight,
            soft_streams,
            slow_bytes_per_second,
        })
    }
}
#[cfg(test)]
mod tests;
