//! Server configuration schema, merge, and validation.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::error::{ConfigError, ValidationKind};
use super::network::NetworkSettings;
use super::raw::{
    Fallback, PublishAddress, RawInteger, classify_integer_string, classify_integer_text, merge,
    parse_count, parse_fallback, parse_publish_address, parse_socket_addr, require_loopback,
    require_nonempty_path,
};

/// Default key file path used when the schema field is absent.
pub const DEFAULT_KEY_FILE: &str = "shaar.key";
/// Default allowlist path used when the schema field is absent.
pub const DEFAULT_ALLOWLIST_PATH: &str = "allowed.txt";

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

/// Validated server startup configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    target: SocketAddr,
    bind: SocketAddr,
    key_file: PathBuf,
    allowlist_path: PathBuf,
    fallback: Fallback,
    publish_address: PublishAddress,
    address_key_file: Option<PathBuf>,
    network: Option<NetworkSettings>,
    program_streams: Option<NonZeroU32>,
    program_threads: Option<NonZeroU32>,
    weight: NonZeroU32,
}

/// The three raw integer fields whose classifications the pre-scan
/// re-derives from the original event stream.
#[derive(Debug, Clone, Copy)]
struct RawIntegerScan {
    program_streams: RawInteger,
    program_threads: RawInteger,
    weight: RawInteger,
}

/// Which scan target a top-level key names, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanField {
    ProgramStreams,
    ProgramThreads,
    Weight,
}

/// Pre-scan the original event stream to classify the three raw integer
/// fields before regular deserialization results are used.
///
/// `RawInteger`'s deserialization conservatively rejects every string,
/// and the pinned ktav routes typed integer visitors only for values
/// within `i64`, so deserialization alone cannot classify larger
/// unquoted integer tokens. The scanner walks the public `ktav::thin`
/// event stream, which emits `ParseEvent::Integer` for unquoted integer
/// tokens at any magnitude and `ParseEvent::Str` for both quoted text
/// and bare decimal tokens beyond `i64` — the text-only event cannot
/// distinguish those two spellings. Integer tokens classify through
/// [`classify_integer_text`]; string events classify through
/// [`classify_integer_string`], whose heuristic accepts that a forced
/// string spelling a huge or negative number reports `OutOfRange`
/// rather than `InvalidInteger`. Only the three top-level fields are
/// classified; everything else is walked without retaining or
/// formatting any text.
fn scan_raw_integers(text: &str) -> Result<RawIntegerScan, ConfigError> {
    use ktav::thin::{ParseEvent, parse_events};

    let mut scan = RawIntegerScan {
        program_streams: RawInteger::Missing,
        program_threads: RawInteger::Missing,
        weight: RawInteger::Missing,
    };
    // Current compound nesting depth; the implicit document root
    // object makes top-level keys live at depth one.
    let mut depth: usize = 0;
    // The top-level key awaiting its value, if it names a scan target.
    let mut pending: Option<ScanField> = None;

    parse_events(text, |event| match event {
        ParseEvent::Key(key) if depth == 1 => {
            pending = match key {
                "program_streams" => Some(ScanField::ProgramStreams),
                "program_threads" => Some(ScanField::ProgramThreads),
                "weight" => Some(ScanField::Weight),
                _ => None,
            };
        }
        ParseEvent::Integer(token) => {
            if depth == 1 {
                if let Some(field) = pending.take() {
                    assign(&mut scan, field, classify_integer_text(token));
                }
            }
        }
        ParseEvent::Float(_) | ParseEvent::Bool(_) | ParseEvent::Null => {
            if depth == 1 {
                if let Some(field) = pending.take() {
                    assign(&mut scan, field, RawInteger::InvalidInteger);
                }
            }
        }
        ParseEvent::Str(text) => {
            if depth == 1 {
                if let Some(field) = pending.take() {
                    // `Str` covers quoted text, `::`-forced strings, and
                    // bare decimal tokens beyond `i64`; the heuristic
                    // classifier separates provably out-of-range numeric
                    // magnitudes from wrong shapes without retaining text.
                    assign(&mut scan, field, classify_integer_string(text));
                }
            }
        }
        ParseEvent::BeginObject | ParseEvent::BeginArray => {
            if depth == 1 {
                if let Some(field) = pending.take() {
                    assign(&mut scan, field, RawInteger::InvalidInteger);
                }
            }
            depth += 1;
        }
        ParseEvent::EndObject | ParseEvent::EndArray => {
            depth = depth.saturating_sub(1);
        }
        // `ParseEvent` is `#[non_exhaustive]`: consume any future unknown
        // event without guessing compound nesting. If a top-level pending
        // target still awaits its value, treat it as an invalid integer;
        // otherwise walk on without action.
        _ => {
            if depth == 1 {
                if let Some(field) = pending.take() {
                    assign(&mut scan, field, RawInteger::InvalidInteger);
                }
            }
        }
    })
    .map_err(|e| ConfigError::from_ktav(&e))?;
    Ok(scan)
}

/// Store a finished classification for one scan target.
fn assign(scan: &mut RawIntegerScan, field: ScanField, value: RawInteger) {
    match field {
        ScanField::ProgramStreams => scan.program_streams = value,
        ScanField::ProgramThreads => scan.program_threads = value,
        ScanField::Weight => scan.weight = value,
    }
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
    /// Loopback address the forwarded traffic is directed at.
    pub fn target(&self) -> SocketAddr {
        self.target
    }

    /// Server bind address; port zero requests an OS-selected port.
    pub fn bind(&self) -> SocketAddr {
        self.bind
    }

    /// Identity key file path (borrowed view).
    pub fn key_file(&self) -> &Path {
        &self.key_file
    }

    /// Allowlist file path (borrowed view).
    pub fn allowlist_path(&self) -> &Path {
        &self.allowlist_path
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
        self.weight
    }

    /// Replaces the forward target with one that passed the shared target
    /// validation. Crate-private: only the facade's service replacement
    /// calls it, before any networking starts.
    pub(crate) fn set_target(&mut self, target: SocketAddr) -> Result<(), ConfigError> {
        self.target = validate_target(target)?;
        Ok(())
    }

    /// Swaps in network settings derived from the validated ones (resolved
    /// bootstrap host names); never called with unvalidated settings.
    pub(crate) fn set_network(&mut self, network: NetworkSettings) {
        self.network = Some(network);
    }

    /// Marks `publish_address: encrypted` as served by an in-memory key instead
    /// of a file; the config keeps `address_key_file: None`, so no filesystem
    /// path is invented. Crate-private: only the facade builder calls it, on a
    /// config that validated as `plain` with no address key file (identical
    /// validation state) while holding the key.
    pub(crate) fn set_in_memory_address_publish(&mut self) {
        debug_assert!(self.address_key_file.is_none());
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
        let composed = file.network.is_some();
        let target_raw = merge(file.target, over.target.clone());
        let bind_raw = merge(file.bind, endpoint_overrides.bind.clone());
        let key_raw = merge(file.key_file.map(PathBuf::from), over.key_file.clone());
        let allow_raw = merge(
            file.allowlist_path.map(PathBuf::from),
            over.allowlist_path.clone(),
        );
        let fallback = parse_fallback(file.fallback.as_deref(), over.fallback)?;
        let publish_address = parse_publish_address(file.publish_address.as_deref())?;
        let address_key_file = file.address_key_file.map(PathBuf::from);
        if let Some(path) = &address_key_file {
            require_nonempty_path("address_key_file", path)?;
        }
        match (publish_address, &address_key_file) {
            (PublishAddress::Encrypted, None) => {
                return Err(ConfigError::validation(
                    "address_key_file",
                    ValidationKind::MissingRequired,
                ));
            }
            (PublishAddress::Encrypted, Some(_)) | (_, None) => {}
            (_, Some(_)) => {
                return Err(ConfigError::validation(
                    "address_key_file",
                    ValidationKind::NotApplicable,
                ));
            }
        }

        let target_text = target_raw
            .ok_or_else(|| ConfigError::validation("target", ValidationKind::MissingRequired))?;
        let target = validate_target(parse_socket_addr("target", &target_text)?)?;

        let bind_text = bind_raw.as_deref().unwrap_or("0.0.0.0:0");
        let bind = parse_socket_addr("bind", bind_text)?;
        // The composed startup binds its own native sockets (IPv4 wildcard
        // plus optional IPv6); an explicit `bind` there would be ignored.
        if composed && bind_raw.is_some() {
            return Err(ConfigError::validation(
                "bind",
                ValidationKind::NotApplicable,
            ));
        }

        let key_file = key_raw.unwrap_or_else(|| PathBuf::from(DEFAULT_KEY_FILE));
        require_nonempty_path("key_file", &key_file)?;
        let allowlist_path = allow_raw.unwrap_or_else(|| PathBuf::from(DEFAULT_ALLOWLIST_PATH));
        require_nonempty_path("allowlist_path", &allowlist_path)?;

        let network = super::network::parse(file.network)?;
        let program_streams = parse_count("program_streams", file.program_streams)?;
        let program_threads = parse_count("program_threads", file.program_threads)?;
        let weight = parse_count("weight", file.weight)?.unwrap_or(NonZeroU32::MIN);

        Ok(ServerConfig {
            target,
            bind,
            key_file,
            allowlist_path,
            fallback,
            publish_address,
            address_key_file,
            network,
            program_streams,
            program_threads,
            weight,
        })
    }
}
#[cfg(test)]
mod tests;
