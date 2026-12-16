//! Editing of configuration files for the command line: set, unset or switch the
//! network shape of one top-level key while every comment of the file survives.
//!
//! The file is edited losslessly in place with `ktav::edit`; untouched source bytes survive.
//! The edited text must pass the schema of its role before it is returned.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use super::Role;
use super::network::{NetworkChoice, public_network_text};
use crate::config::{
    ClientConfig, ClientOverrides, ConfigError, ServerConfig, ServerOverrides, ValidationKind,
};

/// Keys `set`/`unset` may touch, per role. Compound settings go through
/// [`set_config_network`].
const SERVER_KEYS: [&str; 7] = [
    "target",
    "bind",
    "key_file",
    "allowlist_path",
    "fallback",
    "publish_address",
    "address_key_file",
];
const CLIENT_KEYS: [&str; 6] = [
    "server",
    "server_address",
    "listen",
    "key_file",
    "fallback",
    "address_key_file",
];

/// RFC 8032 test-vector public key: lets a client file without `server` be edited.
const PLACEHOLDER_SERVER: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
/// Loopback target that lets a server file without `target` be edited.
const PLACEHOLDER_TARGET: &str = "127.0.0.1:1";
/// Path that completes a half-set `address_key_file` pair while the rest is validated.
const PLACEHOLDER_KEY_FILE: &str = "address.key";

/// Why a configuration edit was refused; never carries a value of the file.
#[derive(Debug)]
pub enum ConfigEditError {
    /// The key is not an editable setting of this role.
    UnknownKey,
    /// The value contains a control character and cannot be one line.
    ControlCharacter,
    /// The file is not valid ktav text.
    Syntax,
    /// The entry cannot be replaced or removed without losing source comments.
    NoLosslessEdit,
    /// The edited file would be invalid; nothing was changed.
    Invalid(ConfigError),
}

impl fmt::Display for ConfigEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey => f.write_str("not an editable setting of this role"),
            Self::ControlCharacter => f.write_str("a value contains a control character"),
            Self::Syntax => f.write_str("the file is not valid ktav text"),
            Self::NoLosslessEdit => {
                f.write_str("the entry cannot be edited in place (it holds comment lines)")
            }
            Self::Invalid(error) => write!(f, "the result would be invalid: {error}"),
        }
    }
}

impl std::error::Error for ConfigEditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            _ => None,
        }
    }
}

/// Validates a configuration text against the schema of `role`. A strict check wants every
/// required value; the lenient one lets a file without `target` (Server) or `server`
/// (Client) pass, and a Server file that holds one half of the `publish_address: encrypted`
/// plus `address_key_file` pair, so such a file can still be edited step by step.
pub fn check_config_text(role: Role, text: &str, strict: bool) -> Result<(), ConfigError> {
    let result = match (check(role, text, false), strict) {
        (
            Err(ConfigError::Validation {
                kind: ValidationKind::MissingRequired,
                ..
            }),
            false,
        ) => check(role, text, true),
        (result, _) => result,
    };
    let completed = match &result {
        Err(ConfigError::Validation {
            field: "address_key_file",
            kind,
        }) if !strict && role == Role::Server => pair_completed(text, *kind),
        _ => None,
    };
    match completed {
        Some(repaired) => check_config_text(role, &repaired, false),
        None => result,
    }
}

/// The text with the missing half of the `publish_address: encrypted` plus `address_key_file`
/// pair filled in, so the lenient check still validates every other setting of the file.
fn pair_completed(text: &str, kind: ValidationKind) -> Option<String> {
    match kind {
        ValidationKind::MissingRequired => {
            let out = put(
                text,
                "address_key_file",
                &ktav::Value::String(PLACEHOLDER_KEY_FILE.into()),
            )
            .ok()?;
            Some(out)
        }
        ValidationKind::NotApplicable => {
            let out = put(
                text,
                "publish_address",
                &ktav::Value::String("encrypted".into()),
            )
            .ok()?;
            Some(out)
        }
        _ => None,
    }
}

fn check(role: Role, text: &str, placeholder: bool) -> Result<(), ConfigError> {
    match role {
        Role::Server => {
            let over = ServerOverrides {
                target: placeholder.then(|| PLACEHOLDER_TARGET.to_owned()),
                ..ServerOverrides::default()
            };
            ServerConfig::from_text(text, &over).map(|_| ())
        }
        Role::Client => {
            let over = ClientOverrides {
                server: placeholder.then(|| PLACEHOLDER_SERVER.to_owned()),
                ..ClientOverrides::default()
            };
            ClientConfig::from_text(text, &over).map(|_| ())
        }
    }
}

fn editable(role: Role, key: &str) -> bool {
    match role {
        Role::Server => SERVER_KEYS.contains(&key),
        Role::Client => CLIENT_KEYS.contains(&key),
    }
}

/// The settings `set` and `unset` accept for `role`.
pub fn editable_keys(role: Role) -> &'static [&'static str] {
    match role {
        Role::Server => &SERVER_KEYS,
        Role::Client => &CLIENT_KEYS,
    }
}

/// Sets one top-level key to a literal string value, keeping the rest of the file.
pub fn set_config_value(
    role: Role,
    text: &str,
    key: &str,
    value: &str,
) -> Result<String, ConfigEditError> {
    if !editable(role, key) {
        return Err(ConfigEditError::UnknownKey);
    }
    if value.chars().any(char::is_control) {
        return Err(ConfigEditError::ControlCharacter);
    }
    edit(role, text, key, Some(value))
}

/// Removes one top-level key; a missing key is not an error.
pub fn unset_config_key(role: Role, text: &str, key: &str) -> Result<String, ConfigEditError> {
    if !editable(role, key) {
        return Err(ConfigEditError::UnknownKey);
    }
    edit(role, text, key, None)
}

/// Replaces the `network` object by the public defaults, or removes it.
pub fn set_config_network(
    role: Role,
    text: &str,
    choice: NetworkChoice,
) -> Result<String, ConfigEditError> {
    let before = ktav::parse(text).map_err(|_| ConfigEditError::Syntax)?;
    let out = match choice {
        NetworkChoice::Public => public_network(text, &before)?,
        NetworkChoice::Private => private_network(text, &before)?,
    };
    check_config_text(role, &out, false).map_err(ConfigEditError::Invalid)?;
    Ok(out)
}

/// Replaces the `network` object in place, or appends it with the generated header.
fn public_network(text: &str, before: &ktav::Value) -> Result<String, ConfigEditError> {
    let parsed = ktav::parse(public_network_text()).map_err(|_| ConfigEditError::Syntax)?;
    let network = parsed
        .as_object()
        .and_then(|map| map.get("network"))
        .ok_or(ConfigEditError::Syntax)?;
    if before
        .as_object()
        .is_some_and(|map| map.contains_key("network"))
    {
        return put_parsed(text, "network", network);
    }
    let inserted = put_parsed(text, "network", network)?;
    Ok(with_generated_header(text, inserted))
}

/// Removes the `network` object together with the exact generated header above it.
fn private_network(text: &str, before: &ktav::Value) -> Result<String, ConfigEditError> {
    // The header is a pure comment: it goes only when dropping it leaves the parsed
    // document unchanged, so text inside a verbatim value is never touched.
    match without_generated_header(text) {
        Some(trimmed) if ktav::parse(&trimmed).is_ok_and(|after| &after == before) => {
            drop_parsed(&trimmed, "network")
        }
        _ => drop_parsed(text, "network"),
    }
}

/// The comment lines `init` writes above the generated `network` object.
fn generated_header() -> &'static str {
    let template = public_network_text();
    &template[..template.find("network:").unwrap_or(0)]
}

/// Puts the generated header right above the entry that was just appended to `original`.
fn with_generated_header(original: &str, inserted: String) -> String {
    let Some(tail) = inserted.strip_prefix(original) else {
        return inserted;
    };
    let body = tail.trim_start_matches(['\r', '\n']);
    if !body.starts_with("network:") {
        return inserted;
    }
    let at = original.len() + (tail.len() - body.len());
    let header = if tail.contains("\r\n") {
        generated_header().replace('\n', "\r\n")
    } else {
        generated_header().to_owned()
    };
    format!("{}{}{}", &inserted[..at], header, &inserted[at..])
}

/// `text` without the byte-exact generated header that stands on its own lines directly
/// above a column-zero `network:` line; `None` when there is no such header (an edited
/// header, a header with text before it or a CRLF file is left alone).
fn without_generated_header(text: &str) -> Option<String> {
    let header = generated_header();
    let marker = format!("{header}network:");
    let start = text
        .match_indices(&marker)
        .map(|(index, _)| index)
        .find(|&index| index == 0 || text.as_bytes()[index - 1] == b'\n')?;
    Some(format!(
        "{}{}",
        &text[..start],
        &text[start + header.len()..]
    ))
}

fn put(text: &str, key: &str, value: &ktav::Value) -> Result<String, ConfigEditError> {
    ktav::parse(text).map_err(|_| ConfigEditError::Syntax)?;
    put_parsed(text, key, value)
}

/// Replaces the value of `key` in place, or appends the key when it is absent.
fn put_parsed(text: &str, key: &str, value: &ktav::Value) -> Result<String, ConfigEditError> {
    match ktav::edit::edit_value_segments(text, &[key], value) {
        Err(ktav::edit::EditError::NotFound) => {
            ktav::edit::insert_value_segments(text, &[key], value).map_err(refused)
        }
        other => other.map_err(refused),
    }
}

/// Removes `key`; an absent key leaves the text byte-identical.
fn drop_parsed(text: &str, key: &str) -> Result<String, ConfigEditError> {
    match ktav::edit::remove_value_segments(text, &[key]) {
        Err(ktav::edit::EditError::NotFound) => Ok(text.to_owned()),
        other => other.map_err(refused),
    }
}

/// Every refusal of `ktav::edit` after the absent-key fallback means no lossless patch.
fn refused(_: ktav::edit::EditError) -> ConfigEditError {
    ConfigEditError::NoLosslessEdit
}

fn edit(
    role: Role,
    text: &str,
    key: &str,
    replacement: Option<&str>,
) -> Result<String, ConfigEditError> {
    ktav::parse(text).map_err(|_| ConfigEditError::Syntax)?;
    let out = match replacement {
        Some(value) => put_parsed(text, key, &ktav::Value::String(value.into()))?,
        None => drop_parsed(text, key)?,
    };
    check_config_text(role, &out, false).map_err(ConfigEditError::Invalid)?;
    Ok(out)
}

/// Writes `text` to `path` through a temporary file in the same directory and a rename, so
/// a reader never sees a half-written file; the previous content is kept as `<path>.bak`
/// when `backup` is set.
pub async fn write_replacing(path: &Path, text: String, backup: bool) -> io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let sibling = |suffix: &str| -> PathBuf {
            let mut name = path.file_name().unwrap_or_default().to_os_string();
            name.push(suffix);
            path.with_file_name(name)
        };
        if backup && path.exists() {
            std::fs::copy(&path, sibling(".bak"))?;
        }
        let temporary = sibling(".tmp");
        let _ = std::fs::remove_file(&temporary);
        std::fs::write(&temporary, text)?;
        std::fs::rename(&temporary, &path)
    })
    .await
    .map_err(io::Error::other)?
}

/// One `config` subcommand of the binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigAction {
    /// Print the file.
    Show,
    /// Validate the file and the files it names (identity key, allowlist).
    Check,
    /// Set a top-level key to a literal string.
    Set { key: String, value: String },
    /// Remove a top-level key.
    Unset { key: String },
    /// Switch the network shape.
    Network(NetworkChoice),
}

/// Runs one `config` subcommand on the configuration file at `path` and returns the lines
/// to print; the error text is ready to print and names fields, never values.
/// cancel-safe: NO — a write that already started completes after cancellation.
pub async fn config_command(
    role: Role,
    path: &Path,
    action: ConfigAction,
) -> Result<Vec<String>, String> {
    let text = read_text(path).await?;
    let shown = path.display();
    let (key, edited) = match action {
        ConfigAction::Show => return Ok(text.lines().map(str::to_owned).collect()),
        ConfigAction::Check => return check_command(role, path, &text).await,
        ConfigAction::Set { key, value } => {
            (key.clone(), set_config_value(role, &text, &key, &value))
        }
        ConfigAction::Unset { key } => (key.clone(), unset_config_key(role, &text, &key)),
        ConfigAction::Network(choice) => (
            "network".to_owned(),
            set_config_network(role, &text, choice),
        ),
    };
    let edited = edited.map_err(|error| format!("{key}: {error}"))?;
    if edited == text {
        return Ok(vec![format!("unchanged: {shown}")]);
    }
    write_replacing(path, edited, true)
        .await
        .map_err(|_| "could not write the configuration".to_owned())?;
    Ok(vec![
        format!("updated: {shown}"),
        format!("previous content kept as {shown}.bak"),
    ])
}

async fn check_command(role: Role, path: &Path, text: &str) -> Result<Vec<String>, String> {
    check_config_text(role, text, true).map_err(|error| format!("configuration: {error}"))?;
    let key_file = match role {
        Role::Server => {
            let over = ServerOverrides {
                target: Some(PLACEHOLDER_TARGET.to_owned()),
                ..ServerOverrides::default()
            };
            let config = ServerConfig::from_text(text, &over).map_err(|e| e.to_string())?;
            config.key_file().to_path_buf()
        }
        Role::Client => {
            let over = ClientOverrides {
                server: Some(PLACEHOLDER_SERVER.to_owned()),
                ..ClientOverrides::default()
            };
            let config = ClientConfig::from_text(text, &over).map_err(|e| e.to_string())?;
            config.key_file().to_path_buf()
        }
    };
    let identity = crate::identity::Identity::load(key_file)
        .await
        .map_err(|_| "could not load configured identity key".to_owned())?;
    let mut lines = vec![format!("ok: {}", path.display())];
    if role == Role::Server {
        lines.push(format!(
            "public_key={}",
            crate::startup::facade::PeerKey::of(&identity)
        ));
    }
    Ok(lines)
}

/// Reads a configuration file with the same size bound as loading it.
async fn read_text(path: &Path) -> Result<String, String> {
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| "could not read the configuration".to_owned())?;
    let mut text = String::new();
    file.take((crate::config::MAX_CONFIG_BYTES + 1) as u64)
        .read_to_string(&mut text)
        .await
        .map_err(|_| "could not read the configuration".to_owned())?;
    if text.len() > crate::config::MAX_CONFIG_BYTES {
        return Err("configuration exceeds size limit".to_owned());
    }
    Ok(text)
}
