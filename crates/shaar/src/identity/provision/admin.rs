//! Editing of configuration files for the command line: set, unset or switch the
//! network shape of one top-level key while every comment of the file survives.
//!
//! The file is edited losslessly in place with `ktav::edit`; untouched source bytes survive.
//! The edited text must pass the schema of its role before it is returned.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::Role;
use super::network::{NetworkChoice, public_network_mirrors_text, public_network_text};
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

/// Why a configuration edit was refused; never carries a value of the file.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConfigEditError {
    /// The key is not an editable setting of this role.
    UnknownKey,
    /// The value contains a control character and cannot be one line.
    ControlCharacter,
    /// The file is not valid ktav text.
    Syntax,
    /// The entry would have to lose comment lines inside it to be replaced.
    NoLosslessEdit,
    /// The value has no lossless source form in the file (for example a line
    /// equal to `))`); names the setting, never the value.
    UnsupportedValue { setting: String },
    /// The entry admits no lossless edit for a reason the file does not name.
    UnsupportedEdit,
    /// The edited file would be invalid; nothing was changed.
    Invalid(ConfigError),
    /// The file is not valid ktav text and the parse error names a known
    /// duplicated schema field (a static name, never document text).
    SyntaxField(&'static str),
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
            Self::UnsupportedValue { setting } => write!(
                f,
                "the value of {setting} has no form that can be written without loss"
            ),
            Self::UnsupportedEdit => f.write_str("the entry cannot be edited in place"),
            Self::SyntaxField(field) => write!(
                f,
                "the file is not valid ktav text (duplicate field `{field}`)"
            ),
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
        }) if !strict && role == Role::Server => pair_twin(text, *kind),
        _ => None,
    };
    match completed {
        // The twin is the original text with one in-place in-scope edit that
        // never grows it (a shorter value or an entry removal), so the size
        // bound the loader checks on real text cannot be tripped by the
        // synthetic validation text, and the original over-limit input still
        // fails exactly as before (its own check ran first).
        Some(twin) if twin.len() <= text.len() => check_config_text(role, &twin, false),
        _ => result,
    }
}

/// A same-or-smaller twin of `text` that suppresses exactly the known
/// `publish_address: encrypted` plus `address_key_file` pair error while
/// leaving every other setting validated. `None` keeps the original error.
fn pair_twin(text: &str, kind: ValidationKind) -> Option<String> {
    match kind {
        // The pair is half-set (`publish_address: encrypted` present, the
        // address-key path missing): temporarily set the already-present
        // `publish_address` to the shorter `plain` in place, never appending.
        ValidationKind::MissingRequired => {
            let out = put(
                text,
                "publish_address",
                &ktav::Value::String("plain".into()),
            )
            .ok()?;
            Some(out)
        }
        // The pair is half-set the other way (`address_key_file` present):
        // temporarily remove that entry, which strictly shrinks the text.
        ValidationKind::NotApplicable => drop_parsed(text, "address_key_file").ok(),
        _ => None,
    }
}

/// The typed edit refusal for a ktav parse failure: a known duplicated schema
/// field is preserved as a static name (never the document key or its value);
/// every other parse failure stays the plain [`ConfigEditError::Syntax`].
fn parse_error(error: &ktav::Error) -> ConfigEditError {
    match ConfigError::from_ktav(error) {
        ConfigError::Parsing {
            field: Some(field), ..
        } => ConfigEditError::SyntaxField(field),
        _ => ConfigEditError::Syntax,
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
    let before = ktav::parse(text).map_err(|e| parse_error(&e))?;
    let out = match choice {
        NetworkChoice::Public => public_network(text, &before, public_network_text())?,
        NetworkChoice::PublicWithMirrors => {
            public_network(text, &before, public_network_mirrors_text())?
        }
        NetworkChoice::Private => private_network(text, &before)?,
    };
    check_config_text(role, &out, false).map_err(ConfigEditError::Invalid)?;
    Ok(out)
}

/// Replaces the `network` object in place, or appends it with the generated header.
fn public_network(
    text: &str,
    before: &ktav::Value,
    template: &str,
) -> Result<String, ConfigEditError> {
    let parsed = ktav::parse(template).map_err(|e| parse_error(&e))?;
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
fn private_network(text: &str, _before: &ktav::Value) -> Result<String, ConfigEditError> {
    // The header is a pure comment: the stripped candidate is accepted only when
    // its parsed document equals the parsed removal result (the `network` entry
    // is already gone there), and the removed source span sits exactly after the
    // header at column zero, so a header-looking sequence inside a verbatim value
    // is never touched. On any uncertainty the removal result is kept verbatim.
    let removed = drop_parsed(text, "network")?;
    if let Some(candidate) = strip_generated_header(text, &removed)
        && let (Ok(removed_parsed), Ok(candidate_parsed)) =
            (ktav::parse(&removed), ktav::parse(&candidate))
        && removed_parsed == candidate_parsed
    {
        return Ok(candidate);
    }
    Ok(removed)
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

/// `original` without the exact LF generated header when the span of `original`
/// that `removed` cut out begins at column zero directly after that header;
/// `None` on any uncertainty, so the header is then left untouched. The
/// returned candidate carries no semantic-equality claim on its own; callers
/// must verify it against the parsed removal result.
fn strip_generated_header(original: &str, removed: &str) -> Option<String> {
    let header = generated_header();
    if header.is_empty() || !header.ends_with('\n') || header.contains('\r') {
        return None;
    }
    let common = original.len().min(removed.len());
    // Common prefix of the two texts, clamped back to a UTF-8 boundary of both.
    let mut start = original
        .as_bytes()
        .iter()
        .zip(removed.as_bytes())
        .take_while(|(a, b)| a == b)
        .count();
    if start > common {
        start = common;
    }
    while start > 0 && (!original.is_char_boundary(start) || !removed.is_char_boundary(start)) {
        start -= 1;
    }
    // Common suffix, clamped so it never overlaps the prefix and stays on
    // UTF-8 boundaries of both texts.
    let mut suffix = original.as_bytes()[start..]
        .iter()
        .rev()
        .zip(removed.as_bytes()[start..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    while suffix > 0
        && (start + suffix > common
            || !original.is_char_boundary(original.len() - suffix)
            || !removed.is_char_boundary(removed.len() - suffix))
    {
        suffix -= 1;
    }
    let end = original.len() - suffix;
    if start >= end || removed != format!("{}{}", &original[..start], &original[end..]) {
        return None;
    }
    // The exact header must end exactly at the span start, and the header
    // itself must start at column zero (byte 0, or right after an LF), so a
    // comment prefixing the first header line blocks the strip.
    if !original.get(..start)?.ends_with(header) {
        return None;
    }
    let header_start = start - header.len();
    if header_start > 0 && original.as_bytes()[header_start - 1] != b'\n' {
        return None;
    }
    Some(format!(
        "{}{}",
        &original[..start - header.len()],
        &original[end..]
    ))
}

fn put(text: &str, key: &str, value: &ktav::Value) -> Result<String, ConfigEditError> {
    ktav::parse(text).map_err(|e| parse_error(&e))?;
    put_parsed(text, key, value)
}

/// Replaces the value of `key` in place, or appends the key when it is absent.
fn put_parsed(text: &str, key: &str, value: &ktav::Value) -> Result<String, ConfigEditError> {
    match ktav::edit::edit_value_segments(text, &[key], value) {
        Err(ktav::edit::EditError::NotFound) => {
            ktav::edit::insert_value_segments(text, &[key], value).map_err(|e| refused(key, e))
        }
        other => other.map_err(|e| refused(key, e)),
    }
}

/// Removes `key`; an absent key leaves the text byte-identical.
fn drop_parsed(text: &str, key: &str) -> Result<String, ConfigEditError> {
    match ktav::edit::remove_value_segments(text, &[key]) {
        Err(ktav::edit::EditError::NotFound) => Ok(text.to_owned()),
        other => other.map_err(|e| refused(key, e)),
    }
}

/// Maps a `ktav::edit` refusal: only a refusal whose upstream reason reports comment
/// lines keeps the comment display, a value without a lossless source form names the
/// setting (never the value or the free-form reason), and every other refusal is a
/// generic typed one.
fn refused(setting: &str, error: ktav::edit::EditError) -> ConfigEditError {
    match error {
        ktav::edit::EditError::Unsupported { ref reason } if reason.contains("comment lines") => {
            ConfigEditError::NoLosslessEdit
        }
        ktav::edit::EditError::Unsupported { ref reason }
            if reason.contains("line equal to '))'") =>
        {
            ConfigEditError::UnsupportedValue {
                setting: setting.to_owned(),
            }
        }
        _ => ConfigEditError::UnsupportedEdit,
    }
}

fn edit(
    role: Role,
    text: &str,
    key: &str,
    replacement: Option<&str>,
) -> Result<String, ConfigEditError> {
    ktav::parse(text).map_err(|e| parse_error(&e))?;
    let out = match replacement {
        Some(value) => put_parsed(text, key, &ktav::Value::String(value.into()))?,
        None => drop_parsed(text, key)?,
    };
    check_config_text(role, &out, false).map_err(ConfigEditError::Invalid)?;
    Ok(out)
}

/// Writes `text` to `path` through a temporary file of its own in the same directory and a
/// rename, so a reader never sees a half-written file; the previous content is kept as
/// `<path>.bak` when `backup` is set. Two read-edit-write commands on one file are not
/// serialized: the later rename wins. On Unix an existing file keeps its permission bits, and
/// neither the temporary file nor the backup is more open than it. Windows access lists are
/// not copied.
pub async fn write_replacing(path: &Path, text: String, backup: bool) -> io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let sibling = |suffix: &str| -> PathBuf {
            let mut name = path.file_name().unwrap_or_default().to_os_string();
            name.push(suffix);
            path.with_file_name(name)
        };
        if backup && path.exists() {
            let previous = sibling(".bak");
            // A copy into an existing backup would fill it while it still has its old mode.
            #[cfg(unix)]
            let _ = std::fs::remove_file(&previous);
            std::fs::copy(&path, previous)?;
        }
        // One name per writer, so that writers never touch each other's temporary file.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let temporary = sibling(&format!(
            ".{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        install(&temporary, &path, text.as_bytes())?;
        crate::identity::store::sync_parent(&path);
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(io::Error::other)?
}

/// Creates `temporary`, fills and flushes it, and renames it over `path`; on a failure the
/// temporary file is removed and `path` is left as it was.
fn install(temporary: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    let kept = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        match std::fs::metadata(path) {
            Ok(metadata) => {
                let mode = metadata.permissions().mode() & 0o777;
                options.mode(mode & 0o600);
                Some(std::fs::Permissions::from_mode(mode))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        }
    };
    let mut file = options.open(temporary)?;
    let written = file.write_all(bytes).and_then(|()| {
        #[cfg(unix)]
        if let Some(permissions) = kept {
            file.set_permissions(permissions)?;
        }
        file.sync_all()
    });
    drop(file);
    let installed = written.and_then(|()| std::fs::rename(temporary, path));
    if installed.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    installed
}

/// One `config` subcommand of the binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigAction {
    /// Print the file.
    Show,
    /// Validate the file and the files it names (identity key, allowlist, address key).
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
        .map_err(|error| format!("could not write the configuration: {:?}", error.kind()))?;
    Ok(vec![
        format!("updated: {shown}"),
        format!("previous content kept as {shown}.bak"),
    ])
}

async fn check_command(role: Role, path: &Path, text: &str) -> Result<Vec<String>, String> {
    check_config_text(role, text, true).map_err(|error| format!("configuration: {error}"))?;
    let (key_file, allowlist_path, address_key, own_relay) = match role {
        Role::Server => {
            let over = ServerOverrides {
                target: Some(PLACEHOLDER_TARGET.to_owned()),
                ..ServerOverrides::default()
            };
            let config = ServerConfig::from_text(text, &over).map_err(|e| e.to_string())?;
            let key = config.identity_key_file().ok_or("missing key_file")?;
            let list = config.allowlist_file().ok_or("missing allowlist_path")?;
            let own_relay = config
                .network()
                .and_then(|network| network.own_relay())
                .cloned();
            (
                key.to_path_buf(),
                Some(list.to_path_buf()),
                config.address_key_file().map(Path::to_path_buf),
                own_relay,
            )
        }
        Role::Client => {
            let over = ClientOverrides {
                server: Some(PLACEHOLDER_SERVER.to_owned()),
                ..ClientOverrides::default()
            };
            let config = ClientConfig::from_text(text, &over).map_err(|e| e.to_string())?;
            (
                config.key_file().to_path_buf(),
                None,
                config.address_key_file().map(Path::to_path_buf),
                None,
            )
        }
    };
    let allowlist = if let Some(path) = allowlist_path {
        Some(
            crate::startup::facade::AllowList::read(path)
                .await
                .map_err(|error| error.to_string())?,
        )
    } else {
        None
    };
    if let Some(settings) = own_relay {
        let server = if crate::identity::Identity::is_encrypted(&key_file)
            .await
            .map_err(|_| "could not load configured identity key".to_owned())?
        {
            None
        } else {
            let identity = crate::identity::Identity::load(&key_file)
                .await
                .map_err(|_| "could not load configured identity key".to_owned())?;
            Some(crate::startup::facade::PeerKey::of(&identity))
        };
        let keys = allowlist.as_ref().map_or(&[][..], |list| list.keys());
        crate::RelayService::load(&settings, server, keys)
            .await
            .map_err(|error| error.to_string())?;
    }
    if let Some(path) = address_key {
        // The key is loaded for its checks and dropped; nothing of it is printed.
        crate::identity::AddressKey::load(path)
            .await
            .map_err(|_| "could not load configured address key".to_owned())?;
    }
    const UNLOADABLE: &str = "could not load configured identity key";
    let mut lines = vec![format!("ok: {}", path.display())];
    // No password is asked here: an encrypted key is checked for its form and access only.
    if crate::identity::Identity::is_encrypted(&key_file)
        .await
        .map_err(|_| UNLOADABLE.to_owned())?
    {
        lines.push("key file is encrypted: not opened".to_owned());
        return Ok(lines);
    }
    let identity = crate::identity::Identity::load(key_file)
        .await
        .map_err(|_| UNLOADABLE.to_owned())?;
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

#[cfg(test)]
mod write_failure_tests {
    use super::{ConfigAction, Role, config_command};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn config_command_reports_the_safe_kind_when_replacement_fails() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "shaar-config-write-failure-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.ktav");
        let backup = dir.join("server.ktav.bak");
        let original = format!(
            "target: {}:8080\nkey_file:: key\nallowlist_path:: allowed\n",
            std::net::Ipv4Addr::LOCALHOST
        );
        std::fs::write(&path, &original).unwrap();
        std::fs::create_dir(&backup).unwrap();
        let kind = super::write_replacing(&path, original.to_owned(), true)
            .await
            .unwrap_err()
            .kind();
        let error = config_command(
            Role::Server,
            &path,
            ConfigAction::Set {
                key: "target".to_owned(),
                value: format!("{}:9000", std::net::Ipv4Addr::LOCALHOST),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            format!("could not write the configuration: {kind:?}")
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
