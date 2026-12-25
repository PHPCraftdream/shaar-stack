//! First-run provisioning: per-role data directory, private identity key,
//! and never-rewritten configuration files for the server and client
//! binaries.
//!
//! # File contract
//!
//! Provisioning never overwrites existing files: an existing directory,
//! key file, config file, or allowlist is left byte-for-byte untouched and
//! reported as [`FileState::Kept`]. Config files are plain ktav 0.9 text so
//! the user can edit them freely; the binaries re-read them at startup.
//!
//! # Environment resolution
//!
//! [`resolve_data_dir`] never reads the process environment itself; the
//! caller injects an env accessor, keeping the resolution unit-testable
//! without process-global state.
//!
//! # Secret handling
//!
//! Key material lives only in [`Identity`]; error messages and reports
//! never contain seed or key bytes.

mod admin;
#[cfg(test)]
mod admin_tests;
mod key;
mod network;
mod password;
#[cfg(test)]
mod tests;

pub use admin::{
    ConfigAction, ConfigEditError, check_config_text, config_command, editable_keys,
    set_config_network, set_config_value, unset_config_key, write_replacing,
};
pub use key::{
    ImportForm, change_key_password, decrypt_key, encrypt_key, export_address_key, export_key,
    import_address_key, import_key, import_key_encrypted, import_key_export, read_key_export,
    read_key_text, refuse_key_text_path,
};
pub use network::{NetworkChoice, public_network_text};
pub use password::{
    NEW_PASSWORD_ENV, PASSWORD_ENV, PasswordSources, install_password_sources,
    installed_password_sources, key_load_message, load_unlocked, load_unlocked_default,
    obtain_new_password, obtain_password,
};

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};

use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

use crate::config::{ClientConfig, ConfigError, ValidationKind};
use crate::identity::Identity;
use crate::identity::IdentityError;

/// Which binary role a data directory is provisioned for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

/// The concrete file layout produced by [`provision`] for one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionPaths {
    /// `<base>/server` or `<base>/client`.
    pub dir: PathBuf,
    /// `server.ktav` or `client.ktav` inside [`ProvisionPaths::dir`].
    pub config: PathBuf,
    /// `shaar.key` inside [`ProvisionPaths::dir`].
    pub key: PathBuf,
    /// `allowed.txt` inside [`ProvisionPaths::dir`]; `Some` for
    /// [`Role::Server`], `None` for [`Role::Client`].
    pub allowlist: Option<PathBuf>,
}

/// Whether a provisioned file was newly created or already existed (kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    Created,
    Kept,
}

/// What [`provision`] did: which files were created vs. kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionReport {
    pub paths: ProvisionPaths,
    pub dir: FileState,
    pub config: FileState,
    pub key: FileState,
    pub allowlist: Option<FileState>,
}

/// The identity plus the report from a successful provisioning run.
#[derive(Debug)]
pub struct Provisioned {
    pub identity: Identity,
    pub report: ProvisionReport,
}

/// Errors from first-run provisioning. No variant ever carries key material.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProvisionError {
    /// A filesystem operation failed; `context` names the operation.
    Io {
        context: &'static str,
        source: std::io::Error,
    },
    /// The data dir or an embedded path is not representable as UTF-8 text.
    PathNotUtf8,
    /// A path contains ASCII control characters, which would break the
    /// single-line ktav config values.
    PathControlChars,
    /// No per-user data directory could be resolved; names the missing env var.
    MissingEnv(&'static str),
    /// The identity key file operation failed.
    Key(IdentityError),
    /// A provisioned path could not be turned into configuration text.
    /// The wrapped [`ConfigError`] names only the schema field and a
    /// static kind; the rejected path is never included.
    Config(ConfigError),
    /// An encrypted key file was asked for, and a plain one already exists; it was not changed.
    PlainKeyExists,
    /// The password of the key file to create was not obtained.
    NewKeyPassword(IdentityError),
}

impl fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::PathNotUtf8 => write!(f, "path is not valid UTF-8"),
            Self::PathControlChars => {
                write!(f, "path contains control characters")
            }
            Self::MissingEnv(name) => {
                if cfg!(windows) {
                    write!(f, "no per-user data directory: set {name}")
                } else {
                    write!(f, "no per-user data directory: set HOME or XDG_DATA_HOME")
                }
            }
            Self::Key(e) => write!(f, "identity key error: {e}"),
            Self::Config(e) => write!(f, "provision configuration error: {e}"),
            Self::PlainKeyExists => f.write_str(
                "the key file already exists and is not encrypted; it was not changed (encrypt it with `key encrypt`)",
            ),
            Self::NewKeyPassword(e) => write!(f, "password: {e}"),
        }
    }
}

impl std::error::Error for ProvisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Key(e) | Self::NewKeyPassword(e) => Some(e),
            Self::Config(e) => Some(e),
            _ => None,
        }
    }
}

impl From<IdentityError> for ProvisionError {
    fn from(e: IdentityError) -> Self {
        Self::Key(e)
    }
}

impl From<ConfigError> for ProvisionError {
    fn from(e: ConfigError) -> Self {
        Self::Config(e)
    }
}

/// `<base>/server` or `<base>/client`.
pub fn role_dir(base: &Path, role: Role) -> PathBuf {
    match role {
        Role::Server => base.join("server"),
        Role::Client => base.join("client"),
    }
}

/// Resolves the per-user data directory from the injected env accessor.
///
/// Platform rules (empty values count as unset):
/// - Windows: `%LOCALAPPDATA%\shaar`; missing/empty `LOCALAPPDATA` is an
///   error (`APPDATA` is never read, so the key never lands in the roaming
///   profile).
/// - Unix: `$XDG_DATA_HOME/shaar` when `XDG_DATA_HOME` is non-empty AND
///   absolute (a relative value is ignored per the XDG spec); else
///   `$HOME/.local/share/shaar`; else an error.
pub fn resolve_data_dir(
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, ProvisionError> {
    let non_empty = |name: &str| -> Option<PathBuf> {
        match env(name) {
            Some(v) if !v.is_empty() => Some(PathBuf::from(v)),
            _ => None,
        }
    };
    #[cfg(windows)]
    {
        non_empty("LOCALAPPDATA")
            .map(|p| p.join("shaar"))
            .ok_or(ProvisionError::MissingEnv("LOCALAPPDATA"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty("XDG_DATA_HOME")
            && xdg.is_absolute()
        {
            return Ok(xdg.join("shaar"));
        }
        non_empty("HOME")
            .map(|home| home.join(".local/share/shaar"))
            .ok_or(ProvisionError::MissingEnv("HOME"))
    }
}

/// Resolves the per-user data directory from the real process environment.
pub fn default_data_dir() -> Result<PathBuf, ProvisionError> {
    resolve_data_dir(|name| std::env::var_os(name))
}

/// Validates a path for embedding as a single-line ktav config value.
pub fn path_as_config_value(path: &Path) -> Result<&str, ProvisionError> {
    let text = path.to_str().ok_or(ProvisionError::PathNotUtf8)?;
    if text.chars().any(char::is_control) {
        return Err(ProvisionError::PathControlChars);
    }
    Ok(text)
}

/// Maps `path_as_config_value` failures onto a redacted [`ConfigError`]
/// that names the schema field but never carries the rejected path.
fn config_value_or<'a>(path: &'a Path, field: &'static str) -> Result<&'a str, ConfigError> {
    path_as_config_value(path).map_err(|_| ConfigError::Validation {
        field,
        kind: ValidationKind::UnrepresentablePath,
    })
}

/// The exact server configuration template for the given paths.
///
/// Fails with [`ConfigError::Validation`] (`field: "key_file"` or
/// `"allowlist_path"`) when a path is not representable as a config
/// value, or when the server allowlist path is missing.
pub fn server_config_text(paths: &ProvisionPaths) -> Result<String, ConfigError> {
    let key = config_value_or(&paths.key, "key_file")?;
    let allowlist = paths.allowlist.as_deref().ok_or(ConfigError::Validation {
        field: "allowlist_path",
        kind: ValidationKind::MissingRequired,
    })?;
    let allowlist = config_value_or(allowlist, "allowlist_path")?;
    Ok(format!(
        "## Sha'ar Server configuration (ktav 0.9), generated by the first run.\n\
         ## The binary never rewrites this file; edit it freely.\n\
         ## Set the local TCP service to forward to by adding one line, for example:\n\
         ## target: 127.0.0.1:8080\n\
         ## Or run: shaar-server 127.0.0.1:8080\n\
         key_file:: {key}\n\
         allowlist_path:: {allowlist}\n"
    ))
}

/// The exact client configuration text for the given paths and optional
/// server pin values.
///
/// The `::` form is mandatory on the `server` and `server_address` lines so
/// an all-decimal-digit key string still classifies as a ktav String.
pub fn client_config_text(
    paths: &ProvisionPaths,
    server_key: Option<&str>,
    server_address: Option<&str>,
) -> Result<String, ConfigError> {
    // Validate the optional server pins with the real client config parse
    // rules BEFORE interpolating them, so a malformed value can never add
    // extra lines to the generated text. Rejected values are never echoed.
    ClientConfig::validate_provision_server_fields(server_key, server_address)?;
    let key = config_value_or(&paths.key, "key_file")?;
    let mut text = format!(
        "## Sha'ar Client configuration (ktav 0.9), generated by the first run.\n\
         ## The binary never rewrites this file; edit it freely.\n\
         ## client: the server key pins the server; server_address is required today\n\
         ## (direct-only first run); both may also be given on the command line.\n\
         key_file:: {key}\n"
    );
    if let Some(server_key) = server_key {
        text.push_str(&format!("server:: {server_key}\n"));
    }
    if let Some(server_address) = server_address {
        text.push_str(&format!("server_address:: {server_address}\n"));
    }
    Ok(text)
}

/// The allowlist file template: an empty allowlist denies every client.
pub fn allowlist_template_text() -> &'static str {
    "## Sha'ar allowlist: one client public key per line (64 hex characters).\n\
     ## Empty lines and lines starting with # are ignored.\n\
     ## An empty allowlist denies every client.\n\
     ## Append a client key as one line, then RESTART the server: the file is\n\
     ## read once at startup.\n"
}

/// Writes `text` to `path` only if the file does not exist; returns whether
/// it was created.
async fn write_if_missing(path: PathBuf, text: &str) -> Result<FileState, ProvisionError> {
    create_filled(path, |file| fill_file(file, text)).await
}

/// Creates `path` and lets `fill` write it; a file this call created does not stay
/// behind half-written when `fill` fails.
async fn create_filled<F>(
    path: PathBuf,
    fill: impl FnOnce(tokio::fs::File) -> F,
) -> Result<FileState, ProvisionError>
where
    F: Future<Output = Result<(), ProvisionError>>,
{
    if tokio::fs::metadata(&path).await.is_ok() {
        return Ok(FileState::Kept);
    }
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
        .map_err(|e| ProvisionError::Io {
            context: "create config file",
            source: e,
        })?;
    if let Err(error) = fill(file).await {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(error);
    }
    Ok(FileState::Created)
}

async fn fill_file(mut file: tokio::fs::File, text: &str) -> Result<(), ProvisionError> {
    // tokio reports a failed background write on flush; `sync_all` would drop it.
    let written = match file.write_all(text.as_bytes()).await {
        Ok(()) => file.flush().await,
        failed => failed,
    };
    written.map_err(|e| ProvisionError::Io {
        context: "write config file",
        source: e,
    })?;
    file.sync_all().await.map_err(|e| ProvisionError::Io {
        context: "sync config file",
        source: e,
    })
}

/// Creates the role directory if missing. Unix: 0o700 via `DirBuilder` with
/// `recursive(true)`. Windows: `create_dir_all` inherits the per-user
/// profile ACL. An existing directory is kept WITHOUT chmod — permissions of
/// an existing directory are never silently fixed.
async fn create_role_dir(dir: &Path) -> Result<FileState, ProvisionError> {
    if tokio::fs::metadata(dir).await.is_ok() {
        return Ok(FileState::Kept);
    }
    let owned = dir.to_path_buf();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        tokio::task::spawn_blocking(move || {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&owned)
        })
        .await
        .map_err(|e| ProvisionError::Io {
            context: "join directory creation",
            source: std::io::Error::other(e),
        })?
        .map_err(|e| ProvisionError::Io {
            context: "create data directory",
            source: e,
        })?;
    }
    #[cfg(not(unix))]
    {
        // Windows: create_dir_all inherits the per-user profile ACL of the
        // parent; no explicit DACL work is performed here.
        tokio::task::spawn_blocking(move || std::fs::create_dir_all(&owned))
            .await
            .map_err(|e| ProvisionError::Io {
                context: "join directory creation",
                source: std::io::Error::other(e),
            })?
            .map_err(|e| ProvisionError::Io {
                context: "create data directory",
                source: e,
            })?;
    }
    Ok(FileState::Created)
}

/// Provisions one role's first-run layout under `base` with a direct-only
/// configuration: [`provision_with`] and [`NetworkChoice::Private`].
pub async fn provision(
    role: Role,
    base: &Path,
    server_key: Option<&str>,
    server_address: Option<&str>,
) -> Result<Provisioned, ProvisionError> {
    provision_with(
        role,
        base,
        server_key,
        server_address,
        NetworkChoice::Private,
    )
    .await
}

/// Provisions one role's layout under `base`.
///
/// Validates the embedded paths BEFORE any filesystem write, creates the
/// role directory (0o700 on Unix), loads-or-creates the identity key, and
/// writes the config (and, for the server, the allowlist) only when missing.
/// `network` decides whether a new config carries the public `network`
/// object. Existing files are never overwritten.
pub async fn provision_with(
    role: Role,
    base: &Path,
    server_key: Option<&str>,
    server_address: Option<&str>,
    network: NetworkChoice,
) -> Result<Provisioned, ProvisionError> {
    provision_role(role, base, server_key, server_address, network, None).await
}

/// [`provision_with`], with a new key file created already encrypted: the plain seed reaches no
/// file. The new password comes from `sources` by the rules of `key encrypt` and is asked before
/// anything is created. An existing encrypted key file is kept and opened with `sources`; an
/// existing plain one is [`ProvisionError::PlainKeyExists`].
/// cancel-safe: NO - a running file write or key derivation finishes after the waiter is dropped.
pub async fn provision_encrypted(
    role: Role,
    base: &Path,
    server_key: Option<&str>,
    server_address: Option<&str>,
    network: NetworkChoice,
    sources: PasswordSources,
) -> Result<Provisioned, ProvisionError> {
    let encrypt = Some(sources);
    provision_role(role, base, server_key, server_address, network, encrypt).await
}

/// The password of the key file to create, or `None` when an encrypted one is already there.
async fn password_for_new_key(
    key_file: &Path,
    sources: PasswordSources,
) -> Result<Option<Zeroizing<String>>, ProvisionError> {
    match Identity::is_encrypted(key_file).await {
        Ok(true) => Ok(None),
        Ok(false) => Err(ProvisionError::PlainKeyExists),
        Err(IdentityError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            let password = key::new_key_password(sources).await;
            password.map(Some).map_err(ProvisionError::NewKeyPassword)
        }
        Err(error) => Err(error.into()),
    }
}

async fn provision_role(
    role: Role,
    base: &Path,
    server_key: Option<&str>,
    server_address: Option<&str>,
    network: NetworkChoice,
    encrypt: Option<PasswordSources>,
) -> Result<Provisioned, ProvisionError> {
    // The supplied server pins must validate against the real client config
    // parse rules BEFORE any filesystem side effect; a rejected value is
    // reported as a redacted ConfigError naming only the schema field.
    if role == Role::Client {
        ClientConfig::validate_provision_server_fields(server_key, server_address)?;
    }
    let dir = role_dir(base, role);
    let config = dir.join(match role {
        Role::Server => "server.ktav",
        Role::Client => "client.ktav",
    });
    let key = dir.join("shaar.key");
    let allowlist = match role {
        Role::Server => Some(dir.join("allowed.txt")),
        Role::Client => None,
    };
    let paths = ProvisionPaths {
        dir: dir.clone(),
        config: config.clone(),
        key: key.clone(),
        allowlist: allowlist.clone(),
    };
    // The directory and config paths are not embedded in the text, but they were
    // always validated here; keep that, before any filesystem side effect.
    for p in [&dir, &config] {
        path_as_config_value(p)?;
    }
    // Build the config text BEFORE any filesystem side effect, so a
    // failure here leaves no directory, key or file behind.
    let mut config_text = match role {
        Role::Server => server_config_text(&paths)?,
        Role::Client => client_config_text(&paths, server_key, server_address)?,
    };
    network::append(&mut config_text, network);
    // The password is asked before anything is created.
    let new_password = match &encrypt {
        Some(sources) => password_for_new_key(&key, sources.clone()).await?,
        None => None,
    };
    let dir_state = create_role_dir(&dir).await?;
    let key_existed = new_password.is_none() && tokio::fs::metadata(&key).await.is_ok();
    let identity = match (new_password, encrypt) {
        (Some(password), _) => {
            let identity = Identity::generate();
            key::create_sealed(&key, &identity, password).await?;
            identity
        }
        // Never `load_or_create` here: it could write a plain key.
        (None, Some(sources)) => load_unlocked(&key, sources, "Key password: ").await?,
        (None, None) => match Identity::load_or_create(&key).await {
            // A key file that was encrypted by `key encrypt` is opened with the installed password sources.
            Err(IdentityError::PasswordRequired) => {
                load_unlocked_default(&key, "Key password: ").await?
            }
            other => other?,
        },
    };
    let key_state = if key_existed {
        FileState::Kept
    } else {
        FileState::Created
    };
    let config_state = write_if_missing(config, &config_text).await?;
    let allowlist_state = match &allowlist {
        Some(a) => Some(write_if_missing(a.clone(), allowlist_template_text()).await?),
        None => None,
    };
    Ok(Provisioned {
        identity,
        report: ProvisionReport {
            paths,
            dir: dir_state,
            config: config_state,
            key: key_state,
            allowlist: allowlist_state,
        },
    })
}

/// Human-readable first-run summary lines (no trailing newlines).
pub fn first_run_summary_lines(
    role: Role,
    report: &ProvisionReport,
    identity: &Identity,
) -> Vec<String> {
    let word = |state: FileState| match state {
        FileState::Created => "created",
        FileState::Kept => "kept",
    };
    let hex: String = identity
        .public_key_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut lines = vec![format!(
        "first run data directory: {} ({})",
        report.paths.dir.to_string_lossy(),
        match report.dir {
            FileState::Created => "created",
            FileState::Kept => "reused",
        }
    )];
    lines.push(format!(
        "{}: {}",
        word(report.config),
        report.paths.config.to_string_lossy()
    ));
    lines.push(format!(
        "{}: {}",
        word(report.key),
        report.paths.key.to_string_lossy()
    ));
    if role == Role::Server
        && let (Some(state), Some(path)) = (report.allowlist, report.paths.allowlist.as_deref())
    {
        lines.push(format!("{}: {}", word(state), path.to_string_lossy()));
    }
    lines.push(format!("public_key={hex}"));
    lines
}
