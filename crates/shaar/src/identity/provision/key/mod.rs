//! The key commands that both binaries share (leaf KEY-1): an export of a key as an encrypted
//! key file, or as plain text only when asked for by name, and a key file made from either. A
//! key is never taken from an argument (an argument stays in process lists and shell histories).

use std::fs::File;
use std::io::{BufRead, IsTerminal, Read};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::password::{
    PASSWORD_ENV, PasswordSources, load_unlocked, obtain_new_password, obtain_password,
};
use crate::PeerKey;
use crate::identity::store::{self, Stored, seal};
use crate::identity::{DEFAULT_KEY_COST, Identity, IdentityError, KeyCost};

mod address;
#[cfg(test)]
mod tests;

pub use address::{export_address_key, import_address_key, refuse_key_text_path};

/// The most bytes read for an export: a text takes at most 64 characters, a sealed file 94 bytes.
const MAX_INPUT: u64 = 256;
/// The refusal of an export that names neither form.
const NO_EXPORT_FORM: &str = "an export is an encrypted key file: choose --out FILE and give a password, or --plain for the unencrypted text, which is the key itself (printed, or written to --out FILE)";

/// What `key encrypt` cannot undo.
const PLAIN_COPIES_WARNING: &str = "Earlier plain copies of the key (backups, snapshots, old disk blocks) are not erased; replace a key whose plain file was ever copied.";

fn describe(error: &IdentityError, what: &str) -> String {
    match error {
        IdentityError::AlreadyExists => {
            format!("{what} already exists and was not overwritten")
        }
        other => other.to_string(),
    }
}

/// Exports the key in `key_file`. Without `plain` the export is an encrypted key file written to
/// the new owner-only file `out`: an encrypted `key_file` is opened with its password from
/// `sources` and sealed again with a fresh salt at [`DEFAULT_KEY_COST`], so no export carries the
/// cost or the salt of the file at rest; a plain one is sealed under a new password from
/// `sources`, by the rules of `key encrypt`. With `plain` the export is the unencrypted text,
/// which is the key itself: written to `out`, or returned as a line. Without `out` and without
/// `plain` the command refuses.
/// cancel-safe: NO — a running file write may finish after the waiter is dropped.
pub async fn export_key(
    key_file: &Path,
    out: Option<&Path>,
    plain: bool,
    sources: PasswordSources,
) -> Result<Vec<String>, String> {
    if plain {
        return export_plain(key_file, out, sources).await;
    }
    let Some(out) = out else {
        return Err(NO_EXPORT_FORM.to_owned());
    };
    // Early, so no password is asked for nothing; the exclusive creation is the guarantee.
    if tokio::fs::symlink_metadata(out).await.is_ok() {
        return Err(format!(
            "output file: {}",
            describe(&IdentityError::AlreadyExists, "the output file")
        ));
    }
    let path = key_file.to_path_buf();
    let stored = tokio::task::spawn_blocking(move || store::load_stored_blocking(&path))
        .await
        .map_err(|error| format!("key file: {error}"))?
        .map_err(|error| key_error(&error))?;
    let (bytes, under) = match stored {
        Stored::Sealed(bytes) => {
            let password = obtain_password(sources, "Key password: ")
                .await
                .map_err(|error| locked_export_error(&error))?;
            let bytes = tokio::task::spawn_blocking(move || {
                let seed = seal::open(&bytes, &password)?;
                seal::reseal(&seed, &password)
            })
            .await
            .map_err(|error| format!("key file: {error}"))?
            .map_err(|error| key_error(&error))?;
            (bytes, "the password of the key file")
        }
        Stored::Plain(seed) => {
            let password = obtain_new_password(sources, PASSWORD_ENV, "New export password: ")
                .await
                .map_err(|error| new_export_error(&error))?;
            let bytes =
                tokio::task::spawn_blocking(move || seal::seal(&seed, &password, DEFAULT_KEY_COST))
                    .await
                    .map_err(|error| format!("key file: {error}"))?
                    .map_err(|error| format!("password: {error}"))?;
            (bytes, "the password just given")
        }
    };
    write_export(out, Zeroizing::new(bytes)).await?;
    Ok(vec![
        format!("written: {}", out.display()),
        format!("encrypted under {under}: `key import` asks for it"),
    ])
}

async fn export_plain(
    key_file: &Path,
    out: Option<&Path>,
    sources: PasswordSources,
) -> Result<Vec<String>, String> {
    let identity = load_unlocked(key_file, sources, "Key password: ")
        .await
        .map_err(|error| key_error(&error))?;
    let text = identity
        .export_text()
        .map_err(|error| format!("key text: {error}"))?;
    let Some(out) = out else {
        return Ok(vec![text.to_string()]);
    };
    write_export(out, Zeroizing::new(text.as_bytes().to_vec())).await?;
    Ok(vec![format!("written: {}", out.display())])
}

async fn write_export(out: &Path, bytes: Zeroizing<Vec<u8>>) -> Result<(), String> {
    let path = out.to_path_buf();
    tokio::task::spawn_blocking(move || store::create_private_new_blocking(&path, &bytes))
        .await
        .map_err(|error| format!("output file: {error}"))?
        .map_err(|error| format!("output file: {}", describe(&error, "the output file")))
}

/// Why an encrypted export of a plain key file got no password.
fn new_export_error(error: &IdentityError) -> String {
    match error {
        IdentityError::PasswordRequired => "password: an export is encrypted: give its password (--password, SHAAR_KEY_PASSWORD, --password-file, the standard input or the terminal), or add --plain for the unencrypted text".to_owned(),
        other => format!("password: {other}"),
    }
}

/// Why an export of an encrypted key file got no password.
fn locked_export_error(error: &IdentityError) -> String {
    match error {
        IdentityError::PasswordRequired => "password: the key file is encrypted: give its password (--password, SHAAR_KEY_PASSWORD, --password-file, the standard input or the terminal); the export stays encrypted under it, and --plain, which writes the unencrypted text, needs it too".to_owned(),
        other => format!("password: {other}"),
    }
}

/// The form of the key file that an import creates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImportForm {
    /// Encrypted from an encrypted export (under the same password), plain from a plain text.
    #[default]
    AsExported,
    /// Encrypted: a plain text is sealed under a new password.
    Encrypted,
    /// Plain, also from an encrypted export.
    Plain,
}

/// Creates the key file `key_file` from `export`, which is an encrypted key file or a plain key
/// text, told apart by its content. An encrypted export takes its password from `sources`; a
/// wrong password, a damaged export and an existing key file create nothing.
/// cancel-safe: NO - a running file write or key derivation finishes after the waiter is dropped.
pub async fn import_key_export(
    key_file: &Path,
    export: &[u8],
    form: ImportForm,
    sources: PasswordSources,
) -> Result<Vec<String>, String> {
    if seal::is_sealed(export) {
        return import_sealed(key_file, export, form == ImportForm::Plain, sources).await;
    }
    let text = std::str::from_utf8(export)
        .map_err(|_| format!("import: {}", IdentityError::InvalidKeyText))?;
    match form {
        ImportForm::Encrypted => import_key_encrypted(key_file, text, sources).await,
        ImportForm::AsExported | ImportForm::Plain => import_key(key_file, text).await,
    }
}

async fn import_sealed(
    key_file: &Path,
    export: &[u8],
    plain: bool,
    sources: PasswordSources,
) -> Result<Vec<String>, String> {
    let refused = |error: IdentityError| format!("import: {}", describe(&error, "the key file"));
    // The form and an existing key file are refused before a password is asked for.
    let cost =
        seal::cost_of(export).map_err(|_| "import: the encrypted export is damaged".to_owned())?;
    if tokio::fs::symlink_metadata(key_file).await.is_ok() {
        return Err(refused(IdentityError::AlreadyExists));
    }
    let password = obtain_password(sources, "Export password: ")
        .await
        .map_err(|error| format!("password: {error}"))?;
    let bytes = export.to_vec();
    let (seed, bytes) = tokio::task::spawn_blocking(move || {
        let seed = seal::open(&bytes, &password)?;
        let bytes = if !plain && !cost.within_write_bounds() {
            seal::reseal(&seed, &password)?
        } else {
            bytes
        };
        Ok::<_, IdentityError>((seed, bytes))
    })
    .await
    .map_err(|error| format!("import: {error}"))?
    .map_err(|error| format!("import: {}", describe(&error, "the export")))?;
    let identity = Identity {
        secret: iroh_base::SecretKey::from_bytes(&seed),
    };
    create_parent(key_file).await?;
    let path = key_file.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let content: &[u8] = if plain { &seed[..] } else { &bytes };
        store::create_private_new_blocking(&path, content)
    })
    .await
    .map_err(|error| format!("import: {error}"))?
    .map_err(refused)?;
    Ok(imported_lines(key_file, &identity))
}

/// Creates the key file `key_file` (and its directory, when missing) from the key `text`; an
/// existing file is never overwritten and a text that is not a key creates nothing. Returns the lines that name the imported key's public
/// identity, to compare with the other device.
/// cancel-safe: NO — a running file write may finish after the waiter is dropped.
pub async fn import_key(key_file: &Path, text: &str) -> Result<Vec<String>, String> {
    // A text that is not an IDENTITY key must not even create the directory; an address-key
    // text is refused as a `KeyKindMismatch` (the two kinds are not interchangeable).
    store::text::decode(text, store::text::KeyKind::Identity)
        .map_err(|error| format!("import: {error}"))?;
    create_parent(key_file).await?;
    let identity = Identity::import_text(key_file, text)
        .await
        .map_err(|error| format!("import: {}", describe(&error, "the key file")))?;
    Ok(imported_lines(key_file, &identity))
}

/// [`import_key`] with the key file created already encrypted: the plain seed reaches no file.
/// The new password comes from `sources` by the rules of `key encrypt`; a text that is not a key
/// and an existing key file are refused before it is asked.
/// cancel-safe: NO - a running file write or key derivation finishes after the waiter is dropped.
pub async fn import_key_encrypted(
    key_file: &Path,
    text: &str,
    sources: PasswordSources,
) -> Result<Vec<String>, String> {
    let identity = Identity::from_text(text).map_err(|error| format!("import: {error}"))?;
    let refused = |error: IdentityError| format!("import: {}", describe(&error, "the key file"));
    // Early, so no password is asked for nothing; the exclusive creation is the guarantee.
    if tokio::fs::symlink_metadata(key_file).await.is_ok() {
        return Err(refused(IdentityError::AlreadyExists));
    }
    let password = new_key_password(sources)
        .await
        .map_err(|error| format!("password: {error}"))?;
    create_parent(key_file).await?;
    create_sealed(key_file, &identity, password)
        .await
        .map_err(refused)?;
    Ok(imported_lines(key_file, &identity))
}

async fn create_parent(key_file: &Path) -> Result<(), String> {
    if let Some(parent) = key_file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        super::create_role_dir(parent)
            .await
            .map_err(|error| format!("import: {error}"))?;
    }
    Ok(())
}

fn imported_lines(key_file: &Path, identity: &Identity) -> Vec<String> {
    let mut lines = vec![format!("imported: {}", key_file.display())];
    lines.extend(PeerKey::of(identity).summary_lines().to_vec());
    lines
}

/// A new password, by the sources and the rules of `key encrypt`.
pub(super) async fn new_key_password(
    sources: PasswordSources,
) -> Result<Zeroizing<String>, IdentityError> {
    obtain_new_password(sources, PASSWORD_ENV, "New key password: ").await
}

/// Creates a NEW owner-only key file (never overwrites) that holds `identity` sealed under
/// `password`. Only the sealed bytes are written; a failed write removes the file.
pub(super) async fn create_sealed(
    key_file: &Path,
    identity: &Identity,
    password: Zeroizing<String>,
) -> Result<(), IdentityError> {
    let path = key_file.to_path_buf();
    let seed = Zeroizing::new(identity.secret.to_bytes());
    tokio::task::spawn_blocking(move || {
        let bytes = seal::seal(&seed, &password, DEFAULT_KEY_COST)?;
        store::create_private_new_blocking(&path, &bytes)
    })
    .await
    .map_err(|error| IdentityError::Io(std::io::Error::other(error)))?
}

fn key_error(error: &IdentityError) -> String {
    format!("key file: {}", describe(error, "the key file"))
}

/// A failed replacement of `key_file`: a leftover staged file is named, anything else is the key
/// file's own error.
fn replace_error(error: &IdentityError, key_file: &Path) -> String {
    match error {
        IdentityError::AlreadyExists => format!(
            "the staged file {} is in the way; remove it and try again",
            store::staged_path(key_file).display()
        ),
        other => key_error(other),
    }
}

// Refused before the key file is claimed; sealing enforces the same limit.
fn check_new_password(password: &str) -> Result<(), String> {
    super::password::validate_new_password(password).map_err(|error| format!("password: {error}"))
}

fn check_cost(cost: KeyCost) -> Result<(), String> {
    if !cost.within_write_bounds() {
        Err("the cost is outside the bounds for a new file: at least 19456 KiB of memory and 2 passes, at most 256 MiB of memory, 10 passes, 1 to 4 lanes".to_owned())
    } else {
        Ok(())
    }
}

/// Encrypts the plain key file `key_file` in place under `password`. The encrypted file is written
/// next to it, read back and opened with the password, and only then moved over the plain one; on
/// any failure the plain file stays as it was. Older copies of the plain key are not erased.
/// cancel-safe: NO - a running worker may finish the replacement after the waiter is dropped.
pub async fn encrypt_key(
    key_file: &Path,
    password: &str,
    cost: KeyCost,
) -> Result<Vec<String>, String> {
    if password.is_empty() {
        return Err("the password must not be empty".to_owned());
    }
    check_new_password(password)?;
    check_cost(cost)?;
    let path = key_file.to_path_buf();
    let password = Zeroizing::new(password.to_owned());
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        // The claim comes first and covers the read: two runs cannot both start from one old file.
        let claim = store::claim_staged(&path).map_err(|e| replace_error(&e, &path))?;
        let seed = match store::load_stored_blocking(claim.target()).map_err(|e| key_error(&e))? {
            Stored::Plain(seed) => seed,
            Stored::Sealed(_) => return Err("the key file is already encrypted".to_owned()),
        };
        let bytes = seal::seal(&seed, &password, cost).map_err(|e| key_error(&e))?;
        claim
            .commit(&bytes, |read| {
                seal::open(read, &password).is_ok_and(|opened| *opened == *seed)
            })
            .map_err(|e| replace_error(&e, &path))
    })
    .await
    .map_err(|error| format!("key file: {error}"))??;
    Ok(vec![
        format!("encrypted: {}", key_file.display()),
        "the key file now asks for its password at every start: --password, SHAAR_KEY_PASSWORD, --password-file, the standard input or the terminal"
            .to_owned(),
        PLAIN_COPIES_WARNING.to_owned(),
    ])
}

/// Makes the encrypted key file `key_file` plain again, opened with `password`; the same
/// write, read-back and replace as [`encrypt_key`].
/// cancel-safe: NO - see [`encrypt_key`].
pub async fn decrypt_key(key_file: &Path, password: &str) -> Result<Vec<String>, String> {
    let path = key_file.to_path_buf();
    let password = Zeroizing::new(password.to_owned());
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let claim = store::claim_staged(&path).map_err(|e| replace_error(&e, &path))?;
        let bytes = match store::load_stored_blocking(claim.target()).map_err(|e| key_error(&e))? {
            Stored::Sealed(bytes) => bytes,
            Stored::Plain(_) => return Err("the key file is not encrypted".to_owned()),
        };
        let seed = seal::open(&bytes, &password).map_err(|e| key_error(&e))?;
        claim
            .commit(&seed[..], |read| read == &seed[..])
            .map_err(|e| replace_error(&e, &path))
    })
    .await
    .map_err(|error| format!("key file: {error}"))??;
    Ok(vec![
        format!("decrypted: {}", key_file.display()),
        "the key file is plain again: whoever can read it has the key".to_owned(),
    ])
}

/// Changes the password of the encrypted key file `key_file`, and its cost to `cost`.
/// cancel-safe: NO - see [`encrypt_key`].
pub async fn change_key_password(
    key_file: &Path,
    old: &str,
    new: &str,
    cost: KeyCost,
) -> Result<Vec<String>, String> {
    if new.is_empty() {
        return Err("the new password must not be empty".to_owned());
    }
    check_new_password(new)?;
    check_cost(cost)?;
    let path = key_file.to_path_buf();
    let (old, new) = (
        Zeroizing::new(old.to_owned()),
        Zeroizing::new(new.to_owned()),
    );
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let claim = store::claim_staged(&path).map_err(|e| replace_error(&e, &path))?;
        let bytes = match store::load_stored_blocking(claim.target()).map_err(|e| key_error(&e))? {
            Stored::Sealed(bytes) => bytes,
            Stored::Plain(_) => return Err("the key file is not encrypted".to_owned()),
        };
        let seed = seal::open(&bytes, &old).map_err(|e| key_error(&e))?;
        let sealed = seal::seal(&seed, &new, cost).map_err(|e| key_error(&e))?;
        claim
            .commit(&sealed, |read| {
                seal::open(read, &new).is_ok_and(|opened| *opened == *seed)
            })
            .map_err(|e| replace_error(&e, &path))
    })
    .await
    .map_err(|error| format!("key file: {error}"))??;
    Ok(vec![format!("password changed: {}", key_file.display())])
}

/// Reads a key text from `from`, or from the standard input. For a terminal, `rpassword` collects
/// the complete local line without echo, then the 256-byte limit is checked. Files and pipes are
/// read with a 257-byte cap (including the oversize sentinel); `line_only` keeps pipe input to one
/// line. At most [`MAX_INPUT`] bytes are accepted.
/// cancel-safe: NO — a blocking read continues after the waiter is dropped.
pub async fn read_key_text(
    from: Option<PathBuf>,
    line_only: bool,
) -> Result<Zeroizing<String>, String> {
    let bytes = read_key_export(from, line_only).await?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "input: not a key text".to_owned())?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// [`read_key_text`] for an export of either kind: the bytes as they are.
/// cancel-safe: NO - see [`read_key_text`].
pub async fn read_key_export(
    from: Option<PathBuf>,
    line_only: bool,
) -> Result<Zeroizing<Vec<u8>>, String> {
    tokio::task::spawn_blocking(move || read_blocking(from.as_deref(), line_only))
        .await
        .map_err(|error| format!("input: {error}"))?
}

fn read_blocking(from: Option<&Path>, line_only: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    read_dispatch(
        from,
        std::io::stdin().is_terminal(),
        line_only,
        || rpassword::prompt_password("Key text: "),
        || std::io::stdin().lock(),
    )
}

fn read_dispatch<R: BufRead>(
    from: Option<&Path>,
    terminal: bool,
    line_only: bool,
    no_echo: impl FnOnce() -> std::io::Result<String>,
    pipe: impl FnOnce() -> R,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(2 * MAX_INPUT as usize));
    let read = match from {
        Some(path) => {
            File::open(path).and_then(|file| file.take(MAX_INPUT + 1).read_to_end(&mut bytes))
        }
        None if terminal => return read_terminal_key_text(no_echo),
        None => read_from(pipe().take(MAX_INPUT + 1), line_only, &mut bytes),
    };
    read.map_err(|error| format!("input: {error}"))?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err("input: too long to be a key".to_owned());
    }
    Ok(bytes)
}

fn read_terminal_key_text(
    read: impl FnOnce() -> std::io::Result<String>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let text = Zeroizing::new(read().map_err(|error| format!("input: {error}"))?);
    if text.len() > MAX_INPUT as usize {
        return Err("input: too long to be a key".to_owned());
    }
    Ok(Zeroizing::new(text.as_bytes().to_vec()))
}

fn read_from(
    mut input: impl BufRead,
    line_only: bool,
    bytes: &mut Vec<u8>,
) -> std::io::Result<usize> {
    if line_only {
        input.read_until(b'\n', bytes)
    } else {
        input.read_to_end(bytes)
    }
}
