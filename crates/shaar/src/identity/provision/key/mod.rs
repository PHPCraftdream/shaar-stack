//! The key commands that both binaries share (leaf KEY-1): the text form of a key written to a
//! new owner-only file or shown on request, and a key file made from such a text. The seed is
//! printed only when the caller asks for it by name, and a text is never taken from an argument
//! (an argument stays in process lists and shell histories).

use std::fs::File;
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::password::{PASSWORD_ENV, PasswordSources, load_unlocked, obtain_new_password};
use crate::PeerKey;
use crate::identity::store::{self, Stored, seal};
use crate::identity::{DEFAULT_KEY_COST, Identity, IdentityError, KeyCost};

mod address;
#[cfg(test)]
mod tests;

pub use address::{export_address_key, import_address_key, refuse_key_text_path};

/// The most bytes read for a key text: it takes at most 64 characters.
const MAX_INPUT: u64 = 256;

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

/// Exports the key in `key_file` as text: to a new owner-only file `out`, and/or as the returned
/// line when `print_secret`. With neither the command refuses, because the text is the key itself.
/// cancel-safe: NO — a running file write may finish after the waiter is dropped.
pub async fn export_key(
    key_file: &Path,
    out: Option<&Path>,
    print_secret: bool,
    sources: PasswordSources,
) -> Result<Vec<String>, String> {
    if out.is_none() && !print_secret {
        return Err(
            "the text is the key itself: choose --out FILE to write it to a new private file, or --print-secret to show it"
                .to_owned(),
        );
    }
    let identity = load_unlocked(key_file, sources, "Key password: ")
        .await
        .map_err(|error| format!("key file: {}", describe(&error, "the key file")))?;
    let text = identity
        .export_text()
        .map_err(|error| format!("key text: {error}"))?;
    let mut lines = Vec::with_capacity(2);
    if let Some(out) = out {
        let path = out.to_path_buf();
        let bytes = text.clone();
        tokio::task::spawn_blocking(move || {
            store::create_private_new_blocking(&path, bytes.as_bytes())
        })
        .await
        .map_err(|error| format!("output file: {error}"))?
        .map_err(|error| format!("output file: {}", describe(&error, "the output file")))?;
        lines.push(format!("written: {}", out.display()));
    }
    if print_secret {
        lines.push(text.to_string());
    }
    Ok(lines)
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

fn check_cost(cost: KeyCost) -> Result<(), String> {
    if cost.within_bounds() {
        Ok(())
    } else {
        Err("the cost is outside the bounds: 8 KiB per lane to 256 MiB of memory, 1 to 10 passes, 1 to 4 lanes"
            .to_owned())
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

/// Reads a key text from `from`, or from the standard input; with `line_only` (a terminal) one
/// line only, otherwise to the end. At most [`MAX_INPUT`] bytes are read.
/// cancel-safe: NO — a blocking read continues after the waiter is dropped.
pub async fn read_key_text(
    from: Option<PathBuf>,
    line_only: bool,
) -> Result<Zeroizing<String>, String> {
    tokio::task::spawn_blocking(move || read_blocking(from.as_deref(), line_only))
        .await
        .map_err(|error| format!("input: {error}"))?
}

fn read_blocking(from: Option<&Path>, line_only: bool) -> Result<Zeroizing<String>, String> {
    let mut text = Zeroizing::new(String::new());
    let read = match from {
        Some(path) => {
            File::open(path).and_then(|file| file.take(MAX_INPUT + 1).read_to_string(&mut text))
        }
        None => {
            let stdin = std::io::stdin().lock().take(MAX_INPUT + 1);
            read_from(stdin, line_only, &mut text)
        }
    };
    read.map_err(|error| format!("input: {error}"))?;
    if text.len() as u64 > MAX_INPUT {
        return Err("input: too long to be a key".to_owned());
    }
    Ok(text)
}

fn read_from(
    mut input: impl BufRead,
    line_only: bool,
    text: &mut String,
) -> std::io::Result<usize> {
    if line_only {
        input.read_line(text)
    } else {
        input.read_to_string(text)
    }
}
