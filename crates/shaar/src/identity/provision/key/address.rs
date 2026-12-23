#![forbid(unsafe_code)]
//! Carrying the address key: the Server writes it as text, a Client makes its file from it.
//! The same rules as the identity-key commands: the text is shown only on request and is never
//! taken from an argument.

use std::io::ErrorKind;
use std::path::Path;

use super::describe;
use crate::config::DEFAULT_KEY_FILE;
use crate::identity::store;
use crate::identity::{AddressKey, Identity, IdentityError};

const WHAT: &str = "the address key file";

/// Refuses a key text given where a path belongs: it would become a file name or be echoed.
/// Call it before anything else is read.
pub fn refuse_key_text_path(path: &Path) -> Result<(), String> {
    let is_text = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            AddressKey::import_text(name).is_ok() || Identity::from_text(name).is_ok()
        });
    if is_text {
        Err("a path is a key text: a key text is never taken from an argument".to_owned())
    } else {
        Ok(())
    }
}

fn file_error(error: &IdentityError) -> String {
    format!("address key file: {}", describe(error, WHAT))
}

// Both kinds of key file are 32 raw bytes: exporting an identity file as an address key would
// hand the identity to every Client. An encrypted identity cannot be compared.
fn refuse_identity_key(key_file: &Path, identity_key_file: Option<&Path>) -> Result<(), String> {
    const REFUSED: &str = "this is the identity key, not an address key: it is never exported as one (make one with `address-key new`)";
    let named_as_identity = key_file
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(DEFAULT_KEY_FILE));
    if named_as_identity {
        return Err(REFUSED.to_owned());
    }
    let key = store::load_blocking(key_file).map_err(|error| file_error(&error))?;
    let beside = key_file.with_file_name(DEFAULT_KEY_FILE);
    for identity in std::iter::once(beside.as_path()).chain(identity_key_file) {
        match store::load_blocking(identity) {
            Ok(seed) if *seed == *key => return Err(REFUSED.to_owned()),
            Ok(_) | Err(IdentityError::PasswordRequired) => {}
            // A relative configured path resolves against this command's directory, which may
            // not be the Server's: not finding it there proves nothing.
            Err(IdentityError::Io(error))
                if error.kind() == ErrorKind::NotFound
                    && (identity.is_absolute() || identity_key_file != Some(identity)) => {}
            Err(error) => {
                return Err(format!(
                    "cannot compare with the identity key file {}: {error} (a relative path is resolved against the current directory)",
                    identity.display()
                ));
            }
        }
    }
    Ok(())
}

/// Exports the address key in `key_file` as text: to a new owner-only file `out`, and/or as the
/// returned line when `print_secret`. With neither the command refuses. A file named as the
/// identity key file, or equal to the one beside it or to `identity_key_file`, is refused.
/// cancel-safe: NO — a running file write may finish after the waiter is dropped.
pub async fn export_address_key(
    key_file: &Path,
    identity_key_file: Option<&Path>,
    out: Option<&Path>,
    print_secret: bool,
) -> Result<Vec<String>, String> {
    refuse_key_text_path(key_file)?;
    if let Some(out) = out {
        refuse_key_text_path(out)?;
    } else if !print_secret {
        return Err(
            "the text is the key itself: choose --out FILE to write it to a new private file, or --print-secret to show it"
                .to_owned(),
        );
    }
    let key = AddressKey::load(key_file)
        .await
        .map_err(|error| file_error(&error))?;
    let (path, identity) = (
        key_file.to_path_buf(),
        identity_key_file.map(Path::to_path_buf),
    );
    tokio::task::spawn_blocking(move || refuse_identity_key(&path, identity.as_deref()))
        .await
        .map_err(|error| format!("address key file: {error}"))??;
    let text = key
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

/// Creates the address key file `key_file` (and its directory, when missing) from an address-key
/// `text`; an existing file is never overwritten and any other text creates nothing.
/// cancel-safe: NO — a running file write may finish after the waiter is dropped.
pub async fn import_address_key(key_file: &Path, text: &str) -> Result<Vec<String>, String> {
    refuse_key_text_path(key_file)?;
    let key = AddressKey::import_text(text).map_err(|error| format!("import: {error}"))?;
    if let Some(parent) = key_file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        super::super::create_role_dir(parent)
            .await
            .map_err(|error| format!("import: {error}"))?;
    }
    key.store_new(key_file)
        .await
        .map_err(|error| format!("import: {}", describe(&error, WHAT)))?;
    Ok(vec![
        format!("imported: {}", key_file.display()),
        "set `address_key_file` to the absolute path of this file in the Client's configuration"
            .to_owned(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::address_key::{open_addresses, seal_addresses};
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::current_dir()
                .expect("current directory")
                .join("target/identity-address-key-fixtures")
                .join(format!(
                    "{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
            std::fs::create_dir_all(&path).expect("fixture directory");
            Self(path)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn key_in(dir: &Fixture) -> (PathBuf, String) {
        let path = dir.join("address.key");
        let key = AddressKey::generate();
        key.store_new(&path).await.expect("create key");
        (path, key.export_text().unwrap().to_string())
    }

    #[tokio::test]
    async fn an_imported_address_key_opens_what_the_exported_one_sealed() {
        let dir = Fixture::new();
        let (server, text) = key_in(&dir).await;
        let out = dir.join("address.txt");
        let lines = export_address_key(&server, None, Some(&out), false)
            .await
            .unwrap();
        assert_eq!(lines, [format!("written: {}", out.display())]);
        let carried = std::fs::read_to_string(&out).unwrap();
        assert_eq!(carried, text);
        let client = dir.join("new/address.key");
        let lines = import_address_key(&client, &carried).await.unwrap();
        assert!(!lines.join("\n").contains(&text), "no secret");
        let server = AddressKey::load(&server).await.unwrap();
        let client = AddressKey::load(&client).await.unwrap();
        let list: Vec<SocketAddr> = vec!["198.51.100.9:9".parse().unwrap()];
        let sealed = seal_addresses(&server, &[7; 32], 1, &list).unwrap();
        assert_eq!(open_addresses(&client, &[7; 32], 1, &sealed).unwrap(), list);
    }

    #[tokio::test]
    async fn the_address_key_is_shown_only_on_request_and_nothing_is_overwritten() {
        let dir = Fixture::new();
        let (key, text) = key_in(&dir).await;
        let refused = export_address_key(&key, None, None, false)
            .await
            .unwrap_err();
        assert!(refused.contains("--print-secret"), "{refused}");
        let shown = export_address_key(&key, None, None, true).await.unwrap();
        assert_eq!(shown, std::slice::from_ref(&text));
        let taken = dir.join("taken.txt");
        std::fs::write(&taken, "keep").unwrap();
        let error = export_address_key(&key, None, Some(&taken), false)
            .await
            .unwrap_err();
        assert!(error.contains("not overwritten"), "{error}");
        assert_eq!(std::fs::read_to_string(&taken).unwrap(), "keep");
        let before = std::fs::read(&key).unwrap();
        let other = AddressKey::generate().export_text().unwrap();
        let error = import_address_key(&key, &other).await.unwrap_err();
        assert!(error.contains("not overwritten"), "{error}");
        assert_eq!(std::fs::read(&key).unwrap(), before);
        let absent = export_address_key(&dir.join("absent"), None, None, true)
            .await
            .unwrap_err();
        assert!(absent.starts_with("address key file: "), "{absent}");
    }

    #[tokio::test]
    async fn other_texts_and_a_text_as_a_path_create_nothing_and_are_not_echoed() {
        let dir = Fixture::new();
        let identity = Identity::generate().export_text().unwrap();
        let never = dir.join("never");
        let error = import_address_key(&never.join("key"), &identity)
            .await
            .unwrap_err();
        assert!(error.contains("different kind of key"), "{error}");
        assert!(!error.contains(&identity[..8]), "{error}");
        import_address_key(&never.join("key"), "garbage")
            .await
            .unwrap_err();
        assert!(!never.exists());
        let text = AddressKey::generate().export_text().unwrap();
        let misplaced = dir.join(&text);
        for error in [
            import_address_key(&misplaced, &text).await.unwrap_err(),
            export_address_key(&misplaced, None, None, true)
                .await
                .unwrap_err(),
        ] {
            assert!(error.contains("never taken from an argument"), "{error}");
            assert!(!error.contains(&text[..8]), "{error}");
        }
        assert!(!misplaced.exists());
    }

    #[tokio::test]
    async fn the_out_file_is_owner_only_and_the_text_may_also_be_shown() {
        let dir = Fixture::new();
        let (key, text) = key_in(&dir).await;
        let out = dir.join("address.txt");
        let lines = export_address_key(&key, None, Some(&out), true)
            .await
            .unwrap();
        assert_eq!(lines, [format!("written: {}", out.display()), text.clone()]);
        assert_eq!(std::fs::read_to_string(&out).unwrap(), text);
        // The loader checks the permissions before the size, so only the size may fail.
        let loaded = store::load_blocking(&out);
        assert!(matches!(loaded, Err(IdentityError::InvalidFormat)));
    }

    #[tokio::test]
    async fn an_identity_key_file_is_never_exported_as_an_address_key() {
        let dir = Fixture::new();
        let identity = dir.join(DEFAULT_KEY_FILE);
        Identity::create_new(&identity).await.expect("identity");
        let elsewhere = Fixture::new();
        let custom = elsewhere.join("server.identity");
        Identity::create_new(&custom).await.expect("identity");
        let copy = dir.join("copy.key");
        let seed = store::load_blocking(&identity).unwrap();
        store::create_new_blocking(&copy, &seed).unwrap();
        let out = dir.join("never.txt");
        for (key, configured) in [
            (&identity, None),
            (&copy, None),
            (&custom, Some(custom.as_path())),
        ] {
            let error = export_address_key(key, configured, Some(&out), true)
                .await
                .unwrap_err();
            assert!(error.contains("identity key"), "{error}");
            assert!(!out.exists());
        }
        let (address, _) = key_in(&dir).await;
        export_address_key(&address, Some(&custom), None, true)
            .await
            .expect("a real address key beside an identity");
        let missing = Path::new("no-such-directory/server.identity");
        let error = export_address_key(&address, Some(missing), None, true)
            .await
            .unwrap_err();
        assert!(error.contains("cannot compare"), "{error}");
    }
}
