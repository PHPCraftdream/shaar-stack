#![forbid(unsafe_code)]
//! Carrying the address key: the Server writes it as text, a Client makes its file from it.
//! The same rules as the identity-key commands: the text is shown only on request and is never
//! taken from an argument.

use std::path::Path;

use super::describe;
use crate::identity::store;
use crate::identity::{AddressKey, Identity, IdentityError};

const WHAT: &str = "the address key file";

// A key text typed where a path belongs would otherwise become a file name or be echoed.
fn refuse_text_as_path(path: &Path) -> Result<(), String> {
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

/// Exports the address key in `key_file` as text: to a new owner-only file `out`, and/or as the
/// returned line when `print_secret`. With neither the command refuses.
/// cancel-safe: NO — a running file write may finish after the waiter is dropped.
pub async fn export_address_key(
    key_file: &Path,
    out: Option<&Path>,
    print_secret: bool,
) -> Result<Vec<String>, String> {
    refuse_text_as_path(key_file)?;
    if let Some(out) = out {
        refuse_text_as_path(out)?;
    } else if !print_secret {
        return Err(
            "the text is the key itself: choose --out FILE to write it to a new private file, or --print-secret to show it"
                .to_owned(),
        );
    }
    let key = AddressKey::load(key_file)
        .await
        .map_err(|error| file_error(&error))?;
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
    refuse_text_as_path(key_file)?;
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
        "set `address_key_file` to this file in the Client's configuration".to_owned(),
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
        let lines = export_address_key(&server, Some(&out), false)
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
        let refused = export_address_key(&key, None, false).await.unwrap_err();
        assert!(refused.contains("--print-secret"), "{refused}");
        let shown = export_address_key(&key, None, true).await.unwrap();
        assert_eq!(shown, [text.clone()]);
        let taken = dir.join("taken.txt");
        std::fs::write(&taken, "keep").unwrap();
        let error = export_address_key(&key, Some(&taken), false)
            .await
            .unwrap_err();
        assert!(error.contains("not overwritten"), "{error}");
        assert_eq!(std::fs::read_to_string(&taken).unwrap(), "keep");
        let before = std::fs::read(&key).unwrap();
        let other = AddressKey::generate().export_text().unwrap();
        let error = import_address_key(&key, &other).await.unwrap_err();
        assert!(error.contains("not overwritten"), "{error}");
        assert_eq!(std::fs::read(&key).unwrap(), before);
        let absent = export_address_key(&dir.join("absent"), None, true)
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
            export_address_key(&misplaced, None, true)
                .await
                .unwrap_err(),
        ] {
            assert!(error.contains("never taken from an argument"), "{error}");
            assert!(!error.contains(&text[..8]), "{error}");
        }
        assert!(!misplaced.exists());
    }
}
