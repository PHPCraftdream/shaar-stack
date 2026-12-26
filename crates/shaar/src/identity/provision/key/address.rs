#![forbid(unsafe_code)]
//! Carrying the address key: the Server writes it as text, a Client makes its file from it.
//! The same rules as the identity-key commands: the text is shown only on request and is never
//! taken from an argument.

use std::fs::File;
use std::path::Path;

use super::super::password::{PasswordSources, obtain_password};
use super::describe;
use crate::config::DEFAULT_KEY_FILE;
use crate::identity::store;
use crate::identity::{AddressKey, Identity, IdentityError};

const WHAT: &str = "the address key file";
type ReadSnapshot = fn(File) -> Result<store::Stored, IdentityError>;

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
// hand the identity to every Client.
async fn refuse_identity_key(
    key_file: &Path,
    key: &AddressKey,
    identity_key_file: Option<&Path>,
    sources: PasswordSources,
    read: ReadSnapshot,
) -> Result<(), String> {
    const REFUSED: &str = "this is the identity key, not an address key: it is never exported as one (make one with `address-key new`)";
    let named_as_identity = key_file
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(DEFAULT_KEY_FILE));
    if named_as_identity {
        return Err(REFUSED.to_owned());
    }
    let beside = key_file.with_file_name(DEFAULT_KEY_FILE);
    let mut compared: Option<Vec<u8>> = None;
    for identity in std::iter::once(beside.as_path())
        .chain(identity_key_file.filter(|path| *path != beside.as_path()))
    {
        let path = identity.to_path_buf();
        let context = |error: IdentityError| {
            format!(
                "cannot compare with the identity key file {}: {error}",
                identity.display()
            )
        };
        let stored = tokio::task::spawn_blocking(move || store::load_if_present_with(&path, read))
            .await
            .map_err(|e| format!("cannot compare identity: {e}"))?
            .map_err(context)?;
        let seed = match stored {
            None if identity.is_absolute() || identity_key_file != Some(identity) => continue,
            None => {
                return Err(format!(
                    "cannot compare with the identity key file {} (a relative path is resolved against the current directory)",
                    identity.display()
                ));
            }
            Some(store::Stored::Plain(seed)) => seed,
            Some(store::Stored::Sealed(bytes)) => {
                if compared.as_ref() == Some(&bytes) {
                    continue;
                }
                let password = obtain_password(sources.clone(), "Key password: ")
                    .await
                    .map_err(context)?;
                let (seed, snapshot) = tokio::task::spawn_blocking(move || {
                    store::seal::open(&bytes, &password).map(|seed| (seed, bytes))
                })
                .await
                .map_err(|e| format!("cannot compare identity: {e}"))?
                .map_err(context)?;
                compared = Some(snapshot);
                seed
            }
        };
        if key.matches_identity(&Identity::from_seed(*seed)) {
            return Err(REFUSED.to_owned());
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
    export_with_reader(
        key_file,
        identity_key_file,
        out,
        print_secret,
        super::super::password::installed_password_sources(),
        store::load_stored_opened,
    )
    .await
}

async fn export_with_reader(
    key_file: &Path,
    identity_key_file: Option<&Path>,
    out: Option<&Path>,
    print_secret: bool,
    sources: PasswordSources,
    read: ReadSnapshot,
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
    refuse_identity_key(key_file, &key, identity_key_file, sources, read).await?;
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
    use crate::identity::provision::password::install_password_sources;
    use crate::identity::{KeyCost, encrypt_key};
    use std::io::Write;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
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
    async fn refuses_identity_key_copies_and_configured_files_with_parameter_password() {
        let dir = Fixture::new();
        let identity_path = dir.join(DEFAULT_KEY_FILE);
        Identity::create_new(&identity_path)
            .await
            .expect("identity");
        let identity = store::load_blocking(&identity_path).unwrap();
        let copy = dir.join("plain-copy.key");
        store::create_new_blocking(&copy, &identity).unwrap();
        encrypt_key(
            &identity_path,
            "right password",
            KeyCost {
                memory_kib: 19_456,
                passes: 2,
                lanes: 1,
            },
        )
        .await
        .expect("encrypt identity");

        let candidate = AddressKey::load(&copy).await.unwrap();
        let result = refuse_identity_key(
            &copy,
            &candidate,
            None,
            PasswordSources::new(Some("right password".to_owned()), None),
            store::load_stored_opened,
        )
        .await;
        assert!(result.unwrap_err().contains("this is the identity key"));

        let wrong_password = refuse_identity_key(
            &copy,
            &candidate,
            None,
            PasswordSources::new(Some("wrong password".to_owned()), None),
            store::load_stored_opened,
        )
        .await;
        assert!(wrong_password.unwrap_err().contains("wrong password"));

        let (distinct, _) = key_in(&dir).await;
        let distinct_candidate = AddressKey::load(&distinct).await.unwrap();
        refuse_identity_key(
            &distinct,
            &distinct_candidate,
            Some(&identity_path),
            PasswordSources::new(Some("right password".to_owned()), None),
            store::load_stored_opened,
        )
        .await
        .expect("distinct address key");

        let custom = dir.join("custom.identity");
        std::fs::rename(&identity_path, &custom).unwrap();
        let moved_result = refuse_identity_key(
            &copy,
            &candidate,
            Some(&custom),
            PasswordSources::new(Some("right password".to_owned()), None),
            store::load_stored_opened,
        )
        .await;
        assert!(
            moved_result
                .unwrap_err()
                .contains("this is the identity key")
        );
    }

    #[tokio::test]
    async fn export_with_missing_password_file_and_no_available_password_fails_in_child() {
        const CHILD: &str = "SHAAR_ADDRESS_KEY_PASSWORD_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let dir = Fixture::new();
            let identity_path = dir.join(DEFAULT_KEY_FILE);
            Identity::create_new(&identity_path)
                .await
                .expect("identity");
            let identity = store::load_blocking(&identity_path).unwrap();
            let plain_copy = dir.join("plain-copy.key");
            store::create_new_blocking(&plain_copy, &identity).unwrap();
            encrypt_key(
                &identity_path,
                "child password",
                crate::identity::DEFAULT_KEY_COST,
            )
            .await
            .unwrap();
            let out = dir.join("never.txt");
            let error = export_address_key(&plain_copy, None, Some(&out), true)
                .await
                .unwrap_err();
            assert!(error.contains("needs a password"), "{error}");
            assert!(!out.exists(), "failed export must not create output");
            install_password_sources(PasswordSources::new(
                None,
                Some(dir.join("missing-password-file")),
            ));
            let error = export_address_key(&plain_copy, None, Some(&out), true)
                .await
                .unwrap_err();
            assert!(
                error.contains("cannot compare with the identity key file"),
                "{error}"
            );
            assert!(!out.exists(), "failed export must not create output");
            println!("ADDRESS_KEY_PASSWORD_CHILD_OK");
            return;
        }

        let name = format!(
            "{}::export_with_missing_password_file_and_no_available_password_fails_in_child",
            module_path!().split_once("::").unwrap().1
        );
        let output = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, "1")
            .env_remove("SHAAR_KEY_PASSWORD")
            .stdin(Stdio::null())
            .output()
            .expect("spawn child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("ADDRESS_KEY_PASSWORD_CHILD_OK"),
            "child test did not complete (status={}): stdout={stdout}; stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    async fn a_read_error_after_open_refuses_export() {
        let dir = Fixture::new();
        Identity::create_new(dir.join(DEFAULT_KEY_FILE))
            .await
            .unwrap();
        let (key, _) = key_in(&dir).await;
        let out = dir.join("never.txt");
        let error = export_with_reader(
            &key,
            None,
            Some(&out),
            true,
            PasswordSources::default(),
            |_| Err(IdentityError::Io(std::io::ErrorKind::NotFound.into())),
        )
        .await
        .unwrap_err();
        assert!(error.contains("cannot compare"));
        assert!(!out.exists());
    }

    #[tokio::test]
    async fn comparison_authenticates_the_snapshot_read_before_replacement() {
        static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let dir = Fixture::new();
        let path = dir.join(DEFAULT_KEY_FILE);
        PATH.set(path.clone()).unwrap();
        Identity::create_new(&path).await.unwrap();
        let seed = store::load_blocking(&path).unwrap();
        let copy = dir.join("copy.key");
        store::create_new_blocking(&copy, &seed).unwrap();
        encrypt_key(&path, "pw", crate::identity::DEFAULT_KEY_COST)
            .await
            .unwrap();
        let out = dir.join("never.txt");
        let error = export_with_reader(
            &copy,
            None,
            Some(&out),
            true,
            PasswordSources::new(Some("pw".to_owned()), None),
            |file| {
                let snapshot = store::load_stored_opened(file)?;
                std::fs::write(
                    PATH.get().unwrap(),
                    iroh_base::SecretKey::generate().to_bytes(),
                )
                .unwrap();
                Ok(snapshot)
            },
        )
        .await
        .unwrap_err();
        assert!(error.contains("this is the identity key"));
        assert!(*store::load_blocking(&path).unwrap() != *seed);
        assert!(!out.exists());
    }

    #[tokio::test]
    async fn one_piped_password_opens_relative_and_absolute_identity_paths() {
        const CHILD: &str = "SHAAR_ALIAS_TEST";
        if let Some(path) = std::env::var_os(CHILD) {
            let absolute = PathBuf::from(path);
            assert!(absolute.is_absolute());
            export_address_key(
                Path::new("address.key"),
                Some(&absolute),
                Some(Path::new("carried.txt")),
                false,
            )
            .await
            .unwrap();
            return;
        }

        let dir = Fixture::new();
        let identity_path = dir.join(DEFAULT_KEY_FILE);
        Identity::create_new(&identity_path).await.unwrap();
        encrypt_key(
            &identity_path,
            "one line",
            KeyCost {
                memory_kib: 19_456,
                passes: 2,
                lanes: 1,
            },
        )
        .await
        .unwrap();
        let (_, expected) = key_in(&dir).await;
        let name = format!(
            "{}::one_piped_password_opens_relative_and_absolute_identity_paths",
            module_path!().split_once("::").unwrap().1
        );
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", &name, "--nocapture"])
            .current_dir(&dir.0)
            .env(CHILD, &identity_path)
            .env_remove("SHAAR_KEY_PASSWORD")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn child test");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"one line\n")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "child failed: stdout={}; stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("carried.txt")).unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn distinct_encrypted_identities_are_both_compared() {
        let dir = Fixture::new();
        let sibling = dir.join(DEFAULT_KEY_FILE);
        let custom = dir.join("custom.identity");
        Identity::create_new(&sibling).await.unwrap();
        Identity::create_new(&custom).await.unwrap();
        let password = "shared password";
        let candidate_path = dir.join("candidate.key");
        let seed = store::load_blocking(&custom).unwrap();
        store::create_new_blocking(&candidate_path, &seed).unwrap();
        for identity in [&sibling, &custom] {
            encrypt_key(
                identity,
                password,
                KeyCost {
                    memory_kib: 19_456,
                    passes: 2,
                    lanes: 1,
                },
            )
            .await
            .unwrap();
        }
        let out = dir.join("negative-control.txt");
        let result = export_with_reader(
            &candidate_path,
            Some(&custom),
            Some(&out),
            false,
            PasswordSources::new(Some(password.to_owned()), None),
            store::load_stored_opened,
        )
        .await
        .unwrap_err();
        assert!(result.contains("this is the identity key"));
        assert!(!out.exists());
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
