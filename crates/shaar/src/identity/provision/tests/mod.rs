#![forbid(unsafe_code)]
use super::*;
use crate::config::{ClientConfig, ClientOverrides, ServerConfig, ServerOverrides};
use crate::identity::Identity;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

mod encrypted;
mod pins;

struct FixtureDir(PathBuf);

impl FixtureDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::current_dir()
            .expect("current directory")
            .join("target/identity-provision-fixtures");
        std::fs::create_dir_all(&base).expect("fixture parent");
        for _ in 0..64 {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("{}-{id}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("fixture directory: {err}"),
            }
        }
        panic!("fixture namespace exhausted");
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn server_config_text_round_trips_with_target_missing() {
    let dir = FixtureDir::new();
    let paths = ProvisionPaths {
        dir: dir.0.clone(),
        config: dir.0.join("server.ktav"),
        key: dir.0.join("shaar.key"),
        allowlist: Some(dir.0.join("allowed.txt")),
    };
    let text = server_config_text(&paths).expect("valid server paths");
    let err = ServerConfig::from_text(&text, &ServerOverrides::default()).unwrap_err();
    assert!(
        matches!(
            err,
            crate::config::ConfigError::Validation {
                field: "target",
                kind: crate::config::ValidationKind::MissingRequired
            }
        ),
        "unexpected error: {err}"
    );
    let text = format!("target: 127.0.0.1:8080\n{text}");
    let cfg = ServerConfig::from_text(&text, &ServerOverrides::default()).expect("server config");
    assert_eq!(cfg.identity_key_file(), Some(paths.key.as_path()));
    assert_eq!(cfg.allowlist_file(), paths.allowlist.as_deref());
}

#[test]
fn client_config_text_round_trips_with_server_fields() {
    let dir = FixtureDir::new();
    let paths = ProvisionPaths {
        dir: dir.0.clone(),
        config: dir.0.join("client.ktav"),
        key: dir.0.join("shaar.key"),
        allowlist: None,
    };
    let server_key = hex(&Identity::from_seed([7; 32]).public_key_bytes());
    let text = client_config_text(&paths, Some(server_key.as_str()), Some("127.0.0.1:9"))
        .expect("valid client paths");
    let cfg = ClientConfig::from_text(&text, &ClientOverrides::default()).expect("client config");
    assert_eq!(
        cfg.server_key_bytes(),
        &Identity::from_seed([7; 32]).public_key_bytes()
    );
    let addr: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert_eq!(cfg.server_address(), Some(addr));
    assert_eq!(cfg.key_file(), paths.key.as_path());

    let bare = client_config_text(&paths, None, None).expect("valid client paths");
    let err = ClientConfig::from_text(&bare, &ClientOverrides::default()).unwrap_err();
    assert!(
        matches!(
            err,
            crate::config::ConfigError::Validation {
                field: "server",
                kind: crate::config::ValidationKind::MissingRequired
            }
        ),
        "unexpected error: {err}"
    );
}

#[test]
fn digit_only_server_key_stays_a_ktav_string() {
    #[derive(serde::Deserialize)]
    struct Probe {
        server: Option<String>,
    }
    let dir = FixtureDir::new();
    let paths = ProvisionPaths {
        dir: dir.0.clone(),
        config: dir.0.join("client.ktav"),
        key: dir.0.join("shaar.key"),
        allowlist: None,
    };
    // 64 ones are a valid public key (a point of the curve), so the generator accepts them.
    let digits: String = "1".repeat(64);
    let text = client_config_text(&paths, Some(digits.as_str()), None).expect("valid client paths");
    let probe: Probe = ktav::from_str(&text).expect("ktav parse");
    assert_eq!(probe.server.as_deref(), Some(digits.as_str()));
}

#[tokio::test]
async fn provision_is_idempotent_and_never_rewrites() {
    let dir = FixtureDir::new();
    let first = provision(Role::Server, &dir.0, None, None)
        .await
        .expect("first provision");
    let r = &first.report;
    assert_eq!(r.dir, FileState::Created);
    assert_eq!(r.config, FileState::Created);
    assert_eq!(r.key, FileState::Created);
    assert_eq!(r.allowlist, Some(FileState::Created));
    assert!(r.paths.config.exists());
    assert!(r.paths.key.exists());
    assert!(r.paths.allowlist.as_deref().unwrap().exists());
    let loaded = Identity::load(r.paths.key.clone())
        .await
        .expect("reload key");
    assert_eq!(loaded.public_key_bytes(), first.identity.public_key_bytes());

    let config_bytes = std::fs::read(&r.paths.config).unwrap();
    let second = provision(Role::Server, &dir.0, None, None)
        .await
        .expect("second provision");
    let r2 = &second.report;
    assert_eq!(r2.dir, FileState::Kept);
    assert_eq!(r2.config, FileState::Kept);
    assert_eq!(r2.key, FileState::Kept);
    assert_eq!(r2.allowlist, Some(FileState::Kept));
    assert_eq!(std::fs::read(&r2.paths.config).unwrap(), config_bytes);
    assert_eq!(
        second.identity.public_key_bytes(),
        first.identity.public_key_bytes()
    );
}

#[tokio::test]
async fn provision_never_overwrites_existing_config_and_allowlist() {
    let dir = FixtureDir::new();
    let role_dir = role_dir(&dir.0, Role::Server);
    std::fs::create_dir_all(&role_dir).unwrap();
    std::fs::write(role_dir.join("server.ktav"), b"sentinel\n").unwrap();
    std::fs::write(role_dir.join("allowed.txt"), b"# x\n").unwrap();
    let p = provision(Role::Server, &dir.0, None, None)
        .await
        .expect("provision");
    assert_eq!(p.report.config, FileState::Kept);
    assert_eq!(p.report.allowlist, Some(FileState::Kept));
    assert_eq!(
        std::fs::read(role_dir.join("server.ktav")).unwrap(),
        b"sentinel\n"
    );
    assert_eq!(
        std::fs::read(role_dir.join("allowed.txt")).unwrap(),
        b"# x\n"
    );
}

#[tokio::test]
async fn provision_keeps_a_pre_existing_key() {
    let dir = FixtureDir::new();
    let role_dir = role_dir(&dir.0, Role::Server);
    std::fs::create_dir_all(&role_dir).unwrap();
    let key_path = role_dir.join("shaar.key");
    let existing = Identity::create_new(&key_path).await.expect("seed key");
    let p = provision(Role::Server, &dir.0, None, None)
        .await
        .expect("provision");
    assert_eq!(p.report.key, FileState::Kept);
    assert_eq!(p.identity.public_key_bytes(), existing.public_key_bytes());
}

#[tokio::test]
async fn client_provision_has_no_allowlist_file() {
    let dir = FixtureDir::new();
    let p = provision(Role::Client, &dir.0, None, None)
        .await
        .expect("client provision");
    assert!(p.report.allowlist.is_none());
    assert!(p.report.paths.allowlist.is_none());
    assert!(p.report.paths.config.exists());
    assert!(p.report.paths.key.exists());
    assert!(!role_dir(&dir.0, Role::Client).join("allowed.txt").exists());
}

#[test]
fn resolve_data_dir_rules_are_platform_exact() {
    let os = |v: &str| Some(std::ffi::OsString::from(v));
    #[cfg(windows)]
    {
        assert_eq!(
            resolve_data_dir(|name| match name {
                "LOCALAPPDATA" => os("C:/u/AppData/Local"),
                "APPDATA" => os("C:/u/AppData/Roaming"),
                _ => None,
            })
            .unwrap(),
            PathBuf::from("C:/u/AppData/Local").join("shaar"),
            "LOCALAPPDATA wins even when APPDATA is also set"
        );
        assert!(matches!(
            resolve_data_dir(|name| if name == "APPDATA" {
                os("C:/u/AppData/Roaming")
            } else {
                None
            }),
            Err(ProvisionError::MissingEnv("LOCALAPPDATA"))
        ));
        assert!(matches!(
            resolve_data_dir(|name| match name {
                "LOCALAPPDATA" => os(""),
                "APPDATA" => os("C:/u/AppData/Roaming"),
                _ => None,
            }),
            Err(ProvisionError::MissingEnv("LOCALAPPDATA"))
        ));
        let missing = resolve_data_dir(|name| {
            if name == "APPDATA" {
                os("C:/u/AppData/Roaming")
            } else {
                None
            }
        })
        .unwrap_err();
        assert_eq!(
            missing.to_string(),
            "no per-user data directory: set LOCALAPPDATA"
        );
    }
    #[cfg(not(windows))]
    {
        assert_eq!(
            resolve_data_dir(|name| {
                match name {
                    "XDG_DATA_HOME" => os("/tmp/data"),
                    "HOME" => os("/home/u"),
                    _ => None,
                }
            })
            .unwrap(),
            PathBuf::from("/tmp/data").join("shaar"),
            "absolute XDG_DATA_HOME wins"
        );
        assert_eq!(
            resolve_data_dir(|name| {
                match name {
                    "XDG_DATA_HOME" => os("relative/path"),
                    "HOME" => os("/home/u"),
                    _ => None,
                }
            })
            .unwrap(),
            PathBuf::from("/home/u").join(".local/share/shaar"),
            "relative XDG_DATA_HOME is ignored per the XDG spec"
        );
        assert_eq!(
            resolve_data_dir(|name| {
                match name {
                    "XDG_DATA_HOME" => os(""),
                    "HOME" => os("/home/u"),
                    _ => None,
                }
            })
            .unwrap(),
            PathBuf::from("/home/u").join(".local/share/shaar"),
            "empty XDG_DATA_HOME counts as unset"
        );
        assert!(matches!(
            resolve_data_dir(|_| None),
            Err(ProvisionError::MissingEnv("HOME"))
        ));
    }
}

#[test]
fn first_run_summary_lines_are_exact() {
    let dir = FixtureDir::new();
    let paths = ProvisionPaths {
        dir: dir.0.join("server"),
        config: dir.0.join("server").join("server.ktav"),
        key: dir.0.join("server").join("shaar.key"),
        allowlist: Some(dir.0.join("server").join("allowed.txt")),
    };
    let report = ProvisionReport {
        paths: paths.clone(),
        dir: FileState::Created,
        config: FileState::Created,
        key: FileState::Kept,
        allowlist: Some(FileState::Created),
    };
    let identity = Identity::from_seed([7; 32]);
    let expected = vec![
        format!(
            "first run data directory: {} (created)",
            paths.dir.to_string_lossy()
        ),
        format!("created: {}", paths.config.to_string_lossy()),
        format!("kept: {}", paths.key.to_string_lossy()),
        format!(
            "created: {}",
            paths.allowlist.as_deref().unwrap().to_string_lossy()
        ),
        format!("public_key={}", hex(&identity.public_key_bytes())),
    ];
    assert_eq!(
        first_run_summary_lines(Role::Server, &report, &identity),
        expected
    );
    let reused = ProvisionReport {
        dir: FileState::Kept,
        ..report
    };
    assert_eq!(
        first_run_summary_lines(Role::Server, &reused, &identity)[0],
        format!(
            "first run data directory: {} (reused)",
            paths.dir.to_string_lossy()
        )
    );
}

#[test]
fn path_as_config_value_rejects_bad_paths() {
    assert!(matches!(
        path_as_config_value(Path::new("a\nb")),
        Err(ProvisionError::PathControlChars)
    ));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bad = Path::new(std::ffi::OsStr::from_bytes(b"bad\xffpath"));
        assert!(matches!(
            path_as_config_value(bad),
            Err(ProvisionError::PathNotUtf8)
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let bad = std::ffi::OsString::from_wide(&[0xD800]);
        assert!(matches!(
            path_as_config_value(Path::new(&bad)),
            Err(ProvisionError::PathNotUtf8)
        ));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_role_dir_mode_is_0o700_and_never_fixed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = FixtureDir::new();
    let p = provision(Role::Server, &dir.0, None, None)
        .await
        .expect("provision");
    let mode = std::fs::metadata(&p.report.paths.dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    // A pre-existing loose directory is reused WITHOUT chmod.
    let dir2 = FixtureDir::new();
    let role = role_dir(&dir2.0, Role::Server);
    std::fs::create_dir_all(&role).unwrap();
    std::fs::set_permissions(&role, std::fs::Permissions::from_mode(0o755)).unwrap();
    provision(Role::Server, &dir2.0, None, None)
        .await
        .expect("provision kept");
    let mode = std::fs::metadata(&role).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o755,
        "existing directory permissions must not change"
    );
}

#[test]
fn allowlist_template_lines_are_all_comments_and_empty_list_is_valid() {
    for line in allowlist_template_text().lines() {
        assert!(!line.trim().is_empty(), "no blank lines in template");
        assert!(
            line.starts_with('#'),
            "template line must be a comment: {line}"
        );
    }
    assert!(crate::network::Allowlist::new(&[]).is_ok());
}

fn unrepresentable_key_path() -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(b"bad\xffSENTINEL"))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_wide(&[
            b'b' as u16,
            b'a' as u16,
            b'd' as u16,
            0xD800,
            b'S' as u16,
            b'E' as u16,
            b'N' as u16,
            b'T' as u16,
            b'I' as u16,
            b'N' as u16,
            b'E' as u16,
            b'L' as u16,
        ]))
    }
}

fn assert_unrepresentable(err: &crate::config::ConfigError, field: &'static str) {
    assert!(
        matches!(
            err,
            crate::config::ConfigError::Validation {
                field: got,
                kind: crate::config::ValidationKind::UnrepresentablePath
            } if *got == field
        ),
        "unexpected error: {err}"
    );
    let display = err.to_string();
    let debug = format!("{err:?}");
    for text in [display.as_str(), debug.as_str()] {
        assert!(text.contains(field), "field missing from: {text}");
        // Redaction: no readable part of the rejected path may appear.
        assert!(!text.contains("bad"), "leaked path in: {text}");
        assert!(!text.contains("SENTINEL"), "leaked path in: {text}");
        #[cfg(windows)]
        {
            assert!(
                !text.contains('\u{FFFD}'),
                "leaked lossy path text in: {text}"
            );
        }
    }
}

#[test]
fn server_config_text_rejects_non_utf8_key_path() {
    let paths = ProvisionPaths {
        dir: PathBuf::from("dir"),
        config: PathBuf::from("dir/server.ktav"),
        key: unrepresentable_key_path(),
        allowlist: Some(PathBuf::from("dir/allowed.txt")),
    };
    let err = server_config_text(&paths).unwrap_err();
    assert_unrepresentable(&err, "key_file");
}

#[test]
fn server_config_text_rejects_control_char_key_path() {
    let paths = ProvisionPaths {
        dir: PathBuf::from("dir"),
        config: PathBuf::from("dir/server.ktav"),
        key: PathBuf::from("bad\nSENTINEL"),
        allowlist: Some(PathBuf::from("dir/allowed.txt")),
    };
    let err = server_config_text(&paths).unwrap_err();
    assert_unrepresentable(&err, "key_file");
    let display = err.to_string();
    assert!(!display.contains('\n'));
    assert!(!format!("{err:?}").contains('\n'));
}

#[test]
fn client_config_text_rejects_unrepresentable_key_path() {
    let paths = ProvisionPaths {
        dir: PathBuf::from("dir"),
        config: PathBuf::from("dir/client.ktav"),
        key: unrepresentable_key_path(),
        allowlist: None,
    };
    let err = client_config_text(&paths, None, None).unwrap_err();
    assert_unrepresentable(&err, "key_file");
}

#[test]
fn server_config_text_requires_allowlist_path() {
    let paths = ProvisionPaths {
        dir: PathBuf::from("dir"),
        config: PathBuf::from("dir/server.ktav"),
        key: PathBuf::from("dir/shaar.key"),
        allowlist: None,
    };
    let err = server_config_text(&paths).unwrap_err();
    assert!(
        matches!(
            err,
            crate::config::ConfigError::Validation {
                field: "allowlist_path",
                kind: crate::config::ValidationKind::MissingRequired
            }
        ),
        "unexpected error: {err}"
    );
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(display.contains("allowlist_path"));
    assert!(debug.contains("allowlist_path"));
    assert!(!display.contains("shaar.key"));
    assert!(!debug.contains("shaar.key"));
}

#[test]
fn config_text_accepts_empty_and_relative_paths() {
    // Both are Ok today by `path_as_config_value`'s rules; no rejection is
    // invented here.
    let paths = ProvisionPaths {
        dir: PathBuf::from("dir"),
        config: PathBuf::from("dir/server.ktav"),
        key: PathBuf::from(""),
        allowlist: Some(PathBuf::from("relative/allowed.txt")),
    };
    let text = server_config_text(&paths).expect("empty and relative paths accepted");
    assert!(text.contains("key_file:: \n"));
    assert!(text.contains("allowlist_path:: relative/allowed.txt"));
    let client_paths = ProvisionPaths {
        allowlist: None,
        key: PathBuf::from(""),
        ..paths
    };
    assert!(client_config_text(&client_paths, None, None).is_ok());
}

#[tokio::test]
async fn provision_with_bad_base_path_creates_nothing() {
    let dir = FixtureDir::new();
    // A control character in the base path is rejected on the directory path first,
    // as before, and before any filesystem side effect.
    let base = dir.0.join("bad\nbase");
    let err = provision(Role::Server, &base, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ProvisionError::PathControlChars),
        "unexpected error: {err}"
    );
    // Neither Display nor Debug may leak the (newline-containing) path.
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(!display.contains("bad"), "display leaks path: {display}");
    assert!(!debug.contains("bad"), "debug leaks path: {debug}");
    assert!(!display.contains('\n'), "display has newline: {display:?}");
    assert!(!debug.contains('\n'), "debug has newline: {debug:?}");
    assert!(!role_dir(&base, Role::Server).exists());
    assert!(!dir.0.join("server").join("shaar.key").exists());
    assert!(!dir.0.join("server").join("server.ktav").exists());
    // The temp fixture parent itself must stay empty: no child of any name.
    assert!(
        std::fs::read_dir(&dir.0).unwrap().next().is_none(),
        "fixture parent dir unexpectedly non-empty"
    );
}

#[tokio::test]
async fn a_failed_config_write_leaves_no_file_and_spares_an_existing_one() {
    let dir = FixtureDir::new();
    let path = dir.0.join("server.ktav");
    let half = |mut file: tokio::fs::File| async move {
        file.write_all(b"half").await.unwrap();
        file.flush().await.unwrap();
        Err::<(), _>(ProvisionError::Io {
            context: "write config file",
            source: std::io::Error::other("no space"),
        })
    };
    create_filled(path.clone(), half).await.unwrap_err();
    assert!(!path.exists(), "the half-written file is removed");

    let written = write_if_missing(path.clone(), "whole\n").await;
    assert!(matches!(written, Ok(FileState::Created)));
    let kept = create_filled(path.clone(), half).await;
    assert!(matches!(kept, Ok(FileState::Kept)));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "whole\n");
}
