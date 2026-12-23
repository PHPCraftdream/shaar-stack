use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const KEY_A: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn args(parts: &[&str]) -> Vec<OsString> {
    std::iter::once("shaar-server")
        .chain(parts.iter().copied())
        .map(OsString::from)
        .collect()
}

pub(super) fn parsed(parts: &[&str]) -> Invocation {
    match parse(args(parts)) {
        Ok(invocation) => invocation,
        Err(error) => panic!("{parts:?} must parse, got {error:?}"),
    }
}

pub(super) fn refused(parts: &[&str]) -> ParseError {
    parse(args(parts)).expect_err("must be refused")
}

pub(super) struct Fixture(PathBuf);

impl Fixture {
    pub(super) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::current_dir()
            .unwrap()
            .join("target/server-cli-fixtures")
            .join(format!(
                "{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub(super) fn dir(&self) -> &str {
        self.0.to_str().unwrap()
    }

    fn server_dir(&self) -> PathBuf {
        self.0.join("server")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) async fn run(parts: &[&str]) -> Result<Vec<String>, String> {
    run_as("shaar-server", parts).await
}

pub(super) async fn run_as(program: &'static str, parts: &[&str]) -> Result<Vec<String>, String> {
    let arguments = std::iter::once(program)
        .chain(parts.iter().copied())
        .map(OsString::from)
        .collect::<Vec<_>>();
    match parse_named(program, arguments) {
        Ok(invocation) => execute(invocation, program).await,
        Err(error) => panic!("{parts:?} must parse, got {error:?}"),
    }
}

#[test]
fn only_subcommands_help_and_version_select_the_cli_layer() {
    for first in [
        "init",
        "address",
        "address-key",
        "key",
        "allow",
        "config",
        "diag",
        "run",
        "help",
        "--help",
        "-h",
        "--version",
        "-V",
    ] {
        assert!(is_cli_invocation(&args(&[first])), "{first}");
    }
    for legacy in [
        &[][..],
        &["--config", "server.ktav"],
        &["127.0.0.1:8080"],
        &["-x"],
        &["a", "b"],
    ] {
        assert!(!is_cli_invocation(&args(legacy)), "{legacy:?}");
    }
}

#[test]
fn subcommands_parse_into_typed_invocations() {
    assert_eq!(
        parsed(&["init", "--dir", "d", "--private"]),
        Invocation::Init {
            dir: Some("d".into()),
            private: true
        }
    );
    assert_eq!(
        parsed(&["init"]),
        Invocation::Init {
            dir: None,
            private: false
        }
    );
    assert_eq!(
        parsed(&["address", "--config", "c.ktav"]),
        Invocation::Address(Place {
            config: Some("c.ktav".into()),
            dir: None
        })
    );
    assert_eq!(
        parsed(&["address-key", "new", "address.key"]),
        Invocation::AddressKey {
            path: "address.key".into()
        }
    );
    assert_eq!(
        parsed(&["run", "--dir", "d", "127.0.0.1:8080"]),
        Invocation::Run {
            place: Place {
                config: None,
                dir: Some("d".into())
            },
            target: Some("127.0.0.1:8080".to_owned()),
        }
    );
    assert_eq!(
        parsed(&["run"]),
        Invocation::Run {
            place: Place::default(),
            target: None
        }
    );
}

#[test]
fn place_arguments_may_come_before_or_after_the_action() {
    let key: PeerKey = KEY_A.parse().unwrap();
    let expected = Invocation::Allow {
        place: Place {
            config: None,
            dir: Some("d".into()),
        },
        action: AllowAction::Add(vec![key]),
    };
    assert_eq!(parsed(&["allow", "add", KEY_A, "--dir", "d"]), expected);
    assert_eq!(parsed(&["allow", "--dir", "d", "add", KEY_A]), expected);
    assert_eq!(
        parsed(&["allow", "list"]),
        Invocation::Allow {
            place: Place::default(),
            action: AllowAction::List
        }
    );
    assert_eq!(
        parsed(&["config", "set", "target", "127.0.0.1:8080", "--config", "c"]),
        Invocation::Config {
            place: Place {
                config: Some("c".into()),
                dir: None
            },
            action: ConfigAction::Set {
                key: "target".to_owned(),
                value: "127.0.0.1:8080".to_owned(),
            },
        }
    );
    for (word, choice) in [
        ("public", NetworkChoice::Public),
        ("private", NetworkChoice::Private),
    ] {
        assert_eq!(
            parsed(&["config", "network", word]),
            Invocation::Config {
                place: Place::default(),
                action: ConfigAction::Network(choice),
            }
        );
    }
    assert_eq!(
        parsed(&["config", "unset", "bind"]),
        Invocation::Config {
            place: Place::default(),
            action: ConfigAction::Unset {
                key: "bind".to_owned()
            },
        }
    );
}

#[test]
fn refused_arguments_name_the_problem() {
    for bad in [
        &["init", "--config", "c"][..],
        &["address", "--config", "c", "--dir", "d"],
        &["allow", "add"],
        &["allow"],
        &["config", "network", "maybe"],
        &["config", "set", "target"],
        &["address-key", "new"],
    ] {
        assert!(matches!(refused(bad), ParseError::Clap(_)), "{bad:?}");
    }
    match refused(&["allow", "add", KEY_A, "not-a-key"]) {
        ParseError::Value(message) => assert_eq!(message, "argument 2 is not a public key"),
        other => panic!("{other:?}"),
    }
    for (flag, kind) in [
        ("--help", clap::error::ErrorKind::DisplayHelp),
        ("--version", clap::error::ErrorKind::DisplayVersion),
    ] {
        match refused(&[flag]) {
            ParseError::Clap(error) => assert_eq!(error.kind(), kind, "{flag}"),
            other => panic!("{other:?}"),
        }
    }
}

/// The display name the unified `shaar` binary passes for the Server role.
pub(super) const SERVER_PROGRAM: &str = "shaar server";

#[test]
fn role_scoped_help_names_the_role_qualified_command() {
    for command in ["init", "address", "config", "key"] {
        let arguments = [SERVER_PROGRAM, command, "--help"]
            .map(OsString::from)
            .into_iter();
        match parse_named(SERVER_PROGRAM, arguments) {
            Err(ParseError::Clap(error)) => {
                assert_eq!(
                    error.kind(),
                    clap::error::ErrorKind::DisplayHelp,
                    "{command}"
                );
                let text = error.to_string();
                assert!(
                    text.contains(&format!("Usage: shaar server {command}")),
                    "{text}"
                );
            }
            other => panic!("{command}: expected help, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn init_creates_the_files_and_prints_the_address_forms() {
    let fixture = Fixture::new();
    let lines = run(&["init", "--dir", fixture.dir()]).await.unwrap();
    let public_key = lines
        .iter()
        .find_map(|line| line.strip_prefix("public_key="))
        .expect("the summary carries the public key");
    assert_eq!(public_key.len(), 64);
    assert!(lines.iter().any(|line| line.starts_with("peer_id=")));
    assert!(lines.iter().any(|line| line.starts_with("ygg_ip=")));
    assert!(lines.contains(&format!("clients connect with this address: {public_key}")));
    assert!(lines.contains(
        &"next step: shaar-server config set target 127.0.0.1:<port of the service to forward to>"
            .to_owned()
    ));
    let config = std::fs::read_to_string(fixture.server_dir().join("server.ktav")).unwrap();
    assert!(config.contains("network: {") && config.contains("dht.libtorrent.org"));
    assert!(fixture.server_dir().join("shaar.key").exists());
    assert!(fixture.server_dir().join("allowed.txt").exists());

    // A second init keeps everything, including the address.
    let again = run(&["init", "--dir", fixture.dir(), "--private"])
        .await
        .unwrap();
    assert!(again.iter().any(|line| line.starts_with("kept: ")));
    assert!(
        again
            .iter()
            .any(|line| line.contains("existing configuration was kept"))
    );
    assert_eq!(
        std::fs::read_to_string(fixture.server_dir().join("server.ktav")).unwrap(),
        config
    );
    let address = run(&["address", "--dir", fixture.dir()]).await.unwrap();
    assert_eq!(address[0], format!("public_key={public_key}"));
}

#[tokio::test]
async fn a_private_init_writes_a_direct_only_file() {
    let fixture = Fixture::new();
    let lines = run(&["init", "--dir", fixture.dir(), "--private"])
        .await
        .unwrap();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("network: direct-only"))
    );
    let config = std::fs::read_to_string(fixture.server_dir().join("server.ktav")).unwrap();
    assert!(!config.contains("network:"));
}

#[tokio::test]
async fn allow_and_config_edit_the_files_of_the_chosen_place() {
    let fixture = Fixture::new();
    run(&["init", "--dir", fixture.dir(), "--private"])
        .await
        .unwrap();
    let listed = run(&["allow", "list", "--dir", fixture.dir()])
        .await
        .unwrap();
    assert_eq!(listed, ["clients=0"]);
    let added = run(&["allow", "add", KEY_A, "--dir", fixture.dir()])
        .await
        .unwrap();
    assert_eq!(added[0], format!("added: {KEY_A}"));
    let listed = run(&["allow", "list", "--dir", fixture.dir()])
        .await
        .unwrap();
    assert_eq!(listed, [KEY_A.to_owned(), "clients=1".to_owned()]);
    let removed = run(&["allow", "remove", KEY_A, "--dir", fixture.dir()])
        .await
        .unwrap();
    assert_eq!(removed[0], format!("removed: {KEY_A}"));

    let before = run(&["config", "check", "--dir", fixture.dir()])
        .await
        .unwrap_err();
    assert!(before.contains("target"), "{before}");
    let set = run(&[
        "config",
        "set",
        "target",
        "127.0.0.1:8080",
        "--dir",
        fixture.dir(),
    ])
    .await
    .unwrap();
    assert!(set[0].starts_with("updated: "));
    let checked = run(&["config", "check", "--dir", fixture.dir()])
        .await
        .unwrap();
    assert!(checked[0].starts_with("ok: "));
    let network = run(&["config", "network", "public", "--dir", fixture.dir()])
        .await
        .unwrap();
    assert!(network[0].starts_with("updated: "));
    let shown = run(&["config", "show", "--dir", fixture.dir()])
        .await
        .unwrap();
    // A later edit normalises the file, so the value may print as `target: ...` or `target:: ...`.
    assert!(
        shown
            .iter()
            .any(|line| line.starts_with("target") && line.contains("127.0.0.1:8080"))
    );
    assert!(shown.iter().any(|line| line.contains("dht.libtorrent.org")));
}

#[tokio::test]
async fn explicit_config_paths_find_the_key_and_the_allowlist_they_name() {
    let fixture = Fixture::new();
    run(&["init", "--dir", fixture.dir(), "--private"])
        .await
        .unwrap();
    let config = fixture.server_dir().join("server.ktav");
    let config = config.to_str().unwrap();
    let address = run(&["address", "--config", config]).await.unwrap();
    assert!(address[0].starts_with("public_key="));
    let added = run(&["allow", "add", KEY_A, "--config", config])
        .await
        .unwrap();
    assert_eq!(added[0], format!("added: {KEY_A}"));
    let missing = run(&["address", "--config", "no-such-file.ktav"])
        .await
        .unwrap_err();
    assert!(missing.starts_with("configuration: "), "{missing}");
}

#[tokio::test]
async fn address_key_new_creates_a_key_and_never_overwrites() {
    let fixture = Fixture::new();
    let path = fixture.0.join("address.key");
    let path = path.to_str().unwrap().to_owned();
    let lines = run(&["address-key", "new", &path]).await.unwrap();
    assert_eq!(lines[0], format!("created: {path}"));
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 32);
    let again = run(&["address-key", "new", &path]).await.unwrap_err();
    assert!(again.starts_with("address key: "), "{again}");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 32);
    let export = ["address-key", "export", &path, "--print-secret", "--dir"];
    let shown = run(&[&export[..], &[fixture.dir()]].concat()).await;
    assert_eq!(shown.unwrap().len(), 1);
}

#[tokio::test]
async fn run_is_not_an_administration_command() {
    let error = execute(
        Invocation::Run {
            place: Place::default(),
            target: None,
        },
        "shaar-server",
    )
    .await
    .unwrap_err();
    assert_eq!(error, "run is not an administration command");
}

#[test]
fn key_subcommands_parse_and_never_take_the_text_from_an_argument() {
    let place = |dir: Option<&str>| Place {
        config: None,
        dir: dir.map(Into::into),
    };
    assert_eq!(
        parsed(&[
            "key",
            "export",
            "--out",
            "k.txt",
            "--print-secret",
            "--dir",
            "d"
        ]),
        Invocation::Key {
            place: place(Some("d")),
            command: KeyCommand::Export {
                out: Some("k.txt".into()),
                print_secret: true,
                passwords: key::PasswordArgs::default()
            }
        }
    );
    assert_eq!(
        parsed(&["key", "export"]),
        Invocation::Key {
            place: place(None),
            command: KeyCommand::Export {
                out: None,
                print_secret: false,
                passwords: key::PasswordArgs::default()
            }
        }
    );
    assert_eq!(
        parsed(&["key", "import", "--from", "k.txt"]),
        Invocation::Key {
            place: place(None),
            command: KeyCommand::Import {
                from: Some("k.txt".into())
            }
        }
    );
    assert_eq!(
        parsed(&["key", "import"]),
        Invocation::Key {
            place: place(None),
            command: KeyCommand::Import { from: None }
        }
    );
    assert_eq!(
        parsed(&["key", "public", "--config", "c.ktav"]),
        Invocation::Address(Place {
            config: Some("c.ktav".into()),
            dir: None
        })
    );
    for bad in [
        &["key"][..],
        &["key", "import", "3mJr7AoUXx2Wqd"],
        &["key", "export", "--secret", "x"],
    ] {
        assert!(matches!(refused(bad), ParseError::Clap(_)), "{bad:?}");
    }
}

#[test]
fn a_positional_key_text_operand_is_redacted() {
    const SENTINEL: &str = "SECRETOPERANDSENTINELXYZ123";
    const HINT: &str = "it is never taken from an argument";
    for parts in [
        &["key", "import", SENTINEL][..],
        &["key", "export", SENTINEL],
        &["address-key", "export", "address.key", SENTINEL],
    ] {
        match refused(parts) {
            ParseError::Clap(error) => {
                assert_eq!(
                    error.kind(),
                    clap::error::ErrorKind::UnknownArgument,
                    "{parts:?}"
                );
                assert_eq!(error.exit_code(), 2, "{parts:?}");
                let rendered = error.to_string();
                assert!(!rendered.contains(SENTINEL), "{parts:?}: {rendered}");
                assert!(rendered.contains(HINT), "{parts:?}: {rendered}");
            }
            other => panic!("{parts:?}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_key_moves_between_two_data_directories_and_is_never_overwritten() {
    let first = Fixture::new();
    let second = Fixture::new();
    run(&["init", "--dir", first.dir(), "--private"])
        .await
        .unwrap();
    let refused = run(&["key", "export", "--dir", first.dir()])
        .await
        .unwrap_err();
    assert!(refused.contains("--print-secret"), "{refused}");
    let out = first.0.join("key.txt");
    let out = out.to_str().unwrap();
    let written = run(&["key", "export", "--out", out, "--dir", first.dir()])
        .await
        .unwrap();
    assert!(written[0].starts_with("written: "), "{written:?}");
    run(&["key", "import", "--from", out, "--dir", second.dir()])
        .await
        .unwrap();
    let original = run(&["address", "--dir", first.dir()]).await.unwrap();
    assert_eq!(
        run(&["key", "public", "--dir", second.dir()])
            .await
            .unwrap(),
        original,
        "key public prints what address prints"
    );
    assert_eq!(
        run(&["address", "--dir", second.dir()]).await.unwrap(),
        original
    );
    let again = run(&["key", "import", "--from", out, "--dir", second.dir()])
        .await
        .unwrap_err();
    assert!(again.contains("not overwritten"), "{again}");
    let shown = run(&["key", "export", "--print-secret", "--dir", first.dir()])
        .await
        .unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0], std::fs::read_to_string(out).unwrap());
}

#[test]
fn encryption_commands_parse_with_their_costs_and_passwords() {
    let given = |password: Option<&str>, file: Option<&str>| key::PasswordArgs {
        password: password.map(str::to_owned),
        file: file.map(Into::into),
    };
    assert_eq!(
        parsed(&[
            "key",
            "encrypt",
            "--memory-kib",
            "8",
            "--passes",
            "1",
            "--password",
            "pw"
        ]),
        Invocation::Key {
            place: Place::default(),
            command: KeyCommand::Encrypt {
                cost: key::CostArgs {
                    memory_kib: Some(8),
                    passes: Some(1)
                },
                passwords: given(Some("pw"), None)
            }
        }
    );
    assert_eq!(
        parsed(&["key", "decrypt", "--password-file", "p.txt"]),
        Invocation::Key {
            place: Place::default(),
            command: KeyCommand::Decrypt {
                passwords: given(None, Some("p.txt"))
            }
        }
    );
    assert_eq!(
        parsed(&[
            "key",
            "password",
            "--password",
            "old",
            "--new-password",
            "new"
        ]),
        Invocation::Key {
            place: Place::default(),
            command: KeyCommand::Password {
                cost: key::CostArgs::default(),
                passwords: given(Some("old"), None),
                new_password: given(Some("new"), None)
            }
        }
    );
    let shown = format!("{:?}", parsed(&["key", "decrypt", "--password", "hunter2"]));
    assert!(!shown.contains("hunter2"), "{shown}");
    for bad in [
        &["key", "encrypt", "--passes", "many"][..],
        &["key", "encrypt", "extra"],
    ] {
        assert!(matches!(refused(bad), ParseError::Clap(_)), "{bad:?}");
    }
}

/// The arguments with the data directory and a tiny cost, so that a debug build stays fast.
fn with_cost<'a>(dir: &'a str, parts: &[&'a str]) -> Vec<&'a str> {
    let mut all = parts.to_vec();
    all.extend(["--dir", dir, "--memory-kib", "8", "--passes", "1"]);
    all
}

#[tokio::test]
async fn a_key_is_encrypted_opened_changed_and_made_plain_again() {
    let fixture = Fixture::new();
    run(&["init", "--dir", fixture.dir(), "--private"])
        .await
        .unwrap();
    let dir = fixture.dir();
    let plain = run(&["key", "export", "--print-secret", "--dir", dir])
        .await
        .unwrap();
    let encrypted = run(&with_cost(dir, &["key", "encrypt", "--password", "one"]))
        .await
        .unwrap();
    assert!(encrypted[0].starts_with("encrypted: "), "{encrypted:?}");
    let export = |password: &'static str| async move {
        run(&[
            "key",
            "export",
            "--print-secret",
            "--password",
            password,
            "--dir",
            dir,
        ])
        .await
    };
    assert_eq!(export("one").await.unwrap(), plain);
    let wrong = export("wrong").await.unwrap_err();
    assert!(wrong.contains("wrong password"), "{wrong}");
    let again = run(&with_cost(dir, &["key", "encrypt", "--password", "one"]))
        .await
        .unwrap_err();
    assert!(again.contains("already encrypted"), "{again}");
    run(&with_cost(
        dir,
        &[
            "key",
            "password",
            "--password",
            "one",
            "--new-password",
            "two",
        ],
    ))
    .await
    .unwrap();
    assert!(export("one").await.is_err());
    assert_eq!(export("two").await.unwrap(), plain);
    let decrypted = run(&["key", "decrypt", "--password", "two", "--dir", dir])
        .await
        .unwrap();
    assert!(decrypted[0].starts_with("decrypted: "), "{decrypted:?}");
    assert_eq!(
        run(&["key", "export", "--print-secret", "--dir", dir])
            .await
            .unwrap(),
        plain
    );
}
