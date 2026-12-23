use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const SERVER: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn args(parts: &[&str]) -> Vec<String> {
    std::iter::once("shaar-client")
        .chain(parts.iter().copied())
        .map(str::to_owned)
        .collect()
}

fn parsed(parts: &[&str]) -> Invocation {
    match parse(args(parts)) {
        Ok(invocation) => invocation,
        Err(error) => panic!("{parts:?} must parse, got {error:?}"),
    }
}

fn refused(parts: &[&str]) -> ParseError {
    parse(args(parts)).expect_err("must be refused")
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::current_dir()
            .unwrap()
            .join("target/client-cli-fixtures")
            .join(format!(
                "{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn dir(&self) -> &str {
        self.0.to_str().unwrap()
    }

    fn client_dir(&self) -> PathBuf {
        self.0.join("client")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn run(parts: &[&str]) -> Result<Vec<String>, String> {
    execute(parsed(parts), "shaar-client").await
}

async fn run_as(program: &'static str, parts: &[&str]) -> Result<Vec<String>, String> {
    let arguments = std::iter::once(program.to_owned())
        .chain(parts.iter().map(|part| part.to_string()))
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
        "connect",
        "config",
        "key",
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
        &["--config", "client.ktav"],
        SERVER_ONLY,
        &["-x"],
        &["a", "b"],
    ] {
        assert!(!is_cli_invocation(&args(legacy)), "{legacy:?}");
    }
}

const SERVER_ONLY: &[&str] = &["d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"];

#[test]
fn subcommands_parse_into_typed_invocations() {
    let server: PeerKey = SERVER.parse().unwrap();
    assert_eq!(
        parsed(&["init", SERVER]),
        Invocation::Init {
            server,
            address: None,
            dir: None,
            private: false
        }
    );
    assert_eq!(
        parsed(&[
            "init",
            SERVER,
            "--address",
            "198.51.100.8:49152",
            "--dir",
            "d",
            "--private"
        ]),
        Invocation::Init {
            server,
            address: Some("198.51.100.8:49152".parse().unwrap()),
            dir: Some("d".into()),
            private: true
        }
    );
    assert_eq!(
        parsed(&["address", "--dir", "d"]),
        Invocation::Address(Place {
            config: None,
            dir: Some("d".into())
        })
    );
    assert_eq!(
        parsed(&["connect", "--config", "c.ktav"]),
        Invocation::Connect(Place {
            config: Some("c.ktav".into()),
            dir: None
        })
    );
    assert_eq!(parsed(&["connect"]), Invocation::Connect(Place::default()));
    assert_eq!(
        parsed(&["config", "--dir", "d", "set", "listen", "127.0.0.1:3000"]),
        Invocation::Config {
            place: Place {
                config: None,
                dir: Some("d".into())
            },
            action: ConfigAction::Set {
                key: "listen".to_owned(),
                value: "127.0.0.1:3000".to_owned()
            },
        }
    );
    assert_eq!(
        parsed(&["config", "network", "private"]),
        Invocation::Config {
            place: Place::default(),
            action: ConfigAction::Network(NetworkChoice::Private),
        }
    );
}

#[test]
fn refused_arguments_name_the_problem() {
    for bad in [
        &["init"][..],
        &["init", SERVER, "--config", "c"],
        &["connect", "--config", "c", "--dir", "d"],
        &["config"],
        &["config", "network", "maybe"],
        &["config", "unset"],
    ] {
        assert!(matches!(refused(bad), ParseError::Clap(_)), "{bad:?}");
    }
    for (bad, message) in [
        (
            &["init", "not-a-key"][..],
            "the server key is not a public key",
        ),
        (
            &["init", SERVER, "--address", "nowhere"],
            "--address is not an ip:port",
        ),
        (
            &["init", SERVER, "--private"],
            "a direct-only client needs --address <ip:port>",
        ),
    ] {
        match refused(bad) {
            ParseError::Value(text) => assert_eq!(text, message, "{bad:?}"),
            other => panic!("{bad:?}: {other:?}"),
        }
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

/// The display name the unified `shaar` binary passes for the Client role.
pub(super) const CLIENT_PROGRAM: &str = "shaar client";

#[test]
fn role_scoped_help_names_the_role_qualified_command() {
    for command in ["init", "address", "address-key", "config", "key"] {
        let arguments = [CLIENT_PROGRAM, command, "--help"]
            .map(str::to_owned)
            .into_iter();
        match parse_named(CLIENT_PROGRAM, arguments) {
            Err(ParseError::Clap(error)) => {
                assert_eq!(
                    error.kind(),
                    clap::error::ErrorKind::DisplayHelp,
                    "{command}"
                );
                let text = error.to_string();
                assert!(
                    text.contains(&format!("Usage: shaar client {command}")),
                    "{text}"
                );
            }
            other => panic!("{command}: expected help, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn init_pins_the_server_and_prints_the_key_to_give_it() {
    let fixture = Fixture::new();
    let lines = run(&["init", SERVER, "--dir", fixture.dir()])
        .await
        .unwrap();
    let own = lines
        .iter()
        .find_map(|line| line.strip_prefix("public_key="))
        .expect("the summary carries the client key");
    assert_eq!(own.len(), 64);
    assert!(lines.contains(&format!(
        "your public key for the server allowlist: public_key={own}"
    )));
    assert!(lines.contains(&format!("pinned server: public_key={SERVER} address=none")));
    assert!(lines.contains(&format!("on the Server run: shaar-server allow add {own}")));
    assert!(lines.contains(&"then run: shaar-client connect".to_owned()));
    let config = std::fs::read_to_string(fixture.client_dir().join("client.ktav")).unwrap();
    assert!(config.contains(SERVER));
    assert!(config.contains("network: {") && config.contains("tcp://ygg-pa.incognet.io:8883"));

    // The same key is reported by `address`, and a second init keeps the files.
    let address = run(&["address", "--dir", fixture.dir()]).await.unwrap();
    assert_eq!(address[0], format!("public_key={own}"));
    let again = run(&["init", SERVER, "--dir", fixture.dir()])
        .await
        .unwrap();
    assert!(again.iter().any(|line| line.starts_with("kept: ")));
    assert!(
        again
            .iter()
            .any(|line| line.contains("existing configuration was kept"))
    );
    assert_eq!(
        std::fs::read_to_string(fixture.client_dir().join("client.ktav")).unwrap(),
        config
    );
}

#[tokio::test]
async fn init_guidance_lines_name_the_invocation_program_exactly() {
    let server: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    for (program, prefix, server_prefix) in [
        ("shaar-client", "shaar-client", "shaar-server"),
        (CLIENT_PROGRAM, "shaar client", "shaar server"),
    ] {
        let fixture = Fixture::new();
        let lines = run_as(program, &["init", server, "--dir", fixture.dir()])
            .await
            .unwrap();
        let own = lines
            .iter()
            .find_map(|line| line.strip_prefix("public_key="))
            .expect("the summary carries the client key");
        assert!(lines.contains(&format!(
            "network: public DHT bootstrap hosts and Yggdrasil peers (switch with `{prefix} config network private`)"
        )));
        assert!(lines.contains(&format!(
            "on the Server run: {server_prefix} allow add {own}"
        )));
        assert!(lines.contains(&format!("then run: {prefix} connect")));
    }
}

#[test]
fn the_missing_config_message_names_the_invocation_program_exactly() {
    let path = std::path::Path::new("client.ktav");
    assert_eq!(
        crate::missing_config_message("shaar-client", path),
        "no configuration at client.ktav: run `shaar-client init <server-key>` first"
    );
    assert_eq!(
        crate::missing_config_message(CLIENT_PROGRAM, path),
        "no configuration at client.ktav: run `shaar client init <server-key>` first"
    );
}

#[tokio::test]
async fn a_private_init_needs_the_address_and_writes_a_direct_only_file() {
    let fixture = Fixture::new();
    let lines = run(&[
        "init",
        SERVER,
        "--address",
        "198.51.100.8:49152",
        "--private",
        "--dir",
        fixture.dir(),
    ])
    .await
    .unwrap();
    assert!(lines.contains(&format!(
        "pinned server: public_key={SERVER} address=198.51.100.8:49152"
    )));
    assert!(lines.contains(&"network: direct-only".to_owned()));
    let config = std::fs::read_to_string(fixture.client_dir().join("client.ktav")).unwrap();
    assert!(config.contains("server_address:: 198.51.100.8:49152"));
    assert!(!config.contains("network:"));
}

#[tokio::test]
async fn config_edits_the_file_of_the_chosen_place() {
    let fixture = Fixture::new();
    run(&["init", SERVER, "--dir", fixture.dir()])
        .await
        .unwrap();
    let checked = run(&["config", "check", "--dir", fixture.dir()])
        .await
        .unwrap();
    assert!(checked[0].starts_with("ok: "));
    let set = run(&[
        "config",
        "set",
        "listen",
        "127.0.0.1:3000",
        "--dir",
        fixture.dir(),
    ])
    .await
    .unwrap();
    assert!(set[0].starts_with("updated: "));
    let refused = run(&[
        "config",
        "set",
        "listen",
        "192.0.2.1:3000",
        "--dir",
        fixture.dir(),
    ])
    .await
    .unwrap_err();
    assert!(refused.contains("NotLoopback"), "{refused}");
    let private = run(&["config", "network", "private", "--dir", fixture.dir()])
        .await
        .unwrap();
    // A key-only client without network settings is a valid file but cannot connect;
    // the edit is refused only when the schema is broken, so the strict check is the gate.
    assert!(private[0].starts_with("updated: "), "{private:?}");
    let shown = run(&["config", "show", "--dir", fixture.dir()])
        .await
        .unwrap();
    // A later edit normalises the file, so the value may print as `listen: ...` or `listen:: ...`.
    assert!(
        shown
            .iter()
            .any(|line| line.starts_with("listen") && line.contains("127.0.0.1:3000"))
    );
    assert!(!shown.iter().any(|line| line.contains("network:")));
}

#[tokio::test]
async fn a_missing_file_is_reported_and_connect_is_not_an_administration_command() {
    let fixture = Fixture::new();
    let missing = run(&["address", "--config", "no-such.ktav"])
        .await
        .unwrap_err();
    assert!(missing.starts_with("configuration: "), "{missing}");
    let none = run(&["config", "show", "--dir", fixture.dir()])
        .await
        .unwrap_err();
    assert_eq!(none, "could not read the configuration");
    let error = execute(Invocation::Connect(Place::default()), "shaar-client")
        .await
        .unwrap_err();
    assert_eq!(error, "connect is not an administration command");
}

#[test]
fn key_subcommands_parse_and_never_take_the_text_from_an_argument() {
    assert_eq!(
        parsed(&["key", "export", "--out", "k.txt", "--dir", "d"]),
        Invocation::Key {
            place: Place {
                config: None,
                dir: Some("d".into())
            },
            command: KeyCommand::Export {
                out: Some("k.txt".into()),
                print_secret: false,
                passwords: key::PasswordArgs::default()
            }
        }
    );
    assert_eq!(
        parsed(&["key", "import", "--from", "k.txt"]),
        Invocation::Key {
            place: Place::default(),
            command: KeyCommand::Import {
                from: Some("k.txt".into())
            }
        }
    );
    assert_eq!(
        parsed(&["key", "public", "--dir", "d"]),
        Invocation::Address(Place {
            config: None,
            dir: Some("d".into())
        })
    );
    for bad in [
        &["key"][..],
        &["key", "import", "3mJr7AoUXx2Wqd"],
        &["key", "export", "--dir", "d", "--config", "c"],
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
        &["address-key", "import", "address.key", SENTINEL],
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
async fn an_address_key_text_becomes_a_new_key_file_and_other_texts_do_not() {
    let fixture = Fixture::new();
    let text = shaar::identity::AddressKey::generate().export_text();
    let from = fixture.0.join("address.txt");
    std::fs::write(&from, text.unwrap().as_bytes()).unwrap();
    let from = from.to_str().unwrap();
    let path = fixture.0.join("address.key");
    let path_text = path.to_str().unwrap();
    let import = ["address-key", "import", path_text, "--from", from];
    let lines = run(&import).await.unwrap();
    assert!(lines[0].starts_with("imported: "), "{lines:?}");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 32);
    let again = run(&import).await.unwrap_err();
    assert!(again.contains("not overwritten"), "{again}");
    // A text in place of the path is refused before the text is read.
    let text = shaar::identity::AddressKey::generate()
        .export_text()
        .unwrap();
    let missing = run(&["address-key", "import", &text, "--from", "no-such-file"])
        .await
        .unwrap_err();
    assert!(
        missing.contains("never taken from an argument"),
        "{missing}"
    );
    let identity = shaar::identity::Identity::generate().export_text();
    std::fs::write(from, identity.unwrap().as_bytes()).unwrap();
    std::fs::remove_file(&path).unwrap();
    let wrong = run(&import).await.unwrap_err();
    assert!(wrong.contains("different kind of key"), "{wrong}");
    assert!(!path.exists());
}

#[tokio::test]
async fn a_key_carried_to_another_device_is_kept_by_init() {
    let first = Fixture::new();
    let second = Fixture::new();
    run(&[
        "init",
        SERVER,
        "--dir",
        first.dir(),
        "--private",
        "--address",
        "127.0.0.1:9",
    ])
    .await
    .unwrap();
    let out = first.0.join("key.txt");
    let out = out.to_str().unwrap();
    run(&["key", "export", "--out", out, "--dir", first.dir()])
        .await
        .unwrap();
    run(&["key", "import", "--from", out, "--dir", second.dir()])
        .await
        .unwrap();
    let original = run(&["address", "--dir", first.dir()]).await.unwrap();
    assert_eq!(
        run(&["key", "public", "--dir", second.dir()])
            .await
            .unwrap(),
        original
    );
    // The new device is then initialised for the same Server: the carried key is kept.
    let init = run(&[
        "init",
        SERVER,
        "--dir",
        second.dir(),
        "--private",
        "--address",
        "127.0.0.1:9",
    ])
    .await
    .unwrap();
    assert!(
        init.iter().any(|line| line.contains(original[0].as_str())),
        "init names the carried key: {init:?}"
    );
    assert_eq!(
        run(&["address", "--dir", second.dir()]).await.unwrap(),
        original
    );
    let again = run(&["key", "import", "--from", out, "--dir", second.dir()])
        .await
        .unwrap_err();
    assert!(again.contains("not overwritten"), "{again}");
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
    run(&[
        "init",
        SERVER,
        "--dir",
        fixture.dir(),
        "--private",
        "--address",
        "127.0.0.1:9",
    ])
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
