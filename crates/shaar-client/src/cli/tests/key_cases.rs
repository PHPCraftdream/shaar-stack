//! The `key` commands and the encrypted key file.

use super::*;

#[test]
fn key_encrypt_help_states_the_write_minimums() {
    let ParseError::Clap(help) = refused(&["key", "encrypt", "--help"]) else {
        panic!("expected command help");
    };
    let help = help.to_string();
    assert!(help.contains("minimum 19456,"));
    assert!(help.contains("minimum 2,"));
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
                plain: false,
                passwords: key::PasswordArgs::default()
            }
        }
    );
    assert_eq!(
        parsed(&["key", "import", "--from", "k.txt"]),
        Invocation::Key {
            place: Place::default(),
            command: KeyCommand::Import {
                from: Some("k.txt".into()),
                form: shaar::identity::ImportForm::AsExported,
                passwords: key::PasswordArgs::default()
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
    run(&[
        "key",
        "export",
        "--plain",
        "--out",
        out,
        "--dir",
        first.dir(),
    ])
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
    let given = |password: Option<&str>, file: Option<&str>| {
        key::PasswordArgs::new(password.map(str::to_owned), file.map(Into::into))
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
    all.extend(["--dir", dir, "--memory-kib", "19456", "--passes", "2"]);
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
    let plain = run(&["key", "export", "--plain", "--dir", dir])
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
            "--plain",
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
        run(&["key", "export", "--plain", "--dir", dir])
            .await
            .unwrap(),
        plain
    );
}

/// An owner-only password file: the text export of a fresh address key.
async fn password_file(dir: &std::path::Path) -> String {
    let key = shaar::identity::AddressKey::generate();
    let text = key.export_text().unwrap();
    let source = dir.join("password.key");
    shaar::identity::import_address_key(&source, &text)
        .await
        .unwrap();
    let out = dir.join("password.txt");
    shaar::identity::export_address_key(&source, None, Some(&out), false)
        .await
        .unwrap();
    out.to_str().unwrap().to_owned()
}

fn assert_sealed(bytes: &[u8]) {
    assert_eq!(bytes.len(), 94);
    assert!(bytes.starts_with(b"SHAARKEY"));
}

const INIT: &[&str] = &["init", SERVER, "--private", "--address", "127.0.0.1:9"];

#[tokio::test]
async fn init_encrypt_creates_an_encrypted_key_and_keeps_an_existing_file() {
    let fixture = Fixture::new();
    let password = password_file(&fixture.0).await;
    let tail = [
        "--encrypt",
        "--password-file",
        &password,
        "--dir",
        fixture.dir(),
    ];
    let init = [INIT, &tail].concat();
    run(&init).await.unwrap();
    let key = fixture.client_dir().join("shaar.key");
    let sealed = std::fs::read(&key).unwrap();
    assert_sealed(&sealed);
    let locked = shaar::identity::Identity::load(&key).await.unwrap_err();
    assert!(
        matches!(locked, shaar::identity::IdentityError::PasswordRequired),
        "{locked}"
    );
    let again = run(&init).await.unwrap();
    assert!(again.iter().any(|line| line.starts_with("kept: ")));
    assert_eq!(std::fs::read(&key).unwrap(), sealed);
    let decrypt = [
        "key",
        "decrypt",
        "--password-file",
        &password,
        "--dir",
        fixture.dir(),
    ];
    run(&decrypt).await.unwrap();
    let seed = std::fs::read(&key).unwrap();
    assert_eq!(seed.len(), 32);
    assert!(!sealed.windows(32).any(|window| window == seed));
    let refused = run(&init).await.unwrap_err();
    assert!(refused.contains("is not encrypted"), "{refused}");
    assert_eq!(std::fs::read(&key).unwrap(), seed);
}

#[tokio::test]
async fn key_import_encrypt_creates_an_encrypted_key_and_never_overwrites() {
    let first = Fixture::new();
    let second = Fixture::new();
    let password = password_file(&second.0).await;
    run(&[INIT, &["--dir", first.dir()]].concat())
        .await
        .unwrap();
    let out = first.0.join("key.txt");
    let out = out.to_str().unwrap();
    run(&[
        "key",
        "export",
        "--plain",
        "--out",
        out,
        "--dir",
        first.dir(),
    ])
    .await
    .unwrap();
    let import = [
        "key",
        "import",
        "--encrypt",
        "--from",
        out,
        "--password-file",
        &password,
        "--dir",
        second.dir(),
    ];
    run(&import).await.unwrap();
    let key = second.client_dir().join("shaar.key");
    let sealed = std::fs::read(&key).unwrap();
    assert_sealed(&sealed);
    let seed = std::fs::read(first.client_dir().join("shaar.key")).unwrap();
    assert!(!sealed.windows(32).any(|window| window == seed));
    let export = [
        "key",
        "export",
        "--plain",
        "--password-file",
        &password,
        "--dir",
        second.dir(),
    ];
    let shown = run(&export).await.unwrap();
    assert_eq!(shown, [std::fs::read_to_string(out).unwrap()]);
    let again = run(&import).await.unwrap_err();
    assert!(again.contains("not overwritten"), "{again}");
    assert_eq!(std::fs::read(&key).unwrap(), sealed);
}

#[tokio::test]
async fn a_refused_encrypt_creates_nothing() {
    // The variable precedes the password file, and a test cannot unset it without unsafe code.
    assert!(
        std::env::var_os(shaar::identity::PASSWORD_ENV).is_none(),
        "unset SHAAR_KEY_PASSWORD to run this case"
    );
    let fixture = Fixture::new();
    let init = [INIT, &["--encrypt", "--dir", fixture.dir()]].concat();
    let missing = [&init[..], &["--password-file", "absent"]].concat();
    let error = run(&missing).await.unwrap_err();
    assert!(error.starts_with("init: password: "), "{error}");
    assert!(!fixture.client_dir().exists());
    let from = fixture.0.join("key.txt");
    let text = shaar::identity::Identity::generate().export_text().unwrap();
    std::fs::write(&from, text.as_bytes()).unwrap();
    let from = from.to_str().unwrap();
    let import = [
        "key",
        "import",
        "--encrypt",
        "--from",
        from,
        "--dir",
        fixture.dir(),
    ];
    let error = run(&[&import[..], &["--password-file", "absent"]].concat())
        .await
        .unwrap_err();
    assert!(error.starts_with("password: "), "{error}");
    assert!(!fixture.client_dir().exists());
    for command in [&init[..], &import[..]] {
        let argument = [command, &["--password", "hunter2"]].concat();
        match refused(&argument) {
            ParseError::Value(message) => {
                assert!(message.contains("never takes the password"), "{message}");
                assert!(!message.contains("hunter2"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_password_typed_after_encrypt_is_not_echoed() {
    for parts in [
        &["init", SERVER, "--encrypt", "hunter2"][..],
        &["init", SERVER, "--encrypt=hunter2"],
        &["key", "import", "--encrypt", "hunter2"],
        &["key", "import", "--encrypt=hunter2"],
    ] {
        match refused(parts) {
            ParseError::Clap(error) => {
                assert_eq!(error.exit_code(), 2, "{parts:?}");
                let rendered = error.to_string();
                assert!(!rendered.contains("hunter2"), "{parts:?}: {rendered}");
                assert!(
                    rendered.contains("never taken from an argument"),
                    "{rendered}"
                );
            }
            other => panic!("{parts:?}: {other:?}"),
        }
    }
}

async fn import_with(
    from: &str,
    password: &str,
    dir: &str,
    extra: &[&str],
) -> Result<Vec<String>, String> {
    let parts = [
        "key",
        "import",
        "--from",
        from,
        "--password",
        password,
        "--dir",
        dir,
    ];
    run(&[&parts[..], extra].concat()).await
}

#[tokio::test]
async fn an_encrypted_export_moves_a_key_and_asks_for_its_password() {
    let first = Fixture::new();
    let second = Fixture::new();
    let third = Fixture::new();
    run(&[INIT, &["--dir", first.dir()]].concat())
        .await
        .unwrap();
    let out = first.0.join("key.export");
    let out = out.to_str().unwrap();
    let export = [
        "key",
        "export",
        "--out",
        out,
        "--password",
        "pw",
        "--dir",
        first.dir(),
    ];
    run(&export).await.unwrap();
    assert_sealed(&std::fs::read(out).unwrap());
    let wrong = import_with(out, "nope", second.dir(), &[])
        .await
        .unwrap_err();
    assert!(wrong.contains("wrong password"), "{wrong}");
    assert!(!second.client_dir().exists());
    import_with(out, "pw", second.dir(), &[]).await.unwrap();
    let kept = std::fs::read(second.client_dir().join("shaar.key")).unwrap();
    assert_eq!(kept, std::fs::read(out).unwrap());
    import_with(out, "pw", third.dir(), &["--plain"])
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(third.client_dir().join("shaar.key")).unwrap(),
        std::fs::read(first.client_dir().join("shaar.key")).unwrap()
    );
}
