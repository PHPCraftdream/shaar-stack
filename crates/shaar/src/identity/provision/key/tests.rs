#![forbid(unsafe_code)]
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::current_dir()
            .expect("current directory")
            .join("target/identity-key-fixtures")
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

async fn key_in(dir: &Fixture) -> (PathBuf, Identity) {
    let path = dir.join("key");
    let identity = Identity::create_new(&path).await.expect("create key");
    (path, identity)
}

#[test]
fn terminal_key_text_accepts_the_limit_and_reports_errors() {
    let read = || Ok("identity key".to_owned());
    let bytes = read_terminal_key_text(read).unwrap();
    assert_eq!(&*bytes, b"identity key");

    let boundary = read_terminal_key_text(|| Ok("x".repeat(MAX_INPUT as usize))).unwrap();
    assert_eq!(boundary.len(), MAX_INPUT as usize);
    let oversized = read_terminal_key_text(|| Ok("x".repeat(MAX_INPUT as usize + 1))).unwrap_err();
    assert!(oversized.contains("too long"), "{oversized}");
    let error = read_terminal_key_text(|| Err(std::io::Error::other("injected"))).unwrap_err();
    assert!(error.contains("injected"), "{error}");
}

#[tokio::test]
async fn the_plain_text_is_made_only_when_asked_for_by_name() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    let refused = export_key(&key, None, false, PasswordSources::default())
        .await
        .unwrap_err();
    assert!(
        refused.contains("--plain") && refused.contains("--out") && refused.contains("password"),
        "{refused}"
    );
    let refused = export_key(&key, None, false, sources("pw"))
        .await
        .unwrap_err();
    assert!(refused.contains("--plain"), "{refused}");
    let shown = export_key(&key, None, true, PasswordSources::default())
        .await
        .unwrap();
    assert_eq!(shown, [identity.export_text().unwrap().to_string()]);
}

#[tokio::test]
async fn the_plain_text_is_written_to_a_new_private_file_that_imports_back() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    let out = dir.join("exported.txt");
    let lines = export_key(&key, Some(&out), true, PasswordSources::default())
        .await
        .unwrap();
    assert_eq!(lines.len(), 1, "no secret in the output: {lines:?}");
    assert!(lines[0].starts_with("written: "));
    let text = std::fs::read_to_string(&out).unwrap();
    assert_eq!(text, *identity.export_text().unwrap());
    let other = dir.join("other-key");
    let imported = import_key(&other, &text).await.unwrap();
    assert!(imported[0].starts_with("imported: "));
    assert!(
        imported.len() > 1,
        "the public identity is shown: {imported:?}"
    );
    let loaded = Identity::load(&other).await.unwrap();
    assert_eq!(loaded.public_key_bytes(), identity.public_key_bytes());
    let text = imported.join("\n");
    assert!(
        !text.contains(identity.export_text().unwrap().as_str()),
        "no secret"
    );
}

#[tokio::test]
async fn an_existing_output_file_or_key_file_is_never_overwritten() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    let out = dir.join("taken.txt");
    std::fs::write(&out, "keep").unwrap();
    for plain in [false, true] {
        let error = export_key(&key, Some(&out), plain, sources("pw"))
            .await
            .unwrap_err();
        assert!(error.contains("not overwritten"), "{error}");
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "keep");
    }
    let text = identity.export_text().unwrap();
    let error = import_key(&key, &text).await.unwrap_err();
    assert!(error.contains("not overwritten"), "{error}");
    let still = Identity::load(&key).await.unwrap();
    assert_eq!(still.public_key_bytes(), identity.public_key_bytes());
}

#[tokio::test]
async fn a_text_that_is_not_a_key_creates_no_file_and_the_error_has_no_text() {
    let dir = Fixture::new();
    let target = dir.join("never");
    let error = import_key(&target, "definitely-not-a-key")
        .await
        .unwrap_err();
    assert!(!target.exists());
    assert!(!error.contains("definitely"), "{error}");
    let missing = export_key(&dir.join("absent"), None, true, PasswordSources::default())
        .await
        .unwrap_err();
    assert!(missing.starts_with("key file: "), "{missing}");
}

#[tokio::test]
async fn an_address_key_text_is_refused_as_a_kind_mismatch_without_echo() {
    let dir = Fixture::new();
    let text = crate::identity::AddressKey::generate()
        .export_text()
        .unwrap();
    let never = dir.join("never");
    let error = import_key(&never.join("key"), &text).await.unwrap_err();
    assert!(error.contains("different kind of key"), "{error}");
    assert!(!error.contains(&text[..8]), "{error}");
    assert!(!never.exists(), "no directory for a refused kind");
}

#[tokio::test]
async fn an_import_creates_a_missing_directory_but_a_bad_text_creates_nothing() {
    let dir = Fixture::new();
    let text = Identity::generate().export_text().unwrap();
    let nested = dir.join("new/sub/key");
    import_key(&nested, &text).await.unwrap();
    assert!(Identity::load(&nested).await.is_ok());
    let never = dir.join("never");
    import_key(&never.join("key"), "garbage").await.unwrap_err();
    assert!(!never.exists(), "no directory for a text that is not a key");
}

#[tokio::test]
async fn a_key_text_is_read_from_a_file_within_the_size_bound() {
    let dir = Fixture::new();
    let file = dir.join("text.txt");
    std::fs::write(&file, "abc\n").unwrap();
    assert_eq!(
        *read_key_text(Some(file.clone()), false).await.unwrap(),
        "abc\n"
    );
    std::fs::write(&file, "a".repeat(300)).unwrap();
    let error = read_key_text(Some(file), false).await.unwrap_err();
    assert!(error.contains("too long"), "{error}");
    let absent = read_key_text(Some(dir.join("absent")), false)
        .await
        .unwrap_err();
    assert!(absent.starts_with("input: "), "{absent}");
}

#[test]
fn read_dispatch_routes_terminal_file_and_bounded_pipe_inputs() {
    use std::cell::Cell;
    use std::io::Cursor;

    let prompted = Cell::new(false);
    let hidden = read_dispatch(
        None,
        true,
        false,
        || {
            prompted.set(true);
            Ok("x".repeat(MAX_INPUT as usize))
        },
        std::io::empty,
    )
    .unwrap();
    assert!(prompted.get());
    assert_eq!(hidden.len(), MAX_INPUT as usize);

    let prompt_error = read_dispatch(
        None,
        true,
        false,
        || Err(std::io::Error::other("prompt failure")),
        std::io::empty,
    )
    .unwrap_err();
    assert!(prompt_error.contains("prompt failure"), "{prompt_error}");

    let path = std::path::Path::new("missing-key-input");
    let file_error = read_dispatch(
        Some(path),
        true,
        false,
        || panic!("file input must not prompt"),
        || -> std::io::Empty { panic!("file input must not open pipe") },
    )
    .unwrap_err();
    assert!(file_error.starts_with("input: "), "{file_error}");

    let mut cursor = Cursor::new(vec![b'x'; 4096]);
    let oversized = read_dispatch(
        None,
        false,
        false,
        || panic!("pipe must not prompt"),
        || &mut cursor,
    )
    .unwrap_err();
    assert!(oversized.contains("too long"), "{oversized}");
    assert_eq!(cursor.position(), MAX_INPUT + 1);

    let mut cursor = Cursor::new(vec![b'x'; MAX_INPUT as usize]);
    let boundary = read_dispatch(
        None,
        false,
        false,
        || panic!("pipe must not prompt"),
        || &mut cursor,
    )
    .unwrap();
    assert_eq!(boundary.len(), MAX_INPUT as usize);
    assert_eq!(cursor.position(), MAX_INPUT);
}

#[test]
fn a_terminal_reads_one_line_and_a_pipe_reads_to_the_end() {
    let mut line = Vec::new();
    read_from(&b"first\nsecond\n"[..], true, &mut line).unwrap();
    assert_eq!(line, b"first\n");
    let mut all = Vec::new();
    read_from(&b"first\nsecond\n"[..], false, &mut all).unwrap();
    assert_eq!(all, b"first\nsecond\n");
}
/// Cheap enough to derive keys many times in a debug build.
const FAST: KeyCost = KeyCost {
    memory_kib: 19456,
    passes: 2,
    lanes: 1,
};

fn sources(password: &str) -> PasswordSources {
    PasswordSources {
        parameter: Some(Zeroizing::new(password.to_owned())),
        file: None,
    }
}

#[tokio::test]
async fn an_encrypted_key_file_needs_its_password_and_keeps_the_identity() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    let lines = encrypt_key(&key, "correct horse", FAST).await.unwrap();
    assert!(lines[0].starts_with("encrypted: "), "{lines:?}");
    assert_eq!(
        lines.last().map(String::as_str),
        Some(
            "Earlier plain copies of the key (backups, snapshots, old disk blocks) are not erased; replace a key whose plain file was ever copied."
        )
    );
    assert_eq!(std::fs::metadata(&key).unwrap().len(), 94);
    assert!(!dir.join("key.new").exists(), "no staging file is left");
    assert!(Identity::is_encrypted(&key).await.unwrap());
    assert!(matches!(
        Identity::load(&key).await,
        Err(IdentityError::PasswordRequired)
    ));
    let opened = Identity::load_with_password(&key, "correct horse")
        .await
        .unwrap();
    assert_eq!(opened.public_key_bytes(), identity.public_key_bytes());
    assert!(matches!(
        Identity::load_with_password(&key, "wrong").await,
        Err(IdentityError::WrongPassword)
    ));
    // A key file that is not generated anew behind a missing password.
    assert!(matches!(
        Identity::load_or_create(&key).await,
        Err(IdentityError::PasswordRequired)
    ));
}

#[tokio::test]
async fn encryption_refuses_an_empty_password_a_bad_cost_and_a_second_run() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    let plain = std::fs::read(&key).unwrap();
    assert!(
        encrypt_key(&key, "", FAST)
            .await
            .unwrap_err()
            .contains("empty")
    );
    let minimum = "at least 19456 KiB of memory and 2 passes";
    for (memory_kib, passes, expected) in [
        (19_455, 2, minimum),
        (19_456, 1, minimum),
        (u32::MAX, 2, "bounds"),
    ] {
        let cost = KeyCost {
            memory_kib,
            passes,
            ..FAST
        };
        let error = encrypt_key(&key, "pw", cost).await.unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert_eq!(std::fs::read(&key).unwrap(), plain);
    }
    encrypt_key(&key, "pw", FAST).await.unwrap();
    let again = encrypt_key(&key, "pw", FAST).await.unwrap_err();
    assert!(again.contains("already encrypted"), "{again}");
    let loaded = Identity::load_with_password(&key, "pw").await.unwrap();
    assert_eq!(loaded.public_key_bytes(), identity.public_key_bytes());
}

#[tokio::test]
async fn a_leftover_staging_file_blocks_the_change_and_leaves_the_key_alone() {
    let dir = Fixture::new();
    let (key, _) = key_in(&dir).await;
    let plain = std::fs::read(&key).unwrap();
    std::fs::write(dir.join("key.new"), "stale").unwrap();
    let error = encrypt_key(&key, "pw", FAST).await.unwrap_err();
    assert!(error.contains(".new"), "{error}");
    assert_eq!(std::fs::read(&key).unwrap(), plain);
    assert_eq!(
        std::fs::read_to_string(dir.join("key.new")).unwrap(),
        "stale"
    );
}

#[tokio::test]
async fn a_held_claim_stops_each_key_change_before_it_reads_the_key() {
    let dir = Fixture::new();
    let (plain, _) = key_in(&dir).await;
    let sealed = dir.join("sealed");
    Identity::create_new(&sealed).await.unwrap();
    encrypt_key(&sealed, "old", FAST).await.unwrap();
    let before = (
        std::fs::read(&plain).unwrap(),
        std::fs::read(&sealed).unwrap(),
    );

    // Read first, each call would fail with another error (already encrypted, wrong
    // password, not encrypted); the held claim is reported instead, so a second run of
    // a change never starts from the old content of the key.
    let held = store::claim_staged(&sealed).unwrap();
    let encrypt = encrypt_key(&sealed, "pw", FAST).await.unwrap_err();
    let change = change_key_password(&sealed, "wrong", "new", FAST)
        .await
        .unwrap_err();
    drop(held);
    let held = store::claim_staged(&plain).unwrap();
    let decrypt = decrypt_key(&plain, "pw").await.unwrap_err();
    drop(held);
    for error in [encrypt, change, decrypt] {
        assert!(error.contains(".new"), "{error}");
    }
    assert_eq!(std::fs::read(&plain).unwrap(), before.0);
    assert_eq!(std::fs::read(&sealed).unwrap(), before.1);

    // A claim that is dropped leaves no staged file, after a failed change too.
    let wrong = change_key_password(&sealed, "wrong", "new", FAST)
        .await
        .unwrap_err();
    assert!(wrong.contains("wrong password"), "{wrong}");
    assert!(!dir.join("sealed.new").exists());
    assert!(!dir.join("key.new").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn the_key_commands_change_the_target_of_a_symlinked_key_file() {
    let (here, there) = (Fixture::new(), Fixture::new());
    let (target, identity) = key_in(&there).await;
    let link = here.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    encrypt_key(&link, "pw", FAST).await.unwrap();
    let on_disk = std::fs::read(&target).unwrap();
    assert_eq!(
        on_disk.len(),
        94,
        "the target is encrypted, no plain copy is left"
    );
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    change_key_password(&link, "pw", "next", FAST)
        .await
        .unwrap();
    decrypt_key(&link, "next").await.unwrap();
    assert_eq!(std::fs::metadata(&target).unwrap().len(), 32);
    let loaded = Identity::load(&link).await.unwrap();
    assert_eq!(loaded.public_key_bytes(), identity.public_key_bytes());
    assert!(!here.join("link.new").exists() && !there.join("key.new").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn a_leftover_staged_file_is_named_beside_the_target_of_a_symlinked_key() {
    let (here, there) = (Fixture::new(), Fixture::new());
    let (target, _) = key_in(&there).await;
    let link = here.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    std::fs::write(there.join("key.new"), "stale").unwrap();
    let error = encrypt_key(&link, "pw", FAST).await.unwrap_err();
    assert!(
        error.contains("key.new") && !error.contains("link.new"),
        "{error}"
    );
    assert_eq!(std::fs::metadata(&target).unwrap().len(), 32);
    // A stale file beside the link is not in the way and is left alone.
    std::fs::remove_file(there.join("key.new")).unwrap();
    std::fs::write(here.join("link.new"), "other").unwrap();
    encrypt_key(&link, "pw", FAST).await.unwrap();
    assert_eq!(std::fs::metadata(&target).unwrap().len(), 94);
    assert_eq!(
        std::fs::read_to_string(here.join("link.new")).unwrap(),
        "other"
    );
}

#[tokio::test]
async fn decryption_needs_the_password_and_a_wrong_one_changes_nothing() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    let not_yet = decrypt_key(&key, "pw").await.unwrap_err();
    assert!(not_yet.contains("not encrypted"), "{not_yet}");
    encrypt_key(&key, "pw", FAST).await.unwrap();
    let sealed = std::fs::read(&key).unwrap();
    let wrong = decrypt_key(&key, "nope").await.unwrap_err();
    assert!(wrong.contains("wrong password"), "{wrong}");
    assert_eq!(std::fs::read(&key).unwrap(), sealed);
    decrypt_key(&key, "pw").await.unwrap();
    assert_eq!(std::fs::metadata(&key).unwrap().len(), 32);
    let loaded = Identity::load(&key).await.unwrap();
    assert_eq!(loaded.public_key_bytes(), identity.public_key_bytes());
}

#[tokio::test]
async fn changing_the_password_retires_the_old_one() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    let plain = change_key_password(&key, "a", "b", FAST).await.unwrap_err();
    assert!(plain.contains("not encrypted"), "{plain}");
    encrypt_key(&key, "old", FAST).await.unwrap();
    assert!(
        change_key_password(&key, "wrong", "new", FAST)
            .await
            .is_err()
    );
    assert!(
        change_key_password(&key, "old", "", FAST)
            .await
            .unwrap_err()
            .contains("empty")
    );
    change_key_password(&key, "old", "new", FAST).await.unwrap();
    assert!(matches!(
        Identity::load_with_password(&key, "old").await,
        Err(IdentityError::WrongPassword)
    ));
    let loaded = Identity::load_with_password(&key, "new").await.unwrap();
    assert_eq!(loaded.public_key_bytes(), identity.public_key_bytes());
}

#[tokio::test]
async fn export_and_unlock_use_the_password_sources_for_an_encrypted_key() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    encrypt_key(&key, "pw", FAST).await.unwrap();
    let shown = export_key(&key, None, true, sources("pw")).await.unwrap();
    assert_eq!(shown, [identity.export_text().unwrap().to_string()]);
    let wrong = export_key(&key, None, true, sources("nope"))
        .await
        .unwrap_err();
    assert!(wrong.contains("wrong password"), "{wrong}");
    let unlocked = load_unlocked(&key, sources("pw"), "Key password: ")
        .await
        .unwrap();
    assert_eq!(unlocked.public_key_bytes(), identity.public_key_bytes());
}

async fn import(
    path: &std::path::Path,
    export: &[u8],
    form: ImportForm,
    password: &str,
) -> Result<Vec<String>, String> {
    import_key_export(path, export, form, sources(password)).await
}

#[tokio::test]
async fn a_legacy_sealed_key_is_resealed_on_export_and_import() {
    let dir = Fixture::new();
    let (key, _) = key_in(&dir).await;
    let seed = store::load_blocking(&key).unwrap();
    let password = format!(" {} ", "p".repeat(1023));
    let password = password.as_str();
    assert!(matches!(
        seal::seal(&seed, password, DEFAULT_KEY_COST),
        Err(IdentityError::PasswordTooLong)
    ));
    let legacy = seal::legacy_seal(&seed, password).unwrap();
    let legacy_path = dir.join("legacy");
    store::create_private_new_blocking(&legacy_path, &legacy).unwrap();

    let out = dir.join("export");
    export_key(&legacy_path, Some(&out), false, sources(password))
        .await
        .unwrap();
    let imported = dir.join("imported");
    import(&imported, &legacy, ImportForm::AsExported, password)
        .await
        .unwrap();

    for path in [&out, &imported] {
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(seal::cost_of(&bytes).unwrap(), DEFAULT_KEY_COST);
        assert_ne!(bytes[18..34], legacy[18..34]);
        assert_eq!(&seal::open(&bytes, password).unwrap()[..], seed.as_slice());
    }
}

#[tokio::test]
async fn a_plain_key_is_exported_sealed_and_imported_in_each_form() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    let out = dir.join("export");
    let lines = export_key(&key, Some(&out), false, sources("pw"))
        .await
        .unwrap();
    assert!(lines[0].starts_with("written: "), "{lines:?}");
    let export = std::fs::read(&out).unwrap();
    assert!(seal::is_sealed(&export) && export.len() == 94);
    let seed = std::fs::read(&key).unwrap();
    assert!(!export.windows(32).any(|window| window == seed));
    assert!(
        !lines
            .join("\n")
            .contains(identity.export_text().unwrap().as_str())
    );
    let kept = dir.join("kept");
    import(&kept, &export, ImportForm::AsExported, "pw")
        .await
        .unwrap();
    assert_eq!(std::fs::read(&kept).unwrap(), export);
    let sealed = dir.join("sealed");
    import(&sealed, &export, ImportForm::Encrypted, "pw")
        .await
        .unwrap();
    assert_eq!(std::fs::read(&sealed).unwrap(), export);
    let plain = dir.join("plain");
    import(&plain, &export, ImportForm::Plain, "pw")
        .await
        .unwrap();
    assert_eq!(std::fs::read(&plain).unwrap(), seed);
    let again = dir.join("again");
    export_key(&kept, Some(&again), false, sources("pw"))
        .await
        .unwrap();
    let again = std::fs::read(&again).unwrap();
    assert_ne!(again[18..34], export[18..34]);
    assert_eq!(seal::cost_of(&again).unwrap(), DEFAULT_KEY_COST);
    assert_eq!(&seal::open(&again, "pw").unwrap()[..], seed.as_slice());
    let never = dir.join("never");
    let wrong = export_key(&kept, Some(&never), false, sources("nope"))
        .await
        .unwrap_err();
    assert!(wrong.contains("wrong password"), "{wrong}");
    assert!(!never.exists());
}

#[tokio::test]
async fn a_plain_text_is_imported_in_each_form() {
    let dir = Fixture::new();
    let text = Identity::generate().export_text().unwrap();
    for (name, form, length) in [
        ("as-exported", ImportForm::AsExported, 32),
        ("plain", ImportForm::Plain, 32),
        ("sealed", ImportForm::Encrypted, 94),
    ] {
        let path = dir.join(name);
        import(&path, text.as_bytes(), form, "pw").await.unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), length, "{name}");
    }
    let error = import(
        &dir.join("binary"),
        &[0xff; 40],
        ImportForm::AsExported,
        "pw",
    )
    .await
    .unwrap_err();
    assert!(error.starts_with("import: "), "{error}");
    assert!(!dir.join("binary").exists());
}

#[tokio::test]
async fn a_wrong_password_a_damaged_export_and_an_existing_key_change_nothing() {
    let dir = Fixture::new();
    let (key, identity) = key_in(&dir).await;
    let out = dir.join("export");
    export_key(&key, Some(&out), false, sources("pw"))
        .await
        .unwrap();
    let export = std::fs::read(&out).unwrap();
    let never = dir.join("never");
    let target = never.join("key");
    let wrong = import(&target, &export, ImportForm::AsExported, "nope")
        .await
        .unwrap_err();
    assert!(wrong.contains("wrong password"), "{wrong}");
    let mut flipped = export.clone();
    *flipped.last_mut().unwrap() ^= 1;
    for damaged in [&flipped[..], &export[..93]] {
        for form in [ImportForm::AsExported, ImportForm::Plain] {
            let error = import(&target, damaged, form, "pw").await.unwrap_err();
            assert!(error.starts_with("import: "), "{error}");
        }
    }
    assert!(!never.exists(), "no directory for a refused import");
    let before = std::fs::read(&key).unwrap();
    let error = import(&key, &export, ImportForm::AsExported, "pw")
        .await
        .unwrap_err();
    assert!(error.contains("not overwritten"), "{error}");
    assert_eq!(std::fs::read(&key).unwrap(), before);
    let loaded = Identity::load(&key).await.unwrap();
    assert_eq!(loaded.public_key_bytes(), identity.public_key_bytes());
}

#[test]
fn a_missing_export_password_is_refused_with_both_ways_named() {
    let message = new_export_error(&IdentityError::PasswordRequired);
    assert!(
        message.contains("--password") && message.contains("--plain"),
        "{message}"
    );
    let message = locked_export_error(&IdentityError::PasswordRequired);
    assert!(
        message.contains("--password") && message.contains("--plain"),
        "{message}"
    );
}

#[tokio::test]
async fn every_call_that_seals_a_key_has_the_same_password_limit() {
    let dir = Fixture::new();
    let (key, _) = key_in(&dir).await;
    let at = "a".repeat(seal::MAX_PASSWORD_LEN);
    let over = format!("{at}a");
    let text = Identity::generate().export_text().unwrap();
    let never = dir.join("never");
    for error in [
        encrypt_key(&key, &over, FAST).await.unwrap_err(),
        export_key(&key, Some(&never), false, sources(&over))
            .await
            .unwrap_err(),
        import_key_encrypted(&never, &text, sources(&over))
            .await
            .unwrap_err(),
    ] {
        assert!(error.contains("longer than 1024 bytes"), "{error}");
    }
    assert!(!never.exists());
    assert_eq!(std::fs::metadata(&key).unwrap().len(), 32);
    encrypt_key(&key, &at, FAST).await.unwrap();
    let error = change_key_password(&key, &at, &over, FAST)
        .await
        .unwrap_err();
    assert!(error.contains("longer than 1024 bytes"), "{error}");
    change_key_password(&key, &at, &at, FAST).await.unwrap();
    export_key(&key, Some(&never), false, sources(&at))
        .await
        .unwrap();
}
