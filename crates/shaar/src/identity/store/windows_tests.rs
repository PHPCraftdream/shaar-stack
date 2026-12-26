//! WIN-KEY-TESTS-1: Windows regression tests for password changes on encrypted key
//! files reached directly, through a file symbolic link, through broken links, and
//! through a verbatim (`\\?\`) path; and for the refusal of a read-only target.
//!
//! These tests run only on Windows. File symlinks require the SeCreateSymbolicLink
//! privilege (developer mode or an elevated runner); a symlink setup failure is a hard
//! panic telling the CI to permit file symlinks — never a silent skip.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::IdentityError;
use crate::identity::{Identity, KeyCost, change_key_password, encrypt_key};

/// Cheap enough to derive keys many times in a debug build.
const FAST: KeyCost = KeyCost {
    memory_kib: 19456,
    passes: 2,
    lanes: 1,
};

struct FixtureDir(PathBuf);

impl FixtureDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().join("shaar-identity-windows-fixtures");
        std::fs::create_dir_all(&base).expect("fixture parent directory");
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

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Creates an encrypted key file at `path` and returns its identity.
async fn encrypted_key_in(path: &Path, password: &str) -> Identity {
    let identity = Identity::create_new(path).await.expect("plain key file");
    encrypt_key(path, password, FAST).await.expect("encrypt");
    identity
}

/// Creates a FILE symbolic link; any failure is a hard panic: Windows CI must permit
/// file symlinks (SeCreateSymbolicLink), the scenario must never be skipped.
fn must_symlink_file(target: &Path, link: &Path) {
    if let Err(err) = std::os::windows::fs::symlink_file(target, link) {
        panic!(
            "creating the file symbolic link {} failed: {err}; \
             Windows CI must permit file symlinks (developer mode or SeCreateSymbolicLink)",
            link.display()
        );
    }
}

/// Restores writability on drop, so the fixture directory can always be removed —
/// including while a failed assertion unwinds the test.
struct ResetReadOnly<'a>(&'a Path);

impl Drop for ResetReadOnly<'_> {
    // This module is Windows-only, where the read-only attribute is the whole permission model.
    #[allow(clippy::permissions_set_readonly_false)]
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::metadata(self.0) {
            let mut permissions = meta.permissions();
            permissions.set_readonly(false);
            let _ = std::fs::set_permissions(self.0, permissions);
        }
    }
}

fn assert_no_stage(dir: &Path, names: &[&str]) {
    for name in names {
        let staged = dir.join(format!("{name}.new"));
        assert!(
            !staged.exists(),
            "no staged file may remain at {}",
            staged.display()
        );
    }
}

/// (a) A password change through a FILE symlink changes the link's target in place: the
/// link stays a symlink, the same link path loads the identity with the new password, the
/// old password is refused, the target bytes changed, and no staged file remains.
#[tokio::test]
async fn password_change_through_a_file_symlink_keeps_the_link_and_changes_the_target() {
    let dir = FixtureDir::new();
    let target = dir.join("key");
    let identity = encrypted_key_in(&target, "old").await;
    let before = std::fs::read(&target).expect("read sealed target");

    let link = dir.join("link");
    must_symlink_file(&target, &link);

    change_key_password(&link, "old", "new", FAST)
        .await
        .expect("password change through the link");

    assert!(
        std::fs::symlink_metadata(&link)
            .expect("link metadata")
            .file_type()
            .is_symlink(),
        "the file symlink must survive the replacement"
    );
    let loaded = Identity::load_with_password(&link, "new")
        .await
        .expect("load");
    assert_eq!(loaded.public_key_bytes(), identity.public_key_bytes());
    assert!(
        matches!(
            Identity::load_with_password(&link, "old").await,
            Err(IdentityError::WrongPassword)
        ),
        "the old password must be refused"
    );
    assert_ne!(
        std::fs::read(&target).expect("read changed target"),
        before,
        "the target file bytes must change"
    );
    assert_no_stage(&dir.0, &["key", "link"]);
}

/// (b) A dangling file symlink and a two-link loop are both refused: no `.new` sibling is
/// created anywhere and no target file appears at the dangling link's name.
#[tokio::test]
async fn dangling_and_looping_file_symlinks_are_refused_and_leave_no_stage() {
    let dir = FixtureDir::new();

    let dangling = dir.join("dangling");
    must_symlink_file(&dir.join("missing-target"), &dangling);
    let err = match super::claim_staged(&dangling) {
        Err(err) => err,
        Ok(_) => panic!("dangling link must fail"),
    };
    assert!(
        matches!(err, IdentityError::Io(_)),
        "a dangling link is an I/O error, got {err:?}"
    );
    assert!(
        change_key_password(&dangling, "old", "new", FAST)
            .await
            .is_err(),
        "a password change through a dangling link must fail"
    );

    let first = dir.join("loop-a");
    let second = dir.join("loop-b");
    must_symlink_file(&second, &first);
    must_symlink_file(&first, &second);
    assert!(super::claim_staged(&first).is_err(), "loop must fail");
    assert!(super::claim_staged(&second).is_err(), "loop must fail");

    for (dir_path, names) in [
        (&dir.0, &["dangling", "loop-a", "loop-b"][..]),
        (&dir.0, &["missing-target"][..]),
    ] {
        assert_no_stage(dir_path, names);
    }
    assert!(
        !dir.join("missing-target").exists(),
        "the dangling link's target must never be created"
    );
    assert!(
        change_key_password(&first, "old", "new", FAST)
            .await
            .is_err(),
        "a password change through a looping link must fail"
    );
    assert_no_stage(&dir.0, &["loop-a", "loop-b"]);
}

/// (c) A read-only regular target is refused before the staged file exists: the
/// underlying `claim_staged` error is `IdentityError::Io` with `PermissionDenied`, the
/// old password still loads the key, the bytes are identical, and nothing is staged.
#[tokio::test]
async fn a_read_only_target_refuses_the_change_before_any_stage_file() {
    let dir = FixtureDir::new();
    let key = dir.join("key");
    let identity = encrypted_key_in(&key, "old").await;
    let before = std::fs::read(&key).expect("read sealed key");

    let mut permissions = std::fs::metadata(&key).expect("metadata").permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&key, permissions).expect("set read-only");
    let restore = ResetReadOnly(&key);

    let err = match super::claim_staged(&key) {
        Err(err) => err,
        Ok(_) => panic!("read-only target must fail"),
    };
    match err {
        IdentityError::Io(io) => assert_eq!(
            io.kind(),
            std::io::ErrorKind::PermissionDenied,
            "the wrapped error must be PermissionDenied, got {io}"
        ),
        other => panic!("expected IdentityError::Io, got {other:?}"),
    }
    assert!(
        change_key_password(&key, "old", "new", FAST).await.is_err(),
        "the password change must be refused"
    );
    assert!(
        std::fs::metadata(&key)
            .expect("metadata after refusal")
            .permissions()
            .readonly(),
        "the read-only attribute must never be cleared by the product code"
    );
    let loaded = Identity::load_with_password(&key, "old")
        .await
        .expect("load");
    assert_eq!(loaded.public_key_bytes(), identity.public_key_bytes());
    assert_eq!(
        std::fs::read(&key).expect("read unchanged key"),
        before,
        "the key bytes must be untouched"
    );
    assert_no_stage(&dir.0, &["key"]);
    drop(restore);
}

/// (d) A regular key path in verbatim form (`\\?\` plus its absolute path) takes a full
/// password change, and the same verbatim path loads the identity with the new password.
#[tokio::test]
async fn a_verbatim_key_path_takes_the_password_change_and_loads() {
    let dir = FixtureDir::new();
    let key = dir.join("key");
    assert!(key.is_absolute(), "fixture key path must be absolute");
    let identity = encrypted_key_in(&key, "old").await;
    let mut verbatim = std::ffi::OsString::from(r"\\?\");
    verbatim.push(key.as_os_str());
    let verbatim = PathBuf::from(verbatim);

    change_key_password(&verbatim, "old", "new", FAST)
        .await
        .expect("password change through the verbatim path");

    let loaded = Identity::load_with_password(&verbatim, "new")
        .await
        .expect("load through the verbatim path");
    assert_eq!(loaded.public_key_bytes(), identity.public_key_bytes());
    assert!(
        matches!(
            Identity::load_with_password(&verbatim, "old").await,
            Err(IdentityError::WrongPassword)
        ),
        "the old password must be refused through the verbatim path"
    );
    assert_no_stage(&dir.0, &["key"]);
}

/// Runs the exact PowerShell 5.1 password-file example in the operations guide.
#[test]
fn operations_guide_password_file_example_creates_an_owner_only_utf8_file_once() {
    const GUIDE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/guide/operations.md"
    ));
    let guide = GUIDE.replace("\r\n", "\n");
    let snippets: Vec<&str> = guide
        .split("```powershell\n")
        .skip(1)
        .filter_map(|part| part.split_once("\n```").map(|(code, _)| code))
        .filter(|code| code.contains("key-password.txt"))
        .collect();
    let [example] = snippets.as_slice() else {
        panic!("expected exactly one fenced PowerShell example containing key-password.txt");
    };

    let fixture = FixtureDir::new();
    let local_app_data = fixture.join("local-app-data");
    let shaar_dir = local_app_data.join("shaar");
    std::fs::create_dir_all(&shaar_dir).expect("isolated shaar directory");
    assert!(local_app_data.is_absolute());

    let command = format!(
        "$ErrorActionPreference = 'Stop'\nfunction Read-Host {{ [void]$Prompt; [void]$AsSecureString; $secure = New-Object System.Security.SecureString; foreach ($point in @(0xE9, 0x732B)) {{ $secure.AppendChar([char]$point) }}; $secure.MakeReadOnly(); return $secure }}\n{example}\n"
    );
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &command])
        .env("LOCALAPPDATA", &local_app_data)
        .output()
        .expect("start PowerShell 5.1");
    assert!(
        output.status.success(),
        "PowerShell example failed with status {:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let password_file = shaar_dir.join("key-password.txt");
    let mut file = std::fs::File::open(&password_file).expect("password file created");
    super::check_private_file(&file).expect("password file owner-only check");
    use std::io::Read;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).expect("read password file");
    assert_eq!(bytes, "é猫".as_bytes(), "exact UTF-8 without a BOM");
    drop(file);

    let second = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &command])
        .env("LOCALAPPDATA", &local_app_data)
        .output()
        .expect("start PowerShell for overwrite refusal");
    assert!(!second.status.success(), "second run must refuse overwrite");
    let mut after = Vec::new();
    std::fs::File::open(&password_file)
        .expect("original password file remains")
        .read_to_end(&mut after)
        .expect("read original password file");
    assert_eq!(
        after, bytes,
        "refused overwrite leaves original bytes intact"
    );
}
