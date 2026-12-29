//! Blocking key-file storage: creation, loading, format, permissions.
//!
//! # File format
//!
//! Exactly 32 raw bytes (the Ed25519 seed), no headers, no magic; or, when the key is kept
//! encrypted (leaf KEY-2), the 94-byte file of [`seal`], told apart by its length and its magic.
//! 32 bytes that begin with that magic are a cut encrypted file, never a seed; such a seed is
//! refused when it is written.
//!
//! # Reading (invariant I4)
//!
//! The file is opened first; every check runs against the ALREADY-OPENED
//! handle (Unix: `File::metadata()` = fstat, never stat-path-then-reopen;
//! Windows: `shaar_platform::winfile::validate_owner_only` on the handle)
//! BEFORE any byte of content is read. Non-regular files are rejected
//! (`NotARegularFile`); broad group/other permissions are rejected
//! (`InsecurePermissions`) and are never silently chmod-fixed. Content is
//! read into a fixed `[u8; 33]` buffer: `read_exact` for 32 bytes, then a
//! 1-byte read must return `Ok(0)`; any leftover byte is `InvalidFormat`.
//! No allocation is proportional to the (possibly hostile) on-disk size.
//!
//! # Creation (invariants I3 + I4)
//!
//! The bytes go to a new sibling file with a random name, are synced, and only then get the final
//! name, which is therefore absent or complete at every moment. The sibling is owner-only before
//! its first byte: on Unix one `O_EXCL` open with mode 0600, on Windows
//! `shaar_platform::winfile::create_private_new` (DACL `D:P(A;;FA;;;OW)`). The name is given by a
//! hard link, which never replaces anything; where links are refused (the private folder of an
//! Android application, some file systems) Unix renames under a lock. Exactly one
//! of N concurrent creators wins, losers get `AlreadyExists`. An interrupted creation leaves at
//! most the sibling, which nobody reads and which blocks nothing.
//!
//! # Trusted-parent assumption
//!
//! We protect the FILE, not the directory. Whoever can modify the parent
//! directory can swap/rename/delete the path entry between operations;
//! callers needing more must secure the parent themselves. For a key file
//! that is a symbolic link this holds for every directory entry that resolves
//! the link or holds its target and the staged file, not only for the link's
//! parent; the replacement follows the link once and then acts on the target.
//! `load_or_create` under a race: exactly one process wins; losers get an error, never a
//! second identity.
//!
//! All functions here are blocking and are invoked only from
//! `tokio::task::spawn_blocking` with owned inputs. Aborting the async
//! future does NOT stop a running blocking task; cleanup-on-failure
//! therefore always runs to completion inside the task.
//!
//! Write/sync fault injection is private: tests exercise the same exclusive
//! creation and cleanup branch without filling a disk or using special files.
//! Cancellation of a waiter does not stop native I/O or roll back a completed
//! key creation; the blocking worker must finish before cleanup is observable.

use std::fs::File;
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;

use super::error::IdentityError;

pub(super) mod seal;
pub(super) mod share;
pub(super) mod text;

/// Loads an existing key file, applying all open-handle checks.
///
/// Returns the seed wrapped in [`zeroize::Zeroizing`]: if the caller is
/// cancelled or errors after this returns, the in-memory seed copy is
/// erased on drop rather than left as plain stack/heap bytes.
pub fn load_blocking(path: &Path) -> Result<zeroize::Zeroizing<[u8; 32]>, IdentityError> {
    load_opened(File::open(path).map_err(IdentityError::from)?)
}

pub(super) fn load_if_present_blocking(
    path: &Path,
) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, IdentityError> {
    load_if_present_with(path, load_opened)
}

pub(super) fn load_if_present_with<T>(
    path: &Path,
    read: impl FnOnce(File) -> Result<T, IdentityError>,
) -> Result<Option<T>, IdentityError> {
    match File::open(path) {
        Ok(file) => read(file).map(Some),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(IdentityError::from(err)),
    }
}

/// What a key file holds: the plain seed, or the bytes of an encrypted file.
pub(super) enum Stored {
    Plain(zeroize::Zeroizing<[u8; 32]>),
    Sealed(Vec<u8>),
}

fn load_opened(file: File) -> Result<zeroize::Zeroizing<[u8; 32]>, IdentityError> {
    match load_stored_opened(file)? {
        Stored::Plain(seed) => Ok(seed),
        Stored::Sealed(_) => Err(IdentityError::PasswordRequired),
    }
}

/// Loads a key file of either form; an encrypted one is returned still sealed.
pub(super) fn load_stored_blocking(path: &Path) -> Result<Stored, IdentityError> {
    load_stored_opened(File::open(path).map_err(IdentityError::from)?)
}

/// The seed of a plain file, or of an encrypted one opened with `password`.
pub fn load_with_password_blocking(
    path: &Path,
    password: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, IdentityError> {
    match load_stored_blocking(path)? {
        Stored::Plain(seed) => Ok(seed),
        Stored::Sealed(bytes) => seal::open(&bytes, password),
    }
}

/// The checks on an already-opened key file, before any byte of it is read.
pub(super) fn check_private_file(file: &File) -> Result<(), IdentityError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata().map_err(IdentityError::from)?; // fstat
        if !meta.file_type().is_file() {
            return Err(IdentityError::NotARegularFile);
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(IdentityError::InsecurePermissions);
        }
    }
    #[cfg(windows)]
    {
        let meta = file.metadata().map_err(IdentityError::from)?;
        if !meta.is_file() {
            return Err(IdentityError::NotARegularFile);
        }
        shaar_platform::winfile::validate_owner_only(file)
            .map_err(|_| IdentityError::InsecurePermissions)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let meta = file.metadata().map_err(IdentityError::from)?;
        if !meta.is_file() {
            return Err(IdentityError::NotARegularFile);
        }
    }
    Ok(())
}

pub(super) fn load_stored_opened(mut file: File) -> Result<Stored, IdentityError> {
    check_private_file(&file)?;
    // Fixed-size read: at most one byte more than an encrypted file takes, then the length
    // decides. The buffer never scales with the hostile file size and is zeroized on drop.
    let mut buf = zeroize::Zeroizing::new([0u8; seal::SEALED_LEN + 1]);
    let mut length = 0;
    while length < buf.len() {
        match file.read(&mut buf[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(IdentityError::from(err)),
        }
    }
    match length {
        32 if seal::is_sealed(&buf[..length]) => Err(IdentityError::InvalidFormat),
        32 => {
            // Single copy out of the zeroizing staging buffer.
            let mut seed = zeroize::Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&buf[..32]);
            Ok(Stored::Plain(seed))
        }
        seal::SEALED_LEN if seal::is_sealed(&buf[..]) => Ok(Stored::Sealed(buf[..length].to_vec())),
        _ => Err(IdentityError::InvalidFormat),
    }
}

/// Creates a NEW key file (never overwrites) and writes the seed.
pub fn create_new_blocking(path: &Path, seed: &[u8; 32]) -> Result<(), IdentityError> {
    create_private_new_blocking(path, seed)
}

/// Creates a NEW file with the key file's owner-only rights (never overwrites) and writes `data`;
/// the portable text form of a key is kept in such a file.
pub fn create_private_new_blocking(path: &Path, data: &[u8]) -> Result<(), IdentityError> {
    use std::io::Write;
    readable(data)?;
    create_new_with_io(
        path,
        data,
        |file, bytes| file.write_all(bytes),
        File::sync_all,
    )
}

/// Refuses a seed that could not be told from a cut encrypted file when it is read back.
fn readable(data: &[u8]) -> Result<(), IdentityError> {
    match data.len() {
        32 if seal::is_sealed(data) => Err(IdentityError::InvalidFormat),
        _ => Ok(()),
    }
}

/// An exclusive claim on the staged file `<key file>.new`, taken before the key file is read so
/// that it covers the whole replacement: the read of the old content, the check of the old
/// password, the write of the new content and the rename. A second replacement of the same key
/// finds the claim and stops with a "file in the way" error before it reads anything. Dropping
/// the claim without `commit` removes the staged file; a stale `.new` file from an earlier
/// failure is never overwritten.
pub(super) struct StagedClaim {
    path: std::path::PathBuf,
    target: std::path::PathBuf,
    file: Option<File>,
    committed: bool,
}

/// The file a replacement of `path` acts on: the key file itself, or, for a symbolic link, the
/// link's target (followed once, so the link stays and no staged file lies beside the link).
fn replacement_target(path: &Path) -> Result<std::path::PathBuf, IdentityError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Ok(std::fs::canonicalize(path)?),
        _ => Ok(path.to_path_buf()),
    }
}

fn staged_beside(target: &Path) -> Result<std::path::PathBuf, IdentityError> {
    let mut name = target
        .file_name()
        .ok_or(IdentityError::InvalidFormat)?
        .to_owned();
    name.push(".new");
    Ok(target.with_file_name(name))
}

/// The staged file that a replacement of `path` claims, for a message: beside the key file, or
/// beside the target of a symbolic link. Best effort: the key file's own path when it cannot be
/// resolved.
pub(super) fn staged_path(path: &Path) -> std::path::PathBuf {
    let target = replacement_target(path).unwrap_or_else(|_| path.to_path_buf());
    staged_beside(&target).unwrap_or(target)
}

/// Claims the staged file of the key file `path` (an owner-only new file). A key file that is a
/// symbolic link is followed once, here: the staged file lies beside the link's target and the
/// replacement changes the target, so the link stays. The claim keeps the resolved target, and
/// the key commands read and replace that one path.
pub(super) fn claim_staged(path: &Path) -> Result<StagedClaim, IdentityError> {
    let target = replacement_target(path)?;
    // WIN-KEY-TESTS-1: a read-only target can never take the replacement rename, so the
    // change is refused BEFORE the staged file exists; the read-only attribute itself is
    // never cleared here.
    #[cfg(windows)]
    if std::fs::metadata(&target)?.permissions().readonly() {
        return Err(IdentityError::Io(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        )));
    }
    let staged = staged_beside(&target)?;
    let file = open_private_new(&staged)?;
    Ok(StagedClaim {
        path: staged,
        target,
        file: Some(file),
        committed: false,
    })
}

impl StagedClaim {
    /// The key file this replacement reads and replaces (the target of a symbolic link).
    pub(super) fn target(&self) -> &Path {
        &self.target
    }

    /// Replaces the claimed key file by `bytes` (a plain seed or an encrypted file): the bytes go
    /// to the staged file, are read back and checked by `verify`, and only then moved over the
    /// old file; on any failure the staged file is removed and the old one is left as it was.
    pub(super) fn commit(
        mut self,
        bytes: &[u8],
        verify: impl FnOnce(&[u8]) -> bool,
    ) -> Result<(), IdentityError> {
        use std::io::Write;
        readable(bytes)?;
        let mut file = self
            .file
            .take()
            .expect("a claim holds its file until commit");
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        // Closed before the read-back by path: a Windows private handle shares nothing.
        drop(file);
        written?;
        let read = zeroize::Zeroizing::new(std::fs::read(&self.path)?);
        if read.as_slice() != bytes || !verify(&read) {
            return Err(IdentityError::InvalidFormat);
        }
        std::fs::rename(&self.path, &self.target)?;
        self.committed = true;
        sync_parent(&self.target);
        Ok(())
    }
}

impl Drop for StagedClaim {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The claim and the commit in one call, for a replacement whose bytes are known beforehand.
#[cfg(test)]
pub(super) fn replace_blocking(
    path: &Path,
    bytes: &[u8],
    verify: impl FnOnce(&[u8]) -> bool,
) -> Result<(), IdentityError> {
    claim_staged(path)?.commit(bytes, verify)
}

/// Creates a NEW file with the key file's owner-only rights; an existing file is never touched.
pub(crate) fn open_private_new(path: &Path) -> Result<File, IdentityError> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    };
    #[cfg(windows)]
    let file = shaar_platform::winfile::create_private_new(path);
    #[cfg(not(any(unix, windows)))]
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path);

    match file {
        Ok(file) => Ok(file),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(IdentityError::AlreadyExists)
        }
        Err(e) => Err(IdentityError::from(e)),
    }
}

fn create_new_with_io<W, S>(
    path: &Path,
    data: &[u8],
    write: W,
    sync: S,
) -> Result<(), IdentityError>
where
    W: FnOnce(&mut File, &[u8]) -> std::io::Result<()>,
    S: FnOnce(&File) -> std::io::Result<()>,
{
    // Known at once in the ordinary case; the publication decides it.
    absent(path)?;
    let random = iroh_base::SecretKey::generate().to_bytes();
    let name: String = random[..16].iter().map(|b| format!("{b:02x}")).collect();
    let stage = parent_of(path).join(format!(".shaar-key-{name}"));
    let mut file = open_private_new(&stage)?;
    let written = write(&mut file, data).and_then(|()| sync(&file));
    // Closed first: a Windows private handle shares nothing.
    drop(file);
    let published = match written {
        Ok(()) => publish(&stage, path, |stage, path| std::fs::hard_link(stage, path)),
        Err(error) => Err(error.into()),
    };
    // Gone after a rename, a second name after a link, a leftover after a failure.
    let _ = std::fs::remove_file(&stage);
    published?;
    sync_parent(path);
    Ok(())
}

/// `AlreadyExists` for any entry, a dangling symbolic link too.
fn absent(path: &Path) -> Result<(), IdentityError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(IdentityError::AlreadyExists),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Gives the complete `stage` its final name `path`, never replacing an entry.
fn publish(
    stage: &Path,
    path: &Path,
    link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), IdentityError> {
    match link(stage, path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(IdentityError::AlreadyExists)
        }
        // A rename replaces, so the look and the rename are one step for every creator that comes
        // here: under a lock of this program, and under one of the directory against others. A
        // target without file locks has only the first; the folder of an Android application
        // belongs to one program.
        #[cfg(unix)]
        Err(_) => {
            static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _one = ONE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let directory = File::open(parent_of(path))?;
            match directory.lock() {
                Err(error) if error.kind() != std::io::ErrorKind::Unsupported => {
                    return Err(error.into());
                }
                _ => {}
            }
            absent(path)?;
            Ok(std::fs::rename(stage, path)?)
        }
        #[cfg(not(unix))]
        Err(error) => Err(error.into()),
    }
}

/// Unix: flushes the directory of `path`, so that a new or renamed entry survives a power
/// loss; elsewhere there is no portable way. Best effort: the file is already in place, and
/// an error here would report it as not written.
pub(super) fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Ok(directory) = File::open(parent_of(path)) {
        let _ = directory.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// The directory that holds `path`; a bare file name lies in the current one.
pub(super) fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod creation_regression_tests {
    use super::*;
    use crate::identity::Identity;
    use std::io::Write;

    fn fixture() -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "shaar-store-regression-{}-{:02x?}",
            std::process::id(),
            &iroh_base::SecretKey::generate().to_bytes()[..8]
        ));
        std::fs::create_dir(&directory).expect("create fixture");
        directory
    }

    #[test]
    fn interrupted_encrypted_stage_is_hidden_and_retry_ignores_orphan() {
        let directory = fixture();
        let path = directory.join("key");
        let seed = zeroize::Zeroizing::new([8; 32]);
        let encrypted = seal::seal(&seed, "retry-password", seal::DEFAULT_COST).unwrap();
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = create_new_with_io(
                &path,
                &encrypted,
                |file, bytes| {
                    file.write_all(&bytes[..32])?;
                    panic!("simulated interruption after 32 encrypted bytes");
                },
                File::sync_all,
            );
        }));
        assert!(interrupted.is_err());
        let entries = std::fs::read_dir(&directory)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(entries.len(), 1);
        let orphan_file = File::open(entries[0].path()).unwrap();
        check_private_file(&orphan_file).unwrap();
        let orphan = std::fs::read(entries[0].path()).unwrap();
        assert_eq!(orphan, encrypted[..32]);
        assert!(matches!(load_if_present_blocking(&path), Ok(None)));
        assert!(matches!(
            load_blocking(&path),
            Err(IdentityError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
        create_private_new_blocking(&path, &encrypted).unwrap();
        let opened = load_with_password_blocking(&path, "retry-password").unwrap();
        assert_eq!(*opened, *seed);
        assert!(matches!(
            load_blocking(&path),
            Err(IdentityError::PasswordRequired)
        ));
        let file = File::open(&path).unwrap();
        check_private_file(&file).unwrap();
        let expected = Identity::from_seed(*seed);
        let loaded_identity = Identity::from_seed(*opened);
        assert_eq!(
            loaded_identity.public_key_bytes(),
            expected.public_key_bytes()
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_racing_final_name_is_never_replaced() {
        let directory = fixture();
        let path = directory.join("key");
        let error = create_new_with_io(
            &path,
            &[8; 32],
            |file, bytes| {
                file.write_all(bytes)?;
                std::fs::write(&path, [6; 32])?;
                Ok(())
            },
            File::sync_all,
        )
        .unwrap_err();
        assert!(matches!(error, IdentityError::AlreadyExists));
        assert_eq!(std::fs::read(&path).unwrap(), [6; 32]);
        let _ = std::fs::remove_dir_all(directory);
    }

    /// Where hard links are refused the name is still given once and replaces nothing.
    #[cfg(unix)]
    #[test]
    fn a_refused_link_falls_back_to_a_rename_that_replaces_nothing() {
        let directory = fixture();
        let (stage, path) = (directory.join("stage"), directory.join("key"));
        let refuse = |_: &Path, _: &Path| Err(std::io::ErrorKind::PermissionDenied.into());
        std::fs::write(&stage, [8; 32]).unwrap();
        publish(&stage, &path, refuse).unwrap();
        assert!(!stage.exists());
        assert_eq!(std::fs::read(&path).unwrap(), [8; 32]);

        std::fs::write(&stage, [9; 32]).unwrap();
        let taken = publish(&stage, &path, refuse);
        assert!(matches!(taken, Err(IdentityError::AlreadyExists)));
        assert_eq!(std::fs::read(&path).unwrap(), [8; 32]);
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(directory.join("nowhere"), &path).unwrap();
        let taken = publish(&stage, &path, refuse);
        assert!(matches!(taken, Err(IdentityError::AlreadyExists)));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn truncated_encrypted_magic_is_not_a_plain_seed() {
        let directory = fixture();
        let path = directory.join("key");
        let mut bytes = [0; 32];
        bytes[..seal::MAGIC.len()].copy_from_slice(seal::MAGIC);
        // Such a seed is refused before anything is written, also in place of a good key.
        let refused = create_private_new_blocking(&path, &bytes);
        assert!(matches!(refused, Err(IdentityError::InvalidFormat)));
        assert!(!path.exists());
        create_new_blocking(&path, &[5; 32]).unwrap();
        let refused = replace_blocking(&path, &bytes, |_| true);
        assert!(matches!(refused, Err(IdentityError::InvalidFormat)));
        assert_eq!(std::fs::read(&path).unwrap(), [5; 32]);
        std::fs::remove_file(&path).unwrap();
        create_new_with_io(
            &path,
            &bytes,
            |file, bytes| file.write_all(bytes),
            File::sync_all,
        )
        .unwrap();
        assert!(matches!(
            load_stored_blocking(&path),
            Err(IdentityError::InvalidFormat)
        ));
        let _ = std::fs::remove_dir_all(directory);
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, windows))]
mod windows_tests;
