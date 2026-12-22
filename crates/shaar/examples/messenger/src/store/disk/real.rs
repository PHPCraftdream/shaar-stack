//! The state folder on the file system.
//!
//! Files are made owner-only: on Unix 0600 in folders of 0700, and an existing file or folder
//! that another user owns or that others can reach is refused, as the SDK refuses such a key
//! file; only an empty folder of this user is made owner-only instead. On Windows each file is
//! made with the owner-only descriptor of
//! `shaar_platform::winfile`; folders inherit their parent's, and nothing that exists is
//! checked. The parent of the state folder is trusted, as in the SDK.

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use super::{Dir, Disk, DiskFile, KeyName, LockError, Name, Slot, is_insecure};

const LOCK_FILE: &str = "lock";
const KEYS_DIR: &str = "keys";

/// The state folder at a path the caller chose. The path is never shown.
pub struct RealDisk {
    root: PathBuf,
    /// The user of this process, learned under the lock.
    #[cfg(unix)]
    user: std::sync::OnceLock<u32>,
}

impl RealDisk {
    /// The state folder `root`; nothing is touched until a call needs it.
    ///
    /// Pass a folder that does not exist yet, such as a new subfolder of the application's
    /// data folder: the store makes it owner-only. On Unix an existing folder that others can
    /// reach is made owner-only if it is empty and refused if it has content.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            #[cfg(unix)]
            user: std::sync::OnceLock::new(),
        }
    }

    /// The file of the rotation journal, which the SDK reads and replaces by itself, with
    /// its `.new` and `.lock` beside it. The folder exists: a store is opened under its lock.
    /// Canonical, as a long path on Windows needs.
    pub(in crate::store) fn rotations_path(&self) -> io::Result<PathBuf> {
        Ok(fs::canonicalize(here_if_empty(&self.root))?.join("rotations"))
    }

    fn folder(&self, dir: Dir) -> PathBuf {
        match dir {
            Dir::Root => self.root.clone(),
            Dir::Keys => self.root.join(KEYS_DIR),
        }
    }

    fn path(&self, name: Name) -> PathBuf {
        match name {
            Name::Vault => self.root.join("vault"),
            Name::VaultNew => self.root.join("vault.new"),
            Name::Creating => self.root.join("creating"),
            Name::Slot(Slot::A) => self.root.join("journal.a"),
            Name::Slot(Slot::B) => self.root.join("journal.b"),
            Name::Key(key) => self.folder(Dir::Keys).join(key.label()),
        }
    }

    fn lock_file(&self) -> io::Result<File> {
        // The levels of the state path that are absent now.
        let made = self
            .root
            .ancestors()
            .take_while(|level| !level.as_os_str().is_empty() && !level.exists())
            .count();
        prepare_folder(&self.root)?;
        prepare_folder(&self.folder(Dir::Keys))?;
        sync_folder(&self.root)?;
        sync_above(&self.root, made)?;
        let path = self.root.join(LOCK_FILE);
        match open_existing(&path, true) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            result => return result,
        }
        match create_private(&path) {
            Ok(file) => drop(file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        open_existing(&path, true)
    }

    /// Refuses folders and a lock file of another user or open to others. Under the lock.
    #[cfg(unix)]
    fn check_folders(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        // The standard library names no user id: a file made now has it.
        let probe = self.root.join("owner");
        if let Err(error) = fs::remove_file(&probe)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
        let made = create_private(&probe)?.metadata()?.uid();
        fs::remove_file(&probe)?;
        let user = Some(*self.user.get_or_init(|| made));
        check_private(&fs::metadata(&self.root)?, user)?;
        check_private(&fs::metadata(self.folder(Dir::Keys))?, user)?;
        check_private(&fs::metadata(self.root.join(LOCK_FILE))?, user)
    }

    #[cfg(not(unix))]
    fn check_folders(&self) -> io::Result<()> {
        Ok(())
    }

    /// Refuses an open file, or a folder above it, of another user or open to others.
    #[cfg(unix)]
    fn check_file(&self, file: &File, dir: Dir) -> io::Result<()> {
        let user = self.user.get().copied();
        check_private(&file.metadata()?, user)?;
        check_private(&fs::metadata(&self.root)?, user)?;
        check_private(&fs::metadata(self.folder(dir))?, user)
    }

    #[cfg(not(unix))]
    fn check_file(&self, _file: &File, _dir: Dir) -> io::Result<()> {
        Ok(())
    }

    fn open_name(&self, name: Name, writable: bool) -> io::Result<RealFile> {
        let file = open_existing(&self.path(name), writable)?;
        self.check_file(&file, name.dir())?;
        Ok(RealFile { file, writable })
    }
}

impl fmt::Debug for RealDisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealDisk(..)")
    }
}

/// The lock of a state folder; the system also releases it when the process ends.
pub struct RealLock {
    file: File,
}

impl Drop for RealLock {
    fn drop(&mut self) {
        // Released now, not whenever the system gets to the closed handle.
        let _ = self.file.unlock();
    }
}

/// An open file of the state folder.
pub struct RealFile {
    file: File,
    writable: bool,
}

impl DiskFile for RealFile {
    fn size(&mut self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read(buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    fn sync(&mut self) -> io::Result<()> {
        // Windows flushes no read handle; the same is refused everywhere.
        if !self.writable {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.file.sync_data()
    }
}

impl Disk for RealDisk {
    type File = RealFile;
    type Lock = RealLock;

    fn lock(&self) -> Result<RealLock, LockError> {
        let file = self.lock_file().map_err(|error| lock_error(&error))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(LockError::InUse),
            Err(TryLockError::Error(error)) => return Err(LockError::Io(error.kind())),
        }
        let lock = RealLock { file };
        self.check_folders().map_err(|error| lock_error(&error))?;
        Ok(lock)
    }

    fn create_new(&self, name: Name) -> io::Result<RealFile> {
        let path = self.path(name);
        let file = create_private(&path)?;
        // The Windows private handle shares nothing: it is exchanged for an ordinary one.
        #[cfg(windows)]
        let file = {
            drop(file);
            open_existing(&path, true).inspect_err(|_| {
                let _ = fs::remove_file(&path);
            })?
        };
        Ok(RealFile {
            file,
            writable: true,
        })
    }

    fn open(&self, name: Name) -> io::Result<RealFile> {
        self.open_name(name, false)
    }

    fn open_write(&self, name: Name) -> io::Result<RealFile> {
        self.open_name(name, true)
    }

    fn remove(&self, name: Name) -> io::Result<()> {
        fs::remove_file(self.path(name))
    }

    fn rename(&self, from: Name, to: Name) -> io::Result<()> {
        fs::rename(self.path(from), self.path(to))
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        sync_folder(&self.folder(dir))
    }

    fn keys_empty(&self) -> io::Result<bool> {
        let entries = match fs::read_dir(self.folder(Dir::Keys)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error),
        };
        // A media scanner or a file manager may leave files of its own: they are no keys.
        for entry in entries {
            if entry?
                .file_name()
                .to_str()
                .and_then(KeyName::parse)
                .is_some()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn lock_error(error: &io::Error) -> LockError {
    if is_insecure(error) {
        LockError::Insecure
    } else if cfg!(windows) && error.raw_os_error() == Some(32) {
        // ERROR_SHARING_VIOLATION: another process is making the lock file right now.
        LockError::InUse
    } else {
        LockError::Io(error.kind())
    }
}

#[cfg(unix)]
fn check_private(metadata: &fs::Metadata, user: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if metadata.mode() & 0o077 == 0 && user.is_none_or(|user| metadata.uid() == user) {
        Ok(())
    } else {
        Err(insecure())
    }
}

/// Opens an existing regular file. A link, a pipe or anything else is refused, neither
/// followed nor waited for.
fn open_existing(path: &Path, write: bool) -> io::Result<File> {
    let refused = || io::Error::from(io::ErrorKind::InvalidData);
    // Looked at first: nothing but a regular file is opened, least of all for writing.
    let named = fs::symlink_metadata(path)?;
    if !named.is_file() {
        return Err(refused());
    }
    let mut options = OpenOptions::new();
    options.read(true).write(write);
    without_following(&mut options);
    let file = options.open(path)?;
    // And at what was opened: the name may have been given to something else meanwhile.
    let opened = file.metadata()?;
    if opened.is_file() && same_file(&named, &opened) {
        Ok(file)
    } else {
        Err(refused())
    }
}

/// `O_NOFOLLOW | O_NONBLOCK`, which the standard library does not name: the values of the
/// kernel headers, as the `libc` crate has them. 0 on a target not listed; there a pipe put
/// in place between the two looks can still block the open.
#[cfg(unix)]
const OPEN_FLAGS: i32 = {
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    if linux
        && cfg!(any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv64"
        ))
    {
        0o400_000 | 0o4_000
    } else if linux && cfg!(any(target_arch = "arm", target_arch = "aarch64")) {
        0o100_000 | 0o4_000
    } else if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )) {
        0x100 | 0x4
    } else {
        0
    }
};

#[cfg(unix)]
fn without_following(options: &mut OpenOptions) {
    std::os::unix::fs::OpenOptionsExt::custom_flags(options, OPEN_FLAGS);
}

#[cfg(windows)]
fn without_following(options: &mut OpenOptions) {
    // FILE_FLAG_OPEN_REPARSE_POINT (winbase.h): a link is opened itself, not its target.
    std::os::windows::fs::OpenOptionsExt::custom_flags(options, 0x0020_0000);
}

#[cfg(not(any(unix, windows)))]
fn without_following(_options: &mut OpenOptions) {}

/// Whether the opened file is the one that was looked at.
#[cfg(unix)]
fn same_file(named: &fs::Metadata, opened: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (named.dev(), named.ino()) == (opened.dev(), opened.ino())
}

/// Windows gives no stable file identity; a link swapped in is opened itself and refused.
#[cfg(not(unix))]
fn same_file(_named: &fs::Metadata, _opened: &fs::Metadata) -> bool {
    true
}

/// A new owner-only file, private before its first byte.
#[cfg(windows)]
fn create_private(path: &Path) -> io::Result<File> {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    // The helper passes the path on as it is. The canonical folder has the verbatim prefix
    // that a long path needs.
    let folder = fs::canonicalize(here_if_empty(folder))?;
    shaar_platform::winfile::create_private_new(&folder.join(name))
}

/// A new owner-only file, private before its first byte.
#[cfg(not(windows))]
fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Makes an absent folder and every absent one above it, owner-only on Unix. An existing one
/// that is open to others is made owner-only if it is empty, as one that was just made for the
/// store is, and refused if it has content. Nothing is made inside before that.
fn prepare_folder(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)?;
    restrict(path)
}

#[cfg(unix)]
fn restrict(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if fs::metadata(path)?.permissions().mode() & 0o077 == 0 {
        return Ok(());
    }
    if fs::read_dir(path)?.next().transpose()?.is_some() {
        return Err(insecure());
    }
    // Only the owner may change the mode: for another user's folder this fails.
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|_| insecure())
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn insecure() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, super::Insecure)
}

/// The parent of a relative path of one part.
fn here_if_empty(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

/// Makes the entry of `root` and of the levels above it durable. The `made` lowest entries are
/// new and must be. Above them a stopped earlier run may have left an entry unsynced; a folder
/// that may not be opened was not made by it.
fn sync_above(root: &Path, made: usize) -> io::Result<()> {
    for (level, parent) in root.ancestors().skip(1).enumerate() {
        if let Err(error) = sync_folder(here_if_empty(parent))
            && (level < made || (level == 0 && error.kind() != io::ErrorKind::PermissionDenied))
        {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn sync_folder(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Windows has no portable way to flush a folder.
#[cfg(not(unix))]
fn sync_folder(_path: &Path) -> io::Result<()> {
    Ok(())
}
