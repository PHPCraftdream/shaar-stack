//! The state folder on the file system.
//!
//! Files are made owner-only (Unix 0600 in folders of 0700; on Windows by the descriptor of
//! `shaar_platform::winfile`). The parent of the state folder is trusted, as in the SDK.

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use super::{Dir, Disk, DiskFile, LockError, Name, Slot};

const LOCK_FILE: &str = "lock";
const KEYS_DIR: &str = "keys";

/// The state folder at a path the caller chose. The path is never shown.
pub struct RealDisk {
    root: PathBuf,
}

impl RealDisk {
    /// The state folder `root`; nothing is touched until a call needs it.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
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
            Name::Slot(Slot::A) => self.root.join("journal.a"),
            Name::Slot(Slot::B) => self.root.join("journal.b"),
            Name::Key(key) => self.folder(Dir::Keys).join(key.label()),
        }
    }

    fn lock_file(&self) -> io::Result<File> {
        create_folder(&self.root)?;
        create_folder(&self.folder(Dir::Keys))?;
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
        self.file.sync_data()
    }
}

impl Disk for RealDisk {
    type File = RealFile;
    type Lock = RealLock;

    fn lock(&self) -> Result<RealLock, LockError> {
        let file = self.lock_file().map_err(|error| {
            // ERROR_SHARING_VIOLATION: another process is making the lock file right now.
            if cfg!(windows) && error.raw_os_error() == Some(32) {
                LockError::InUse
            } else {
                LockError::Io(error.kind())
            }
        })?;
        match file.try_lock() {
            Ok(()) => Ok(RealLock { file }),
            Err(TryLockError::WouldBlock) => Err(LockError::InUse),
            Err(TryLockError::Error(error)) => Err(LockError::Io(error.kind())),
        }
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
        Ok(RealFile { file })
    }

    fn open(&self, name: Name) -> io::Result<RealFile> {
        open_existing(&self.path(name), false).map(|file| RealFile { file })
    }

    fn open_write(&self, name: Name) -> io::Result<RealFile> {
        open_existing(&self.path(name), true).map(|file| RealFile { file })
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
        match fs::read_dir(self.folder(Dir::Keys)) {
            Ok(mut entries) => Ok(entries.next().transpose()?.is_none()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error),
        }
    }
}

fn open_existing(path: &Path, write: bool) -> io::Result<File> {
    let file = OpenOptions::new().read(true).write(write).open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(file)
}

/// A new owner-only file, private before its first byte.
#[cfg(windows)]
fn create_private(path: &Path) -> io::Result<File> {
    shaar_platform::winfile::create_private_new(path)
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

/// Makes an absent folder, owner-only on Unix, and makes its entry durable.
fn create_folder(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)?;
    match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => sync_folder(Path::new(".")),
        Some(parent) => sync_folder(parent),
        None => Ok(()),
    }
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
