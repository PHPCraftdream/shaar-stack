//! The file of the rotation journal (FLEX-L8b): a bounded read that never changes
//! an invalid file, and an owner-only replacement through `<file>.new`, plain or
//! sealed. Every call blocks: the owner runs it on a blocking thread. One owner per
//! file; nothing here locks it against another process.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::record::{Journal, JournalError, MAX_DOCUMENT_BYTES};
use super::seal::{JournalSeal, MAX_SEALED_BYTES, open_file, seal_file};
use crate::identity::{IdentityError, open_private_new};

/// The step of the file work that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Read,
    Seal,
    Remove,
    Create,
    Write,
    Sync,
    Rename,
    SyncDirectory,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "read",
            Self::Seal => "seal",
            Self::Remove => "removal of the staged file",
            Self::Create => "creation of the staged file",
            Self::Write => "write",
            Self::Sync => "sync",
            Self::Rename => "rename",
            Self::SyncDirectory => "sync after the rename",
        })
    }
}

/// Why the journal file was not read or not replaced; no path and no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileError {
    Io(Step, io::ErrorKind),
    Content(JournalError),
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(step, kind) => {
                write!(f, "the rotation journal file: {step} failed: {kind}")
            }
            Self::Content(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for FileError {}

fn failed(step: Step) -> impl Fn(io::Error) -> FileError {
    move |error| FileError::Io(step, error.kind())
}

/// The file operations that change the disk; tests replace them to fail at one.
pub(crate) trait Disk: Send + Sync + 'static {
    /// Creates a new owner-only file; an existing one is refused and left alone.
    fn create(&self, path: &Path) -> io::Result<File> {
        open_private_new(path).map_err(|error| match error {
            IdentityError::Io(error) => error,
            IdentityError::AlreadyExists => io::ErrorKind::AlreadyExists.into(),
            _ => io::ErrorKind::Other.into(),
        })
    }

    fn write(&self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)
    }

    fn sync(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    /// Flushes the rename of `target` inside `directory`, as far as the platform
    /// can; see the functions below.
    fn sync_directory(&self, directory: &Path, target: &Path) -> io::Result<()> {
        sync_rename(directory, target)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }
}

#[cfg(unix)]
fn sync_rename(directory: &Path, _target: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

/// There is no directory sync here: the renamed file is opened for writing and
/// flushed. On NTFS this flushes the file and its metadata and in practice forces
/// out the log that holds the rename, but Windows documents no such guarantee
/// (only a write-through move, which `std` does not use), and another file system
/// may give none.
#[cfg(not(unix))]
fn sync_rename(_directory: &Path, target: &Path) -> io::Result<()> {
    fs::OpenOptions::new().write(true).open(target)?.sync_all()
}

/// The real file system.
pub(crate) struct SystemDisk;

impl Disk for SystemDisk {}

/// Where a journal is and, for a sealed one, its seal.
pub(crate) struct JournalAt {
    pub(crate) path: PathBuf,
    pub(crate) seal: Option<Arc<dyn JournalSeal>>,
}

/// A plain journal.
impl From<PathBuf> for JournalAt {
    fn from(path: PathBuf) -> Self {
        Self { path, seal: None }
    }
}

/// The journal file of one owner.
pub(crate) struct JournalFile {
    path: PathBuf,
    seal: Option<Arc<dyn JournalSeal>>,
    staged: PathBuf,
    disk: Arc<dyn Disk>,
    /// The staged file could not be removed: it is removed before the next create.
    leftover: AtomicBool,
}

impl JournalFile {
    /// Removes a leftover staged file, never reading it, and reads the journal; a
    /// missing file is the empty journal. The file itself is never changed here.
    /// A symbolic link is followed once, here; a path that is not a regular file
    /// is refused before it is opened.
    pub(crate) fn open(
        at: impl Into<JournalAt>,
        disk: Arc<dyn Disk>,
    ) -> Result<(Self, Journal), FileError> {
        let JournalAt { path, seal } = at.into();
        let path = regular_target(path)?;
        let mut staged = path
            .file_name()
            .ok_or(FileError::Io(Step::Read, io::ErrorKind::InvalidInput))?
            .to_owned();
        staged.push(".new");
        let file = Self {
            staged: path.with_file_name(staged),
            path,
            seal,
            disk,
            leftover: AtomicBool::new(false),
        };
        file.remove_staged()?;
        let journal = file.read()?;
        Ok((file, journal))
    }

    /// Replaces the file by `journal`. After an error before the rename the old
    /// content stands; a failed directory sync leaves the new content in place,
    /// not known to be durable.
    pub(crate) fn replace(&self, journal: &Journal) -> Result<(), FileError> {
        let mut bytes = journal.encode().map_err(FileError::Content)?.into_bytes();
        // Before any file work: a failed seal leaves the disk as it is.
        if let Some(seal) = &self.seal {
            bytes = seal_file(seal.as_ref(), &bytes)
                .ok_or(FileError::Io(Step::Seal, io::ErrorKind::Other))?;
        }
        if self.leftover.load(Ordering::Relaxed) {
            self.remove_staged()?;
        }
        let file = self
            .disk
            .create(&self.staged)
            .map_err(failed(Step::Create))?;
        // Set until the rename: a panic below must not leave the next create blocked.
        self.leftover.store(true, Ordering::Relaxed);
        let renamed = self.fill(file, &bytes).and_then(|()| {
            self.disk
                .rename(&self.staged, &self.path)
                .map_err(failed(Step::Rename))
        });
        if let Err(error) = renamed {
            // The first error is the answer; a failed removal is retried later.
            let _ = self.remove_staged();
            return Err(error);
        }
        self.leftover.store(false, Ordering::Relaxed);
        self.sync_after_rename()
    }

    fn sync_after_rename(&self) -> Result<(), FileError> {
        self.disk
            .sync_directory(self.directory(), &self.path)
            .map_err(failed(Step::SyncDirectory))
    }

    fn read(&self) -> Result<Journal, FileError> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Journal::default());
            }
            Err(error) => return Err(failed(Step::Read)(error)),
        };
        let limit = match self.seal {
            Some(_) => MAX_SEALED_BYTES,
            None => MAX_DOCUMENT_BYTES,
        };
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(failed(Step::Read))?;
        if bytes.len() > limit {
            return Err(FileError::Content(JournalError::TooLarge));
        }
        if let Some(seal) = &self.seal {
            bytes =
                open_file(seal.as_ref(), &bytes).ok_or(FileError::Content(JournalError::Sealed))?;
        }
        let text =
            std::str::from_utf8(&bytes).map_err(|_| FileError::Content(JournalError::Malformed))?;
        let journal = Journal::decode(text).map_err(FileError::Content)?;
        // The rename of a crashed owner may not be durable yet.
        self.sync_after_rename()?;
        Ok(journal)
    }

    /// Writes and syncs the staged file; it is closed on return, before the rename.
    fn fill(&self, mut file: File, bytes: &[u8]) -> Result<(), FileError> {
        self.disk
            .write(&mut file, bytes)
            .map_err(failed(Step::Write))?;
        self.disk.sync(&file).map_err(failed(Step::Sync))
    }

    fn remove_staged(&self) -> Result<(), FileError> {
        let removed = match self.disk.remove(&self.staged) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(failed(Step::Remove)(error))
            }
            _ => Ok(()),
        };
        self.leftover.store(removed.is_err(), Ordering::Relaxed);
        removed
    }

    fn directory(&self) -> &Path {
        match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        }
    }
}

/// The file the journal reads and replaces: the target of a symbolic link, so that
/// the link stays. A dangling link and anything but a regular file are errors; a
/// missing path is kept.
fn regular_target(path: PathBuf) -> Result<PathBuf, FileError> {
    let path = match fs::symlink_metadata(&path) {
        Ok(found) if found.file_type().is_symlink() => {
            fs::canonicalize(&path).map_err(failed(Step::Read))?
        }
        _ => path,
    };
    match fs::metadata(&path) {
        Ok(found) if !found.is_file() => {
            Err(FileError::Io(Step::Read, io::ErrorKind::InvalidInput))
        }
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(failed(Step::Read)(error)),
        _ => Ok(path),
    }
}
