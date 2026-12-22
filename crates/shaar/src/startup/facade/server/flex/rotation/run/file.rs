//! The file of the rotation journal (FLEX-L8b): a bounded read that never changes
//! an invalid file, and an owner-only replacement through `<file>.new`. Every call
//! blocks: the owner runs it on a blocking thread. One owner per file; nothing
//! here locks it against another process.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::record::{Journal, JournalError, MAX_DOCUMENT_BYTES};
use crate::identity::{IdentityError, open_private_new};

/// The step of the file work that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Read,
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
            Self::Remove => "removal of the staged file",
            Self::Create => "creation of the staged file",
            Self::Write => "write",
            Self::Sync => "sync",
            Self::Rename => "rename",
            Self::SyncDirectory => "directory sync",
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

    /// Makes a rename inside `directory` durable; Unix only.
    fn sync_directory(&self, directory: &Path) -> io::Result<()> {
        sync_directory(directory)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}

/// The real file system.
pub(crate) struct SystemDisk;

impl Disk for SystemDisk {}

/// The journal file of one owner.
pub(crate) struct JournalFile {
    path: PathBuf,
    staged: PathBuf,
    disk: Arc<dyn Disk>,
    /// The staged file could not be removed: it is removed before the next create.
    leftover: AtomicBool,
}

impl JournalFile {
    /// Removes a leftover staged file, never reading it, and reads the journal; a
    /// missing file is the empty journal. The file itself is never changed here.
    pub(crate) fn open(path: PathBuf, disk: Arc<dyn Disk>) -> Result<(Self, Journal), FileError> {
        let mut staged = path
            .file_name()
            .ok_or(FileError::Io(Step::Read, io::ErrorKind::InvalidInput))?
            .to_owned();
        staged.push(".new");
        let file = Self {
            staged: path.with_file_name(staged),
            path,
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
        let text = journal.encode().map_err(FileError::Content)?;
        if self.leftover.load(Ordering::Relaxed) {
            self.remove_staged()?;
        }
        let file = self
            .disk
            .create(&self.staged)
            .map_err(failed(Step::Create))?;
        let renamed = self.fill(file, text.as_bytes()).and_then(|()| {
            self.disk
                .rename(&self.staged, &self.path)
                .map_err(failed(Step::Rename))
        });
        if let Err(error) = renamed {
            // The first error is the answer; a failed removal is retried later.
            let _ = self.remove_staged();
            return Err(error);
        }
        self.disk
            .sync_directory(self.directory())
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
        let mut bytes = Vec::new();
        file.take(MAX_DOCUMENT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(failed(Step::Read))?;
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(FileError::Content(JournalError::TooLarge));
        }
        let text =
            std::str::from_utf8(&bytes).map_err(|_| FileError::Content(JournalError::Malformed))?;
        let journal = Journal::decode(text).map_err(FileError::Content)?;
        // The rename of a crashed owner may not be durable yet.
        self.disk
            .sync_directory(self.directory())
            .map_err(failed(Step::SyncDirectory))?;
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
