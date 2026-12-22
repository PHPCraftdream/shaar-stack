//! The disk seam of the stores: a closed set of file names, the exclusive lock of the state
//! folder, and positional file access.
//!
//! [`RealDisk`] is the state folder. The test fake also models what a stopped process loses.
//! A file is durable after [`DiskFile::sync`]; its entry in a folder only after
//! [`Disk::sync_dir`]. Every call blocks.

#[cfg(test)]
pub mod memory;
mod real;
#[cfg(test)]
pub(in crate::store) mod tests;

pub use real::{RealDisk, RealFile, RealLock};

use std::fmt;
use std::io;

/// Random bytes in the label of a key file.
const KEY_NAME_BYTES: usize = 16;
/// What the label of a key file starts with.
const KEY_PREFIX: &str = "addr-";

/// One of the two journal slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Slot {
    /// `journal.a`.
    A,
    /// `journal.b`.
    B,
}

/// The name of one key file: `addr-` and 32 lowercase hex digits, never anything else.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct KeyName([u8; KEY_NAME_BYTES]);

impl KeyName {
    /// The name made of `bytes`, which the caller draws at random.
    pub fn new(bytes: [u8; KEY_NAME_BYTES]) -> Self {
        Self(bytes)
    }

    /// The name a label stands for; `None` for a label that is not of the exact form.
    pub fn parse(label: &str) -> Option<Self> {
        let digits = label.strip_prefix(KEY_PREFIX)?.as_bytes();
        if digits.len() != 2 * KEY_NAME_BYTES {
            return None;
        }
        let nibble = |digit: u8| match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            _ => None,
        };
        let mut bytes = [0; KEY_NAME_BYTES];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (nibble(digits[2 * index])? << 4) | nibble(digits[2 * index + 1])?;
        }
        Some(Self(bytes))
    }

    /// The label text, which is also the file name.
    pub fn label(self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut label = String::with_capacity(KEY_PREFIX.len() + 2 * KEY_NAME_BYTES);
        label.push_str(KEY_PREFIX);
        for byte in self.0 {
            label.push(char::from(DIGITS[usize::from(byte >> 4)]));
            label.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        label
    }
}

// A label is kept out of diagnostics.
impl fmt::Debug for KeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyName(..)")
    }
}

/// A file of the state folder. The lock file has no name here: only [`Disk::lock`] uses it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Name {
    /// The password parameters and the sealed master key.
    Vault,
    /// The next vault, only while it is being written.
    VaultNew,
    /// There while a store is being made.
    Creating,
    /// A journal slot.
    Slot(Slot),
    /// The key file of one address.
    Key(KeyName),
}

impl Name {
    /// The folder that holds the file.
    pub fn dir(self) -> Dir {
        match self {
            Self::Key(_) => Dir::Keys,
            Self::Vault | Self::VaultNew | Self::Creating | Self::Slot(_) => Dir::Root,
        }
    }
}

/// A folder of the state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dir {
    /// The state folder.
    Root,
    /// Its `keys` folder.
    Keys,
}

/// The payload of the error for a folder or a file that another user owns or can reach; only
/// Unix finds that.
#[derive(Debug)]
pub struct Insecure;

impl fmt::Display for Insecure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("open to other users")
    }
}

impl std::error::Error for Insecure {}

/// Whether `error` carries [`Insecure`].
pub(in crate::store) fn is_insecure(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Insecure>())
}

/// Why the lock of the state folder was not taken; names no path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockError {
    /// Another holder has it.
    InUse,
    /// The folder or the lock is another user's or open to others.
    Insecure,
    /// The lock or its folder cannot be made or used; an unsupported lock is one too.
    Io(io::ErrorKind),
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InUse => "the state folder is in use",
            Self::Insecure => "the state folder is open to other users",
            Self::Io(_) => "the state folder cannot be locked",
        })
    }
}

impl std::error::Error for LockError {}

/// One open file.
pub trait DiskFile: Send {
    /// The length in bytes.
    fn size(&mut self) -> io::Result<u64>;

    /// Reads at `offset`; may read less than `buf` takes, and 0 at the end.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    /// Writes all of `data` at `offset`; a gap before it reads as zeros.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;

    /// Cuts the file, or extends it with zeros.
    fn set_len(&mut self, len: u64) -> io::Result<()>;

    /// Makes the content and the length durable.
    fn sync(&mut self) -> io::Result<()>;
}

/// The state folder. A file made through it is private to the owner.
pub trait Disk: Send + Sync + 'static {
    /// An open file.
    type File: DiskFile;
    /// The held lock; dropping it releases it.
    type Lock: Send + Sync + 'static;

    /// Takes the exclusive lock of the state folder, making the folders if they are absent.
    /// Never waits.
    fn lock(&self) -> Result<Self::Lock, LockError>;

    /// Creates a file for reading and writing; an existing one is `AlreadyExists`.
    fn create_new(&self, name: Name) -> io::Result<Self::File>;

    /// Opens an existing file for reading; an absent one is `NotFound`.
    fn open(&self, name: Name) -> io::Result<Self::File>;

    /// Opens an existing file for reading and writing.
    fn open_write(&self, name: Name) -> io::Result<Self::File>;

    /// Removes a file; an absent one is `NotFound`.
    fn remove(&self, name: Name) -> io::Result<()>;

    /// Renames a file, replacing `to` in one step. No handle of either may be open.
    fn rename(&self, from: Name, to: Name) -> io::Result<()>;

    /// Makes the entries of a folder durable, where the system can (not on Windows).
    fn sync_dir(&self, dir: Dir) -> io::Result<()>;

    /// Whether no key file is in the `keys` folder; other files there do not count.
    fn keys_empty(&self) -> io::Result<bool>;

    /// Reads a file from its start into `buf` and returns the length read, or `None` when
    /// there is no file. A result of `buf.len()` can mean that there is more.
    fn read_into(&self, name: Name, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let mut file = match self.open(name) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut length = 0;
        while length < buf.len() {
            match file.read_at(length as u64, &mut buf[length..]) {
                Ok(0) => break,
                Ok(read) => length += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Some(length))
    }

    /// Whether there is a file under `name`.
    fn exists(&self, name: Name) -> io::Result<bool> {
        Ok(self.read_into(name, &mut [])?.is_some())
    }

    /// Creates a file with `data` and syncs it, not its folder. A failed write removes the
    /// partial file; an existing file is never touched.
    fn write_new(&self, name: Name, data: &[u8]) -> io::Result<()> {
        let mut file = self.create_new(name)?;
        let written = file.write_at(0, data).and_then(|()| file.sync());
        if written.is_err() {
            drop(file);
            // The first error is the one to report.
            let _ = self.remove(name);
        }
        written
    }

    /// Removes a file; an absent one is not an error.
    fn remove_if_present(&self, name: Name) -> io::Result<()> {
        match self.remove(name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}
