//! Manual error type for the identity module.
//!
//! `thiserror` is not available; `Display` and `std::error::Error` are
//! implemented by hand. No variant ever carries or renders secret bytes:
//! `Io` stores the OS error (its text may contain the path, never file
//! contents read by this module) and the rest are pure markers.

use std::fmt;

use super::store::seal::MAX_PASSWORD_LEN;

/// Errors produced by identity creation and loading.
#[derive(Debug)]
#[non_exhaustive]
pub enum IdentityError {
    /// The key file already exists; it was never overwritten.
    AlreadyExists,
    /// Underlying filesystem failure (permission denied, not found, ...).
    /// The OS error is preserved; its message never contains seed bytes.
    Io(std::io::Error),
    /// The existing file does not match the 32-raw-byte key file format
    /// (too short, too long, or trailing data).
    InvalidFormat,
    /// The existing file's permissions allow group or other access.
    /// The file is rejected, never chmod-fixed or overwritten.
    InsecurePermissions,
    /// The existing path is not a regular file (directory, symlink target
    /// of a non-regular type, device, ...).
    NotARegularFile,
    /// The text form of a key is not one: wrong characters, length or version
    /// (this includes every pre-kind format version).
    InvalidKeyText,
    /// The text form of a key does not match its checksum: a typo or a cut-off copy.
    KeyChecksum,
    /// The text is a valid key text of the OTHER kind: an identity-key text was
    /// given where an address-key text is expected, or the other way round.
    /// The two kinds are not interchangeable. No payload: nothing about the
    /// text, the seed or the checksum is echoed.
    KeyKindMismatch,
    /// The key file is encrypted and no password was given.
    PasswordRequired,
    /// The encrypted key file did not open: a wrong password or a damaged file, with no hint which.
    WrongPassword,
    /// The two answers to a new-password prompt differ.
    PasswordMismatch,
    /// A password source file has permissions that allow group or other access.
    PasswordFileInsecurePermissions,
    /// A password source file is not valid UTF-8.
    PasswordFileInvalidUtf8,
    /// A new password has a forbidden representation (BOM, line break or edge whitespace).
    InvalidNewPassword,
    /// A new password, or one read from a file or the standard input, is over the length limit.
    PasswordTooLong,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => write!(f, "identity key file already exists"),
            Self::Io(e) => write!(f, "identity key file I/O error: {e}"),
            Self::InvalidFormat => {
                write!(f, "identity key file must be exactly 32 raw bytes")
            }
            Self::InsecurePermissions => {
                write!(f, "identity key file permissions are too broad")
            }
            Self::NotARegularFile => write!(f, "identity key path is not a regular file"),
            Self::InvalidKeyText => write!(f, "the text is not a key of this program"),
            Self::KeyChecksum => write!(
                f,
                "the key text does not match its checksum (a typo or a cut-off copy)"
            ),
            Self::KeyKindMismatch => write!(
                f,
                "the text is a different kind of key: identity and address-key texts are not interchangeable"
            ),
            Self::PasswordRequired => write!(f, "the key file is encrypted and needs a password"),
            Self::WrongPassword => write!(
                f,
                "could not decrypt the key file: a wrong password or a damaged file"
            ),
            Self::PasswordMismatch => write!(f, "the two passwords differ"),
            Self::PasswordFileInsecurePermissions => {
                write!(f, "password file permissions are too broad")
            }
            Self::PasswordFileInvalidUtf8 => write!(f, "password file is not valid UTF-8"),
            Self::InvalidNewPassword => write!(
                f,
                "new password must not start with a BOM, contain line breaks, or have leading or trailing whitespace"
            ),
            Self::PasswordTooLong => {
                write!(f, "the password is longer than {MAX_PASSWORD_LEN} bytes")
            }
        }
    }
}

impl std::error::Error for IdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for IdentityError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
