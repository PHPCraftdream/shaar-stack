//! The address of a messenger as something to hand over: a text or a QR picture.
//!
//! Text and picture carry the same public share code of the SDK. A picture is untrusted
//! input: its size is checked before anything is allocated for its pixels, and a defect of
//! the picture libraries ends in an error, never in a crash of the application.

mod picture;

pub use picture::{MAX_PICTURE_BYTES, MAX_PICTURE_PIXELS, MAX_PICTURE_SIDE};

use std::fmt;

use shaar::{PeerKey, ShareCodeError};

/// Why a picture could not be read as a share code. No message repeats its content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PictureError {
    /// The file or its pixel dimensions exceed the bounds of this module.
    TooLarge,
    /// The file is not a complete PNG picture.
    NotAPicture,
    /// The picture shows no readable QR code.
    NoCode,
    /// The picture shows QR codes of more than one address.
    SeveralCodes,
    /// The QR code is readable but does not hold an address of ours.
    NotAnAddress(ShareCodeError),
    /// The picture could not be drawn.
    NotDrawn,
}

impl fmt::Display for PictureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => formatter.write_str("the picture is too large"),
            Self::NotAPicture => formatter.write_str("the file is not a complete PNG picture"),
            Self::NoCode => formatter.write_str("the picture shows no readable QR code"),
            Self::SeveralCodes => formatter.write_str("the picture shows several addresses"),
            Self::NotAnAddress(error) => write!(formatter, "the QR code is no address: {error}"),
            Self::NotDrawn => formatter.write_str("the QR picture could not be drawn"),
        }
    }
}

impl std::error::Error for PictureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotAnAddress(error) => Some(error),
            _ => None,
        }
    }
}

/// Draws the share code of `key` as a PNG picture with a QR code.
pub fn to_picture(key: PeerKey) -> Result<Vec<u8>, PictureError> {
    picture::draw(&key.to_share_code())
}

/// Reads the one address a PNG picture shows. Blocking: it may take a noticeable part of a
/// second for the largest picture, so an interface calls it off its own thread.
pub fn from_picture(file: &[u8]) -> Result<PeerKey, PictureError> {
    one_address(picture::read(file)?)
}

/// Reads the one address that 8-bit gray pixels show, such as a camera frame. Blocking.
pub fn from_gray(width: usize, height: usize, gray: &[u8]) -> Result<PeerKey, PictureError> {
    one_address(picture::read_gray(width, height, gray)?)
}

fn one_address(payloads: Vec<Vec<u8>>) -> Result<PeerKey, PictureError> {
    let mut found: Option<PeerKey> = None;
    let mut refused = None;
    for payload in payloads {
        let code = std::str::from_utf8(&payload).map_err(|_| ShareCodeError::MissingPrefix);
        match code.and_then(PeerKey::from_share_code) {
            Ok(key) if found.is_some_and(|known| known != key) => {
                return Err(PictureError::SeveralCodes);
            }
            Ok(key) => found = Some(key),
            Err(error) => refused = Some(error),
        }
    }
    match (found, refused) {
        (Some(key), _) => Ok(key),
        (None, Some(error)) => Err(PictureError::NotAnAddress(error)),
        (None, None) => Err(PictureError::NoCode),
    }
}

#[cfg(test)]
mod tests;
