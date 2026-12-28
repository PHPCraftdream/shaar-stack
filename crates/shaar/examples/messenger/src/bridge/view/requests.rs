//! The request inbox as the page sees it: a bounded hex key type and the snapshot.

use std::fmt;
use std::fmt::Write;

use serde::ser::{Serialize, Serializer};

use crate::bridge::ErrorCode;

use super::AddressId;

/// Bytes of a peer key.
const KEY_BYTES: usize = 32;

/// Most rows, and most restart names, in one inbox snapshot: the bound the model keeps.
pub const MAX_REQUEST_ROWS: usize = 32;
/// Hexadecimal digits of a peer key.
pub const KEY_HEX_DIGITS: usize = 2 * KEY_BYTES;

/// A peer key as lowercase hexadecimal: what a row names a key by, and what an
/// acceptance names a key that may come back as a contact after a restart. The
/// bridge carries bytes only: no SDK key type crosses it.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct KeyHex(String);

impl KeyHex {
    /// The 32 key bytes of a row, as lowercase hexadecimal.
    pub fn new(key: &[u8; KEY_BYTES]) -> Self {
        let mut text = String::with_capacity(KEY_HEX_DIGITS);
        for byte in key {
            // Writing to a String cannot fail.
            let _ = write!(text, "{byte:02x}");
        }
        Self(text)
    }

    pub(crate) fn from_string(candidate: String) -> Result<Self, ErrorCode> {
        if candidate.len() != KEY_HEX_DIGITS
            || !candidate
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ErrorCode::InvalidField);
        }
        Ok(Self(candidate))
    }

    /// The 32 bytes the text names.
    pub(crate) fn bytes(&self) -> Option<[u8; KEY_BYTES]> {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(()),
        };
        let mut bytes = [0; KEY_BYTES];
        for (byte, pair) in bytes.iter_mut().zip(self.0.as_bytes().as_chunks::<2>().0) {
            *byte = digit(pair[0]).ok()? << 4 | digit(pair[1]).ok()?;
        }
        Some(bytes)
    }

    /// The hexadecimal text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyHex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for KeyHex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// One row of an inbox: the unknown key and its first local time.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RequestRowView {
    /// The authenticated unknown data peer key, as lowercase hexadecimal.
    pub key: KeyHex,
    /// The first local time the key was seen, in milliseconds, as decimal text.
    #[serde(serialize_with = "super::serialize_number")]
    pub first_ms: u64,
}

/// The inbox of one address.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RequestsView {
    /// The address the knocks came in on.
    pub address_id: AddressId,
    /// Whether knocks become rows.
    pub on: bool,
    /// The kept rows, ascending by key.
    pub rows: Vec<RequestRowView>,
    /// How many knocks were dropped because the inbox was full, as decimal text.
    #[serde(serialize_with = "super::serialize_number")]
    pub full: u64,
    /// How many knocks were dropped for the journal or another bound, as decimal text.
    #[serde(serialize_with = "super::serialize_number")]
    pub overflow: u64,
    /// True while an acceptance of this address waits for a durable save.
    pub accepting: bool,
    /// The keys whose acceptance save was never confirmed: each may be an accepted
    /// contact after a restart.
    pub may_be_accepted_on_restart: Vec<KeyHex>,
}
