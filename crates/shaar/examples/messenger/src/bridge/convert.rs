//! Conversions between the core's values and the texts the page sees.
//!
//! Address and contact identifiers are canonical decimal numbers, message identifiers 32
//! lowercase hexadecimal digits. An identifier the core could not have issued is reported
//! as unknown, exactly like one that is not in use.

use std::fmt::Write;

use crate::bridge::codec::{MAX_MESSAGE_BYTES, encoded_len};
use crate::bridge::{
    AddressId, ContactId, ConversationPage, ErrorCode, MAX_PAGE_MESSAGES, MessageId, MessageText,
    MessageView,
};
use crate::core::proto::{self, MESSAGE_ID_BYTES};
use crate::core::{contacts, state};

/// Room for everything of a page event except its messages: three identifiers of at most
/// 64 bytes, the field names and the flag.
const PAGE_ENVELOPE_BYTES: usize = 512;

impl From<state::AddressId> for AddressId {
    fn from(id: state::AddressId) -> Self {
        Self::from_number(id.get())
    }
}

impl TryFrom<&AddressId> for state::AddressId {
    type Error = ErrorCode;

    fn try_from(id: &AddressId) -> Result<Self, ErrorCode> {
        canonical_number(id.as_str())
            .map(Self::new)
            .ok_or(ErrorCode::UnknownAddress)
    }
}

impl From<contacts::ContactId> for ContactId {
    fn from(id: contacts::ContactId) -> Self {
        Self::from_number(id.get())
    }
}

impl TryFrom<&ContactId> for contacts::ContactId {
    type Error = ErrorCode;

    fn try_from(id: &ContactId) -> Result<Self, ErrorCode> {
        canonical_number(id.as_str())
            .map(Self::new)
            .ok_or(ErrorCode::UnknownContact)
    }
}

impl From<proto::MessageId> for MessageId {
    fn from(id: proto::MessageId) -> Self {
        let mut text = String::with_capacity(2 * MESSAGE_ID_BYTES);
        for byte in id.as_bytes() {
            // Writing to a String cannot fail.
            let _ = write!(text, "{byte:02x}");
        }
        Self::from_valid(text)
    }
}

impl TryFrom<&MessageId> for proto::MessageId {
    type Error = ErrorCode;

    fn try_from(id: &MessageId) -> Result<Self, ErrorCode> {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(ErrorCode::InvalidField),
        };
        let text = id.as_str().as_bytes();
        if text.len() != 2 * MESSAGE_ID_BYTES {
            return Err(ErrorCode::InvalidField);
        }
        let mut bytes = [0; MESSAGE_ID_BYTES];
        for (byte, pair) in bytes.iter_mut().zip(text.as_chunks::<2>().0) {
            *byte = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Ok(Self::from_bytes(bytes))
    }
}

impl From<&proto::MessageText> for MessageText {
    fn from(text: &proto::MessageText) -> Self {
        Self::from_valid(text.as_str().to_owned())
    }
}

impl From<&MessageText> for proto::MessageText {
    fn from(text: &MessageText) -> Self {
        Self::from_valid(text.as_str().to_owned())
    }
}

fn canonical_number(text: &str) -> Option<u64> {
    let number: u64 = text.parse().ok()?;
    (number.to_string() == text).then_some(number)
}

/// Builds the newest page of a conversation from its messages, newest first.
///
/// The page takes messages while their encoded form fits one bridge message and their
/// count stays within [`MAX_PAGE_MESSAGES`]; one message of the longest text always fits.
/// The iterator is read at most one message past the page.
pub fn conversation_page(
    address_id: AddressId,
    contact_id: ContactId,
    newest_first: impl IntoIterator<Item = MessageView>,
) -> Result<ConversationPage, ErrorCode> {
    let mut messages = Vec::new();
    let mut used = PAGE_ENVELOPE_BYTES;
    let mut has_more = false;
    for message in newest_first {
        // One byte for the comma between messages.
        used += encoded_len(&message)? + 1;
        if used > MAX_MESSAGE_BYTES || messages.len() == MAX_PAGE_MESSAGES {
            has_more = true;
            break;
        }
        messages.push(message);
    }
    messages.reverse();
    Ok(ConversationPage {
        address_id,
        contact_id,
        messages,
        has_more,
    })
}
