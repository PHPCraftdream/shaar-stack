//! The typed boundary between the page inside the web view and the Rust core.
//!
//! The page is untrusted input: every message is bounded JSON text, parsed
//! totally into closed enums and refused with a stable error code that never
//! echoes the input. No type in this module can carry a seed, an identity, a
//! password, a file path or a full configuration.
//!
//! Wire shapes:
//! - command: `{"id":"r1","cmd":"address_start","address_id":"a1"}`
//! - answer: `{"id":"r1","type":"addresses","addresses":[]}`
//! - unsolicited event: `{"type":"error","code":"internal"}`
//! - refusal at decode time: the stable error code only, never the input.
//!
//! The request identifier is repeated in the answer; all emitted JSON is
//! escaped for a script context.
//!
//! `conversation_read` is the one command without an answer on success: the page
//! waits for none, and drops a refusal that carries its identifier.
//!
//! A conversation page carries the state of each of its messages, and the event
//! `message_state` changes the state of one. The states of an outgoing message are
//! `queued`, `delivered` and `read`, or `failed`; no `sent` state exists, since
//! nothing reports a text that is written and not yet acknowledged.

pub mod codec;
pub mod commands;
pub mod convert;
pub mod events;
pub mod view;

#[cfg(test)]
mod tests;

pub use crate::core::{DisplayName, Language};
pub use codec::{
    MAX_CONTACTS_MESSAGE_BYTES, MAX_DEPTH, MAX_MESSAGE_BYTES, decode_command, decode_event,
    encode_command, encode_event, escape_for_script,
};
pub use commands::{Action, Command, FRAME_PIXELS, FRAME_SIDE, Grouping, ScanFrame};
pub use convert::conversation_page;
pub use events::{Event, EventBody};
pub use view::{
    AddressId, AddressState, AddressView, AddressesView, ContactFollowedView, ContactId,
    ContactMovedView, ContactPath, ContactState, ContactView, ContactsView, ConversationPage,
    FINGERPRINT_MAX_BYTES, Fingerprint, FollowResult, ID_MAX_BYTES, KEY_HEX_DIGITS, KeyHex,
    MAX_ADDRESSES, MAX_CONTACTS, MAX_PAGE_MESSAGES, MAX_REQUEST_ROWS, MAX_ROTATION_CONTACTS,
    MAX_ROTATION_GROUPS, MAX_ROTATION_WARNINGS, MAX_ROTATIONS, MESSAGE_TEXT_MAX_BYTES,
    MessageDirection, MessageId, MessageState, MessageStateView, MessageText, MessageView,
    RequestId, RequestRowView, RequestsView, RotationGroupStateView, RotationGroupView, RotationId,
    RotationMemberView, RotationPreviewView, RotationProgress, RotationStateView,
    RotationTargetCode, RotationWarning, RotationsView, SHARE_CODE_MAX_BYTES, ShareCodeText,
    ShareCodeView, ShareImportedView,
};

use std::fmt;

use serde::ser::{Serialize, Serializer};

/// Stable error code of a refused input or a failed intent.
///
/// The page sees only this closed code: no field value, path, key or other
/// internal detail is ever carried by an error.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ErrorCode {
    /// The message is longer than the bound of its kind.
    MessageTooLarge,
    /// The JSON nesting is deeper than [`MAX_DEPTH`].
    NestingTooDeep,
    /// The text is not one complete JSON value.
    MalformedJson,
    /// An object repeats a key.
    DuplicateKey,
    /// An object carries a field outside the closed set of its command or event.
    UnknownField,
    /// The `cmd` value is not a known command.
    UnknownCommand,
    /// The `type` value is not a known event.
    UnknownEvent,
    /// A required field is absent.
    MissingField,
    /// A field has the wrong JSON type.
    WrongType,
    /// A field value is outside its contract.
    InvalidField,
    /// A collection or count exceeds its bound.
    LimitExceeded,
    /// The address identifier is not known to the core.
    UnknownAddress,
    /// The contact identifier is not known for the address.
    UnknownContact,
    /// The address cannot take the requested transition now.
    AddressBusy,
    /// A contact is busy with another rotation.
    ContactBusy,
    /// The address already has a contact with this key.
    DuplicateContact,
    /// The contact is not accepted, so nothing can be sent to it.
    ContactNotAccepted,
    /// The server of the address could not be started.
    StartFailed,
    /// The share code text is not a valid share code.
    InvalidShareCode,
    /// The user closed the file dialog without a choice.
    DialogCancelled,
    /// The picture shows no readable QR code.
    NoQrCode,
    /// The picture shows more than one address.
    SeveralAddresses,
    /// The picture file or its pixel size exceeds the bound.
    PictureTooLarge,
    /// The picture could not be written to the chosen place.
    PictureNotSaved,
    /// A change could not be saved to the journal.
    NotSaved,
    /// The rotation planner refused the choice or the grouping.
    RotationRefused,
    /// The rotation journal is unavailable or was lost.
    RotationUnavailable,
    /// A key change needs more running addresses than there may be.
    TooManyRunning,
    /// The contact has moved away from this address to another own one.
    ContactMovedAway,
    /// The contact has already moved to a new address: there is nothing to let back.
    ContactHasMoved,
    /// The contact was cut from this address in a change that is still kept, so it takes
    /// part in no other one from there.
    ContactKeptOut,
    /// The core does not support the requested operation yet.
    Unsupported,
    /// The core failed without a detail that may cross the bridge.
    Internal,
}

impl ErrorCode {
    /// The stable wire code.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MessageTooLarge => "message_too_large",
            Self::NestingTooDeep => "nesting_too_deep",
            Self::MalformedJson => "malformed_json",
            Self::DuplicateKey => "duplicate_key",
            Self::UnknownField => "unknown_field",
            Self::UnknownCommand => "unknown_command",
            Self::UnknownEvent => "unknown_event",
            Self::MissingField => "missing_field",
            Self::WrongType => "wrong_type",
            Self::InvalidField => "invalid_field",
            Self::LimitExceeded => "limit_exceeded",
            Self::UnknownAddress => "unknown_address",
            Self::UnknownContact => "unknown_contact",
            Self::AddressBusy => "address_busy",
            Self::ContactBusy => "contact_busy",
            Self::DuplicateContact => "duplicate_contact",
            Self::ContactNotAccepted => "contact_not_accepted",
            Self::StartFailed => "start_failed",
            Self::InvalidShareCode => "invalid_share_code",
            Self::DialogCancelled => "dialog_cancelled",
            Self::NoQrCode => "no_qr_code",
            Self::SeveralAddresses => "several_addresses",
            Self::PictureTooLarge => "picture_too_large",
            Self::PictureNotSaved => "picture_not_saved",
            Self::NotSaved => "not_saved",
            Self::RotationRefused => "rotation_refused",
            Self::RotationUnavailable => "rotation_unavailable",
            Self::TooManyRunning => "too_many_running",
            Self::ContactMovedAway => "contact_moved_away",
            Self::ContactHasMoved => "contact_has_moved",
            Self::ContactKeptOut => "contact_kept_out",
            Self::Unsupported => "unsupported",
            Self::Internal => "internal",
        }
    }

    /// Parse a stable wire code.
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "message_too_large" => Some(Self::MessageTooLarge),
            "nesting_too_deep" => Some(Self::NestingTooDeep),
            "malformed_json" => Some(Self::MalformedJson),
            "duplicate_key" => Some(Self::DuplicateKey),
            "unknown_field" => Some(Self::UnknownField),
            "unknown_command" => Some(Self::UnknownCommand),
            "unknown_event" => Some(Self::UnknownEvent),
            "missing_field" => Some(Self::MissingField),
            "wrong_type" => Some(Self::WrongType),
            "invalid_field" => Some(Self::InvalidField),
            "limit_exceeded" => Some(Self::LimitExceeded),
            "unknown_address" => Some(Self::UnknownAddress),
            "unknown_contact" => Some(Self::UnknownContact),
            "address_busy" => Some(Self::AddressBusy),
            "contact_busy" => Some(Self::ContactBusy),
            "duplicate_contact" => Some(Self::DuplicateContact),
            "contact_not_accepted" => Some(Self::ContactNotAccepted),
            "start_failed" => Some(Self::StartFailed),
            "invalid_share_code" => Some(Self::InvalidShareCode),
            "dialog_cancelled" => Some(Self::DialogCancelled),
            "no_qr_code" => Some(Self::NoQrCode),
            "several_addresses" => Some(Self::SeveralAddresses),
            "picture_too_large" => Some(Self::PictureTooLarge),
            "picture_not_saved" => Some(Self::PictureNotSaved),
            "not_saved" => Some(Self::NotSaved),
            "rotation_refused" => Some(Self::RotationRefused),
            "rotation_unavailable" => Some(Self::RotationUnavailable),
            "too_many_running" => Some(Self::TooManyRunning),
            "contact_moved_away" => Some(Self::ContactMovedAway),
            "contact_has_moved" => Some(Self::ContactHasMoved),
            "contact_kept_out" => Some(Self::ContactKeptOut),
            "unsupported" => Some(Self::Unsupported),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::error::Error for ErrorCode {}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
