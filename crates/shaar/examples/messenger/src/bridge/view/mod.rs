//! Validated bridge values and the view snapshots the core sends to the page.

use std::fmt;

use serde::ser::{Serialize, Serializer};

use crate::bridge::ErrorCode;
use crate::core::{DisplayName, proto};

mod requests;

pub use requests::{KEY_HEX_DIGITS, KeyHex, MAX_REQUEST_ROWS, RequestRowView, RequestsView};

/// Longest accepted identifier in bytes.
pub const ID_MAX_BYTES: usize = 64;
/// Longest accepted share code text in bytes.
pub const SHARE_CODE_MAX_BYTES: usize = 128;
/// Longest accepted message text in bytes.
pub const MESSAGE_TEXT_MAX_BYTES: usize = proto::TEXT_MAX_BYTES;
/// Longest accepted fingerprint text in bytes.
pub const FINGERPRINT_MAX_BYTES: usize = 128;
/// Most addresses in one snapshot.
pub const MAX_ADDRESSES: usize = 32;
/// Most contacts in one snapshot.
pub const MAX_CONTACTS: usize = 256;
/// Most messages in one conversation page.
pub const MAX_PAGE_MESSAGES: usize = 100;
/// Most contacts chosen for one rotation.
pub const MAX_ROTATION_CONTACTS: usize = 64;
/// Most groups in one rotation.
pub const MAX_ROTATION_GROUPS: usize = 32;
/// Most warnings in one rotation preview.
pub const MAX_ROTATION_WARNINGS: usize = 3;
/// Most rotations in one snapshot.
pub const MAX_ROTATIONS: usize = 64;

fn validate_id(candidate: &str) -> Result<(), ErrorCode> {
    if candidate.is_empty() || candidate.len() > ID_MAX_BYTES {
        return Err(ErrorCode::InvalidField);
    }
    let valid = candidate.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | ':')
    });
    if !valid {
        return Err(ErrorCode::InvalidField);
    }
    Ok(())
}

macro_rules! id_newtype {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Eq, PartialEq, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validate and wrap an identifier.
            pub fn new(candidate: &str) -> Result<Self, ErrorCode> {
                validate_id(candidate)?;
                Ok(Self(candidate.to_owned()))
            }

            pub(crate) fn from_string(candidate: String) -> Result<Self, ErrorCode> {
                validate_id(&candidate)?;
                Ok(Self(candidate))
            }

            /// The identifier text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
    };
}

id_newtype!(
    /// A page-generated request identifier; every answer repeats it.
    RequestId
);
id_newtype!(
    /// An application-local address identifier.
    AddressId
);
id_newtype!(
    /// An application-local contact identifier.
    ContactId
);
id_newtype!(
    /// An application-local message identifier.
    MessageId
);
id_newtype!(
    /// The identifier of one key change.
    RotationId
);

impl AddressId {
    pub(crate) fn from_number(number: u64) -> Self {
        Self(number.to_string())
    }
}

impl ContactId {
    pub(crate) fn from_number(number: u64) -> Self {
        Self(number.to_string())
    }
}

impl MessageId {
    /// Wraps an identifier the core has formatted.
    pub(crate) fn from_valid(text: String) -> Self {
        Self(text)
    }
}

/// A share code text from the page or for the page, trimmed and bounded.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ShareCodeText(String);

impl ShareCodeText {
    /// Trim, validate and wrap share code text.
    pub fn new(candidate: &str) -> Result<Self, ErrorCode> {
        let trimmed = candidate.trim();
        validate_share_code(trimmed)?;
        Ok(Self(trimmed.to_owned()))
    }

    pub(crate) fn from_string(candidate: String) -> Result<Self, ErrorCode> {
        let trimmed = candidate.trim();
        validate_share_code(trimmed)?;
        if trimmed.len() == candidate.len() {
            Ok(Self(candidate))
        } else {
            Ok(Self(trimmed.to_owned()))
        }
    }

    /// The trimmed share code text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_share_code(candidate: &str) -> Result<(), ErrorCode> {
    if candidate.is_empty() || candidate.len() > SHARE_CODE_MAX_BYTES {
        return Err(ErrorCode::InvalidField);
    }
    if !candidate
        .chars()
        .all(|character| character.is_ascii_graphic())
    {
        return Err(ErrorCode::InvalidField);
    }
    Ok(())
}

impl fmt::Display for ShareCodeText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for ShareCodeText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Message text from the page or for the page, bounded and display-safe.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct MessageText(String);

impl MessageText {
    /// Validate and wrap message text.
    pub fn new(candidate: &str) -> Result<Self, ErrorCode> {
        validate_message_text(candidate)?;
        Ok(Self(candidate.to_owned()))
    }

    pub(crate) fn from_string(candidate: String) -> Result<Self, ErrorCode> {
        validate_message_text(&candidate)?;
        Ok(Self(candidate))
    }

    /// Wraps a text that the conversation protocol has checked.
    pub(crate) fn from_valid(text: String) -> Self {
        Self(text)
    }

    /// The message text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// The rules of the conversation protocol, so every text of a peer can be shown.
// Bidirectional controls are kept: the page isolates every message.
fn validate_message_text(candidate: &str) -> Result<(), ErrorCode> {
    match proto::check_text(candidate) {
        Ok(_) => Ok(()),
        Err(_) => Err(ErrorCode::InvalidField),
    }
}

impl fmt::Display for MessageText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for MessageText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// A bounded display fingerprint of a contact key.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Fingerprint(String);

impl Fingerprint {
    /// Validate and wrap a fingerprint.
    pub fn new(candidate: &str) -> Result<Self, ErrorCode> {
        validate_fingerprint(candidate)?;
        Ok(Self(candidate.to_owned()))
    }

    pub(crate) fn from_string(candidate: String) -> Result<Self, ErrorCode> {
        validate_fingerprint(&candidate)?;
        Ok(Self(candidate))
    }

    /// The fingerprint text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_fingerprint(candidate: &str) -> Result<(), ErrorCode> {
    if candidate.is_empty() || candidate.len() > FINGERPRINT_MAX_BYTES {
        return Err(ErrorCode::InvalidField);
    }
    let valid = candidate
        .chars()
        .all(|character| character.is_ascii_graphic() || character == ' ');
    if !valid {
        return Err(ErrorCode::InvalidField);
    }
    Ok(())
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

pub(crate) fn parse_display_name(candidate: &str) -> Result<DisplayName, ErrorCode> {
    DisplayName::new(candidate).map_err(|_| ErrorCode::InvalidField)
}

fn serialize_display_name<S: Serializer>(
    name: &DisplayName,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(name.as_str())
}

macro_rules! closed_code_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$variant_meta:meta])*
                $variant:ident => $code:literal
            ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub enum $name {
            $(
                $(#[$variant_meta])*
                $variant,
            )+
        }

        impl $name {
            /// The stable wire code.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)+
                }
            }

            /// Parse a stable wire code.
            pub fn from_code(code: &str) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
    };
}

closed_code_enum! {
    /// The lifecycle state of one address.
    pub enum AddressState {
        /// The server is starting.
        Starting => "starting",
        /// The server is serving.
        Serving => "serving",
        /// Admission is closed and the record withdrawn; live sessions continue.
        Paused => "paused",
        /// A stop was requested and the server is closing.
        Stopping => "stopping",
        /// The server has stopped.
        Stopped => "stopped",
        /// The server is down for a passing reason and will be started again.
        Waiting => "waiting",
    }
}

closed_code_enum! {
    /// The state of one contact on an address.
    pub enum ContactState {
        /// Imported or added, not yet accepted.
        Pending => "pending",
        /// Accepted and active; eligible for rotation.
        Active => "active",
        /// Blocked by the user.
        Blocked => "blocked",
        /// A rotation moves this contact now.
        Redirecting => "redirecting",
        /// The contact moved to a new key.
        Moved => "moved",
        /// The contact was retired.
        Retired => "retired",
    }
}

closed_code_enum! {
    /// How the live session with a contact runs.
    pub enum ContactPath {
        /// The direct path.
        Direct => "direct",
        /// A backup path.
        Standby => "standby",
        /// A live session whose path this side is not told: the contact dialed it.
        Open => "open",
    }
}

closed_code_enum! {
    /// The direction of one message.
    pub enum MessageDirection {
        /// Received from the contact.
        Incoming => "incoming",
        /// Sent to the contact.
        Outgoing => "outgoing",
    }
}

closed_code_enum! {
    /// The delivery state of one message. It never moves back from `read` to
    /// `delivered`, or from either to `queued` or `failed`.
    pub enum MessageState {
        /// Kept in the local outbox until the peer acknowledges it, written or not.
        Queued => "queued",
        /// Acknowledged by the peer.
        Delivered => "delivered",
        /// Read by the peer.
        Read => "read",
        /// Delivery failed.
        Failed => "failed",
    }
}

closed_code_enum! {
    /// The target kind of one rotation group.
    pub enum RotationTargetCode {
        /// A fresh key the executor generates.
        Fresh => "fresh",
    }
}

closed_code_enum! {
    /// One warning shown with a rotation preview.
    pub enum RotationWarning {
        /// Contacts of one group share a key and can recognise each other.
        SharedKey => "shared_key",
        /// The old key stays valid until it is retired.
        OldKeyStaysValid => "old_key_stays_valid",
        /// An offline contact keeps a seven-day window.
        OfflineWindowSevenDays => "offline_window_seven_days",
    }
}

/// One address and its state.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AddressView {
    /// The address identifier.
    pub id: AddressId,
    /// The user-visible name.
    #[serde(serialize_with = "serialize_display_name")]
    pub name: DisplayName,
    /// The lifecycle state.
    pub state: AddressState,
}

/// The addresses snapshot.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AddressesView {
    /// The addresses.
    pub addresses: Vec<AddressView>,
    /// Whether started addresses ask the home router to open a port; left out when off.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub router_mapping: bool,
}

/// One contact of an address.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ContactView {
    /// The contact identifier.
    pub id: ContactId,
    /// The user-visible name.
    #[serde(serialize_with = "serialize_display_name")]
    pub name: DisplayName,
    /// The display fingerprint of the contact key.
    pub fingerprint: Fingerprint,
    /// The contact state.
    pub state: ContactState,
    /// The messages of the contact that the user has not read; left out when none.
    #[serde(skip_serializing_if = "is_zero", serialize_with = "serialize_number")]
    pub unread: u64,
    /// The path of the live session with the contact; left out without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<ContactPath>,
}

/// The contacts snapshot of one address.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ContactsView {
    /// The address the contacts belong to.
    pub address_id: AddressId,
    /// The contacts.
    pub contacts: Vec<ContactView>,
}

/// One message of a conversation page.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct MessageView {
    /// The message identifier.
    pub id: MessageId,
    /// The message direction.
    pub direction: MessageDirection,
    /// The message text.
    pub text: MessageText,
    /// The delivery state.
    pub state: MessageState,
}

/// One bounded page of a conversation.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ConversationPage {
    /// The address of the conversation.
    pub address_id: AddressId,
    /// The contact of the conversation.
    pub contact_id: ContactId,
    /// The messages, oldest first.
    pub messages: Vec<MessageView>,
    /// Whether older messages remain.
    pub has_more: bool,
}

/// The new state of one message. A page that does not hold the message ignores it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct MessageStateView {
    /// The address of the conversation.
    pub address_id: AddressId,
    /// The contact of the conversation.
    pub contact_id: ContactId,
    /// The message.
    pub message_id: MessageId,
    /// Its delivery state.
    pub state: MessageState,
}

/// One group of a rotation preview.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RotationGroupView {
    /// The target kind of the group.
    pub target: RotationTargetCode,
    /// The contacts the group moves.
    pub contacts: Vec<ContactId>,
}

/// The result of a rotation preview.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RotationPreviewView {
    /// The source address.
    pub address_id: AddressId,
    /// The planned groups.
    pub groups: Vec<RotationGroupView>,
    /// The warnings shown with the preview.
    pub warnings: Vec<RotationWarning>,
}

/// The share code of one address.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ShareCodeView {
    /// The address.
    pub address_id: AddressId,
    /// The share code text.
    pub code: ShareCodeText,
}

/// The validated result of a share code import.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ShareImportedView {
    /// The trimmed share code text.
    pub code: ShareCodeText,
    /// The display fingerprint of the code's public key.
    pub fingerprint: Fingerprint,
}

closed_code_enum! {
    /// Where one contact of a key change stands.
    pub enum RotationProgress {
        /// The new address is being set up.
        Planned => "planned",
        /// Offered and not accepted: the old address works.
        Offered => "offered",
        /// The window ended without an acceptance.
        WindowClosed => "window_closed",
        /// The contact uses the new address.
        Moved => "moved",
        /// The offer was withdrawn.
        Cancelled => "cancelled",
        /// Removed from the old address before it moved.
        Cut => "cut",
        /// Removed from the old address after it moved.
        MovedCut => "moved_cut",
    }
}

fn is_zero(number: &u64) -> bool {
    *number == 0
}

fn serialize_number<S: Serializer>(number: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(number)
}

/// One contact of a key change.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RotationMemberView {
    /// The contact identifier.
    pub contact_id: ContactId,
    /// The user-visible name.
    #[serde(serialize_with = "serialize_display_name")]
    pub name: DisplayName,
    /// Where the contact stands.
    pub progress: RotationProgress,
}

/// The contacts of a key change that move to one new address.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RotationGroupStateView {
    /// The new address.
    pub address_id: AddressId,
    /// Its lifecycle state.
    pub state: AddressState,
    /// The contacts.
    pub contacts: Vec<RotationMemberView>,
}

/// One key change.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RotationStateView {
    /// The identifier of the change.
    pub rotation_id: RotationId,
    /// The address the contacts move away from.
    pub address_id: AddressId,
    /// The Unix second at which the offers close, as a decimal text.
    #[serde(serialize_with = "serialize_number")]
    pub window_end: u64,
    /// The lifecycle state of the old address.
    pub source_state: AddressState,
    /// The new addresses.
    pub groups: Vec<RotationGroupStateView>,
}

/// The key changes, bounded to [`MAX_CONTACTS`] contacts in all.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RotationsView {
    /// The changes, those with an open offer first.
    pub items: Vec<RotationStateView>,
}

/// A contact moved to another address; its conversation goes with it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ContactMovedView {
    /// The address it left.
    pub from_address_id: AddressId,
    /// The address it is on now.
    pub to_address_id: AddressId,
    /// The contact.
    pub contact_id: ContactId,
}

closed_code_enum! {
    /// What came of a contact's change of its key.
    pub enum FollowResult {
        /// The contact is reached at its new key now.
        Followed => "followed",
        /// The offered key is another contact's, or an own one: nothing changed.
        RefusedOtherContact => "refused_other_contact",
        /// The move did not happen: the new key did not admit us, was not reached or is
        /// not offered any more.
        Failed => "failed",
    }
}

/// A contact changed its key.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ContactFollowedView {
    /// The address the contact is on.
    pub address_id: AddressId,
    /// The contact.
    pub contact_id: ContactId,
    /// Whether it was followed.
    pub result: FollowResult,
}
