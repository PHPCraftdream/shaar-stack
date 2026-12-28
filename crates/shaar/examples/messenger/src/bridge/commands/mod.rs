//! The closed set of page intents.

mod frame;
mod parse;

pub use frame::{FRAME_PIXELS, FRAME_SIDE, ScanFrame};
pub(crate) use parse::command_from_wire;

use serde::ser::{Serialize, SerializeMap, Serializer};

use crate::bridge::ErrorCode;
use crate::bridge::view::{
    AddressId, ContactId, KeyHex, MAX_ROTATION_CONTACTS, MAX_ROTATION_GROUPS, MessageId,
    MessageText, RequestId, RotationId, ShareCodeText,
};
use crate::core::{DisplayName, Language, proto};

/// One command from the page: the request identifier and the intent.
///
/// Every answer repeats `request_id`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Command {
    /// The page-generated identifier repeated in the answer.
    pub request_id: RequestId,
    /// The closed intent.
    pub action: Action,
}

/// The closed set of page intents.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    /// The page is loaded; the answer is the addresses snapshot, the contacts follow.
    PageReady,
    /// Create an address with a fresh key; it is not started.
    AddressCreate { name: DisplayName },
    /// Start the server of one address.
    AddressStart { address_id: AddressId },
    /// Pause admission and withdraw the record, keeping live sessions.
    AddressPause { address_id: AddressId },
    /// Resume admission and republish the record.
    AddressResume { address_id: AddressId },
    /// Stop the server of one address.
    AddressStop { address_id: AddressId },
    /// Remove an address entry.
    AddressRemove { address_id: AddressId },
    /// Rename an address entry.
    AddressRename {
        address_id: AddressId,
        name: DisplayName,
    },
    /// Set whether addresses started from now on ask the home router to open a port.
    RouterMappingSet { enabled: bool },
    /// Save the language the user chose for the page.
    LanguageSet { language: Language },
    /// Export the share code text of an address.
    ShareExport { address_id: AddressId },
    /// Validate an imported share code text and return its fingerprint.
    ShareImport { code: ShareCodeText },
    /// Let the user choose a QR picture; the core opens the dialog and reads the file, so
    /// no path crosses the bridge.
    SharePickPicture,
    /// Read the QR code of one camera frame, taken by the page.
    ShareScanFrame { frame: ScanFrame },
    /// Let the user save the QR picture of an address; the core draws it, opens the dialog
    /// and writes the file.
    ShareSavePicture { address_id: AddressId },
    /// Add a contact from a share code text.
    ContactAdd {
        address_id: AddressId,
        code: ShareCodeText,
        name: DisplayName,
    },
    /// Rename a contact.
    ContactRename {
        address_id: AddressId,
        contact_id: ContactId,
        name: DisplayName,
    },
    /// Accept a pending contact.
    ContactAccept {
        address_id: AddressId,
        contact_id: ContactId,
    },
    /// Block a contact.
    ContactBlock {
        address_id: AddressId,
        contact_id: ContactId,
    },
    /// Remove a contact.
    ContactRemove {
        address_id: AddressId,
        contact_id: ContactId,
    },
    /// Ask for one page of a conversation: the newest one, or the one before a message.
    ConversationPage {
        address_id: AddressId,
        contact_id: ContactId,
        before: Option<MessageId>,
    },
    /// The user has seen the conversation up to this message: it was the newest one, and
    /// visible in the focused window. There is no answer on success.
    ConversationRead {
        address_id: AddressId,
        contact_id: ContactId,
        message_id: MessageId,
    },
    /// Send a text message to a contact. The page chooses the id (16 random bytes as 32
    /// lowercase hexadecimal digits); repeating it does not send the text twice.
    SendText {
        address_id: AddressId,
        contact_id: ContactId,
        message_id: MessageId,
        text: MessageText,
    },
    /// Preview a selective rotation without any effect.
    RotationPreview {
        address_id: AddressId,
        chosen: Vec<ContactId>,
        grouping: Grouping,
    },
    /// Make the new keys of a selective rotation and offer them to the chosen contacts.
    RotationStart {
        address_id: AddressId,
        chosen: Vec<ContactId>,
        grouping: Grouping,
    },
    /// Withdraw the offers of these contacts of a key change; they stay where they are.
    RotationCancel {
        rotation_id: RotationId,
        contact_ids: Vec<ContactId>,
    },
    /// Remove a contact of a key change from the old address.
    RotationRetire {
        rotation_id: RotationId,
        contact_id: ContactId,
    },
    /// Let a contact back on the address it was removed from.
    RotationLetBack {
        address_id: AddressId,
        contact_id: ContactId,
    },
    /// The request inbox of one address, as it is when the answer is written.
    RequestsRead { address_id: AddressId },
    /// Sets whether knocks on the address become request rows; off keeps the rows.
    RequestsSwitch { address_id: AddressId, on: bool },
    /// Accepts a request: the contact is added and the row is taken away in one
    /// step. Any refusal leaves the request. The answer is the live inbox, not
    /// proof of the acceptance; a failed save is not rolled back.
    RequestsAccept {
        address_id: AddressId,
        key: KeyHex,
        name: DisplayName,
    },
    /// Dismisses one row. The same key may ask again; it gets no admission by
    /// asking.
    RequestsRefuse { address_id: AddressId, key: KeyHex },
}

/// How a rotation preview groups the chosen contacts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Grouping {
    /// All chosen contacts move to one shared new key.
    OneNewKey,
    /// Every chosen contact gets its own new key.
    PerContact,
    /// Explicit disjoint groups covering the chosen contacts.
    Partition(Vec<Vec<ContactId>>),
}

impl Serialize for Grouping {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        match self {
            Self::OneNewKey => {
                map.serialize_entry("kind", "one_new_key")?;
            }
            Self::PerContact => {
                map.serialize_entry("kind", "per_contact")?;
            }
            Self::Partition(groups) => {
                map.serialize_entry("kind", "partition")?;
                map.serialize_entry("groups", groups)?;
            }
        }
        map.end()
    }
}

impl Serialize for Command {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("id", &self.request_id)?;
        match &self.action {
            Action::PageReady => map.serialize_entry("cmd", "page_ready")?,
            Action::AddressCreate { name } => {
                map.serialize_entry("cmd", "address_create")?;
                map.serialize_entry("name", name.as_str())?;
            }
            Action::SharePickPicture => map.serialize_entry("cmd", "share_pick_picture")?,
            Action::ConversationPage {
                address_id,
                contact_id,
                before,
            } => {
                map.serialize_entry("cmd", "conversation_page")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("contact_id", contact_id)?;
                if let Some(before) = before {
                    map.serialize_entry("before", before)?;
                }
            }
            Action::AddressStart { address_id } => {
                map.serialize_entry("cmd", "address_start")?;
                map.serialize_entry("address_id", address_id)?;
            }
            Action::AddressPause { address_id } => {
                map.serialize_entry("cmd", "address_pause")?;
                map.serialize_entry("address_id", address_id)?;
            }
            Action::AddressResume { address_id } => {
                map.serialize_entry("cmd", "address_resume")?;
                map.serialize_entry("address_id", address_id)?;
            }
            Action::AddressStop { address_id } => {
                map.serialize_entry("cmd", "address_stop")?;
                map.serialize_entry("address_id", address_id)?;
            }
            Action::AddressRemove { address_id } => {
                map.serialize_entry("cmd", "address_remove")?;
                map.serialize_entry("address_id", address_id)?;
            }
            Action::AddressRename { address_id, name } => {
                map.serialize_entry("cmd", "address_rename")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("name", name.as_str())?;
            }
            Action::RouterMappingSet { enabled } => {
                map.serialize_entry("cmd", "router_mapping_set")?;
                map.serialize_entry("enabled", enabled)?;
            }
            Action::LanguageSet { language } => {
                map.serialize_entry("cmd", "language_set")?;
                map.serialize_entry("language", language)?;
            }
            Action::ShareExport { address_id } => {
                map.serialize_entry("cmd", "share_export")?;
                map.serialize_entry("address_id", address_id)?;
            }
            Action::ShareImport { code } => {
                map.serialize_entry("cmd", "share_import")?;
                map.serialize_entry("code", code)?;
            }
            Action::ShareScanFrame { frame } => {
                map.serialize_entry("cmd", "share_scan_frame")?;
                map.serialize_entry("pixels", frame.as_str())?;
            }
            Action::ShareSavePicture { address_id } => {
                map.serialize_entry("cmd", "share_save_picture")?;
                map.serialize_entry("address_id", address_id)?;
            }
            Action::ContactAdd {
                address_id,
                code,
                name,
            } => {
                map.serialize_entry("cmd", "contact_add")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("code", code)?;
                map.serialize_entry("name", name.as_str())?;
            }
            Action::ContactRename {
                address_id,
                contact_id,
                name,
            } => {
                map.serialize_entry("cmd", "contact_rename")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("contact_id", contact_id)?;
                map.serialize_entry("name", name.as_str())?;
            }
            Action::ContactAccept {
                address_id,
                contact_id,
            } => {
                map.serialize_entry("cmd", "contact_accept")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("contact_id", contact_id)?;
            }
            Action::ContactBlock {
                address_id,
                contact_id,
            } => {
                map.serialize_entry("cmd", "contact_block")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("contact_id", contact_id)?;
            }
            Action::ContactRemove {
                address_id,
                contact_id,
            } => {
                map.serialize_entry("cmd", "contact_remove")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("contact_id", contact_id)?;
            }
            Action::ConversationRead {
                address_id,
                contact_id,
                message_id,
            } => {
                map.serialize_entry("cmd", "conversation_read")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("contact_id", contact_id)?;
                map.serialize_entry("message_id", message_id)?;
            }
            Action::SendText {
                address_id,
                contact_id,
                message_id,
                text,
            } => {
                map.serialize_entry("cmd", "send_text")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("contact_id", contact_id)?;
                map.serialize_entry("message_id", message_id)?;
                map.serialize_entry("text", text)?;
            }
            Action::RotationPreview {
                address_id,
                chosen,
                grouping,
            } => {
                map.serialize_entry("cmd", "rotation_preview")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("chosen", chosen)?;
                map.serialize_entry("grouping", grouping)?;
            }
            Action::RotationStart {
                address_id,
                chosen,
                grouping,
            } => {
                map.serialize_entry("cmd", "rotation_start")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("chosen", chosen)?;
                map.serialize_entry("grouping", grouping)?;
            }
            Action::RotationCancel {
                rotation_id,
                contact_ids,
            } => {
                map.serialize_entry("cmd", "rotation_cancel")?;
                map.serialize_entry("rotation_id", rotation_id)?;
                map.serialize_entry("contact_ids", contact_ids)?;
            }
            Action::RotationRetire {
                rotation_id,
                contact_id,
            } => {
                map.serialize_entry("cmd", "rotation_retire")?;
                map.serialize_entry("rotation_id", rotation_id)?;
                map.serialize_entry("contact_id", contact_id)?;
            }
            Action::RotationLetBack {
                address_id,
                contact_id,
            } => {
                map.serialize_entry("cmd", "rotation_let_back")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("contact_id", contact_id)?;
            }
            Action::RequestsRead { address_id } => {
                map.serialize_entry("cmd", "requests_read")?;
                map.serialize_entry("address_id", address_id)?;
            }
            Action::RequestsSwitch { address_id, on } => {
                map.serialize_entry("cmd", "requests_switch")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("on", on)?;
            }
            Action::RequestsAccept {
                address_id,
                key,
                name,
            } => {
                map.serialize_entry("cmd", "requests_accept")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("key", key)?;
                map.serialize_entry("name", name.as_str())?;
            }
            Action::RequestsRefuse { address_id, key } => {
                map.serialize_entry("cmd", "requests_refuse")?;
                map.serialize_entry("address_id", address_id)?;
                map.serialize_entry("key", key)?;
            }
        }
        map.end()
    }
}

pub(crate) fn validate_action(action: &Action) -> Result<(), ErrorCode> {
    let (chosen, grouping) = match action {
        Action::RotationCancel { contact_ids, .. } => return validate_contacts(contact_ids),
        Action::RotationPreview {
            chosen, grouping, ..
        }
        | Action::RotationStart {
            chosen, grouping, ..
        } => (chosen, grouping),
        Action::SendText { message_id: id, .. }
        | Action::ConversationRead { message_id: id, .. }
        | Action::ConversationPage {
            before: Some(id), ..
        } => return proto::MessageId::try_from(id).map(|_| ()),
        _ => return Ok(()),
    };
    validate_contacts(chosen)?;
    let Grouping::Partition(groups) = grouping else {
        return Ok(());
    };
    if groups.is_empty() {
        return Err(ErrorCode::InvalidField);
    }
    if groups.len() > MAX_ROTATION_GROUPS {
        return Err(ErrorCode::LimitExceeded);
    }
    let mut total = 0usize;
    for group in groups {
        if group.is_empty() {
            return Err(ErrorCode::InvalidField);
        }
        if group.len() > MAX_ROTATION_CONTACTS {
            return Err(ErrorCode::LimitExceeded);
        }
        total += group.len();
        if total > MAX_ROTATION_CONTACTS {
            return Err(ErrorCode::LimitExceeded);
        }
    }
    Ok(())
}

fn validate_contacts(contacts: &[ContactId]) -> Result<(), ErrorCode> {
    if contacts.is_empty() {
        return Err(ErrorCode::InvalidField);
    }
    if contacts.len() > MAX_ROTATION_CONTACTS {
        return Err(ErrorCode::LimitExceeded);
    }
    Ok(())
}
