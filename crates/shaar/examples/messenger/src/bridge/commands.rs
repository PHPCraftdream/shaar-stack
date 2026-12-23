//! The closed set of page intents.

use serde::ser::{Serialize, SerializeMap, Serializer};

use crate::bridge::ErrorCode;
use crate::bridge::codec::{Fields, WireValue, string_item};
use crate::bridge::view::{
    AddressId, ContactId, MAX_ROTATION_CONTACTS, MAX_ROTATION_GROUPS, MessageId, MessageText,
    RequestId, RotationId, ShareCodeText, parse_display_name,
};
use crate::core::{DisplayName, proto};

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
    /// Export the share code text of an address.
    ShareExport { address_id: AddressId },
    /// Validate an imported share code text and return its fingerprint.
    ShareImport { code: ShareCodeText },
    /// Let the user choose a QR picture; the core opens the dialog and reads the file, so
    /// no path crosses the bridge.
    SharePickPicture,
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
            Action::ShareExport { address_id } => {
                map.serialize_entry("cmd", "share_export")?;
                map.serialize_entry("address_id", address_id)?;
            }
            Action::ShareImport { code } => {
                map.serialize_entry("cmd", "share_import")?;
                map.serialize_entry("code", code)?;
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
        }
        map.end()
    }
}

pub(crate) fn command_from_wire(value: WireValue) -> Result<Command, ErrorCode> {
    let mut fields = Fields::new(value)?;
    let request_id = RequestId::from_string(fields.take_string("id")?)?;
    let command = fields.take_string("cmd")?;
    let action = match command.as_str() {
        "page_ready" => {
            fields.deny_unknown(&[])?;
            Action::PageReady
        }
        "address_create" => {
            fields.deny_unknown(&["name"])?;
            Action::AddressCreate {
                name: take_name(&mut fields)?,
            }
        }
        "share_pick_picture" => {
            fields.deny_unknown(&[])?;
            Action::SharePickPicture
        }
        "conversation_page" => {
            fields.deny_unknown(&["address_id", "contact_id", "before"])?;
            Action::ConversationPage {
                address_id: take_address_id(&mut fields)?,
                contact_id: take_contact_id(&mut fields)?,
                before: match fields.take("before") {
                    None => None,
                    Some(value) => Some(message_id_of(string_item(value)?)?),
                },
            }
        }
        "address_start" => {
            fields.deny_unknown(&["address_id"])?;
            Action::AddressStart {
                address_id: take_address_id(&mut fields)?,
            }
        }
        "address_pause" => {
            fields.deny_unknown(&["address_id"])?;
            Action::AddressPause {
                address_id: take_address_id(&mut fields)?,
            }
        }
        "address_resume" => {
            fields.deny_unknown(&["address_id"])?;
            Action::AddressResume {
                address_id: take_address_id(&mut fields)?,
            }
        }
        "address_stop" => {
            fields.deny_unknown(&["address_id"])?;
            Action::AddressStop {
                address_id: take_address_id(&mut fields)?,
            }
        }
        "address_remove" => {
            fields.deny_unknown(&["address_id"])?;
            Action::AddressRemove {
                address_id: take_address_id(&mut fields)?,
            }
        }
        "address_rename" => {
            fields.deny_unknown(&["address_id", "name"])?;
            Action::AddressRename {
                address_id: take_address_id(&mut fields)?,
                name: take_name(&mut fields)?,
            }
        }
        "router_mapping_set" => {
            fields.deny_unknown(&["enabled"])?;
            Action::RouterMappingSet {
                enabled: fields.take_bool("enabled")?,
            }
        }
        "share_export" => {
            fields.deny_unknown(&["address_id"])?;
            Action::ShareExport {
                address_id: take_address_id(&mut fields)?,
            }
        }
        "share_import" => {
            fields.deny_unknown(&["code"])?;
            Action::ShareImport {
                code: take_share_code(&mut fields)?,
            }
        }
        "share_save_picture" => {
            fields.deny_unknown(&["address_id"])?;
            Action::ShareSavePicture {
                address_id: take_address_id(&mut fields)?,
            }
        }
        "contact_add" => {
            fields.deny_unknown(&["address_id", "code", "name"])?;
            Action::ContactAdd {
                address_id: take_address_id(&mut fields)?,
                code: take_share_code(&mut fields)?,
                name: take_name(&mut fields)?,
            }
        }
        "contact_rename" => {
            fields.deny_unknown(&["address_id", "contact_id", "name"])?;
            Action::ContactRename {
                address_id: take_address_id(&mut fields)?,
                contact_id: take_contact_id(&mut fields)?,
                name: take_name(&mut fields)?,
            }
        }
        "contact_accept" => {
            fields.deny_unknown(&["address_id", "contact_id"])?;
            Action::ContactAccept {
                address_id: take_address_id(&mut fields)?,
                contact_id: take_contact_id(&mut fields)?,
            }
        }
        "contact_block" => {
            fields.deny_unknown(&["address_id", "contact_id"])?;
            Action::ContactBlock {
                address_id: take_address_id(&mut fields)?,
                contact_id: take_contact_id(&mut fields)?,
            }
        }
        "contact_remove" => {
            fields.deny_unknown(&["address_id", "contact_id"])?;
            Action::ContactRemove {
                address_id: take_address_id(&mut fields)?,
                contact_id: take_contact_id(&mut fields)?,
            }
        }
        "conversation_read" => {
            fields.deny_unknown(&["address_id", "contact_id", "message_id"])?;
            Action::ConversationRead {
                address_id: take_address_id(&mut fields)?,
                contact_id: take_contact_id(&mut fields)?,
                message_id: message_id_of(fields.take_string("message_id")?)?,
            }
        }
        "send_text" => {
            fields.deny_unknown(&["address_id", "contact_id", "message_id", "text"])?;
            Action::SendText {
                address_id: take_address_id(&mut fields)?,
                contact_id: take_contact_id(&mut fields)?,
                message_id: message_id_of(fields.take_string("message_id")?)?,
                text: MessageText::from_string(fields.take_string("text")?)?,
            }
        }
        "rotation_preview" => {
            let (address_id, chosen, grouping) = take_choice(&mut fields)?;
            Action::RotationPreview {
                address_id,
                chosen,
                grouping,
            }
        }
        "rotation_start" => {
            let (address_id, chosen, grouping) = take_choice(&mut fields)?;
            Action::RotationStart {
                address_id,
                chosen,
                grouping,
            }
        }
        "rotation_cancel" => {
            fields.deny_unknown(&["rotation_id", "contact_ids"])?;
            Action::RotationCancel {
                rotation_id: take_rotation_id(&mut fields)?,
                contact_ids: take_contacts(&mut fields, "contact_ids")?,
            }
        }
        "rotation_retire" => {
            fields.deny_unknown(&["rotation_id", "contact_id"])?;
            Action::RotationRetire {
                rotation_id: take_rotation_id(&mut fields)?,
                contact_id: take_contact_id(&mut fields)?,
            }
        }
        "rotation_let_back" => {
            fields.deny_unknown(&["address_id", "contact_id"])?;
            Action::RotationLetBack {
                address_id: take_address_id(&mut fields)?,
                contact_id: take_contact_id(&mut fields)?,
            }
        }
        _ => return Err(ErrorCode::UnknownCommand),
    };
    Ok(Command { request_id, action })
}

/// The address, contacts and grouping of a rotation command.
fn take_choice(fields: &mut Fields) -> Result<(AddressId, Vec<ContactId>, Grouping), ErrorCode> {
    fields.deny_unknown(&["address_id", "chosen", "grouping"])?;
    let address_id = take_address_id(fields)?;
    let chosen = take_contacts(fields, "chosen")?;
    let grouping = grouping_from_fields(fields.take_object("grouping")?)?;
    Ok((address_id, chosen, grouping))
}

fn take_address_id(fields: &mut Fields) -> Result<AddressId, ErrorCode> {
    AddressId::from_string(fields.take_string("address_id")?)
}

fn take_contact_id(fields: &mut Fields) -> Result<ContactId, ErrorCode> {
    ContactId::from_string(fields.take_string("contact_id")?)
}

/// A message identifier in the form the conversation protocol can carry.
fn message_id_of(text: String) -> Result<MessageId, ErrorCode> {
    let id = MessageId::from_string(text)?;
    proto::MessageId::try_from(&id)?;
    Ok(id)
}

fn take_name(fields: &mut Fields) -> Result<DisplayName, ErrorCode> {
    parse_display_name(&fields.take_string("name")?)
}

fn take_share_code(fields: &mut Fields) -> Result<ShareCodeText, ErrorCode> {
    ShareCodeText::from_string(fields.take_string("code")?)
}

fn take_rotation_id(fields: &mut Fields) -> Result<RotationId, ErrorCode> {
    RotationId::from_string(fields.take_string("rotation_id")?)
}

/// The contacts a command names: at least one, no more than one change takes.
fn take_contacts(fields: &mut Fields, name: &str) -> Result<Vec<ContactId>, ErrorCode> {
    let items = fields.take_array(name)?;
    if items.is_empty() {
        return Err(ErrorCode::InvalidField);
    }
    if items.len() > MAX_ROTATION_CONTACTS {
        return Err(ErrorCode::LimitExceeded);
    }
    let mut chosen = Vec::with_capacity(items.len());
    for item in items {
        chosen.push(ContactId::from_string(string_item(item)?)?);
    }
    Ok(chosen)
}

fn grouping_from_fields(mut fields: Fields) -> Result<Grouping, ErrorCode> {
    let kind = fields.take_string("kind")?;
    match kind.as_str() {
        "one_new_key" => {
            fields.deny_unknown(&[])?;
            Ok(Grouping::OneNewKey)
        }
        "per_contact" => {
            fields.deny_unknown(&[])?;
            Ok(Grouping::PerContact)
        }
        "partition" => {
            fields.deny_unknown(&["groups"])?;
            let items = fields.take_array("groups")?;
            if items.is_empty() {
                return Err(ErrorCode::InvalidField);
            }
            if items.len() > MAX_ROTATION_GROUPS {
                return Err(ErrorCode::LimitExceeded);
            }
            let mut groups = Vec::with_capacity(items.len());
            let mut total = 0usize;
            for item in items {
                let members = match item {
                    WireValue::Array(members) => members,
                    _ => return Err(ErrorCode::WrongType),
                };
                if members.is_empty() {
                    return Err(ErrorCode::InvalidField);
                }
                if members.len() > MAX_ROTATION_CONTACTS {
                    return Err(ErrorCode::LimitExceeded);
                }
                total += members.len();
                if total > MAX_ROTATION_CONTACTS {
                    return Err(ErrorCode::LimitExceeded);
                }
                let mut group = Vec::with_capacity(members.len());
                for member in members {
                    group.push(ContactId::from_string(string_item(member)?)?);
                }
                groups.push(group);
            }
            Ok(Grouping::Partition(groups))
        }
        _ => Err(ErrorCode::InvalidField),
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
