//! The total parser of one command: every field of the closed set, taken and bounded.

use crate::bridge::ErrorCode;
use crate::bridge::codec::{Fields, WireValue, string_item};
use crate::bridge::commands::{Action, Command, Grouping, ScanFrame};
use crate::bridge::view::{
    AddressId, ContactId, KeyHex, MAX_ROTATION_CONTACTS, MAX_ROTATION_GROUPS, MessageId,
    MessageText, RequestId, RotationId, ShareCodeText, parse_display_name,
};
use crate::core::{DisplayName, Language, proto};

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
        "language_set" => {
            fields.deny_unknown(&["language"])?;
            Action::LanguageSet {
                language: take_language(&mut fields)?,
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
        "share_scan_frame" => {
            fields.deny_unknown(&["pixels"])?;
            Action::ShareScanFrame {
                frame: ScanFrame::from_string(fields.take_string("pixels")?)?,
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
        "requests_read" => {
            fields.deny_unknown(&["address_id"])?;
            Action::RequestsRead {
                address_id: take_address_id(&mut fields)?,
            }
        }
        "requests_switch" => {
            fields.deny_unknown(&["address_id", "on"])?;
            Action::RequestsSwitch {
                address_id: take_address_id(&mut fields)?,
                on: fields.take_bool("on")?,
            }
        }
        "requests_accept" => {
            fields.deny_unknown(&["address_id", "key", "name"])?;
            Action::RequestsAccept {
                address_id: take_address_id(&mut fields)?,
                key: take_key(&mut fields)?,
                name: take_name(&mut fields)?,
            }
        }
        "requests_refuse" => {
            fields.deny_unknown(&["address_id", "key"])?;
            Action::RequestsRefuse {
                address_id: take_address_id(&mut fields)?,
                key: take_key(&mut fields)?,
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

fn take_language(fields: &mut Fields) -> Result<Language, ErrorCode> {
    Language::from_code(&fields.take_string("language")?).ok_or(ErrorCode::InvalidField)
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

/// The key of a request row, as lowercase hexadecimal.
fn take_key(fields: &mut Fields) -> Result<KeyHex, ErrorCode> {
    KeyHex::from_string(fields.take_string("key")?)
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
