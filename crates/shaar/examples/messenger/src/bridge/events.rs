//! The closed set of events the core sends to the page.

use serde::ser::{Serialize, SerializeMap, Serializer};

use crate::bridge::ErrorCode;
use crate::bridge::codec::{Fields, WireValue, string_item};
use crate::bridge::view::{
    AddressId, AddressState, AddressView, AddressesView, ContactFollowedView, ContactId,
    ContactMovedView, ContactPath, ContactState, ContactView, ContactsView, ConversationPage,
    Fingerprint, FollowResult, KeyHex, MAX_ADDRESSES, MAX_CONTACTS, MAX_PAGE_MESSAGES,
    MAX_REQUEST_ROWS, MAX_ROTATION_CONTACTS, MAX_ROTATION_GROUPS, MAX_ROTATION_WARNINGS,
    MAX_ROTATIONS, MessageDirection, MessageId, MessageState, MessageStateView, MessageText,
    MessageView, RequestId, RequestRowView, RequestsView, RotationGroupStateView,
    RotationGroupView, RotationId, RotationMemberView, RotationPreviewView, RotationProgress,
    RotationStateView, RotationTargetCode, RotationWarning, RotationsView, ShareCodeText,
    ShareCodeView, ShareImportedView, parse_display_name,
};
use crate::core::Language;

/// One message from the core to the page.
///
/// An answer to a command repeats the command's `request_id`; an unsolicited
/// update carries none. Every error carries only a stable [`ErrorCode`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    /// The repeated request identifier of an answer, or `None` for a push.
    pub request_id: Option<RequestId>,
    /// The closed event payload.
    pub body: EventBody,
}

/// The closed set of event payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventBody {
    /// The addresses snapshot.
    Addresses(AddressesView),
    /// The saved language of the page.
    Language(Language),
    /// The contacts snapshot of one address.
    Contacts(ContactsView),
    /// One bounded page of a conversation.
    Conversation(ConversationPage),
    /// The new state of one message.
    MessageState(MessageStateView),
    /// The result of a rotation preview.
    RotationPreview(RotationPreviewView),
    /// The key changes and where their contacts stand.
    Rotations(RotationsView),
    /// The request inbox of one address.
    Requests(RequestsView),
    /// A contact moved to another address.
    ContactMoved(ContactMovedView),
    /// A contact changed its key, and it was followed or refused.
    ContactFollowed(ContactFollowedView),
    /// The share code of one address.
    ShareCode(ShareCodeView),
    /// The validated result of a share code import.
    ShareImported(ShareImportedView),
    /// The picture of one address is written where the user chose.
    SharePictureSaved(AddressId),
    /// A typed error with a stable code and no internals.
    Error(ErrorCode),
    /// A typed error about one contact, on the wire an `error` that names it.
    ContactError {
        code: ErrorCode,
        contact_id: ContactId,
    },
}

impl Event {
    /// An answer to a command; the request identifier is repeated.
    pub fn answer(request_id: RequestId, body: EventBody) -> Self {
        Self {
            request_id: Some(request_id),
            body,
        }
    }

    /// An unsolicited event.
    pub fn push(body: EventBody) -> Self {
        Self {
            request_id: None,
            body,
        }
    }

    /// An error answer to a command.
    pub fn answer_error(request_id: RequestId, code: ErrorCode) -> Self {
        Self::answer(request_id, EventBody::Error(code))
    }

    /// An unsolicited error event.
    pub fn push_error(code: ErrorCode) -> Self {
        Self::push(EventBody::Error(code))
    }
}

impl Serialize for Event {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(request_id) = &self.request_id {
            map.serialize_entry("id", request_id)?;
        }
        match &self.body {
            EventBody::Addresses(view) => {
                map.serialize_entry("type", "addresses")?;
                map.serialize_entry("addresses", &view.addresses)?;
                if view.router_mapping {
                    map.serialize_entry("router_mapping", &true)?;
                }
            }
            EventBody::Language(language) => {
                map.serialize_entry("type", "language")?;
                map.serialize_entry("language", language)?;
            }
            EventBody::Contacts(view) => {
                map.serialize_entry("type", "contacts")?;
                map.serialize_entry("address_id", &view.address_id)?;
                map.serialize_entry("contacts", &view.contacts)?;
            }
            EventBody::Conversation(page) => {
                map.serialize_entry("type", "conversation")?;
                map.serialize_entry("address_id", &page.address_id)?;
                map.serialize_entry("contact_id", &page.contact_id)?;
                map.serialize_entry("messages", &page.messages)?;
                map.serialize_entry("has_more", &page.has_more)?;
            }
            EventBody::MessageState(view) => {
                map.serialize_entry("type", "message_state")?;
                map.serialize_entry("address_id", &view.address_id)?;
                map.serialize_entry("contact_id", &view.contact_id)?;
                map.serialize_entry("message_id", &view.message_id)?;
                map.serialize_entry("state", &view.state)?;
            }
            EventBody::RotationPreview(view) => {
                map.serialize_entry("type", "rotation_preview")?;
                map.serialize_entry("address_id", &view.address_id)?;
                map.serialize_entry("groups", &view.groups)?;
                map.serialize_entry("warnings", &view.warnings)?;
            }
            EventBody::Rotations(view) => {
                map.serialize_entry("type", "rotations")?;
                map.serialize_entry("items", &view.items)?;
            }
            EventBody::Requests(view) => {
                map.serialize_entry("type", "requests")?;
                map.serialize_entry("address_id", &view.address_id)?;
                map.serialize_entry("on", &view.on)?;
                map.serialize_entry("rows", &view.rows)?;
                map.serialize_entry("full", &view.full.to_string())?;
                map.serialize_entry("overflow", &view.overflow.to_string())?;
                map.serialize_entry("accepting", &view.accepting)?;
                map.serialize_entry(
                    "may_be_accepted_on_restart",
                    &view.may_be_accepted_on_restart,
                )?;
            }
            EventBody::ContactMoved(view) => {
                map.serialize_entry("type", "contact_moved")?;
                map.serialize_entry("from_address_id", &view.from_address_id)?;
                map.serialize_entry("to_address_id", &view.to_address_id)?;
                map.serialize_entry("contact_id", &view.contact_id)?;
            }
            EventBody::ContactFollowed(view) => {
                map.serialize_entry("type", "contact_followed")?;
                map.serialize_entry("address_id", &view.address_id)?;
                map.serialize_entry("contact_id", &view.contact_id)?;
                map.serialize_entry("result", &view.result)?;
            }
            EventBody::ShareCode(view) => {
                map.serialize_entry("type", "share_code")?;
                map.serialize_entry("address_id", &view.address_id)?;
                map.serialize_entry("code", &view.code)?;
            }
            EventBody::ShareImported(view) => {
                map.serialize_entry("type", "share_imported")?;
                map.serialize_entry("code", &view.code)?;
                map.serialize_entry("fingerprint", &view.fingerprint)?;
            }
            EventBody::SharePictureSaved(address_id) => {
                map.serialize_entry("type", "share_picture_saved")?;
                map.serialize_entry("address_id", address_id)?;
            }
            EventBody::Error(code) => {
                map.serialize_entry("type", "error")?;
                map.serialize_entry("code", code)?;
            }
            EventBody::ContactError { code, contact_id } => {
                map.serialize_entry("type", "error")?;
                map.serialize_entry("code", code)?;
                map.serialize_entry("contact_id", contact_id)?;
            }
        }
        map.end()
    }
}

pub(crate) fn event_from_wire(value: WireValue) -> Result<Event, ErrorCode> {
    let mut fields = Fields::new(value)?;
    let request_id = match fields.take("id") {
        Some(WireValue::String(text)) => Some(RequestId::from_string(text)?),
        Some(_) => return Err(ErrorCode::WrongType),
        None => None,
    };
    let kind = fields.take_string("type")?;
    let body = match kind.as_str() {
        "addresses" => {
            fields.deny_unknown(&["addresses", "router_mapping"])?;
            let items = fields.take_array("addresses")?;
            // Present only when on.
            let router_mapping = match fields.take("router_mapping") {
                None => false,
                Some(WireValue::Bool(true)) => true,
                Some(_) => return Err(ErrorCode::InvalidField),
            };
            EventBody::Addresses(AddressesView {
                addresses: parse_addresses(items)?,
                router_mapping,
            })
        }
        "language" => {
            fields.deny_unknown(&["language"])?;
            let code = fields.take_string("language")?;
            EventBody::Language(Language::from_code(&code).ok_or(ErrorCode::InvalidField)?)
        }
        "contacts" => {
            fields.deny_unknown(&["address_id", "contacts"])?;
            let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
            let items = fields.take_array("contacts")?;
            EventBody::Contacts(ContactsView {
                address_id,
                contacts: parse_contacts(items)?,
            })
        }
        "conversation" => {
            fields.deny_unknown(&["address_id", "contact_id", "messages", "has_more"])?;
            let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
            let contact_id = ContactId::from_string(fields.take_string("contact_id")?)?;
            let items = fields.take_array("messages")?;
            let messages = parse_messages(items)?;
            let has_more = fields.take_bool("has_more")?;
            EventBody::Conversation(ConversationPage {
                address_id,
                contact_id,
                messages,
                has_more,
            })
        }
        "message_state" => {
            fields.deny_unknown(&["address_id", "contact_id", "message_id", "state"])?;
            let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
            let contact_id = ContactId::from_string(fields.take_string("contact_id")?)?;
            let message_id = MessageId::from_string(fields.take_string("message_id")?)?;
            let state = MessageState::from_code(&fields.take_string("state")?)
                .ok_or(ErrorCode::InvalidField)?;
            EventBody::MessageState(MessageStateView {
                address_id,
                contact_id,
                message_id,
                state,
            })
        }
        "rotation_preview" => {
            fields.deny_unknown(&["address_id", "groups", "warnings"])?;
            let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
            let items = fields.take_array("groups")?;
            let groups = parse_rotation_groups(items)?;
            let items = fields.take_array("warnings")?;
            let warnings = parse_rotation_warnings(items)?;
            EventBody::RotationPreview(RotationPreviewView {
                address_id,
                groups,
                warnings,
            })
        }
        "rotations" => {
            fields.deny_unknown(&["items"])?;
            let items = fields.take_array("items")?;
            EventBody::Rotations(RotationsView {
                items: parse_rotations(items)?,
            })
        }
        "requests" => {
            fields.deny_unknown(&[
                "address_id",
                "on",
                "rows",
                "full",
                "overflow",
                "accepting",
                "may_be_accepted_on_restart",
            ])?;
            let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
            let on = fields.take_bool("on")?;
            let rows = parse_request_rows(fields.take_array("rows")?)?;
            let full = number_of(fields.take_string("full")?)?;
            let overflow = number_of(fields.take_string("overflow")?)?;
            let accepting = fields.take_bool("accepting")?;
            let may_be_accepted_on_restart =
                parse_key_hex_list(fields.take_array("may_be_accepted_on_restart")?)?;
            EventBody::Requests(RequestsView {
                address_id,
                on,
                rows,
                full,
                overflow,
                accepting,
                may_be_accepted_on_restart,
            })
        }
        "contact_moved" => {
            fields.deny_unknown(&["from_address_id", "to_address_id", "contact_id"])?;
            EventBody::ContactMoved(ContactMovedView {
                from_address_id: AddressId::from_string(fields.take_string("from_address_id")?)?,
                to_address_id: AddressId::from_string(fields.take_string("to_address_id")?)?,
                contact_id: ContactId::from_string(fields.take_string("contact_id")?)?,
            })
        }
        "contact_followed" => {
            fields.deny_unknown(&["address_id", "contact_id", "result"])?;
            let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
            let contact_id = ContactId::from_string(fields.take_string("contact_id")?)?;
            let result = FollowResult::from_code(&fields.take_string("result")?)
                .ok_or(ErrorCode::InvalidField)?;
            EventBody::ContactFollowed(ContactFollowedView {
                address_id,
                contact_id,
                result,
            })
        }
        "share_code" => {
            fields.deny_unknown(&["address_id", "code"])?;
            let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
            let code = ShareCodeText::from_string(fields.take_string("code")?)?;
            EventBody::ShareCode(ShareCodeView { address_id, code })
        }
        "share_imported" => {
            fields.deny_unknown(&["code", "fingerprint"])?;
            let code = ShareCodeText::from_string(fields.take_string("code")?)?;
            let fingerprint = Fingerprint::from_string(fields.take_string("fingerprint")?)?;
            EventBody::ShareImported(ShareImportedView { code, fingerprint })
        }
        "share_picture_saved" => {
            fields.deny_unknown(&["address_id"])?;
            let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
            EventBody::SharePictureSaved(address_id)
        }
        "error" => {
            fields.deny_unknown(&["code", "contact_id"])?;
            let code = ErrorCode::from_code(&fields.take_string("code")?)
                .ok_or(ErrorCode::InvalidField)?;
            match fields.take("contact_id") {
                None => EventBody::Error(code),
                Some(value) => EventBody::ContactError {
                    code,
                    contact_id: ContactId::from_string(string_item(value)?)?,
                },
            }
        }
        _ => return Err(ErrorCode::UnknownEvent),
    };
    let event = Event { request_id, body };
    validate_event(&event)?;
    Ok(event)
}

fn parse_addresses(items: Vec<WireValue>) -> Result<Vec<AddressView>, ErrorCode> {
    if items.len() > MAX_ADDRESSES {
        return Err(ErrorCode::LimitExceeded);
    }
    let mut addresses = Vec::with_capacity(items.len());
    for item in items {
        let mut fields = Fields::new(item)?;
        fields.deny_unknown(&["id", "name", "state"])?;
        let id = AddressId::from_string(fields.take_string("id")?)?;
        let name = parse_display_name(&fields.take_string("name")?)?;
        let state = AddressState::from_code(&fields.take_string("state")?)
            .ok_or(ErrorCode::InvalidField)?;
        addresses.push(AddressView { id, name, state });
    }
    Ok(addresses)
}

fn parse_contacts(items: Vec<WireValue>) -> Result<Vec<ContactView>, ErrorCode> {
    if items.len() > MAX_CONTACTS {
        return Err(ErrorCode::LimitExceeded);
    }
    let mut contacts = Vec::with_capacity(items.len());
    for item in items {
        let mut fields = Fields::new(item)?;
        fields.deny_unknown(&["id", "name", "fingerprint", "state", "unread", "path"])?;
        let id = ContactId::from_string(fields.take_string("id")?)?;
        let name = parse_display_name(&fields.take_string("name")?)?;
        let fingerprint = Fingerprint::from_string(fields.take_string("fingerprint")?)?;
        let state = ContactState::from_code(&fields.take_string("state")?)
            .ok_or(ErrorCode::InvalidField)?;
        let unread = parse_unread(fields.take("unread"))?;
        let path = parse_path(fields.take("path"))?;
        contacts.push(ContactView {
            id,
            name,
            fingerprint,
            state,
            unread,
            path,
        });
    }
    Ok(contacts)
}

/// An absent count is zero; a present one is a canonical number above zero.
fn parse_unread(value: Option<WireValue>) -> Result<u64, ErrorCode> {
    let Some(value) = value else {
        return Ok(0);
    };
    let text = string_item(value)?;
    text.parse::<u64>()
        .ok()
        .filter(|&number| number > 0 && number.to_string() == text)
        .ok_or(ErrorCode::InvalidField)
}

/// An absent path is a contact without a live session.
fn parse_path(value: Option<WireValue>) -> Result<Option<ContactPath>, ErrorCode> {
    value
        .map(|value| ContactPath::from_code(&string_item(value)?).ok_or(ErrorCode::InvalidField))
        .transpose()
}

fn parse_messages(items: Vec<WireValue>) -> Result<Vec<MessageView>, ErrorCode> {
    if items.len() > MAX_PAGE_MESSAGES {
        return Err(ErrorCode::LimitExceeded);
    }
    let mut messages = Vec::with_capacity(items.len());
    for item in items {
        let mut fields = Fields::new(item)?;
        fields.deny_unknown(&["id", "direction", "text", "state"])?;
        let id = MessageId::from_string(fields.take_string("id")?)?;
        let direction = MessageDirection::from_code(&fields.take_string("direction")?)
            .ok_or(ErrorCode::InvalidField)?;
        let text = MessageText::from_string(fields.take_string("text")?)?;
        let state = MessageState::from_code(&fields.take_string("state")?)
            .ok_or(ErrorCode::InvalidField)?;
        messages.push(MessageView {
            id,
            direction,
            text,
            state,
        });
    }
    Ok(messages)
}

fn parse_rotation_groups(items: Vec<WireValue>) -> Result<Vec<RotationGroupView>, ErrorCode> {
    if items.is_empty() {
        return Err(ErrorCode::InvalidField);
    }
    if items.len() > MAX_ROTATION_GROUPS {
        return Err(ErrorCode::LimitExceeded);
    }
    let mut groups = Vec::with_capacity(items.len());
    let mut total = 0usize;
    for item in items {
        let mut fields = Fields::new(item)?;
        fields.deny_unknown(&["target", "contacts"])?;
        let target = RotationTargetCode::from_code(&fields.take_string("target")?)
            .ok_or(ErrorCode::InvalidField)?;
        let members = fields.take_array("contacts")?;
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
        let mut contacts = Vec::with_capacity(members.len());
        for member in members {
            contacts.push(ContactId::from_string(string_item(member)?)?);
        }
        groups.push(RotationGroupView { target, contacts });
    }
    Ok(groups)
}

fn parse_rotations(items: Vec<WireValue>) -> Result<Vec<RotationStateView>, ErrorCode> {
    if items.len() > MAX_ROTATIONS {
        return Err(ErrorCode::LimitExceeded);
    }
    let mut rotations = Vec::with_capacity(items.len());
    for item in items {
        let mut fields = Fields::new(item)?;
        fields.deny_unknown(&[
            "rotation_id",
            "address_id",
            "window_end",
            "source_state",
            "groups",
        ])?;
        let rotation_id = RotationId::from_string(fields.take_string("rotation_id")?)?;
        let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
        let window_end: u64 = fields
            .take_string("window_end")?
            .parse()
            .map_err(|_| ErrorCode::InvalidField)?;
        let source_state = AddressState::from_code(&fields.take_string("source_state")?)
            .ok_or(ErrorCode::InvalidField)?;
        let mut groups = Vec::new();
        for group in fields.take_array("groups")? {
            groups.push(parse_group_state(group)?);
        }
        rotations.push(RotationStateView {
            rotation_id,
            address_id,
            window_end,
            source_state,
            groups,
        });
    }
    Ok(rotations)
}

fn parse_group_state(item: WireValue) -> Result<RotationGroupStateView, ErrorCode> {
    let mut fields = Fields::new(item)?;
    fields.deny_unknown(&["address_id", "state", "contacts"])?;
    let address_id = AddressId::from_string(fields.take_string("address_id")?)?;
    let state =
        AddressState::from_code(&fields.take_string("state")?).ok_or(ErrorCode::InvalidField)?;
    let mut contacts = Vec::new();
    for member in fields.take_array("contacts")? {
        let mut fields = Fields::new(member)?;
        fields.deny_unknown(&["contact_id", "name", "progress"])?;
        contacts.push(RotationMemberView {
            contact_id: ContactId::from_string(fields.take_string("contact_id")?)?,
            name: parse_display_name(&fields.take_string("name")?)?,
            progress: RotationProgress::from_code(&fields.take_string("progress")?)
                .ok_or(ErrorCode::InvalidField)?,
        });
    }
    Ok(RotationGroupStateView {
        address_id,
        state,
        contacts,
    })
}

fn parse_rotation_warnings(items: Vec<WireValue>) -> Result<Vec<RotationWarning>, ErrorCode> {
    if items.len() > MAX_ROTATION_WARNINGS {
        return Err(ErrorCode::LimitExceeded);
    }
    let mut warnings = Vec::with_capacity(items.len());
    for item in items {
        let text = string_item(item)?;
        let warning = RotationWarning::from_code(&text).ok_or(ErrorCode::InvalidField)?;
        warnings.push(warning);
    }
    Ok(warnings)
}

/// A decimal text of a number, canonical.
fn number_of(text: String) -> Result<u64, ErrorCode> {
    let number: u64 = text.parse().map_err(|_| ErrorCode::InvalidField)?;
    (number.to_string() == text)
        .then_some(number)
        .ok_or(ErrorCode::InvalidField)
}

fn parse_request_rows(items: Vec<WireValue>) -> Result<Vec<RequestRowView>, ErrorCode> {
    if items.len() > MAX_REQUEST_ROWS {
        return Err(ErrorCode::LimitExceeded);
    }
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        let mut fields = Fields::new(item)?;
        fields.deny_unknown(&["key", "first_ms"])?;
        let key = KeyHex::from_string(fields.take_string("key")?)?;
        let first_ms = number_of(fields.take_string("first_ms")?)?;
        rows.push(RequestRowView { key, first_ms });
    }
    Ok(rows)
}

fn parse_key_hex_list(items: Vec<WireValue>) -> Result<Vec<KeyHex>, ErrorCode> {
    if items.len() > MAX_REQUEST_ROWS {
        return Err(ErrorCode::LimitExceeded);
    }
    items
        .into_iter()
        .map(|item| KeyHex::from_string(string_item(item)?))
        .collect()
}

pub(crate) fn validate_event(event: &Event) -> Result<(), ErrorCode> {
    match &event.body {
        EventBody::Addresses(view) => {
            if view.addresses.len() > MAX_ADDRESSES {
                return Err(ErrorCode::LimitExceeded);
            }
        }
        EventBody::Contacts(view) => {
            if view.contacts.len() > MAX_CONTACTS {
                return Err(ErrorCode::LimitExceeded);
            }
        }
        EventBody::Conversation(page) => {
            if page.messages.len() > MAX_PAGE_MESSAGES {
                return Err(ErrorCode::LimitExceeded);
            }
        }
        EventBody::RotationPreview(view) => {
            if view.groups.is_empty() {
                return Err(ErrorCode::InvalidField);
            }
            if view.groups.len() > MAX_ROTATION_GROUPS {
                return Err(ErrorCode::LimitExceeded);
            }
            if view.warnings.len() > MAX_ROTATION_WARNINGS {
                return Err(ErrorCode::LimitExceeded);
            }
            let mut total = 0usize;
            for group in &view.groups {
                if group.contacts.is_empty() {
                    return Err(ErrorCode::InvalidField);
                }
                if group.contacts.len() > MAX_ROTATION_CONTACTS {
                    return Err(ErrorCode::LimitExceeded);
                }
                total += group.contacts.len();
                if total > MAX_ROTATION_CONTACTS {
                    return Err(ErrorCode::LimitExceeded);
                }
            }
        }
        EventBody::Rotations(view) => {
            let groups = || view.items.iter().flat_map(|item| &item.groups);
            let contacts: usize = groups().map(|group| group.contacts.len()).sum();
            if view.items.len() > MAX_ROTATIONS || contacts > MAX_CONTACTS {
                return Err(ErrorCode::LimitExceeded);
            }
        }
        EventBody::Requests(view) => {
            if view.rows.len() > MAX_REQUEST_ROWS
                || view.may_be_accepted_on_restart.len() > MAX_REQUEST_ROWS
            {
                return Err(ErrorCode::LimitExceeded);
            }
        }
        EventBody::ContactMoved(_)
        | EventBody::ContactFollowed(_)
        | EventBody::MessageState(_)
        | EventBody::ShareCode(_)
        | EventBody::ShareImported(_)
        | EventBody::Language(_)
        | EventBody::SharePictureSaved(_)
        | EventBody::Error(_)
        | EventBody::ContactError { .. } => {}
    }
    Ok(())
}
