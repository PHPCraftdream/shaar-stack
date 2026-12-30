//! Type-level guard: the public bridge surface carries no SDK secret type.

use crate::bridge::{
    Action, AddressId, AddressState, AddressView, AddressesView, Command, ContactFollowedView,
    ContactId, ContactMovedView, ContactPath, ContactState, ContactView, ContactsView,
    ConversationPage, DisplayName, ErrorCode, Event, EventBody, Fingerprint, FollowResult,
    Grouping, Language, MessageDirection, MessageId, MessageState, MessageStateView, MessageText,
    MessageView, RequestId, RotationGroupStateView, RotationGroupView, RotationId,
    RotationMemberView, RotationPreviewView, RotationProgress, RotationStateView,
    RotationTargetCode, RotationWarning, RotationsView, ScanFrame, ShareCodeText, ShareCodeView,
    ShareImportedView, decode_event, encode_command, encode_event,
};

const SECRET_TYPES: &[&str] = &[
    "shaar",
    "Identity",
    "AddressKey",
    "ServerConfig",
    "ClientConfig",
    "ProvisionPaths",
    "PasswordSources",
    "Password",
    "Zeroizing",
    "PathBuf",
    "std::path",
    "std::fs",
    "std::env",
];

const ALLOWED_FIELDS: &[&str] = &[
    "id",
    "cmd",
    "type",
    "code",
    "address_id",
    "contact_id",
    "name",
    "state",
    "fingerprint",
    "messages",
    "has_more",
    "direction",
    "text",
    "message_id",
    "before",
    "chosen",
    "grouping",
    "kind",
    "groups",
    "addresses",
    "contacts",
    "target",
    "warnings",
    "items",
    "rotation_id",
    "window_end",
    "source_state",
    "progress",
    "from_address_id",
    "to_address_id",
    "contact_ids",
    "on",
    "key",
    "first_ms",
    "rows",
    "full",
    "overflow",
    "accepting",
    "may_be_accepted_on_restart",
    "result",
    "path",
    "router_mapping",
    "language",
    "enabled",
    "pixels",
];

fn check_keys(value: &serde_json::Value) {
    match value {
        serde_json::Value::Object(entries) => {
            for (key, child) in entries {
                assert!(
                    ALLOWED_FIELDS.contains(&key.as_str()),
                    "unexpected field {key}"
                );
                check_keys(child);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                check_keys(item);
            }
        }
        _ => {}
    }
}

fn touch_address_state(state: AddressState) -> &'static str {
    match state {
        AddressState::Starting
        | AddressState::Serving
        | AddressState::Paused
        | AddressState::Stopping
        | AddressState::Stopped
        | AddressState::Waiting => state.as_str(),
    }
}

fn touch_contact_state(state: ContactState) -> &'static str {
    match state {
        ContactState::Pending
        | ContactState::Active
        | ContactState::Blocked
        | ContactState::Redirecting
        | ContactState::Moved
        | ContactState::Retired => state.as_str(),
    }
}

fn touch_message_direction(direction: MessageDirection) -> &'static str {
    match direction {
        MessageDirection::Incoming | MessageDirection::Outgoing => direction.as_str(),
    }
}

fn touch_message_state(state: MessageState) -> &'static str {
    match state {
        MessageState::Queued
        | MessageState::Delivered
        | MessageState::Read
        | MessageState::Failed => state.as_str(),
    }
}

fn touch_rotation_target(target: RotationTargetCode) -> &'static str {
    match target {
        RotationTargetCode::Fresh => target.as_str(),
    }
}

fn touch_rotation_warning(warning: RotationWarning) -> &'static str {
    match warning {
        RotationWarning::SharedKey
        | RotationWarning::OldKeyStaysValid
        | RotationWarning::OfflineWindowSevenDays => warning.as_str(),
    }
}

fn touch_error_code(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::MessageTooLarge
        | ErrorCode::NestingTooDeep
        | ErrorCode::MalformedJson
        | ErrorCode::DuplicateKey
        | ErrorCode::UnknownField
        | ErrorCode::UnknownCommand
        | ErrorCode::UnknownEvent
        | ErrorCode::MissingField
        | ErrorCode::WrongType
        | ErrorCode::InvalidField
        | ErrorCode::LimitExceeded
        | ErrorCode::UnknownAddress
        | ErrorCode::UnknownContact
        | ErrorCode::AddressBusy
        | ErrorCode::ContactBusy
        | ErrorCode::DuplicateContact
        | ErrorCode::ContactNotAccepted
        | ErrorCode::StartFailed
        | ErrorCode::InvalidShareCode
        | ErrorCode::DialogCancelled
        | ErrorCode::NoQrCode
        | ErrorCode::SeveralAddresses
        | ErrorCode::PictureTooLarge
        | ErrorCode::PictureNotSaved
        | ErrorCode::NotSaved
        | ErrorCode::RotationRefused
        | ErrorCode::RotationUnavailable
        | ErrorCode::TooManyRunning
        | ErrorCode::ContactMovedAway
        | ErrorCode::ContactHasMoved
        | ErrorCode::ContactKeptOut
        | ErrorCode::Unsupported
        | ErrorCode::Internal => code.as_str(),
    }
}

fn touch_grouping(grouping: &Grouping) -> &'static str {
    match grouping {
        Grouping::OneNewKey | Grouping::PerContact | Grouping::Partition(_) => "grouping",
    }
}

fn touch_action(action: &Action) -> &'static str {
    match action {
        Action::PageReady
        | Action::SharePickPicture
        | Action::AddressCreate { .. }
        | Action::ConversationPage { .. }
        | Action::AddressStart { .. }
        | Action::AddressPause { .. }
        | Action::AddressResume { .. }
        | Action::AddressStop { .. }
        | Action::AddressRemove { .. }
        | Action::AddressRename { .. }
        | Action::RouterMappingSet { .. }
        | Action::LanguageSet { .. }
        | Action::ShareExport { .. }
        | Action::ShareImport { .. }
        | Action::ShareScanFrame { .. }
        | Action::ShareSavePicture { .. }
        | Action::ContactAdd { .. }
        | Action::ContactRename { .. }
        | Action::ContactAccept { .. }
        | Action::ContactBlock { .. }
        | Action::ContactRemove { .. }
        | Action::ConversationRead { .. }
        | Action::SendText { .. }
        | Action::RotationPreview { .. }
        | Action::RotationStart { .. }
        | Action::RotationCancel { .. }
        | Action::RotationRetire { .. }
        | Action::RotationLetBack { .. }
        | Action::RequestsRead { .. }
        | Action::RequestsSwitch { .. }
        | Action::RequestsAccept { .. }
        | Action::RequestsRefuse { .. } => "action",
    }
}

fn touch_event_body(body: &EventBody) -> &'static str {
    match body {
        EventBody::Addresses(_)
        | EventBody::Contacts(_)
        | EventBody::Conversation(_)
        | EventBody::MessageState(_)
        | EventBody::RotationPreview(_)
        | EventBody::Rotations(_)
        | EventBody::Requests(_)
        | EventBody::ContactMoved(_)
        | EventBody::ContactFollowed(_)
        | EventBody::ShareCode(_)
        | EventBody::ShareImported(_)
        | EventBody::Language(_)
        | EventBody::SharePictureSaved(_)
        | EventBody::Error(_)
        | EventBody::ContactError { .. } => "event",
    }
}

#[test]
fn bridge_sources_never_name_sdk_secret_types() {
    let sources = [
        ("mod.rs", include_str!("../mod.rs")),
        ("codec.rs", include_str!("../codec.rs")),
        ("commands/mod.rs", include_str!("../commands/mod.rs")),
        ("commands/frame.rs", include_str!("../commands/frame.rs")),
        ("commands/parse.rs", include_str!("../commands/parse.rs")),
        ("events.rs", include_str!("../events.rs")),
        ("view/mod.rs", include_str!("../view/mod.rs")),
        ("view/requests.rs", include_str!("../view/requests.rs")),
    ];
    for (name, source) in sources {
        for line in source.lines() {
            let code = match line.find("//") {
                Some(position) => &line[..position],
                None => line,
            };
            for secret in SECRET_TYPES {
                assert!(
                    !code.contains(secret),
                    "{name} code names forbidden token {secret}"
                );
            }
            let trimmed = code.trim_start();
            if trimmed.starts_with("use ") {
                let allowed = trimmed.starts_with("use std::")
                    || trimmed.starts_with("use serde::")
                    || trimmed.starts_with("use crate::core::DisplayName")
                    || trimmed == "use crate::core::{DisplayName, proto};"
                    || trimmed == "use crate::core::{DisplayName, Language, proto};"
                    || trimmed == "use crate::core::Language;"
                    || trimmed.starts_with("use crate::bridge::")
                    || trimmed.starts_with("use super::");
                assert!(allowed, "{name} has an unexpected import: {trimmed}");
            }
        }
    }
}

#[test]
fn public_types_have_no_secret_fields_by_construction() {
    let request_id = RequestId::new("r1").unwrap();
    let address_id = AddressId::new("a1").unwrap();
    let contact_id = ContactId::new("c1").unwrap();
    let message_id = MessageId::new("m1").unwrap();
    let share_code = ShareCodeText::new("shaar-3vQB7B6MrGQZaxCuFg4oh").unwrap();
    let message_text = MessageText::new("hello").unwrap();
    let fingerprint = Fingerprint::new("AB CD EF").unwrap();
    let name = DisplayName::new("Ada").unwrap();

    let address_states = [
        AddressState::Starting,
        AddressState::Serving,
        AddressState::Paused,
        AddressState::Stopping,
        AddressState::Stopped,
        AddressState::Waiting,
    ];
    for state in address_states {
        assert_eq!(touch_address_state(state), state.as_str());
    }
    let contact_states = [
        ContactState::Pending,
        ContactState::Active,
        ContactState::Blocked,
        ContactState::Redirecting,
        ContactState::Moved,
        ContactState::Retired,
    ];
    for state in contact_states {
        assert_eq!(touch_contact_state(state), state.as_str());
    }
    let directions = [MessageDirection::Incoming, MessageDirection::Outgoing];
    for direction in directions {
        assert_eq!(touch_message_direction(direction), direction.as_str());
    }
    let message_states = [
        MessageState::Queued,
        MessageState::Delivered,
        MessageState::Read,
        MessageState::Failed,
    ];
    for state in message_states {
        assert_eq!(touch_message_state(state), state.as_str());
    }
    assert_eq!(
        touch_rotation_target(RotationTargetCode::Fresh),
        RotationTargetCode::Fresh.as_str()
    );
    let rotation_warnings = [
        RotationWarning::SharedKey,
        RotationWarning::OldKeyStaysValid,
        RotationWarning::OfflineWindowSevenDays,
    ];
    for warning in rotation_warnings {
        assert_eq!(touch_rotation_warning(warning), warning.as_str());
    }
    let codes = [
        ErrorCode::MessageTooLarge,
        ErrorCode::NestingTooDeep,
        ErrorCode::MalformedJson,
        ErrorCode::DuplicateKey,
        ErrorCode::UnknownField,
        ErrorCode::UnknownCommand,
        ErrorCode::UnknownEvent,
        ErrorCode::MissingField,
        ErrorCode::WrongType,
        ErrorCode::InvalidField,
        ErrorCode::LimitExceeded,
        ErrorCode::UnknownAddress,
        ErrorCode::UnknownContact,
        ErrorCode::AddressBusy,
        ErrorCode::ContactBusy,
        ErrorCode::DuplicateContact,
        ErrorCode::ContactNotAccepted,
        ErrorCode::StartFailed,
        ErrorCode::InvalidShareCode,
        ErrorCode::DialogCancelled,
        ErrorCode::NoQrCode,
        ErrorCode::SeveralAddresses,
        ErrorCode::PictureTooLarge,
        ErrorCode::PictureNotSaved,
        ErrorCode::NotSaved,
        ErrorCode::RotationRefused,
        ErrorCode::RotationUnavailable,
        ErrorCode::TooManyRunning,
        ErrorCode::ContactMovedAway,
        ErrorCode::ContactHasMoved,
        ErrorCode::ContactKeptOut,
        ErrorCode::Unsupported,
        ErrorCode::Internal,
    ];
    for code in codes {
        assert_eq!(touch_error_code(code), code.as_str());
        assert_eq!(ErrorCode::from_code(code.as_str()), Some(code));
        assert_eq!(code.to_string(), code.as_str());
        for secret in SECRET_TYPES {
            assert!(!code.as_str().contains(secret));
        }
    }

    let groupings = [
        Grouping::OneNewKey,
        Grouping::PerContact,
        Grouping::Partition(vec![vec![contact_id.clone()]]),
    ];
    for grouping in &groupings {
        assert_eq!(touch_grouping(grouping), "grouping");
    }

    let sent_id = MessageId::new("00112233445566778899aabbccddeeff").unwrap();
    let actions = [
        Action::PageReady,
        Action::SharePickPicture,
        Action::AddressCreate { name: name.clone() },
        Action::ConversationPage {
            address_id: address_id.clone(),
            contact_id: contact_id.clone(),
            before: Some(sent_id.clone()),
        },
        Action::AddressStart {
            address_id: address_id.clone(),
        },
        Action::AddressPause {
            address_id: address_id.clone(),
        },
        Action::AddressResume {
            address_id: address_id.clone(),
        },
        Action::AddressStop {
            address_id: address_id.clone(),
        },
        Action::AddressRemove {
            address_id: address_id.clone(),
        },
        Action::AddressRename {
            address_id: address_id.clone(),
            name: name.clone(),
        },
        Action::RouterMappingSet { enabled: true },
        Action::LanguageSet {
            language: Language::Ru,
        },
        Action::ShareExport {
            address_id: address_id.clone(),
        },
        Action::ShareImport {
            code: share_code.clone(),
        },
        Action::ShareScanFrame {
            frame: ScanFrame::from_gray(&[0; crate::bridge::FRAME_PIXELS]).unwrap(),
        },
        Action::ShareSavePicture {
            address_id: address_id.clone(),
        },
        Action::ContactAdd {
            address_id: address_id.clone(),
            code: share_code.clone(),
            name: name.clone(),
        },
        Action::ContactRename {
            address_id: address_id.clone(),
            contact_id: contact_id.clone(),
            name: name.clone(),
        },
        Action::ContactAccept {
            address_id: address_id.clone(),
            contact_id: contact_id.clone(),
        },
        Action::ContactBlock {
            address_id: address_id.clone(),
            contact_id: contact_id.clone(),
        },
        Action::ContactRemove {
            address_id: address_id.clone(),
            contact_id: contact_id.clone(),
        },
        Action::ConversationRead {
            address_id: address_id.clone(),
            contact_id: contact_id.clone(),
            message_id: sent_id.clone(),
        },
        Action::SendText {
            address_id: address_id.clone(),
            contact_id: contact_id.clone(),
            message_id: sent_id,
            text: message_text.clone(),
        },
        Action::RotationPreview {
            address_id: address_id.clone(),
            chosen: vec![contact_id.clone()],
            grouping: Grouping::PerContact,
        },
        Action::RotationStart {
            address_id: address_id.clone(),
            chosen: vec![contact_id.clone()],
            grouping: Grouping::PerContact,
        },
        Action::RotationCancel {
            rotation_id: RotationId::new("0a").unwrap(),
            contact_ids: vec![contact_id.clone()],
        },
        Action::RotationRetire {
            rotation_id: RotationId::new("0a").unwrap(),
            contact_id: contact_id.clone(),
        },
        Action::RotationLetBack {
            address_id: address_id.clone(),
            contact_id: contact_id.clone(),
        },
    ];
    for action in &actions {
        assert_eq!(touch_action(action), "action");
        let command = Command {
            request_id: request_id.clone(),
            action: action.clone(),
        };
        let encoded = encode_command(&command).unwrap();
        let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        check_keys(&value);
    }

    let address = AddressView {
        id: address_id.clone(),
        name: name.clone(),
        state: AddressState::Serving,
    };
    let addresses = AddressesView {
        addresses: vec![address],
        router_mapping: true,
    };
    let contact = ContactView {
        id: contact_id.clone(),
        name: name.clone(),
        fingerprint: fingerprint.clone(),
        state: ContactState::Active,
        unread: 0,
        path: Some(ContactPath::Direct),
    };
    let contacts = ContactsView {
        address_id: address_id.clone(),
        contacts: vec![contact],
    };
    let message = MessageView {
        id: message_id.clone(),
        direction: MessageDirection::Outgoing,
        text: message_text,
        state: MessageState::Delivered,
    };
    let page = ConversationPage {
        address_id: address_id.clone(),
        contact_id: contact_id.clone(),
        messages: vec![message],
        has_more: false,
    };
    let message_state = MessageStateView {
        address_id: address_id.clone(),
        contact_id: contact_id.clone(),
        message_id: message_id.clone(),
        state: MessageState::Read,
    };
    let group = RotationGroupView {
        target: RotationTargetCode::Fresh,
        contacts: vec![contact_id.clone()],
    };
    let preview = RotationPreviewView {
        address_id: address_id.clone(),
        groups: vec![group],
        warnings: vec![
            RotationWarning::SharedKey,
            RotationWarning::OldKeyStaysValid,
            RotationWarning::OfflineWindowSevenDays,
        ],
    };
    let member = RotationMemberView {
        contact_id: contact_id.clone(),
        name: name.clone(),
        progress: RotationProgress::Offered,
    };
    let rotations = RotationsView {
        items: vec![RotationStateView {
            rotation_id: RotationId::new("0a").unwrap(),
            address_id: address_id.clone(),
            window_end: 1,
            source_state: AddressState::Serving,
            groups: vec![RotationGroupStateView {
                address_id: address_id.clone(),
                state: AddressState::Starting,
                contacts: vec![member],
            }],
        }],
    };
    let contact_moved = ContactMovedView {
        from_address_id: address_id.clone(),
        to_address_id: address_id.clone(),
        contact_id: contact_id.clone(),
    };
    let contact_followed = ContactFollowedView {
        address_id: address_id.clone(),
        contact_id: contact_id.clone(),
        result: FollowResult::Followed,
    };
    let share_code_view = ShareCodeView {
        address_id: address_id.clone(),
        code: share_code.clone(),
    };
    let share_imported_view = ShareImportedView {
        code: share_code,
        fingerprint,
    };

    let events = [
        Event::answer(request_id.clone(), EventBody::Addresses(addresses)),
        Event::push(EventBody::Contacts(contacts)),
        Event::answer(request_id.clone(), EventBody::Conversation(page)),
        Event::push(EventBody::MessageState(message_state)),
        Event::push(EventBody::RotationPreview(preview)),
        Event::push(EventBody::Rotations(rotations)),
        Event::push(EventBody::ContactMoved(contact_moved)),
        Event::push(EventBody::ContactFollowed(contact_followed)),
        Event::answer(request_id.clone(), EventBody::ShareCode(share_code_view)),
        Event::push(EventBody::ShareImported(share_imported_view)),
        Event::push(EventBody::Language(Language::He)),
        Event::answer(
            request_id.clone(),
            EventBody::SharePictureSaved(address_id.clone()),
        ),
        Event::answer_error(request_id.clone(), ErrorCode::UnknownAddress),
        Event::answer(
            request_id.clone(),
            EventBody::ContactError {
                code: ErrorCode::ContactKeptOut,
                contact_id: contact_id.clone(),
            },
        ),
        Event::push_error(ErrorCode::Internal),
    ];
    for event in &events {
        assert_eq!(touch_event_body(&event.body), "event");
        let encoded = encode_event(event).unwrap();
        let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        check_keys(&value);
    }
}

#[test]
fn a_contact_path_is_one_of_the_closed_codes_or_absent() {
    let contacts = |path: &str| {
        format!(
            r#"{{"type":"contacts","address_id":"a1","contacts":[{{"id":"c1","name":"N","fingerprint":"F","state":"active"{path}}}]}}"#
        )
    };
    for (field, expected) in [
        ("", None),
        (r#","path":"direct""#, Some(ContactPath::Direct)),
        (r#","path":"standby""#, Some(ContactPath::Standby)),
        (r#","path":"open""#, Some(ContactPath::Open)),
    ] {
        let text = contacts(field);
        let event = decode_event(&text).unwrap();
        assert!(
            matches!(&event.body, EventBody::Contacts(view) if view.contacts[0].path == expected)
        );
        assert_eq!(encode_event(&event).unwrap(), text);
    }
    for (field, code) in [
        (r#","path":1"#, ErrorCode::WrongType),
        (r#","path":"native""#, ErrorCode::InvalidField),
        (r#","path":"no_route""#, ErrorCode::InvalidField),
        (r#","path":"""#, ErrorCode::InvalidField),
    ] {
        assert_eq!(decode_event(&contacts(field)).unwrap_err(), code, "{field}");
    }
}
