//! Refusals of untrusted page input and the size, depth and count limits.

use crate::bridge::{
    Action, AddressId, AddressState, AddressView, AddressesView, Command, ContactId, ContactPath,
    ContactState, ContactView, ContactsView, ConversationPage, DisplayName, ErrorCode, Event,
    EventBody, Fingerprint, Grouping, MAX_ADDRESSES, MAX_CONTACTS, MAX_CONTACTS_MESSAGE_BYTES,
    MAX_DEPTH, MAX_MESSAGE_BYTES, MAX_PAGE_MESSAGES, MAX_ROTATION_CONTACTS, MAX_ROTATION_GROUPS,
    MAX_ROTATION_WARNINGS, MessageDirection, MessageId, MessageState, MessageText, MessageView,
    RequestId, RotationPreviewView, decode_command, decode_event, encode_command, encode_event,
};

fn quoted(items: &[String]) -> String {
    items
        .iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(",")
}

fn ids(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|index| format!("{prefix}{index}")).collect()
}

#[test]
fn refuses_messages_above_the_size_edge() {
    let base = r#"{"id":"r1","cmd":"address_stop","address_id":"a1"}"#;
    let mut exact = String::from(base);
    exact.push_str(&" ".repeat(MAX_MESSAGE_BYTES - base.len()));
    assert_eq!(exact.len(), MAX_MESSAGE_BYTES);
    assert!(decode_command(&exact).is_ok());

    let mut over = exact;
    over.push(' ');
    assert_eq!(over.len(), MAX_MESSAGE_BYTES + 1);
    assert_eq!(
        decode_command(&over).unwrap_err(),
        ErrorCode::MessageTooLarge
    );
    assert_eq!(decode_event(&over).unwrap_err(), ErrorCode::MessageTooLarge);
}

/// The contacts snapshot alone may be longer than a message: every contact an address may
/// hold, with the longest fields and every character escaped, still reaches the page.
#[test]
fn a_full_contacts_snapshot_fits_its_own_bound() {
    let longest = "9".repeat(64);
    let contacts = (0..MAX_CONTACTS)
        .map(|index| ContactView {
            id: ContactId::new(&format!("{index:064}")).unwrap(),
            name: DisplayName::new(&"<".repeat(64)).unwrap(),
            fingerprint: Fingerprint::new(&"<".repeat(128)).unwrap(),
            state: ContactState::Redirecting,
            unread: u64::MAX,
            path: Some(ContactPath::Standby),
        })
        .collect();
    let event = Event::answer(
        RequestId::new(&longest).unwrap(),
        EventBody::Contacts(ContactsView {
            address_id: AddressId::new(&longest).unwrap(),
            contacts,
        }),
    );
    let encoded = encode_event(&event).unwrap();
    assert_eq!(encoded.len(), 339_128);
    assert!(encoded.len() <= MAX_CONTACTS_MESSAGE_BYTES);
    assert_eq!(decode_event(&encoded).unwrap(), event);

    let snapshot = r#"{"type":"contacts","address_id":"a1","contacts":[]}"#;
    let mut padded = String::from(snapshot);
    padded.push_str(&" ".repeat(MAX_CONTACTS_MESSAGE_BYTES - snapshot.len()));
    assert!(decode_event(&padded).is_ok());
    padded.push(' ');
    assert_eq!(
        decode_event(&padded).unwrap_err(),
        ErrorCode::MessageTooLarge
    );

    // Every other event keeps the ordinary bound.
    let mut padded = String::from(r#"{"type":"error","code":"internal"}"#);
    padded.push_str(&" ".repeat(MAX_MESSAGE_BYTES));
    assert_eq!(
        decode_event(&padded).unwrap_err(),
        ErrorCode::MessageTooLarge
    );
}

#[test]
fn refuses_nesting_above_the_depth_edge() {
    let at_limit = format!(
        r#"{{"id":"r1","cmd":"address_start","address_id":"a1","extra":{}{}}}"#,
        "[".repeat(MAX_DEPTH - 1),
        "]".repeat(MAX_DEPTH - 1),
    );
    assert_eq!(
        decode_command(&at_limit).unwrap_err(),
        ErrorCode::UnknownField
    );

    let too_deep = format!(
        r#"{{"id":"r1","cmd":"address_start","address_id":"a1","extra":{}{}}}"#,
        "[".repeat(MAX_DEPTH),
        "]".repeat(MAX_DEPTH),
    );
    assert_eq!(
        decode_command(&too_deep).unwrap_err(),
        ErrorCode::NestingTooDeep
    );

    let deep_event = format!(
        r#"{{"type":"error","code":"internal","extra":{}{}}}"#,
        "[".repeat(MAX_DEPTH),
        "]".repeat(MAX_DEPTH),
    );
    assert_eq!(
        decode_event(&deep_event).unwrap_err(),
        ErrorCode::NestingTooDeep
    );

    let brackets_in_text = r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff","text":"[[[[[[[[[[[[[[[[[[[["}"#;
    assert!(decode_command(brackets_in_text).is_ok());
}

#[test]
fn refuses_duplicate_keys_at_every_level() {
    for text in [
        r#"{"id":"r1","id":"r2","cmd":"address_start","address_id":"a1"}"#,
        r#"{"id":"r1","cmd":"address_start","address_id":"a1","address_id":"a2"}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{"kind":"per_contact","kind":"one_new_key"}}"#,
    ] {
        assert_eq!(
            decode_command(text).unwrap_err(),
            ErrorCode::DuplicateKey,
            "{text}"
        );
    }
    for text in [
        r#"{"type":"error","code":"internal","code":"unsupported"}"#,
        r#"{"id":"r1","id":"r2","type":"error","code":"internal"}"#,
    ] {
        assert_eq!(
            decode_event(text).unwrap_err(),
            ErrorCode::DuplicateKey,
            "{text}"
        );
    }
}

#[test]
fn refuses_unknown_fields_commands_and_events() {
    for text in [
        r#"{"id":"r1","cmd":"address_explode","address_id":"a1"}"#,
        r#"{"id":"r1","cmd":"ADDRESS_START","address_id":"a1"}"#,
    ] {
        assert_eq!(
            decode_command(text).unwrap_err(),
            ErrorCode::UnknownCommand,
            "{text}"
        );
    }
    for text in [
        r#"{"id":"r1","cmd":"address_start","address_id":"a1","extra":true}"#,
        r#"{"id":"r1","cmd":"address_rename","address_id":"a1","name":"Ada","extra":"x"}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{"kind":"per_contact","extra":1}}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{"kind":"one_new_key","groups":[]}}"#,
    ] {
        assert_eq!(
            decode_command(text).unwrap_err(),
            ErrorCode::UnknownField,
            "{text}"
        );
    }
    assert_eq!(
        decode_event(r#"{"type":"telemetry","x":1}"#).unwrap_err(),
        ErrorCode::UnknownEvent
    );
    for text in [
        r#"{"type":"error","code":"internal","extra":null}"#,
        r#"{"id":"r1","type":"addresses","addresses":[],"extra":false}"#,
        r#"{"type":"addresses","addresses":[{"id":"a1","name":"Ada","state":"serving","extra":1}]}"#,
        r#"{"type":"share_code","address_id":"a1","code":"shaar-x","extra":"y"}"#,
    ] {
        assert_eq!(
            decode_event(text).unwrap_err(),
            ErrorCode::UnknownField,
            "{text}"
        );
    }
}

#[test]
fn refuses_wrong_types_and_missing_fields() {
    for text in [
        r#"{"id":"r1","cmd":"address_start","address_id":1}"#,
        r#"{"id":1,"cmd":"address_start","address_id":"a1"}"#,
        r#"{"id":"r1","cmd":1,"address_id":"a1"}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":"c1","grouping":{"kind":"per_contact"}}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":[]}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{"kind":"partition","groups":"c1"}}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{"kind":"partition","groups":[["c1",2]]}}"#,
        r#"{"id":"r1","cmd":"address_start","address_id":null}"#,
        "[]",
        r#""text""#,
    ] {
        assert_eq!(
            decode_command(text).unwrap_err(),
            ErrorCode::WrongType,
            "{text}"
        );
    }
    for text in [
        r#"{"id":"r1","cmd":"address_start"}"#,
        r#"{"cmd":"address_start","address_id":"a1"}"#,
        r#"{"id":"r1"}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"]}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","grouping":{"kind":"per_contact"}}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{}}"#,
        r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{"kind":"partition"}}"#,
    ] {
        assert_eq!(
            decode_command(text).unwrap_err(),
            ErrorCode::MissingField,
            "{text}"
        );
    }
    for text in [
        r#"{"id":1,"type":"error","code":"internal"}"#,
        r#"{"type":"error","code":1}"#,
        r#"{"type":"addresses","addresses":{}}"#,
        r#"{"type":"conversation","address_id":"a1","contact_id":"c1","messages":[],"has_more":"yes"}"#,
        r#"{"type":"contacts","address_id":"a1","contacts":[{"id":"c1","name":"Bob","fingerprint":"AB","state":7}]}"#,
    ] {
        assert_eq!(
            decode_event(text).unwrap_err(),
            ErrorCode::WrongType,
            "{text}"
        );
    }
    for text in [
        r#"{"type":"error"}"#,
        r#"{"id":"r1","type":"conversation","address_id":"a1","contact_id":"c1","messages":[]}"#,
        r#"{"type":"contacts","contacts":[]}"#,
        r#"{"type":"addresses","addresses":[{"id":"a1","name":"Ada"}]}"#,
    ] {
        assert_eq!(
            decode_event(text).unwrap_err(),
            ErrorCode::MissingField,
            "{text}"
        );
    }
    for text in [
        "",
        "{",
        r#"{"id":"r1""#,
        r#"{"id":"r1","cmd":"address_stop","address_id":"a1"}x"#,
        r#"{"id":"r1","cmd":"address_stop","address_id":"a1",}"#,
        r#"{"id":"r1","cmd":"address_stop","address_id":"a1"} {}"#,
    ] {
        assert_eq!(
            decode_command(text).unwrap_err(),
            ErrorCode::MalformedJson,
            "{text}"
        );
    }
}

#[test]
fn refuses_invalid_values_without_echo() {
    let long_id = "a".repeat(65);
    let long_name = "n".repeat(65);
    let long_text = "t".repeat(8193);
    let long_code = "c".repeat(129);
    let command_cases: Vec<(String, ErrorCode)> = vec![
        (
            r#"{"id":"","cmd":"address_start","address_id":"a1"}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            format!(r#"{{"id":"{long_id}","cmd":"address_start","address_id":"a1"}}"#),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"address_start","address_id":"a b"}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"address_start","address_id":""}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            format!(
                r#"{{"id":"r1","cmd":"address_rename","address_id":"a1","name":"{long_name}"}}"#
            ),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"address_rename","address_id":"a1","name":"  "}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"address_rename","address_id":"a1","name":"a\u0000b"}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"address_rename","address_id":"a1","name":"a\u202eb"}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff","text":""}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            format!(
                r#"{{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff","text":"{long_text}"}}"#
            ),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff","text":"a\u0007b"}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"m1","text":"x"}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeef","text":"x"}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff0","text":"x"}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899AABBCCDDEEFF","text":"x"}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeefg","text":"x"}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"conversation_page","address_id":"a1","contact_id":"c1","before":"m1"}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"share_import","code":""}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            format!(r#"{{"id":"r1","cmd":"share_import","code":"{long_code}"}}"#),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"share_import","code":"shaar a"}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"share_import","code":"shaar-\u00e9"}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":[],"grouping":{"kind":"per_contact"}}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{"kind":"round_robin"}}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{"kind":"partition","groups":[]}}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1"],"grouping":{"kind":"partition","groups":[[]]}}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
    ];
    for (text, expected) in command_cases {
        let error = decode_command(&text).unwrap_err();
        assert_eq!(error, expected, "{text}");
        assert_eq!(error.to_string(), expected.as_str());
        assert!(!error.to_string().contains(&long_id));
        assert!(!error.to_string().contains(&long_name));
        assert!(!error.to_string().contains(&long_text));
        assert!(!error.to_string().contains(&long_code));
    }
    let event_cases: Vec<(String, ErrorCode)> = vec![
        (
            r#"{"type":"addresses","addresses":[{"id":"a1","name":"Ada","state":"flying"}]}"#
                .to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"type":"error","code":"explode"}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
        (
            r#"{"type":"share_code","address_id":"a1","code":"bad code"}"#.to_owned(),
            ErrorCode::InvalidField,
        ),
    ];
    for (text, expected) in event_cases {
        let error = decode_event(&text).unwrap_err();
        assert_eq!(error, expected, "{text}");
        assert_eq!(error.to_string(), expected.as_str());
    }
}

#[test]
fn refuses_counts_above_the_bounds() {
    let chosen = quoted(&ids("c", MAX_ROTATION_CONTACTS + 1));
    let text = format!(
        r#"{{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":[{chosen}],"grouping":{{"kind":"per_contact"}}}}"#
    );
    assert_eq!(decode_command(&text).unwrap_err(), ErrorCode::LimitExceeded);

    let group = r#"["c0"]"#;
    let groups = vec![group; MAX_ROTATION_GROUPS + 1].join(",");
    let text = format!(
        r#"{{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c0"],"grouping":{{"kind":"partition","groups":[{groups}]}}}}"#
    );
    assert_eq!(decode_command(&text).unwrap_err(), ErrorCode::LimitExceeded);

    let triple = r#"["c0","c1","c2"]"#;
    let groups = vec![triple; MAX_ROTATION_GROUPS].join(",");
    let text = format!(
        r#"{{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c0"],"grouping":{{"kind":"partition","groups":[{groups}]}}}}"#
    );
    assert_eq!(decode_command(&text).unwrap_err(), ErrorCode::LimitExceeded);

    let address_ids = ids("a", MAX_ADDRESSES + 1);
    let addresses = address_ids
        .iter()
        .map(|id| format!(r#"{{"id":"{id}","name":"A","state":"serving"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let text = format!(r#"{{"type":"addresses","addresses":[{addresses}]}}"#);
    assert_eq!(decode_event(&text).unwrap_err(), ErrorCode::LimitExceeded);

    let contact_ids = ids("c", MAX_CONTACTS + 1);
    let contacts = contact_ids
        .iter()
        .map(|id| format!(r#"{{"id":"{id}","name":"N","fingerprint":"F","state":"active"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let text = format!(r#"{{"type":"contacts","address_id":"a1","contacts":[{contacts}]}}"#);
    assert_eq!(decode_event(&text).unwrap_err(), ErrorCode::LimitExceeded);

    let message_ids = ids("m", MAX_PAGE_MESSAGES + 1);
    let messages = message_ids
        .iter()
        .map(|id| format!(r#"{{"id":"{id}","direction":"incoming","text":"x","state":"read"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let text = format!(
        r#"{{"type":"conversation","address_id":"a1","contact_id":"c1","messages":[{messages}],"has_more":false}}"#
    );
    assert_eq!(decode_event(&text).unwrap_err(), ErrorCode::LimitExceeded);

    let group = r#"{"target":"fresh","contacts":["c0"]}"#;
    let groups = vec![group; MAX_ROTATION_GROUPS + 1].join(",");
    let text = format!(
        r#"{{"type":"rotation_preview","address_id":"a1","groups":[{groups}],"warnings":[]}}"#
    );
    assert_eq!(decode_event(&text).unwrap_err(), ErrorCode::LimitExceeded);

    let members = quoted(&ids("c", MAX_ROTATION_CONTACTS + 1));
    let text = format!(
        r#"{{"type":"rotation_preview","address_id":"a1","groups":[{{"target":"fresh","contacts":[{members}]}}],"warnings":[]}}"#
    );
    assert_eq!(decode_event(&text).unwrap_err(), ErrorCode::LimitExceeded);

    let warning = r#""shared_key""#;
    let warnings = [warning; MAX_ROTATION_WARNINGS + 1].join(",");
    let text = format!(
        r#"{{"type":"rotation_preview","address_id":"a1","groups":[{{"target":"fresh","contacts":["c0"]}}],"warnings":[{warnings}]}}"#
    );
    assert_eq!(decode_event(&text).unwrap_err(), ErrorCode::LimitExceeded);
}

#[test]
fn refuses_oversize_and_unbounded_output() {
    let addresses: Vec<AddressView> = (0..=MAX_ADDRESSES)
        .map(|index| AddressView {
            id: AddressId::new(&format!("a{index}")).unwrap(),
            name: DisplayName::new("A").unwrap(),
            state: AddressState::Serving,
        })
        .collect();
    let event = Event::push(EventBody::Addresses(AddressesView {
        addresses,
        router_mapping: false,
    }));
    assert_eq!(encode_event(&event).unwrap_err(), ErrorCode::LimitExceeded);

    let long_text = MessageText::new(&"t".repeat(4096)).unwrap();
    let messages: Vec<MessageView> = (0..17)
        .map(|index| MessageView {
            id: MessageId::new(&format!("m{index}")).unwrap(),
            direction: MessageDirection::Outgoing,
            text: long_text.clone(),
            state: MessageState::Queued,
        })
        .collect();
    let page = Event::push(EventBody::Conversation(ConversationPage {
        address_id: AddressId::new("a1").unwrap(),
        contact_id: ContactId::new("c1").unwrap(),
        messages,
        has_more: false,
    }));
    assert_eq!(encode_event(&page).unwrap_err(), ErrorCode::MessageTooLarge);

    let chosen: Vec<ContactId> = (0..=MAX_ROTATION_CONTACTS)
        .map(|index| ContactId::new(&format!("c{index}")).unwrap())
        .collect();
    let command = Command {
        request_id: RequestId::new("r1").unwrap(),
        action: Action::RotationPreview {
            address_id: AddressId::new("a1").unwrap(),
            chosen,
            grouping: Grouping::PerContact,
        },
    };
    assert_eq!(
        encode_command(&command).unwrap_err(),
        ErrorCode::LimitExceeded
    );

    let empty_preview = Event::push(EventBody::RotationPreview(RotationPreviewView {
        address_id: AddressId::new("a1").unwrap(),
        groups: Vec::new(),
        warnings: Vec::new(),
    }));
    assert_eq!(
        encode_event(&empty_preview).unwrap_err(),
        ErrorCode::InvalidField
    );
}

#[test]
fn the_read_mark_takes_exactly_its_fields_and_a_protocol_message_id() {
    let command = |members: &str| format!(r#"{{"id":"r1","cmd":"conversation_read"{members}}}"#);
    let address = r#","address_id":"a1""#;
    let contact = r#","contact_id":"c1""#;
    let message = r#","message_id":"00112233445566778899aabbccddeeff""#;
    let whole = format!("{address}{contact}{message}");
    assert!(decode_command(&command(&whole)).is_ok());

    let extra = format!(r#"{whole},"before":"x""#);
    assert_eq!(
        decode_command(&command(&extra)).unwrap_err(),
        ErrorCode::UnknownField
    );
    for members in [
        format!("{contact}{message}"),
        format!("{address}{message}"),
        format!("{address}{contact}"),
    ] {
        assert_eq!(
            decode_command(&command(&members)).unwrap_err(),
            ErrorCode::MissingField,
            "{members}"
        );
    }
    let number = format!(r#"{address}{contact},"message_id":1"#);
    assert_eq!(
        decode_command(&command(&number)).unwrap_err(),
        ErrorCode::WrongType
    );
    for id in [
        "",
        "m1",
        "00112233445566778899aabbccddeef",
        "00112233445566778899aabbccddeeff0",
        "00112233445566778899AABBCCDDEEFF",
    ] {
        let members = format!(r#"{address}{contact},"message_id":"{id}""#);
        assert_eq!(
            decode_command(&command(&members)).unwrap_err(),
            ErrorCode::InvalidField,
            "{id}"
        );
    }
    let unsendable = Command {
        request_id: RequestId::new("r1").unwrap(),
        action: Action::ConversationRead {
            address_id: AddressId::new("a1").unwrap(),
            contact_id: ContactId::new("c1").unwrap(),
            message_id: MessageId::new("m1").unwrap(),
        },
    };
    assert_eq!(
        encode_command(&unsendable).unwrap_err(),
        ErrorCode::InvalidField
    );
}

#[test]
fn the_state_update_takes_exactly_its_fields_within_their_bounds() {
    let event = |members: &str| format!(r#"{{"type":"message_state"{members}}}"#);
    let longest = "9".repeat(64);
    let members = |id: &str| {
        format!(r#","address_id":"{id}","contact_id":"{id}","message_id":"{id}","state":"read""#)
    };
    assert!(decode_event(&event(&members(&longest))).is_ok());
    for id in [String::new(), "9".repeat(65), "a b".to_owned()] {
        assert_eq!(
            decode_event(&event(&members(&id))).unwrap_err(),
            ErrorCode::InvalidField,
            "{id}"
        );
    }

    let whole = members("1");
    let extra = format!(r#"{whole},"text":"x""#);
    assert_eq!(
        decode_event(&event(&extra)).unwrap_err(),
        ErrorCode::UnknownField
    );
    for field in ["address_id", "contact_id", "message_id"] {
        let missing = whole.replace(&format!(r#","{field}":"1""#), "");
        assert_eq!(
            decode_event(&event(&missing)).unwrap_err(),
            ErrorCode::MissingField,
            "{field}"
        );
    }
    let stateless = whole.replace(r#","state":"read""#, "");
    assert_eq!(
        decode_event(&event(&stateless)).unwrap_err(),
        ErrorCode::MissingField
    );
    let number = whole.replace(r#""read""#, "3");
    assert_eq!(
        decode_event(&event(&number)).unwrap_err(),
        ErrorCode::WrongType
    );
    for state in ["sent", "seen", ""] {
        let unknown = whole.replace("read", state);
        assert_eq!(
            decode_event(&event(&unknown)).unwrap_err(),
            ErrorCode::InvalidField,
            "{state}"
        );
    }
}

#[test]
fn message_text_keeps_bidirectional_controls_and_mixed_scripts() {
    for text in ["a\u{202e}b", "\u{2067}שלום\u{2069} мир", "Привет שלום 42"] {
        assert_eq!(MessageText::new(text).unwrap().as_str(), text);
    }
}

#[test]
fn an_unread_count_is_a_canonical_number_above_zero_or_absent() {
    let contacts = |unread: &str| {
        format!(
            r#"{{"type":"contacts","address_id":"a1","contacts":[{{"id":"c1","name":"N","fingerprint":"F","state":"active"{unread}}}]}}"#
        )
    };
    for (field, expected) in [("", 0), (r#","unread":"7""#, 7)] {
        let text = contacts(field);
        let event = decode_event(&text).unwrap();
        assert!(
            matches!(&event.body, EventBody::Contacts(view) if view.contacts[0].unread == expected)
        );
        assert_eq!(encode_event(&event).unwrap(), text);
    }
    for (field, code) in [
        (r#","unread":7"#, ErrorCode::WrongType),
        (r#","unread":"0""#, ErrorCode::InvalidField),
        (r#","unread":"07""#, ErrorCode::InvalidField),
        (r#","unread":"+7""#, ErrorCode::InvalidField),
        (r#","unread":"""#, ErrorCode::InvalidField),
    ] {
        assert_eq!(decode_event(&contacts(field)).unwrap_err(), code, "{field}");
    }
}
