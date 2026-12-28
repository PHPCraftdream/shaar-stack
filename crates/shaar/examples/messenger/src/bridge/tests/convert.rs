use std::cell::Cell;

use crate::bridge::convert::conversation_page;
use crate::bridge::{
    Action, AddressId, Command, ContactId, DisplayName, ErrorCode, Event, EventBody, KeyHex,
    Language, MAX_MESSAGE_BYTES, MAX_PAGE_MESSAGES, MAX_REQUEST_ROWS, MESSAGE_TEXT_MAX_BYTES,
    MessageDirection, MessageId, MessageState, MessageText, MessageView, RequestId, RequestRowView,
    RequestsView, decode_command, decode_event, encode_command, encode_event,
};
use crate::core::{contacts, proto, state};

fn message(number: usize, text: &str) -> MessageView {
    MessageView {
        id: MessageId::new(&format!("{number:064}")).expect("valid id"),
        direction: MessageDirection::Outgoing,
        text: MessageText::new(text).expect("valid text"),
        state: MessageState::Delivered,
    }
}

fn longest_ids() -> (AddressId, ContactId) {
    let text = "9".repeat(64);
    (
        AddressId::new(&text).expect("valid address id"),
        ContactId::new(&text).expect("valid contact id"),
    )
}

#[test]
fn numbers_cross_the_bridge_in_one_canonical_form() {
    for number in [0, 7, u64::MAX] {
        let address = AddressId::from(state::AddressId::new(number));
        assert_eq!(address.as_str(), number.to_string());
        assert_eq!(
            state::AddressId::try_from(&address),
            Ok(state::AddressId::new(number))
        );
        let contact = ContactId::from(contacts::ContactId::new(number));
        assert_eq!(contact.as_str(), number.to_string());
        assert_eq!(
            contacts::ContactId::try_from(&contact),
            Ok(contacts::ContactId::new(number))
        );
    }
    for foreign in ["a1", "01", "-1", "18446744073709551616", "1.0"] {
        let address = AddressId::new(foreign).expect("the bridge accepts the characters");
        assert_eq!(
            state::AddressId::try_from(&address),
            Err(ErrorCode::UnknownAddress),
            "{foreign}"
        );
        let contact = ContactId::new(foreign).expect("the bridge accepts the characters");
        assert_eq!(
            contacts::ContactId::try_from(&contact),
            Err(ErrorCode::UnknownContact),
            "{foreign}"
        );
    }
}

#[test]
fn a_message_of_a_peer_reaches_the_page_unchanged() {
    let mut bytes = [0u8; 16];
    bytes[0] = 0x0a;
    bytes[15] = 0xff;
    let id = MessageId::from(proto::MessageId::from_bytes(bytes));
    assert_eq!(id.as_str(), "0a0000000000000000000000000000ff");
    assert_eq!(
        proto::MessageId::try_from(&id),
        Ok(proto::MessageId::from_bytes(bytes))
    );

    let longest = "ש".repeat(MESSAGE_TEXT_MAX_BYTES / 2);
    for text in ["שלום\n\tпривет \u{202E}", longest.as_str()] {
        let received = proto::MessageText::new(text).expect("the protocol accepts the text");
        let shown = MessageText::from(&received);
        assert_eq!(MessageText::new(text), Ok(shown.clone()));
        assert_eq!(proto::MessageText::from(&shown), received);
    }
    for refused in [String::new(), "\u{7}".to_owned(), "x".repeat(8193)] {
        assert!(proto::MessageText::new(&refused).is_err());
        assert_eq!(MessageText::new(&refused), Err(ErrorCode::InvalidField));
    }
}

/// `<` takes one byte in the text and six in the encoded form: 8192 of them are 49152
/// bytes, so a second such message does not fit into 65536.
#[test]
fn a_page_ends_where_its_encoded_form_would_not_fit() {
    let (address, contact) = longest_ids();
    let long = "<".repeat(MESSAGE_TEXT_MAX_BYTES);
    let taken = Cell::new(0usize);
    let newest_first = (0..10).map(|number| {
        taken.set(taken.get() + 1);
        message(number, &long)
    });
    let page = conversation_page(address, contact, newest_first).expect("page is built");
    assert_eq!(page.messages, vec![message(0, &long)]);
    assert!(page.has_more);
    assert_eq!(taken.get(), 2, "one message past the page is read");
    let event = Event {
        request_id: Some(RequestId::new(&"r".repeat(64)).expect("valid request id")),
        body: EventBody::Conversation(page),
    };
    let encoded = encode_event(&event).expect("the page fits one bridge message");
    assert!(encoded.len() <= MAX_MESSAGE_BYTES);
}

#[test]
fn a_page_of_short_messages_is_bounded_by_count_and_ordered_oldest_first() {
    let (address, contact) = longest_ids();
    let all = (0..=MAX_PAGE_MESSAGES).map(|number| message(number, "x"));
    let page = conversation_page(address.clone(), contact.clone(), all).expect("page is built");
    assert_eq!(page.messages.len(), MAX_PAGE_MESSAGES);
    assert!(page.has_more);
    assert_eq!(
        page.messages.first(),
        Some(&message(MAX_PAGE_MESSAGES - 1, "x"))
    );
    assert_eq!(page.messages.last(), Some(&message(0, "x")));

    let exact = (0..MAX_PAGE_MESSAGES).map(|number| message(number, "x"));
    let page = conversation_page(address.clone(), contact.clone(), exact).expect("page is built");
    assert_eq!(page.messages.len(), MAX_PAGE_MESSAGES);
    assert!(!page.has_more);

    let page = conversation_page(address, contact, Vec::new()).expect("page is built");
    assert!(page.messages.is_empty());
    assert!(!page.has_more);
}

#[test]
fn the_three_languages_round_trip_and_every_other_value_is_refused() {
    let request_id = RequestId::new("r1").expect("valid request id");
    for (language, code) in [
        (Language::En, "en"),
        (Language::Ru, "ru"),
        (Language::He, "he"),
    ] {
        assert_eq!(Language::from_code(code), Some(language));
        let command = Command {
            request_id: request_id.clone(),
            action: Action::LanguageSet { language },
        };
        let wire = format!(r#"{{"id":"r1","cmd":"language_set","language":"{code}"}}"#);
        assert_eq!(encode_command(&command), Ok(wire.clone()));
        assert_eq!(decode_command(&wire), Ok(command));
        let event = Event::push(EventBody::Language(language));
        let wire = format!(r#"{{"type":"language","language":"{code}"}}"#);
        assert_eq!(encode_event(&event), Ok(wire.clone()));
        assert_eq!(decode_event(&wire), Ok(event));
    }
    for (rest, refusal) in [
        ("", ErrorCode::MissingField),
        (r#","language":1"#, ErrorCode::WrongType),
        (r#","language":null"#, ErrorCode::WrongType),
        (r#","language":"""#, ErrorCode::InvalidField),
        (r#","language":"EN""#, ErrorCode::InvalidField),
        (r#","language":"de""#, ErrorCode::InvalidField),
        (r#","language":"en-US""#, ErrorCode::InvalidField),
        (r#","language":"en","x":1"#, ErrorCode::UnknownField),
    ] {
        let command = format!(r#"{{"id":"r1","cmd":"language_set"{rest}}}"#);
        assert_eq!(decode_command(&command), Err(refusal), "{rest}");
        let event = format!(r#"{{"type":"language"{rest}}}"#);
        assert_eq!(decode_event(&event), Err(refusal), "{rest}");
    }
}

// The request commands and the inbox snapshot: byte-exact round trips, the bounds and
// the refusals of every field.

/// The bridge carries bytes only: the key text is built from fixed bytes, not
/// from an SDK key type.
fn key_hex() -> KeyHex {
    KeyHex::new(&[0xab; 32])
}

fn inbox_view() -> RequestsView {
    RequestsView {
        address_id: AddressId::new("a1").expect("valid id"),
        on: true,
        rows: vec![RequestRowView {
            key: key_hex(),
            first_ms: 71,
        }],
        full: 0,
        overflow: 2,
        accepting: false,
        may_be_accepted_on_restart: Vec::new(),
    }
}

#[test]
fn the_request_commands_round_trip_byte_exact() {
    let key = key_hex();
    let cases: [(String, Action); 4] = [
        (
            r#"{"id":"r1","cmd":"requests_read","address_id":"a1"}"#.to_owned(),
            Action::RequestsRead {
                address_id: AddressId::new("a1").expect("valid id"),
            },
        ),
        (
            r#"{"id":"r1","cmd":"requests_switch","address_id":"a1","on":false}"#.to_owned(),
            Action::RequestsSwitch {
                address_id: AddressId::new("a1").expect("valid id"),
                on: false,
            },
        ),
        (
            format!(
                r#"{{"id":"r1","cmd":"requests_accept","address_id":"a1","key":"{}","name":"Ada"}}"#,
                key.as_str()
            ),
            Action::RequestsAccept {
                address_id: AddressId::new("a1").expect("valid id"),
                key: key.clone(),
                name: DisplayName::new("Ada").expect("valid name"),
            },
        ),
        (
            format!(
                r#"{{"id":"r1","cmd":"requests_refuse","address_id":"a1","key":"{}"}}"#,
                key.as_str()
            ),
            Action::RequestsRefuse {
                address_id: AddressId::new("a1").expect("valid id"),
                key,
            },
        ),
    ];
    for (wire, action) in cases {
        let command = Command {
            request_id: RequestId::new("r1").expect("valid id"),
            action,
        };
        assert_eq!(encode_command(&command), Ok(wire.clone()), "{wire}");
        assert_eq!(decode_command(&wire), Ok(command), "{wire}");
    }
}

#[test]
fn the_inbox_snapshot_round_trips_byte_exact() {
    let event = Event {
        request_id: Some(RequestId::new("r1").expect("valid id")),
        body: EventBody::Requests(inbox_view()),
    };
    let wire = encode_event(&event).expect("the inbox fits one message");
    assert!(wire.contains(r#""type":"requests""#), "{wire}");
    // The numbers are decimal texts, and the keys are lowercase hexadecimal.
    assert!(wire.contains(r#""first_ms":"71""#), "{wire}");
    assert_eq!(decode_event(&wire), Ok(event));
}

#[test]
fn a_request_command_refuses_every_malformed_field() {
    let key = key_hex().as_str().to_owned();
    let refusals: &[(&str, ErrorCode)] = &[
        // Unknown and missing fields.
        (
            r#"{"id":"r1","cmd":"requests_read","address_id":"a1","x":1}"#,
            ErrorCode::UnknownField,
        ),
        (
            r#"{"id":"r1","cmd":"requests_read"}"#,
            ErrorCode::MissingField,
        ),
        (
            r#"{"id":"r1","cmd":"requests_switch","address_id":"a1"}"#,
            ErrorCode::MissingField,
        ),
        (
            r#"{"id":"r1","cmd":"requests_accept","address_id":"a1","name":"Ada"}"#,
            ErrorCode::MissingField,
        ),
        (
            r#"{"id":"r1","cmd":"requests_refuse","address_id":"a1"}"#,
            ErrorCode::MissingField,
        ),
        // Wrong types.
        (
            r#"{"id":"r1","cmd":"requests_switch","address_id":"a1","on":"yes"}"#,
            ErrorCode::WrongType,
        ),
        (
            r#"{"id":"r1","cmd":"requests_accept","address_id":"a1","key":5,"name":"Ada"}"#,
            ErrorCode::WrongType,
        ),
        // The key is 64 lowercase hexadecimal digits: 63 digits and 65 digits
        // are both refused, and so is any uppercase.
        (
            &format!(
                r#"{{"id":"r1","cmd":"requests_refuse","address_id":"a1","key":"{}"}}"#,
                &key[..63]
            ),
            ErrorCode::InvalidField,
        ),
        (
            &format!(r#"{{"id":"r1","cmd":"requests_refuse","address_id":"a1","key":"{key}0"}}"#),
            ErrorCode::InvalidField,
        ),
        (
            &format!(
                r#"{{"id":"r1","cmd":"requests_refuse","address_id":"a1","key":"{}"}}"#,
                key.to_uppercase()
            ),
            ErrorCode::InvalidField,
        ),
        // The name follows the rules of every other name.
        (
            &format!(
                r#"{{"id":"r1","cmd":"requests_accept","address_id":"a1","key":"{key}","name":"  "}}"#
            ),
            ErrorCode::InvalidField,
        ),
    ];
    for &(wire, refusal) in refusals {
        assert_eq!(decode_command(wire), Err(refusal), "{wire} was taken");
    }
}

fn inbox_wire(rows: &str, restart: &str) -> String {
    format!(
        r#"{{"type":"requests","address_id":"a1","on":true,"rows":[{rows}],"full":"0","overflow":"0","accepting":false,"may_be_accepted_on_restart":[{restart}]}}"#
    )
}

fn the_too_many_text(key: &str, row: bool) -> String {
    let items = (0..MAX_REQUEST_ROWS + 1)
        .map(|_| {
            if row {
                format!(r#"{{"key":"{key}","first_ms":"1"}}"#)
            } else {
                format!(r#""{key}""#)
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    if row {
        inbox_wire(&items, "")
    } else {
        inbox_wire("", &items)
    }
}

#[test]
fn the_inbox_snapshot_is_bounded_and_canonical() {
    let key = key_hex().as_str().to_owned();
    for wire in [
        the_too_many_text(&key, true),
        the_too_many_text(&key, false),
    ] {
        assert_eq!(decode_event(&wire), Err(ErrorCode::LimitExceeded), "{wire}");
    }
    // The row names its key and its first time, nothing else.
    let extra = inbox_wire(&format!(r#"{{"key":"{key}","first_ms":"1","x":2}}"#), "");
    assert_eq!(decode_event(&extra), Err(ErrorCode::UnknownField));
    // The first time is a decimal text, not a JSON number.
    let numeric = inbox_wire(&format!(r#"{{"key":"{key}","first_ms":1}}"#), "");
    assert_eq!(decode_event(&numeric), Err(ErrorCode::WrongType));
    // Numbers are canonical, keys are lowercase hexadecimal.
    let lead_zero = inbox_wire(&format!(r#"{{"key":"{key}","first_ms":"071"}}"#), "");
    assert_eq!(decode_event(&lead_zero), Err(ErrorCode::InvalidField));
    let uppercase = inbox_wire(
        &format!(r#"{{"key":"{}","first_ms":"1"}}"#, key.to_uppercase()),
        "",
    );
    assert_eq!(decode_event(&uppercase), Err(ErrorCode::InvalidField));
}
