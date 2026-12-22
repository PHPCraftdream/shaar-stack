use std::cell::Cell;

use crate::bridge::convert::conversation_page;
use crate::bridge::{
    AddressId, ContactId, ErrorCode, Event, EventBody, MAX_MESSAGE_BYTES, MAX_PAGE_MESSAGES,
    MESSAGE_TEXT_MAX_BYTES, MessageDirection, MessageId, MessageState, MessageText, MessageView,
    RequestId, encode_event,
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
