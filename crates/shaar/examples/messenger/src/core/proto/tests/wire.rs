use crate::core::proto::{
    CARD_BYTES, Conversation, ConversationError, ConversationEvent, Frame, Hello, IdentityCard,
    MAX_DISPLAY_NAME_BYTES, MAX_FRAME_BYTES, MessageId, MessageText, PROTOCOL_VERSION,
    ProtocolError, TEXT_MAX_BYTES, TextMessage, TimestampHint,
};
use crate::core::{DisplayName, DisplayNameError};
use shaar::identity::Identity;
use shaar::{PeerKey, Signature};

/// RFC 8032 section 7.1 test 1 public key (a public test vector, not a secret).
const TEST1_PUB: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

const ID: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

const SIGNATURE: [u8; 64] = [0xab; 64];

fn message_id() -> MessageId {
    MessageId::from_bytes(ID)
}

fn test_key() -> PeerKey {
    PeerKey::from_bytes(TEST1_PUB).expect("RFC 8032 test 1 key is a valid point")
}

fn message_text(value: &str) -> MessageText {
    MessageText::new(value).expect("valid message text")
}

fn raw_hello(name: &[u8], key: &[u8; 32], signature: &[u8; 64], extra: &[u8]) -> Vec<u8> {
    let mut bytes = vec![PROTOCOL_VERSION, 1];
    let name_len = u16::try_from(name.len()).expect("test name length fits");
    bytes.extend_from_slice(&name_len.to_be_bytes());
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(signature);
    bytes.extend_from_slice(extra);
    bytes
}

fn raw_text(declared_len: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![PROTOCOL_VERSION, 2];
    bytes.extend_from_slice(&ID);
    bytes.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    bytes.extend_from_slice(&declared_len.to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn hello_frame_is_written_by_hand() {
    let hello = Hello::new(
        DisplayName::new("Ada").expect("name"),
        IdentityCard::from_claim(test_key(), Signature::from_bytes(SIGNATURE)),
    );
    let mut expected: Vec<u8> = vec![0x01, 0x01, 0x00, 0x03, b'A', b'd', b'a'];
    expected.extend_from_slice(&TEST1_PUB);
    expected.extend_from_slice(&SIGNATURE);
    assert_eq!(expected.len(), 2 + 2 + 3 + CARD_BYTES);
    let frame = Frame::Hello(hello.clone());
    assert_eq!(frame.encode().expect("hello encodes"), expected);
    let decoded = Frame::decode(&expected)
        .expect("hello decodes")
        .expect("known frame");
    let Frame::Hello(decoded_hello) = decoded else {
        panic!("expected a Hello frame");
    };
    assert_eq!(decoded_hello, hello);
    assert_eq!(
        decoded_hello.display_name(),
        &DisplayName::new("Ada").expect("name")
    );
    assert!(
        !decoded_hello.card().verify(test_key()),
        "a claim is shown, not trusted"
    );
}

#[test]
fn text_ack_and_bye_frames_are_written_by_hand() {
    let text_frame = Frame::Text(TextMessage::new(
        message_id(),
        TimestampHint::from_unix_seconds(0x0102_0304_0506_0708),
        message_text("Hi\n\t"),
    ));
    let mut expected: Vec<u8> = vec![0x01, 0x02];
    expected.extend_from_slice(&ID);
    expected.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    expected.extend_from_slice(&[0x00, 0x04]);
    expected.extend_from_slice(b"Hi\n\t");
    assert_eq!(expected.len(), 2 + 16 + 8 + 2 + 4);
    assert_eq!(text_frame.encode().expect("text encodes"), expected);
    assert_eq!(
        Frame::decode(&expected).expect("text decodes"),
        Some(text_frame)
    );

    let mut received: Vec<u8> = vec![0x01, 0x03];
    received.extend_from_slice(&ID);
    assert_eq!(
        Frame::Received(message_id())
            .encode()
            .expect("received encodes"),
        received
    );
    assert_eq!(
        Frame::decode(&received).expect("received decodes"),
        Some(Frame::Received(message_id()))
    );

    let mut read: Vec<u8> = vec![0x01, 0x04];
    read.extend_from_slice(&ID);
    assert_eq!(
        Frame::Read(message_id()).encode().expect("read encodes"),
        read
    );
    assert_eq!(
        Frame::decode(&read).expect("read decodes"),
        Some(Frame::Read(message_id()))
    );

    let bye: Vec<u8> = vec![0x01, 0x05];
    assert_eq!(Frame::Bye.encode().expect("bye encodes"), bye);
    assert_eq!(Frame::decode(&bye).expect("bye decodes"), Some(Frame::Bye));
}

#[test]
fn optional_unknown_kinds_skip_and_required_ones_fail() {
    let optional_frames: [&[u8]; 3] = [
        &[0x01, 0x80 | 42],
        &[0x01, 0x80 | 0x2a, 0xde, 0xad, 0xbe, 0xef],
        &[0x01, 0xff],
    ];
    for optional in optional_frames {
        assert_eq!(Frame::decode(optional), Ok(None));
    }
    assert_eq!(
        Frame::decode(&[0x01, 0x2a]),
        Err(ProtocolError::UnknownRequiredKind)
    );
    assert_eq!(
        Frame::decode(&[0x01, 0x00]),
        Err(ProtocolError::UnknownRequiredKind)
    );
    assert_eq!(
        Frame::decode(&[0x01, 0x81]),
        Err(ProtocolError::InvalidKind)
    );
    assert_eq!(
        Frame::decode(&[0x01, 0x82]),
        Err(ProtocolError::InvalidKind)
    );
    assert_eq!(
        Frame::decode(&[0x02, 0x05]),
        Err(ProtocolError::UnsupportedVersion)
    );
    assert_eq!(Frame::decode(&[]), Err(ProtocolError::TooShort));
    assert_eq!(Frame::decode(&[0x01]), Err(ProtocolError::TooShort));
    let oversized = [0u8; MAX_FRAME_BYTES + 1];
    assert_eq!(Frame::decode(&oversized), Err(ProtocolError::FrameTooLarge));
}

#[test]
fn hello_rejects_every_bad_shape() {
    let name_len_overflow: [u8; 4] = [0x01, 0x01, 0x01, 0x01];
    assert_eq!(
        Frame::decode(&name_len_overflow),
        Err(ProtocolError::NameTooLarge)
    );
    assert_eq!(Frame::decode(&[0x01, 0x01]), Err(ProtocolError::Truncated));
    assert_eq!(
        Frame::decode(&[0x01, 0x01, 0x00]),
        Err(ProtocolError::Truncated)
    );

    let valid = raw_hello(b"Ada", &TEST1_PUB, &SIGNATURE, &[]);
    let mut truncated = valid.clone();
    truncated.pop();
    assert_eq!(Frame::decode(&truncated), Err(ProtocolError::Truncated));
    let mut trailing = valid;
    trailing.push(0);
    assert_eq!(Frame::decode(&trailing), Err(ProtocolError::TrailingBytes));
    assert_eq!(
        Frame::decode(&raw_hello(&[0xff, 0xfe], &TEST1_PUB, &SIGNATURE, &[])),
        Err(ProtocolError::InvalidUtf8)
    );
    assert_eq!(
        Frame::decode(&raw_hello(&[], &TEST1_PUB, &SIGNATURE, &[])),
        Err(ProtocolError::DisplayName(DisplayNameError::Empty))
    );
    let long_name = "a".repeat(65);
    assert_eq!(
        Frame::decode(&raw_hello(
            long_name.as_bytes(),
            &TEST1_PUB,
            &SIGNATURE,
            &[]
        )),
        Err(ProtocolError::DisplayName(DisplayNameError::TooLong))
    );
    assert_eq!(
        Frame::decode(&raw_hello(b"A\x01B", &TEST1_PUB, &SIGNATURE, &[])),
        Err(ProtocolError::DisplayName(DisplayNameError::Control))
    );
    assert_eq!(
        Frame::decode(&raw_hello(
            "A\u{202E}B".as_bytes(),
            &TEST1_PUB,
            &SIGNATURE,
            &[]
        )),
        Err(ProtocolError::DisplayName(DisplayNameError::BidiControl))
    );

    let mut bad_key = [0u8; 32];
    bad_key[0] = 2;
    assert_eq!(
        Frame::decode(&raw_hello(b"Ada", &bad_key, &SIGNATURE, &[])),
        Err(ProtocolError::InvalidKey)
    );

    let max_name = "🚀".repeat(64);
    assert_eq!(max_name.len(), MAX_DISPLAY_NAME_BYTES);
    let max_frame = raw_hello(max_name.as_bytes(), &TEST1_PUB, &SIGNATURE, &[]);
    let decoded = Frame::decode(&max_frame)
        .expect("max name decodes")
        .expect("known frame");
    let Frame::Hello(hello) = decoded else {
        panic!("expected a Hello frame");
    };
    assert_eq!(hello.display_name().as_str(), max_name);
    let over_name = "🚀".repeat(65);
    assert_eq!(
        Frame::decode(&raw_hello(
            over_name.as_bytes(),
            &TEST1_PUB,
            &SIGNATURE,
            &[]
        )),
        Err(ProtocolError::NameTooLarge)
    );
}

#[test]
fn text_rejects_bounds_controls_utf8_and_shapes() {
    assert_eq!(TEXT_MAX_BYTES, 8192);
    let max = "a".repeat(TEXT_MAX_BYTES);
    let max_text = MessageText::new(&max).expect("exact bound accepted");
    let frame = Frame::Text(TextMessage::new(
        message_id(),
        TimestampHint::from_unix_seconds(0),
        max_text,
    ));
    let encoded = frame.encode().expect("max text encodes");
    assert_eq!(encoded.len(), MAX_FRAME_BYTES);
    assert_eq!(
        Frame::decode(&encoded).expect("max text decodes"),
        Some(frame)
    );
    let over = "a".repeat(TEXT_MAX_BYTES + 1);
    assert_eq!(MessageText::new(&over), Err(ProtocolError::TextTooLong));

    for bad in ["\0", "\r", "a\u{7}b", "del\u{7f}", "c1\u{85}d"] {
        assert_eq!(
            MessageText::new(bad),
            Err(ProtocolError::TextControl),
            "{bad:?}"
        );
    }
    let allowed = message_text("line\n\ttab");
    assert_eq!(allowed.as_str(), "line\n\ttab");
    assert!(!allowed.has_bidi_controls());
    let bidi = "A\u{202E}B\u{2066}C";
    let bidi_text = message_text(bidi);
    assert_eq!(bidi_text.as_str(), bidi);
    assert!(bidi_text.has_bidi_controls());
    assert_eq!(MessageText::new(""), Err(ProtocolError::TextEmpty));
    assert_eq!(
        Frame::decode(&raw_text(0, &[])),
        Err(ProtocolError::TextEmpty)
    );

    assert_eq!(Frame::decode(&[0x01, 0x02]), Err(ProtocolError::Truncated));
    let mut short: Vec<u8> = vec![0x01, 0x02];
    short.extend_from_slice(&[0u8; 25]);
    assert_eq!(Frame::decode(&short), Err(ProtocolError::Truncated));
    assert_eq!(
        Frame::decode(&raw_text(8193, &[])),
        Err(ProtocolError::TextTooLong)
    );
    assert_eq!(
        Frame::decode(&raw_text(8192, &[])),
        Err(ProtocolError::Truncated)
    );
    assert_eq!(
        Frame::decode(&raw_text(4, b"abc")),
        Err(ProtocolError::Truncated)
    );
    assert_eq!(
        Frame::decode(&raw_text(4, b"abcdx")),
        Err(ProtocolError::TrailingBytes)
    );
    assert_eq!(
        Frame::decode(&raw_text(2, &[0xff, 0xfe])),
        Err(ProtocolError::InvalidUtf8)
    );
    assert_eq!(
        Frame::decode(&raw_text(1, b"\r")),
        Err(ProtocolError::TextControl)
    );
    assert_eq!(
        Frame::decode(&raw_text(1, b"\x01")),
        Err(ProtocolError::TextControl)
    );

    let bidi_bytes = "A\u{202E}B".as_bytes();
    let len = u16::try_from(bidi_bytes.len()).expect("short bidi text");
    let decoded = Frame::decode(&raw_text(len, bidi_bytes))
        .expect("bidi text decodes")
        .expect("known frame");
    let Frame::Text(message) = decoded else {
        panic!("expected a Text frame");
    };
    assert_eq!(message.text().as_str(), "A\u{202E}B");
    assert!(message.text().has_bidi_controls());
}

#[test]
fn acknowledgements_and_bye_reject_wrong_lengths() {
    for kind in [0x03u8, 0x04u8] {
        let mut short: Vec<u8> = vec![0x01, kind];
        short.extend_from_slice(&[0u8; 15]);
        assert_eq!(Frame::decode(&short), Err(ProtocolError::Truncated));
        let mut long: Vec<u8> = vec![0x01, kind];
        long.extend_from_slice(&[0u8; 17]);
        assert_eq!(Frame::decode(&long), Err(ProtocolError::TrailingBytes));
    }
    assert_eq!(
        Frame::decode(&[0x01, 0x05, 0x00]),
        Err(ProtocolError::TrailingBytes)
    );
}

#[test]
fn errors_do_not_echo_rejected_input() {
    let secret_name = b"SECRET-NAME\x01VALUE";
    let error = Frame::decode(&raw_hello(secret_name, &TEST1_PUB, &SIGNATURE, &[]))
        .expect_err("control character in name is refused");
    assert_eq!(error, ProtocolError::DisplayName(DisplayNameError::Control));
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("SECRET"));
        assert!(!text.contains("VALUE"));
    }

    let secret_text = b"SECRET-TEXT\rVALUE";
    let len = u16::try_from(secret_text.len()).expect("short secret text");
    let error = Frame::decode(&raw_text(len, secret_text)).expect_err("carriage return is refused");
    assert_eq!(error, ProtocolError::TextControl);
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("SECRET"));
        assert!(!text.contains("VALUE"));
    }

    let error = MessageText::new("SECRET\rVALUE").expect_err("raw control is refused");
    assert_eq!(error, ProtocolError::TextControl);
    assert!(!error.to_string().contains("SECRET"));
}

#[test]
fn key_change_is_written_by_hand_and_known_only_with_the_optional_bit() {
    let bytes: Vec<u8> = vec![0x01, 0x86];
    assert_eq!(
        Frame::KeyChange.encode().expect("key change encodes"),
        bytes
    );
    assert_eq!(Frame::decode(&bytes), Ok(Some(Frame::KeyChange)));
    assert_eq!(
        Frame::decode(&[0x01, 0x06]),
        Err(ProtocolError::UnknownRequiredKind)
    );
    assert_eq!(
        Frame::decode(&[0x01, 0x86, 0x00]),
        Err(ProtocolError::TrailingBytes)
    );
}

#[test]
fn key_change_is_queued_once_and_reported_a_bounded_number_of_times_a_stream() {
    let (id_a, id_b) = (identity(1), identity(2));
    let (key_a, key_b) = (PeerKey::of(&id_a), PeerKey::of(&id_b));
    let name = DisplayName::new("Ada").expect("name");
    let mut a = Conversation::new(&id_a, name.clone(), key_b);
    let mut b = Conversation::new(&id_b, name, key_a);
    a.key_change();
    assert_eq!(a.next_outbound(), None, "nothing without a stream");

    for _ in 0..2 {
        a.connect().expect("A connects");
        b.connect().expect("B connects");
        let hello = a.next_outbound().expect("A's hello");
        b.receive(hello).expect("B takes the hello");
        a.key_change();
        a.key_change();
        assert_eq!(a.next_outbound(), Some(Frame::KeyChange));
        assert_eq!(a.next_outbound(), None, "one while it waited");
        let reported = (0..100)
            .filter_map(|_| b.receive(Frame::KeyChange).expect("accepted"))
            .collect::<Vec<_>>();
        assert_eq!(reported, vec![ConversationEvent::KeyChange; 8]);
        a.disconnect();
        b.disconnect();
    }
}

#[test]
fn key_change_before_hello_ends_the_conversation() {
    let (id_a, id_b) = (identity(3), identity(4));
    let name = DisplayName::new("Ada").expect("name");
    let mut a = Conversation::new(&id_a, name, PeerKey::of(&id_b));
    a.connect().expect("A connects");
    assert_eq!(
        a.receive(Frame::KeyChange),
        Err(ConversationError::UnexpectedFrame)
    );
}

fn identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"pStK");
    Identity::from_seed(seed)
}
