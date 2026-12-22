//! Versioned binary frames for one messenger conversation.
//!
//! Every frame starts with a two-byte header: protocol version [`PROTOCOL_VERSION`]
//! and a kind byte. Bit 7 of the kind byte marks an optional extension; the low
//! seven bits are the kind. Known kinds are `1` Hello, `2` Text, `3` Received,
//! `4` Read and `5` Bye, plus the optional `6` KeyChange, which carries the optional bit
//! so that a peer that does not know it skips it. Unknown optional kinds are skipped;
//! unknown required kinds end the conversation. All integers are big-endian.

use std::fmt;

use shaar::identity::Identity;
use shaar::{Domain, PeerKey, Signature};

use crate::core::{DisplayName, DisplayNameError};

/// The only protocol version encoded in a frame header.
pub const PROTOCOL_VERSION: u8 = 1;
/// Largest UTF-8 text payload in bytes: 8 KiB.
pub const TEXT_MAX_BYTES: usize = 8 * 1024;
/// A sender-chosen message identifier length in bytes.
pub const MESSAGE_ID_BYTES: usize = 16;
/// Largest wire encoding of a validated [`DisplayName`] (64 four-byte scalars).
pub const MAX_DISPLAY_NAME_BYTES: usize = 256;
/// A card is a 32-byte claimed key followed by its 64-byte signature.
pub const CARD_BYTES: usize = 32 + 64;

const FRAME_HEADER_BYTES: usize = 2;
const TEXT_PREFIX_BYTES: usize = MESSAGE_ID_BYTES + 8 + 2;
/// Largest encoded frame: a Text frame with the maximum text.
pub const MAX_FRAME_BYTES: usize = FRAME_HEADER_BYTES + TEXT_PREFIX_BYTES + TEXT_MAX_BYTES;

const KIND_HELLO: u8 = 1;
const KIND_TEXT: u8 = 2;
const KIND_RECEIVED: u8 = 3;
const KIND_READ: u8 = 4;
const KIND_BYE: u8 = 5;
const KIND_KEY_CHANGE: u8 = 6;
const OPTIONAL_BIT: u8 = 0x80;
const KIND_MASK: u8 = 0x7f;

/// A malformed, unsupported or oversized frame. It never carries frame bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    /// Fewer than the two header bytes.
    TooShort,
    /// The header's version byte is not [`PROTOCOL_VERSION`].
    UnsupportedVersion,
    /// An unknown kind did not carry the optional bit.
    UnknownRequiredKind,
    /// A known kind carried the optional bit.
    InvalidKind,
    /// The encoded frame is longer than [`MAX_FRAME_BYTES`].
    FrameTooLarge,
    /// A display name length prefix exceeds [`MAX_DISPLAY_NAME_BYTES`].
    NameTooLarge,
    /// A text length prefix exceeds [`TEXT_MAX_BYTES`].
    TextTooLong,
    /// A payload ended before its declared fields were complete.
    Truncated,
    /// A payload had bytes left after its declared fields.
    TrailingBytes,
    /// A text or display name was not valid UTF-8.
    InvalidUtf8,
    /// A card's 32 key bytes are not a valid Ed25519 public key.
    InvalidKey,
    /// The name is not a valid [`DisplayName`].
    DisplayName(DisplayNameError),
    /// The message text is empty.
    TextEmpty,
    /// The text contains a control character other than newline or tab.
    TextControl,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => formatter.write_str("frame is shorter than the two-byte header"),
            Self::UnsupportedVersion => formatter.write_str("unsupported protocol version"),
            Self::UnknownRequiredKind => formatter.write_str("unknown required frame kind"),
            Self::InvalidKind => formatter.write_str("known frame kind marked optional"),
            Self::FrameTooLarge => formatter.write_str("frame exceeds the maximum encoded length"),
            Self::NameTooLarge => formatter.write_str("display name exceeds the wire length bound"),
            Self::TextTooLong => formatter.write_str("text exceeds the 8 KiB bound"),
            Self::Truncated => formatter.write_str("frame payload is truncated"),
            Self::TrailingBytes => formatter.write_str("frame has trailing bytes"),
            Self::InvalidUtf8 => formatter.write_str("frame text is not valid UTF-8"),
            Self::InvalidKey => {
                formatter.write_str("identity card key is not an Ed25519 public key")
            }
            Self::DisplayName(error) => write!(formatter, "display name is invalid: {error}"),
            Self::TextEmpty => formatter.write_str("text is empty"),
            Self::TextControl => formatter.write_str("text contains a forbidden control character"),
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::DisplayName(error) => Some(error),
            Self::TooShort
            | Self::UnsupportedVersion
            | Self::UnknownRequiredKind
            | Self::InvalidKind
            | Self::FrameTooLarge
            | Self::NameTooLarge
            | Self::TextTooLong
            | Self::Truncated
            | Self::TrailingBytes
            | Self::InvalidUtf8
            | Self::InvalidKey
            | Self::TextEmpty
            | Self::TextControl => None,
        }
    }
}

/// A sender-chosen 16-byte message identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MessageId([u8; MESSAGE_ID_BYTES]);

impl MessageId {
    /// Wraps 16 bytes chosen by the sender.
    pub fn from_bytes(bytes: [u8; MESSAGE_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// The 16 raw bytes.
    pub fn as_bytes(&self) -> &[u8; MESSAGE_ID_BYTES] {
        &self.0
    }
}

/// The sender's Unix-seconds hint. It is never trusted and this crate never reads a clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimestampHint(u64);

impl TimestampHint {
    /// Wraps the sender-supplied Unix-seconds value.
    pub fn from_unix_seconds(seconds: u64) -> Self {
        Self(seconds)
    }

    /// The sender-supplied value.
    pub fn unix_seconds(self) -> u64 {
        self.0
    }
}

/// Validated UTF-8 message text of at most [`TEXT_MAX_BYTES`] bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageText {
    text: String,
    bidi_controls: bool,
}

impl MessageText {
    /// Validates `text`: not empty, at most 8 KiB, no control characters except `\n` and
    /// `\t`. Bidirectional controls are kept and reported by
    /// [`MessageText::has_bidi_controls`].
    pub fn new(text: &str) -> Result<Self, ProtocolError> {
        let bidi_controls = check_text(text)?;
        Ok(Self {
            text: text.to_owned(),
            bidi_controls,
        })
    }

    /// Wraps a text that [`check_text`] has accepted.
    pub(crate) fn from_valid(text: String) -> Self {
        let bidi_controls = text.chars().any(is_bidi_control);
        Self {
            text,
            bidi_controls,
        }
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The text length in UTF-8 bytes, never zero.
    #[expect(clippy::len_without_is_empty, reason = "an empty text is refused")]
    pub fn len(&self) -> usize {
        self.text.len()
    }

    /// Whether the text carries bidirectional override or isolate controls.
    pub fn has_bidi_controls(&self) -> bool {
        self.bidi_controls
    }
}

/// The rules of a message text; answers whether it carries bidirectional controls.
pub(crate) fn check_text(text: &str) -> Result<bool, ProtocolError> {
    if text.is_empty() {
        return Err(ProtocolError::TextEmpty);
    }
    if text.len() > TEXT_MAX_BYTES {
        return Err(ProtocolError::TextTooLong);
    }
    let mut bidi_controls = false;
    for character in text.chars() {
        if character.is_control() && character != '\n' && character != '\t' {
            return Err(ProtocolError::TextControl);
        }
        bidi_controls |= is_bidi_control(character);
    }
    Ok(bidi_controls)
}

fn is_bidi_control(character: char) -> bool {
    matches!(character, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// A self-signed claim to own an address key, bound to one receiver under
/// [`Domain::ShareCard`].
///
/// The signed message is the 32-byte claimed key followed by the 32-byte
/// receiver key, so a card received from A for B cannot be forwarded to C.
/// The card proves only that the owner of the claimed key signed that pair once, not
/// who presents it: the conversation also compares the key with the authenticated peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdentityCard {
    key: PeerKey,
    signature: Signature,
}

impl IdentityCard {
    /// Signs `own key || receiver key` for `receiver` under [`Domain::ShareCard`].
    pub fn new(identity: &Identity, receiver: PeerKey) -> Self {
        let key = PeerKey::of(identity);
        let message = card_message(key, receiver);
        let signature = identity.sign(Domain::ShareCard, &message);
        Self { key, signature }
    }

    /// Wraps an arbitrary claim without verifying it.
    pub fn from_claim(key: PeerKey, signature: Signature) -> Self {
        Self { key, signature }
    }

    /// The claimed address key.
    pub fn key(&self) -> PeerKey {
        self.key
    }

    /// The 64-byte signature.
    pub fn signature(&self) -> Signature {
        self.signature
    }

    /// Checks the signature over `claimed key || me` under [`Domain::ShareCard`].
    pub fn verify(&self, me: PeerKey) -> bool {
        let message = card_message(self.key, me);
        self.key
            .verify(Domain::ShareCard, &message, &self.signature)
    }

    /// The 96-byte wire form: 32 key bytes, then 64 signature bytes.
    pub fn to_bytes(&self) -> [u8; CARD_BYTES] {
        let mut bytes = [0u8; CARD_BYTES];
        bytes[..32].copy_from_slice(self.key.as_bytes());
        bytes[32..].copy_from_slice(self.signature.as_bytes());
        bytes
    }

    /// Parses the 96-byte wire form; the key must be a valid public key.
    pub fn from_bytes(bytes: &[u8; CARD_BYTES]) -> Result<Self, ProtocolError> {
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&bytes[..32]);
        let key = PeerKey::from_bytes(key_bytes).map_err(|_| ProtocolError::InvalidKey)?;
        let mut signature_bytes = [0u8; 64];
        signature_bytes.copy_from_slice(&bytes[32..]);
        Ok(Self {
            key,
            signature: Signature::from_bytes(signature_bytes),
        })
    }
}

fn card_message(sender: PeerKey, receiver: PeerKey) -> [u8; 64] {
    let mut message = [0u8; 64];
    message[..32].copy_from_slice(sender.as_bytes());
    message[32..].copy_from_slice(receiver.as_bytes());
    message
}

/// The first frame of a session: the sender's display name and identity-card claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hello {
    display_name: DisplayName,
    card: IdentityCard,
}

impl Hello {
    /// Builds a Hello from a validated name and a claim.
    pub fn new(display_name: DisplayName, card: IdentityCard) -> Self {
        Self { display_name, card }
    }

    /// The claimed display name.
    pub fn display_name(&self) -> &DisplayName {
        &self.display_name
    }

    /// The identity-card claim; never trusted implicitly.
    pub fn card(&self) -> &IdentityCard {
        &self.card
    }
}

/// A sender's text message with its id and untrusted time hint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextMessage {
    id: MessageId,
    time: TimestampHint,
    text: MessageText,
}

impl TextMessage {
    /// Builds a text message from validated parts.
    pub fn new(id: MessageId, time: TimestampHint, text: MessageText) -> Self {
        Self { id, time, text }
    }

    /// The sender-chosen id.
    pub fn id(&self) -> MessageId {
        self.id
    }

    /// The sender's untrusted time hint.
    pub fn time(&self) -> TimestampHint {
        self.time
    }

    /// The validated message text.
    pub fn text(&self) -> &MessageText {
        &self.text
    }
}

/// One known frame of a conversation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Frame {
    /// First frame of a session.
    Hello(Hello),
    /// One chat text.
    Text(TextMessage),
    /// The receiver accepted the identified text.
    Received(MessageId),
    /// The receiver read the identified text.
    Read(MessageId),
    /// The sender ends the conversation.
    Bye,
    /// The sender offers the receiver a move to another key, which the receiver may ask
    /// about. Optional and without payload.
    KeyChange,
}

impl Frame {
    /// Appends the encoded frame to `out` after clearing it.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        out.clear();
        match self {
            Self::Hello(hello) => {
                let name = hello.display_name.as_str();
                if name.len() > MAX_DISPLAY_NAME_BYTES {
                    return Err(ProtocolError::NameTooLarge);
                }
                let name_len =
                    u16::try_from(name.len()).map_err(|_| ProtocolError::NameTooLarge)?;
                let total = FRAME_HEADER_BYTES
                    .checked_add(2)
                    .and_then(|n| n.checked_add(name.len()))
                    .and_then(|n| n.checked_add(CARD_BYTES))
                    .ok_or(ProtocolError::FrameTooLarge)?;
                if total > MAX_FRAME_BYTES {
                    return Err(ProtocolError::FrameTooLarge);
                }
                out.reserve(total);
                out.push(PROTOCOL_VERSION);
                out.push(KIND_HELLO);
                out.extend_from_slice(&name_len.to_be_bytes());
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(&hello.card.to_bytes());
            }
            Self::Text(message) => {
                let text = message.text.as_str();
                if text.len() > TEXT_MAX_BYTES {
                    return Err(ProtocolError::TextTooLong);
                }
                let text_len = u16::try_from(text.len()).map_err(|_| ProtocolError::TextTooLong)?;
                let total = FRAME_HEADER_BYTES
                    .checked_add(TEXT_PREFIX_BYTES)
                    .and_then(|n| n.checked_add(text.len()))
                    .ok_or(ProtocolError::FrameTooLarge)?;
                if total > MAX_FRAME_BYTES {
                    return Err(ProtocolError::FrameTooLarge);
                }
                out.reserve(total);
                out.push(PROTOCOL_VERSION);
                out.push(KIND_TEXT);
                out.extend_from_slice(message.id.as_bytes());
                out.extend_from_slice(&message.time.0.to_be_bytes());
                out.extend_from_slice(&text_len.to_be_bytes());
                out.extend_from_slice(text.as_bytes());
            }
            Self::Received(id) => push_ack(out, KIND_RECEIVED, *id),
            Self::Read(id) => push_ack(out, KIND_READ, *id),
            Self::Bye => {
                out.reserve(FRAME_HEADER_BYTES);
                out.push(PROTOCOL_VERSION);
                out.push(KIND_BYE);
            }
            Self::KeyChange => {
                out.reserve(FRAME_HEADER_BYTES);
                out.push(PROTOCOL_VERSION);
                out.push(OPTIONAL_BIT | KIND_KEY_CHANGE);
            }
        }
        Ok(())
    }

    /// Encodes one frame into a fresh buffer.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut bytes = Vec::new();
        self.encode_into(&mut bytes)?;
        Ok(bytes)
    }

    /// Decodes one complete frame.
    ///
    /// Returns `Ok(None)` for an unknown optional extension kind and an error for
    /// every malformed or unsupported frame. The whole frame is bounded by
    /// [`MAX_FRAME_BYTES`] before any field is parsed.
    pub fn decode(bytes: &[u8]) -> Result<Option<Self>, ProtocolError> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        if bytes.len() < FRAME_HEADER_BYTES {
            return Err(ProtocolError::TooShort);
        }
        if bytes[0] != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let kind_byte = bytes[1];
        let optional = kind_byte & OPTIONAL_BIT != 0;
        let kind = kind_byte & KIND_MASK;
        let payload = &bytes[FRAME_HEADER_BYTES..];
        match kind {
            KIND_HELLO => {
                if optional {
                    return Err(ProtocolError::InvalidKind);
                }
                decode_hello(payload).map(Some)
            }
            KIND_TEXT => {
                if optional {
                    return Err(ProtocolError::InvalidKind);
                }
                decode_text(payload).map(Some)
            }
            KIND_RECEIVED => {
                if optional {
                    return Err(ProtocolError::InvalidKind);
                }
                Ok(Some(Self::Received(decode_message_id(payload)?)))
            }
            KIND_READ => {
                if optional {
                    return Err(ProtocolError::InvalidKind);
                }
                Ok(Some(Self::Read(decode_message_id(payload)?)))
            }
            KIND_BYE => {
                if optional {
                    return Err(ProtocolError::InvalidKind);
                }
                if payload.is_empty() {
                    Ok(Some(Self::Bye))
                } else {
                    Err(ProtocolError::TrailingBytes)
                }
            }
            // Known only with the optional bit; without it, a required unknown kind.
            KIND_KEY_CHANGE if optional => {
                if payload.is_empty() {
                    Ok(Some(Self::KeyChange))
                } else {
                    Err(ProtocolError::TrailingBytes)
                }
            }
            _ => {
                if optional {
                    Ok(None)
                } else {
                    Err(ProtocolError::UnknownRequiredKind)
                }
            }
        }
    }
}

fn push_ack(out: &mut Vec<u8>, kind: u8, id: MessageId) {
    out.reserve(FRAME_HEADER_BYTES + MESSAGE_ID_BYTES);
    out.push(PROTOCOL_VERSION);
    out.push(kind);
    out.extend_from_slice(id.as_bytes());
}

fn decode_hello(payload: &[u8]) -> Result<Frame, ProtocolError> {
    if payload.len() < 2 {
        return Err(ProtocolError::Truncated);
    }
    let name_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    if name_len > MAX_DISPLAY_NAME_BYTES {
        return Err(ProtocolError::NameTooLarge);
    }
    let card_start = 2usize
        .checked_add(name_len)
        .ok_or(ProtocolError::Truncated)?;
    let expected = card_start
        .checked_add(CARD_BYTES)
        .ok_or(ProtocolError::Truncated)?;
    if payload.len() < expected {
        return Err(ProtocolError::Truncated);
    }
    if payload.len() > expected {
        return Err(ProtocolError::TrailingBytes);
    }
    let name_text =
        std::str::from_utf8(&payload[2..card_start]).map_err(|_| ProtocolError::InvalidUtf8)?;
    let display_name = DisplayName::new(name_text).map_err(ProtocolError::DisplayName)?;
    let mut card_bytes = [0u8; CARD_BYTES];
    card_bytes.copy_from_slice(&payload[card_start..expected]);
    let card = IdentityCard::from_bytes(&card_bytes)?;
    Ok(Frame::Hello(Hello { display_name, card }))
}

fn decode_text(payload: &[u8]) -> Result<Frame, ProtocolError> {
    if payload.len() < TEXT_PREFIX_BYTES {
        return Err(ProtocolError::Truncated);
    }
    let mut id_bytes = [0u8; MESSAGE_ID_BYTES];
    id_bytes.copy_from_slice(&payload[..MESSAGE_ID_BYTES]);
    let mut time_bytes = [0u8; 8];
    time_bytes.copy_from_slice(&payload[MESSAGE_ID_BYTES..MESSAGE_ID_BYTES + 8]);
    let length_at = MESSAGE_ID_BYTES + 8;
    let text_len = usize::from(u16::from_be_bytes([
        payload[length_at],
        payload[length_at + 1],
    ]));
    if text_len > TEXT_MAX_BYTES {
        return Err(ProtocolError::TextTooLong);
    }
    let expected = TEXT_PREFIX_BYTES
        .checked_add(text_len)
        .ok_or(ProtocolError::Truncated)?;
    if payload.len() < expected {
        return Err(ProtocolError::Truncated);
    }
    if payload.len() > expected {
        return Err(ProtocolError::TrailingBytes);
    }
    let text_str = std::str::from_utf8(&payload[TEXT_PREFIX_BYTES..expected])
        .map_err(|_| ProtocolError::InvalidUtf8)?;
    let text = MessageText::new(text_str)?;
    Ok(Frame::Text(TextMessage {
        id: MessageId(id_bytes),
        time: TimestampHint(u64::from_be_bytes(time_bytes)),
        text,
    }))
}

fn decode_message_id(payload: &[u8]) -> Result<MessageId, ProtocolError> {
    if payload.len() < MESSAGE_ID_BYTES {
        return Err(ProtocolError::Truncated);
    }
    if payload.len() > MESSAGE_ID_BYTES {
        return Err(ProtocolError::TrailingBytes);
    }
    let mut bytes = [0u8; MESSAGE_ID_BYTES];
    bytes.copy_from_slice(payload);
    Ok(MessageId(bytes))
}
