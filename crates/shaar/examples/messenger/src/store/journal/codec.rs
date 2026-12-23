//! The JSON of the plaintexts `part`, `end` and `batch`.
//!
//! A decoder reads what a disk gives it: the length of the text is checked first, every list
//! and string is bounded before it is kept, and unknown fields and kinds are refused.

use std::borrow::Cow;
use std::fmt;
use std::io;
use std::marker::PhantomData;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use shaar::PeerKey;
use zeroize::Zeroizing;

use super::delta::Change;
use super::{CodecError, FRAME_BYTES, MAX_FRAME_CHANGES, PAD_BYTES, PART_BYTES};
use crate::bridge::MessageDirection;
use crate::core::contacts::{
    ContactId, ContactPhase, ContactSnapshot, ConversationId, KEY_LABEL_MAX, KeyLabel,
    MAX_KEYS_PER_CONTACT, Offered, TrustState,
};
use crate::core::proto::{MessageId, MessageText, TEXT_MAX_BYTES, check_text};
use crate::core::state::{AddressId, AddressSnapshot, CutMark, CutState, RunState};
use crate::core::{DISPLAY_NAME_MAX, DisplayName};
use crate::runtime::data::{DeliveryState, Entry, Record};

/// Bytes of the longest display name.
const NAME_BYTES: usize = 4 * DISPLAY_NAME_MAX;
/// Characters of a public key in hex.
const KEY_CHARS: usize = 64;
/// What closes a `part` or a `batch`.
const TAIL: &[u8] = b"]}}";
const BATCH_HEAD: &str = r#"{"batch":{"ops":["#;

/// A string of at most `MAX` bytes, borrowed from the text when it has no escape.
pub(in crate::store) struct Text<'a, const MAX: usize>(Cow<'a, str>);

impl<'a, const MAX: usize> Text<'a, MAX> {
    pub(in crate::store) fn of(value: &'a str) -> Self {
        Self(Cow::Borrowed(value))
    }
}

impl<const MAX: usize> Text<'_, MAX> {
    pub(in crate::store) fn as_str(&self) -> &str {
        &self.0
    }
}

impl<const MAX: usize> Serialize for Text<'_, MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de: 'a, 'a, const MAX: usize> Deserialize<'de> for Text<'a, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Bounded<const MAX: usize>;

        impl<'de, const MAX: usize> Visitor<'de> for Bounded<MAX> {
            type Value = Text<'de, MAX>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "a string of at most {MAX} bytes")
            }

            fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
                if value.len() > MAX {
                    return Err(E::custom("a string is too long"));
                }
                Ok(Text(Cow::Borrowed(value)))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.len() > MAX {
                    return Err(E::custom("a string is too long"));
                }
                Ok(Text(Cow::Owned(value.to_owned())))
            }
        }

        deserializer.deserialize_str(Bounded::<MAX>)
    }
}

/// A list of at most `MAX` items.
pub(in crate::store) struct Seq<T, const MAX: usize>(pub(in crate::store) Vec<T>);

impl<T, const MAX: usize> Default for Seq<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX: usize> Seq<T, MAX> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<T: Serialize, const MAX: usize> Serialize for Seq<T, MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for Seq<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Bounded<T, const MAX: usize>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Bounded<T, MAX> {
            type Value = Seq<T, MAX>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "a list of at most {MAX} items")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    if items.len() == MAX {
                        return Err(de::Error::custom("a list is too long"));
                    }
                    items.push(item);
                }
                Ok(Seq(items))
            }
        }

        deserializer.deserialize_seq(Bounded::<T, MAX>(PhantomData))
    }
}

/// A public key as 64 hex digits.
pub(in crate::store) struct Key(pub(in crate::store) PeerKey);

impl Serialize for Key {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Hex;

        impl Visitor<'_> for Hex {
            type Value = Key;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a public key in hex")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Key, E> {
                (value.len() == KEY_CHARS)
                    .then(|| value.parse::<PeerKey>().ok())
                    .flatten()
                    .map(Key)
                    .ok_or_else(|| E::custom("not a public key"))
            }
        }

        deserializer.deserialize_str(Hex)
    }
}

/// The names on disk of a closed set, kept apart from the names in the program.
macro_rules! disk_enum {
    ($name:ident for $domain:ident { $($variant:ident),+ }) => {
        #[derive(Clone, Copy, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub(in crate::store) enum $name {
            $($variant),+
        }

        impl From<$domain> for $name {
            fn from(value: $domain) -> Self {
                match value {
                    $($domain::$variant => Self::$variant),+
                }
            }
        }

        impl From<$name> for $domain {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => Self::$variant),+
                }
            }
        }
    };
}

disk_enum!(Wanted for RunState { Running, Paused, Stopped });
disk_enum!(Trust for TrustState { Pending, Accepted, Blocked });
disk_enum!(Phase for ContactPhase { Active, Redirecting });
disk_enum!(Mark for CutState { Cut, LetBack });
disk_enum!(Direction for MessageDirection { Incoming, Outgoing });
disk_enum!(Delivery for DeliveryState { Queued, Failed, Delivered, Read });

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyLimit {
    version: u16,
    limit: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Address<'a> {
    id: u64,
    #[serde(borrow)]
    label: Text<'a, NAME_BYTES>,
    key: Key,
    #[serde(borrow)]
    key_label: Text<'a, KEY_LABEL_MAX>,
    wanted: Wanted,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Contact<'a> {
    id: u64,
    conversation: u64,
    address: u64,
    #[serde(borrow)]
    name: Text<'a, NAME_BYTES>,
    keys: Seq<Key, MAX_KEYS_PER_CONTACT>,
    current: Key,
    trust: Trust,
    phase: Phase,
    #[serde(default, skip_serializing_if = "Seq::is_empty")]
    spent: Seq<Key, MAX_KEYS_PER_CONTACT>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    offered: Option<Offer>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Offer {
    target: Key,
    asker: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cut {
    address: u64,
    key: Key,
    state: Mark,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Uncut {
    address: u64,
    key: Key,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Appended<'a> {
    conversation: u64,
    id: u128,
    direction: Direction,
    #[serde(borrow)]
    text: Text<'a, TEXT_MAX_BYTES>,
    time: u64,
    state: Delivery,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Advanced {
    conversation: u64,
    id: u128,
    state: Delivery,
}

/// One change on disk.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Op<'a> {
    KeyLimit(KeyLimit),
    AddressPut(#[serde(borrow)] Address<'a>),
    AddressRemove(u64),
    ContactPut(#[serde(borrow)] Contact<'a>),
    ContactRemove(u64),
    CutPut(Cut),
    CutRemove(Uncut),
    RotationsExpected(bool),
    RouterMapping(#[serde(deserialize_with = "switch")] bool),
    RemovedKey(#[serde(borrow)] Text<'a, KEY_LABEL_MAX>),
    Appended(#[serde(borrow)] Appended<'a>),
    State(Advanced),
    Dropped(u64),
}

impl<'a> Op<'a> {
    pub(super) fn key_limit(version: u16, limit: usize) -> Self {
        Self::KeyLimit(KeyLimit { version, limit })
    }

    pub(super) fn address(address: &'a AddressSnapshot) -> Self {
        Self::AddressPut(Address {
            id: address.id.get(),
            label: Text::of(address.label.as_str()),
            key: Key(address.key),
            key_label: Text::of(address.key_label.as_str()),
            wanted: address.wanted.into(),
        })
    }

    pub(super) fn contact(contact: &'a ContactSnapshot) -> Self {
        Self::ContactPut(Contact {
            id: contact.id.get(),
            conversation: contact.conversation.get(),
            address: contact.address.get(),
            name: Text::of(contact.name.as_str()),
            keys: Seq(contact.keys.iter().copied().map(Key).collect()),
            current: Key(contact.current),
            trust: contact.trust.into(),
            phase: contact.phase.into(),
            spent: Seq(contact.spent.iter().copied().map(Key).collect()),
            offered: contact.offered.map(|offered| Offer {
                target: Key(offered.target),
                asker: offered.asker.get(),
            }),
        })
    }

    pub(super) fn cut(mark: CutMark) -> Self {
        Self::CutPut(Cut {
            address: mark.address.get(),
            key: Key(mark.key),
            state: mark.state.into(),
        })
    }

    pub(super) fn removed_key(label: &'a KeyLabel) -> Self {
        Self::RemovedKey(Text::of(label.as_str()))
    }

    pub(super) fn appended(conversation: ConversationId, entry: &'a Entry) -> Self {
        Self::Appended(Appended {
            conversation: conversation.get(),
            id: number(entry.id),
            direction: entry.direction.into(),
            text: Text::of(entry.text.as_str()),
            time: entry.time,
            state: entry.state.into(),
        })
    }

    /// The change the text stands for, its values validated.
    pub(super) fn change(self) -> Result<Change, CodecError> {
        Ok(match self {
            Self::KeyLimit(KeyLimit { version, limit }) => {
                if limit > MAX_KEYS_PER_CONTACT {
                    return Err(CodecError::Malformed);
                }
                Change::KeyLimit { version, limit }
            }
            Self::AddressPut(address) => Change::AddressPut(AddressSnapshot {
                id: AddressId::new(address.id),
                label: name(&address.label.0)?,
                key: address.key.0,
                key_label: key_label(&address.key_label.0)?,
                wanted: address.wanted.into(),
            }),
            Self::AddressRemove(id) => Change::AddressRemove(AddressId::new(id)),
            Self::ContactPut(contact) => Change::ContactPut(ContactSnapshot {
                id: ContactId::new(contact.id),
                conversation: ConversationId::new(contact.conversation),
                address: AddressId::new(contact.address),
                name: name(&contact.name.0)?,
                keys: contact.keys.0.into_iter().map(|key| key.0).collect(),
                current: contact.current.0,
                trust: contact.trust.into(),
                phase: contact.phase.into(),
                spent: contact.spent.0.into_iter().map(|key| key.0).collect(),
                offered: contact.offered.map(|offered| Offered {
                    target: offered.target.0,
                    asker: AddressId::new(offered.asker),
                }),
            }),
            Self::ContactRemove(id) => Change::ContactRemove(ContactId::new(id)),
            Self::CutPut(cut) => Change::CutPut(CutMark {
                address: AddressId::new(cut.address),
                key: cut.key.0,
                state: cut.state.into(),
            }),
            Self::CutRemove(gone) => Change::CutRemove(AddressId::new(gone.address), gone.key.0),
            Self::RotationsExpected(expected) => Change::RotationsExpected(expected),
            Self::RouterMapping(on) => Change::RouterMapping(on),
            Self::RemovedKey(label) => Change::RemovedKey(key_label(&label.0)?),
            Self::Appended(appended) => {
                check_text(&appended.text.0).map_err(|_| CodecError::Malformed)?;
                let entry = Entry {
                    id: id(appended.id),
                    direction: appended.direction.into(),
                    text: MessageText::from_valid(appended.text.0.into_owned()),
                    time: appended.time,
                    state: appended.state.into(),
                };
                let conversation = ConversationId::new(appended.conversation);
                Change::History(Record::Appended(conversation, entry))
            }
            Self::State(advanced) => Change::History(Record::State(
                ConversationId::new(advanced.conversation),
                id(advanced.id),
                advanced.state.into(),
            )),
            Self::Dropped(conversation) => {
                Change::History(Record::Dropped(ConversationId::new(conversation)))
            }
        })
    }
}

impl<'a> From<&'a Change> for Op<'a> {
    fn from(change: &'a Change) -> Self {
        match change {
            Change::KeyLimit { version, limit } => Self::key_limit(*version, *limit),
            Change::AddressPut(address) => Self::address(address),
            Change::AddressRemove(id) => Self::AddressRemove(id.get()),
            Change::ContactPut(contact) => Self::contact(contact),
            Change::ContactRemove(id) => Self::ContactRemove(id.get()),
            Change::CutPut(mark) => Self::cut(*mark),
            Change::CutRemove(address, key) => Self::CutRemove(Uncut {
                address: address.get(),
                key: Key(*key),
            }),
            Change::RotationsExpected(expected) => Self::RotationsExpected(*expected),
            Change::RouterMapping(on) => Self::RouterMapping(*on),
            Change::RemovedKey(label) => Self::removed_key(label),
            Change::History(record) => match record {
                Record::Appended(conversation, entry) => Self::appended(*conversation, entry),
                Record::State(conversation, message, state) => Self::State(Advanced {
                    conversation: conversation.get(),
                    id: number(*message),
                    state: (*state).into(),
                }),
                Record::Dropped(conversation) => Self::Dropped(conversation.get()),
                Record::Model(_) | Record::Import(_) => {
                    unreachable!("a model is written as its difference")
                }
            },
        }
    }
}

/// A setting: anything but `true` reads as off, so a damaged value never refuses the store.
fn switch<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(serde_json::Value::deserialize(deserializer)?.as_bool() == Some(true))
}

fn number(id: MessageId) -> u128 {
    u128::from_be_bytes(*id.as_bytes())
}

fn id(number: u128) -> MessageId {
    MessageId::from_bytes(number.to_be_bytes())
}

fn name(text: &str) -> Result<DisplayName, CodecError> {
    DisplayName::new(text).map_err(|_| CodecError::Malformed)
}

fn key_label(text: &str) -> Result<KeyLabel, CodecError> {
    KeyLabel::new(text).map_err(|_| CodecError::Malformed)
}

/// What the parts of a snapshot must add up to.
#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Counts {
    pub(super) parts: usize,
    pub(super) model: bool,
    pub(super) addresses: usize,
    pub(super) contacts: usize,
    pub(super) cuts: usize,
    pub(super) rotations_expected: bool,
    pub(super) removed_keys: usize,
    pub(super) messages: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Part<'a> {
    /// Its number from zero.
    pub(super) n: usize,
    #[serde(borrow)]
    pub(super) ops: Seq<Op<'a>, MAX_FRAME_CHANGES>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Batched<'a> {
    #[serde(borrow)]
    pub(super) ops: Seq<Op<'a>, MAX_FRAME_CHANGES>,
}

/// One decoded plaintext.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Plain<'a> {
    Part(#[serde(borrow)] Part<'a>),
    End(Counts),
    Batch(#[serde(borrow)] Batched<'a>),
}

/// Reads one padded plaintext: the value, then fewer than [`PAD_BYTES`] spaces up to a
/// multiple of it, and nothing else.
pub(super) fn decode(plain: &[u8]) -> Result<Plain<'_>, CodecError> {
    if plain.len() > FRAME_BYTES {
        return Err(CodecError::TooLarge);
    }
    if !plain.len().is_multiple_of(PAD_BYTES) {
        return Err(CodecError::Malformed);
    }
    let end = plain
        .iter()
        .rposition(|&byte| byte != b' ')
        .map_or(0, |last| last + 1);
    let value = &plain[..end];
    // The value is one object, so anything else after it ends the parse with an error.
    if plain.len() - end >= PAD_BYTES || value.first() != Some(&b'{') || value.last() != Some(&b'}')
    {
        return Err(CodecError::Malformed);
    }
    let decoded: Plain<'_> = serde_json::from_slice(value).map_err(|_| CodecError::Malformed)?;
    if matches!(decoded, Plain::Part(_)) && plain.len() > PART_BYTES {
        return Err(CodecError::TooLarge);
    }
    Ok(decoded)
}

/// A plaintext being written: wiped when it is dropped, and no copy stays behind when it
/// grows.
#[derive(Default)]
pub(in crate::store) struct Wiped(Zeroizing<Vec<u8>>);

impl Wiped {
    pub(in crate::store) fn extend(&mut self, bytes: &[u8]) {
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let mut larger = Zeroizing::new(Vec::with_capacity(needed.next_power_of_two()));
            larger.extend_from_slice(&self.0);
            self.0 = larger;
        }
        self.0.extend_from_slice(bytes);
    }

    pub(in crate::store) fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Empties it for the next use; the room is wiped with the buffer.
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

impl io::Write for Wiped {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Appends the JSON of one change to `out`.
pub(super) fn encode(op: &Op<'_>, out: &mut Wiped) -> Result<(), CodecError> {
    serde_json::to_writer(out, op).map_err(|_| CodecError::Malformed)
}

/// The plaintext of an `end`.
pub(super) fn encode_end(counts: Counts) -> Result<Zeroizing<Vec<u8>>, CodecError> {
    let mut text = Wiped::default();
    text.extend(br#"{"end":"#);
    serde_json::to_writer(&mut text, &counts).map_err(|_| CodecError::Malformed)?;
    text.extend(b"}");
    Ok(pad(text))
}

fn pad(mut text: Wiped) -> Zeroizing<Vec<u8>> {
    let length = text.bytes().len();
    text.extend(&[b' '; PAD_BYTES][..length.next_multiple_of(PAD_BYTES) - length]);
    text.0
}

/// A `part` or a `batch` being filled with encoded changes.
pub(super) struct Block {
    text: Wiped,
    changes: usize,
    limit: usize,
}

impl Block {
    /// Bytes of a `batch` that are not its changes.
    pub(super) const BATCH_OVERHEAD: usize = BATCH_HEAD.len() + TAIL.len();

    pub(super) fn batch() -> Self {
        Self::new(BATCH_HEAD.as_bytes(), FRAME_BYTES)
    }

    pub(super) fn part(number: usize) -> Self {
        let head = format!(r#"{{"part":{{"n":{number},"ops":["#);
        Self::new(head.as_bytes(), PART_BYTES)
    }

    // Both limits are multiples of the padding, so padding never passes them.
    fn new(head: &[u8], limit: usize) -> Self {
        let mut text = Wiped::default();
        text.extend(head);
        Self {
            text,
            changes: 0,
            limit,
        }
    }

    /// Adds `count` changes joined by commas; `false`, adding nothing, when they do not fit.
    pub(super) fn push(&mut self, changes: &[u8], count: usize) -> bool {
        if count == 0 {
            return true;
        }
        let comma = usize::from(self.changes > 0);
        if self.changes + count > MAX_FRAME_CHANGES
            || self.text.bytes().len() + comma + changes.len() + TAIL.len() > self.limit
        {
            return false;
        }
        if comma > 0 {
            self.text.extend(b",");
        }
        self.text.extend(changes);
        self.changes += count;
        true
    }

    pub(super) fn is_empty(&self) -> bool {
        self.changes == 0
    }

    pub(super) fn finish(mut self) -> Zeroizing<Vec<u8>> {
        self.text.extend(TAIL);
        pad(self.text)
    }
}
