//! Operator lines for the keyed-tag overlap diagnostic of the patched DHT library. An event
//! becomes a line only when its target, label, field set, field types and token values all match
//! the closed schema; anything else prints nothing, so a partial or plausible line never appears.

use std::fmt::{self, Write as _};

use tracing::Event;
use tracing::field::{Field, Visit};

pub(super) const TARGET: &str = "n0_mainline::resource::overlap";

const OUTCOMES: &[&str] = &["answered", "expired", "dropped", "open"];
const CLASSES: &[&str] = &[
    "no-value",
    "sequence-only",
    "read-only",
    "protocol-error",
    "mutable-accepted",
    "mutable-rejected",
    "other",
    "none",
];
const STATUSES: &[&str] = &["done", "failed", "cancelled"];
const REASONS: &[&str] = &["invalid-key"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Number,
    Tag,
    Flag,
    Token(&'static [&'static str]),
}

/// Every field the schema knows; the discriminant indexes the visitor's value table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Name {
    AtMs,
    Op,
    Publication,
    TargetTag,
    PeerTag,
    Walk,
    Round,
    Sent,
    Outcome,
    Class,
    BeginMs,
    Status,
    Items,
    Completed,
    Sends,
    Replies,
    Suppressed,
    Acks,
    Walks,
    Pubs,
    Reason,
}

const NAME_COUNT: usize = 21;

impl Name {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "at_ms" => Self::AtMs,
            "op" => Self::Op,
            "publication" => Self::Publication,
            "target_tag" => Self::TargetTag,
            "peer_tag" => Self::PeerTag,
            "walk" => Self::Walk,
            "round" => Self::Round,
            "sent" => Self::Sent,
            "outcome" => Self::Outcome,
            "class" => Self::Class,
            "begin_ms" => Self::BeginMs,
            "status" => Self::Status,
            "items" => Self::Items,
            "completed" => Self::Completed,
            "sends" => Self::Sends,
            "replies" => Self::Replies,
            "suppressed" => Self::Suppressed,
            "acks" => Self::Acks,
            "walks" => Self::Walks,
            "pubs" => Self::Pubs,
            "reason" => Self::Reason,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::AtMs => "at_ms",
            Self::Op => "op",
            Self::Publication => "publication",
            Self::TargetTag => "target_tag",
            Self::PeerTag => "peer_tag",
            Self::Walk => "walk",
            Self::Round => "round",
            Self::Sent => "sent",
            Self::Outcome => "outcome",
            Self::Class => "class",
            Self::BeginMs => "begin_ms",
            Self::Status => "status",
            Self::Items => "items",
            Self::Completed => "completed",
            Self::Sends => "sends",
            Self::Replies => "replies",
            Self::Suppressed => "suppressed",
            Self::Acks => "acks",
            Self::Walks => "walks",
            Self::Pubs => "pubs",
            Self::Reason => "reason",
        }
    }

    fn kind(self) -> Kind {
        match self {
            Self::TargetTag | Self::PeerTag => Kind::Tag,
            Self::Completed => Kind::Flag,
            Self::Outcome => Kind::Token(OUTCOMES),
            Self::Class => Kind::Token(CLASSES),
            Self::Status => Kind::Token(STATUSES),
            Self::Reason => Kind::Token(REASONS),
            _ => Kind::Number,
        }
    }

    fn bit(self) -> u32 {
        1 << (self as u32)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label {
    PutAck,
    GetSent,
    GetReply,
    WalkEnd,
    PubEnd,
    End,
    Disabled,
}

impl Label {
    fn parse(message: &str) -> Option<Self> {
        Some(match message {
            "Overlap put-ack" => Self::PutAck,
            "Overlap get-sent" => Self::GetSent,
            "Overlap get-reply" => Self::GetReply,
            "Overlap walk-end" => Self::WalkEnd,
            "Overlap pub-end" => Self::PubEnd,
            "Overlap end" => Self::End,
            "Overlap disabled" => Self::Disabled,
            _ => return None,
        })
    }

    fn slug(self) -> &'static str {
        match self {
            Self::PutAck => "put-ack",
            Self::GetSent => "get-sent",
            Self::GetReply => "get-reply",
            Self::WalkEnd => "walk-end",
            Self::PubEnd => "pub-end",
            Self::End => "end",
            Self::Disabled => "disabled",
        }
    }

    /// The required fields, in the order the operator line prints them.
    fn fields(self) -> &'static [Name] {
        use Name as N;

        match self {
            Self::PutAck => &[N::AtMs, N::Op, N::Publication, N::TargetTag, N::PeerTag],
            Self::GetSent => &[
                N::AtMs,
                N::Op,
                N::Walk,
                N::Round,
                N::Sent,
                N::TargetTag,
                N::PeerTag,
            ],
            Self::GetReply => &[
                N::AtMs,
                N::Op,
                N::Walk,
                N::Sent,
                N::TargetTag,
                N::PeerTag,
                N::Outcome,
                N::Class,
            ],
            Self::WalkEnd => &[
                N::AtMs,
                N::BeginMs,
                N::Op,
                N::Walk,
                N::TargetTag,
                N::Status,
                N::Items,
                N::Completed,
                N::Sends,
                N::Replies,
                N::Suppressed,
            ],
            Self::PubEnd => &[
                N::AtMs,
                N::Op,
                N::Publication,
                N::TargetTag,
                N::Status,
                N::Acks,
                N::Suppressed,
            ],
            Self::End => &[N::Walks, N::Pubs, N::Suppressed],
            Self::Disabled => &[N::Reason],
        }
    }
}

#[derive(Clone, Copy)]
enum Value {
    Number(u64),
    Flag(bool),
    Token(&'static str),
    Wrong,
}

/// The event message, which must arrive as exactly one callback and fit the fixed buffer.
#[derive(Default)]
struct Message {
    buf: [u8; 32],
    len: usize,
    calls: u8,
    overflow: bool,
}

impl fmt::Write for Message {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len + text.len();
        match self.buf.get_mut(self.len..end) {
            Some(room) => {
                room.copy_from_slice(text.as_bytes());
                self.len = end;
            }
            None => self.overflow = true,
        }
        Ok(())
    }
}

impl Message {
    fn push(&mut self, value: &dyn fmt::Debug) {
        self.calls = self.calls.saturating_add(1);
        let _ = write!(self, "{value:?}");
    }

    fn text(&self) -> Option<&str> {
        if self.calls != 1 || self.overflow {
            return None;
        }
        std::str::from_utf8(self.buf.get(..self.len)?).ok()
    }
}

#[derive(Default)]
struct Visitor {
    message: Message,
    values: [Option<Value>; NAME_COUNT],
    seen: u32,
    duplicated: u32,
}

impl Visitor {
    fn put(&mut self, name: Name, value: Value) {
        if self.seen & name.bit() != 0 {
            self.duplicated |= name.bit();
        }
        self.seen |= name.bit();
        if let Some(slot) = self.values.get_mut(name as usize) {
            *slot = Some(value);
        }
    }

    /// The recorded value of a field that arrived exactly once.
    fn once(&self, name: Name) -> Option<Value> {
        if self.duplicated & name.bit() != 0 {
            return None;
        }
        self.values.get(name as usize).copied().flatten()
    }
}

impl Visit for Visitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message.push(value);
        } else if let Some(name) = Name::parse(field.name()) {
            self.put(name, Value::Wrong);
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if let Some(name) = Name::parse(field.name()) {
            self.put(name, Value::Number(value));
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if let Some(name) = Name::parse(field.name()) {
            self.put(name, Value::Flag(value));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.overflow = true;
        } else if let Some(name) = Name::parse(field.name()) {
            let value = match name.kind() {
                Kind::Token(set) => set
                    .iter()
                    .copied()
                    .find(|token| *token == value)
                    .map_or(Value::Wrong, Value::Token),
                _ => Value::Wrong,
            };
            self.put(name, value);
        }
    }
}

/// The operator line of one overlap event, or `None` when the event is not an exact match.
pub(super) fn line_of_event(event: &Event<'_>, since_ms: u64) -> Option<String> {
    if event.metadata().target() != TARGET {
        return None;
    }

    let mut visitor = Visitor::default();
    event.record(&mut visitor);
    let label = Label::parse(visitor.message.text()?)?;
    let mut line = String::with_capacity(320);
    write!(line, "shaar: dht overlap-{} t={since_ms}", label.slug()).ok()?;
    for name in label.fields() {
        // `round` is new: a legacy `get-sent` event without it still prints, minus the field.
        if *name == Name::Round && visitor.seen & name.bit() == 0 {
            continue;
        }
        write!(line, " {}=", name.as_str()).ok()?;
        let written = match (name.kind(), visitor.once(*name)?) {
            (Kind::Number, Value::Number(number)) => write!(line, "{number}"),
            (Kind::Tag, Value::Number(tag)) => write!(line, "{tag:016x}"),
            (Kind::Flag, Value::Flag(flag)) => write!(line, "{flag}"),
            (Kind::Token(_), Value::Token(token)) => write!(line, "{token}"),
            _ => return None,
        };
        written.ok()?;
    }
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_message_callback_gives_text() {
        let mut message = Message::default();
        message.push(&format_args!("Overlap end"));
        assert_eq!(message.text(), Some("Overlap end"));
    }

    #[test]
    fn two_message_callbacks_never_join_into_a_label() {
        let mut message = Message::default();
        message.push(&format_args!("Overlap "));
        message.push(&format_args!("disabled"));
        assert_eq!(message.text(), None);
    }

    #[test]
    fn a_message_longer_than_the_buffer_gives_no_text() {
        let mut message = Message::default();
        message.push(&format_args!("{}", "x".repeat(33)));
        assert_eq!(message.text(), None);
    }

    #[test]
    fn every_field_name_round_trips() {
        let all = [
            Name::AtMs,
            Name::Op,
            Name::Publication,
            Name::TargetTag,
            Name::PeerTag,
            Name::Walk,
            Name::Round,
            Name::Sent,
            Name::Outcome,
            Name::Class,
            Name::BeginMs,
            Name::Status,
            Name::Items,
            Name::Completed,
            Name::Sends,
            Name::Replies,
            Name::Suppressed,
            Name::Acks,
            Name::Walks,
            Name::Pubs,
            Name::Reason,
        ];
        assert_eq!(all.len(), NAME_COUNT);
        for (index, name) in all.iter().enumerate() {
            assert_eq!(*name as usize, index);
            assert!(Name::parse(name.as_str()) == Some(*name));
        }
    }
}
