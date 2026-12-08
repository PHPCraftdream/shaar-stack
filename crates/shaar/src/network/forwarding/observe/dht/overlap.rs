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
const RESEED_REASONS: &[&str] = &[
    "none",
    "table-ready",
    "other-work-drained",
    "cutoff",
    "put-join",
    "ineligible-at-creation",
    "no-matched-response",
    "protocol-error",
    "stored-item",
    "round-cap",
    "deadline",
    "cancellation",
    "already-used",
    "no-new-address",
    "no-surviving-candidate",
];
const RESEED_DECISIONS: &[&str] = &["parked", "released", "offered", "deferred", "scheduled"];
/// Every `reason` token of either label; the label picks its own closed subset.
const REASON_TOKENS: &[&str] = &[
    "invalid-key",
    "none",
    "table-ready",
    "other-work-drained",
    "cutoff",
    "put-join",
    "ineligible-at-creation",
    "no-matched-response",
    "protocol-error",
    "stored-item",
    "round-cap",
    "deadline",
    "cancellation",
    "already-used",
    "no-new-address",
    "no-surviving-candidate",
];
const RESEED_SKIP_REASONS: &[&str] = &[
    "ineligible-at-creation",
    "no-matched-response",
    "protocol-error",
    "stored-item",
    "round-cap",
    "deadline",
    "cancellation",
    "already-used",
    "no-new-address",
    "no-surviving-candidate",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Number,
    Tag,
    Flag,
    Decision,
    Reason,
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
    Decision,
    InitialShortlist,
    TableSize,
}

const NAME_COUNT: usize = 24;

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
            "decision" => Self::Decision,
            "initial_shortlist" => Self::InitialShortlist,
            "table_size" => Self::TableSize,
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
            Self::Decision => "decision",
            Self::InitialShortlist => "initial_shortlist",
            Self::TableSize => "table_size",
        }
    }

    fn kind(self) -> Kind {
        match self {
            Self::TargetTag | Self::PeerTag => Kind::Tag,
            Self::Completed => Kind::Flag,
            Self::Outcome => Kind::Token(OUTCOMES),
            Self::Class => Kind::Token(CLASSES),
            Self::Status => Kind::Token(STATUSES),
            Self::Reason => Kind::Reason,
            Self::Decision => Kind::Decision,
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
    Reseed,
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
            "Overlap reseed" => Self::Reseed,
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
            Self::Reseed => "reseed",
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
            Self::Reseed => &[
                N::AtMs,
                N::Op,
                N::Walk,
                N::Round,
                N::TargetTag,
                N::InitialShortlist,
                N::TableSize,
                N::Decision,
                N::Reason,
            ],
        }
    }
}

#[derive(Clone, Copy)]
enum Value {
    Number(u64),
    Flag(bool),
    Token(&'static str),
    /// A `skipped:<reason>` decision: the closed reason is stored for the line.
    Skipped(&'static str),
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
    decision: Message,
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
        } else if field.name() == "decision" {
            // The emitter renders the decision with its `Display`, so the one callback
            // arrives here as text and is validated like any other closed token.
            self.decision.push(value);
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
        } else if field.name() == "decision" {
            self.decision.overflow = true;
        } else if let Some(name) = Name::parse(field.name()) {
            let value = match name.kind() {
                Kind::Token(set) => set
                    .iter()
                    .copied()
                    .find(|token| *token == value)
                    .map_or(Value::Wrong, Value::Token),
                Kind::Reason => REASON_TOKENS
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

/// The closed decision token of the re-seed label, including its `skipped:<reason>` form.
fn decision_value(text: &str) -> Option<Value> {
    if let Some(reason) = text.strip_prefix("skipped:") {
        return RESEED_SKIP_REASONS
            .iter()
            .copied()
            .find(|token| *token == reason)
            .map(Value::Skipped);
    }
    RESEED_DECISIONS
        .iter()
        .copied()
        .find(|token| *token == text)
        .map(Value::Token)
}

/// The operator line of one overlap event, or `None` when the event is not an exact match.
pub(super) fn line_of_event(event: &Event<'_>, since_ms: u64) -> Option<String> {
    if event.metadata().target() != TARGET {
        return None;
    }

    let mut visitor = Visitor::default();
    event.record(&mut visitor);
    let label = Label::parse(visitor.message.text()?)?;
    if label.fields().contains(&Name::Decision) {
        let text = visitor.decision.text()?;
        match decision_value(text) {
            Some(value) => visitor.put(Name::Decision, value),
            None => return None,
        }
    }
    // The `reason` field is shared by two labels; each accepts only its own subset.
    if label.fields().contains(&Name::Reason) {
        let allowed: &[&str] = match label {
            Label::Reseed => RESEED_REASONS,
            _ => REASONS,
        };
        match visitor.once(Name::Reason) {
            Some(Value::Token(token)) if allowed.contains(&token) => {}
            _ => return None,
        }
    }
    // The re-seed decision and reason must combine: parked/offered/deferred/scheduled
    // carry reason=none, released one of the four release reasons, and a
    // skipped:<x> decision the exact skip reason x.
    if label == Label::Reseed {
        let combined = match (visitor.once(Name::Decision), visitor.once(Name::Reason)) {
            (Some(Value::Token(decision)), Some(Value::Token(reason))) => match decision {
                "parked" | "offered" | "deferred" | "scheduled" => reason == "none",
                "released" => ["table-ready", "other-work-drained", "cutoff", "put-join"]
                    .contains(&reason),
                _ => false,
            },
            (Some(Value::Skipped(skip)), Some(Value::Token(reason))) => skip == reason,
            _ => false,
        };
        if !combined {
            return None;
        }
    }
    let mut line = String::with_capacity(320);
    write!(line, "shaar: dht overlap-{} t={since_ms}", label.slug()).ok()?;
    for name in label.fields() {
        // `round` is new: a legacy `get-sent` event without it still prints, minus the field.
        // The re-seed label keeps `round` strictly required.
        if *name == Name::Round
            && *label == Label::GetSent
            && visitor.seen & name.bit() == 0
        {
            continue;
        }
        write!(line, " {}=", name.as_str()).ok()?;
        let written = match (name.kind(), visitor.once(*name)?) {
            (Kind::Number, Value::Number(number)) => write!(line, "{number}"),
            (Kind::Tag, Value::Number(tag)) => write!(line, "{tag:016x}"),
            (Kind::Flag, Value::Flag(flag)) => write!(line, "{flag}"),
            (Kind::Token(_), Value::Token(token)) => write!(line, "{token}"),
            (Kind::Reason, Value::Token(token)) => write!(line, "{token}"),
            (Kind::Decision, Value::Token(token)) => write!(line, "{token}"),
            (Kind::Decision, Value::Skipped(reason)) => write!(line, "skipped:{reason}"),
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
            Name::Decision,
            Name::InitialShortlist,
            Name::TableSize,
        ];
        assert_eq!(all.len(), NAME_COUNT);
        for (index, name) in all.iter().enumerate() {
            assert_eq!(*name as usize, index);
            assert!(Name::parse(name.as_str()) == Some(*name));
        }
    }
}
