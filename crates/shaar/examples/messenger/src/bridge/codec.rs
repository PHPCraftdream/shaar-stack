//! Bounded JSON codec of the page bridge.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::bridge::ErrorCode;
use crate::bridge::commands::{Command, command_from_wire, validate_action};
use crate::bridge::events::{Event, EventBody, event_from_wire, validate_event};

/// Maximum encoded message size in both directions: 64 KiB. Only the contacts and
/// rotations snapshots have a bound of their own, [`MAX_CONTACTS_MESSAGE_BYTES`].
pub const MAX_MESSAGE_BYTES: usize = 65_536;
/// Maximum encoded size of the contacts snapshot: 384 KiB. All 256 contacts of an address
/// with the longest fields, every character escaped, take 339 384 bytes.
pub const MAX_CONTACTS_MESSAGE_BYTES: usize = 393_216;
/// Maximum JSON container nesting: eight levels, the root object included.
pub const MAX_DEPTH: usize = 8;

const DUPLICATE_MARKER: &str = "bridge-duplicate-key";
const DEPTH_MARKER: &str = "bridge-nesting-too-deep";

/// Decode one command text. The text is untrusted.
pub fn decode_command(text: &str) -> Result<Command, ErrorCode> {
    let value = parse_message(text, MAX_MESSAGE_BYTES)?;
    command_from_wire(value)
}

/// Encode one command text.
pub fn encode_command(command: &Command) -> Result<String, ErrorCode> {
    validate_action(&command.action)?;
    encode_value(command, MAX_MESSAGE_BYTES)
}

/// Decode one event text.
pub fn decode_event(text: &str) -> Result<Event, ErrorCode> {
    let value = parse_message(text, MAX_CONTACTS_MESSAGE_BYTES)?;
    if text.len() > MAX_MESSAGE_BYTES && !is_snapshot(&value) {
        return Err(ErrorCode::MessageTooLarge);
    }
    event_from_wire(value)
}

/// Encode one event text, escaped for a script context.
pub fn encode_event(event: &Event) -> Result<String, ErrorCode> {
    validate_event(event)?;
    let limit = match event.body {
        EventBody::Contacts(_) | EventBody::Rotations(_) => MAX_CONTACTS_MESSAGE_BYTES,
        _ => MAX_MESSAGE_BYTES,
    };
    encode_value(event, limit)
}

/// Whether a message claims to be a kind with the larger bound.
fn is_snapshot(value: &WireValue) -> bool {
    let WireValue::Object(entries) = value else {
        return false;
    };
    matches!(
        entries.get("type"),
        Some(WireValue::String(kind)) if kind == "contacts" || kind == "rotations"
    )
}

/// Escape JSON text for embedding in a script context.
///
/// Replaces `<`, `>`, `&`, U+2028 and U+2029, which can occur only inside JSON
/// strings, with their `\uXXXX` escapes.
pub fn escape_for_script(json: &str) -> String {
    let mut escaped = String::with_capacity(json.len());
    for character in json.chars() {
        match character {
            '<' => escaped.push_str("\\u003c"),
            '>' => escaped.push_str("\\u003e"),
            '&' => escaped.push_str("\\u0026"),
            '\u{2028}' => escaped.push_str("\\u2028"),
            '\u{2029}' => escaped.push_str("\\u2029"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// The size of a value in its escaped form, for a collection that is filled by bytes.
pub(crate) fn encoded_len<T: Serialize>(value: &T) -> Result<usize, ErrorCode> {
    let json = serde_json::to_string(value).map_err(|_| ErrorCode::Internal)?;
    Ok(escape_for_script(&json).len())
}

fn encode_value<T: Serialize>(value: &T, limit: usize) -> Result<String, ErrorCode> {
    let json = serde_json::to_string(value).map_err(|_| ErrorCode::Internal)?;
    let escaped = escape_for_script(&json);
    if escaped.len() > limit {
        return Err(ErrorCode::MessageTooLarge);
    }
    Ok(escaped)
}

fn parse_message(text: &str, limit: usize) -> Result<WireValue, ErrorCode> {
    if text.len() > limit {
        return Err(ErrorCode::MessageTooLarge);
    }
    if exceeds_depth(text) {
        return Err(ErrorCode::NestingTooDeep);
    }
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let seed = ValueSeed { depth: 1 };
    let value = seed
        .deserialize(&mut deserializer)
        .map_err(map_parse_error)?;
    deserializer.end().map_err(|_| ErrorCode::MalformedJson)?;
    Ok(value)
}

fn map_parse_error(error: serde_json::Error) -> ErrorCode {
    let message = error.to_string();
    if message.starts_with(DUPLICATE_MARKER) {
        ErrorCode::DuplicateKey
    } else if message.starts_with(DEPTH_MARKER) {
        ErrorCode::NestingTooDeep
    } else {
        ErrorCode::MalformedJson
    }
}

fn exceeds_depth(text: &str) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in text.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

pub(crate) enum WireValue {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<WireValue>),
    Object(BTreeMap<String, WireValue>),
}

struct ValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for ValueSeed {
    type Value = WireValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(ValueVisitor { depth: self.depth })
    }
}

struct ValueVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for ValueVisitor {
    type Value = WireValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<WireValue, E>
    where
        E: de::Error,
    {
        Ok(WireValue::Bool(value))
    }

    fn visit_i64<E>(self, _value: i64) -> Result<WireValue, E>
    where
        E: de::Error,
    {
        Ok(WireValue::Number)
    }

    fn visit_u64<E>(self, _value: u64) -> Result<WireValue, E>
    where
        E: de::Error,
    {
        Ok(WireValue::Number)
    }

    fn visit_f64<E>(self, _value: f64) -> Result<WireValue, E>
    where
        E: de::Error,
    {
        Ok(WireValue::Number)
    }

    fn visit_str<E>(self, value: &str) -> Result<WireValue, E>
    where
        E: de::Error,
    {
        Ok(WireValue::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<WireValue, E>
    where
        E: de::Error,
    {
        Ok(WireValue::String(value))
    }

    fn visit_unit<E>(self) -> Result<WireValue, E>
    where
        E: de::Error,
    {
        Ok(WireValue::Null)
    }

    fn visit_none<E>(self) -> Result<WireValue, E>
    where
        E: de::Error,
    {
        Ok(WireValue::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<WireValue, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth > MAX_DEPTH {
            return Err(de::Error::custom(DEPTH_MARKER));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(ValueSeed {
            depth: self.depth + 1,
        })? {
            items.push(item);
        }
        Ok(WireValue::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<WireValue, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth > MAX_DEPTH {
            return Err(de::Error::custom(DEPTH_MARKER));
        }
        let mut entries = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                return Err(de::Error::custom(DUPLICATE_MARKER));
            }
            let value = map.next_value_seed(ValueSeed {
                depth: self.depth + 1,
            })?;
            entries.insert(key, value);
        }
        Ok(WireValue::Object(entries))
    }
}

pub(crate) struct Fields {
    entries: BTreeMap<String, WireValue>,
}

impl Fields {
    pub(crate) fn new(value: WireValue) -> Result<Self, ErrorCode> {
        match value {
            WireValue::Object(entries) => Ok(Self { entries }),
            _ => Err(ErrorCode::WrongType),
        }
    }

    pub(crate) fn take(&mut self, key: &str) -> Option<WireValue> {
        self.entries.remove(key)
    }

    pub(crate) fn deny_unknown(&self, allowed: &[&str]) -> Result<(), ErrorCode> {
        if self
            .entries
            .keys()
            .any(|name| !allowed.contains(&name.as_str()))
        {
            return Err(ErrorCode::UnknownField);
        }
        Ok(())
    }

    pub(crate) fn take_string(&mut self, key: &str) -> Result<String, ErrorCode> {
        match self.take(key).ok_or(ErrorCode::MissingField)? {
            WireValue::String(text) => Ok(text),
            _ => Err(ErrorCode::WrongType),
        }
    }

    pub(crate) fn take_bool(&mut self, key: &str) -> Result<bool, ErrorCode> {
        match self.take(key).ok_or(ErrorCode::MissingField)? {
            WireValue::Bool(value) => Ok(value),
            _ => Err(ErrorCode::WrongType),
        }
    }

    pub(crate) fn take_array(&mut self, key: &str) -> Result<Vec<WireValue>, ErrorCode> {
        match self.take(key).ok_or(ErrorCode::MissingField)? {
            WireValue::Array(items) => Ok(items),
            _ => Err(ErrorCode::WrongType),
        }
    }

    pub(crate) fn take_object(&mut self, key: &str) -> Result<Self, ErrorCode> {
        match self.take(key).ok_or(ErrorCode::MissingField)? {
            WireValue::Object(entries) => Ok(Self { entries }),
            _ => Err(ErrorCode::WrongType),
        }
    }
}

pub(crate) fn string_item(value: WireValue) -> Result<String, ErrorCode> {
    match value {
        WireValue::String(text) => Ok(text),
        _ => Err(ErrorCode::WrongType),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_the_script_context_characters() {
        assert_eq!(
            escape_for_script("<>&\u{2028}\u{2029}"),
            "\\u003c\\u003e\\u0026\\u2028\\u2029"
        );
        assert_eq!(escape_for_script("plain"), "plain");
    }

    #[test]
    fn depth_scan_counts_containers_outside_strings_only() {
        let at_limit = format!(
            "{{\"a\":{}{}}}",
            "[".repeat(MAX_DEPTH - 1),
            "]".repeat(MAX_DEPTH - 1)
        );
        assert!(!exceeds_depth(&at_limit));
        let too_deep = format!(
            "{{\"a\":{}{}}}",
            "[".repeat(MAX_DEPTH),
            "]".repeat(MAX_DEPTH)
        );
        assert!(exceeds_depth(&too_deep));
        let in_string = format!("\"{}\"", "[".repeat(MAX_DEPTH + 4));
        assert!(!exceeds_depth(&in_string));
    }
}
