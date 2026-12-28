//! Internal raw schemas and shared validation helpers.
//!
//! The raw shapes deserialize leniently (all fields `Option`), then
//! explicit merge-and-validate constructors produce the public,
//! validated config types. Raw shapes are crate-private, so raw
//! deserialization alone cannot yield a public config value.
//!
//! Raw fields are optional strings, not an untyped document AST. Syntax,
//! field types, and unknown fields must pass deserialization before merging.
//! Semantic string validation follows the CLI override, so `fallback: bogus`
//! can be repaired by a typed override through [`parse_fallback`].

use std::fmt;
use std::num::NonZeroU32;

use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::error::{ConfigError, ValidationKind};

pub(crate) mod address_scope;
pub(crate) mod connection;

/// Fallback transport selection.
///
/// Meaning of the two modes:
/// - [`Fallback::Signal`] selects alternative-path *negotiation only*:
///   it arranges a signaling path but never carries application data.
/// - [`Fallback::Standby`] (the default) permits the Yggdrasil
///   DATA-path fallback when the direct transport is unavailable.
///
/// libp2p is never an application-data fallback under either mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Fallback {
    /// Alternative-path negotiation only; carries no application data.
    Signal,
    /// Permits the Yggdrasil DATA fallback when direct is unavailable.
    #[default]
    Standby,
}

/// Whether the Server publishes its NAT-observed public address in the DHT record, and how.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PublishAddress {
    /// Private-address-only records, byte-identical to a build without the setting.
    #[default]
    Off,
    /// One extra record entry: the DHT-voted public IP with the local QUIC port — replaced
    /// by the granted external port of a live router mapping of the Server itself when
    /// that port differs.
    /// The vote is untrusted and the address is readable by anyone who looks up the key.
    Plain,
    /// The whole address list (the snapshot and the voted public address) is sealed under a key
    /// the Client must hold (`address_key_file`); the record carries no plain address.
    Encrypted,
}

/// Validate the `publish_address` file value (absent means `off`).
pub(crate) fn parse_publish_address(raw: Option<&str>) -> Result<PublishAddress, ConfigError> {
    match raw {
        None | Some("off") => Ok(PublishAddress::Off),
        Some("plain") => Ok(PublishAddress::Plain),
        Some("encrypted") => Ok(PublishAddress::Encrypted),
        Some(_) => Err(ConfigError::validation(
            "publish_address",
            ValidationKind::InvalidEnum,
        )),
    }
}

/// Validate and convert a fallback selection after merging.
///
/// `raw` is the unvalidated file value (if present), `over` the typed
/// CLI override (if present). The typed override wins outright; only
/// a file value actually chosen for use is validated here, so an
/// invalid file value is repairable by a valid override. An invalid
/// chosen value yields `ConfigError::Validation { field: "fallback",
/// kind: InvalidEnum }`.
pub(crate) fn parse_fallback(
    raw: Option<&str>,
    over: Option<Fallback>,
) -> Result<Fallback, ConfigError> {
    match over {
        Some(f) => Ok(f),
        None => match raw {
            None => Ok(Fallback::default()),
            Some("signal") => Ok(Fallback::Signal),
            Some("standby") => Ok(Fallback::Standby),
            Some(_) => Err(ConfigError::validation(
                "fallback",
                ValidationKind::InvalidEnum,
            )),
        },
    }
}

/// Parse a socket address string for the given schema field.
pub(crate) fn parse_socket_addr(
    field: &'static str,
    value: &str,
) -> Result<std::net::SocketAddr, ConfigError> {
    value
        .parse()
        .map_err(|_| ConfigError::validation(field, ValidationKind::InvalidAddress))
}

/// Require that the address is loopback for the given schema field.
pub(crate) fn require_loopback(
    field: &'static str,
    addr: std::net::SocketAddr,
) -> Result<(), ConfigError> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(ConfigError::validation(field, ValidationKind::NotLoopback))
    }
}

/// Require that a numeric destination is usable by the SDK dial boundary.
pub(crate) fn require_dial_destination(
    field: &'static str,
    addr: std::net::SocketAddr,
) -> Result<(), ConfigError> {
    if address_scope::is_dialable(addr) {
        Ok(())
    } else {
        Err(ConfigError::validation(
            field,
            ValidationKind::InvalidAddress,
        ))
    }
}

/// Reject empty path values after merging (a present-but-empty path is
/// semantically invalid, not a missing field).
pub(crate) fn require_nonempty_path(
    field: &'static str,
    path: &std::path::Path,
) -> Result<(), ConfigError> {
    if path.as_os_str().is_empty() {
        Err(ConfigError::validation(field, ValidationKind::EmptyPath))
    } else {
        Ok(())
    }
}

/// Merge an explicitly supplied override over the file value.
pub(crate) fn merge<T: Clone>(file: Option<T>, over: Option<T>) -> Option<T> {
    over.or(file)
}

// ---------------------------------------------------------------------------
// Classified raw integer scalars
// ---------------------------------------------------------------------------

/// A raw scalar reduced to a classification without retaining the input.
///
/// Integer configuration fields (`program_streams`, `program_threads`,
/// `weight`) are deserialized into one of four outcomes and never keep
/// the original text: absent (the field was not present), a valid nonzero
/// integer in `1..=u32::MAX`, a marker for anything that is not an
/// integer scalar (wrong shape, boolean, or nonnumeric text), or a
/// marker for an integer outside the permitted positive range (zero,
/// negative, or above `u32::MAX`). The pinned ktav routes typed integer
/// visitors only for values within `i64`; larger unquoted integer tokens
/// are conservatively a wrong shape by deserialization alone and are
/// re-classified from the `ktav::thin` event pre-scan instead, which
/// distinguishes integer tokens from quoted strings at any magnitude
/// (see `server.rs`). Compound values (arrays, maps) are
/// consumed element by element during deserialization and their
/// contents are dropped, so rejected input can never surface through
/// `Display`, `Debug`, or error messages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum RawInteger {
    /// The field was not present in the document.
    #[default]
    Missing,
    /// A recognized integer in `1..=u32::MAX`.
    Valid(u32),
    /// Present but not an integer scalar (wrong shape, boolean, null,
    /// quoted text, or in-range numeric text); no input text is retained.
    InvalidInteger,
    /// A typed integer outside `1..=u32::MAX` (zero, negative, or above
    /// the range), or numeric text whose magnitude provably escapes the
    /// positive `u32` range (negative or above `u32::MAX`). Typed
    /// visitors, unquoted integer tokens, and numeric string text from
    /// the `ktav::thin` pre-scan can all reach this classification.
    OutOfRange,
}

/// Classify an unquoted integer token's canonical base-10 decimal text
/// against the positive `u32` range. Zero, negative, and magnitudes
/// that overflow `u128` are out of range; more than 39 digits cannot
/// fit any bounded integer and are out of range without parsing; no
/// input text is retained.
pub(crate) fn classify_integer_text(text: &str) -> RawInteger {
    // Canonical ktav integer tokens carry no sign; any leading negative
    // sign is out of range by definition and must never be stripped and
    // reinterpreted as a magnitude.
    if text.starts_with('-') {
        return RawInteger::OutOfRange;
    }
    let digits = text;
    if digits.len() > 39 {
        return RawInteger::OutOfRange;
    }
    let magnitude = match digits.parse::<u128>() {
        Ok(m) => m,
        // Canonical decimal text cannot fail except on overflow.
        Err(_) => return RawInteger::OutOfRange,
    };
    if magnitude == 0 {
        RawInteger::OutOfRange
    } else if magnitude <= u128::from(u32::MAX) {
        RawInteger::Valid(magnitude as u32)
    } else {
        RawInteger::OutOfRange
    }
}

/// Classify a string value's text for the top-level integer fields.
///
/// `ktav::thin`'s text-only `ParseEvent::Str` cannot distinguish a
/// quoted or `::`-forced string from a bare decimal token beyond
/// `i64`, so exact shape reporting is unavailable; this heuristic is
/// the accepted policy. ASCII decimal digits with at most one leading
/// `-` are treated as numeric: any negative value or a magnitude above
/// `u32::MAX` is out of range, while in-range numeric text stays a
/// wrong shape (`InvalidInteger`). Anything else is not numeric text
/// and is `InvalidInteger`. Leading zeros are normalized without
/// allocation before the bound check: a magnitude above `u32::MAX`
/// after normalization is out of range without parsing, while a long
/// all-zero or in-range leading-zero string stays a wrong shape; no
/// input text is retained.
pub(crate) fn classify_integer_string(text: &str) -> RawInteger {
    let digits = match text.strip_prefix('-') {
        Some(rest) => {
            // A negative value can never be a valid magnitude.
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return RawInteger::InvalidInteger;
            }
            return RawInteger::OutOfRange;
        }
        None => text,
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return RawInteger::InvalidInteger;
    }
    // Normalize leading zeros without allocating: "00000000000" must not
    // escape the ten-digit check by length. All zeros are the in-range zero
    // magnitude, and every in-range numeric string stays a wrong shape.
    let digits = digits.trim_start_matches('0');
    // Above `u32::MAX` (any more than ten digits, or ten digits beyond
    // the bound) cannot be valid; shorter in-range numeric text stays a
    // wrong shape because the string spelling is not an integer scalar.
    if digits.len() > 10 || (digits.len() == 10 && digits > "4294967295") {
        RawInteger::OutOfRange
    } else {
        RawInteger::InvalidInteger
    }
}

/// Classify an exact integer value against the positive `u32` range.
fn classify_integer(value: i128) -> RawInteger {
    if value > 0 && value <= i128::from(u32::MAX) {
        RawInteger::Valid(value as u32)
    } else {
        RawInteger::OutOfRange
    }
}

impl<'de> Deserialize<'de> for RawInteger {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RawIntegerVisitor;

        impl<'de> Visitor<'de> for RawIntegerVisitor {
            type Value = RawInteger;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a positive integer")
            }

            fn visit_str<E>(self, _text: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                // Deserialization alone conservatively rejects every
                // string as a wrong shape: `visit_str` cannot tell a
                // quoted value from an integer token beyond the typed
                // visitors, so no text is parsed here. The public config path
                // re-classifies unquoted integer tokens via the
                // `ktav::thin` pre-scan before `parse_count`.
                Ok(RawInteger::InvalidInteger)
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(classify_integer(i128::from(value)))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                // `u64` fits `i128` exactly, so one classifier suffices.
                Ok(classify_integer(i128::from(value)))
            }

            fn visit_i128<E>(self, value: i128) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(classify_integer(value))
            }

            fn visit_u128<E>(self, value: u128) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value <= i128::from(u32::MAX) as u128 {
                    Ok(classify_integer(value as i128))
                } else {
                    Ok(RawInteger::OutOfRange)
                }
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                // A float is a wrong scalar type even when it happens to
                // be integral; only integer scalar input is allowed.
                Ok(RawInteger::InvalidInteger)
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawInteger::InvalidInteger)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawInteger::InvalidInteger)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                // Consume every element without retaining or formatting it.
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawInteger::InvalidInteger)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                // Consume every entry without retaining or formatting it.
                while map.next_key::<IgnoredAny>()?.is_some() {
                    map.next_value::<IgnoredAny>()?;
                }
                Ok(RawInteger::InvalidInteger)
            }
        }

        deserializer.deserialize_any(RawIntegerVisitor)
    }
}

/// A raw boolean scalar with a distinct missing state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum RawBoolean {
    #[default]
    Missing,
    Valid(bool),
    InvalidBoolean,
}

impl<'de> Deserialize<'de> for RawBoolean {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RawBooleanVisitor;

        impl<'de> Visitor<'de> for RawBooleanVisitor {
            type Value = RawBoolean;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a boolean")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawBoolean::Valid(value))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawBoolean::InvalidBoolean)
            }

            fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawBoolean::InvalidBoolean)
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawBoolean::InvalidBoolean)
            }

            fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawBoolean::InvalidBoolean)
            }

            fn visit_i128<E>(self, _value: i128) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawBoolean::InvalidBoolean)
            }

            fn visit_u128<E>(self, _value: u128) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawBoolean::InvalidBoolean)
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawBoolean::InvalidBoolean)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawBoolean::InvalidBoolean)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_key::<IgnoredAny>()?.is_some() {
                    map.next_value::<IgnoredAny>()?;
                }
                Ok(RawBoolean::InvalidBoolean)
            }
        }

        deserializer.deserialize_any(RawBooleanVisitor)
    }
}

pub(crate) fn parse_boolean(
    field: &'static str,
    raw: RawBoolean,
) -> Result<Option<bool>, ConfigError> {
    match raw {
        RawBoolean::Missing => Ok(None),
        RawBoolean::Valid(value) => Ok(Some(value)),
        RawBoolean::InvalidBoolean => Err(ConfigError::validation(
            field,
            ValidationKind::InvalidBoolean,
        )),
    }
}

/// Validate a classified integer field; a missing field stays missing,
/// which lets callers apply their own defaults. A present `null` or unit
/// value is wrong-shaped, not missing, and yields `InvalidInteger`.
pub(crate) fn parse_count(
    field: &'static str,
    raw: RawInteger,
) -> Result<Option<NonZeroU32>, ConfigError> {
    match raw {
        RawInteger::Missing => Ok(None),
        RawInteger::Valid(value) => Ok(Some(NonZeroU32::new(value).expect("Valid is nonzero"))),
        RawInteger::InvalidInteger => Err(ConfigError::validation(
            field,
            ValidationKind::InvalidInteger,
        )),
        RawInteger::OutOfRange => Err(ConfigError::validation(field, ValidationKind::OutOfRange)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deserialize a single scalar field through the real `ktav` text
    /// format, exercising whichever visitor method `ktav` routes to.
    fn from_ktav_scalar(text: &str) -> RawInteger {
        #[derive(Deserialize)]
        struct Field {
            value: RawInteger,
        }
        let field: Field = ktav::from_str(&format!("value: {text}\n"))
            .expect("scalar classification must not fail deserialization");
        field.value
    }

    #[test]
    fn invalid_boolean_is_named_and_missing_remains_distinct() {
        assert_eq!(
            parse_boolean("connection.slow_failover", RawBoolean::Missing).unwrap(),
            None
        );
        assert_eq!(
            parse_boolean("connection.slow_failover", RawBoolean::Valid(true)).unwrap(),
            Some(true)
        );
        assert!(matches!(
            parse_boolean("connection.slow_failover", RawBoolean::InvalidBoolean),
            Err(ConfigError::Validation {
                field: "connection.slow_failover",
                kind: ValidationKind::InvalidBoolean
            })
        ));
    }

    #[test]
    fn a_quoted_numeric_string_is_never_accepted_as_an_integer() {
        // `ktav` funnels quoted strings into `visit_str`; the contract
        // forbids parsing text, so even `"7"` is a wrong shape.
        assert_eq!(from_ktav_scalar("\"7\""), RawInteger::InvalidInteger);
        assert_eq!(from_ktav_scalar("\"+7\""), RawInteger::InvalidInteger);
        assert_eq!(from_ktav_scalar("\"\""), RawInteger::InvalidInteger);
    }

    #[test]
    fn in_range_and_i64_bounded_overflow_are_classified_from_the_scalar() {
        assert_eq!(from_ktav_scalar("7"), RawInteger::Valid(7));
        assert_eq!(from_ktav_scalar("0"), RawInteger::OutOfRange);
        assert_eq!(from_ktav_scalar("-2"), RawInteger::OutOfRange);
        // Above `u32::MAX` but within `i64`: an integer scalar token
        // that the pinned ktav delivers through the typed `visit_i64`,
        // never as text.
        assert_eq!(from_ktav_scalar("4294967296"), RawInteger::OutOfRange);
        assert_eq!(
            from_ktav_scalar("9223372036854775807"),
            RawInteger::OutOfRange
        );
    }

    #[test]
    fn a_leading_negative_sign_never_yields_a_valid_magnitude() {
        // Regression: `classify_integer_text` used to strip the leading
        // `-` and then classify `-2` as `Valid(2)`. Any leading negative
        // sign must be out of range before magnitude parsing, regardless
        // of text length.
        assert_eq!(classify_integer_text("-2"), RawInteger::OutOfRange);
        assert_eq!(classify_integer_text("-0"), RawInteger::OutOfRange);
        assert_eq!(classify_integer_text("-1"), RawInteger::OutOfRange);
        assert_eq!(
            classify_integer_text(&format!("-{}", "9".repeat(39))),
            RawInteger::OutOfRange
        );
        // Un-signed magnitudes keep the long-number short-circuit.
        assert_eq!(
            classify_integer_text(&"9".repeat(40)),
            RawInteger::OutOfRange
        );
        assert_eq!(classify_integer_text("2"), RawInteger::Valid(2));
    }

    #[test]
    fn integer_text_beyond_the_typed_visitors_is_classified_by_the_scanner() {
        // The pinned ktav routes typed integer visitors only for values
        // within `i64`; larger unquoted tokens are classified from the
        // `ktav::thin` event pre-scan via `classify_integer_text` or
        // `classify_integer_string`, so the deserialization path makes
        // no claim about them here.
        assert_eq!(
            classify_integer_text("18446744073709551616"),
            RawInteger::OutOfRange
        );
        assert_eq!(
            classify_integer_text("1180591620717411303424"),
            RawInteger::OutOfRange
        );
    }

    #[test]
    fn string_text_classifies_numeric_magnitudes_by_range_not_shape() {
        // A bare decimal beyond `i64::MAX` arrives as `ParseEvent::Str`
        // in the pinned ktav; the heuristic classifies it as a real
        // integer that is too large.
        assert_eq!(
            classify_integer_string("9223372036854775808"),
            RawInteger::OutOfRange
        );
        // Far beyond `u64` too (10^30), and long inputs are rejected
        // by digit count without parsing or allocation.
        assert_eq!(
            classify_integer_string("1000000000000000000000000000000"),
            RawInteger::OutOfRange
        );
        assert_eq!(
            classify_integer_string(&"9".repeat(40)),
            RawInteger::OutOfRange
        );
        // Above `u32::MAX` but short enough to compare directly.
        assert_eq!(
            classify_integer_string("4294967296"),
            RawInteger::OutOfRange
        );
        // Negative numeric text is always out of range, never a magnitude.
        assert_eq!(classify_integer_string("-2"), RawInteger::OutOfRange);
        assert_eq!(classify_integer_string("-0"), RawInteger::OutOfRange);
        // In-range numeric text is still a wrong shape: the string
        // spelling is not an integer scalar.
        assert_eq!(classify_integer_string("7"), RawInteger::InvalidInteger);
        assert_eq!(
            classify_integer_string("4294967295"),
            RawInteger::InvalidInteger
        );
        assert_eq!(classify_integer_string("007"), RawInteger::InvalidInteger);
        // A leading-zero in-range positive value keeps the wrong shape even
        // at the full ten-digit length.
        assert_eq!(
            classify_integer_string("0000000005"),
            RawInteger::InvalidInteger
        );
        // Zero spelled with many leading zeros normalizes to the in-range
        // zero magnitude, still a wrong shape rather than out of range.
        assert_eq!(
            classify_integer_string("00000000000"),
            RawInteger::InvalidInteger
        );
        // Non-numeric text is a wrong shape as well.
        assert_eq!(classify_integer_string(""), RawInteger::InvalidInteger);
        assert_eq!(classify_integer_string("many"), RawInteger::InvalidInteger);
        assert_eq!(classify_integer_string("7x"), RawInteger::InvalidInteger);
        assert_eq!(classify_integer_string("+7"), RawInteger::InvalidInteger);
        assert_eq!(classify_integer_string("7.0"), RawInteger::InvalidInteger);
    }
}
