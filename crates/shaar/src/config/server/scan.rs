//! The pre-scan and the classification of the raw integer fields of a Server file.

use std::fmt;
use std::num::NonZeroU64;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::config::error::{ConfigError, ValidationKind};
use crate::config::raw::{RawInteger, classify_integer_string, classify_integer_text};

/// A raw scalar for `slow_bytes_per_second`, reduced to a classification
/// against the full positive `u64` range without retaining the input.
/// It mirrors [`RawInteger`] but accepts every nonzero value up to
/// `u64::MAX`; rejected input never surfaces through `Display` or `Debug`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum RawRate {
    /// The field was not present in the document.
    #[default]
    Missing,
    /// A recognized nonzero integer in `1..=u64::MAX`.
    Valid(u64),
    /// Present but not an integer scalar (wrong shape, boolean, null,
    /// quoted text, or in-range numeric text); no input text is retained.
    InvalidInteger,
    /// Zero, negative, or provably above `u64::MAX`.
    OutOfRange,
}

/// The raw integer fields whose classifications the pre-scan
/// re-derives from the original event stream.
#[derive(Debug, Clone, Copy)]
pub(super) struct RawIntegerScan {
    pub(super) program_streams: RawInteger,
    pub(super) program_threads: RawInteger,
    pub(super) weight: RawInteger,
    pub(super) soft_streams: RawInteger,
    pub(super) slow_bytes_per_second: RawRate,
}

/// Which scan target a top-level key names, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanField {
    ProgramStreams,
    ProgramThreads,
    Weight,
    SoftStreams,
    SlowBytesPerSecond,
}

/// Pre-scan the original event stream to classify the raw integer
/// fields before regular deserialization results are used.
///
/// `RawInteger`'s deserialization conservatively rejects every string,
/// and the pinned ktav routes typed integer visitors only for values
/// within `i64`, so deserialization alone cannot classify larger
/// unquoted integer tokens. The scanner walks the public `ktav::thin`
/// event stream, which emits `ParseEvent::Integer` for unquoted integer
/// tokens at any magnitude and `ParseEvent::Str` for both quoted text
/// and bare decimal tokens beyond `i64` — the text-only event cannot
/// distinguish those two spellings. Integer tokens classify through
/// [`classify_integer_text`]; string events classify through
/// [`classify_integer_string`], whose heuristic accepts that a forced
/// string spelling a huge or negative number reports `OutOfRange`
/// rather than `InvalidInteger`. `slow_bytes_per_second` is the sole
/// exception: it classifies against the full positive `u64` range via
/// [`classify_rate_text`] and [`classify_rate_string`] instead of the
/// `u32`-bounded helpers. Only the top-level raw integer fields
/// are classified; everything else is walked without retaining or
/// formatting any text.
pub(super) fn scan_raw_integers(text: &str) -> Result<RawIntegerScan, ConfigError> {
    use ktav::thin::{ParseEvent, parse_events};

    let mut scan = RawIntegerScan {
        program_streams: RawInteger::Missing,
        program_threads: RawInteger::Missing,
        weight: RawInteger::Missing,
        soft_streams: RawInteger::Missing,
        slow_bytes_per_second: RawRate::Missing,
    };
    // Current compound nesting depth; the implicit document root
    // object makes top-level keys live at depth one.
    let mut depth: usize = 0;
    // The top-level key awaiting its value, if it names a scan target.
    let mut pending: Option<ScanField> = None;

    parse_events(text, |event| match event {
        ParseEvent::Key(key) if depth == 1 => {
            pending = match key {
                "program_streams" => Some(ScanField::ProgramStreams),
                "program_threads" => Some(ScanField::ProgramThreads),
                "weight" => Some(ScanField::Weight),
                "soft_streams" => Some(ScanField::SoftStreams),
                "slow_bytes_per_second" => Some(ScanField::SlowBytesPerSecond),
                _ => None,
            };
        }
        ParseEvent::Integer(token) => {
            if depth == 1
                && let Some(field) = pending.take()
            {
                if field == ScanField::SlowBytesPerSecond {
                    scan.slow_bytes_per_second = classify_rate_text(token);
                } else {
                    assign(&mut scan, field, classify_integer_text(token));
                }
            }
        }
        ParseEvent::Float(_) | ParseEvent::Bool(_) | ParseEvent::Null => {
            if depth == 1
                && let Some(field) = pending.take()
            {
                if field == ScanField::SlowBytesPerSecond {
                    scan.slow_bytes_per_second = RawRate::InvalidInteger;
                } else {
                    assign(&mut scan, field, RawInteger::InvalidInteger);
                }
            }
        }
        ParseEvent::Str(text) => {
            if depth == 1
                && let Some(field) = pending.take()
            {
                // `Str` covers quoted text, `::`-forced strings, and
                // bare decimal tokens beyond `i64`; the heuristic
                // classifier separates provably out-of-range numeric
                // magnitudes from wrong shapes without retaining text.
                if field == ScanField::SlowBytesPerSecond {
                    scan.slow_bytes_per_second = classify_rate_string(text);
                } else {
                    assign(&mut scan, field, classify_integer_string(text));
                }
            }
        }
        ParseEvent::BeginObject | ParseEvent::BeginArray => {
            if depth == 1
                && let Some(field) = pending.take()
            {
                if field == ScanField::SlowBytesPerSecond {
                    scan.slow_bytes_per_second = RawRate::InvalidInteger;
                } else {
                    assign(&mut scan, field, RawInteger::InvalidInteger);
                }
            }
            depth += 1;
        }
        ParseEvent::EndObject | ParseEvent::EndArray => {
            depth = depth.saturating_sub(1);
        }
        // `ParseEvent` is `#[non_exhaustive]`: consume any future unknown
        // event without guessing compound nesting. If a top-level pending
        // target still awaits its value, treat it as an invalid integer;
        // otherwise walk on without action.
        _ => {
            if depth == 1
                && let Some(field) = pending.take()
            {
                if field == ScanField::SlowBytesPerSecond {
                    scan.slow_bytes_per_second = RawRate::InvalidInteger;
                } else {
                    assign(&mut scan, field, RawInteger::InvalidInteger);
                }
            }
        }
    })
    .map_err(|e| ConfigError::from_ktav(&e))?;
    Ok(scan)
}

/// Store a finished classification for one scan target. The rate field
/// is classified separately against the positive `u64` range, so this
/// helper never receives [`ScanField::SlowBytesPerSecond`]; the arm
/// stays for exhaustiveness and is statically unreachable.
fn assign(scan: &mut RawIntegerScan, field: ScanField, value: RawInteger) {
    match field {
        ScanField::ProgramStreams => scan.program_streams = value,
        ScanField::ProgramThreads => scan.program_threads = value,
        ScanField::Weight => scan.weight = value,
        ScanField::SoftStreams => scan.soft_streams = value,
        ScanField::SlowBytesPerSecond => {
            unreachable!("the rate field is classified via classify_rate_*")
        }
    }
}

/// Classify an unquoted integer token's canonical base-10 decimal text
/// against the full positive `u64` range; only `slow_bytes_per_second`
/// uses this path. Zero, negative, and magnitudes that overflow `u128`
/// are out of range; more than 39 digits cannot fit any bounded integer
/// and are out of range without parsing; no input text is retained.
fn classify_rate_text(text: &str) -> RawRate {
    if text.starts_with('-') {
        return RawRate::OutOfRange;
    }
    if text.len() > 39 {
        return RawRate::OutOfRange;
    }
    match text.parse::<u128>() {
        Ok(0) => RawRate::OutOfRange,
        Ok(m) if m <= u128::from(u64::MAX) => RawRate::Valid(m as u64),
        // Canonical decimal text cannot fail except on overflow.
        _ => RawRate::OutOfRange,
    }
}

/// Classify a string value's text for `slow_bytes_per_second` with the
/// same heuristic as `classify_integer_string`, but bounded by the
/// positive `u64` range: numeric text whose magnitude provably escapes
/// that range is out of range, canonical positive decimal text beyond
/// `i64::MAX` (the bare-integer-token spelling) is valid, while numeric
/// text within `i64` stays a wrong shape. No input text is retained.
fn classify_rate_string(text: &str) -> RawRate {
    let digits = match text.strip_prefix('-') {
        Some(rest) => {
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return RawRate::InvalidInteger;
            }
            return RawRate::OutOfRange;
        }
        None => text,
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return RawRate::InvalidInteger;
    }
    let digits = digits.trim_start_matches('0');
    // ktav::thin emits `Str` both for quoted/forced strings and for bare
    // decimal tokens beyond `i64`, and the event API cannot distinguish
    // those spellings, so canonical positive decimal text beyond
    // `i64::MAX` is accepted as valid; values representable within `i64`
    // stay a wrong shape because their `Str` spelling must be a
    // quoted/forced string, not an integer scalar.
    // Above `u64::MAX` (any more than 20 digits, or 20 digits beyond
    // the bound) cannot be valid.
    if digits.len() > 20 || (digits.len() == 20 && digits > "18446744073709551615") {
        RawRate::OutOfRange
    } else if digits.len() > 19 || digits > "9223372036854775807" {
        // Canonical decimal text within `u64::MAX` cannot fail to parse.
        RawRate::Valid(digits.parse::<u64>().expect("validated u64 digits"))
    } else {
        RawRate::InvalidInteger
    }
}

/// Classify an exact integer value against the positive `u64` range.
fn classify_rate(value: i128) -> RawRate {
    if value > 0 && value <= i128::from(u64::MAX) {
        RawRate::Valid(value as u64)
    } else {
        RawRate::OutOfRange
    }
}

impl<'de> Deserialize<'de> for RawRate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RawRateVisitor;

        impl<'de> Visitor<'de> for RawRateVisitor {
            type Value = RawRate;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a positive integer")
            }

            fn visit_str<E>(self, _text: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                // Deserialization alone conservatively rejects every
                // string as a wrong shape; the pre-scan re-classifies
                // unquoted tokens before `parse_rate`.
                Ok(RawRate::InvalidInteger)
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(classify_rate(i128::from(value)))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(classify_rate(i128::from(value)))
            }

            fn visit_i128<E>(self, value: i128) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(classify_rate(value))
            }

            fn visit_u128<E>(self, value: u128) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value != 0 && value <= u64::MAX as u128 {
                    Ok(RawRate::Valid(value as u64))
                } else {
                    Ok(RawRate::OutOfRange)
                }
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawRate::InvalidInteger)
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawRate::InvalidInteger)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawRate::InvalidInteger)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                // Consume every element without retaining or formatting it.
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawRate::InvalidInteger)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                // Consume every entry without retaining or formatting it.
                while map.next_key::<IgnoredAny>()?.is_some() {
                    map.next_value::<IgnoredAny>()?;
                }
                Ok(RawRate::InvalidInteger)
            }
        }

        deserializer.deserialize_any(RawRateVisitor)
    }
}

/// Validate the classified byte-rate field; a missing field stays
/// missing, which preserves the paired-field semantics. A present
/// `null` or unit value is wrong-shaped, not missing.
pub(super) fn parse_rate(
    field: &'static str,
    raw: RawRate,
) -> Result<Option<NonZeroU64>, ConfigError> {
    match raw {
        RawRate::Missing => Ok(None),
        RawRate::Valid(value) => Ok(Some(NonZeroU64::new(value).expect("Valid is nonzero"))),
        RawRate::InvalidInteger => Err(ConfigError::validation(
            field,
            ValidationKind::InvalidInteger,
        )),
        RawRate::OutOfRange => Err(ConfigError::validation(field, ValidationKind::OutOfRange)),
    }
}
