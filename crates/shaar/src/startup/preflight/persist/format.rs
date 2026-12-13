//! The persisted ktav document shape and its validation.
//!
//! The document is ktav-serialized through the real `ktav` serde bridge
//! (`ktav::to_string` / `ktav::from_str`); no parser is hand-rolled here.
//! The approved field set is EXACTLY: `version`, catalog `fingerprint`,
//! and per entry the canonical `name`, public `address` (IPv4), and
//! `agreed_at_secs` (Unix agreement seconds). The DNS TTL and every other
//! field are deliberately excluded from the schema.
//!
//! ```ktav
//! version: 1
//! fingerprint: 12345
//! entries: [{name: "a.test", address: "9.9.9.7", agreed_at_secs: 1}]
//! ```

use std::collections::HashSet;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::MAX_ENTRIES;

/// Whether `ip` is in any special-use/reserved (non-public) IPv4 range.
/// Local duplicate of the catalog reader's `denied` rules: the catalog
/// module is outside this leaf's file scope, so the exact same ranges are
/// re-implemented here (a known duplication; keep both in sync).
fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192
            && (b == 168
                || (b == 0 && (c == 0 || c == 2))
                || (b == 31 && c == 196)
                || (b == 52 && c == 193)
                || (b == 88 && c == 99)
                || (b == 175 && c == 48)))
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113))
}

/// Document format version; only version 1 is accepted.
pub(crate) const VERSION: u32 = 1;

/// One persisted positive answer. `Clone` is REQUIRED: `Document` derives
/// `Clone` and holds `Vec<Entry>`, so a missing derive here breaks the
/// whole document type's clonability (and with it every caller that clones
/// a document before validating it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Entry {
    /// Queried bootstrap host name in canonical (lowercase) form.
    pub(crate) name: String,
    /// Agreed IPv4 answer in standard dotted presentation.
    pub(crate) address: String,
    /// Live pair-acceptance time in whole Unix seconds (floor of ms/1000).
    pub(crate) agreed_at_secs: u64,
}

/// The whole persisted document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Document {
    /// Format version; a mismatch rejects the whole document.
    pub(crate) version: u32,
    /// Fingerprint of the embedded resolver catalog this cache belongs to.
    pub(crate) fingerprint: u64,
    /// Persisted positives, at most [`MAX_ENTRIES`].
    pub(crate) entries: Vec<Entry>,
}

impl Entry {
    /// Build an entry from live cache state; the agreement time is
    /// truncated DOWN to whole Unix seconds (the documented boundary
    /// conversion: sub-second precision is deliberately dropped).
    pub(crate) fn from_parts(name: String, address: Ipv4Addr, agreed_at_ms: u64) -> Self {
        Self {
            name,
            address: address.to_string(),
            agreed_at_secs: agreed_at_ms / 1_000,
        }
    }

    /// Convert back to live state; `None` when the address is malformed or
    /// the seconds overflow milliseconds (fail closed, entry dropped).
    pub(crate) fn to_parts(&self) -> Option<(String, Ipv4Addr, u64)> {
        let address: Ipv4Addr = self.address.parse().ok()?;
        let agreed_at_ms = self.agreed_at_secs.checked_mul(1_000)?;
        Some((self.name.clone(), address, agreed_at_ms))
    }
}

/// Whether `name` is already in canonical lowercase ASCII form (the same
/// label rules the selector's canonical name applies, plus the requirement
/// that no case normalization is pending). Allocation-free: the check
/// inspects the raw bytes once and never builds a lowercase copy to
/// compare against the input (a `make_ascii_lowercase` + `String`-equality
/// formulation allocates per validated entry and decides with a whole-
/// string comparison what one byte range already proves). A persisted
/// cache must never re-introduce a non-canonical name into the live cache.
fn is_canonical(name: &str) -> bool {
    if name.len() > 253 || name.is_empty() || !name.is_ascii() {
        return false;
    }
    !name.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || !label.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
            })
    })
}

impl Document {
    /// Build a document carrying at most [`MAX_ENTRIES`] entries. When
    /// there are more, the entries with the OLDEST agreement times are
    /// evicted first (the newest agreements survive); the surviving order
    /// follows the caller's order, so equal agreement times stay stable.
    pub(crate) fn new(fingerprint: u64, entries: &[super::Exported]) -> Self {
        // Stable sort oldest-first, then drop from the front until bound.
        let mut rows: Vec<&super::Exported> = entries.iter().collect();
        rows.sort_by_key(|(_, _, agreed_at_ms)| *agreed_at_ms);
        while rows.len() > MAX_ENTRIES {
            rows.remove(0);
        }
        let entries: Vec<Entry> = rows
            .into_iter()
            .map(|(n, a, ms)| Entry::from_parts(n.clone(), *a, *ms))
            .collect();
        Self {
            version: VERSION,
            fingerprint,
            entries,
        }
    }

    /// Validate against the expected fingerprint and convert every usable
    /// entry; the WHOLE document is rejected on version or fingerprint
    /// mismatch, oversized entry lists, duplicate or non-canonical names,
    /// any agreement timestamp in the future relative to `now_ms`, or any
    /// malformed or non-public entry address (the catalog reader's exact
    /// special-use/reserved rules, duplicated locally) — fail closed: the
    /// whole document is dropped, never partially trusted.
    pub(crate) fn validated(self, fingerprint: u64, now_ms: u64) -> Option<Vec<super::Exported>> {
        if self.version != VERSION || self.fingerprint != fingerprint {
            return None;
        }
        if self.entries.len() > MAX_ENTRIES {
            return None;
        }
        let mut seen = HashSet::new();
        for entry in &self.entries {
            // Disk is untrusted: the address must parse as IPv4 AND be
            // public (the catalog reader's special-use rules, mirrored
            // locally); any private/reserved range drops the whole document.
            let Ok(address) = entry.address.parse::<Ipv4Addr>() else {
                return None;
            };
            if !is_public_ipv4(address) {
                return None;
            }
            if !is_canonical(&entry.name) || !seen.insert(entry.name.clone()) {
                return None;
            }
            // Future agreement timestamps cannot come from this process:
            // the whole document is rejected (a skewed writer is hostile).
            if entry.agreed_at_secs.checked_mul(1_000)? > now_ms {
                return None;
            }
        }
        let entries: Vec<_> = self.entries.iter().filter_map(Entry::to_parts).collect();
        if entries.len() != self.entries.len() {
            return None;
        }
        Some(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Exported;
    use super::*;

    /// Fixed validation clock (Unix ms); agreement seconds at or before it
    /// are accepted, anything later rejects the whole document.
    const NOW_MS: u64 = 2_000_000_000_000;

    fn sample() -> Vec<Exported> {
        vec![
            (
                "a.test".to_owned(),
                Ipv4Addr::new(9, 9, 9, 7),
                1_700_000_001_000,
            ),
            (
                "b.test".to_owned(),
                Ipv4Addr::new(9, 9, 9, 8),
                1_700_000_002_999,
            ),
        ]
    }
    fn entry(name: &str, address: Ipv4Addr, agreed_at_secs: u64) -> Entry {
        Entry::from_parts(name.to_owned(), address, agreed_at_secs * 1_000)
    }

    #[test]
    fn canonical_name_rules_reject_non_canonical_forms() {
        assert!(is_canonical("a.test"));
        assert!(is_canonical("www.example_test"));
        assert!(!is_canonical("A.test"));
        assert!(!is_canonical(""));
        assert!(!is_canonical("a..test"));
        assert!(!is_canonical("a b.test"));
        assert!(!is_canonical(&"a".repeat(254)));
    }

    #[test]
    fn oldest_agreements_are_evicted_first_when_over_the_bound() {
        let entries: Vec<super::super::Exported> = (0..MAX_ENTRIES as u64 + 2)
            .map(|index| {
                (
                    format!("n{index}.test"),
                    Ipv4Addr::new(192, 0, 2, index as u8),
                    1_000_000 + index,
                )
            })
            .collect();
        let document = Document::new(7, &entries);
        assert_eq!(document.entries.len(), MAX_ENTRIES);
        // The two OLDEST agreements (n0, n1) are gone; the rest survive.
        assert!(document.entries.iter().all(|entry| entry.name != "n0.test"));
        assert!(document.entries.iter().all(|entry| entry.name != "n1.test"));
        let newest = format!("n{}.test", MAX_ENTRIES as u64 + 1);
        assert!(document.entries.iter().any(|entry| entry.name == newest));
    }

    // The raw-on-disk field-set oracle over the REAL save flow's bytes
    // lives in `persist::fieldset_tests` (a sibling of `format`, NOT a
    // child): the document-shape tests here never reach into the `file`
    // module.

    #[test]
    fn sub_second_agreement_time_is_truncated_down_to_seconds() {
        // Mutation caught: rounding instead of flooring, or losing the
        // sub-second remainder in the wrong direction (ceil would move the
        // fresh-window end later than the live entry's).
        let entry = Entry::from_parts(
            "c.test".to_owned(),
            Ipv4Addr::new(192, 0, 2, 9),
            1_700_000_001_999,
        );
        assert_eq!(entry.agreed_at_secs, 1_700_000_001);
        let (name, address, agreed_at_ms) = entry.to_parts().expect("usable entry");
        assert_eq!(name, "c.test");
        assert_eq!(address, Ipv4Addr::new(192, 0, 2, 9));
        assert_eq!(agreed_at_ms, 1_700_000_001_000);
    }

    #[test]
    fn foreign_fingerprint_version_and_overflow_drop_the_document() {
        // Mutation caught: loading another catalog's cache (or a future
        // format) would answer stale positives after a catalog change.
        let document = Document::new(7, &sample());
        assert!(document.clone().validated(7, NOW_MS).is_some());
        assert!(document.clone().validated(8, NOW_MS).is_none());
        let stale_version = Document {
            version: VERSION + 1,
            fingerprint: 7,
            entries: Vec::new(),
        };
        assert!(stale_version.validated(7, NOW_MS).is_none());
        // A seconds value that cannot convert to milliseconds fails closed:
        // the whole document is dropped, not partially trusted.
        let overflow = Document {
            version: VERSION,
            fingerprint: 7,
            entries: vec![Entry {
                name: "x.test".to_owned(),
                address: "9.9.9.9".to_owned(),
                agreed_at_secs: u64::MAX,
            }],
        };
        assert!(overflow.validated(7, NOW_MS).is_none());
        // A malformed address, or one in a DENIED range (the catalog's exact
        // special-use rules: disk is untrusted, only PUBLIC IPv4 is usable).
        let row = |address: &str| Document {
            version: VERSION,
            fingerprint: 7,
            entries: vec![Entry {
                name: "y.test".to_owned(),
                address: address.to_owned(),
                agreed_at_secs: 1,
            }],
        };
        assert!(row("999.1.2.3").validated(7, NOW_MS).is_none());
        assert!(row("10.0.0.1").validated(7, NOW_MS).is_none());
        assert!(row("192.168.1.1").validated(7, NOW_MS).is_none());
    }

    #[test]
    fn duplicate_non_canonical_and_future_stamped_documents_reject() {
        // Mutation caught: duplicate names would let a hostile document
        // wedge the reloaded cache; a non-canonical name would smuggle a
        // name the live cache would never store; a future timestamp would
        // make an entry look forever-fresh.
        let duplicate = Document {
            version: VERSION,
            fingerprint: 7,
            entries: vec![
                entry("dup.test", Ipv4Addr::new(9, 9, 9, 1), 1),
                entry("dup.test", Ipv4Addr::new(9, 9, 9, 2), 2),
            ],
        };
        assert!(duplicate.validated(7, NOW_MS).is_none());
        let non_canonical = Document {
            version: VERSION,
            fingerprint: 7,
            entries: vec![entry("DUP.Test", Ipv4Addr::new(9, 9, 9, 1), 1)],
        };
        assert!(non_canonical.validated(7, NOW_MS).is_none());
        // One second after the validation clock: the whole document drops.
        let future = Document {
            version: VERSION,
            fingerprint: 7,
            entries: vec![entry(
                "fut.test",
                Ipv4Addr::new(9, 9, 9, 3),
                NOW_MS / 1_000 + 1,
            )],
        };
        assert!(future.validated(7, NOW_MS).is_none());
        // Exactly at the clock is accepted (inclusive boundary).
        let nowish = Document {
            version: VERSION,
            fingerprint: 7,
            entries: vec![entry("now.test", Ipv4Addr::new(9, 9, 9, 4), NOW_MS / 1_000)],
        };
        assert!(nowish.validated(7, NOW_MS).is_some());
    }
}
