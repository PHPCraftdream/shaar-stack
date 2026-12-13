//! Raw-on-disk field-set acceptance test (leaf DNS-CACHE-B2).
//!
//! This module is a SIBLING of `format` (declared directly by
//! `persist/mod.rs`), not a child of it: the field-set oracle exercises the
//! REAL save flow's bytes, so it belongs next to `file` instead of reaching
//! into the sibling `file` module from inside `format`'s own tests.

use std::net::Ipv4Addr;

use super::file;
use super::format::{Document, VERSION};
use super::MAX_ENTRIES;

/// Key names collected from the RAW SAVED FILE text — every whitespace
/// token that ends in the `:` separator, with per-key counts. A raw-on-disk
/// oracle over the bytes the REAL save flow wrote (no serialize-then-
/// deserialize round trip): leading structural punctuation (`[` or `{`;
/// inline entries arrive glued to their opener, `[{name:`) is stripped from
/// each token only, and the trailing colons are STRIPPED, never used to
/// skip the token, so a key rendered with ktav's raw-string VALUE marker
/// (`key:: body`) is still counted as that key and cannot evade the oracle,
/// while ANY other key name still counts (and fails it). No ktav parsing is
/// hand-rolled.
fn raw_key_counts(text: &str) -> Vec<(String, usize)> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for token in text.split_whitespace() {
        let token = token.trim_start_matches(['[', '{', ',']);
        if token.len() > 1 && token.ends_with(':') {
            let key = token.trim_end_matches(':');
            if key.is_empty() {
                continue;
            }
            let mut matched = false;
            for existing in &mut counts {
                if existing.0.as_str() == key {
                    existing.1 += 1;
                    matched = true;
                    break;
                }
            }
            if !matched {
                counts.push((key.to_owned(), 1));
            }
        }
    }
    counts.sort();
    counts
}

/// Raw on-disk text of `document` written through the REAL save flow to a
/// unique temporary file (never the real user dir).
fn raw_saved(document: &Document, tag: &str) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "shaar-dns-cache-b2-fieldset-{}-{}-{}.ktav",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
        tag
    ));
    file::save(&path, document).expect("real save flow");
    let text = std::fs::read_to_string(&path).expect("raw saved bytes");
    std::fs::remove_file(&path).expect("cleanup");
    text
}

#[test]
fn the_serialized_field_set_is_exactly_the_approved_one() {
    // Mutation caught: any added field (a `ttl_secs`, a name echo, free
    // text) would appear in the rendered document; the persisted schema
    // is version, catalog fingerprint, canonical name, public IPv4, and
    // Unix agreement seconds — nothing else.
    let sample: Vec<super::Exported> = vec![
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
    ];
    let document = Document::new(7, &sample);
    // Raw-on-disk oracle: the file the REAL save flow wrote is read back
    // byte-for-byte, so the exact key multiset below is checked against
    // the actual persisted text, not an in-memory serializer run.
    let text = raw_saved(&document, "fieldset");
    // EXACT raw key multiset from the rendered ktav text: two entries,
    // so each per-entry key appears twice and each document key once.
    // No other key name may exist anywhere in the raw output.
    assert_eq!(
        raw_key_counts(&text),
        vec![
            ("address".to_owned(), 2),
            ("agreed_at_secs".to_owned(), 2),
            ("entries".to_owned(), 1),
            ("fingerprint".to_owned(), 1),
            ("name".to_owned(), 2),
            ("version".to_owned(), 1),
        ]
    );
    for banned in ["ttl", "secs_left", "expiry", "path", "region"] {
        assert!(!text.contains(banned), "forbidden `{banned}`: {text}");
    }
    // Mutation caught: a dropped or renamed field would break the typed
    // round trip into the exact struct fields pinned here.
    let parsed: Document = ktav::from_str(&text).expect("document parses");
    assert_eq!(parsed.version, VERSION);
    assert_eq!(parsed.fingerprint, 7);
    assert_eq!(parsed.entries.len(), 2);
    assert_eq!(parsed.entries[0].name, "a.test");
    assert_eq!(parsed.entries[0].address, "9.9.9.7");
    assert_eq!(parsed.entries[0].agreed_at_secs, 1_700_000_001);
    // The entry cap is mirrored by the document builder's truncation.
    assert!(parsed.entries.len() <= MAX_ENTRIES);
}
