//! Restored-cache boundary tests (leaf DNS-CACHE-B2).
//!
//! Declared by `preflight/persist/mod.rs` under `#[cfg(test)]` — never
//! through `secure/select/tests/mod.rs`. The select types exercised here
//! (`AnswerCache`, the engine `Selector` and traits) are visible at
//! exactly `pub(in crate::startup::preflight)`.
//!
//! Contents: the reload/import boundary tests over the ENGINE's own
//! `AnswerCache`, the end-to-end in-memory restart serialization through
//! the real ktav document, the pre-deserialization nesting-depth guard of
//! the loader, and the disk-level offset-shift regression over actual
//! saved ktav text. In-memory or temporary-directory only; never the real
//! user data dir.

use std::net::Ipv4Addr;
use std::sync::Arc;

use crate::startup::preflight::resolve::persist;
use crate::startup::preflight::secure::select::cache::AnswerCache;
use crate::startup::preflight::secure::select::descriptor::EndpointDesc;
use crate::startup::preflight::secure::select::engine::{AttemptClient, Clock, Selector};
use crate::startup::preflight::secure::transport::{Limits, WireError};
use crate::startup::preflight::secure::wire::AnswerSet;

/// Fixed "now" for document validation (Unix ms); agreement timestamps at
/// or before it are accepted, anything later rejects the document.
const NOW_MS: u64 = 2_000_000_000_000;
/// One week in milliseconds (the live fresh window).
const WEEK_MS: u64 = 604_800_000;
const FP: u64 = 9;

/// The loader's entry cap mirrors the live cache's bound; the tests use
/// the persisted module's constant (both are pinned to 16).
const BOUND: usize = persist::MAX_ENTRIES;

#[test]
fn reload_keeps_the_agreement_time_across_the_unix_seconds_boundary() {
    let mut live = AnswerCache::new();
    // Persistence truncates DOWN to whole Unix seconds, never rounds up.
    live.insert("a.test", Ipv4Addr::from([5, 5, 5, 5]), 60, 10_123_456);
    assert_eq!(
        live.snapshot("a.test"),
        Some((Ipv4Addr::from([5, 5, 5, 5]), 10_123_456))
    );
    let document = persist::format::Document::new(FP, &live.export(10_123_456, 10_123_456));
    // Mutation caught: stamping restored entries with the reload time
    // (or misconverting seconds/milliseconds) would break the exact
    // values below.
    let reloaded_entries = document.validated(FP, NOW_MS).expect("valid document");
    let mut reloaded = AnswerCache::new();
    reloaded.restore(reloaded_entries, NOW_MS, NOW_MS);
    // The sub-second remainder is dropped, everything else is identical;
    // and the imported seconds re-export VERBATIM.
    assert_eq!(
        reloaded.snapshot("a.test"),
        Some((Ipv4Addr::from([5, 5, 5, 5]), 10_123_000))
    );
    assert_eq!(
        reloaded.export(NOW_MS, NOW_MS),
        vec![(
            "a.test".to_owned(),
            Ipv4Addr::from([5, 5, 5, 5]),
            10_123_000
        )]
    );
    // The fresh window still ends EXACTLY one week after the original
    // agreement: one millisecond before is a hit, at the boundary a miss.
    let base_ms = 10_123_000;
    assert_eq!(
        reloaded.get("a.test", base_ms + WEEK_MS - 1),
        Some((Ipv4Addr::from([5, 5, 5, 5]), 0))
    );
    assert_eq!(reloaded.get("a.test", base_ms + WEEK_MS), None);
    // Mutation caught: a reload that reported a TTL derived from the
    // unpersisted live TTL would break the exact countdown below; the
    // persisted schema has no TTL field, so the fresh hit at
    // `base_ms + 1` reports exactly the capped maximum's countdown (299
    // whole seconds remain of the restarted 300-second window).
    assert_eq!(
        reloaded.get("a.test", base_ms + 1),
        Some((Ipv4Addr::from([5, 5, 5, 5]), 299))
    );
}

#[test]
fn restore_applies_the_same_bounded_insertion_as_a_live_agreement() {
    // An imported entry goes through the same bounded insertion as a
    // live agreement and keeps its ORIGINAL agreement coordinate;
    // its saved Unix seconds re-export verbatim while a LIVE entry
    // exports rebased through the sampled offset.
    let mut cache = AnswerCache::new();
    cache.restore(
        vec![(
            "good.test".to_owned(),
            Ipv4Addr::new(192, 0, 2, 2),
            1_000_000,
        )],
        1_000_000,
        1_000_000,
    );
    // The entry keeps its ORIGINAL agreement time, and the restarted
    // capped DNS TTL countdown reports the full 300 seconds.
    assert_eq!(
        cache.snapshot("good.test"),
        Some((Ipv4Addr::new(192, 0, 2, 2), 1_000_000))
    );
    assert_eq!(
        cache.get("good.test", 1_000_000),
        Some((Ipv4Addr::new(192, 0, 2, 2), 300))
    );
    cache.insert("live.test", Ipv4Addr::new(192, 0, 2, 3), 60, 1_000_500);
    // The imported seconds export verbatim; the live entry rebases.
    assert_eq!(
        cache.export(1_000_500, 1_000_500),
        vec![
            (
                "good.test".to_owned(),
                Ipv4Addr::new(192, 0, 2, 2),
                1_000_000
            ),
            (
                "live.test".to_owned(),
                Ipv4Addr::new(192, 0, 2, 3),
                1_000_500
            ),
        ]
    );
}

#[test]
fn export_carries_only_the_three_approved_live_fields() {
    // Mutation caught: an export that leaked the TTL countdown (or any
    // other non-approved field) into the persisted schema would widen
    // the field set beyond version, fingerprint, canonical name, IPv4,
    // and seconds.
    let mut cache = AnswerCache::new();
    cache.insert("a.test", Ipv4Addr::from([5, 5, 5, 5]), 60, 10_123_456);
    let exported = cache.export(10_123_456, 10_123_456);
    assert_eq!(
        &exported[0],
        &(
            "a.test".to_owned(),
            Ipv4Addr::from([5, 5, 5, 5]),
            10_123_456
        )
    );
    let document = persist::format::Document::new(FP, &exported);
    // The serialized schema pins the exact approved key set; the round
    // trip below proves the document parses back into exactly those
    // fields.
    let entries = document
        .clone()
        .validated(FP, NOW_MS)
        .expect("valid document");
    assert_eq!(
        entries,
        vec![(
            "a.test".to_owned(),
            Ipv4Addr::from([5, 5, 5, 5]),
            10_123_000
        )]
    );
}

#[test]
fn restart_reexport_serializes_the_original_unix_agreement_seconds() {
    // The persisted boundary of the snapshot, end to end in memory: an
    // 8-day-old snapshot agreed before the engine clock's zero is
    // re-exported through the ENGINE's `export_persisted` (the
    // production flush path), serialized through the real ktav
    // `Document::new`, validated back, restored into a fresh ENGINE
    // cache, and still carries the ORIGINAL Unix agreement seconds. A
    // clamped rebase would have re-exported `UNIX_NOW_MS` (age 0); no
    // filesystem is needed to prove the serialization boundary itself.

    /// Engine clock frozen at uptime 0.
    struct ZeroClock;

    impl Clock for ZeroClock {
        fn now_ms(&self) -> u64 {
            0
        }

        fn sleep_until_ms(
            &self,
            _deadline_ms: u64,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
            Box::pin(std::future::pending())
        }
    }

    /// A client that never attempts: an empty endpoint list never
    /// reaches it, and it fails closed regardless.
    struct NoAttempts;

    impl AttemptClient for NoAttempts {
        fn ask(
            &self,
            _endpoint: &EndpointDesc,
            _name: &str,
            _limits: Limits,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<AnswerSet, WireError>> + Send>>
        {
            Box::pin(async { Err(WireError::Connect) })
        }
    }

    const UNIX_NOW_MS: u64 = 1_700_000_000_000;
    const AGE_MS: u64 = 8 * 24 * 60 * 60 * 1_000;
    let address = Ipv4Addr::new(5, 5, 5, 5);
    let selector = Selector::with_parts(Vec::new(), 0, Arc::new(ZeroClock), Arc::new(NoAttempts));
    // Import at uptime 0 with the ORIGINAL Unix agreement time; the
    // engine rebases it to a SIGNED coordinate below its clock's zero
    // and stores the seconds verbatim inside the entry. Wall and engine
    // times are sampled together by the caller (the persistence
    // boundary contract), the wall sample first, exactly as in
    // production.
    let engine_now = selector.engine_now_ms();
    selector.restore_persisted(
        vec![("a.test".to_owned(), address, UNIX_NOW_MS - AGE_MS)],
        UNIX_NOW_MS,
        engine_now,
    );
    // Re-export through the SAME explicit pair, serialize through the
    // real persisted document, and validate it back at the fixed "now"
    // (the agreement is before it).
    let exported = selector.export_persisted(UNIX_NOW_MS, engine_now);
    let document = persist::format::Document::new(FP, &exported);
    let entries = document
        .clone()
        .validated(FP, UNIX_NOW_MS)
        .expect("valid document");
    // Exactly `UNIX_NOW - age` in whole seconds — no clamping, no stamping.
    assert_eq!(
        entries,
        vec![("a.test".to_owned(), address, UNIX_NOW_MS - AGE_MS)]
    );
    // The validated rows restore into a fresh ENGINE cache rebased
    // against uptime 0: the signed coordinate and the saved seconds
    // stay intact.
    let mut restored = AnswerCache::new();
    restored.restore(entries, UNIX_NOW_MS, 0);
    assert_eq!(
        restored.snapshot("a.test"),
        Some((address, -i128::from(AGE_MS)))
    );
    assert_eq!(
        restored.export(UNIX_NOW_MS, 0),
        vec![("a.test".to_owned(), address, UNIX_NOW_MS - AGE_MS)]
    );
}

#[test]
fn saved_ktav_text_preserves_original_seconds_across_an_offset_shift() {
    // Disk-level regression (leaf DNS-CACHE-B2), real loader + real
    // saver + consistent clock pair end to end: KNOWN external rows at
    // 31, 8, and 3 day ages form the starting on-disk snapshot (31 days
    // is neither fresh nor stale, 8 days is past the fresh window, 3
    // days is a fresh hit — none may move the persisted seconds). The
    // snapshot is saved to one INPUT path and loaded with the real
    // `persist::load`, restored into a fresh `AnswerCache` through the
    // CONSISTENT pair `(wall = W, engine = M)` — W is a real Unix-
    // millisecond wall sample and M is an INDEPENDENT uptime-like
    // monotonic coordinate, never a Unix timestamp — then exported with
    // `(wall = W + 1_000 + K, engine = M + K)` (K = 0), which shifts the
    // wall-minus-monotonic offset by exactly +1_000 ms. The re-export is
    // saved to a DISTINCT OUTPUT path, the ACTUAL saved ktav text of
    // THAT output is read back, and EVERY complete `agreed_at_secs:`
    // field line must carry the exact ORIGINAL digits; a final reload of
    // the output confirms the rows are unchanged.
    // Mutations caught: a no-op output save leaves no output file (the
    // read fails); incorrectly rebasing the IMPORTED entries at export
    // (treating them like live agreements through the shifted offset)
    // changes each saved second by exactly +1, so the exact-digits line
    // comparison and the final reload fail. Checking only the INPUT
    // file would prove nothing about the output boundary.
    const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
    /// Wall clock (Unix ms).
    const W: u64 = 1_700_000_000_000;
    /// Engine monotonic coordinate (uptime ms) — independent of W.
    const M: u64 = 500_000;
    /// Offset shift of exactly +1_000 ms between import and export.
    const SHIFT_MS: u64 = 1_000;
    const K: u64 = 0;
    let dir = std::env::temp_dir().join(format!(
        "shaar-dns-cache-b2-disk-{}-offset",
        std::process::id()
    ));
    // A fresh directory: a stale output left by an earlier run must never
    // mask a save that silently does nothing.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    // DISTINCT temp targets: the starting snapshot is saved to the INPUT
    // path and the shifted re-export to the OUTPUT path.
    let input_path = dir.join(format!("input-{}", persist::FILE_NAME));
    let output_path = dir.join(format!("output-{}", persist::FILE_NAME));
    let address = Ipv4Addr::new(5, 5, 5, 5);
    let rows: Vec<_> = [31 * DAY_MS, 8 * DAY_MS, 3 * DAY_MS]
        .into_iter()
        .enumerate()
        .map(|(index, age)| (format!("n{index}.test"), address, W - age))
        .collect();
    // The KNOWN rows are the starting on-disk snapshot: a real document
    // built from them, saved through the real saver.
    let document = persist::format::Document::new(FP, &rows);
    persist::file::save(&input_path, &document).expect("save");
    // Real load as of W (from the input snapshot), then restore through the CONSISTENT pair
    // (W, M) — wall and engine sampled once, together.
    let loaded = persist::load(&input_path, FP, W).expect("valid reload");
    assert_eq!(loaded, rows);
    let mut cache = AnswerCache::new();
    cache.restore(loaded, W, M);
    // Export with the offset shifted by exactly +1_000 ms: wall
    // W + 1_000 + K, engine M + K (K = 0). Imported entries re-export
    // their SAVED seconds verbatim, so the rows must be identical.
    let exported = cache.export(W + SHIFT_MS + K, M + K);
    assert_eq!(exported, rows);
    let shifted_document = persist::format::Document::new(FP, &exported);
    persist::file::save(&output_path, &shifted_document).expect("save shifted");
    // A no-op output save fails right here: the output file must exist
    // and its ACTUAL raw ktav text is what is checked below.
    let shifted_text =
        std::fs::read_to_string(&output_path).expect("output must be a real save");
    // EVERY complete `agreed_at_secs:` field line in the OUTPUT text is
    // compared against the EXACT expected original digits (a whole-line
    // token comparison, never a substring probe): a rebase mutates each
    // second by +1 and fails here.
    let mut saved_secs: Vec<&str> = shifted_text
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("agreed_at_secs:").then_some(trimmed)
        })
        .collect();
    let mut expected_secs: Vec<String> = rows
        .iter()
        .map(|(_, _, unix_ms)| format!("agreed_at_secs: {}", unix_ms / 1_000))
        .collect();
    saved_secs.sort_unstable();
    expected_secs.sort_unstable();
    assert_eq!(saved_secs, expected_secs, "{shifted_text}");
    // Final reload of the OUTPUT as of the shifted wall time: the rows
    // are unchanged.
    let reloaded = persist::load(&output_path, FP, W + SHIFT_MS + K).expect("valid reload");
    assert_eq!(reloaded, rows);
    // Both temp targets are cleaned up.
    std::fs::remove_file(&input_path).expect("cleanup input");
    std::fs::remove_file(&output_path).expect("cleanup output");
    std::fs::remove_dir_all(dir).expect("cleanup");
}

// ---------------------------------------------------------------------------
// Loader nesting-depth guard (moved from `persist/file.rs`, which sat at
// its per-file line bound): the pre-deserialization structural bound on
// the REAL `ktav::parse` `Value` tree.
// ---------------------------------------------------------------------------

use crate::startup::preflight::resolve::persist::file::parse_within_depth_bound;

#[test]
fn nesting_beyond_the_bound_is_invalid_format() {
    // Mutation caught: `extra` is an UNKNOWN field serde silently
    // ignores, so WITHOUT the pre-deserialization depth gate this
    // depth-3 document (root, extra array, x object, y object) would
    // parse; the guard alone rejects it with the redacted fixed class
    // BEFORE the deserializer runs. Each rejected body is FIRST proven
    // to be a parseable ktav document, so the guard — not the parser —
    // is what rejects it.
    let deep = "version: 1\nfingerprint: 7\nentries: \
         [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1}]\n\
         extra: [{x: {y: 1}}]\n";
    assert!(ktav::parse(deep).is_ok(), "deep body must parse");
    assert_eq!(
        parse_within_depth_bound(deep),
        Err(persist::CacheIoStatus::InvalidFormat)
    );
    // A dotted key INSIDE an entry map (map depth 2 + the merged key
    // tables `x` at 3) is beyond the bound with zero extra brackets.
    let dotted = "version: 1\nfingerprint: 7\nentries: \
         [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1, x.y: 2}]\n";
    assert!(ktav::parse(dotted).is_ok(), "dotted body must parse");
    assert_eq!(
        parse_within_depth_bound(dotted),
        Err(persist::CacheIoStatus::InvalidFormat)
    );
    // Boundary sanity: the same base document plus an exactly-depth-2
    // unknown `extra` array parses AND passes the guard (the guard
    // rejects only nesting beyond the bound of 2).
    let ok_body = "version: 1\nfingerprint: 7\nentries: \
         [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1}]\n\
         extra: [{y: 1}]\n";
    assert!(ktav::parse(ok_body).is_ok());
    assert!(parse_within_depth_bound(ok_body).is_ok());
}

#[test]
fn depth_is_measured_on_the_parsed_ktav_structure_not_delimiters() {
    // The stated limit is structural depth 2: document root = 0, the
    // `entries` array = 1, entry maps = 2. The guard walks the REAL
    // `ktav::parse` tree (dotted keys merge into nested objects; scalar
    // leaves, quoted strings, raw `key::` bodies, and comment text
    // contribute nothing), so:
    // … a dotted key landing exactly AT the limit is accepted …
    assert!(ktav::parse("version: 1\na.b.c: 1\n").is_ok());
    assert!(parse_within_depth_bound("version: 1\na.b.c: 1\n").is_ok());
    assert!(ktav::parse("a: {b: {c: 1}}\n").is_ok());
    assert!(parse_within_depth_bound("a: {b: {c: 1}}\n").is_ok());
    // … one level past it is rejected, via either mechanism …
    assert!(ktav::parse("a: {b: {c: {d: 1}}}\n").is_ok());
    assert_eq!(
        parse_within_depth_bound("a: {b: {c: {d: 1}}}\n"),
        Err(persist::CacheIoStatus::InvalidFormat)
    );
    assert!(ktav::parse("extra.foo.bar: {leaf: 1}\n").is_ok());
    assert_eq!(
        parse_within_depth_bound("extra.foo.bar: {leaf: 1}\n"),
        Err(persist::CacheIoStatus::InvalidFormat)
    );
    // Sibling dotted keys never accumulate: many depth-2 dotted keys in
    // a row stay legal.
    assert!(parse_within_depth_bound("a.b: 1\nc.d: 1\ne.f: 1\n").is_ok());
    // The schema's own shape parses exactly at the bound.
    let schema = "version: 1\nfingerprint: 7\nentries: \
         [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1}]\n";
    assert!(ktav::parse(schema).is_ok());
    assert!(parse_within_depth_bound(schema).is_ok());
    // Dots in VALUE position are scalar content (`a.test`, `9.9.9.9`),
    // brackets inside a QUOTED scalar are literal text, and comment text
    // never alters the parsed structure either.
    assert!(parse_within_depth_bound("version: a.test\n").is_ok());
    assert!(parse_within_depth_bound("note: \"[x]\"\n").is_ok());
    // PLAIN (unquoted) scalar leaves on SEPARATE MULTILINE nested block
    // objects. Per the vendored ktav 0.8.1 grammar (§ 5.2), a value that
    // does not start with `{` / `[` falls through to the rule-15 String
    // leaf, and a pair line ending in a lone `{` (`a: {`) opens a block
    // object closed by a bare `}` line — nesting WITHOUT any inline
    // brackets. (A mid-scalar bracket fixture like `a: {b: x[y]}` is
    // INVALID here: the vendored `midvalue_braces.rs` fixtures prove a
    // crossed `]` inside an inline compound body is UnterminatedInline-
    // Compound, not scalar text.) The guard counts OBJECTS and arrays only
    // (root = 0, `a` = 1, `b` = 2): objects at levels 0 to 2 are the bound,
    // a scalar leaf never adds a level.
    let nested = "a: {\n  b: {\n    c: x[y] plain unquoted scalar\n  }\n}\n";
    assert!(ktav::parse(nested).is_ok(), "nested body must parse");
    assert!(parse_within_depth_bound(nested).is_ok());
    // The companion fixture one object level deeper parses as a legal ktav
    // document (root = 0, `a` = 1, `b` = 2, `c` = 3) but its third nested
    // object exceeds the bound of 2: the GUARD rejects it, not the parser.
    let deeper = "a: {\n  b: {\n    c: {\n      d: x[y] plain unquoted scalar\n    }\n  }\n}\n";
    assert!(ktav::parse(deeper).is_ok(), "deeper body must parse");
    assert_eq!(
        parse_within_depth_bound(deeper),
        Err(persist::CacheIoStatus::InvalidFormat)
    );
    assert!(parse_within_depth_bound("note:: [x] }\n").is_ok());
    assert!(parse_within_depth_bound("version: 1\n## ]\n## [\n").is_ok());
    assert!(parse_within_depth_bound("version: \"a.b.c\"\n").is_ok());
    assert!(parse_within_depth_bound("version: \"quote \\\" then a.b.c dots\"\n").is_ok());
    // A plain one-level table is fine; only the third level rejects.
    assert!(parse_within_depth_bound("a: {b: 1}\n").is_ok());
    // A parse failure is ALSO the fixed redacted class (never silently
    // folded into "not too deep"): the oracle distinguishes the two by
    // proving the parse itself fails first.
    let broken = "version: 1\nentries: [";
    assert!(ktav::parse(broken).is_err());
    assert_eq!(
        parse_within_depth_bound(broken),
        Err(persist::CacheIoStatus::InvalidFormat)
    );
    // (The `BOUND` alias above pins the persisted entry cap this module's
    // relocated cache tests were written against.)
    assert_eq!(BOUND, 16);
}
