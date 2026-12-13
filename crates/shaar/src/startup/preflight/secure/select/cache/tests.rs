//! Unit tests of the bounded agreed-positive cache (sibling `mod.rs`).
//! Moved verbatim from the former single-file `select/cache.rs`.
//!
use std::net::Ipv4Addr;

use super::*;

const NAME: &str = "peer.example.test";

#[test]
fn zero_ttl_is_never_cached() {
    let mut cache = AnswerCache::new();
    cache.insert(NAME, Ipv4Addr::new(1, 2, 3, 4), 0, 1_000);
    assert!(cache.entries.is_empty());
    assert!(cache.get(NAME, 1_000).is_none());
}

#[test]
fn agreement_age_is_exact_and_expired_entry_is_retained() {
    let mut cache = AnswerCache::new();
    let address = Ipv4Addr::new(1, 2, 3, 4);
    cache.insert(NAME, address, 60, 1_000);
    // DNS TTL countdown decays while the week-fresh hit stands.
    assert_eq!(cache.get(NAME, 1_000), Some((address, 60)));
    assert_eq!(cache.get(NAME, 31_000), Some((address, 30)));
    // At the old DNS TTL expiry the fresh hit reports TTL 0, not weekly
    // freshness; the entry is retained for stale-if-error until one week.
    assert_eq!(cache.get(NAME, 61_000), Some((address, 0)));
    assert_eq!(cache.snapshot(NAME), Some((address, 1_000)));
    assert!(cache.entries.contains_key(NAME));
    // One week from agreement: the fresh hit ends exactly at the boundary.
    assert_eq!(cache.get(NAME, 604_800_000), Some((address, 0)));
    assert!(cache.get(NAME, 604_801_000).is_none());
}

#[test]
fn ttl_is_capped_and_expiry_overflow_fails_closed() {
    let mut cache = AnswerCache::new();
    let address = Ipv4Addr::new(1, 2, 3, 4);
    // Agreed TTL above the ceiling is capped for the stored expiry.
    cache.insert(NAME, address, 400, 1_000);
    assert_eq!(cache.get(NAME, 1_000), Some((address, 300)));
    assert_eq!(cache.get(NAME, 301_000), Some((address, 0)));
    // Overflowing TTL expiry fails closed: in a FRESH cache the entry is
    // not inserted, so there is no hit and no panic.
    let mut overflow_cache = AnswerCache::new();
    overflow_cache.insert(NAME, address, 60, u64::MAX - 500);
    assert!(overflow_cache.entries.is_empty());
    assert!(overflow_cache.get(NAME, u64::MAX - 500).is_none());
}

#[test]
fn cache_is_bounded_and_clearable() {
    let mut cache = AnswerCache::new();
    for index in 0..MAX_ENTRIES as u8 {
        let name = format!("n{index}.test");
        cache.insert(&name, Ipv4Addr::new(index, 0, 0, 1), 60, 0);
    }
    cache.insert("late.test", Ipv4Addr::new(9, 9, 9, 9), 60, 1_000);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    assert!(cache.get("late.test", 1_000).is_some());
    cache.clear();
    assert!(cache.get("late.test", 1_000).is_none());
    // B1's soonest-DNS-TTL-expiry eviction survives `clear` too: the
    // refilled cap now carries DISTINCT agreement times as well as
    // distinct expiries, so the SOONEST-EXPIRY victim and the
    // OLDEST-AGREEMENT victim are DIFFERENT entries and the assertion
    // genuinely distinguishes the two policies. Entries `r0`..`r14`
    // agree at `index * 10_000` ms with TTL 300 (expiry `index * 10_000
    // + 300_000`, soonest `r0` at 300_000); `r15` agrees LATEST
    // (150_000) with TTL 1, so its ABSOLUTE expiry (151_000) is the
    // soonest of all. The cap insert (`after-clear.test`, agreement
    // 160_000, TTL 300, expiry 460_000) is later than every stored
    // expiry, so B1 evicts `r15` — the SOONEST expiry — while the
    // OLDEST agreement `r0` survives; an oldest-agreement mutation
    // would evict `r0` and spare `r15`, failing both assertions.
    for index in 0..MAX_ENTRIES as u8 {
        cache.insert(
            &format!("r{index}.test"),
            Ipv4Addr::new(index, 0, 0, 1),
            if index == 15 { 1 } else { 300 },
            u64::from(index) * 10_000,
        );
    }
    cache.insert("after-clear.test", Ipv4Addr::new(9, 9, 9, 9), 300, 160_000);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    assert!(cache.snapshot("r15.test").is_none());
    assert!(cache.snapshot("after-clear.test").is_some());
    assert!(cache.snapshot("r0.test").is_some());
}

#[test]
fn b1_survivor_the_newest_small_ttl_entry_is_evicted_even_after_a_nonempty_restore() {
    // B1 survivor regression: the cache's OWN eviction is ALWAYS B1's
    // soonest-DNS-TTL-expiry — including AFTER a non-empty import: the
    // newest-small-TTL entry (soonest absolute expiry) is the import's
    // cap-insert victim, and later live inserts evict by the same
    // policy — and BOTH cap inserts below distinguish B1 from an
    // oldest-agreement policy. Imported oldest-first selection happens
    // ONLY inside the import; no persistent eviction state exists.
    //
    // Hand-derived agreements and absolute TTL expiries (TTLs in
    // seconds, agreements in ms):
    //   old0: agreement      0, TTL 300 -> expiry 300_000
    //   old1: agreement    100, TTL 299 -> expiry 299_100
    //   old2..old14: agreement index*100, TTL 300 -> expiry
    //     index*100 + 300_000 (300_200 .. 301_400)
    //   new.test: agreement 290_000, TTL 1 -> expiry 291_000
    //   imp.test: imported row, Unix agreement 292_000; the import
    //     offset is zero here, so its capped-maximum expiry is
    //     292_000 + 300_000 = 592_000, later than every stored expiry.
    // Before the import `new.test` (291_000) is the UNIQUELY earliest
    // expiry and it is NOT the oldest agreement (`old0`, agreement 0,
    // is): the import's cap insert evicts `new.test` under B1 while an
    // oldest-agreement policy would evict `old0`. After the import the
    // earliest expiry is `old1` (299_100 — strictly between `new`'s
    // 291_000 and `old0`'s 300_000, so it is never a victim before
    // `new` is gone and becomes the B1 victim after), while `old0`
    // remains the oldest agreement: the LATER `late.test` cap insert
    // evicts `old1` under B1 but `old0` under oldest-agreement, so both
    // evictions genuinely pin the soonest-expiry policy.
    let mut cache = AnswerCache::new();
    for index in 0..(MAX_ENTRIES - 1) as u8 {
        cache.insert(
            &format!("old{index}.test"),
            Ipv4Addr::new(index, 0, 0, 1),
            if index == 1 { 299 } else { 300 },
            u64::from(index) * 100,
        );
    }
    // The NEWEST agreement with the tiniest TTL has the SOONEST absolute
    // expiry (290_000 + 1_000 < 299_100), while the OLDEST agreement is
    // `old0` (agreement 0, expiry 300_000): the two candidate victims
    // are DIFFERENT entries, so the assertion below genuinely pins B1.
    cache.insert("new.test", Ipv4Addr::new(9, 9, 9, 1), 1, 290_000);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    // Non-empty import at the cap: B1 eviction picks `new.test` (the
    // SOONEST expiry, and the NEWEST agreement), NOT the oldest
    // agreement `old0.test` (which an oldest-agreement policy would
    // have dropped instead).
    cache.restore(
        vec![("imp.test".to_owned(), Ipv4Addr::new(8, 8, 8, 8), 292_000)],
        292_000,
        292_000,
    );
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    assert!(cache.snapshot("new.test").is_none());
    assert!(cache.snapshot("imp.test").is_some());
    // The oldest-agreement victim candidate SURVIVED: the eviction was
    // soonest-expiry, not oldest-agreement.
    assert!(cache.snapshot("old0.test").is_some());
    // The eviction policy did NOT change after the import: a later cap
    // insert still evicts the soonest expiry — `old1.test` (299_100) —
    // while the oldest agreement `old0.test` (300_000) SURVIVES; an
    // oldest-agreement mutation would evict `old0` and spare `old1`,
    // failing the assertions below. The import itself is pinned to the
    // cap and never evicts.
    cache.insert("late.test", Ipv4Addr::new(9, 9, 9, 2), 300, 293_000);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    assert!(cache.snapshot("late.test").is_some());
    assert!(cache.snapshot("imp.test").is_some());
    assert!(cache.snapshot("old0.test").is_some());
    assert!(cache.snapshot("old1.test").is_none());
    let old_survivors = (0..(MAX_ENTRIES - 1) as u8)
        .filter(|index| cache.snapshot(&format!("old{index}.test")).is_some())
        .count();
    assert_eq!(old_survivors, MAX_ENTRIES - 2);
    // The imported entry exports its SAVED original Unix seconds.
    let exported = cache.export(292_000, 292_000);
    assert!(exported.contains(&("imp.test".to_owned(), Ipv4Addr::new(8, 8, 8, 8), 292_000)));
}

#[test]
fn import_keeps_only_the_newest_agreements_before_insertion() {
    // The import's oldest-first sort and newest-16 truncation live only
    // inside the import: a snapshot longer than the bound loses its
    // OLDEST agreements during the import itself, and the cache's own
    // eviction stays B1's soonest-TTL-expiry afterwards. The rows are
    // deliberately UNSORTED — the two oldest agreements (`n0`, `n1`)
    // come LAST — so a regression that lost the import's sort would
    // truncate by given order (dropping `n5`, `n0`) and fail BOTH the
    // `n0` absence and the `n5` presence assertions below.
    let mut cache = AnswerCache::new();
    let mut unsorted: Vec<u64> = (2..MAX_ENTRIES as u64 + 2).collect();
    unsorted.push(0);
    unsorted.push(1);
    let entries: Vec<_> = unsorted
        .into_iter()
        .map(|index| {
            (
                format!("n{index}.test"),
                Ipv4Addr::new(192, 0, 2, index as u8),
                1_000 + index,
            )
        })
        .collect();
    cache.restore(entries, 1_002, 1_002);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    // The two OLDEST snapshot agreements were dropped INSIDE the import.
    assert!(cache.snapshot("n0.test").is_none() && cache.snapshot("n1.test").is_none());
    assert!(cache.snapshot("n5.test").is_some());
    assert!(
        cache
            .snapshot(&format!("n{}.test", MAX_ENTRIES as u64 + 1))
            .is_some()
    );
    // Post-import eviction is untouched B1: the cap insert evicts the
    // soonest DNS-TTL expiry (the oldest kept agreement at 300_000),
    // never "the oldest agreement" as a policy.
    cache.insert("late.test", Ipv4Addr::new(9, 9, 9, 3), 1, 1_018);
    assert!(cache.snapshot("n2.test").is_none());
    assert!(cache.snapshot("late.test").is_some());
}

#[test]
fn imported_seconds_do_not_move_when_the_clock_offset_drifts_between_import_and_export() {
    // Regression for the offset-drift finding: the persisted Unix
    // agreement SECONDS live inside every imported entry and re-export
    // VERBATIM, so a wall-minus-monotonic offset that moves by 1_000 ms
    // between import and export never moves them (a rebase would shift
    // the export by exactly 1_000 — the caught mutation). Imported age
    // after uptime zero included: both rows sit BEFORE the clock's
    // zero; the 8-day row is past the fresh window, the 3-day row is a
    // fresh hit with the restarted TTL already elapsed.
    const UNIX_AT_IMPORT: u64 = 1_700_000_000_000;
    const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
    let address = Ipv4Addr::new(5, 5, 5, 5);
    let mut cache = AnswerCache::new();
    cache.restore(
        vec![
            (
                "stale.test".to_owned(),
                address,
                UNIX_AT_IMPORT - 8 * DAY_MS,
            ),
            (
                "fresh.test".to_owned(),
                address,
                UNIX_AT_IMPORT - 3 * DAY_MS,
            ),
        ],
        UNIX_AT_IMPORT,
        0,
    );
    // Ages after uptime zero: 8 days is NOT fresh, 3 days is — with the
    // restarted capped TTL already fully elapsed (0 whole seconds).
    assert_eq!(cache.get("stale.test", 0), None);
    assert_eq!(cache.get("fresh.test", 0), Some((address, 0)));
    assert_eq!(
        cache.snapshot("stale.test"),
        Some((address, -i128::from(8 * DAY_MS)))
    );
    // Export AFTER the offset moved by exactly 1_000 ms: the saved
    // agreement seconds do not move.
    let exported = cache.export(UNIX_AT_IMPORT + 1_000, 0);
    assert_eq!(
        exported,
        vec![
            (
                "stale.test".to_owned(),
                address,
                UNIX_AT_IMPORT - 8 * DAY_MS
            ),
            (
                "fresh.test".to_owned(),
                address,
                UNIX_AT_IMPORT - 3 * DAY_MS
            ),
        ]
    );
}

#[test]
fn empty_restore_keeps_b1_ttl_expiry_eviction() {
    // Regression for the missing-snapshot cold start: an empty import
    // (production `load_and_restore` on a missing/rejected file)
    // changes NOTHING — no snapshot preserves B1 exactly, including
    // its soonest-TTL-expiry eviction; no eviction state exists.
    let mut cache = AnswerCache::new();
    for index in 0..(MAX_ENTRIES - 1) as u8 {
        cache.insert(
            &format!("old{index}.test"),
            Ipv4Addr::new(index, 0, 0, 1),
            300,
            0,
        );
    }
    // The newest agreement with the tiniest TTL has the SOONEST absolute
    // expiry (290_000 + 1_000 < 300_000).
    cache.insert("new.test", Ipv4Addr::new(9, 9, 9, 1), 1, 290_000);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    // Missing-snapshot path: an empty restore changes nothing.
    cache.restore(Vec::new(), 0, 0);
    // The cap-triggered insert evicts the soonest expiry — `new.test` —
    // proving the B1 policy is still active, not oldest-agreement.
    cache.insert("latest.test", Ipv4Addr::new(9, 9, 9, 2), 60, 300_000);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    assert!(cache.snapshot("new.test").is_none());
    assert!(cache.snapshot("latest.test").is_some());
    let old_survivors = (0..(MAX_ENTRIES - 1) as u8)
        .filter(|index| cache.snapshot(&format!("old{index}.test")).is_some())
        .count();
    assert_eq!(old_survivors, MAX_ENTRIES - 1);
}

#[test]
fn default_b1_eviction_still_expires_by_the_soonest_ttl() {
    // The DEFAULT cache from `new()` keeps B1's original eviction policy:
    // the entry with the soonest DNS-TTL expiry is dropped first, even
    // when it is the NEWEST agreement (no snapshot was ever imported).
    let mut cache = AnswerCache::new();
    for index in 0..(MAX_ENTRIES - 1) as u8 {
        cache.insert(
            &format!("old{index}.test"),
            Ipv4Addr::new(index, 0, 0, 1),
            300,
            0,
        );
    }
    // Newest agreement, tiniest TTL: soonest ABSOLUTE expiry (290_000 +
    // 1_000 < 300_000).
    cache.insert("new.test", Ipv4Addr::new(9, 9, 9, 1), 1, 290_000);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    // The 16th insert (cap) evicts the soonest expiry — `new.test` —
    // exactly like B1's original min-TTL-expiry behavior.
    cache.insert("latest.test", Ipv4Addr::new(9, 9, 9, 2), 60, 300_000);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    assert!(cache.snapshot("new.test").is_none());
    assert!(cache.snapshot("latest.test").is_some());
    let old_survivors = (0..(MAX_ENTRIES - 1) as u8)
        .filter(|index| cache.snapshot(&format!("old{index}.test")).is_some())
        .count();
    assert_eq!(old_survivors, MAX_ENTRIES - 1);
}
