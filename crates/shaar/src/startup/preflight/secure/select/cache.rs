//! Bounded cache of agreed positive answers only.
//!
//! At most 16 names, fresh for seven days from agreement, and everything is
//! dropped on a network-generation bump.

use std::collections::HashMap;
use std::net::Ipv4Addr;

/// Maximum cached names.
const MAX_ENTRIES: usize = 16;
/// Fresh cache lifetime in seconds from live pair acceptance.
pub(super) const FRESH_SECS: u64 = 604_800;
/// Maximum stale-if-error age in milliseconds.
pub(super) const MAX_STALE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
/// Agreed verified TTL ceiling, retained for witness validation.
pub(super) const MAX_TTL_SECS: u32 = 300;

/// One cached positive answer.
#[derive(Clone, Copy)]
struct Entry {
    address: Ipv4Addr,
    /// SIGNED agreement coordinate against the engine clock: live agreements
    /// are non-negative, but an IMPORTED snapshot entry can sit BEFORE the
    /// clock's zero (a 31-day-old agreement restored into a process whose
    /// uptime is 0), so its true age must stay representable — never clamped
    /// to zero.
    agreed_at_ms: i128,
    /// Absolute expiry of the AGREED DNS TTL, kept separate from the one-week
    /// application freshness so a fresh hit never reports weekly freshness
    /// (or an extended TTL) through `VerifiedAddress.ttl_secs`.
    ttl_expiry_ms: i128,
    /// The persisted Unix agreement SECONDS of an IMPORTED entry, stored
    /// verbatim and re-exported UNCHANGED on every future export — whatever
    /// the wall-minus-monotonic offset does between import and export.
    /// `None` for live agreements, which rebase at export time.
    saved_unix_secs: Option<u64>,
}

/// The bounded positive cache keyed by queried name. Visibility reaches the
/// whole preflight subtree: the engine restores persisted entries into this
/// SAME cache (never a second adapter-side copy) and the persistence layer's
/// tests exercise its exact boundary semantics.
pub(in crate::startup::preflight) struct AnswerCache {
    entries: HashMap<String, Entry>,
}

impl AnswerCache {
    pub(in crate::startup::preflight) fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// The fresh cached answer for `name` with its remaining DNS TTL seconds.
    /// Freshness is decided ONLY by the signed age from `agreed_at_ms` (one
    /// week); the reported seconds are the agreed DNS TTL countdown, which
    /// may be `0` once that TTL has expired while the application-fresh hit
    /// still stands. A negative age (agreement in the clock's future) fails
    /// closed.
    pub(in crate::startup::preflight) fn get(
        &self,
        name: &str,
        now_ms: u64,
    ) -> Option<(Ipv4Addr, u32)> {
        let entry = self.entries.get(name)?;
        let now = i128::from(now_ms);
        // Signed age: an imported entry older than the clock's zero keeps its
        // TRUE age here instead of clamping to it.
        let age_ms = now - entry.agreed_at_ms;
        if age_ms < 0 || age_ms >= i128::from(FRESH_SECS) * 1_000 {
            return None;
        }
        let ttl_remaining_secs = (entry.ttl_expiry_ms - now).max(0) / 1_000;
        let secs = u32::try_from(ttl_remaining_secs).unwrap_or(u32::MAX);
        Some((entry.address, secs))
    }

    /// Snapshot an entry without changing it, including after fresh expiry.
    /// The engine's stale-if-error publication path measures the age from
    /// exactly this ORIGINAL (signed) agreement coordinate.
    pub(in crate::startup::preflight) fn snapshot(&self, name: &str) -> Option<(Ipv4Addr, i128)> {
        let entry = self.entries.get(name)?;
        Some((entry.address, entry.agreed_at_ms))
    }

    /// Whether the entry still matches a previously captured snapshot.
    pub(super) fn matches_snapshot(
        &self,
        name: &str,
        address: Ipv4Addr,
        agreed_at_ms: i128,
    ) -> bool {
        self.entries
            .get(name)
            .is_some_and(|entry| entry.address == address && entry.agreed_at_ms == agreed_at_ms)
    }

    /// Insert an agreed positive answer; a zero TTL is never cached.
    pub(in crate::startup::preflight) fn insert(
        &mut self,
        name: &str,
        address: Ipv4Addr,
        ttl_secs: u32,
        agreed_at_ms: u64,
    ) {
        if ttl_secs == 0 {
            return;
        }
        let capped_secs = ttl_secs.min(MAX_TTL_SECS);
        // Checked overflow: an extreme agreement timestamp fails closed, so
        // the entry is never cached (same contract as the prior expiry math).
        let Some(ttl_expiry_ms) = agreed_at_ms.checked_add(u64::from(capped_secs) * 1_000) else {
            return;
        };
        self.store(
            name,
            address,
            i128::from(agreed_at_ms),
            i128::from(ttl_expiry_ms),
            None,
        );
    }

    /// The ONE explicit conversion path from a VALIDATED persisted row's
    /// `u64` Unix-millisecond timestamp to the ENGINE cache's signed `i128`
    /// coordinate: the row enters the cache here, rebased by the
    /// wall-minus-monotonic offset captured at import, and nowhere else.
    /// A negative result is legitimate: an entry agreed before the clock's
    /// zero keeps its true (signed) age.
    fn engine_coordinate(unix_agreed_ms: u64, offset_ms: i128) -> i128 {
        i128::from(unix_agreed_ms) - offset_ms
    }

    /// The wall-minus-monotonic offset (Unix now minus engine now), sampled
    /// ONCE per import and ONCE per export batch: every row of the batch
    /// converts through the SAME value.
    fn wall_minus_monotonic_offset(unix_now_ms: u64, engine_now_ms: u64) -> i128 {
        i128::from(unix_now_ms.saturating_sub(engine_now_ms))
    }

    /// Bounded insertion shared by live agreements and restored entries.
    fn store(
        &mut self,
        name: &str,
        address: Ipv4Addr,
        agreed_at_ms: i128,
        ttl_expiry_ms: i128,
        saved_unix_secs: Option<u64>,
    ) {
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(name) {
            self.evict_one();
        }
        self.entries.insert(
            name.to_owned(),
            Entry {
                address,
                agreed_at_ms,
                ttl_expiry_ms,
                saved_unix_secs,
            },
        );
    }

    /// Drop one entry at the cache cap: ALWAYS B1's original policy — the
    /// entry with the SOONEST DNS-TTL expiry goes first, for live caches
    /// and imported-into caches alike (there is NO persistent eviction
    /// state; the import's oldest-first ordering lives only inside the
    /// import, and the export's newest-16 truncation lives only inside the
    /// export).
    fn evict_one(&mut self) {
        let victim = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.ttl_expiry_ms)
            .map(|(name, _)| name.clone());
        if let Some(name) = victim {
            self.entries.remove(&name);
        }
    }

    /// Drop every cached answer (network-generation bump).
    pub(in crate::startup::preflight) fn clear(&mut self) {
        self.entries.clear();
    }

    /// Export entries for persistence as persisted Unix-millisecond rows.
    /// The wall-minus-monotonic offset is sampled ONCE per export batch and
    /// every LIVE entry rebases through that single value; IMPORTED entries
    /// skip the rebase entirely and export their SAVED original Unix
    /// seconds VERBATIM — an offset that drifted between import and export
    /// never moves them. When there are more than [`MAX_ENTRIES`] rows, the
    /// entries with the OLDEST Unix agreement times are dropped first (the
    /// newest 16 agreements survive); this ordering lives ONLY here, never
    /// as cache state. The agreed DNS TTL is deliberately NOT exported: the
    /// persisted schema's approved field set is version, catalog
    /// fingerprint, canonical name, public IPv4, and Unix agreement seconds
    /// only, so a reload cannot reproduce the TTL countdown and uses the
    /// capped maximum instead (documented reload gap).
    pub(in crate::startup::preflight) fn export(
        &self,
        unix_now_ms: u64,
        engine_now_ms: u64,
    ) -> Vec<(String, Ipv4Addr, u64)> {
        let offset = Self::wall_minus_monotonic_offset(unix_now_ms, engine_now_ms);
        let mut rows: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(name, entry)| {
                let unix_ms = match entry.saved_unix_secs {
                    Some(secs) => secs.checked_mul(1_000)?,
                    None => u64::try_from(entry.agreed_at_ms + offset).ok()?,
                };
                Some((name.clone(), entry.address, unix_ms))
            })
            .collect();
        // Stable sort oldest-first, then drop from the front until bound.
        rows.sort_by_key(|(_, _, unix_ms)| *unix_ms);
        if rows.len() > MAX_ENTRIES {
            rows.drain(..rows.len() - MAX_ENTRIES);
        }
        rows
    }

    /// Import persisted entries. The rows enter through the ONE explicit
    /// conversion path ([`AnswerCache::engine_coordinate`]): each engine
    /// coordinate preserves the row's true age (SIGNED, so a snapshot entry
    /// older than the clock's zero — a true age of 31 days against uptime 0
    /// — is neither fresh nor clamped) and its ORIGINAL Unix seconds are
    /// stored verbatim inside the entry for every future export. The DNS
    /// TTL is not a persisted field, so the reported countdown restarts
    /// from the capped maximum (documented reload gap). The import itself
    /// sorts OLDEST-FIRST and keeps only the NEWEST [`MAX_ENTRIES`]
    /// agreements before insertion; this ordering exists ONLY inside the
    /// import — the cache's own eviction stays B1's soonest-TTL-expiry,
    /// exactly like a never-imported cache, and an empty import changes
    /// nothing at all.
    pub(in crate::startup::preflight) fn restore(
        &mut self,
        entries: Vec<(String, Ipv4Addr, u64)>,
        unix_now_ms: u64,
        engine_now_ms: u64,
    ) {
        if entries.is_empty() {
            return;
        }
        let offset = Self::wall_minus_monotonic_offset(unix_now_ms, engine_now_ms);
        // Import-only ordering: oldest agreements first, newest
        // `MAX_ENTRIES` kept. Never a cache-wide eviction policy.
        let mut rows = entries;
        rows.sort_by_key(|(_, _, agreed_unix_ms)| *agreed_unix_ms);
        if rows.len() > MAX_ENTRIES {
            rows.drain(..rows.len() - MAX_ENTRIES);
        }
        for (name, address, agreed_unix_ms) in rows {
            let agreed_at_ms = Self::engine_coordinate(agreed_unix_ms, offset);
            let Some(ttl_expiry_ms) = agreed_at_ms.checked_add(i128::from(MAX_TTL_SECS) * 1_000)
            else {
                continue;
            };
            // The persisted Unix SECONDS are kept verbatim (floor of the
            // persisted milliseconds); `u64` division cannot overflow.
            let saved_unix_secs = Some(agreed_unix_ms / 1_000);
            self.store(&name, address, agreed_at_ms, ttl_expiry_ms, saved_unix_secs);
        }
    }
}

#[cfg(test)]
mod tests {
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
        cache.insert("late.test", Ipv4Addr::new(9, 9, 9, 9), 1, 0);
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(cache.get("late.test", 0).is_some());
        cache.clear();
        assert!(cache.get("late.test", 0).is_none());
    }

    #[test]
    fn b1_survivor_the_newest_small_ttl_entry_is_evicted_even_after_a_nonempty_restore() {
        // B1 survivor regression: the cache's OWN eviction is ALWAYS B1's
        // soonest-DNS-TTL-expiry — including AFTER a non-empty import: the
        // newest-small-TTL entry (soonest absolute expiry) is the import's
        // cap-insert victim, and later live inserts evict by the same
        // policy. Imported oldest-first selection happens ONLY inside the
        // import; no persistent eviction state exists.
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
        // Non-empty import at the cap: B1 eviction picks `new.test`, NOT an
        // older agreement (the removed oldest-agreement policy would have
        // spared it and dropped `old0.test` instead).
        cache.restore(
            vec![("imp.test".to_owned(), Ipv4Addr::new(8, 8, 8, 8), 292_000)],
            292_000,
            292_000,
        );
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(cache.snapshot("new.test").is_none());
        assert!(cache.snapshot("imp.test").is_some());
        let old_survivors = (0..(MAX_ENTRIES - 1) as u8)
            .filter(|index| cache.snapshot(&format!("old{index}.test")).is_some())
            .count();
        assert_eq!(old_survivors, MAX_ENTRIES - 1);
        // The eviction policy did NOT change after the import: a later cap
        // insert still evicts the soonest expiry (an `old` entry at 300_000),
        // and both the imported entry and the new agreement survive.
        cache.insert("late.test", Ipv4Addr::new(9, 9, 9, 2), 300, 293_000);
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(cache.snapshot("late.test").is_some());
        assert!(cache.snapshot("imp.test").is_some());
        // The imported entry exports its SAVED original Unix seconds.
        let exported = cache.export(292_000, 292_000);
        assert!(exported.contains(&("imp.test".to_owned(), Ipv4Addr::new(8, 8, 8, 8), 292_000)));
    }

    #[test]
    fn import_keeps_only_the_newest_agreements_before_insertion() {
        // The import's oldest-first sort and newest-16 truncation live only
        // inside the import: a snapshot longer than the bound loses its
        // OLDEST agreements during the import itself, and the cache's own
        // eviction stays B1's soonest-TTL-expiry afterwards.
        let mut cache = AnswerCache::new();
        let entries: Vec<_> = (0..MAX_ENTRIES as u64 + 2)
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
        assert_eq!(cache.entries.len(), MAX_ENTRIES - 1);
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

// The reload/import boundary tests that lived here (the ktav round-trip,
// verbatim-seconds, and restart-serialization oracles over the ENGINE's
// own `AnswerCache`, relocated once already from `engine/attempt.rs`)
// moved again to `persist/restore_tests.rs`, declared by
// `select/tests/mod.rs` via `#[path]`: this file sat over its line bound
// and the `persist` directory had the free entries.
}
