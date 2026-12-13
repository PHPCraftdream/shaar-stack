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
}

/// Eviction policy of one cache instance. The B1 default (`new`) — and the
/// STEADY STATE of a cache with NO imported snapshot — expires the SOONEST
/// DNS-TTL expiry. A NON-EMPTY imported snapshot flips the instance to the
/// persisted oldest-agreement order inside [`AnswerCache::restore`] and KEEPS
/// it for the lifetime of that cache, so a reload never discards the newest
/// agreement — neither during the import itself nor on any later cap insert
/// (a new tiny-TTL agreement must never be evicted before an older one).
/// An empty import changes nothing: no snapshot preserves B1 exactly.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Eviction {
    TtlExpiry,
    OldestAgreement,
}

/// The bounded positive cache keyed by queried name. Visibility reaches the
/// whole preflight subtree: the engine restores persisted entries into this
/// SAME cache (never a second adapter-side copy) and the persistence layer's
/// tests exercise its exact boundary semantics.
pub(in crate::startup::preflight) struct AnswerCache {
    entries: HashMap<String, Entry>,
    eviction: Eviction,
}

impl AnswerCache {
    pub(in crate::startup::preflight) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            eviction: Eviction::TtlExpiry,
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
        self.store(name, address, i128::from(agreed_at_ms), i128::from(ttl_expiry_ms));
    }

    /// Bounded insertion shared by live agreements and restored entries.
    fn store(&mut self, name: &str, address: Ipv4Addr, agreed_at_ms: i128, ttl_expiry_ms: i128) {
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(name) {
            self.evict_one();
        }
        self.entries.insert(
            name.to_owned(),
            Entry {
                address,
                agreed_at_ms,
                ttl_expiry_ms,
            },
        );
    }

    /// Drop one entry at the cache cap, by the instance's policy: the B1
    /// default expires the SOONEST DNS-TTL expiry; the persisted-snapshot
    /// policy drops the OLDEST AGREEMENT first, ties broken by the soonest
    /// DNS TTL expiry so equal-age entries stay deterministic. Under the
    /// persisted policy the key is deliberately NOT the bare TTL expiry: a
    /// NEW agreement can carry a tiny DNS TTL whose absolute expiry is
    /// earlier than an OLD agreement's capped expiry, and expiring by TTL
    /// alone would discard the newest agreement data (exactly what persisted
    /// snapshots must not lose). `agreed_at_ms` stays reserved for
    /// age/freshness and stale decisions only; this is eviction policy, not
    /// freshness.
    fn evict_one(&mut self) {
        let victim = match self.eviction {
            Eviction::TtlExpiry => self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.ttl_expiry_ms),
            Eviction::OldestAgreement => self
                .entries
                .iter()
                .min_by_key(|(_, entry)| (entry.agreed_at_ms, entry.ttl_expiry_ms)),
        }
        .map(|(name, _)| name.clone());
        if let Some(name) = victim {
            self.entries.remove(&name);
        }
    }

    /// Drop every cached answer (network-generation bump).
    pub(in crate::startup::preflight) fn clear(&mut self) {
        self.entries.clear();
    }

    /// Export every entry for persistence: (name, address, live agreement
    /// time in ENGINE-clock milliseconds — the engine's export entry point
    /// rebases this onto Unix milliseconds before anything reaches disk).
    /// The coordinate is SIGNED: an imported entry older than the clock's
    /// zero exports back to its ORIGINAL Unix time through that rebasing.
    /// The agreed DNS TTL is deliberately NOT exported: the persisted
    /// schema's approved field set is version, catalog fingerprint,
    /// canonical name, public IPv4, and Unix agreement seconds only, so a
    /// reload cannot reproduce the TTL countdown and uses the capped
    /// maximum instead (documented reload gap).
    pub(in crate::startup::preflight) fn export(&self) -> Vec<(String, Ipv4Addr, i128)> {
        self.entries
            .iter()
            .map(|(name, entry)| (name.clone(), entry.address, entry.agreed_at_ms))
            .collect()
    }

    /// Restore persisted entries; each one goes through the same bounded
    /// insertion as a live agreement (the TTL-expiry overflow fails closed
    /// per entry) and keeps its ORIGINAL agreement time as a SIGNED
    /// coordinate, so the fresh window ends exactly where it would have
    /// ended without the restart — even when the entry predates the engine
    /// clock's zero (a true age of 31 days against uptime 0 is neither fresh
    /// nor clamped). The DNS TTL is not a persisted field, so the reported
    /// countdown restarts from the capped maximum (documented reload gap).
    /// An empty import (e.g. a missing or rejected snapshot file loaded by
    /// `load_cold`) changes nothing at all and the cache keeps B1's
    /// soonest-TTL-expiry eviction. A NON-EMPTY import applies the
    /// oldest-agreement eviction order while placing the snapshot entries
    /// (so the import itself never drops the newest agreement) and KEEPS
    /// that policy for the lifetime of this cache: every subsequent cap
    /// insert evicts the OLDEST AGREEMENT first, so a new tiny-TTL agreement
    /// can never be evicted before an older imported one.
    pub(in crate::startup::preflight) fn restore(
        &mut self,
        entries: Vec<(String, Ipv4Addr, i128)>,
    ) {
        if entries.is_empty() {
            return;
        }
        // The persisted policy stays ACTIVE after the import: a later live
        // insert at the cap must still preserve the newest agreement.
        self.eviction = Eviction::OldestAgreement;
        for (name, address, agreed_at_ms) in entries {
            let Some(ttl_expiry_ms) =
                agreed_at_ms.checked_add(i128::from(MAX_TTL_SECS) * 1_000)
            else {
                continue;
            };
            self.store(&name, address, agreed_at_ms, ttl_expiry_ms);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::startup::preflight::resolve::persist;

    /// Convert an engine-coordinate export into persisted Unix-millisecond
    /// `Exported` rows (what `Selector::export_persisted` does for the real
    /// flush); test-local, fail-closed per row.
    fn unix_exported(cache: &AnswerCache) -> Vec<persist::Exported> {
        cache
            .export()
            .into_iter()
            .filter_map(|(name, address, agreed)| {
                u64::try_from(agreed).ok().map(|ms| (name, address, ms))
            })
            .collect()
    }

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
    fn restore_evicts_by_oldest_agreement_and_keeps_it_for_live_inserts() {
        // Regression for the persisted-snapshot eviction loss: eviction
        // drops the OLDEST AGREEMENT — never a NEWER agreement whose tiny
        // DNS TTL merely has the soonest ABSOLUTE expiry (a NEW agreement
        // can carry a tiny DNS TTL whose absolute expiry is earlier than an
        // OLD agreement's capped expiry) — BOTH while placing an imported
        // snapshot at the cap AND on every later live insert of a cache
        // with a nonempty imported snapshot. `agreed_at_ms` stays reserved
        // for age/freshness and stale decisions only; this is eviction
        // policy, not freshness.
        let mut cache = AnswerCache::new();
        // The oldest agreement, with the FULL capped DNS TTL (late expiry).
        cache.insert("oldest.test", Ipv4Addr::new(1, 0, 0, 1), 300, 0);
        // A newer agreement with a one-second TTL: its expiry (1_000 +
        // 1_000) is the SOONEST absolute expiry in the cache.
        cache.insert("soonest.test", Ipv4Addr::new(2, 0, 0, 1), 1, 1_000);
        // Fill to the cap with mid-age agreements.
        for index in 0..(MAX_ENTRIES - 2) as u8 {
            cache.insert(
                &format!("mid{index}.test"),
                Ipv4Addr::new(3, index, 0, 1),
                300,
                2_000,
            );
        }
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        // Importing one snapshot entry at the cap evicts the OLDEST
        // AGREEMENT (`oldest.test`), not the soonest-expiry `soonest.test`.
        cache.restore(vec![("imp.test".to_owned(), Ipv4Addr::new(8, 8, 8, 8), 3_000)]);
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(cache.snapshot("oldest.test").is_none());
        assert!(cache.snapshot("soonest.test").is_some());
        assert!(cache.snapshot("imp.test").is_some());
        // The policy OUTLIVES the import: a cap-triggered LIVE insert in
        // the restored cache still evicts the OLDEST AGREEMENT
        // (`soonest.test`, agreed 1_000), NOT a newer agreement whose tiny
        // DNS TTL merely has the soonest absolute expiry. The NEWEST
        // agreement (`late.test`, agreed 304_000, one-second TTL — absolute
        // expiry 305_000) and the imported entry both SURVIVE.
        cache.insert("late.test", Ipv4Addr::new(9, 9, 9, 2), 1, 304_000);
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(cache.snapshot("soonest.test").is_none());
        assert!(cache.snapshot("late.test").is_some());
        assert!(cache.snapshot("imp.test").is_some());
        // The export retains the ORIGINAL snapshot data at its ORIGINAL
        // signed agreement coordinate.
        assert!(cache
            .export()
            .contains(&("imp.test".to_owned(), Ipv4Addr::new(8, 8, 8, 8), 3_000)));
    }

    #[test]
    fn empty_restore_keeps_b1_ttl_expiry_eviction() {
        // Regression for the missing-snapshot cold start: production
        // `load_cold` yields EMPTY entries, which still flow through
        // `restore_persisted` into `restore`. An empty import must NOT
        // activate the persisted oldest-agreement policy — only a non-empty
        // imported snapshot may — so this cache keeps B1's soonest-TTL-
        // expiry eviction exactly like the untouched `new()` default.
        let mut cache = AnswerCache::new();
        for index in 0..(MAX_ENTRIES - 1) as u8 {
            cache.insert(&format!("old{index}.test"), Ipv4Addr::new(index, 0, 0, 1), 300, 0);
        }
        // The newest agreement with the tiniest TTL has the SOONEST absolute
        // expiry (290_000 + 1_000 < 300_000).
        cache.insert("new.test", Ipv4Addr::new(9, 9, 9, 1), 1, 290_000);
        assert_eq!(cache.entries.len(), MAX_ENTRIES - 1);
        // Missing-snapshot path: an empty restore changes nothing.
        cache.restore(Vec::new());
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
            cache.insert(&format!("old{index}.test"), Ipv4Addr::new(index, 0, 0, 1), 300, 0);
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

    // Relocated from `engine/attempt.rs` (which sits at its file line bound):
    // reload-cache boundary tests over the ENGINE's own `AnswerCache`. The
    // exported live cache round-trips through the ktav document keeping its
    // ORIGINAL agreement time, so the fresh window ends exactly where it
    // would have without a restart. In-memory only: no filesystem, no timing.

    /// Fixed "now" for document validation (Unix ms); agreement timestamps
    /// at or before it are accepted, anything later rejects the document.
    const NOW_MS: u64 = 2_000_000_000_000;
    /// One week in milliseconds (the live fresh window).
    const WEEK_MS: u64 = 604_800_000;
    const FP: u64 = 9;

    #[test]
    fn reload_keeps_the_agreement_time_across_the_unix_seconds_boundary() {
        let mut live = AnswerCache::new();
        // Persistence truncates DOWN to whole Unix seconds, never rounds up.
        live.insert("a.test", Ipv4Addr::from([5, 5, 5, 5]), 60, 10_123_456);
        assert_eq!(
            live.snapshot("a.test"),
            Some((Ipv4Addr::from([5, 5, 5, 5]), 10_123_456))
        );
        let document = persist::format::Document::new(FP, &unix_exported(&live));
        // Mutation caught: stamping restored entries with the reload time
        // (or misconverting seconds/milliseconds) would break the exact
        // values below.
        let reloaded_entries =
            document.validated(FP, NOW_MS).expect("valid document");
        let mut reloaded = AnswerCache::new();
        reloaded.restore(reloaded_entries);
        // The sub-second remainder is dropped, everything else is identical.
        assert_eq!(
            reloaded.snapshot("a.test"),
            Some((Ipv4Addr::from([5, 5, 5, 5]), 10_123_000))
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
    fn restore_applies_the_same_invariants_as_a_live_agreement() {
        // Mutation caught: a restore that bypassed the bounded insertion
        // would admit TTL-expiry overflows a live agreement can't produce.
        let mut cache = AnswerCache::new();
        cache.restore(vec![
            ("good.test".to_owned(), Ipv4Addr::new(192, 0, 2, 2), 1_000_000),
            (
                "overflow.test".to_owned(),
                Ipv4Addr::new(192, 0, 2, 3),
                i128::MAX - 500,
            ),
        ]);
        // The overflowing TTL expiry fails closed per entry.
        assert_eq!(cache.snapshot("overflow.test"), None);
        // The good entry keeps its ORIGINAL agreement time.
        assert_eq!(
            cache.snapshot("good.test"),
            Some((Ipv4Addr::new(192, 0, 2, 2), 1_000_000))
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
        let exported = cache.export();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].0, "a.test");
        assert_eq!(exported[0].1, Ipv4Addr::from([5, 5, 5, 5]));
        assert_eq!(exported[0].2, 10_123_456);
        let document = persist::format::Document::new(FP, &unix_exported(&cache));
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
        // The persisted boundary of the snapshot, end to end in memory: a
        // signed coordinate imported at engine uptime 0 (an 8-day-old
        // snapshot, agreed before the engine clock's zero) is re-exported
        // through the ENGINE's `export_persisted` (the production flush
        // path), serialized through the real ktav `Document::new`,
        // validated back, restored into a fresh ENGINE cache, and still
        // carries the ORIGINAL Unix agreement seconds (`UNIX_NOW_MS - age`,
        // floored to whole seconds — trivially whole here, so the assert is
        // exact). A clamped rebase would have re-exported `UNIX_NOW_MS`
        // (age 0); no filesystem is needed to prove the serialization
        // boundary itself.
        use std::sync::Arc;

        use super::super::engine::{AttemptClient, Clock, Selector};
        use crate::startup::preflight::secure::transport::{Limits, WireError};
        use crate::startup::preflight::secure::wire::AnswerSet;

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
                _endpoint: &super::super::descriptor::EndpointDesc,
                _name: &str,
                _limits: Limits,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<AnswerSet, WireError>> + Send>,
            > {
                Box::pin(async { Err(WireError::Connect) })
            }
        }

        const UNIX_NOW_MS: u64 = 1_700_000_000_000;
        const AGE_MS: u64 = 8 * 24 * 60 * 60 * 1_000;
        let address = Ipv4Addr::new(5, 5, 5, 5);
        let selector =
            Selector::with_parts(Vec::new(), 0, Arc::new(ZeroClock), Arc::new(NoAttempts));
        // Import at uptime 0 with the ORIGINAL Unix agreement time; the
        // engine rebases it to a SIGNED coordinate below its clock's zero.
        selector.restore_persisted(
            vec![("a.test".to_owned(), address, UNIX_NOW_MS - AGE_MS)],
            UNIX_NOW_MS,
        );
        // Re-export, serialize through the real persisted document, and
        // validate it back at the fixed "now" (the agreement is before it).
        let exported = selector.export_persisted(UNIX_NOW_MS);
        let document = persist::format::Document::new(FP, &exported);
        let entries = document
            .clone()
            .validated(FP, UNIX_NOW_MS)
            .expect("valid document");
        // Exactly `UNIX_NOW - age` in whole seconds, serialized back as
        // milliseconds — no clamping, no stamping with the flush time.
        assert_eq!(
            entries,
            vec![("a.test".to_owned(), address, UNIX_NOW_MS - AGE_MS)]
        );
        // The validated rows restore into a fresh ENGINE cache with the
        // ORIGINAL signed agreement coordinate intact.
        let mut restored = AnswerCache::new();
        restored.restore(
            entries
                .into_iter()
                .map(|(name, address, agreed_at_ms)| (name, address, i128::from(agreed_at_ms)))
                .collect(),
        );
        assert_eq!(
            restored.snapshot("a.test"),
            Some((address, i128::from(UNIX_NOW_MS - AGE_MS)))
        );
    }
}
