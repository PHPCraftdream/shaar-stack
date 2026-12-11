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
    /// Live pair acceptance time: the sole basis of the one-week fresh hit.
    agreed_at_ms: u64,
    /// Absolute expiry of the AGREED DNS TTL, kept separate from the one-week
    /// application freshness so a fresh hit never reports weekly freshness
    /// (or an extended TTL) through `VerifiedAddress.ttl_secs`.
    ttl_expiry_ms: u64,
}

/// The bounded positive cache keyed by queried name.
pub(super) struct AnswerCache {
    entries: HashMap<String, Entry>,
}

impl AnswerCache {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// The fresh cached answer for `name` with its remaining DNS TTL seconds.
    /// Freshness is decided ONLY by `agreed_at_ms` (one week); the reported
    /// seconds are the agreed DNS TTL countdown, which may be `0` once that
    /// TTL has expired while the application-fresh hit still stands.
    pub(super) fn get(&self, name: &str, now_ms: u64) -> Option<(Ipv4Addr, u32)> {
        let entry = self.entries.get(name)?;
        let age_ms = now_ms.saturating_sub(entry.agreed_at_ms);
        if age_ms >= FRESH_SECS * 1_000 {
            return None;
        }
        let ttl_remaining_secs = entry.ttl_expiry_ms.saturating_sub(now_ms) / 1_000;
        let secs = u32::try_from(ttl_remaining_secs).unwrap_or(u32::MAX);
        Some((entry.address, secs))
    }

    /// Snapshot an entry without changing it, including after fresh expiry.
    pub(super) fn snapshot(&self, name: &str) -> Option<(Ipv4Addr, u64)> {
        let entry = self.entries.get(name)?;
        Some((entry.address, entry.agreed_at_ms))
    }

    /// Whether the entry still matches a previously captured snapshot.
    pub(super) fn matches_snapshot(
        &self,
        name: &str,
        address: Ipv4Addr,
        agreed_at_ms: u64,
    ) -> bool {
        self.entries
            .get(name)
            .is_some_and(|entry| entry.address == address && entry.agreed_at_ms == agreed_at_ms)
    }

    /// Insert an agreed positive answer; a zero TTL is never cached.
    pub(super) fn insert(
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

    /// Drop the entry with the earliest DNS TTL expiry (prior eviction
    /// policy), ties broken arbitrarily by the map. `agreed_at_ms` stays
    /// reserved for age/freshness and stale fallback decisions only.
    fn evict_one(&mut self) {
        let soonest = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.ttl_expiry_ms)
            .map(|(name, _)| name.clone());
        if let Some(name) = soonest {
            self.entries.remove(&name);
        }
    }

    /// Drop every cached answer (network-generation bump).
    pub(super) fn clear(&mut self) {
        self.entries.clear();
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
}
