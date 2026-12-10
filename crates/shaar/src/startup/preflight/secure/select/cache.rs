//! Bounded cache of agreed positive answers only.
//!
//! At most 16 names, TTL is the smaller of the agreeing answers' TTLs capped
//! at 5 minutes, a zero TTL never enters the cache, and everything is dropped
//! on a network-generation bump.

use std::collections::HashMap;
use std::net::Ipv4Addr;

/// Maximum cached names.
const MAX_ENTRIES: usize = 16;
/// Cached TTL ceiling in seconds; the agreed verified TTL uses the same cap.
pub(super) const MAX_TTL_SECS: u32 = 300;

/// One cached positive answer.
#[derive(Clone, Copy)]
struct Entry {
    address: Ipv4Addr,
    expires_ms: u64,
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

    /// The fresh cached answer for `name`, with its remaining whole seconds.
    pub(super) fn get(&self, name: &str, now_ms: u64) -> Option<(Ipv4Addr, u32)> {
        let entry = self.entries.get(name)?;
        if entry.expires_ms <= now_ms {
            return None;
        }
        let remaining = entry.expires_ms - now_ms;
        if remaining < 1_000 {
            return None;
        }
        let secs = u32::try_from(remaining / 1000).unwrap_or(u32::MAX);
        Some((entry.address, secs))
    }

    /// Insert an agreed positive answer; a zero TTL is never cached.
    pub(super) fn insert(&mut self, name: &str, address: Ipv4Addr, ttl_secs: u32, now_ms: u64) {
        if ttl_secs == 0 {
            return;
        }
        let Some(expires_ms) = now_ms.checked_add(u64::from(ttl_secs.min(MAX_TTL_SECS)) * 1000)
        else {
            return;
        };
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(name) {
            self.evict_one();
        }
        self.entries.insert(
            name.to_owned(),
            Entry {
                address,
                expires_ms,
            },
        );
    }

    /// Drop the entry expiring soonest, ties broken arbitrarily by the map.
    fn evict_one(&mut self) {
        let soonest = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.expires_ms)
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
    fn subsecond_remaining_ttl_is_not_a_cache_hit() {
        let mut cache = AnswerCache::new();
        cache.insert(NAME, Ipv4Addr::new(1, 2, 3, 4), 1, 10_000);
        assert!(cache.get(NAME, 10_001).is_none());
        assert!(cache.get(NAME, 10_999).is_none());
    }

    #[test]
    fn expiration_overflow_fails_closed_without_inserting() {
        let mut cache = AnswerCache::new();
        cache.insert(NAME, Ipv4Addr::new(1, 2, 3, 4), 1, u64::MAX - 500);
        assert!(cache.entries.is_empty());
        assert!(cache.get(NAME, u64::MAX - 500).is_none());
    }

    #[test]
    fn expiry_and_remaining_ttl_are_bounded() {
        let mut cache = AnswerCache::new();
        cache.insert(NAME, Ipv4Addr::new(1, 2, 3, 4), 400, 1_000);
        assert_eq!(
            cache.get(NAME, 1_000),
            Some((Ipv4Addr::new(1, 2, 3, 4), 300))
        );
        assert!(cache.get(NAME, 300_000).is_some());
        assert!(cache.get(NAME, 301_000).is_none());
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
