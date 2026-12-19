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

// The unit tests of this cache live in the sibling `tests.rs` (`#[cfg(test)]
// mod tests`); the reload/import boundary oracles over the ENGINE cache were
// relocated to `persist/restore_tests.rs`, declared by `preflight/persist/
// mod.rs` under `#[cfg(test)]`.
#[cfg(test)]
mod tests;

// Wider than the select subtree ONLY so `resolve.rs` can re-export the
// writer's crate-level last-role drain entry; nothing else escapes.
pub(in crate::startup::preflight) mod program;
