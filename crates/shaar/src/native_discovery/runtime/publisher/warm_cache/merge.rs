// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Pure merge of the persisted warm-start list with fresh live exports.
//!
//! `now` is ALWAYS an explicit argument; no clock is read anywhere in
//! this module. The merged list is newest-first (ties broken by ascending
//! address), deduplicated by address keeping the newest verification
//! time, policy-filtered, age-limited, and truncated to [`MAX_ENTRIES`].

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::time::Duration;

use super::policy::AddressPolicy;
use super::{MAX_AGE_SECS, MAX_ENTRIES, Stored};

/// One fresh live export: the endpoint and its age (how long ago it was
/// verified). A small LOCAL type: leaf B2 converts the n0 `WarmEndpoint`;
/// this module does NOT depend on the n0-mainline crate.
#[allow(dead_code)] // wired by leaf B2
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fresh {
    pub(crate) address: SocketAddrV4,
    pub(crate) age: Duration,
}

/// Merge `existing` (persisted, newest-first) with `fresh` (live exports)
/// as of `now_secs`. Per address the MAXIMUM verification time wins
/// (fresh time is `now_secs - age`, saturating). Entries stamped in the
/// future are dropped, entries older than [`MAX_AGE_SECS`] are dropped
/// (exactly at the bound is KEPT: strictly-greater comparison), and
/// policy-rejected addresses are dropped silently. The result is
/// newest-first with ascending-address ties, truncated to
/// [`MAX_ENTRIES`].
#[allow(dead_code)] // wired by leaf B2
pub(crate) fn merge(
    existing: &[Stored],
    fresh: &[Fresh],
    now_secs: u64,
    policy: AddressPolicy,
) -> Vec<Stored> {
    // Map keyed by address keeping the maximum verified_at_secs: start
    // with the persisted entries, then fold in the fresh exports.
    let mut best: HashMap<SocketAddrV4, u64> = HashMap::new();
    for stored in existing {
        let slot = best
            .entry(stored.address)
            .or_insert(stored.verified_at_secs);
        *slot = (*slot).max(stored.verified_at_secs);
    }
    for item in fresh {
        let verified_at = now_secs.saturating_sub(item.age.as_secs());
        let slot = best.entry(item.address).or_insert(verified_at);
        *slot = (*slot).max(verified_at);
    }
    let mut merged: Vec<Stored> = best
        .into_iter()
        .map(|(address, verified_at_secs)| Stored {
            address,
            verified_at_secs,
        })
        // Future-dated entries are invalid; older than MAX_AGE_SECS are
        // stale (exactly at the bound is kept). Overflow cannot happen:
        // verified_at_secs <= now_secs here by construction.
        .filter(|stored| {
            now_secs
                .checked_sub(stored.verified_at_secs)
                .is_some_and(|age| age <= MAX_AGE_SECS)
        })
        // Policy-rejected addresses are dropped silently (by address, so
        // a rejected address cannot survive through either source).
        .filter(|stored| policy.accepts(stored.address))
        .collect();
    // Newest first; ties broken deterministically by ascending address.
    merged.sort_by(|a, b| {
        b.verified_at_secs
            .cmp(&a.verified_at_secs)
            .then_with(|| a.address.cmp(&b.address))
    });
    merged.truncate(MAX_ENTRIES);
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const NOW: u64 = 2_000_000_000;
    const POLICY: AddressPolicy = AddressPolicy::PublicOnly;

    fn socket(octets: [u8; 4], port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::from(octets), port)
    }

    fn stored(octets: [u8; 4], port: u16, verified_at_secs: u64) -> Stored {
        Stored {
            address: socket(octets, port),
            verified_at_secs,
        }
    }

    fn fresh(octets: [u8; 4], port: u16, age_secs: u64) -> Fresh {
        Fresh {
            address: socket(octets, port),
            age: Duration::from_secs(age_secs),
        }
    }

    /// (m1) Exactly 7 days old is kept; one second older is dropped.
    #[test]
    fn age_boundary_exactly_max_is_kept_one_second_older_dropped() {
        let kept = merge(
            &[stored([93, 184, 216, 1], 6881, NOW - MAX_AGE_SECS)],
            &[],
            NOW,
            POLICY,
        );
        assert_eq!(
            kept,
            vec![stored([93, 184, 216, 1], 6881, NOW - MAX_AGE_SECS)]
        );
        let stale = merge(
            &[stored([93, 184, 216, 1], 6881, NOW - MAX_AGE_SECS - 1)],
            &[],
            NOW,
            POLICY,
        );
        assert!(stale.is_empty());
    }

    /// (m2) A future-dated existing entry is dropped.
    #[test]
    fn future_dated_existing_entry_is_dropped() {
        let merged = merge(
            &[stored([93, 184, 216, 1], 6881, NOW + 1)],
            &[],
            NOW,
            POLICY,
        );
        assert!(merged.is_empty());
    }

    /// (m3) A duplicate across existing+fresh keeps the newest time:
    /// fresh age 10 at now=N gives N-10, older than the existing N-5 —
    /// the existing (newer) time survives.
    #[test]
    fn duplicate_keeps_the_newest_verified_at() {
        let merged = merge(
            &[stored([93, 184, 216, 1], 6881, NOW - 5)],
            &[fresh([93, 184, 216, 1], 6881, 10)],
            NOW,
            POLICY,
        );
        assert_eq!(merged, vec![stored([93, 184, 216, 1], 6881, NOW - 5)]);
        // And the reverse: a fresher export wins over an older persisted one.
        let merged = merge(
            &[stored([93, 184, 216, 1], 6881, NOW - 100)],
            &[fresh([93, 184, 216, 1], 6881, 10)],
            NOW,
            POLICY,
        );
        assert_eq!(merged, vec![stored([93, 184, 216, 1], 6881, NOW - 10)]);
    }

    /// (m4) 17 valid distinct entries truncate to 16: the oldest drops;
    /// with a tie on the oldest time the LARGER address drops (ties sort
    /// ascending, truncation keeps the front).
    #[test]
    fn seventeen_entries_truncate_to_the_sixteen_newest() {
        // 16 entries at distinct times NOW-1..NOW-16, plus one extra
        // tied with the oldest at NOW-16 but a larger address.
        let mut existing: Vec<Stored> = (1..=MAX_ENTRIES)
            .map(|index| stored([93, 184, 216, index as u8], 6881, NOW - index as u64))
            .collect();
        // Entry 16 holds NOW-16 at 93.184.216.16; add 93.184.216.17 also at
        // NOW-16 (larger address, tied time) — one more than the cap.
        existing.push(stored([93, 184, 216, 17], 6881, NOW - 16));
        let merged = merge(&existing, &[], NOW, POLICY);
        assert_eq!(merged.len(), MAX_ENTRIES);
        // Newest first, ties ascending by address: .1.. .15 at their
        // times, then .16 (NOW-16); the larger address .17 at the tied
        // oldest time is truncated away.
        let expected: Vec<Stored> = (1..=15)
            .map(|index| stored([93, 184, 216, index as u8], 6881, NOW - index as u64))
            .chain(std::iter::once(stored([93, 184, 216, 16], 6881, NOW - 16)))
            .collect();
        assert_eq!(merged, expected);
    }

    /// (m5) Fresh age conversion: age 5 s at now=N gives exactly N-5;
    /// a huge age saturates: `now_secs.saturating_sub(u64::MAX)` gives 0,
    /// and the resulting entry is then dropped as stale
    /// (NOW - 0 > MAX_AGE_SECS) — the saturation is what is asserted.
    #[test]
    fn fresh_age_converts_and_saturates() {
        let merged = merge(&[], &[fresh([93, 184, 216, 1], 6881, 5)], NOW, POLICY);
        assert_eq!(merged, vec![stored([93, 184, 216, 1], 6881, NOW - 5)]);
        let saturated = merge(
            &[],
            &[fresh([93, 184, 216, 2], 6881, u64::MAX)],
            NOW,
            POLICY,
        );
        // verified_at saturates to 0; NOW - 0 = NOW > MAX_AGE_SECS, so
        // the saturated entry is dropped as stale.
        assert!(saturated.is_empty());
    }

    /// (m6) Policy-rejected addresses are dropped during merge.
    #[test]
    fn policy_rejected_addresses_are_dropped() {
        let merged = merge(
            &[stored([10, 0, 0, 1], 6881, NOW)],
            &[fresh([93, 184, 216, 3], 6881, 1)],
            NOW,
            POLICY,
        );
        assert_eq!(merged, vec![stored([93, 184, 216, 3], 6881, NOW - 1)]);
    }

    /// Sort order: newest first, ties broken by ASCENDING address.
    #[test]
    fn newest_first_with_ascending_address_ties() {
        let merged = merge(
            &[
                stored([93, 184, 216, 9], 6881, NOW - 5),
                stored([93, 184, 216, 2], 6881, NOW - 5),
                stored([93, 184, 216, 4], 6881, NOW - 1),
            ],
            &[],
            NOW,
            POLICY,
        );
        let expected = vec![
            stored([93, 184, 216, 4], 6881, NOW - 1),
            stored([93, 184, 216, 2], 6881, NOW - 5),
            stored([93, 184, 216, 9], 6881, NOW - 5),
        ];
        assert_eq!(merged, expected);
    }
}
