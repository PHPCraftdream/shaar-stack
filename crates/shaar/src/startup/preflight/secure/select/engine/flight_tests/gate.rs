//! Unit tests for the publication-time stale cutoff in [`Flight::gate`] with a fake clock.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};

use super::super::super::super::cache::{AnswerCache, MAX_STALE_MS};
use super::super::super::super::outcome::StaleCause;
use super::super::super::Health;
use super::super::*;

/// A clock whose `now_ms` the test sets; `gate` never sleeps.
struct GateClock {
    now_ms: AtomicU64,
}

impl super::super::super::Clock for GateClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    fn sleep_until_ms(&self, _deadline_ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

/// A `syncwake.test` flight whose gate clock reads `now_ms`, plus a shared state whose cache
/// holds that name's entry (accepted at `agreed_at_ms`, capped DNS TTL), seeded through the
/// SIGNED restore path — the engine-coordinate agreement is never converted to `u64`.
fn gated(
    now_ms: u64,
    address: Ipv4Addr,
    agreed_at_ms: i128,
    closed: bool,
    epoch: u64,
) -> (Arc<Flight>, Shared) {
    let health = Health::new(0);
    (0..epoch).for_each(|_| health.clear());
    let mut cache = AnswerCache::new();
    cache.restore(vec![("syncwake.test".to_owned(), address, agreed_at_ms)]);
    let shared = Shared {
        closed,
        rotation: 0,
        seed: 0,
        cache,
        health,
        flights: std::collections::HashMap::new(),
        name_permits: std::collections::HashMap::new(),
    };
    let permits = NamePermit::new("syncwake.test".into(), Weak::new());
    let clock = Arc::new(GateClock {
        now_ms: AtomicU64::new(now_ms),
    });
    let flight = Flight::new(Weak::new(), "syncwake.test".into(), 0, permits, None, clock);
    (flight, shared)
}

/// Seed one signed-coordinate agreement into `cache` through
/// [`AnswerCache::restore`], the test's only signed entry point (the gate
/// never touches the eviction policy, so the restore's transient
/// oldest-agreement ordering is irrelevant here).
fn cache_restore_replacement(
    cache: &mut AnswerCache,
    name: &str,
    address: Ipv4Addr,
    agreed_at_ms: i128,
) {
    cache.restore(vec![(name.to_owned(), address, agreed_at_ms)]);
}

/// A fresh, gate-owned poll state: no published outcome, no waiters.
fn empty_state() -> FlightState {
    FlightState {
        fut: None,
        done: None,
        waiters: Vec::new(),
        subscribers: 0,
        next_id: 1,
        polling: false,
        wake_pending: false,
    }
}

/// The publication-time cutoff: within `MAX_STALE_MS` (exactly 30 days
/// allowed) the candidate publishes as the final `StaleIfError`; one
/// millisecond past it publishes the ORIGINAL `NoQuorum` while the cache entry is
/// retained; a replaced snapshot, close, or epoch bump never publishes a stale
/// address at all.
#[test]
fn gate_applies_the_stale_cutoff_at_publication_time() {
    let address = Ipv4Addr::new(192, 0, 2, 7);
    let agreed_at_ms: i128 = 1_000;
    let candidate = Outcome::PendingStale {
        address,
        agreed_at_ms,
        cause: StaleCause::NoQuorum,
    };
    // (clock, replacing insert, closed, epoch bump, expected outcome).
    let clock = |ms: i128| u64::try_from(ms).expect("non-negative test clock");
    let scenarios = [
        // Exactly 30 days past the original agreement: allowed, inclusive.
        (
            clock(agreed_at_ms + i128::from(MAX_STALE_MS)),
            None,
            false,
            0,
            Outcome::stale_if_error(address, MAX_STALE_MS / 1_000, StaleCause::NoQuorum),
        ),
        // One millisecond past: the ORIGINAL failure, never a stale address.
        (
            clock(agreed_at_ms + i128::from(MAX_STALE_MS) + 1),
            None,
            false,
            0,
            Outcome::NoQuorum,
        ),
        // A replaced snapshot blocks publication even WITHIN the cutoff.
        (
            clock(agreed_at_ms + 60_000),
            Some(Ipv4Addr::new(192, 0, 2, 9)),
            false,
            0,
            Outcome::NoQuorum,
        ),
        // Close and a generation bump each map the candidate to `Closed`.
        (clock(agreed_at_ms), None, true, 0, Outcome::Closed),
        (clock(agreed_at_ms), None, false, 1, Outcome::Closed),
    ];
    for (now_ms, replacement, closed, epoch, expected) in scenarios {
        let (flight, mut shared) = gated(now_ms, address, agreed_at_ms, closed, epoch);
        if let Some(replacement) = replacement {
            // Signed coordinates all the way: the replacement agreement is one
            // millisecond after the original, seeded through the same signed
            // restore path (never a `u64` conversion of engine coordinates).
            cache_restore_replacement(
                &mut shared.cache,
                "syncwake.test",
                replacement,
                agreed_at_ms + 1,
            );
        }
        let mut state = empty_state();
        assert_eq!(
            Flight::gate(&mut shared, &flight, candidate, &mut state),
            expected
        );
        assert_eq!(state.done, Some(expected));
        // Just past the cutoff the gate RETAINED the original entry: the SAME shared
        // state still holds the address at the ORIGINAL agreement time after publication.
        if i128::from(now_ms) > agreed_at_ms + i128::from(MAX_STALE_MS) {
            assert_eq!(
                shared.cache.snapshot("syncwake.test"),
                Some((address, agreed_at_ms))
            );
        }
    }
}
