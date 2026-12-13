//! Cache scenarios: agreement-age freshness, stale-if-error, and generation reset.

use super::*;

const WEEK_MS: u64 = 604_800_000;
const THIRTY_DAYS_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const CACHED: [u8; 4] = [5, 5, 5, 5];

/// Regression clock for the fixed-batch-deadline oracle: the first `now_ms`
/// read (the leader drive's cache-snapshot read) returns 0, every later read
/// returns exactly 3500 — the observable batch window measured from it.
struct ScriptedDeadlineClock {
    /// Per-INSTANCE read counter: every constructed clock starts fresh, so
    /// repeated or parallel invocations of the test each see the scripted
    /// sequence (no function-local static shared across runs).
    reads: std::sync::atomic::AtomicU64,
}

impl ScriptedDeadlineClock {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            reads: std::sync::atomic::AtomicU64::new(0),
        })
    }
}

impl Clock for ScriptedDeadlineClock {
    fn now_ms(&self) -> u64 {
        // The FIRST read of this instance returns 0 and every later read
        // returns 3500, regardless of how often the drive future is polled
        // or on which thread.
        match self
            .reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        {
            0 => 0,
            _ => 3_500,
        }
    }

    fn sleep_until_ms(
        &self,
        _deadline_ms: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn drive_keeps_the_batch_deadline_fixed_at_its_first_clock_read() {
    bounded(async {
        // The drive's first `now_ms` read is 0, so the batch deadline is
        // 0 + 3500 = 3500. The SECOND read (drive_inner's stop_reason gate)
        // returns exactly 3500: the ORIGINAL deadline is already elapsed.
        // With the deadline recomputed from that second read (the former
        // bug), drive_inner would instead extend the window to 7000 and
        // proceed to attempt the pair — observable as client calls.
        let clock = ScriptedDeadlineClock::new();
        let client = FakeClient::new(vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))]);
        let selector = Selector::with_parts(
            vec![endpoint(1, 1), endpoint(2, 2)],
            SEED,
            clock,
            client.clone(),
        );
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            Outcome::Deadline
        );
        // Zero attempts: the elapsed fixed deadline stops the drive before
        // any endpoint is contacted.
        assert_eq!(client.call_count(), 0);
    })
    .await;
}

#[tokio::test]
async fn cache_week_boundary_uses_original_agreement_time() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
        );
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 60)
        );
        assert_eq!(client.call_count(), 2);
        clock.advance(WEEK_MS - 1_000);
        // Week-fresh hit; the agreed 60-second DNS TTL countdown has long
        // expired, so the hit reports TTL 0 rather than weekly freshness.
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 0)
        );
        assert_eq!(client.call_count(), 2);
        clock.advance(1_000);
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 60)
        );
        assert_eq!(client.call_count(), 4);
    })
    .await;
}

#[tokio::test]
async fn stale_fallback_reports_no_quorum_and_no_eligible_causes() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
        );
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 60)
        );
        client.set_script(2, answer([6, 6, 6, 6], 60));
        clock.advance(WEEK_MS);
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            stale(CACHED, 604_800, StaleCause::NoQuorum)
        );
        assert_eq!(client.call_count(), 4);
        clock.advance(86_400_000);
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            stale(CACHED, 691_200, StaleCause::NoQuorum)
        );
        assert_eq!(client.call_count(), 6);
        // Identity failures impose process-lifetime bans: the following
        // refresh runs once, fails both endpoints, and every later resolve
        // sees no eligible endpoints at all (zero further calls).
        client.set_script(1, Script::Fail(WireError::Identity));
        client.set_script(2, Script::Fail(WireError::Identity));
        clock.advance(86_400_000);
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            stale(CACHED, 777_600, StaleCause::NoQuorum)
        );
        assert_eq!(client.call_count(), 8);
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            stale(CACHED, 777_600, StaleCause::NoEligibleOperators)
        );
        assert_eq!(client.call_count(), 8);
    })
    .await;
}

#[tokio::test]
async fn stale_deadline_uses_original_age() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
        );
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 60)
        );
        clock.advance(WEEK_MS);
        client.arm();
        let refresh = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        until_calls(&client, 4).await;
        settle().await;
        clock.advance(3_500);
        assert_eq!(
            refresh.await.expect("refresh join"),
            stale(CACHED, 604_803, StaleCause::Deadline)
        );
        assert_eq!(client.call_count(), 4);
    })
    .await;
}

#[tokio::test]
async fn invalid_name_and_closed_selector_never_use_stale_data() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
        );
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 60)
        );
        assert_eq!(
            selector.resolve("bad/name".into(), None).await,
            Outcome::InvalidName
        );
        assert_eq!(client.call_count(), 2);
        // Shut down DURING an actually running expired refresh: the refresh
        // must report plain `Closed` (never a stale address) and stop issuing
        // calls once close lands.
        clock.advance(WEEK_MS);
        client.arm();
        client.set_script(2, answer([6, 6, 6, 6], 60));
        let refresh = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        until_calls(&client, 4).await;
        settle().await;
        selector.close();
        assert_eq!(refresh.await.expect("refresh join"), Outcome::Closed);
        client.release_all();
        assert_eq!(client.call_count(), 4);
    })
    .await;
}

#[tokio::test]
async fn canceling_expired_refresh_does_not_renew_agreement_time() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
        );
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 60)
        );
        clock.advance(WEEK_MS);
        client.arm();
        let refresh = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        until_calls(&client, 4).await;
        settle().await;
        refresh.abort();
        assert!(
            refresh
                .await
                .expect_err("refresh must be cancelled")
                .is_cancelled()
        );
        client.release_all();
        client.set_script(2, answer([6, 6, 6, 6], 60));
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            stale(CACHED, 604_800, StaleCause::NoQuorum)
        );
        assert_eq!(client.call_count(), 6);
    })
    .await;
}

#[tokio::test]
async fn stale_cutoff_is_inclusive_and_does_not_mask_older_failure() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
        );
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 60)
        );
        assert_eq!(client.call_count(), 2);
        client.set_script(2, answer([6, 6, 6, 6], 60));
        clock.advance(THIRTY_DAYS_MS);
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            stale(CACHED, 2_592_000, StaleCause::NoQuorum)
        );
        assert_eq!(client.call_count(), 4);
        clock.advance(1);
        client.set_script(1, Script::Fail(WireError::Connect));
        client.set_script(2, Script::Fail(WireError::Connect));
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            Outcome::NoQuorum
        );
        assert_eq!(client.call_count(), 6);
        // The expired entry is RETAINED with its original address and
        // original agreement timestamp (accepted at clock 0): the cutoff
        // only stops publication, it never evicts the entry itself.
        assert_eq!(
            selector.cached_entry("a.test"),
            Some((Ipv4Addr::from(CACHED), 0))
        );
    })
    .await;
}

#[tokio::test]
async fn successful_refresh_replaces_address_and_agreement_time() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
        );
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 60)
        );
        clock.advance(WEEK_MS);
        let replacement = [7, 7, 7, 7];
        client.set_script(1, answer(replacement, 60));
        client.set_script(2, answer(replacement, 60));
        // Park ONE witness so the pair's agreement — and thus the replacement
        // entry's acceptance time — lands only after the clock has moved past
        // the refresh start.
        client.park_provider(1);
        let refresh = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        // Wait for the REFRESH pair's totals (initial fill: 2 calls and 2
        // completed responses): 4 calls means the parked provider 1 was
        // invoked, and 3 completions means exactly one of its answers — the
        // unparked witness — fully returned while provider 1 stays parked.
        until_calls(&client, 4).await;
        until_completed(&client, 3).await;
        settle().await;
        clock.advance(1_000);
        client.release_provider(1);
        assert_eq!(
            refresh.await.expect("refresh join"),
            verified(replacement, 59)
        );
        assert_eq!(client.call_count(), 4);
        // Freshness is based on the LIVE agreement time (refresh start plus
        // the advance above), not on the refresh start: one week minus that
        // advance is still a fresh hit reporting the long-expired DNS TTL 0.
        clock.advance(WEEK_MS - 1_000);
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(replacement, 0)
        );
        assert_eq!(client.call_count(), 4);
        clock.advance(1_000);
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(replacement, 60)
        );
        assert_eq!(client.call_count(), 6);
    })
    .await;
}

#[tokio::test]
async fn cache_ttl_zero_is_never_reused() {
    bounded(async {
        let (selector, client, _clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer([5, 5, 5, 5], 0)), (2, answer([5, 5, 5, 5], 60))],
        );
        // Failing scenario: endpoint 1 answers with TTL 0, endpoint 2 with 60.
        // `engine/work.rs::agree` rejects any agreement with <1000ms remaining,
        // including a zero-TTL answer, so no quorum is reached and nothing is
        // cached.
        let outcome = selector.resolve("a.test".into(), None).await;
        assert!(matches!(outcome, Outcome::NoQuorum));
        assert_eq!(client.call_count(), 2);
        // Zero TTL on the agreeing pair means no reuse: the same pair fails
        // quorum again, with exactly two fresh attempts per resolve.
        let again = selector.resolve("a.test".into(), None).await;
        assert!(matches!(again, Outcome::NoQuorum));
        assert_eq!(client.call_count(), 4);
    })
    .await;
}

#[tokio::test]
async fn cache_expires_and_generation_reset_clears() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
        );
        assert!(matches!(
            selector.resolve("a.test".into(), None).await,
            Outcome::Verified(_)
        ));
        assert_eq!(client.call_count(), 2);
        // Freshness lasts one week from pair acceptance, independently of the
        // witnesses' 60-second DNS TTL.
        clock.advance(WEEK_MS);
        assert!(matches!(
            selector.resolve("a.test".into(), None).await,
            Outcome::Verified(_)
        ));
        assert_eq!(client.call_count(), 4);
        // Cache a second name before the bump so the reset has state to clear.
        assert!(matches!(
            selector.resolve("b.test".into(), None).await,
            Outcome::Verified(_)
        ));
        assert_eq!(client.call_count(), 6);
        selector.reset_generation();
        assert!(matches!(
            selector.resolve("b.test".into(), None).await,
            Outcome::Verified(_)
        ));
        assert_eq!(client.call_count(), 8);
    })
    .await;
}

#[tokio::test]
async fn generation_reset_blocks_stale_publication_and_repopulation() {
    bounded(async {
        let (selector, client, _clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
        );
        client.arm();
        let leader = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        until_calls(&client, 2).await;
        // The bump lands while the prior-generation pair is still in flight.
        selector.reset_generation();
        client.release_all();
        // The stale agreement publishes nothing: the resolve reports Closed.
        assert_eq!(leader.await.expect("leader join"), Outcome::Closed);
        // Neither cache nor health was repopulated: a fresh resolve re-runs the
        // pair instead of hitting a stale cached positive.
        let outcome = selector.resolve("a.test".into(), None).await;
        assert_eq!(outcome, verified([5, 5, 5, 5], 60));
        assert_eq!(client.call_count(), 4);
    })
    .await;
}

#[tokio::test]
async fn generation_reset_keeps_per_name_cap_across_bump() {
    bounded(async {
        let (selector, client, _clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
        );
        client.arm();
        let old = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        until_calls(&client, 2).await;
        // The bump clears the flight map, so the next same-name resolve must not
        // coalesce onto the parked prior-generation flight as a waiter — it
        // becomes a fresh leader. Its per-name semaphore, though, survives the
        // bump: the un-cancelled old pair still holds both `MAX_NAME_ATTEMPTS`
        // slots, so the fresh pair must wait for those slots instead of running
        // a second pair for the same name concurrently.
        selector.reset_generation();
        let fresh = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        // The fresh leader reaches its permit wait: no new calls yet — releasing
        // the old pair first is required, since waiting for fresh pair calls
        // before releasing would deadlock under the correct per-name cap.
        settle().await;
        assert_eq!(client.call_count(), 2);
        client.release_all();
        // The old flight's agreement is stale-generation and publishes `Closed`;
        // only then do its slots free and the fresh pair run — two further calls.
        assert_eq!(old.await.expect("old leader join"), Outcome::Closed);
        assert_eq!(
            fresh.await.expect("fresh leader join"),
            verified([5, 5, 5, 5], 60)
        );
        // Exactly four total calls: the old-generation pair plus the fresh pair,
        // never more than two active attempts for one name at any moment.
        assert_eq!(client.call_count(), 4);
    })
    .await;
}

#[tokio::test]
async fn generation_reset_blocks_the_third_attempt_of_a_stale_resolve() {
    bounded(async {
        let (selector, client, _clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)],
            vec![
                (
                    1,
                    multi_answer(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9), 120),
                ),
                // Source-derived deterministic ranking: with SEED
                // (0x000A_11CE_5EED), rotation 0, and an all-tied lead group of
                // three, `rotate_offset` = ((seed ^ 0) * 6364136223846793005 mod
                // 2^64) >> 33, mod 3 = 2, so the snapshot order is [3, 1, 2] and
                // `build_plan` pairs providers 3 and 1. The scripts make that
                // pair DISAGREE (3 vs the multi-answer of 1), so WITHOUT a reset
                // the hot hedge would pick provider 2 — independent of witness 1
                // and agreeing with it (1.1.1.1) — as a third call. With the
                // reset, the hedge is rejected and only two calls are made.
                (2, answer([1, 1, 1, 1], 120)),
                (3, answer([8, 8, 8, 8], 120)),
            ],
        );
        client.arm();
        let old = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        until_calls(&client, 2).await;
        // Pin the derived ranking: the parked pair really is providers 3 and 1,
        // the disagreeing pair, so a hedge WOULD have been required without the
        // bump.
        assert_eq!(client.call_providers(), vec![3, 1]);
        // The bump lands while the disagreeing prior-generation pair is parked:
        // when it releases, the stale resolve reaches the third slot, which must
        // reject post-bump traffic instead of issuing another attempt.
        selector.reset_generation();
        client.release_all();
        assert_eq!(old.await.expect("old leader join"), Outcome::Closed);
        assert_eq!(client.call_count(), 2);
    })
    .await;
}

#[tokio::test]
async fn stale_cutoff_is_checked_when_the_failed_refresh_publishes() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
        );
        assert_eq!(
            selector.resolve("a.test".into(), None).await,
            verified(CACHED, 60)
        );
        // The refresh starts one second inside the 30-day cutoff and fails by
        // disagreement only after the entry is older than the cutoff: the age
        // counts at publication, not at start.
        clock.advance(THIRTY_DAYS_MS - 1_000);
        client.set_script(1, answer([6, 6, 6, 6], 60));
        client.set_script(2, answer([7, 7, 7, 7], 60));
        client.park_provider(1);
        let refresh = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        until_calls(&client, 4).await;
        until_completed(&client, 3).await;
        settle().await;
        // Past the cutoff (one second away) but inside the 1_500 ms attempt
        // window, so the parked attempt still ends by disagreement and not by
        // its own deadline.
        clock.advance(1_200);
        client.release_provider(1);
        assert_eq!(refresh.await.expect("refresh join"), Outcome::NoQuorum);
        assert_eq!(
            selector.cached_entry("a.test"),
            Some((Ipv4Addr::from(CACHED), 0))
        );
    })
    .await;
}

// Production-path persistence scenarios (leaf DNS-CACHE-B2): the ADAPTER
// (`VerifiedResolver`) with its real persistence target in a temporary
// directory, over the real engine selector — the production `resolve` /
// `persist_best_effort` code path. Only disk location and transport are
// injected; fingerprint and wall clock are derived inside the ONE
// `load_and_restore` exactly as in production, so fixtures use the REAL
// `catalog_fingerprint()` and an explicitly captured current Unix time.

use super::super::{catalog_fingerprint, unix_now_ms};
use crate::startup::preflight::resolve::persist;
use crate::startup::preflight::secure::VerifiedResolver;

/// Captured current wall Unix time (ms) for fixture rows and assertions.
fn captured_now() -> u64 {
    unix_now_ms()
}
/// Real embedded-catalog fingerprint; the persisted cache is bound to it.
fn fixture_fingerprint() -> u64 {
    catalog_fingerprint().expect("embedded catalog")
}
/// Unique temporary directory per test process; never the real user dir.
fn persisted_dir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "shaar-dns-cache-b2-adapter-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
        tag
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// A `VerifiedResolver` over two scripted endpoints whose persistence data
/// directory is `dir` — the ONLY persistence parameter; the constructor
/// drives the SAME path-only async `load_and_restore` as production.
async fn persisted_resolver(
    dir: &std::path::Path,
) -> (VerifiedResolver, Arc<FakeClient>, std::path::PathBuf) {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
    );
    let path = dir.join(persist::FILE_NAME);
    let resolver = VerifiedResolver::for_test_with_persistence(selector, dir.to_path_buf()).await;
    (resolver, client, path)
}

#[tokio::test]
async fn a_reloaded_snapshot_answers_with_zero_upstream_attempts() {
    bounded(async {
        let dir = persisted_dir("reload");
        let captured = captured_now();
        let (first, client, path) = persisted_resolver(&dir).await;
        assert_eq!(first.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 2);
        first.persist_best_effort().await;
        assert!(path.is_file(), "flush wrote the snapshot");
        // Raw oracle: name and pinned keys; stamp is flush-time wall now.
        let raw = std::fs::read_to_string(&path).expect("raw snapshot");
        assert!(
            raw.contains("a.test") && raw.contains("agreed_at_secs"),
            "{raw}"
        );
        let flushed_by = captured_now();
        let entries =
            persist::load(&path, fixture_fingerprint(), captured_now()).expect("valid reload");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "a.test");
        assert_eq!(entries[0].1, Ipv4Addr::from(CACHED));
        assert!(entries[0].2 >= captured && entries[0].2 <= flushed_by);
        // A FRESH resolver over the SAME directory loads the file ITSELF
        // and answers with ZERO attempts: the snapshot IS the engine cache.
        let (second, client, _path) = persisted_resolver(&dir).await;
        assert_eq!(second.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 0);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

#[tokio::test]
async fn corrupt_snapshots_fail_redacted_and_witness_resolution_still_works() {
    bounded(async {
        let rendered = |fingerprint: u64, agreed_at_ms: u64| {
            let row = ("a.test".to_owned(), Ipv4Addr::from(CACHED), agreed_at_ms);
            ktav::to_string(&persist::format::Document::new(fingerprint, &[row]))
                .expect("renders")
                .into_bytes()
        };
        let cases: Vec<(&str, Vec<u8>, persist::CacheIoStatus)> = vec![
            (
                "oversize",
                vec![b'x'; persist::MAX_FILE_BYTES as usize + 1],
                persist::CacheIoStatus::Oversize,
            ),
            (
                "invalid-format",
                b"version: 1\n".to_vec(),
                persist::CacheIoStatus::InvalidFormat,
            ),
            // Rendered with a FOREIGN fingerprint (8) vs the real one.
            (
                "fingerprint-mismatch",
                rendered(8, captured_now()),
                persist::CacheIoStatus::Mismatch,
            ),
            // At least 60s AFTER the load's wall now: stays future.
            (
                "future-corrupt",
                rendered(fixture_fingerprint(), captured_now() + 65_000),
                persist::CacheIoStatus::Mismatch,
            ),
        ];
        for (tag, blob, expected) in cases {
            let dir = persisted_dir(tag);
            let path = dir.join(persist::FILE_NAME);
            std::fs::write(&path, &blob).expect("corrupt snapshot write");
            // The CONSTRUCTOR loads this corrupt file into an empty engine
            // cache; the class is checked against the REAL clock and fp.
            let status = persist::load(&path, fixture_fingerprint(), captured_now());
            assert_eq!(status, Err(expected), "{tag}");
            assert_eq!(format!("{status:?}"), format!("Err({expected:?})"), "{tag}");
            // Resolution still works from the empty cache: two witnesses
            // agree upstream, like a first run.
            let (resolver, client, _path) = persisted_resolver(&dir).await;
            assert_eq!(
                resolver.resolve("a.test").await,
                Ok(Ipv4Addr::from(CACHED)),
                "{tag}"
            );
            assert_eq!(client.call_count(), 2, "{tag}");
            std::fs::remove_dir_all(dir).expect("cleanup");
        }
    })
    .await;
}

#[tokio::test]
async fn a_missing_snapshot_leaves_b1_behavior_unchanged() {
    bounded(async {
        let dir = persisted_dir("missing");
        let path = dir.join(persist::FILE_NAME);
        assert_eq!(
            persist::load(&path, fixture_fingerprint(), captured_now()),
            Err(persist::CacheIoStatus::Missing)
        );
        // The SAME async load path over the MISSING path: B1 behavior is
        // identical, exactly the two witnesses.
        let (resolver, client, _path) = persisted_resolver(&dir).await;
        assert_eq!(resolver.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 2);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}
