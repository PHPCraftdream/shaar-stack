//! Persisted-selector tests (leaf DNS-CACHE-B2).
//!
//! Declared by `preflight/persist/mod.rs` under `#[cfg(test)]` — never
//! through `secure/select/tests/mod.rs`. The select types exercised here
//! (`VerifiedResolver`, the engine `Selector`, its traits, and the
//! descriptor/outcome/transport/wire items) are visible at exactly
//! `pub(in crate::startup::preflight)`; nothing is widened past that
//! bound. The fakes are self-contained (a scripted clock and a scripted
//! per-provider client), so no shared `select::tests` fake is needed.
//!
//! Two coherent groups live here:
//! - ADAPTER cold-start persistence scenarios: the production
//!   `resolve` / `load_and_restore` path over a real persistence target in
//!   a temporary directory. Only disk location is injected; fingerprint
//!   and wall clock are derived inside the ONE `load_and_restore` exactly
//!   as in production. Every test inspects the fixed redacted
//!   `CacheIoStatus` the load path exposes.
//! - ENGINE-level reload/stale scenarios (moved out of
//!   `engine/attempt.rs`): the restored snapshot IS the selector's own
//!   cache — reloaded hits answer with ZERO upstream attempts and an
//!   exact age-preserving TTL, and the restored stale fallback flows
//!   through the B1 `PendingStale` path with its ORIGINAL agreement age
//!   (admission is never bypassed). No sleeps: the clock and scripts are
//!   deterministic.
//!
//! Every test uses an in-memory or temporary-directory location; never
//! the real user data dir.

use std::collections::HashMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::startup::preflight::resolve::persist;
use crate::startup::preflight::secure::VerifiedResolver;
use crate::startup::preflight::secure::select::descriptor::{
    EndpointDesc, EndpointKind, OperatorId, ProviderId,
};
use crate::startup::preflight::secure::select::engine::{AttemptClient, Clock, Selector};
use crate::startup::preflight::secure::select::outcome::{Outcome, StaleCause, VerifiedAddress};
use crate::startup::preflight::secure::select::{catalog_fingerprint, unix_now_ms};
use crate::startup::preflight::secure::transport::{Limits, WireError};
use crate::startup::preflight::secure::wire::AnswerSet;

/// The fixed cached answer of the scripted witness pair.
const CACHED: [u8; 4] = [5, 5, 5, 5];

/// Hang guard: bounds every wrapped test future at 30s so a regression that
/// deadlocks fails fast instead of hanging the suite.
async fn bounded<F: Future>(fut: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), fut)
        .await
        .expect("test timed out after 30s")
}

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
    use std::sync::atomic::AtomicUsize;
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

// ---------------------------------------------------------------------------
// Self-contained deterministic fakes (no shared `select::tests` fakes).
// ---------------------------------------------------------------------------

/// Fixed Unix-millisecond "now" for every rebase in these tests.
const UNIX_NOW: u64 = 1_700_000_000_000;
const DAY_MS: u64 = 24 * 60 * 60 * 1_000;

/// Scripted clock: a fixed value mutated explicitly by the tests; a
/// sleep deadline at or before now fires immediately, a later one
/// stays pending (so it never preempts a ready scripted answer).
struct StepClock(AtomicU64);

impl StepClock {
    fn at(ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(ms)))
    }
}

impl Clock for StepClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn sleep_until_ms(&self, deadline_ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        if self.now_ms() >= deadline_ms {
            Box::pin(std::future::ready(()))
        } else {
            Box::pin(std::future::pending())
        }
    }
}

/// Scripted per-provider client counting every invocation — the
/// zero-attempt oracle of the reload tests.
struct ScriptedClient {
    answers: HashMap<u64, Result<Vec<Ipv4Addr>, WireError>>,
    calls: AtomicU64,
}

impl ScriptedClient {
    fn new(scripts: Vec<(u64, Result<Vec<Ipv4Addr>, WireError>)>) -> Arc<Self> {
        Arc::new(Self {
            answers: scripts.into_iter().collect(),
            calls: AtomicU64::new(0),
        })
    }

    fn call_count(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }
}

impl AttemptClient for ScriptedClient {
    fn ask(
        &self,
        endpoint: &EndpointDesc,
        _name: &str,
        _limits: Limits,
    ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let scripted = self.answers.get(&endpoint.provider.0).cloned();
        Box::pin(async move {
            match scripted {
                Some(Ok(addresses)) => Ok(AnswerSet {
                    addresses,
                    min_ttl: 60,
                }),
                Some(Err(error)) => Err(error),
                None => Err(WireError::Connect),
            }
        })
    }
}

/// Distinct /24 networks and distinct providers/operators per endpoint, so
/// any pair across the two providers is an independent witness pair.
fn endpoint(provider: u64, operator: u64) -> EndpointDesc {
    EndpointDesc {
        provider: ProviderId(provider),
        operator: OperatorId(operator),
        tls_name: format!("p{provider}.test"),
        ip: Ipv4Addr::new(10, 0, provider as u8, 0),
        port: 853,
        kind: EndpointKind::Dot,
        region: None,
    }
}

fn scripted_pair(
    scripts: Vec<(u64, Result<Vec<Ipv4Addr>, WireError>)>,
    clock: Arc<StepClock>,
) -> (Selector, Arc<ScriptedClient>) {
    let client = ScriptedClient::new(scripts);
    let selector = Selector::with_parts(
        vec![endpoint(1, 1), endpoint(2, 2)],
        0x000A_11CE_5EED,
        clock,
        client.clone(),
    );
    (selector, client)
}

/// Engine clock frozen at adapter-test default (never advanced; the
/// cold-start scenarios resolve exactly once).
fn adapter_clock() -> Arc<StepClock> {
    StepClock::at(1_000_000)
}

/// The two agreeing witnesses used by the adapter cold-start scenarios.
fn agreeing_scripts() -> Vec<(u64, Result<Vec<Ipv4Addr>, WireError>)> {
    vec![
        (1, Ok(vec![Ipv4Addr::from(CACHED)])),
        (2, Ok(vec![Ipv4Addr::from(CACHED)])),
    ]
}

/// A `VerifiedResolver` over two scripted endpoints whose persistence data
/// directory is `dir` — the ONLY persistence parameter; the constructor
/// drives the SAME path-only async `load_and_restore` as production, and
/// its exposed load status is returned for the redaction oracles.
async fn persisted_resolver(
    dir: &Path,
) -> (
    VerifiedResolver,
    Arc<ScriptedClient>,
    std::path::PathBuf,
    Option<persist::CacheIoStatus>,
) {
    let (selector, client) = scripted_pair(agreeing_scripts(), adapter_clock());
    let path = dir.join(persist::FILE_NAME);
    let (resolver, status) =
        VerifiedResolver::for_test_with_persistence(selector, dir.to_path_buf()).await;
    (resolver, client, path, status)
}

/// An entry agreed `age_ms` before the fixed Unix now.
fn fresh_entry(address: Ipv4Addr, age_ms: u64) -> (String, Ipv4Addr, u64) {
    ("a.test".to_owned(), address, UNIX_NOW - age_ms)
}

async fn resolved(selector: &Selector) -> Outcome {
    bounded(async { selector.resolve("a.test".into(), None).await }).await
}

// ---------------------------------------------------------------------------
// Adapter cold-start persistence scenarios.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_reloaded_snapshot_answers_with_zero_upstream_attempts() {
    bounded(async {
        let dir = persisted_dir("reload");
        let captured = captured_now();
        let (first, client, path, status) = persisted_resolver(&dir).await;
        // The first cold start over an EMPTY directory is a clean
        // first run: the fixed `Missing` class, not a failure.
        assert_eq!(status, Some(persist::CacheIoStatus::Missing));
        let record = crate::startup::preflight::secure::select::cache::program::writer::save_seam::install(&path);
        assert_eq!(first.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 2);
        // Leaf DNS-CACHE-B3b: the agreement marked the resolver dirty;
        // launching its writer flushes it exactly once, counted by the
        // save seam installed above.
        first.launch_writer();
        crate::startup::preflight::secure::select::cache::program::writer::save_seam::until_completed(&path, 1).await;
        assert_eq!(record.counts(), (1, 1));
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
        // Whole-second precision: the persisted agreement SECONDS sit in
        // the captured window, compared at whole-second granularity.
        let captured_secs = captured / 1_000;
        let flushed_secs = flushed_by / 1_000;
        let saved_secs = entries[0].2 / 1_000;
        assert!(saved_secs >= captured_secs && saved_secs <= flushed_secs);
        // A FRESH resolver over the SAME directory loads the file ITSELF
        // (status None: a clean load) and answers with ZERO attempts: the
        // snapshot IS the engine cache.
        let (second, client, _path, status) = persisted_resolver(&dir).await;
        assert_eq!(status, None);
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
            // cache; the class is checked BOTH directly against the real
            // clock and fingerprint AND through the status the one async
            // load function exposes.
            let status = persist::load(&path, fixture_fingerprint(), captured_now());
            assert_eq!(status, Err(expected), "{tag}");
            assert_eq!(format!("{status:?}"), format!("Err({expected:?})"), "{tag}");
            let (resolver, client, _path, load_status) = persisted_resolver(&dir).await;
            assert_eq!(load_status, Some(expected), "{tag}");
            // Resolution still works from the empty cache: two witnesses
            // agree upstream, like a first run.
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
        // The SAME async load path over the MISSING path: the exposed
        // status is the fixed `Missing` class and B1 behavior is
        // identical, exactly the two witnesses.
        let (resolver, client, _path, status) = persisted_resolver(&dir).await;
        assert_eq!(status, Some(persist::CacheIoStatus::Missing));
        // NO cached entry exists BEFORE the lookup: the missing snapshot
        // left the engine cache empty.
        assert_eq!(resolver.cached_entry("a.test"), None);
        // And the lookup succeeds from the empty cache: both witnesses.
        assert_eq!(resolver.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 2);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

#[tokio::test]
async fn a_non_regular_snapshot_target_is_redacted_and_resolution_works() {
    bounded(async {
        let dir = persisted_dir("not-regular");
        // The snapshot path itself is a DIRECTORY: the load classifies it
        // `NotRegular` from symlink metadata BEFORE any open, on every
        // platform, and resolution proceeds from the empty cache.
        let path = dir.join(persist::FILE_NAME);
        std::fs::create_dir_all(&path).expect("directory at the snapshot path");
        assert_eq!(
            persist::load(&path, fixture_fingerprint(), captured_now()),
            Err(persist::CacheIoStatus::NotRegular)
        );
        let (resolver, client, _path, status) = persisted_resolver(&dir).await;
        assert_eq!(status, Some(persist::CacheIoStatus::NotRegular));
        assert_eq!(resolver.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 2);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

#[tokio::test]
async fn a_blocked_cold_load_reports_redacted_timeout_and_resolution_proceeds() {
    bounded(async {
        let dir = persisted_dir("cold-timeout");
        // Hold the BLOCKING loader with the deterministic gate (no sleeps):
        // the fixed `COLD_LOAD_BOUND` alone fires the redacted `Timeout`
        // class, and the resolver proceeds on an EMPTY cache. The gate is
        // armed for THIS test's unique snapshot path only — any concurrent
        // cold load of a different path proceeds immediately. The guard
        // releases the gate on drop, so the parked blocking-pool worker
        // always wakes.
        let snapshot = dir.join(persist::FILE_NAME);
        let guard = crate::startup::preflight::secure::select::tests::arm_cold_load_gate(snapshot);
        let (resolver, client, _path, status) = persisted_resolver(&dir).await;
        assert_eq!(status, Some(persist::CacheIoStatus::Timeout));
        assert_eq!(resolver.cached_entry("a.test"), None);
        assert_eq!(resolver.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 2);
        drop(guard);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

// ---------------------------------------------------------------------------
// Engine-level reload/stale scenarios (moved from `engine/attempt.rs`).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restored_snapshot_answers_a_fresh_hit_with_zero_attempts_and_exact_ttl() {
    let address = Ipv4Addr::new(5, 5, 5, 5);
    let (selector, client) = scripted_pair(
        vec![(1, Ok(vec![address])), (2, Ok(vec![address]))],
        StepClock::at(1_000_000),
    );
    // Agreed one second ago in the Unix domain (second granularity).
    // The engine monotonic time is sampled by the CALLER, together with
    // the wall now, exactly like the production persistence boundary.
    let engine_now = selector.engine_now_ms();
    selector.restore_persisted(vec![fresh_entry(address, 1_000)], UNIX_NOW, engine_now);
    // The exact TTL oracle proves the AGE-PRESERVING rebase: agreed
    // 1_000 ms before now, so the reloaded capped DNS TTL countdown is
    // 300 - 1 = 299 (a wall-clock re-stamp would report 300).
    assert_eq!(
        resolved(&selector).await,
        Outcome::Verified(VerifiedAddress {
            address,
            ttl_secs: 299,
        })
    );
    // Zero upstream attempts: the snapshot IS the selector cache.
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn restored_stale_serves_through_b1_with_its_original_age() {
    // Agreement 20 days ago, refresh attempts fail: the B1 stale path
    // must publish the persisted address with the ORIGINAL age (a
    // wall-clock re-stamp would make the entry look fresh again and
    // this exact age would collapse to ~0).
    let address = Ipv4Addr::new(5, 5, 5, 5);
    let (selector, client) = scripted_pair(
        vec![(1, Err(WireError::Connect)), (2, Err(WireError::Connect))],
        StepClock::at(40 * DAY_MS),
    );
    let engine_now = selector.engine_now_ms();
    selector.restore_persisted(
        vec![fresh_entry(address, 20 * DAY_MS)],
        UNIX_NOW,
        engine_now,
    );
    assert_eq!(
        resolved(&selector).await,
        Outcome::StaleIfError {
            address,
            age_secs: 20 * 24 * 60 * 60,
            cause: StaleCause::NoQuorum,
        }
    );
    // Admission was never bypassed: both refresh attempts ran.
    assert_eq!(client.call_count(), 2);
}

// Signed-agreement tests (leaf DNS-CACHE-B2): the engine cache stores
// each agreement as a SIGNED i128 coordinate against the injected clock,
// so an imported entry older than the clock's zero keeps its TRUE age
// (never clamped to zero), while ordinary live behavior is unchanged.

#[tokio::test]
async fn imported_31_day_age_at_zero_uptime_is_neither_fresh_nor_stale() {
    // Engine uptime is 0 and the imported agreement is 31 days old: the
    // signed coordinate is NEGATIVE (31 days before the clock's zero).
    // The old clamping rebase would have collapsed the age to 0 and the
    // stale gate would have served it as "fresh-looking" stale data;
    // with the signed coordinate the entry is one week past fresh AND
    // one day past the 30-day stale cutoff, so the resolve reports the
    // plain refresh failure.
    let address = Ipv4Addr::new(5, 5, 5, 5);
    let (selector, client) = scripted_pair(
        vec![(1, Err(WireError::Connect)), (2, Err(WireError::Connect))],
        StepClock::at(0),
    );
    let engine_now = selector.engine_now_ms();
    selector.restore_persisted(
        vec![fresh_entry(address, 31 * DAY_MS)],
        UNIX_NOW,
        engine_now,
    );
    let outcome = resolved(&selector).await;
    assert_ne!(
        outcome,
        Outcome::Verified(VerifiedAddress {
            address,
            ttl_secs: 0
        })
    );
    assert_ne!(
        outcome,
        Outcome::StaleIfError {
            address,
            age_secs: 0,
            cause: StaleCause::NoQuorum,
        }
    );
    assert_eq!(outcome, Outcome::NoQuorum);
    // Admission was never bypassed: the refresh pair ran.
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn imported_8_day_age_stales_through_b1_with_its_original_age() {
    // Same negative-coordinate import, 8 days old: inside the 30-day
    // stale cutoff, so the B1 publication gate serves the address with
    // its ORIGINAL age — not the clamped-to-zero age of a saturating
    // rebase.
    let address = Ipv4Addr::new(5, 5, 5, 5);
    let (selector, client) = scripted_pair(
        vec![(1, Err(WireError::Connect)), (2, Err(WireError::Connect))],
        StepClock::at(0),
    );
    let engine_now = selector.engine_now_ms();
    selector.restore_persisted(vec![fresh_entry(address, 8 * DAY_MS)], UNIX_NOW, engine_now);
    assert_eq!(
        resolved(&selector).await,
        Outcome::StaleIfError {
            address,
            age_secs: 8 * 24 * 60 * 60,
            cause: StaleCause::NoQuorum,
        }
    );
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn imported_3_day_age_is_a_fresh_hit_with_zero_attempts() {
    // A 3-day-old import at uptime 0 is a fresh hit: the signed
    // coordinate makes the age exactly 3 days (not 0), so the fresh
    // window stands and the reported DNS TTL countdown is the restarted
    // capped maximum already elapsed (0 whole seconds remain).
    let address = Ipv4Addr::new(5, 5, 5, 5);
    let (selector, client) = scripted_pair(
        vec![(1, Ok(vec![address])), (2, Ok(vec![address]))],
        StepClock::at(0),
    );
    let engine_now = selector.engine_now_ms();
    selector.restore_persisted(vec![fresh_entry(address, 3 * DAY_MS)], UNIX_NOW, engine_now);
    assert_eq!(
        resolved(&selector).await,
        Outcome::Verified(VerifiedAddress {
            address,
            ttl_secs: 0,
        })
    );
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn reexport_writes_the_original_agreement_seconds() {
    // Exact inverse of the signed rebase: an entry imported at uptime 0
    // exports back to its ORIGINAL Unix agreement seconds — including a
    // 31-day-old entry whose signed ENGINE coordinate is negative; a
    // clamped rebase would have re-exported `unix_now` instead.
    let address = Ipv4Addr::new(5, 5, 5, 5);
    for age_ms in [8 * DAY_MS, 31 * DAY_MS] {
        let (selector, _client) = scripted_pair(vec![], StepClock::at(0));
        let engine_now = selector.engine_now_ms();
        selector.restore_persisted(vec![fresh_entry(address, age_ms)], UNIX_NOW, engine_now);
        assert_eq!(
            selector.export_persisted(UNIX_NOW, engine_now),
            vec![("a.test".to_owned(), address, UNIX_NOW - age_ms)]
        );
    }
}
