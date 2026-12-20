use std::future::Future;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::{BootstrapDnsFailure, Cold, VerifiedResolver};
use crate::startup::preflight::resolve::{persist, resolve_network};
use crate::startup::preflight::secure::select::descriptor::{
    EndpointDesc, EndpointKind, OperatorId, ProviderId,
};
use crate::startup::preflight::secure::select::engine::{AttemptClient, Selector, SystemClock};
use crate::startup::preflight::secure::select::tests::ColdLoadGateGuard;
use crate::startup::preflight::secure::transport::{Limits, WireError};
use crate::startup::preflight::secure::wire::AnswerSet;

fn coordinator() -> Arc<Cold> {
    Arc::new(Cold::new())
}

/// A fresh process-wide result cell for one isolated coordinator test (the
/// prompt permits `Box::leak` for test state).
fn leaked_cell() -> &'static OnceLock<Result<VerifiedResolver, BootstrapDnsFailure>> {
    Box::leak(Box::new(OnceLock::new()))
}

/// The fake agreeing attempt client: both witnesses answer the same PUBLIC
/// address, so a live agreement inserts exactly one cached entry.
struct AgreeingClient;

impl AttemptClient for AgreeingClient {
    fn ask(
        &self,
        _endpoint: &EndpointDesc,
        _name: &str,
        _limits: Limits,
    ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>> {
        Box::pin(async {
            Ok(AnswerSet {
                addresses: vec![Ipv4Addr::new(9, 9, 9, 11)],
                min_ttl: 60,
            })
        })
    }
}

fn live_resolver() -> VerifiedResolver {
    let endpoints = vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)];
    let selector = Selector::with_parts(
        endpoints,
        0,
        Arc::new(SystemClock::new()),
        Arc::new(AgreeingClient),
    );
    VerifiedResolver {
        selector,
        persisted: None,
        writer: None,
        receipt: None,
    }
}

/// One DoT endpoint per provider. The witnesses differ in BOTH registrable
/// name (`p{provider}.test`) AND IPv4 /24 (`10.0.{provider}.1`), which is
/// exactly the independence rule of `engine/plan.rs` — so two of them can
/// agree and create a live cached entry.
fn endpoint(provider: u64, operator: u64) -> EndpointDesc {
    EndpointDesc {
        provider: ProviderId(provider),
        operator: OperatorId(operator),
        tls_name: format!("p{provider}.test"),
        ip: Ipv4Addr::new(10, 0, provider as u8, 1),
        port: 853,
        kind: EndpointKind::Dot,
        region: None,
    }
}

async fn bounded<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("cold coordinator test timed out")
}

/// One coordinator fixture row: a PUBLIC address (accepted by the persisted
/// validator) agreed at wall-clock Unix MILLISECONDS.
fn fixture_row(name: &str, address: Ipv4Addr) -> persist::Exported {
    (name.to_owned(), address, super::super::super::unix_now_ms())
}

#[tokio::test]
async fn concurrent_callers_share_one_read_and_publication() {
    bounded(async {
        let coordinator = coordinator();
        let cell = leaked_cell();
        let dir = temp_dir("concurrent");
        let snapshot = dir.join(persist::FILE_NAME);
        let baseline = super::read_counts(&snapshot);
        let fingerprint = super::super::super::catalog_fingerprint().expect("fingerprint");
        let row = fixture_row("shared.test", Ipv4Addr::new(9, 9, 9, 7));
        persist::save(&snapshot, fingerprint, &[row]).expect("concurrent snapshot fixture");
        let gate =
            crate::startup::preflight::secure::select::tests::arm_cold_load_gate(snapshot.clone());
        let first_cold = Arc::clone(&coordinator);
        let first_dir = dir.clone();
        let first = tokio::spawn(async move {
            first_cold
                .resolver(
                    cell,
                    move || {
                        let selector = live_resolver().selector;
                        let (selector, persisted, _status, _receipt) =
                            super::load_and_restore(selector, first_dir);
                        Ok(VerifiedResolver {
                            selector,
                            persisted: Some(persisted),
                            writer: None,
                            receipt: None,
                        })
                    },
                    || panic!("first caller must win the election, not time out"),
                )
                .await
        });
        // Deterministic: the owner thread has physically reached the armed
        // gate (entered counter) before the release.
        super::until_entered(&snapshot, baseline.0 + 1).await;
        let second_cold = Arc::clone(&coordinator);
        let second = tokio::spawn(async move {
            second_cold
                .resolver(
                    cell,
                    || panic!("second owner"),
                    || panic!("second fallback"),
                )
                .await
        });
        coordinator.until_waiters(2).await;
        drop(gate);
        let first_result = bounded(first)
            .await
            .expect("first join")
            .expect("first resolver");
        let second_result = bounded(second)
            .await
            .expect("second join")
            .expect("second resolver");
        assert!(std::ptr::eq(first_result, second_result));
        // Hand-derived oracle: two concurrent callers elect ONE owner, so the
        // snapshot counters advance by entered = 1, read = 1, completed = 1,
        // and exactly ONE resolver is published and shared by both.
        let counts = super::read_counts(&snapshot);
        assert_eq!(counts.0 - baseline.0, 1);
        assert_eq!(counts.1 - baseline.1, 1);
        assert_eq!(counts.2 - baseline.2, 1);
        assert_eq!(coordinator.publication_count(), 1);
        assert_eq!(
            first_result.cached_entry("shared.test").map(|row| row.0),
            Some(Ipv4Addr::new(9, 9, 9, 7)),
        );
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

#[tokio::test]
async fn dropping_first_waiter_does_not_start_a_second_owner() {
    bounded(async {
        let coordinator = coordinator();
        let cell = leaked_cell();
        let dir = temp_dir("canceled");
        let snapshot = dir.join(persist::FILE_NAME);
        let baseline = super::read_counts(&snapshot);
        let fingerprint = super::super::super::catalog_fingerprint().expect("fingerprint");
        let row = fixture_row("cancel.test", Ipv4Addr::new(9, 9, 9, 8));
        persist::save(&snapshot, fingerprint, &[row]).expect("cancellation snapshot fixture");
        let _release = GateRelease(Some(
            crate::startup::preflight::secure::select::tests::arm_cold_load_gate(snapshot.clone()),
        ));
        let first_cold = Arc::clone(&coordinator);
        let first_dir = dir.clone();
        let first = tokio::spawn(async move {
            first_cold
                .resolver(
                    cell,
                    move || {
                        let selector = live_resolver().selector;
                        let (selector, persisted, _status, _receipt) =
                            super::load_and_restore(selector, first_dir);
                        Ok(VerifiedResolver {
                            selector,
                            persisted: Some(persisted),
                            writer: None,
                            receipt: None,
                        })
                    },
                    || panic!("first caller must win the election, not time out"),
                )
                .await
        });
        // Deterministic: the owner reached (and is parked in) the armed gate.
        super::until_entered(&snapshot, baseline.0 + 1).await;
        // Cancelling the WAITER is not cancelling the owner's blocking read.
        first.abort();
        let cancelled = bounded(first).await;
        let join_error = cancelled.err().expect("first waiter must abort");
        assert!(join_error.is_cancelled());
        let second_cold = Arc::clone(&coordinator);
        let second = tokio::spawn(async move {
            second_cold
                .resolver(
                    cell,
                    || panic!("second owner"),
                    || panic!("second fallback"),
                )
                .await
        });
        coordinator.until_waiters(1).await;
        drop(_release);
        super::until_reads_completed(&snapshot, baseline.2 + 1).await;
        let restored = bounded(second)
            .await
            .expect("second join")
            .expect("published resolver");
        // Hand-derived oracle: the abort affects only the aborted waiter; the
        // owner's one read still enters, runs, and completes (deltas 1/1/1)
        // and one publication lets the second waiter see the fixture row.
        let counts = super::read_counts(&snapshot);
        assert_eq!(counts.0 - baseline.0, 1);
        assert_eq!(counts.1 - baseline.1, 1);
        assert_eq!(counts.2 - baseline.2, 1);
        assert_eq!(
            restored.cached_entry("cancel.test").map(|row| row.0),
            Some(Ipv4Addr::new(9, 9, 9, 8)),
        );
        assert_eq!(coordinator.publication_count(), 1);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

#[tokio::test]
async fn delayed_snapshot_times_out_and_late_read_cannot_republish() {
    bounded(async {
        let coordinator = coordinator();
        let cell = leaked_cell();
        let dir = temp_dir("late");
        let snapshot = dir.join(persist::FILE_NAME);
        let baseline = super::read_counts(&snapshot);
        let fingerprint = super::super::super::catalog_fingerprint().expect("fingerprint");
        let row = fixture_row("late.test", Ipv4Addr::new(9, 9, 9, 10));
        persist::save(&snapshot, fingerprint, &[row]).expect("held snapshot fixture");
        let _release = GateRelease(Some(
            crate::startup::preflight::secure::select::tests::arm_cold_load_gate(snapshot.clone()),
        ));
        let first_cold = Arc::clone(&coordinator);
        let late_dir = dir.clone();
        let first = tokio::spawn(async move {
            first_cold
                .resolver(
                    cell,
                    move || {
                        let selector = live_resolver().selector;
                        let (selector, persisted, _status, _receipt) =
                            super::load_and_restore(selector, late_dir);
                        Ok(VerifiedResolver {
                            selector,
                            persisted: Some(persisted),
                            writer: None,
                            receipt: None,
                        })
                    },
                    // The empty fallback: a fresh fake live resolver, no read.
                    || Ok(live_resolver()),
                )
                .await
        });
        let empty = bounded(first)
            .await
            .expect("timeout join")
            .expect("published resolver");
        // Hand-derived oracle at the timeout publication: the gate parks the
        // owner before the physical persist::load (entered 1, read 0,
        // completed 0) and exactly one EMPTY resolver was published.
        let counts = super::read_counts(&snapshot);
        assert_eq!(counts.0 - baseline.0, 1);
        assert_eq!(counts.1 - baseline.1, 0);
        assert_eq!(counts.2 - baseline.2, 0);
        assert_eq!(coordinator.publication_count(), 1);
        assert_eq!(empty.cached_entry("late.test"), None);
        // A REAL resolution on the published resolver: the two independent
        // witnesses agree and insert one live address into ITS cache.
        let live_address = Ipv4Addr::new(9, 9, 9, 11);
        assert_eq!(empty.resolve("late.test").await, Ok(live_address));
        // Release the held owner: its read then starts and completes
        // (read 1, completed 1), but its separate
        // resolver loses the `set` — the late row never reaches the live
        // selector and no second publication happens.
        drop(_release);
        super::until_reads_completed(&snapshot, baseline.2 + 1).await;
        // Two publish attempts: the timeout waiter's (won) and the late
        // owner's (lost); only then is the late row provably not published.
        coordinator.until_publish_attempts(2).await;
        let counts = super::read_counts(&snapshot);
        assert_eq!(counts.0 - baseline.0, 1);
        assert_eq!(counts.1 - baseline.1, 1);
        assert_eq!(counts.2 - baseline.2, 1);
        assert_eq!(coordinator.publication_count(), 1);
        let subsequent_cold = Arc::clone(&coordinator);
        let subsequent = tokio::spawn(async move {
            subsequent_cold
                .resolver(
                    cell,
                    || panic!("late initializer must not run"),
                    || panic!("late fallback"),
                )
                .await
        });
        let subsequent = bounded(subsequent)
            .await
            .expect("join")
            .expect("same resolver");
        assert!(std::ptr::eq(empty, subsequent));
        assert_eq!(
            subsequent.cached_entry("late.test").map(|row| row.0),
            Some(live_address),
        );
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

#[tokio::test]
async fn role_restart_reuses_published_resolver_without_reload() {
    bounded(async {
        let coordinator = coordinator();
        let cell = leaked_cell();
        let reads = Arc::new(AtomicUsize::new(0));
        let initializer_reads = Arc::clone(&reads);
        let first_cold = Arc::clone(&coordinator);
        let first = first_cold
            .resolver(
                cell,
                move || {
                    initializer_reads.fetch_add(1, Ordering::Relaxed);
                    Ok(live_resolver())
                },
                || panic!("first caller must win the election, not time out"),
            )
            .await
            .expect("initial resolver");
        let second_cold = Arc::clone(&coordinator);
        let second = second_cold
            .resolver(
                cell,
                || panic!("role restart reloaded"),
                || panic!("second fallback"),
            )
            .await
            .expect("reused resolver");
        assert!(std::ptr::eq(first, second));
        // Hand-derived oracle: the first access runs the initializer once
        // (count 1); the second access reuses the published resolver (adds
        // 0) with exactly one publication.
        assert_eq!(reads.load(Ordering::Relaxed), 1);
        assert_eq!(coordinator.publication_count(), 1);
    })
    .await;
}

#[test]
fn production_single_flight_has_one_read_and_one_publication() {
    // Spawn this harness for exactly one ignored child test: the child runs
    // in a FRESH PROCESS, so no other test in the parent process can have
    // started the production coordinator or read a snapshot. CI runs this
    // runnable parent; the ignored child is never selected directly.
    const PROD_CHILD: &str = concat!(
        "startup::preflight::secure::select::cache::program::",
        "cold_tests::production_single_flight_child",
    );
    let executable = std::env::current_exe().expect("locate the harness executable");
    let mut command = Command::new(executable);
    command
        .args(["--ignored", "--exact", PROD_CHILD, "--nocapture"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::startup::tests::child_support::run_bounded_child(
        &mut command,
        PROD_CHILD,
        Duration::from_secs(90),
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn production_single_flight_child() {
    let dir = temp_dir("prod-child");
    let snapshot = dir.join(persist::FILE_NAME);
    let fingerprint = super::super::super::catalog_fingerprint().expect("fingerprint");
    let row = fixture_row("shared.test", Ipv4Addr::new(9, 9, 9, 7));
    persist::save(&snapshot, fingerprint, &[row]).expect("production child snapshot fixture");
    let baseline = super::read_counts(&snapshot);
    // The test-only persistence override is set BEFORE the first resolver
    // call of the fresh process.
    assert!(super::super::super::set_persistence_data_dir_for_test(
        dir.clone()
    ));
    let gate =
        crate::startup::preflight::secure::select::tests::arm_cold_load_gate(snapshot.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("child runtime");
    runtime.block_on(async {
        // Both role starts share this one entry: ClientRole::start
        // (role/client/mod.rs:276) and ServerRole::start
        // (role/server/mod.rs:275) each call `resolve_for_role`
        // (preflight/resolve.rs:455), which calls `resolve_network` at :459,
        // whose verified host resolution reaches `verified_resolver` around
        // resolve.rs:77 and :93. These two concurrent calls exercise that
        // shared production entry (not the full role bodies).
        let first = tokio::spawn(crate::startup::preflight::secure::verified_resolver());
        let second = tokio::spawn(crate::startup::preflight::secure::verified_resolver());
        super::PRODUCTION_COLD.until_waiters(2).await;
        super::until_entered(&snapshot, baseline.0 + 1).await;
        drop(gate);
        let first_result = bounded(first)
            .await
            .expect("first join")
            .expect("first resolver");
        let second_result = bounded(second)
            .await
            .expect("second join")
            .expect("second resolver");
        assert!(std::ptr::eq(first_result, second_result));
        // Hand-derived oracle: two concurrent production-entry callers, ONE
        // elected owner thread, so entered = read = completed = baseline + 1,
        // exactly ONE publication, and both callers share one resolver.
        let counts = super::read_counts(&snapshot);
        assert_eq!(counts.0 - baseline.0, 1);
        assert_eq!(counts.1 - baseline.1, 1);
        assert_eq!(counts.2 - baseline.2, 1);
        assert_eq!(super::PRODUCTION_COLD.publication_count(), 1);
        // Hand-derived oracle: the single elected owner restored the cold
        // rows, so the shared resolver exposes the seeded `shared.test`
        // row (9.9.9.7) to the first caller.
        assert_eq!(
            first_result.cached_entry("shared.test").map(|row| row.0),
            Some(Ipv4Addr::new(9, 9, 9, 7)),
        );
    });
    // Restart after publication: no new owner, no new read, same resolver.
    let again = runtime
        .block_on(async { bounded(crate::startup::preflight::secure::verified_resolver()).await })
        .expect("restarted resolver");
    let counts = super::read_counts(&snapshot);
    assert_eq!(counts.0, baseline.0 + 1);
    assert_eq!(counts.1, baseline.1 + 1);
    assert_eq!(counts.2, baseline.2 + 1);
    assert_eq!(super::PRODUCTION_COLD.publication_count(), 1);
    let first_again = runtime
        .block_on(async { bounded(crate::startup::preflight::secure::verified_resolver()).await })
        .expect("restarted resolver");
    assert!(std::ptr::eq(again, first_again));
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn system_and_numeric_only_starts_have_zero_cache_io() {
    // Spawn this harness for exactly one ignored child test: the child runs
    // in a FRESH PROCESS, so no other test in the parent process can have
    // started the production coordinator or read a snapshot.
    const ZERO_IO_CHILD: &str = concat!(
        "startup::preflight::secure::select::cache::program::",
        "cold_tests::system_and_numeric_zero_cache_io_child",
    );
    let executable = std::env::current_exe().expect("locate the harness executable");
    let mut command = Command::new(executable);
    command
        .args(["--ignored", "--exact", ZERO_IO_CHILD, "--nocapture"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::startup::tests::child_support::run_bounded_child(
        &mut command,
        ZERO_IO_CHILD,
        Duration::from_secs(90),
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn system_and_numeric_zero_cache_io_child() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("child runtime");
    runtime.block_on(async {
        // System mode: the configured host is localhost, so the system path
        // stays local and never contacts an external resolver.
        let system = network_with_mode(Some("system"), &["localhost:6881"]);
        let resolved = resolve_network(Some(&system)).await.expect("system mode");
        assert!(resolved.is_some());
        // Numeric-only verified settings: the dispatcher returns before any
        // resolver is built, so no host name is ever resolved.
        let numeric = network_with_mode(Some("verified"), &["192.0.2.4:6881"]);
        let unchanged = resolve_network(Some(&numeric)).await.expect("numeric only");
        assert!(unchanged.is_none());
    });
    // Both paths bypass the production coordinator entirely, so the total
    // `persist::load` count is exactly zero and no coordinator owner ever
    // started in this fresh process.
    assert_eq!(super::total_read_count(), 0);
    assert!(!super::production_coordinator_started());
}

fn network_with_mode(mode: Option<&str>, entries: &[&str]) -> crate::config::NetworkSettings {
    let mut hosts = String::new();
    for entry in entries {
        hosts.push_str(&format!("            {entry}\n"));
    }
    let mode_line = mode.map_or(String::new(), |value| {
        format!("    bootstrap_dns: {value}\n")
    });
    let text = format!(
        concat!(
            "target: 127.0.0.1:9000\nnetwork: {{\n{mode_line}    mainline: {{\n",
            "        bootstrap: [\n{hosts}        ]\n    }}\n",
            "    signaling: {{\n        bind: 0.0.0.0:0\n    }}\n",
            "    ygg: {{\n        peers: [\n            tcp://127.0.0.1:9001\n",
            "        ]\n    }}\n}}\n"
        ),
        mode_line = mode_line,
        hosts = hosts,
    );
    crate::config::ServerConfig::from_text(&text, &crate::config::ServerOverrides::default())
        .expect("local test configuration")
        .network()
        .expect("network config")
        .clone()
}

struct GateRelease(Option<ColdLoadGateGuard>);

impl Drop for GateRelease {
    fn drop(&mut self) {
        self.0.take();
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "shaar-dns-cache-b3a-{}-{}-{tag}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("temporary directory");
    path
}

#[test]
fn persisted_snapshot_fixture_uses_real_disk_format() {
    let dir = temp_dir("fixture");
    let path = dir.join(persist::FILE_NAME);
    let fingerprint = super::super::super::catalog_fingerprint().expect("fingerprint");
    let row = fixture_row("fixture.test", Ipv4Addr::new(9, 9, 9, 9));
    persist::save(&path, fingerprint, &[row]).expect("real persistence snapshot write");
    let entries = persist::load(&path, fingerprint, super::super::super::unix_now_ms())
        .expect("real persistence snapshot read");
    // Hand-derived oracle: one row saved to disk is exactly one row loaded.
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "fixture.test");
    std::fs::remove_dir_all(dir).expect("cleanup");
}
