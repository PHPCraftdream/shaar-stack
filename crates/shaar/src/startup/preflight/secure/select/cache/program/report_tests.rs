//! Tests of the bootstrap DNS cache startup receipt (leaf DNS-CACHE-B3c):
//! pure age-boundary classification oracles, the real cold-load receipt
//! over temporary directories (missing file, malformed row), the
//! production timeout fallback target, and the sink emission contract. All
//! offline; the real user data directory is never touched.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::super::super::engine::Selector;
use super::report::classify_at_load;
use crate::config::NetworkSettings;
use crate::network::observe::{SinkContext, SinkHandle, install_sink};
use crate::startup::preflight::resolve::{a3_seam, persist, resolve_for_role};
use crate::startup::preflight::secure::a3;

const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
const DAY_SECS: u64 = 24 * 60 * 60;
/// Fixed classification clock (Unix ms); fixture rows are agreed before it.
const NOW_MS: u64 = 1_700_000_000_000;

/// Unique temp directory per test (never the real user data dir).
fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "shaar-dns-cache-b3c-{}-{}-{tag}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("temporary directory");
    path
}

/// One fixture row agreed `age_ms` before the classification clock.
fn row(name: &str, age_ms: u64) -> persist::Exported {
    (name.to_owned(), Ipv4Addr::new(9, 9, 9, 10), NOW_MS - age_ms)
}

/// The production-shape settings fixture (parsed like every other config).
fn network_with_mode(mode: Option<&str>, entries: &[&str]) -> NetworkSettings {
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

/// (a) Fixture ages 3, 8 and 31 days: restored=2, fresh=1, stale=1,
/// dropped_expired=1, exact youngest and oldest ages at the load clock.
#[test]
fn fixture_ages_three_eight_and_thirty_one_days_classify_exactly() {
    let rows = vec![
        row("a.test", 3 * DAY_MS),
        row("b.test", 8 * DAY_MS),
        row("c.test", 31 * DAY_MS),
    ];
    let (kept, receipt) = classify_at_load(&rows, NOW_MS);
    // Hand-derived oracle: 3 days < 7 days is fresh; 8 days sits in the
    // 7..=30-day stale window; 31 days is past the 30-day cutoff and is
    // dropped before the restore. Ages are exact at the injected clock.
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[0].0, "a.test");
    assert_eq!(kept[1].0, "b.test");
    assert_eq!(receipt.restored_entries, 2);
    assert_eq!(receipt.fresh_entries, 1);
    assert_eq!(receipt.stale_entries, 1);
    assert_eq!(receipt.dropped_expired_entries, 1);
    assert_eq!(receipt.youngest_age_secs, 3 * DAY_SECS);
    assert_eq!(receipt.oldest_age_secs, 8 * DAY_SECS);
    assert!(!receipt.document_rejected);
}

/// (b) Boundary oracles: exactly 7 days is stale and restored; exactly 30
/// days is still eligible (stale window boundary inclusive); 30 days plus
/// one second is dropped as expired.
#[test]
fn exact_boundaries_seven_and_thirty_days() {
    let (kept, receipt) = classify_at_load(&[row("a.test", 7 * DAY_MS)], NOW_MS);
    assert_eq!(kept.len(), 1);
    assert_eq!(receipt.fresh_entries, 0);
    assert_eq!(receipt.stale_entries, 1);
    assert_eq!(receipt.youngest_age_secs, 7 * DAY_SECS);
    let (kept, receipt) = classify_at_load(&[row("b.test", 30 * DAY_MS)], NOW_MS);
    assert_eq!(kept.len(), 1);
    assert_eq!(receipt.restored_entries, 1);
    assert_eq!(receipt.stale_entries, 1);
    let (kept, receipt) = classify_at_load(&[row("c.test", 30 * DAY_MS + 1_000)], NOW_MS);
    assert!(kept.is_empty());
    assert_eq!(receipt.dropped_expired_entries, 1);
    assert_eq!(receipt.restored_entries, 0);
    assert_eq!(receipt.youngest_age_secs, 0);
    assert_eq!(receipt.oldest_age_secs, 0);
}

/// (c) The real adapter cold load over temp directories: a missing file
/// gives the fixed `Missing` class, and a malformed row rejects the whole
/// document with zero restored rows.
#[test]
fn missing_file_and_malformed_row_over_the_real_cold_path() {
    let dir = temp_dir("missing");
    let (_selector, _persisted, status, receipt) =
        super::load_and_restore(Selector::new(Vec::new(), 0), dir.clone());
    assert_eq!(status, Some(persist::CacheIoStatus::Missing));
    let line = receipt.line();
    assert!(line.contains("load_status=no persisted document"), "{line}");
    assert!(line.contains("restored_entries=0"));
    assert!(line.ends_with("document_rejected=false"));
    assert!(!receipt.document_rejected);
    // One malformed (non-canonical) row: the whole document is rejected
    // (the existing all-or-nothing behavior, unchanged) and the receipt
    // reports it with zero restored rows.
    let entry = persist::format::Entry {
        name: "Bad.test".to_owned(),
        address: "9.9.9.11".to_owned(),
        agreed_at_secs: NOW_MS / 1_000,
    };
    let document = persist::format::Document {
        version: persist::format::VERSION,
        fingerprint: super::super::super::catalog_fingerprint().expect("catalog fingerprint"),
        entries: vec![entry],
    };
    std::fs::write(
        dir.join(persist::FILE_NAME),
        ktav::to_string(&document).expect("ktav render"),
    )
    .expect("fixture write");
    let (_selector, _persisted, status, receipt) =
        super::load_and_restore(Selector::new(Vec::new(), 0), dir.clone());
    assert_eq!(status, Some(persist::CacheIoStatus::Mismatch));
    assert_eq!(receipt.restored_entries, 0);
    assert!(receipt.document_rejected);
    assert!(
        receipt
            .line()
            .contains("load_status=persisted document rejected"),
        "{}",
        receipt.line()
    );
    std::fs::remove_dir_all(dir).expect("cleanup");
}

/// (d) The production cold-read timeout fallback target reports the fixed
/// `Timeout` class: the variant is really constructed on the production
/// path. The data-dir override is a process-wide global set before the first
/// resolver call, so the body runs in a fresh child process.
#[test]
fn the_production_timeout_fallback_reports_the_timeout_class() {
    const CHILD: &str = concat!(
        "startup::preflight::secure::select::cache::program::",
        "report_tests::timeout_fallback_receipt_child",
    );
    let executable = std::env::current_exe().expect("locate the harness executable");
    let mut command = Command::new(executable);
    command
        .args(["--ignored", "--exact", CHILD, "--nocapture"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::startup::tests::child_support::run_bounded_child(
        &mut command,
        CHILD,
        Duration::from_secs(90),
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn timeout_fallback_receipt_child() {
    let dir = temp_dir("timeout");
    assert!(super::super::super::set_persistence_data_dir_for_test(
        dir.clone()
    ));
    let resolver = super::build_resolver(false).expect("timeout fallback resolver");
    let receipt = resolver
        .receipt
        .as_ref()
        .expect("the timeout fallback carries a receipt");
    assert_eq!(receipt.restored_entries, 0);
    assert!(!receipt.document_rejected);
    let line = receipt.line();
    assert!(
        line.contains("load_status=persisted document read timeout"),
        "{line}"
    );
    // The with-read target over the same EMPTY directory reports Missing.
    let resolver = super::build_resolver(true).expect("with-read resolver");
    let receipt = resolver.receipt.as_ref().expect("receipt");
    let line = receipt.line();
    assert!(line.contains("load_status=no persisted document"), "{line}");
    std::fs::remove_dir_all(dir).expect("cleanup");
}

/// (e1) A completed verified-host preflight emits exactly ONE receipt line
/// on its own sink, ALSO when the later resolution fails. Offline: the
/// witness resolver is installed but the queried name is NOT registered, so
/// the seam fails closed (`NoQuorum`) before any attempt — the receipt was
/// already emitted before the batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_preflight_emits_one_line_even_when_the_later_resolution_fails() {
    let _scope = a3_seam::ScopeGuard::acquire();
    let first = a3::start_witness(
        Ipv4Addr::new(127, 0, 0, 1),
        "r-a.witness-a.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    let second = a3::start_witness(
        Ipv4Addr::new(127, 0, 1, 1),
        "r-b.witness-b.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    a3::install_witness_resolver(&[&first, &second]);
    let settings = network_with_mode(Some("verified"), &["receipt-fail.probe.test:6881"]);
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    let sink = SinkHandle::new(move |line: &str| captured.lock().unwrap().push(line.to_owned()));
    // The preflight future is not `Send`: drive it on the test task itself.
    let task = SinkContext::from_sink(sink).wrap(async move {
        let outcome = resolve_for_role("client", Some(&settings)).await;
        assert!(outcome.is_err(), "the unregistered name fails closed");
    });
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("preflight bound");
    let captured = lines.lock().unwrap().clone();
    let receipts: Vec<_> = captured
        .iter()
        .filter(|line| line.starts_with("shaar: bootstrap-dns-cache "))
        .collect();
    assert_eq!(receipts.len(), 1, "{captured:?}");
}

/// (e2) The system-resolver and numeric-only paths emit NO receipt line:
/// they return before the resolver is built.
#[tokio::test]
async fn the_system_and_numeric_only_paths_emit_no_receipt_line() {
    let observe_line = |lines: &Arc<Mutex<Vec<String>>>| {
        let captured = Arc::clone(lines);
        SinkHandle::new(move |line: &str| captured.lock().unwrap().push(line.to_owned()))
    };
    // System mode: the verified resolver is never built, never emitted.
    let lines = Arc::new(Mutex::new(Vec::new()));
    install_sink(Some(observe_line(&lines)));
    let resolved = resolve_for_role(
        "client",
        Some(&network_with_mode(Some("system"), &["localhost:6881"])),
    )
    .await;
    install_sink(None);
    assert!(resolved.is_ok(), "the localhost system lookup succeeds");
    assert!(
        lines
            .lock()
            .unwrap()
            .iter()
            .all(|line| !line.starts_with("shaar: bootstrap-dns-cache ")),
        "{:?}",
        lines.lock().unwrap()
    );
    // Numeric-only verified settings: dispatch returns before any resolver.
    let lines = Arc::new(Mutex::new(Vec::new()));
    install_sink(Some(observe_line(&lines)));
    let resolved = resolve_for_role(
        "client",
        Some(&network_with_mode(Some("verified"), &["192.0.2.4:6881"])),
    )
    .await;
    install_sink(None);
    assert_eq!(resolved.expect("numeric only"), None);
    assert!(
        lines
            .lock()
            .unwrap()
            .iter()
            .all(|line| !line.starts_with("shaar: bootstrap-dns-cache ")),
        "{:?}",
        lines.lock().unwrap()
    );
}

/// (e3) Two concurrent verified-host preflights, each on its own sink:
/// each sink receives exactly its own ONE receipt line (the
/// `SinkContext::from_sink` isolation pattern of `facade/tests/sink.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_concurrent_preflights_keep_their_own_receipt_lines() {
    let _scope = a3_seam::ScopeGuard::acquire();
    let first = a3::start_witness(
        Ipv4Addr::new(127, 0, 0, 1),
        "t-a.witness-a.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    let second = a3::start_witness(
        Ipv4Addr::new(127, 0, 1, 1),
        "t-b.witness-b.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    a3::install_witness_resolver(&[&first, &second]);
    a3_seam::register_bootstrap_name("receipt-two.probe.test".to_owned());
    let settings = Arc::new(network_with_mode(
        Some("verified"),
        &["receipt-two.probe.test:6881"],
    ));
    let run = |lines: Arc<Mutex<Vec<String>>>| {
        let settings = Arc::clone(&settings);
        async move {
            let captured = Arc::clone(&lines);
            let sink =
                SinkHandle::new(move |line: &str| captured.lock().unwrap().push(line.to_owned()));
            let task = SinkContext::from_sink(sink).wrap(async move {
                resolve_for_role("client", Some(&settings))
                    .await
                    .expect("the witness pair agrees")
                    .expect("the host name resolved");
            });
            tokio::time::timeout(Duration::from_secs(20), task)
                .await
                .expect("preflight bound");
        }
    };
    let first_lines = Arc::new(Mutex::new(Vec::new()));
    let second_lines = Arc::new(Mutex::new(Vec::new()));
    let ((), ()) = tokio::join!(
        run(Arc::clone(&first_lines)),
        run(Arc::clone(&second_lines))
    );
    for (tag, lines) in [("first", &first_lines), ("second", &second_lines)] {
        let captured = lines.lock().unwrap().clone();
        let receipts: Vec<_> = captured
            .iter()
            .filter(|line| line.starts_with("shaar: bootstrap-dns-cache "))
            .collect();
        assert_eq!(receipts.len(), 1, "{tag}: {captured:?}");
    }
}
