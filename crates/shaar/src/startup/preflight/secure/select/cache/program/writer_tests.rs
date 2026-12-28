//! Deterministic tests of the coalescing bootstrap DNS writer (leaf
//! DNS-CACHE-B3b): temporary directories, offline, and NO sleep as an
//! oracle — every wait is a counted seam notification or a bounded
//! channel release. The two-process case follows the child isolation
//! convention of `cache/program/cold_tests.rs`.

use std::future::Future;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::super::super::VerifiedResolver;
use super::super::super::engine::{AttemptClient, Selector, SystemClock};
use super::super::super::{catalog_fingerprint, unix_now_ms};
use super::writer::{DRAIN_BOUND, Writer, save_seam, save_wanted};
use crate::startup::preflight::resolve::persist;
use crate::startup::preflight::secure::select::descriptor::{
    EndpointDesc, EndpointKind, OperatorId, ProviderId,
};
use crate::startup::preflight::secure::transport::{Limits, WireError};
use crate::startup::preflight::secure::wire::AnswerSet;

fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "shaar-dns-cache-b3b-{}-{}-{tag}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("temporary directory");
    path
}

/// The fake agreeing attempt client: every attempt answers the same PUBLIC
/// address, so two independent witnesses agree and one live entry is
/// inserted into the engine cache.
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

/// One DoT endpoint per provider; the witnesses differ in BOTH registrable
/// name and IPv4 /24, so two of them can agree (the independence rule).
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
        .expect("writer test timed out")
}

fn flake_detail(record: &std::cell::OnceCell<Arc<save_seam::SaveRecord>>) -> String {
    record
        .get()
        .map(|record| {
            format!(
                "counts={:?} ordered_save_rows={:?}",
                record.counts(),
                record.captured().iter().map(Vec::len).collect::<Vec<_>>()
            )
        })
        .unwrap_or_else(|| "save record unavailable".to_owned())
}

/// A persisted resolver with its writer attached, NOT launched, over its
/// own temporary directory and an installed save record.
async fn unlaunched_resolver(tag: &str) -> (VerifiedResolver, PathBuf, Arc<save_seam::SaveRecord>) {
    let dir = temp_dir(tag);
    let path = dir.join(persist::FILE_NAME);
    let endpoints = vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)];
    let selector = Selector::with_parts(
        endpoints,
        0,
        Arc::new(SystemClock::new()),
        Arc::new(AgreeingClient),
    );
    let (resolver, _status) =
        VerifiedResolver::for_test_with_persistence(selector, dir.clone()).await;
    let record = save_seam::install(&path);
    (resolver, dir, record)
}

/// [`unlaunched_resolver`] with its writer task launched.
async fn writer_resolver(tag: &str) -> (VerifiedResolver, PathBuf, Arc<save_seam::SaveRecord>) {
    let parts = unlaunched_resolver(tag).await;
    writer(&parts.0).launch();
    parts
}

fn writer(resolver: &VerifiedResolver) -> &Writer {
    resolver.writer.as_ref().expect("attached writer")
}

/// One role generation's stand-in: a runtime that ends when dropped.
fn generation_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

fn saved_names(path: &Path) -> Vec<String> {
    let entries = persist::load(
        path,
        catalog_fingerprint().expect("fingerprint"),
        unix_now_ms(),
    )
    .expect("valid document");
    let mut names: Vec<_> = entries
        .iter()
        .map(|row| row.0.as_str().to_owned())
        .collect();
    names.sort_unstable();
    names
}

async fn agree(resolver: &VerifiedResolver, name: &str) {
    resolver.resolve(name).await.expect("agreement");
}

/// (a) One agreement gives exactly one started and one completed save.
#[tokio::test]
async fn one_agreement_saves_exactly_once() {
    bounded(async {
        let (resolver, dir, record) = writer_resolver("one").await;
        let path = dir.join(persist::FILE_NAME);
        agree(&resolver, "alpha.test").await;
        save_seam::until_completed(&path, 1).await;
        // Hand-derived oracle: one agreement -> exactly ONE physical save.
        assert_eq!(record.counts(), (1, 1));
        let entries = persist::load(
            &path,
            catalog_fingerprint().expect("fingerprint"),
            unix_now_ms(),
        )
        .expect("valid document");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.as_str(), "alpha.test");
        assert_eq!(entries[0].1, Ipv4Addr::new(9, 9, 9, 11));
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

/// (b) Save A started and held, agreement B recorded, A released: exactly
/// ONE follow-up save whose rows are the complete newer export, and the
/// final file equals that one complete document with B's original time.
#[tokio::test]
async fn held_save_is_followed_by_one_complete_save_of_the_newer_state() {
    let record_slot = std::cell::OnceCell::new();
    let mut flake = crate::startup::facade::tests::Flake959Guard::new("held_setup", || {
        flake_detail(&record_slot)
    });
    bounded(async {
        let (resolver, dir, record) = writer_resolver("coalesce").await;
        let _ = record_slot.set(Arc::clone(&record));
        let path = dir.join(persist::FILE_NAME);
        let (release, held) = std::sync::mpsc::channel::<()>();
        record.set_hold(held);
        flake.mark("agree_first");
        agree(&resolver, "alpha.test").await;
        // Save A started (its rows are captured) and is parked in the hold.
        flake.mark("wait_save_started");
        save_seam::until_started(&path, 1).await;
        flake.mark("verify_held");
        assert_eq!(record.counts(), (1, 0));
        assert_eq!(record.captured().len(), 1);
        assert_eq!(record.captured()[0][0].0.as_str(), "alpha.test");
        // Agreement B while A is in flight: dirty, but no second save yet.
        let before_b = unix_now_ms();
        flake.mark("agree_second");
        agree(&resolver, "beta.test").await;
        let after_b = unix_now_ms();
        flake.mark("verify_still_held");
        assert_eq!(record.counts(), (1, 0));
        // Release A: exactly ONE follow-up save of the complete newer state.
        flake.mark("release_held");
        release.send(()).expect("release the held save");
        flake.mark("wait_followup_completion");
        save_seam::until_completed(&path, 2).await;
        flake.mark("verify_followup_document");
        assert_eq!(record.counts(), (2, 2));
        // The final file is exactly ONE complete document of the newer
        // state: its rows equal the SECOND save's captured export verbatim
        // (never a delta or a union), and beta carries its ORIGINAL
        // agreement time from the window around its live agreement.
        let entries = persist::load(
            &path,
            catalog_fingerprint().expect("fingerprint"),
            unix_now_ms(),
        )
        .expect("valid document");
        let captured_b = &record.captured()[1];
        // The document stores whole seconds, so the loaded times are the
        // captured ones truncated to the second.
        let loaded: Vec<_> = entries.iter().map(|e| (e.0.as_str(), e.1, e.2)).collect();
        let sent: Vec<_> = captured_b
            .iter()
            .map(|e| (e.0.as_str(), e.1, e.2 / 1_000 * 1_000))
            .collect();
        assert!(loaded == sent);
        // Rows agreed within one millisecond tie in the export order, so
        // the rows are found by name, never by position.
        assert!(captured_b.iter().any(|row| row.0 == "alpha.test"));
        let beta = captured_b
            .iter()
            .find(|row| row.0 == "beta.test")
            .expect("beta row");
        let beta_secs = beta.2 / 1_000;
        assert!(beta_secs >= before_b / 1_000 && beta_secs <= after_b / 1_000);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
    flake.mark("held_complete");
}

/// (c) A failed save (removed directory) keeps the dirty revision, no
/// retry loop fires, and the NEXT agreement writes BOTH entries.
#[tokio::test]
async fn a_failed_save_keeps_the_revision_for_the_next_agreement() {
    let record_slot = std::cell::OnceCell::new();
    let mut flake = crate::startup::facade::tests::Flake959Guard::new("failed_save_setup", || {
        flake_detail(&record_slot)
    });
    bounded(async {
        let (resolver, dir, record) = writer_resolver("retain").await;
        let _ = record_slot.set(Arc::clone(&record));
        let path = dir.join(persist::FILE_NAME);
        // Make the physical save genuinely fail: a regular file takes the
        // directory path, so the save cannot create its parent (a merely
        // missing directory is recreated by the save and would succeed).
        std::fs::remove_dir_all(&dir).expect("removed directory");
        std::fs::write(&dir, b"blocker").expect("a file in place of the directory");
        flake.mark("agree_first");
        agree(&resolver, "alpha.test").await;
        flake.mark("wait_failed_save");
        save_seam::until_completed(&path, 1).await;
        flake.mark("verify_no_retry");
        // Hand-derived oracle: exactly ONE attempted save, it failed, and
        // NO retry loop fired — the count stays at one.
        assert_eq!(record.counts(), (1, 1));
        assert!(!path.exists(), "the failed save left no document");
        // Recreate the directory; the NEXT agreement wakes the writer and
        // its single save covers BOTH entries (the retained revision).
        flake.mark("restore_directory");
        std::fs::remove_file(&dir).expect("removed blocker file");
        std::fs::create_dir_all(&dir).expect("recreated directory");
        flake.mark("agree_after_repair");
        agree(&resolver, "beta.test").await;
        flake.mark("wait_recovery_save");
        save_seam::until_completed(&path, 2).await;
        flake.mark("verify_recovered_document");
        assert_eq!(record.counts(), (2, 2));
        let entries = persist::load(
            &path,
            catalog_fingerprint().expect("fingerprint"),
            unix_now_ms(),
        )
        .expect("valid document");
        let mut names: Vec<_> = entries.iter().map(|row| row.0.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["alpha.test", "beta.test"]);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
    flake.mark("failed_complete");
}

/// (c2) The wake that follows a failed save was delivered before it (a permit stored ahead of the
/// loop, or one that arrived during the save), so it must not retry the retained revision: only a
/// fresh revision or the drain saves. The end-to-end form of this is test (c), whose count of one
/// failed save used to depend on whether that stale wake had a permit waiting.
#[test]
fn a_retained_revision_alone_never_starts_a_save() {
    assert!(!save_wanted(false, true, false));
    assert!(save_wanted(false, true, true));
    assert!(save_wanted(true, false, false));
    assert!(save_wanted(true, true, false));
    assert!(!save_wanted(false, false, true));
}

/// (d) A clean drain performs ZERO writes; a dirty drain performs exactly
/// one write and is joined before the drain (the role-finish hook)
/// returns — the file is on disk when `drain` returns. The multi-thread
/// flavor is REQUIRED: `drain` blocks its calling thread in a bounded
/// wait, and the writer task must stay runnable on another worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clean_drain_writes_nothing_and_a_dirty_drain_joins_one_write() {
    bounded(async {
        let (resolver, dir, record) = writer_resolver("drain").await;
        let path = dir.join(persist::FILE_NAME);
        // Clean drain: the writer is idle; the drain completes with ZERO
        // writes and the counter proves it.
        resolver.writer.as_ref().expect("writer").drain(DRAIN_BOUND);
        assert_eq!(record.counts(), (0, 0));
        // Dirty drain: one agreement, then the drain waits for its ONE
        // physical save (the release runs after the save completed).
        agree(&resolver, "alpha.test").await;
        resolver.writer.as_ref().expect("writer").drain(DRAIN_BOUND);
        assert_eq!(record.counts(), (1, 1));
        assert!(path.is_file(), "the drained revision reached the disk");
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

/// A writer that ended with its runtime is launched again by the next entry, and saves.
#[test]
fn the_writer_of_a_second_runtime_saves() {
    let first = generation_runtime();
    let (resolver, dir, record) = first.block_on(writer_resolver("second"));
    let path = dir.join(persist::FILE_NAME);
    first.block_on(bounded(async {
        agree(&resolver, "alpha.test").await;
        save_seam::until_completed(&path, 1).await;
    }));
    drop(first);
    generation_runtime().block_on(bounded(async {
        writer(&resolver).launch();
        agree(&resolver, "beta.test").await;
        save_seam::until_completed(&path, 2).await;
    }));
    assert_eq!(record.counts(), (2, 2));
    assert_eq!(saved_names(&path), ["alpha.test", "beta.test"]);
    std::fs::remove_dir_all(dir).expect("cleanup");
}

/// What a dead writer could not save is saved by the next one, with no new agreement.
#[test]
fn a_new_writer_saves_the_revision_left_by_a_dead_one() {
    let first = generation_runtime();
    let (resolver, dir, record) = first.block_on(writer_resolver("left"));
    let path = dir.join(persist::FILE_NAME);
    std::fs::remove_dir_all(&dir).expect("removed directory");
    std::fs::write(&dir, b"blocker").expect("a file in place of the directory");
    first.block_on(bounded(async {
        agree(&resolver, "alpha.test").await;
        save_seam::until_completed(&path, 1).await;
    }));
    drop(first);
    std::fs::remove_file(&dir).expect("removed blocker file");
    generation_runtime().block_on(bounded(async {
        writer(&resolver).launch();
        save_seam::until_completed(&path, 2).await;
    }));
    assert_eq!(record.counts(), (2, 2));
    assert_eq!(saved_names(&path), ["alpha.test"]);
    std::fs::remove_dir_all(dir).expect("cleanup");
}

/// A drain without a writer task, never launched or ended with its runtime, returns at once.
#[test]
fn a_drain_without_a_writer_returns_at_once() {
    const LONG: Duration = Duration::from_secs(60);
    let runtime = generation_runtime();
    let (resolver, dir, record) = runtime.block_on(unlaunched_resolver("absent"));
    let started = Instant::now();
    writer(&resolver).drain(LONG);
    runtime.block_on(async { writer(&resolver).launch() });
    drop(runtime);
    writer(&resolver).drain(LONG);
    writer(&resolver).drain(LONG);
    assert!(started.elapsed() < LONG, "a drain waited for no writer");
    assert_eq!(record.counts(), (0, 0));
    std::fs::remove_dir_all(dir).expect("cleanup");
}

/// A drain that timed out unregisters itself, and the next one still joins the save.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_drain_leaves_later_drains_working() {
    let record = std::cell::OnceCell::new();
    let mut flake =
        crate::startup::facade::tests::Flake959Guard::new("setup", || flake_detail(&record));
    bounded(async {
        let (resolver, dir, save_record) = writer_resolver("timeout").await;
        let _ = record.set(save_record.clone());
        let path = dir.join(persist::FILE_NAME);
        let (release, held) = std::sync::mpsc::channel::<()>();
        save_record.set_hold(held);
        agree(&resolver, "alpha.test").await;
        flake.mark("held_save_wait");
        save_seam::until_started(&path, 1).await;
        flake.mark("timed_drain");
        writer(&resolver).drain(Duration::from_millis(20));
        assert_eq!(
            save_record.counts(),
            (1, 0),
            "the drain gave up on a held save"
        );
        assert!(!writer(&resolver).drain_registered());
        flake.mark("release_held_save");
        release.send(()).expect("release the held save");
        agree(&resolver, "beta.test").await;
        flake.mark("later_drain");
        writer(&resolver).drain(DRAIN_BOUND);
        assert_eq!(save_record.counts(), (2, 2));
        assert_eq!(saved_names(&path), ["alpha.test", "beta.test"]);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

/// (e) Two fresh child processes write REPLACING snapshots into ONE
/// shared directory: after each child the file is exactly ONE complete
/// document of that child's input — never a union of both.
#[test]
fn two_processes_replacing_snapshots_leave_one_complete_input() {
    const CHILD: &str = concat!(
        "startup::preflight::secure::select::cache::program::",
        "writer_tests::replacement_snapshot_child",
    );
    let dir = temp_dir("replace");
    let executable = std::env::current_exe().expect("locate the harness executable");
    for rows in ["alpha", "beta"] {
        let mut command = Command::new(&executable);
        command
            .args(["--ignored", "--exact", CHILD, "--nocapture"])
            .env("SHAAR_B3B_SHARED_DIR", &dir)
            .env("SHAAR_B3B_ROWS", rows)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::startup::tests::child_support::run_bounded_child(
            &mut command,
            CHILD,
            Duration::from_secs(90),
        );
        let path = dir.join(persist::FILE_NAME);
        let entries = persist::load(
            &path,
            catalog_fingerprint().expect("fingerprint"),
            unix_now_ms(),
        )
        .expect("valid document");
        // Hand-derived oracle: last successful rename wins — exactly one
        // row, and it is THIS child's input, never a union.
        assert_eq!(entries.len(), 1);
        let expected = if rows == "alpha" {
            "alpha.test"
        } else {
            "beta.test"
        };
        assert_eq!(entries[0].0.as_str(), expected);
    }
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn replacement_snapshot_child() {
    let dir = std::env::var("SHAAR_B3B_SHARED_DIR").expect("shared directory");
    let which = std::env::var("SHAAR_B3B_ROWS").expect("rows selector");
    let rows = match which.as_str() {
        "alpha" => vec![(
            "alpha.test".to_owned(),
            Ipv4Addr::new(9, 9, 9, 1),
            unix_now_ms(),
        )],
        "beta" => vec![(
            "beta.test".to_owned(),
            Ipv4Addr::new(9, 9, 9, 2),
            unix_now_ms(),
        )],
        other => panic!("unknown rows selector: {other}"),
    };
    persist::save(
        &Path::new(&dir).join(persist::FILE_NAME),
        catalog_fingerprint().expect("fingerprint"),
        &rows,
    )
    .expect("child snapshot write");
}
