//! Cold initialization of the process-wide verified resolver (leaf
//! DNS-CACHE-B3a): ONE single-flight coordinator per process elects one
//! detached owner thread that reads the persisted snapshot SYNCHRONOUSLY
//! (`persist::load`, no nested runtime, no `spawn_blocking`, no
//! `catch_unwind`); waiters subscribe on a `Notify`, and a waiter whose
//! one-second bound elapses on an empty cell publishes an empty-cache
//! resolver that a late owner can never overwrite.

#[cfg(test)]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use super::super::engine::Selector;
use super::super::{
    BootstrapDnsFailure, Persisted, VerifiedResolver, catalog_fingerprint, unix_now_ms,
};
use crate::startup::preflight::resolve::persist;

/// Maximum duration of the process's first persisted snapshot read.
pub(super) const COLD_LOAD_BOUND: Duration = Duration::from_secs(1);

#[cfg(test)]
static TOTAL_LOADS: AtomicUsize = AtomicUsize::new(0);

/// Test-only process-wide count of actual `persist::load` invocations.
#[cfg(test)]
pub(super) fn total_read_count() -> usize {
    TOTAL_LOADS.load(Ordering::Relaxed)
}

#[cfg(test)]
pub(super) fn production_coordinator_started() -> bool {
    PRODUCTION_COLD.started.load(Ordering::Relaxed)
}

/// Path-specific read counters with a completion notification (test-only):
/// `entered` when the loader reaches the armed gate, `read` immediately
/// before `persist::load`, `completed` (with `notify_waiters`) immediately
/// after — so tests await real read completions instead of yielding.
#[cfg(test)]
struct ReadCounts {
    entered: AtomicUsize,
    entered_signal: tokio::sync::Notify,
    read: AtomicUsize,
    completed: AtomicUsize,
    completed_signal: tokio::sync::Notify,
}

#[cfg(test)]
impl ReadCounts {
    fn enter(&self) {
        self.entered.fetch_add(1, Ordering::Relaxed);
        self.entered_signal.notify_waiters();
    }

    fn begin_read(&self) {
        self.read.fetch_add(1, Ordering::Relaxed);
        TOTAL_LOADS.fetch_add(1, Ordering::Relaxed);
    }

    fn finish_read(&self) {
        self.completed.fetch_add(1, Ordering::Relaxed);
        self.completed_signal.notify_waiters();
    }
}

#[cfg(test)]
static READ_COUNTS: LazyLock<Mutex<HashMap<PathBuf, Arc<ReadCounts>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
fn counts_for(path: &Path) -> Arc<ReadCounts> {
    READ_COUNTS
        .lock()
        .expect("read counter lock")
        .entry(path.to_owned())
        .or_insert_with(|| {
            Arc::new(ReadCounts {
                entered: AtomicUsize::new(0),
                entered_signal: tokio::sync::Notify::new(),
                read: AtomicUsize::new(0),
                completed: AtomicUsize::new(0),
                completed_signal: tokio::sync::Notify::new(),
            })
        })
        .clone()
}

/// `(entered, read, completed)` counters of one snapshot path.
#[cfg(test)]
pub(super) fn read_counts(path: &Path) -> (usize, usize, usize) {
    let counts = counts_for(path);
    (
        counts.entered.load(Ordering::Relaxed),
        counts.read.load(Ordering::Relaxed),
        counts.completed.load(Ordering::Relaxed),
    )
}

/// Await until `target` loader attempts of `path` have ENTERED the gate
/// (proving an owner thread physically reached the armed gate); notified per
/// entry, never spun.
#[cfg(test)]
pub(super) async fn until_entered(path: &Path, target: usize) {
    let counts = counts_for(path);
    loop {
        if counts.entered.load(Ordering::Relaxed) >= target {
            return;
        }
        let notified = counts.entered_signal.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if counts.entered.load(Ordering::Relaxed) >= target {
            return;
        }
        notified.await;
    }
}

/// Await until `target` snapshot reads of `path` have COMPLETED; the loader
/// notifies every completion, so this never spins on yields.
#[cfg(test)]
pub(super) async fn until_reads_completed(path: &Path, target: usize) {
    let counts = counts_for(path);
    loop {
        if counts.completed.load(Ordering::Relaxed) >= target {
            return;
        }
        let notified = counts.completed_signal.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if counts.completed.load(Ordering::Relaxed) >= target {
            return;
        }
        notified.await;
    }
}

/// Read and restore one persisted snapshot into the selector before publication.
///
/// The ONE synchronous owned loader of the persisted snapshot, run by the
/// coordinator's owner thread on the production cold start: parameterised
/// ONLY by the data directory (production passes [`persistence_data_dir`],
/// tests a temporary directory); the embedded catalog fingerprint is derived
/// via [`catalog_fingerprint`]. The whole load is bounded by
/// [`COLD_LOAD_BOUND`] through the coordinator's start `Instant`, not here.
/// Returns `(selector, persisted, status)`: `status` is `None` on a clean
/// load and otherwise the fixed redacted [`persist::CacheIoStatus`] class —
/// no path, name, content, key, or address is ever carried. Production
/// discards the status (a classified failure drops the persisted VIEW only:
/// the selector stays exactly the fresh cache it was handed, B1 behavior
/// unchanged, while the persistence target is still returned so a later
/// flush can create the snapshot); tests inspect it. On success the
/// VALIDATED rows are restored into the ENGINE's cache exactly once, here —
/// callers never restore separately.
///
/// Catalog rejection skips disk I/O and returns an unbound persisted target
/// so the resolver remains usable with an empty cache.
///
/// Under tests the existing path-keyed gate can hold only this read; an
/// unrelated path never waits on that gate. The wall-clock sample passed to
/// `persist::load` validates future rows.
/// The fourth element is the immutable startup receipt (leaf DNS-CACHE-B3c):
/// computed ONCE here from the loaded rows at the load clock; ages are the
/// ages AT LOAD.
#[allow(clippy::type_complexity)]
fn load_and_restore(
    selector: Selector,
    data_dir: PathBuf,
) -> (
    Selector,
    Persisted,
    Option<persist::CacheIoStatus>,
    report::CacheReceipt,
) {
    let path = data_dir.join(persist::FILE_NAME);
    // Wall clock sampled ONCE per load: the future-stamp validation of
    // `persist::load` and the receipt ages share this exact sample, so the
    // reported ages are the ages AT LOAD (leaf DNS-CACHE-B3c).
    let now_ms = unix_now_ms();
    // No embedded catalog: no load and no later save; the selector keeps
    // its handed-in state and B1 behavior is unchanged.
    let Some(fingerprint) = catalog_fingerprint() else {
        return (
            selector,
            Persisted {
                path,
                fingerprint: None,
            },
            None,
            report::CacheReceipt::disabled(),
        );
    };
    match snapshot_read(&path, fingerprint, now_ms) {
        Ok(entries) => {
            // The age filter lives HERE at the adapter cold path only; the
            // lower-level persist round trip is unchanged (leaf B3c).
            let (kept, receipt) = report::classify_at_load(&entries, now_ms);
            let selector = restore_entries(selector, &kept);
            (
                selector,
                Persisted {
                    path,
                    fingerprint: Some(fingerprint),
                },
                None,
                receipt,
            )
        }
        Err(status) => (
            selector,
            Persisted {
                path,
                fingerprint: Some(fingerprint),
            },
            Some(status),
            report::CacheReceipt::failed(status),
        ),
    }
}

/// The bounded cfg(test) wrapper kept for the relocated persistence tests
/// (`VerifiedResolver::for_test_with_persistence`): the same snapshot read
/// via `spawn_blocking` under [`COLD_LOAD_BOUND`]. This is NOT the
/// production single-flight path. A timeout classifies as
/// [`persist::CacheIoStatus::Timeout`]; the pending blocking read is not
/// cancelled by the timeout — only its `JoinHandle` is dropped, so its late
/// rows stay unreachable and its late result owns its own rows, never
/// mutating the caller's resolver.
#[cfg(test)]
#[allow(clippy::type_complexity)]
pub(in crate::startup::preflight::secure::select) async fn load_and_restore_bounded(
    selector: Selector,
    data_dir: PathBuf,
) -> (
    Selector,
    Persisted,
    Option<persist::CacheIoStatus>,
    report::CacheReceipt,
) {
    let path = data_dir.join(persist::FILE_NAME);
    let Some(fingerprint) = catalog_fingerprint() else {
        return (
            selector,
            Persisted {
                path,
                fingerprint: None,
            },
            None,
            report::CacheReceipt::disabled(),
        );
    };
    let now_ms = unix_now_ms();
    let read_path = path.clone();
    let pending =
        tokio::task::spawn_blocking(move || snapshot_read(&read_path, fingerprint, now_ms));
    let read = match tokio::time::timeout(COLD_LOAD_BOUND, pending).await {
        Ok(Ok(read)) => read,
        Ok(Err(_join)) => Err(persist::CacheIoStatus::Io),
        Err(_elapsed) => {
            return (
                selector,
                Persisted {
                    path,
                    fingerprint: Some(fingerprint),
                },
                Some(persist::CacheIoStatus::Timeout),
                report::CacheReceipt::timeout(),
            );
        }
    };
    match read {
        Ok(entries) => {
            // The age filter lives HERE at the adapter cold path only; the
            // lower-level persist round trip is unchanged (leaf B3c).
            let (kept, receipt) = report::classify_at_load(&entries, now_ms);
            let selector = restore_entries(selector, &kept);
            (
                selector,
                Persisted {
                    path,
                    fingerprint: Some(fingerprint),
                },
                None,
                receipt,
            )
        }
        Err(status) => (
            selector,
            Persisted {
                path,
                fingerprint: Some(fingerprint),
            },
            Some(status),
            report::CacheReceipt::failed(status),
        ),
    }
}

/// The ONE physical snapshot read shared by the owned loader and the bounded
/// test wrapper. Under cfg(test) it enters the path-keyed gate and the read
/// counters, exactly once per physical read.
fn snapshot_read(
    path: &Path,
    fingerprint: u64,
    now_ms: u64,
) -> Result<Vec<persist::Exported>, persist::CacheIoStatus> {
    #[cfg(test)]
    let counts = counts_for(path);
    #[cfg(test)]
    counts.enter();
    // The cfg(test) gate is keyed by this exact snapshot path; other test
    // loads continue without waiting. The acquired test gate also has a
    // drop guard, so a failed assertion releases the worker.
    #[cfg(test)]
    super::super::tests::hold_if_armed(path);
    // Wall clock (future-agreement stamp check and receipt ages) sampled
    // once by the CALLER before the read (a test gate may delay the read
    // itself); the REBASE clock is sampled after the I/O in
    // [`restore_entries`].
    #[cfg(test)]
    counts.begin_read();
    let result = persist::load(path, fingerprint, now_ms);
    #[cfg(test)]
    counts.finish_read();
    result
}

/// The ONE restore into the ENGINE's cache: wall and engine monotonic clocks
/// are sampled TOGETHER, once, AFTER the file I/O has fully finished (wall
/// first, exactly as before), and every imported row rebases through this
/// single explicit post-I/O pair. No lock is held across an await (this
/// whole loader is synchronous).
fn restore_entries(selector: Selector, entries: &[persist::Exported]) -> Selector {
    let now_ms = unix_now_ms();
    let engine_now_ms = selector.engine_now_ms();
    selector.restore_persisted(entries.to_vec(), now_ms, engine_now_ms);
    selector
}

// Wider than this subtree ONLY so `resolve.rs` can path to the writer's
// crate-level last-role drain entry (leaf DNS-CACHE-B3b).
pub(in crate::startup::preflight) mod writer;

// Wider than this subtree ONLY so `resolve.rs` can emit the cold-load
// receipt line (leaf DNS-CACHE-B3c).
pub(in crate::startup::preflight) mod report;

#[cfg(test)]
mod cold_tests;

#[cfg(test)]
mod writer_tests;

#[cfg(test)]
mod report_tests;

/// The production result cell and the process-local one-owner coordinator.
/// The boolean's successful false-to-true swap has release/acquire ordering;
/// only that caller starts the detached owner; later callers subscribe.
/// The initializer owns publication, not any particular waiter, so
/// cancelling all waiters cannot cancel construction or leave the cell
/// unpublished (a waiter publishes the empty fallback at the bound).
static RESOLVER: OnceLock<Result<VerifiedResolver, BootstrapDnsFailure>> = OnceLock::new();

static PRODUCTION_COLD: LazyLock<Arc<Cold>> = LazyLock::new(|| Arc::new(Cold::new()));

struct Cold {
    started: AtomicBool,
    /// Sampled by the winner BEFORE the blocking file read starts; every
    /// waiter derives its remaining [`COLD_LOAD_BOUND`] from this instant.
    started_at: OnceLock<Instant>,
    ready: tokio::sync::Notify,
    #[cfg(test)]
    waiters: AtomicUsize,
    #[cfg(test)]
    waiters_signal: tokio::sync::Notify,
    #[cfg(test)]
    publications: AtomicUsize,
    /// Test-only: every `publish` call, winning or losing, counted AFTER its `set`.
    #[cfg(test)]
    attempts: AtomicUsize,
    #[cfg(test)]
    attempts_signal: tokio::sync::Notify,
}

impl Cold {
    const fn new() -> Self {
        Self {
            started: AtomicBool::new(false),
            started_at: OnceLock::new(),
            ready: tokio::sync::Notify::const_new(),
            #[cfg(test)]
            waiters: AtomicUsize::new(0),
            #[cfg(test)]
            waiters_signal: tokio::sync::Notify::const_new(),
            #[cfg(test)]
            publications: AtomicUsize::new(0),
            #[cfg(test)]
            attempts: AtomicUsize::new(0),
            #[cfg(test)]
            attempts_signal: tokio::sync::Notify::const_new(),
        }
    }

    /// The single-flight entry shared by production and tests: `build` runs
    /// on the elected owner thread; `empty` builds the no-read fallback the
    /// timeout winner publishes into the SAME cell.
    async fn resolver<E, F>(
        self: &Arc<Self>,
        cell: &'static OnceLock<Result<VerifiedResolver, BootstrapDnsFailure>>,
        build: F,
        empty: E,
    ) -> Result<&'static VerifiedResolver, BootstrapDnsFailure>
    where
        E: Fn() -> Result<VerifiedResolver, BootstrapDnsFailure> + Send + 'static,
        F: FnOnce() -> Result<VerifiedResolver, BootstrapDnsFailure> + Send + 'static,
    {
        if !self.started.swap(true, Ordering::AcqRel) {
            // Recorded before the owner starts; a waiter that sees `started`
            // first sets the same cell below, so the bound is never unarmed.
            self.started_at.get_or_init(Instant::now);
            let owner = Arc::clone(self);
            // The detached owner performs the whole cold load SYNCHRONOUSLY
            // on its own thread. A panic in `build` leaves the cell empty;
            // the waiters then publish the empty fallback at the bound.
            let _ = std::thread::Builder::new()
                .name("bootstrap-dns-cold-owner".to_owned())
                .spawn(move || owner.publish(cell, build()));
        }
        // `empty` is an idempotent builder: competing timeout waiters may each
        // call it, but OnceLock::set publishes only the first resolver.
        loop {
            let start = *self.started_at.get_or_init(Instant::now);
            if cell.get().is_none() && start.elapsed() >= COLD_LOAD_BOUND {
                // Bound elapsed with nothing published: this waiter becomes
                // the timeout winner and publishes the empty-cache fallback
                // (no disk read). A LATE owner resolver loses its `set` and
                // its rows drop unpublished; `notify_waiters` only after a
                // successful set.
                self.publish(cell, empty());
                continue;
            }
            let notified = self.ready.notified();
            tokio::pin!(notified);
            // Lost-wake discipline: register BEFORE checking the cell.
            notified.as_mut().enable();
            #[cfg(test)]
            let _waiter = TestWaiter::new(&self.waiters, &self.waiters_signal);
            if let Some(result) = cell.get() {
                return result.as_ref().map_err(|error| *error);
            }
            let remaining = COLD_LOAD_BOUND.saturating_sub(start.elapsed());
            tokio::select! {
                biased;
                _ = &mut notified => {}
                _ = tokio::time::sleep(remaining) => {}
            }
        }
    }

    /// Publish into the cell; a failed `set` means a timeout winner already
    /// published — the late value (with any late rows) drops here, never
    /// overwriting the published resolver.
    fn publish(
        &self,
        cell: &'static OnceLock<Result<VerifiedResolver, BootstrapDnsFailure>>,
        value: Result<VerifiedResolver, BootstrapDnsFailure>,
    ) {
        if cell.set(value).is_ok() {
            #[cfg(test)]
            self.publications.fetch_add(1, Ordering::Relaxed);
            self.ready.notify_waiters();
        }
        #[cfg(test)]
        {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            self.attempts_signal.notify_waiters();
        }
    }

    /// Await until `target` publish attempts (winning or losing) have fully
    /// finished, so a test observes the late owner's lost `set`.
    #[cfg(test)]
    pub(super) async fn until_publish_attempts(self: &Arc<Self>, target: usize) {
        loop {
            if self.attempts.load(Ordering::Relaxed) >= target {
                return;
            }
            let notified = self.attempts_signal.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.attempts.load(Ordering::Relaxed) >= target {
                return;
            }
            notified.await;
        }
    }

    /// Await until `target` waiters are registered on this coordinator
    /// (notified per registration, never spun).
    #[cfg(test)]
    pub(super) async fn until_waiters(self: &Arc<Self>, target: usize) {
        loop {
            if self.waiters.load(Ordering::Relaxed) >= target {
                return;
            }
            let notified = self.waiters_signal.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.waiters.load(Ordering::Relaxed) >= target {
                return;
            }
            notified.await;
        }
    }

    #[cfg(test)]
    fn publication_count(&self) -> usize {
        self.publications.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
struct TestWaiter<'a> {
    count: &'a AtomicUsize,
    signal: &'a tokio::sync::Notify,
}

#[cfg(test)]
impl<'a> TestWaiter<'a> {
    fn new(count: &'a AtomicUsize, signal: &'a tokio::sync::Notify) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        signal.notify_one();
        Self { count, signal }
    }
}

#[cfg(test)]
impl Drop for TestWaiter<'_> {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The owner thread's builder: catalog validation FIRST (a rejection is the
/// permanent `InvalidCatalog` failure with no cache I/O); with a valid
/// catalog and an existing persistence dir, the synchronous snapshot read
/// restores only the validated rows and the resolver is set once.
/// `with_read == false` builds the same resolver WITHOUT any read (the
/// timeout fallback target).
fn build_resolver(with_read: bool) -> Result<VerifiedResolver, BootstrapDnsFailure> {
    let catalog =
        super::super::catalog::embedded().map_err(|_| BootstrapDnsFailure::InvalidCatalog)?;
    let selector = Selector::new(catalog.descriptors.clone(), super::super::SEED);
    match super::super::persistence_data_dir() {
        Some(dir) if with_read => {
            let (selector, persisted, _status, receipt) = load_and_restore(selector, dir);
            Ok(with_writer(selector, persisted, Some(receipt)))
        }
        Some(dir) => Ok(with_writer(
            selector,
            Persisted {
                path: dir.join(persist::FILE_NAME),
                fingerprint: catalog_fingerprint(),
            },
            // Leaf DNS-CACHE-B3c: the timeout fallback target performed no
            // read; its receipt is the production `Timeout` class.
            Some(report::CacheReceipt::timeout()),
        )),
        None => Ok(VerifiedResolver {
            selector,
            persisted: None,
            writer: None,
            receipt: Some(report::CacheReceipt::disabled()),
        }),
    }
}

/// Assemble the resolver WITH its coalescing writer attached (leaf
/// DNS-CACHE-B3b): the writer installs its wake handle into the selector's
/// insert critical section and saves complete exports when the engine
/// marks a new agreement. The task itself launches at the first async
/// resolver entry. The receipt argument is the immutable cold-load receipt
/// carried by the assembled resolver (leaf DNS-CACHE-B3c).
fn with_writer(
    selector: Selector,
    persisted: Persisted,
    receipt: Option<report::CacheReceipt>,
) -> VerifiedResolver {
    let writer = writer::Writer::new(selector.clone(), &persisted);
    VerifiedResolver {
        selector,
        persisted: Some(persisted),
        writer: Some(writer),
        receipt,
    }
}

/// The published production resolver, if any: the last-role drain entry of
/// `writer.rs` reads it; `None` before the cold start published.
pub(in crate::startup::preflight::secure::select) fn published_resolver()
-> Option<&'static VerifiedResolver> {
    RESOLVER.get().and_then(|result| result.as_ref().ok())
}

/// Obtain the single process-wide cold result; a dedicated owner thread
/// retains process-lifetime initialization across caller runtime shutdown.
/// The static coordinator is shared by every verified host-bearing path;
/// system and numeric-only dispatch returns before this function is called.
pub(in crate::startup::preflight::secure::select) async fn resolver()
-> Result<&'static VerifiedResolver, BootstrapDnsFailure> {
    let result = PRODUCTION_COLD
        .resolver(&RESOLVER, || build_resolver(true), || build_resolver(false))
        .await;
    // Leaf DNS-CACHE-B3b: launch the coalescing writer on the caller's runtime
    // unless one runs; one that ended with its runtime is replaced here.
    if let Ok(resolver) = result {
        resolver.launch_writer();
    }
    result
}
