//! Coalescing writer of the agreed bootstrap DNS positives (leaf
//! DNS-CACHE-B3b).
//!
//! The engine marks the resolver dirty INSIDE the same selector-mutex
//! critical section as a live cache insert and wakes the writer with a
//! `Notify` after the lock is released — never a polled flag, never a lock
//! across an await. The writer keeps AT MOST one in-flight physical save
//! plus one pending dirty revision: a save that finishes while a newer
//! revision is dirty is followed by exactly ONE more save whose rows are a
//! complete fresh export of the newer state (every entry keeps its
//! ORIGINAL agreement time — `AnswerCache::export` preserves it
//! verbatim). A failed save retains its revision for the next agreement
//! or the final drain; there is NO retry loop, NO timer, and NO hit-only
//! write. The task ends with the runtime it was launched on; the next
//! resolver entry launches a new one, which saves what was left unsaved.
//! The last role of a generation requests the outstanding dirty write ONCE
//! and waits for it bounded; callers that never run the generation runtime
//! get saves at agreement and no final drain.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;

use super::super::super::engine::Selector;
use super::super::super::{Persisted, unix_now_ms};
use super::published_resolver;
use crate::startup::preflight::resolve::persist;

/// Bound of the last-role drain wait: mirrors the fixed 5 s bound of the
/// startup close path (`resources/close/mod.rs` `MAINTENANCE_BOUND`); the wait
/// is best-effort and never unbounded.
pub(super) const DRAIN_BOUND: Duration = Duration::from_secs(5);

/// The coalescing writer attached to one persisted resolver.
pub(in crate::startup::preflight) struct Writer {
    inner: Arc<Inner>,
}

struct Inner {
    /// The selector whose engine cache is exported on every save.
    selector: Selector,
    path: PathBuf,
    /// `None` (no embedded catalog): the target is unbound and nothing is
    /// ever written, exactly like the cold-load contract.
    fingerprint: Option<u64>,
    /// The wake signal: agreements notify AFTER the selector lock is
    /// released; the drain notifies once.
    notify: Arc<Notify>,
    /// A revision taken from the engine and not yet on disk (a failed save,
    /// or a writer that ended first): the next save or drain covers it.
    unsaved: AtomicBool,
    /// Orders saves: one of an ended writer may still be on its blocking
    /// thread when the next writer saves, and the newer export must win.
    /// Taken on blocking threads only.
    saving: Mutex<()>,
    state: Mutex<WriterState>,
}

struct WriterState {
    /// A writer task exists.
    running: bool,
    /// The registered last-role drain waiter, released once when the
    /// writer reaches a quiescent state.
    drainer: Option<std::sync::mpsc::Sender<()>>,
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, WriterState> {
        // Also used from a destructor, so poisoning must not panic.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Owned by the single writer task and dropped with its future, even one
/// never polled: allows the next launch and releases a waiting drain.
struct WriterRun(Arc<Inner>);

impl Drop for WriterRun {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.running = false;
        state.drainer = None;
    }
}

impl Writer {
    /// Assemble the writer for `persisted` and install its wake handle
    /// into the selector, so the dirty flag lives inside the selector's
    /// own insert critical section.
    pub(in crate::startup::preflight) fn new(selector: Selector, persisted: &Persisted) -> Self {
        let writer = Self {
            inner: Arc::new(Inner {
                selector,
                path: persisted.path.clone(),
                fingerprint: persisted.fingerprint,
                notify: Arc::new(Notify::new()),
                unsaved: AtomicBool::new(false),
                saving: Mutex::new(()),
                state: Mutex::new(WriterState {
                    running: false,
                    drainer: None,
                }),
            }),
        };
        if writer.inner.fingerprint.is_some() {
            writer
                .inner
                .selector
                .install_persist_wake(Arc::clone(&writer.inner.notify));
        }
        writer
    }

    /// Spawn the writer task unless one exists; called from an async context
    /// (the production resolver entry and opting-in tests).
    pub(in crate::startup::preflight) fn launch(&self) {
        // The lock ends here: a refused spawn drops the task at once, and
        // that drop takes the lock again.
        if std::mem::replace(&mut self.inner.state().running, true) {
            return;
        }
        tokio::spawn(run(WriterRun(Arc::clone(&self.inner))));
    }

    /// The last-role drain: register the waiter, request the outstanding
    /// dirty write ONCE, and wait bounded — never an unbounded join. Returns
    /// at once without a writer task. The caller's thread is blocked, so it
    /// must not be one the writer's runtime needs to make progress.
    pub(in crate::startup::preflight) fn drain(&self, bound: Duration) {
        let (sender, receiver) = std::sync::mpsc::channel();
        {
            let mut state = self.inner.state();
            // Requested once: a concurrent second drain returns.
            if !state.running || state.drainer.is_some() {
                return;
            }
            state.drainer = Some(sender);
        }
        // An idle writer must also complete the (empty) drain.
        self.inner.notify.notify_one();
        if receiver.recv_timeout(bound) == Err(RecvTimeoutError::Timeout) {
            self.inner.state().drainer = None;
        }
    }

    /// Test-only: whether a drain waiter is still registered.
    #[cfg(test)]
    pub(super) fn drain_registered(&self) -> bool {
        self.inner.state().drainer.is_some()
    }
}

/// The crate-level last-role entry, called from the generation runtime's
/// `RoleLease` drop: a no-op without a published persisted resolver. The
/// writer runs on runtime workers, never on the calling host thread.
pub(crate) fn drain_last_role_finish() {
    let Some(resolver) = published_resolver() else {
        return;
    };
    let Some(writer) = resolver.writer.as_ref() else {
        return;
    };
    writer.drain(DRAIN_BOUND);
}

async fn run(writer: WriterRun) {
    let inner = &writer.0;
    // A revision left by an ended writer is due at once.
    let mut first = true;
    loop {
        let notified = inner.notify.notified();
        tokio::pin!(notified);
        // Lost-wake discipline: register BEFORE reading the dirty state.
        notified.as_mut().enable();
        // Read BEFORE the dirty state: a drain registered later is answered
        // by the next turn, whose wake is already pending.
        let drain = inner.state().drainer.is_some();
        let fresh = inner.selector.take_persist_dirty();
        let retained = inner.unsaved.load(Ordering::Acquire);
        if save_wanted(fresh, retained, drain || first) && save_complete(inner).await {
            // A revision that became dirty WHILE this save ran
            // triggers exactly ONE follow-up save of the complete
            // newer export; more agreements merely re-dirty.
            while inner.selector.take_persist_dirty() {
                if !save_complete(inner).await {
                    break;
                }
            }
        }
        first = false;
        if drain {
            release_drain(inner);
        }
        notified.await;
    }
}

/// Whether this wake saves: a fresh dirty revision always; a revision retained from a failed save
/// only when the drain asks for it (or a new writer starts). The wake that woke the loop after the
/// failed save was already delivered before it (a permit stored ahead of the loop, or one that
/// arrived during the save), so it must never retry the retained revision.
pub(super) const fn save_wanted(fresh: bool, retained: bool, due: bool) -> bool {
    fresh || (retained && due)
}

/// ONE physical save of a complete export; `true` only on a classified
/// success. A failure retains the revision in `unsaved` for the next
/// wake (agreement or drain) — the caller never loops on a failure.
async fn save_complete(inner: &Arc<Inner>) -> bool {
    let Some(fingerprint) = inner.fingerprint else {
        // Unbound target: nothing is ever written, and the revision
        // counts as handled (the cold-load contract).
        return true;
    };
    // Set before the await: the task may end while the save is queued.
    inner.unsaved.store(true, Ordering::Release);
    let inner = Arc::clone(inner);
    // The write runs on tokio's blocking pool, and no lock is held across
    // this await.
    tokio::task::spawn_blocking(move || export_and_save(&inner, fingerprint))
        .await
        .unwrap_or(false)
}

/// The blocking half of [`save_complete`].
fn export_and_save(inner: &Inner, fingerprint: u64) -> bool {
    let _ordered = inner.saving.lock().unwrap_or_else(PoisonError::into_inner);
    // One explicit wall+engine pair, sampled together; the export holds
    // the selector mutex only for the bounded copy and preserves each
    // entry's ORIGINAL agreement time.
    let entries = {
        let unix_now = unix_now_ms();
        let engine_now = inner.selector.engine_now_ms();
        inner.selector.export_persisted(unix_now, engine_now)
    };
    // Best-effort: a classified failure is dropped, the revision stays
    // pending.
    let saved = perform_save(&inner.path, fingerprint, &entries).is_ok();
    inner.unsaved.store(!saved, Ordering::Release);
    saved
}

fn release_drain(inner: &Inner) {
    let sender = inner.state().drainer.take();
    if let Some(sender) = sender {
        let _ = sender.send(());
    }
}

/// The single physical save call. Under cfg(test) a per-path test record
/// counts, captures, and may hold the save; production calls the real
/// `persist::save` directly.
fn perform_save(
    path: &Path,
    fingerprint: u64,
    entries: &[persist::Exported],
) -> Result<(), persist::CacheIoStatus> {
    #[cfg(test)]
    if let Some(record) = save_seam::record_for(path) {
        return record.run(path, fingerprint, entries);
    }
    persist::save(path, fingerprint, entries)
}

/// Test-only save seam: per-path records that count every physical save
/// the writer performs (like `program/mod.rs` counts loads), capture the
/// saved entries, optionally HOLD one save on a test channel, and notify
/// on start and completion — so tests never sleep and never poll.
#[cfg(test)]
pub(in crate::startup::preflight) mod save_seam {
    use super::*;
    use std::collections::HashMap;
    use std::sync::LazyLock;
    use std::sync::atomic::AtomicUsize;

    /// Per-path record of the writer's physical saves.
    pub(in crate::startup::preflight) struct SaveRecord {
        started: AtomicUsize,
        completed: AtomicUsize,
        started_signal: Notify,
        completed_signal: Notify,
        captured: Mutex<Vec<Vec<persist::Exported>>>,
        hold: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    static SAVE_RECORDS: LazyLock<Mutex<HashMap<PathBuf, Arc<SaveRecord>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(in crate::startup::preflight) fn install(path: &Path) -> Arc<SaveRecord> {
        let mut records = SAVE_RECORDS.lock().expect("save record lock");
        records
            .entry(path.to_owned())
            .or_insert_with(|| {
                Arc::new(SaveRecord {
                    started: AtomicUsize::new(0),
                    completed: AtomicUsize::new(0),
                    started_signal: Notify::new(),
                    completed_signal: Notify::new(),
                    captured: Mutex::new(Vec::new()),
                    hold: Mutex::new(None),
                })
            })
            .clone()
    }

    pub(in crate::startup::preflight) fn record_for(path: &Path) -> Option<Arc<SaveRecord>> {
        SAVE_RECORDS
            .lock()
            .expect("save record lock")
            .get(path)
            .cloned()
    }

    impl SaveRecord {
        /// Hold the NEXT save on `receiver` until the test releases it.
        pub(in crate::startup::preflight) fn set_hold(
            &self,
            receiver: std::sync::mpsc::Receiver<()>,
        ) {
            *self.hold.lock().expect("save hold lock") = Some(receiver);
        }

        /// `(started, completed)` save counts of this path.
        pub(in crate::startup::preflight) fn counts(&self) -> (usize, usize) {
            (
                self.started.load(Ordering::Relaxed),
                self.completed.load(Ordering::Relaxed),
            )
        }

        /// The captured entry sets of every save, in save order.
        pub(in crate::startup::preflight) fn captured(&self) -> Vec<Vec<persist::Exported>> {
            self.captured.lock().expect("captured lock").clone()
        }

        pub(in crate::startup::preflight) fn run(
            &self,
            path: &Path,
            fingerprint: u64,
            entries: &[persist::Exported],
        ) -> Result<(), persist::CacheIoStatus> {
            self.captured
                .lock()
                .expect("captured lock")
                .push(entries.to_vec());
            self.started.fetch_add(1, Ordering::Relaxed);
            self.started_signal.notify_waiters();
            let hold = self.hold.lock().expect("save hold lock").take();
            if let Some(hold) = hold {
                // Held by the test: park this blocking-pool thread until
                // the test releases it; no lock is held while parked.
                let _ = hold.recv();
            }
            let result = persist::save(path, fingerprint, entries);
            self.completed.fetch_add(1, Ordering::Relaxed);
            self.completed_signal.notify_waiters();
            result
        }
    }

    /// Await until `target` saves of `path` have STARTED; notified per
    /// start, never spun.
    pub(in crate::startup::preflight) async fn until_started(path: &Path, target: usize) {
        let record = record_for(path).expect("no save record installed for the test path");
        loop {
            if record.started.load(Ordering::Relaxed) >= target {
                return;
            }
            let notified = record.started_signal.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if record.started.load(Ordering::Relaxed) >= target {
                return;
            }
            notified.await;
        }
    }

    /// Await until `target` saves of `path` have COMPLETED (their
    /// physical `persist::save` returned).
    pub(in crate::startup::preflight) async fn until_completed(path: &Path, target: usize) {
        let record = record_for(path).expect("no save record installed for the test path");
        loop {
            if record.completed.load(Ordering::Relaxed) >= target {
                return;
            }
            let notified = record.completed_signal.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if record.completed.load(Ordering::Relaxed) >= target {
                return;
            }
            notified.await;
        }
    }
}
