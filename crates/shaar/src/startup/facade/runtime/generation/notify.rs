//! Deferred phase publication of the shared generation.
//!
//! Every lifecycle mutation of [`super::Phase`] runs under the
//! process-wide `GENERATION` std mutex. A `watch::Sender::send` wakes
//! every parked receiver synchronously inside the caller, and a waker is
//! arbitrary code (an executor's scheduler, an admission poll gate). A
//! waker that touched the generation while the mutex was still held
//! would deadlock on the re-entered lock. [`lock`] therefore returns a
//! [`GenGuard`]: the phase computed by [`note_phase`] is parked in the
//! guard's pending slot and published only on `Drop`, AFTER the mutex
//! guard has been released. Publication order is preserved with a
//! monotonic sequence number: `send_if_modified` installs a value only
//! when its sequence number is newer than the published one, so a late
//! guard can never overwrite a newer phase with an older one.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{Notify, watch};

#[cfg(test)]
use super::probe;
use super::{GENERATION, GENERATION_SEQ, GenInner, Phase};

/// One published generation state: the versioned record admissions park
/// on. `seq` is the monotonic publication sequence number assigned under
/// the generation lock; it orders the deferred publications (see
/// [`GenGuard`]).
/// Receivers re-check the state under the lock after a wake and use the publication as a
/// wake source.
#[derive(Clone, Copy)]
pub(in crate::startup::facade::runtime) struct Published {
    /// The generation the phase belongs to.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "read by the lifecycle tests only")
    )]
    pub(in crate::startup::facade::runtime) generation_id: u64,
    /// The computed lifecycle phase.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "read by the lifecycle tests only")
    )]
    pub(in crate::startup::facade::runtime) phase: Phase,
    /// Monotonic publication sequence, assigned by [`note_phase`] while
    /// the caller holds the generation lock, so sequence order equals
    /// lock-acquisition order.
    pub(super) seq: u64,
}

/// Allocator of publication sequence numbers: bumped by every
/// `note_phase` while its caller holds the generation lock.
static PUBLICATION_SEQ: AtomicU64 = AtomicU64::new(0);

/// A publication computed under the lock, waiting for the guard's drop.
struct Pending {
    /// The sender is cloned out of the guarded generation so it stays
    /// reachable after the mutex guard is released.
    state: Arc<watch::Sender<Published>>,
    value: Published,
}

/// The process-wide generation lock with deferred phase publication.
/// Dereferences to the guarded `Option<GenInner>` exactly like the plain
/// mutex guard it wraps.
pub(super) struct GenGuard {
    /// The plain guard, held in an option so `Drop` can release the
    /// mutex BEFORE publishing: a plain field would be dropped after
    /// `Drop` runs, which is too late — the receiver wakers must never
    /// see the lock held.
    lock: Option<std::sync::MutexGuard<'static, Option<GenInner>>>,
    /// The phase computed by `note_phase` in this critical section.
    pending: Option<Pending>,
    /// Values retired in this critical section whose drop may take the
    /// generation lock again; they drop after the lock is released.
    deferred: Vec<Box<dyn std::any::Any + Send>>,
}

impl GenGuard {
    /// Retires the ingress sender of the guarded generation. Dropping the last
    /// sender drops the role tasks still buffered in the channel, and each one
    /// owns a lease that locks the generation: under this lock that would
    /// deadlock, so the sender is parked until the guard is released.
    pub(super) fn retire_factory(&mut self) {
        let dead = self.as_mut().and_then(|inner| inner.factory.take());
        if let Some(dead) = dead {
            self.defer(dead);
        }
    }

    /// Parks a value whose drop must run after the lock is released.
    fn defer(&mut self, value: impl std::any::Any + Send) {
        self.deferred.push(Box::new(value));
    }
}

impl std::ops::Deref for GenGuard {
    type Target = Option<GenInner>;
    fn deref(&self) -> &Option<GenInner> {
        self.lock
            .as_ref()
            .expect("the generation guard is held")
            .deref()
    }
}

impl std::ops::DerefMut for GenGuard {
    fn deref_mut(&mut self) -> &mut Option<GenInner> {
        self.lock
            .as_mut()
            .expect("the generation guard is held")
            .deref_mut()
    }
}

impl Drop for GenGuard {
    fn drop(&mut self) {
        let pending = self.pending.take();
        let deferred = std::mem::take(&mut self.deferred);
        // Release the process-wide mutex FIRST: every receiver waker
        // runs after this line and can never re-enter the generation
        // lock. No panicking call may follow the take: `send_if_modified`
        // reports a closed channel as `false`, so a guard dropped during
        // a panic unwind cannot double-panic, and a guard that never
        // called `note_phase` publishes nothing.
        drop(self.lock.take());
        if let Some(pending) = pending {
            let _ = pending.state.send_if_modified(|current| {
                if pending.value.seq > current.seq {
                    *current = pending.value;
                    true
                } else {
                    false
                }
            });
        }
        if std::thread::panicking() {
            // A drop that locks again would abort the unwind on the poisoned mutex.
            std::mem::forget(deferred);
        } else {
            drop(deferred);
        }
    }
}

/// The process-wide generation lock; the phase of every mutation it
/// makes through [`note_phase`] is published on drop, after the lock is
/// free. First use installs the idle generation.
pub(super) fn lock() -> GenGuard {
    let mut guard = GENERATION.lock().expect("the generation is not poisoned");
    if guard.is_none() {
        let generation_id = GENERATION_SEQ.fetch_add(1, Ordering::SeqCst);
        *guard = Some(GenInner {
            live: 0,
            ready: 0,
            draining: false,
            generation_id,
            completions: std::collections::BTreeMap::new(),
            factory: None,
            drain: Arc::new(Notify::new()),
            state: Arc::new(
                watch::channel(Published {
                    generation_id,
                    phase: Phase::Idle,
                    seq: 0,
                })
                .0,
            ),
        });
        #[cfg(test)]
        probe::note_phase("idle");
    }
    GenGuard {
        lock: Some(guard),
        pending: None,
        deferred: Vec::new(),
    }
}

fn phase_of(inner: &GenInner) -> Phase {
    if inner.draining {
        Phase::Draining
    } else if inner.ready > 0 {
        Phase::Running
    } else if inner.live > 0 {
        Phase::Starting
    } else {
        Phase::Idle
    }
}

/// Two calls inside ONE critical section (a host start followed by its
/// reservation) coalesce: only the last phase of the guard is published, which
/// is all a receiver needs (it re-checks the state under the lock after a wake).
/// Computes the guarded generation's phase and parks it in the guard;
/// the watch publication itself happens on the guard's drop, after the
/// lock is released. The probe receipt stays here, where the phase is
/// computed under the lock (its original meaning).
pub(super) fn note_phase(guard: &mut GenGuard) {
    let (state, value) = {
        let inner = guard.as_ref().expect("the generation is installed");
        let phase = phase_of(inner);
        #[cfg(test)]
        probe::note_phase(match phase {
            Phase::Idle => "idle",
            Phase::Starting => "starting",
            Phase::Running => "running",
            Phase::Draining => "draining",
        });
        let seq = PUBLICATION_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
        (
            Arc::clone(&inner.state),
            Published {
                generation_id: inner.generation_id,
                phase,
                seq,
            },
        )
    };
    guard.pending = Some(Pending { state, value });
}

/// TEST-ONLY non-blocking probe of the process-wide generation lock: the
/// deferred-publication regression wakes a receiver through the real
/// watch and records whether the lock was free at that moment.
#[cfg(test)]
pub(in crate::startup::facade::runtime) fn generation_lock_is_free_for_test() -> bool {
    GENERATION.try_lock().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;
    use std::time::Duration;

    /// A retired value whose drop locks the generation again, like the lease of a buffered role task.
    struct RelockOnDrop(Arc<AtomicBool>);

    impl Drop for RelockOnDrop {
        fn drop(&mut self) {
            drop(lock());
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A retired value drops after the generation lock is released. Dropped under the lock it would
    /// deadlock its own thread (and hold the process-wide lock), so the guard runs on a thread and
    /// the wait for it is bounded.
    #[test]
    fn a_retired_value_that_locks_again_drops_after_the_lock_is_released() {
        let relocked = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = mpsc::channel();
        let flag = Arc::clone(&relocked);
        std::thread::spawn(move || {
            let mut guard = lock();
            guard.defer(RelockOnDrop(flag));
            drop(guard);
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the guard released the lock before it dropped the retired value");
        assert!(relocked.load(Ordering::SeqCst));
    }
}
