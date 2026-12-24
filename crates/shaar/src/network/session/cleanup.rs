use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::sync::{Notify, oneshot};

/// Outstanding closes one role may queue for its drain.
pub(super) const MAX_QUEUED: usize = 256;

type CloseFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The state of one role's queue under a single lock: the pending closes,
/// the live wrapped activity (descendants and blocking closures carrying
/// this queue), and the quiescence waiters. Holding all three under one
/// lock makes the last lease drop and the waiter release atomic, so a
/// quiescence wait can never miss its wakeup and never owns a reset.
#[derive(Default)]
struct QueueState {
    pending: VecDeque<CloseFuture>,
    /// Live wrapped descendants/blocking closures that carry this queue.
    active: usize,
    /// Registered quiescence waiters; each receives its own oneshot under
    /// the lock, so the last lease drop releases exactly the registered
    /// set (a dropped wait loses nothing, a stale receipt is harmless).
    waiters: Vec<oneshot::Sender<()>>,
}

impl QueueState {
    /// Atomically (single queue lock) whether the queue is BOTH drained
    /// and quiescent — no queued close and no live wrapped activity. The
    /// final teardown pass commits on this check: because the emptiness
    /// and the activity count are read under the ONE lock, no close
    /// submission or lease acquisition can slip between the check and a
    /// commit that returns on it.
    fn try_finish_quiescent(&mut self) -> bool {
        self.pending.is_empty() && self.active == 0
    }
}

struct QueueInner {
    state: Mutex<QueueState>,
    /// Wakes the live drain at a submission.
    submitted: Notify,
}

/// One role's cleanup queue, shared by its composite sink context. Its
/// activity leases count wrapped work so the role runtime can quiesce
/// still-running wrapped SDK descendants and blocking closures BEFORE its
/// final drain and joined acknowledgement: a wrapped child that submits a
/// cleanup after the main role future ends is still waited out.
#[derive(Clone)]
pub(crate) struct Queue(Arc<QueueInner>);

impl Queue {
    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.0
            .state
            .lock()
            .expect("the cleanup queue is not poisoned")
    }
}

thread_local! {
    static ROLE_CLEANUP: RefCell<Option<Queue>> = const { RefCell::new(None) };
}

/// Creates the queue one role thread shares with its runtime workers.
pub(crate) fn new_queue() -> Queue {
    Queue(Arc::new(QueueInner {
        state: Mutex::new(QueueState::default()),
        submitted: Notify::new(),
    }))
}

/// The queue of the role context entered on this thread, if any.
pub(crate) fn current() -> Option<Queue> {
    ROLE_CLEANUP.with(|slot| slot.borrow().as_ref().map(Queue::clone))
}

/// Enters a role queue on the current thread for one scope; the previous
/// thread value (including another role's queue) is restored on guard
/// drop. Two interleaved roles therefore never share one TLS slot.
pub(crate) fn enter(queue: &Queue) -> CleanupGuard {
    let previous = ROLE_CLEANUP.with(|slot| slot.borrow_mut().replace(queue.clone()));
    CleanupGuard(previous)
}

/// Restores the cleanup queue that was active before a role scope.
pub(crate) struct CleanupGuard(Option<Queue>);

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        ROLE_CLEANUP.with(|slot| *slot.borrow_mut() = self.0.take());
    }
}

/// One wrapped-activity lease of a role queue: acquired when a composite
/// context wraps a future or a blocking closure, released exactly when
/// the wrapped future or closure is dropped or has run to completion —
/// including a blocking closure that is dropped before it ever runs, by
/// the closure's own captured-value destructor. A queue-less lease is
/// inert (a context without a role queue carries no activity).
pub(crate) struct ActivityLease(Option<Arc<QueueInner>>);

/// Acquires one activity lease on `queue`; `None` yields an inert lease.
pub(crate) fn acquire_lease(queue: Option<&Queue>) -> ActivityLease {
    let Some(queue) = queue else {
        return ActivityLease(None);
    };
    queue.lock().active += 1;
    ActivityLease(Some(Arc::clone(&queue.0)))
}

impl Drop for ActivityLease {
    fn drop(&mut self) {
        let Some(inner) = self.0.take() else {
            return;
        };
        let mut state = inner
            .state
            .lock()
            .expect("the cleanup queue is not poisoned");
        state.active -= 1;
        if state.active == 0 {
            // Released under the same lock that admitted the waiters, so
            // no wakeup can be lost and no waiter owns a state reset.
            for waiter in state.waiters.drain(..) {
                let _ = waiter.send(());
            }
        }
    }
}

/// Resolves once no wrapped descendant or blocking closure carries this
/// queue's role. Cancellation-safe: the emptiness check and the waiter
/// registration happen under one lock, so a cancelled call can neither
/// miss a release nor strand the queue's state.
pub(crate) async fn quiesce(queue: &Queue) {
    let waiter = {
        let mut state = queue.lock();
        if state.active == 0 {
            return;
        }
        let (release, wait) = oneshot::channel::<()>();
        state.waiters.push(release);
        wait
    };
    let _ = waiter.await;
}

/// Hands a close future to the role-owned facility on this thread. Returns
/// `Ok(())` when the future was queued for the role drain, or `Err(future)`
/// when no role context is installed, handing the future back so the caller's
/// previous fallbacks stay in charge. Never blocks and never polls the future.
pub(crate) fn submit(
    future: impl Future<Output = ()> + Send + 'static,
) -> Result<(), impl Future<Output = ()> + Send + 'static> {
    let queue = current();
    match queue {
        Some(queue) => {
            let mut state = queue.lock();
            if state.pending.len() >= MAX_QUEUED {
                return Err(future);
            }
            state.pending.push_back(Box::pin(future));
            queue.0.submitted.notify_one();
            Ok(())
        }
        None => Err(future),
    }
}

/// Runs `role` and, beside it, the closes queued so far, one at a time, so
/// that a long-lived role does not keep them until its end. A close still
/// running when `role` ends goes back to the queue: the final drain resumes it,
/// so none is cancelled. One task drains a queue at a time.
/// cancel-safe: NO — a dropped call drops the close it is running.
pub(crate) async fn drain_beside<T>(queue: &Queue, role: impl Future<Output = T>) -> T {
    let mut role = std::pin::pin!(role);
    let mut running: Option<CloseFuture> = None;
    let output = loop {
        if running.is_none() {
            running = queue.lock().pending.pop_front();
        }
        tokio::select! {
            biased;
            output = &mut role => break output,
            () = async { running.as_mut().expect("guarded").await }, if running.is_some() => {
                running = None;
            }
            () = queue.0.submitted.notified(), if running.is_none() => {}
        }
    };
    if let Some(close) = running {
        queue.lock().pending.push_front(close);
    }
    output
}

/// The role's final teardown pass: quiesces every still-running wrapped
/// descendant or blocking closure carrying this queue, then drains the
/// queued closes to empty — repeating both while the drain's own close
/// futures create more wrapped work or queue more closes. Returns only
/// once the queue is empty AND quiescent, so a wrapped child that submits
/// a cleanup after the main role future ended is still awaited before the
/// role's joined acknowledgement.
pub(crate) async fn drain_and_quiesce(queue: Queue) {
    loop {
        // Cancellation-safe: `quiesce` registers its waiter under the
        // queue lock, so a cancelled pass loses no wakeup and owns no
        // state; the next pass re-registers and re-checks from scratch.
        quiesce(&queue).await;
        // ONE lock holds the final quiescence check and the drain: any
        // close submitted concurrently with the check is either inside
        // this drained batch or (its producer still being live wrapped
        // work that `quiesce` above waited out) re-checked next pass.
        // Committing on `try_finish_quiescent` under the same lock means
        // no producer can slip between the check and the return.
        let pending = {
            let mut state = queue.lock();
            if state.try_finish_quiescent() {
                return;
            }
            std::mem::take(&mut state.pending)
        };
        for future in pending {
            future.await;
        }
    }
}
