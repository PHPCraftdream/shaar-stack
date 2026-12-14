//! Process-wide supervisor and helper-thread cleanup for role runtimes.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::oneshot;

use super::JoinResult;
use crate::startup::facade::SdkError;

/// What the role threads and `spawn` tell the process-wide join supervisor.
pub(super) enum Reaping {
    /// A just-created role thread; its OS handle leaves `spawn` immediately, so
    /// cancelling the boot can no longer detach the thread.
    Register {
        id: u64,
        handle: JoinHandle<()>,
        joined: oneshot::Sender<JoinResult>,
        /// Completes after the join acknowledgement, once the thread is really
        /// joined. Only the shared host generation thread sets it, so the
        /// next generation cannot start before this one is fully joined.
        host_done: Option<oneshot::Sender<()>>,
        /// The durable generation-specific teardown owner (the shared host's
        /// only). It is NEVER run by the helper: the supervisor receives it
        /// back in [`Reaping::HelperDone`], joins the helper's actual OS
        /// thread, and only then runs it — so idle is published strictly
        /// after the helper terminated.
        flip: Option<Flip>,
    },
    /// The role closure and runtime have been dropped, but the OS thread may
    /// still be running TLS destructors. The supervisor must use a helper join
    /// after this signal.
    Exited { id: u64 },
    /// The helper with this id finished its work (including retiring its own
    /// thread-end receipt) and is about to return. The supervisor joins the
    /// helper's actual OS thread from the retained `JoinHandle` and ONLY THEN
    /// runs the flip — the sole publication/reset-to-idle point — so no
    /// generation can restart while the helper is alive.
    HelperDone {
        id: u64,
        result: JoinResult,
        flip: Option<Flip>,
    },
}

/// A join completion the SUPERVISOR publishes after joining the helper's
/// actual OS exit (via [`Reaping::HelperDone`]); never run by the helper.
pub(super) type Flip = Box<dyn FnOnce(JoinResult) + Send + 'static>;

static SUPERVISOR: Mutex<Option<Sender<Reaping>>> = Mutex::new(None);
static NEXT_ROLE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub(super) fn next_role_id() -> u64 {
    NEXT_ROLE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The process-wide supervisor sender, starting the supervisor thread once.
/// The spawn happens under the mutex, so concurrent first starts cannot create
/// two supervisors. Once started, the supervisor stays parked after the last
/// role ends.
pub(super) fn supervisor() -> Result<Sender<Reaping>, SdkError> {
    let mut guard = SUPERVISOR.lock().expect("the supervisor is not poisoned");
    if let Some(sender) = guard.as_ref() {
        return Ok(sender.clone());
    }
    // Unbounded by design: at most a few messages per live role and helper,
    // and no sender may block a role thread or the caller's executor.
    let (sender, receiver) = std::sync::mpsc::channel();
    let loop_sender = sender.clone();
    std::thread::Builder::new()
        .name("shaar-role-supervisor".to_owned())
        .spawn(move || {
            note_thread_start("shaar-role-supervisor");
            supervise(receiver, loop_sender);
        })
        .map_err(|_| SdkError::Setup("could not start the join supervisor"))?;
    *guard = Some(sender.clone());
    Ok(sender)
}

/// How often a role whose join helper could not be spawned is offered to a new helper.
const HELPER_RETRY: Duration = Duration::from_millis(50);

/// Dispatches joins only after the role's own exit notification: a still-running
/// role never blocks the reaping of another one. An exit that arrives before
/// its registration is retained, so its handle is dispatched to a helper when
/// registered; normal exits likewise keep this receiver live. The supervisor
/// itself never joins a ROLE; a role whose helper cannot be spawned stays
/// stranded and is retried on a short tick, so a role still running
/// thread-local destructors cannot park the reaping of the others. HELPER
/// handles are retained in `helpers` keyed by a monotonic helper id: on
/// `HelperDone` the supervisor joins that handle (the helper's actual OS
/// exit) before running its flip, so idle is never published while a helper
/// is alive.
fn supervise(receiver: Receiver<Reaping>, supervisor: Sender<Reaping>) {
    let mut waiting: HashMap<u64, WaitingRole> = HashMap::new();
    let mut exited: HashSet<u64> = HashSet::new();
    let mut stranded: Vec<WaitingRole> = Vec::new();
    // Every spawned helper's JoinHandle, joined on its `HelperDone`.
    let mut helpers: HashMap<u64, JoinHandle<()>> = HashMap::new();
    loop {
        let message = if stranded.is_empty() {
            match receiver.recv() {
                Ok(message) => Some(message),
                Err(_) => break,
            }
        } else {
            match receiver.recv_timeout(HELPER_RETRY) {
                Ok(message) => Some(message),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        };
        for (handle, joined, host_done, flip) in std::mem::take(&mut stranded) {
            stranded.extend(dispatch_role_join(
                handle,
                joined,
                host_done,
                flip,
                &mut helpers,
                &supervisor,
            ));
        }
        let Some(message) = message else {
            continue;
        };
        match message {
            Reaping::Register {
                id,
                handle,
                joined,
                host_done,
                flip,
            } => {
                if exited.remove(&id) {
                    stranded.extend(dispatch_role_join(
                        handle,
                        joined,
                        host_done,
                        flip,
                        &mut helpers,
                        &supervisor,
                    ));
                } else {
                    // Role ids are unique, but never replace a stored handle.
                    waiting
                        .entry(id)
                        .or_insert((handle, joined, host_done, flip));
                }
            }
            Reaping::Exited { id } => match waiting.remove(&id) {
                Some((handle, joined, host_done, flip)) => stranded.extend(dispatch_role_join(
                    handle,
                    joined,
                    host_done,
                    flip,
                    &mut helpers,
                    &supervisor,
                )),
                None => {
                    exited.insert(id);
                }
            },
            Reaping::HelperDone { id, result, flip } => {
                // The helper's normal send is its LAST work, so a successful
                // join is expected. The flip runs ONLY when the matching
                // retained handle exists AND joined cleanly: a missing
                // handle or a panicked helper is an invariant failure —
                // completion/idle is NOT published (no generation may
                // restart on an unproven helper exit), the failure is
                // receipted for diagnosis instead, and no panic crosses the
                // supervisor thread. A generation whose helper failed this
                // way stays draining; the receipt names it.
                let joined_cleanly = match helpers.remove(&id) {
                    Some(helper) => helper.join().is_ok(),
                    None => false,
                };
                // TEST-ONLY determinism gate: parks AFTER the helper's
                // actual OS join has returned and BEFORE the flip, so a
                // test can hold the post-join, pre-flip state (the helper
                // OS thread is really gone, idle unpublished, no restart)
                // without touching production behavior.
                #[cfg(test)]
                super::probe::hold_after_helper_join(flip.is_some());
                if joined_cleanly {
                    if let Some(flip) = flip {
                        flip(result);
                    }
                } else {
                    #[cfg(test)]
                    super::probe::note_phase("helper-invariant-failure");
                }
            }
        }
    }
}

/// Result of joining a thread.
type WaitingRole = (
    JoinHandle<()>,
    oneshot::Sender<JoinResult>,
    Option<oneshot::Sender<()>>,
    Option<Flip>,
);

/// Joins a thread and reports its panic status; the optional `host_done`
/// receipt completes after the join really returned. The helper performs NO
/// flip: `join_role` returns the result, and the helper retires its own
/// thread-end receipt just before sending `HelperDone`, so the SUPERVISOR
/// joins the helper's actual OS exit before any flip can publish idle.
fn join_role(
    handle: JoinHandle<()>,
    joined: oneshot::Sender<JoinResult>,
    host_done: Option<oneshot::Sender<()>>,
) -> JoinResult {
    let joined_with = handle.join();
    let result = if joined_with.is_ok() {
        JoinResult::Clean
    } else {
        JoinResult::Panicked
    };
    note_join();
    let _ = joined.send(result);
    if let Some(done) = host_done {
        let _ = done.send(());
    }
    // The panic payload is dropped before the receipts; a destructor that
    // panics must not lose it.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(joined_with)));
    result
}

/// Dispatches an exit-time join to a transient helper. The shared slot keeps
/// ownership available if the OS (or the test hook) refuses to spawn that
/// helper: the original role is then recovered from the slot and handed back
/// to the supervisor for retry, never joined in place. On success the
/// helper's `JoinHandle` is retained in `helpers` — never dropped — keyed by
/// a monotonic helper id; the supervisor joins it on `HelperDone` and runs
/// the flip only after that join.
fn dispatch_role_join(
    handle: JoinHandle<()>,
    joined: oneshot::Sender<JoinResult>,
    host_done: Option<oneshot::Sender<()>>,
    flip: Option<Flip>,
    helpers: &mut HashMap<u64, JoinHandle<()>>,
    supervisor: &Sender<Reaping>,
) -> Option<WaitingRole> {
    let pending = Arc::new(Mutex::new(Some((handle, joined, host_done, flip))));
    let helper_pending = Arc::clone(&pending);
    let helper_id = next_role_id();
    let helper_supervisor = supervisor.clone();
    let job = move || {
        note_thread_start("shaar-role-join");
        let (handle, joined, host_done, flip) = helper_pending
            .lock()
            .expect("the join helper slot is not poisoned")
            .take()
            .expect("the join helper owns its role");
        let result = join_role(handle, joined, host_done);
        // The helper retires its live receipt now: the flip-join gate held
        // by the SUPERVISOR (after its own OS join) needs no helper-side
        // parking, and the live count stays honest until the real exit.
        note_thread_end("shaar-role-join");
        // Final work of the helper: hand the result and the flip back; the
        // supervisor joins this thread's actual exit before flipping.
        let _ = helper_supervisor.send(Reaping::HelperDone {
            id: helper_id,
            result,
            flip,
        });
    };
    match spawn_join_helper(job) {
        Some(helper) => {
            // Insertion happens before this call returns, and the supervisor
            // processes the helper's `HelperDone` only in a later loop turn,
            // so the retained handle is always in the map before the
            // message can be handled.
            helpers.insert(helper_id, helper);
            None
        }
        None => {
            let (handle, joined, host_done, flip) = pending
                .lock()
                .expect("the join helper slot is not poisoned")
                .take()
                .expect("a refused helper leaves the role recoverable");
            Some((handle, joined, host_done, flip))
        }
    }
}

/// Starts the transient join helper; `None` when the OS (or a test) refuses
/// the thread. The handle is returned so the caller retains it — a spawned
/// helper's OS handle is never dropped.
fn spawn_join_helper(job: impl FnOnce() + Send + 'static) -> Option<JoinHandle<()>> {
    #[cfg(test)]
    if super::probe::helper_spawn_forced_to_fail() {
        return None;
    }
    std::thread::Builder::new()
        .name("shaar-role-join".to_owned())
        .spawn(job)
        .ok()
}

/// Signals that the role closure and runtime have been dropped. The OS thread
/// may still run TLS destructors, so the supervisor must use a helper join
/// after this signal. `_exit` is the first local and drops after the runtime,
/// including during unwind after a panic.
pub(super) struct ThreadExit {
    id: u64,
    supervisor: Sender<Reaping>,
}

impl ThreadExit {
    pub(super) fn new(id: u64, supervisor: Sender<Reaping>) -> Self {
        Self { id, supervisor }
    }
}

impl Drop for ThreadExit {
    fn drop(&mut self) {
        let _ = self.supervisor.send(Reaping::Exited { id: self.id });
    }
}

/// Test-only bookkeeping hooks; compiled to nothing outside tests.
pub(super) fn note_thread_start(name: &str) {
    #[cfg(test)]
    super::probe::note_thread_start(name);
    #[cfg(not(test))]
    let _ = name;
}

pub(super) fn note_join() {
    #[cfg(test)]
    super::probe::note_join();
}

/// Counts a shared-runtime thread start (tokio `on_thread_start` hook):
/// task workers AND blocking-pool threads fire it and share the
/// `runtime-thread` probe class, so the blocking pool's OS lifetimes are
/// receipted by real start/stop hooks.
pub(super) fn note_worker_start() {
    #[cfg(test)]
    super::probe::note_thread_start("shaar-gen-worker");
}

/// Signals that one shared-runtime thread really ended (tokio fires this
/// `on_thread_stop` hook for task workers and blocking-pool threads alike;
/// per-thread-id retirement in the probe class).
pub(super) fn note_worker_stop() {
    #[cfg(test)]
    super::probe::note_thread_end("shaar-gen-worker");
}

/// Signals that one of our named threads really ended (receipts only).
pub(super) fn note_thread_end(name: &str) {
    #[cfg(test)]
    super::probe::note_thread_end(name);
    #[cfg(not(test))]
    let _ = name;
}
