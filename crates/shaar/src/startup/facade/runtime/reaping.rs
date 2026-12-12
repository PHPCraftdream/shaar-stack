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
    },
    /// The role closure and runtime have been dropped, but the OS thread may
    /// still be running TLS destructors. The supervisor must use a helper join
    /// after this signal.
    Exited { id: u64 },
}

static SUPERVISOR: Mutex<Option<Sender<Reaping>>> = Mutex::new(None);
static NEXT_ROLE_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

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
    // Unbounded by design: at most two messages (register, exit) per live role,
    // and no sender may block a role thread or the caller's executor.
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("shaar-role-supervisor".to_owned())
        .spawn(move || {
            note_thread_start("shaar-role-supervisor");
            supervise(receiver);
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
/// itself never joins: a role whose helper cannot be spawned stays stranded and
/// is retried on a short tick, so a role still running thread-local destructors
/// cannot park the reaping of the others.
fn supervise(receiver: Receiver<Reaping>) {
    let mut waiting: HashMap<u64, WaitingRole> = HashMap::new();
    let mut exited: HashSet<u64> = HashSet::new();
    let mut stranded: Vec<WaitingRole> = Vec::new();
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
        for (handle, joined) in std::mem::take(&mut stranded) {
            stranded.extend(dispatch_role_join(handle, joined));
        }
        let Some(message) = message else {
            continue;
        };
        match message {
            Reaping::Register { id, handle, joined } => {
                if exited.remove(&id) {
                    stranded.extend(dispatch_role_join(handle, joined));
                } else {
                    // Role ids are unique, but never replace a stored handle.
                    waiting.entry(id).or_insert((handle, joined));
                }
            }
            Reaping::Exited { id } => match waiting.remove(&id) {
                Some((handle, joined)) => stranded.extend(dispatch_role_join(handle, joined)),
                None => {
                    exited.insert(id);
                }
            },
        }
    }
}

/// Result of joining a role thread.
type WaitingRole = (JoinHandle<()>, oneshot::Sender<JoinResult>);

/// Joins a role thread and reports its panic status on the acknowledgement.
fn join_role(handle: JoinHandle<()>, joined: oneshot::Sender<JoinResult>) {
    let joined_with = handle.join();
    let result = if joined_with.is_ok() {
        JoinResult::Clean
    } else {
        JoinResult::Panicked
    };
    note_join();
    let _ = joined.send(result);
    // The panic payload is dropped after the acknowledgement; a destructor that panics
    // must not lose it.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(joined_with)));
}

/// Dispatches an exit-time join to a transient helper. The shared slot keeps
/// ownership available if the OS refuses to spawn that helper: the role is then
/// handed back to the supervisor to retry, never joined in place.
fn dispatch_role_join(
    handle: JoinHandle<()>,
    joined: oneshot::Sender<JoinResult>,
) -> Option<WaitingRole> {
    let pending = Arc::new(Mutex::new(Some((handle, joined))));
    let helper_pending = Arc::clone(&pending);
    let spawned = spawn_join_helper(move || {
        note_thread_start("shaar-role-join");
        let (handle, joined) = helper_pending
            .lock()
            .expect("the join helper slot is not poisoned")
            .take()
            .expect("the join helper owns its role");
        join_role(handle, joined);
    });
    if spawned {
        return None;
    }
    pending
        .lock()
        .expect("the join helper slot is not poisoned")
        .take()
}

/// Starts the transient join helper; `false` when the OS (or a test) refuses the thread.
fn spawn_join_helper(job: impl FnOnce() + Send + 'static) -> bool {
    #[cfg(test)]
    if super::probe::helper_spawn_forced_to_fail() {
        return false;
    }
    std::thread::Builder::new()
        .name("shaar-role-join".to_owned())
        .spawn(job)
        .is_ok()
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
