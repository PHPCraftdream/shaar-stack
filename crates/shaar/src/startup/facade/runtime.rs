//! Dedicated runtime thread for the retained roles.
//!
//! The roles are intentionally not `Send`, so they cannot be spawned onto the
//! caller's executor. `spawn` runs one role future on its own thread with a
//! small multi-thread runtime (the role future is driven by `block_on` on that
//! thread, the `Send` workers it spawns run on the runtime's workers) and gives
//! back a `Send` handle. The process-wide supervisor dispatches each exit-time
//! join to a short-lived helper; none exists while a role is running.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::oneshot;

use super::SdkError;
use crate::network::observe::{SinkHandle, install_sink};

/// Worker threads of the role runtime: the role future is driven on its own
/// thread; these run the spawned stream workers and timers.
const WORKER_THREADS: usize = 2;

/// Handle to a role running on its own thread.
pub(super) struct Running<R> {
    stop: Option<oneshot::Sender<()>>,
    done: Option<oneshot::Receiver<Result<(), SdkError>>>,
    /// Completes when a short-lived helper dispatched by the shared supervisor
    /// has joined the role thread and reports whether it panicked. The handle
    /// is handed to the supervisor before the boot is awaited, so a refused
    /// supervisor fails `start` and never a later joined `wait`; the receiver
    /// is kept until it completes.
    joining: Option<oneshot::Receiver<JoinResult>>,
    /// The role outcome once received; held until a `wait` call has seen the
    /// role thread end and returned it exactly once.
    outcome: Option<Result<(), SdkError>>,
    pub(super) ready: R,
}

/// What the role threads and `spawn` tell the process-wide join supervisor.
enum Reaping {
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
static NEXT_ROLE_ID: AtomicU64 = AtomicU64::new(1);

/// The process-wide supervisor sender, starting the supervisor thread once.
/// The spawn happens under the mutex, so concurrent first starts cannot create
/// two supervisors. Once started, the supervisor stays parked after the last
/// role ends.
fn supervisor() -> Result<Sender<Reaping>, SdkError> {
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinResult {
    Clean,
    Panicked,
}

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
    if probe::helper_spawn_forced_to_fail() {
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
struct ThreadExit {
    id: u64,
    supervisor: Sender<Reaping>,
}

impl Drop for ThreadExit {
    fn drop(&mut self) {
        let _ = self.supervisor.send(Reaping::Exited { id: self.id });
    }
}

/// Test-only bookkeeping hooks; compiled to nothing outside tests.
fn note_thread_start(name: &str) {
    #[cfg(test)]
    probe::note_thread_start(name);
    #[cfg(not(test))]
    let _ = name;
}

fn note_join() {
    #[cfg(test)]
    probe::note_join();
}

#[cfg(test)]
pub(super) mod probe {
    //! Counters track real thread starts and role joins; join-helper starts are
    //! transient and occur only after role exit.
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tokio::sync::oneshot;

    pub(in crate::startup::facade) static SUPERVISOR_STARTS: AtomicUsize = AtomicUsize::new(0);
    pub(in crate::startup::facade) static ROLE_THREAD_STARTS: AtomicUsize = AtomicUsize::new(0);
    pub(in crate::startup::facade) static ROLE_JOINER_THREAD_STARTS: AtomicUsize =
        AtomicUsize::new(0);
    pub(in crate::startup::facade) static ROLE_JOINS: AtomicUsize = AtomicUsize::new(0);
    pub(in crate::startup::facade) static POST_OUTCOME_PANICS: AtomicUsize = AtomicUsize::new(0);
    static FORCED_HELPER_FAILURES: AtomicUsize = AtomicUsize::new(0);
    static PANIC_AFTER_OUTCOME: AtomicBool = AtomicBool::new(false);

    /// Counts a real thread start at the plain-thread factory: one supervisor,
    /// one role thread per spawn, or one transient join helper per exit.
    pub(in crate::startup::facade) fn note_thread_start(name: &str) {
        let counter = match name {
            "shaar-role-supervisor" => &SUPERVISOR_STARTS,
            "shaar-role-join" => &ROLE_JOINER_THREAD_STARTS,
            _ => &ROLE_THREAD_STARTS,
        };
        counter.fetch_add(1, Ordering::SeqCst);
    }

    /// Counts a real role-thread join, whether performed by a helper or fallback.
    pub(in crate::startup::facade) fn note_join() {
        ROLE_JOINS.fetch_add(1, Ordering::SeqCst);
    }

    /// The next `count` attempts to start a join helper fail, as if the OS refused the thread.
    pub(in crate::startup::facade) fn force_helper_spawn_failures(count: usize) {
        FORCED_HELPER_FAILURES.store(count, Ordering::SeqCst);
    }

    /// Consumes one forced helper-spawn failure, if any is left.
    pub(in crate::startup::facade) fn helper_spawn_forced_to_fail() -> bool {
        let mut left = FORCED_HELPER_FAILURES.load(Ordering::SeqCst);
        while left > 0 {
            match FORCED_HELPER_FAILURES.compare_exchange(
                left,
                left - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(current) => left = current,
            }
        }
        false
    }

    /// Arms a one-shot panic immediately after a role publishes its outcome.
    pub(in crate::startup::facade) fn arm_panic_after_outcome() {
        PANIC_AFTER_OUTCOME.store(true, Ordering::SeqCst);
    }

    /// Triggers the armed post-outcome panic from the role thread.
    pub(in crate::startup::facade) fn panic_after_outcome_if_armed() {
        if PANIC_AFTER_OUTCOME.swap(false, Ordering::SeqCst) {
            POST_OUTCOME_PANICS.fetch_add(1, Ordering::SeqCst);
            panic!("test hook: panic after role outcome");
        }
    }

    /// The test gate that parks `spawn` between thread creation and its
    /// registration, so a test can let the role thread exit first.
    static REGISTER_GATE: Mutex<Option<oneshot::Receiver<()>>> = Mutex::new(None);

    /// Arms the register gate; the next `spawn` parks until it is released.
    pub(in crate::startup::facade) fn hold_register_gate(receiver: oneshot::Receiver<()>) {
        REGISTER_GATE
            .lock()
            .expect("the register gate is not poisoned")
            .replace(receiver);
    }

    /// Parks at the armed register gate, if any; resolves immediately
    /// otherwise. The lock is never held across the await.
    pub(in crate::startup::facade) async fn await_register_release() {
        let receiver = REGISTER_GATE
            .lock()
            .expect("the register gate is not poisoned")
            .take();
        if let Some(receiver) = receiver {
            let _ = receiver.await;
        }
    }
}

impl<R> Running<R> {
    /// Whether the role must no longer serve `connect`: it was asked to stop,
    /// or it has ended on its own. The stop sender leaves `stop` on the first
    /// `request_stop`; the role thread sends its outcome when the role ends,
    /// so a non-empty `done` (or an outcome already received by `wait`) means
    /// the role is over. A role thread that unwinds sends nothing, but its
    /// stop receiver is dropped, which the retained sender sees. A running
    /// role has sent nothing and keeps an open `stop`.
    pub(super) fn stopping(&self) -> bool {
        self.stop.as_ref().is_none_or(oneshot::Sender::is_closed)
            || self.outcome.is_some()
            || self.done.as_ref().is_none_or(|done| !done.is_empty())
    }

    /// Asks the role to stop without waiting for it to end. Synchronous and
    /// idempotent: only the first call sends the signal; later calls do
    /// nothing. Combine with [`Running::wait`] to observe the outcome.
    pub(super) fn request_stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    /// Signals the role to stop and waits for its joined shutdown.
    /// cancel-safe: YES — the signal is sent once; a later call only waits.
    pub(super) async fn shutdown(&mut self) -> Result<(), SdkError> {
        self.request_stop();
        self.wait().await
    }

    /// Keeps the role outcome in `self` once it is received; `false` when no
    /// outcome is left to return.
    /// cancel-safe: YES — the receiver is polled by reference and the outcome
    /// is stored in the same step it is received.
    pub(super) async fn receive_outcome(&mut self) -> bool {
        if self.outcome.is_none() {
            let Some(done) = self.done.as_mut() else {
                return false;
            };
            let outcome = done.await.unwrap_or(Err(SdkError::Closed));
            self.done = None;
            self.outcome = Some(outcome);
        }
        true
    }

    /// Resolves after the role thread is joined, returning the role's outcome.
    /// A post-outcome panic takes precedence only over a successful outcome.
    /// The outcome and the join are kept in `self` across cancellation.
    /// cancel-safe: YES — a dropped call is resumed by the next one, which
    /// returns the original outcome.
    pub(super) async fn wait(&mut self) -> Result<(), SdkError> {
        if !self.receive_outcome().await {
            return Err(SdkError::Closed);
        }
        let join_result = if let Some(joined) = self.joining.as_mut() {
            match joined.await {
                Ok(result) => result,
                Err(_) => {
                    // The supervisor ended without reporting the join.
                    self.outcome = None;
                    return Err(SdkError::Closed);
                }
            }
        } else {
            JoinResult::Clean
        };
        self.joining = None;
        match (
            self.outcome.take().unwrap_or(Err(SdkError::Closed)),
            join_result,
        ) {
            (Ok(()), JoinResult::Panicked) => Err(SdkError::RolePanicked),
            (outcome, _) => outcome,
        }
    }
}

impl<R> std::fmt::Debug for Running<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running").finish_non_exhaustive()
    }
}

impl<R> Drop for Running<R> {
    fn drop(&mut self) {
        // Best effort: ask the role to stop; the supervisor joins the thread.
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// What a role announces once it has started.
type Boot<R> = Result<R, SdkError>;

/// Runs `build` on a new thread. `build` receives the stop signal and a
/// `ready` callback and returns the role future, which must call `ready` once
/// the role is up; it ends when the role is shut down.
/// cancel-safe: NO — startup cancellation does not guarantee the thread has
/// ended before the future is dropped, but the thread is never detached: its
/// OS handle is handed to the process-wide supervisor immediately, and the
/// supervisor continues the cleanup of a cancelled boot on its own.
///
/// If the boot handshake yields a startup error, `spawn` waits for the
/// supervisor's join of the role thread before returning the error.
pub(super) async fn spawn<R, B, F>(
    name: &str,
    sink: Option<SinkHandle>,
    build: B,
) -> Result<Running<R>, SdkError>
where
    R: Send + 'static,
    B: FnOnce(Stop, Ready<R>) -> F + Send + 'static,
    F: Future<Output = Result<(), SdkError>>,
{
    let supervisor_tx = supervisor()?;
    let (stop_tx, stop_rx) = oneshot::channel();
    let (boot_tx, boot_rx) = oneshot::channel::<Boot<R>>();
    let (done_tx, done_rx) = oneshot::channel();
    let (joined_tx, joined_rx) = oneshot::channel();
    let id = NEXT_ROLE_ID.fetch_add(1, Ordering::Relaxed);
    let thread_sink = sink.clone();
    let thread_name = name.to_owned();
    let exit_tx = supervisor_tx.clone();
    let thread = std::thread::Builder::new()
        .name(thread_name.clone())
        .spawn(move || {
            note_thread_start(&thread_name);
            let _exit = ThreadExit {
                id,
                supervisor: exit_tx,
            };
            install_sink(thread_sink.clone());
            let worker_sink = sink.clone();
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(WORKER_THREADS)
                .on_thread_start(move || install_sink(worker_sink.clone()))
                .enable_all()
                .build();
            match runtime {
                Ok(runtime) => {
                    let ready = Ready {
                        boot: Some(boot_tx),
                    };
                    // The outcome is sent while the runtime is still alive, so
                    // receiving it cannot depend on the runtime having shut
                    // down; the runtime then drops and waits for its gated
                    // blocking tasks. The supervisor's join of the thread
                    // remains the proof of complete teardown.
                    let outcome = runtime.block_on(build(Stop(stop_rx), ready));
                    let _ = done_tx.send(outcome);
                    #[cfg(test)]
                    probe::panic_after_outcome_if_armed();
                }
                Err(_) => {
                    let _ = boot_tx.send(Err(SdkError::Setup("could not start the runtime")));
                    let _ = done_tx.send(Err(SdkError::Setup("could not start the runtime")));
                }
            }
        })
        .map_err(|_| SdkError::Setup("could not start the role thread"))?;
    #[cfg(test)]
    probe::await_register_release().await;
    let registered = supervisor_tx
        .send(Reaping::Register {
            id,
            handle: thread,
            joined: joined_tx,
        })
        .is_ok();
    match boot_rx.await {
        Ok(Ok(ready)) if registered => Ok(Running {
            stop: Some(stop_tx),
            done: Some(done_rx),
            joining: Some(joined_rx),
            outcome: None,
            ready,
        }),
        Ok(Ok(_)) => Err(SdkError::Setup("could not register the role thread")),
        Ok(Err(error)) => {
            if registered {
                let _ = joined_rx.await;
            }
            Err(error)
        }
        Err(_) => {
            if registered {
                let _ = joined_rx.await;
            }
            Err(SdkError::Closed)
        }
    }
}

/// The stop signal of a role thread; completes when `shutdown` is requested or
/// the handle is dropped.
pub(super) struct Stop(oneshot::Receiver<()>);

impl Stop {
    pub(super) fn wait(self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let _ = self.0.await;
        })
    }
}

/// Announces the started role (or its start failure) to `spawn`.
pub(super) struct Ready<R> {
    boot: Option<oneshot::Sender<Boot<R>>>,
}

impl<R> Ready<R> {
    /// Whether the outcome of the start has already been announced.
    pub(super) fn announced(&self) -> bool {
        self.boot.is_none()
    }

    pub(super) fn announce(&mut self, value: Boot<R>) {
        if let Some(boot) = self.boot.take() {
            let _ = boot.send(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(15);

    /// Set in the destructor of a thread-local of the role thread, which runs
    /// only when that OS thread itself ends.
    struct ThreadEnd(Arc<AtomicBool>);

    impl Drop for ThreadEnd {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    thread_local! {
        static ROLE_THREAD_END: RefCell<Option<ThreadEnd>> = const { RefCell::new(None) };
    }

    /// Polls one `wait` future once and drops it: a cancellation at that point.
    fn poll_wait_once_and_drop<R>(running: &mut Running<R>) -> Poll<Result<(), SdkError>> {
        let mut wait = Box::pin(running.wait());
        let polled = wait.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        drop(wait);
        polled
    }

    /// Cancelling `wait` after the outcome was received and while the role
    /// thread is still alive keeps both: the next `wait` returns the original
    /// outcome, and only after the role thread has ended.
    #[tokio::test]
    async fn a_wait_cancelled_during_the_join_resumes_with_the_outcome() {
        let (gate_open, gate) = std::sync::mpsc::channel::<()>();
        let (started, blocking_started) = oneshot::channel::<()>();
        let thread_ended = Arc::new(AtomicBool::new(false));
        let end_flag = thread_ended.clone();
        let mut running = spawn(
            "join-resume-test",
            None,
            move |_stop: Stop, mut ready: Ready<()>| async move {
                ROLE_THREAD_END.with(|slot| *slot.borrow_mut() = Some(ThreadEnd(end_flag)));
                // The runtime drop that ends the role thread waits for this
                // blocking job, so the thread outlives the reported outcome
                // until the test opens the gate.
                tokio::task::spawn_blocking(move || {
                    let _ = started.send(());
                    let _ = gate.recv();
                });
                // The gate holds the thread only once the job has started.
                blocking_started.await.expect("the blocking job runs");
                ready.announce(Ok(()));
                Err(SdkError::Setup("distinctive role outcome"))
            },
        )
        .await
        .expect("the role starts");
        assert!(
            tokio::time::timeout(WAIT, running.receive_outcome())
                .await
                .expect("the role reports before its runtime is torn down"),
            "the outcome is received"
        );
        assert!(running.outcome.is_some(), "the outcome is retained");
        // The role thread is held by the gate, so this wait is parked on the join.
        assert!(poll_wait_once_and_drop(&mut running).is_pending());
        assert!(running.joining.is_some(), "the join is retained");
        assert!(
            running.outcome.is_some(),
            "the outcome survives the cancellation"
        );
        assert!(
            !thread_ended.load(Ordering::SeqCst),
            "the role thread is alive"
        );
        // The resumed wait is parked on the join too, before the gate opens.
        let mut resumed = Box::pin(running.wait());
        assert!(
            resumed
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        gate_open.send(()).expect("the gate opens");
        let outcome = tokio::time::timeout(WAIT, resumed)
            .await
            .expect("the resumed wait finishes");
        assert!(
            matches!(&outcome, Err(SdkError::Setup(text)) if text.contains("distinctive")),
            "the original outcome is returned: {outcome:?}"
        );
        assert!(
            thread_ended.load(Ordering::SeqCst),
            "the wait returned only after the role thread ended"
        );
        assert!(matches!(running.wait().await, Err(SdkError::Closed)));
    }

    /// A role thread that unwinds after it is up ends without an outcome: the
    /// handle must refuse connections from then on, with no stop requested and
    /// no `wait` called.
    #[tokio::test]
    async fn a_role_that_unwinds_after_ready_counts_as_ended() {
        let mut running = spawn(
            "unwind-test",
            None,
            move |_stop: Stop, mut ready: Ready<()>| async move {
                ready.announce(Ok(()));
                if ready.announced() {
                    panic!("the role unwinds");
                }
                Ok(())
            },
        )
        .await
        .expect("the role starts");
        let joined = running.joining.as_mut().expect("the join is pending");
        let joined = tokio::time::timeout(WAIT, joined)
            .await
            .expect("the helper joins the role thread")
            .expect("the helper reports the join result");
        assert_eq!(
            joined,
            JoinResult::Panicked,
            "the join captures the role panic"
        );
        assert!(running.stopping(), "an unwound role counts as ended");
    }

    /// Cancelling `wait` while the role still runs loses nothing either.
    #[tokio::test]
    async fn a_wait_cancelled_while_the_role_runs_resumes_after_request_stop() {
        let mut running = spawn(
            "join-resume-running",
            None,
            move |stop: Stop, mut ready: Ready<()>| async move {
                ready.announce(Ok(()));
                stop.wait().await;
                Ok(())
            },
        )
        .await
        .expect("the role starts");
        assert!(poll_wait_once_and_drop(&mut running).is_pending());
        running.request_stop();
        running.request_stop();
        let outcome = tokio::time::timeout(WAIT, running.wait())
            .await
            .expect("the resumed wait finishes");
        assert!(outcome.is_ok(), "the role ended cleanly: {outcome:?}");
        assert!(matches!(running.wait().await, Err(SdkError::Closed)));
    }
}
