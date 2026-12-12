//! Dedicated runtime thread for the retained roles.
//!
//! The roles are intentionally not `Send`, so they cannot be spawned onto the
//! caller's executor. `spawn` runs one role future on its own thread with a
//! small multi-thread runtime (the role future is driven by `block_on` on that
//! thread, the `Send` workers it spawns run on the runtime's workers) and gives
//! back a `Send` handle. The process-wide supervisor dispatches each exit-time
//! join to a short-lived helper; none exists while a role is running.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::oneshot;

use super::SdkError;
use crate::network::cleanup;
use crate::network::observe::{SinkContext, SinkHandle};

#[cfg(test)]
mod probe;
mod reaping;
#[cfg(test)]
mod cleanup_tests;
#[cfg(test)]
mod tests;

use reaping::{Reaping, ThreadExit, next_role_id, supervisor};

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

/// Result of joining a role thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JoinResult {
    Clean,
    Panicked,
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
    let id = next_role_id();
    let context = SinkContext::from_sink_option(sink);
    let thread_name = name.to_owned();
    let exit_tx = supervisor_tx.clone();
    let thread = std::thread::Builder::new()
        .name(thread_name.clone())
        .spawn(move || {
            reaping::note_thread_start(&thread_name);
            let _exit = ThreadExit::new(id, exit_tx);
            context.install();
            let cleanup_queue = cleanup::new_queue();
            cleanup::install(&cleanup_queue);
            // The drain runtime is a prerequisite: a role may queue close
            // futures that only a dedicated runtime can drain after the role
            // runtime is dropped. If either runtime fails to build, the role
            // never runs and boot reports the same setup failure.
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(WORKER_THREADS)
                .on_thread_start({
                    let worker_context = context.clone();
                    let worker_cleanup = Arc::clone(&cleanup_queue);
                    move || {
                        worker_context.install();
                        cleanup::install(&worker_cleanup);
                    }
                })
                .enable_all()
                .build();
            let drain_runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            match (runtime, drain_runtime) {
                (Ok(runtime), Ok(drain_runtime)) => {
                    let ready = Ready {
                        boot: Some(boot_tx),
                    };
                    // The build closure itself may also unwind after it has
                    // queued cleanup futures (the queue is already installed
                    // here); catch that panic too so the queued closes are
                    // still drained on this thread before the original panic
                    // resumes. A build panic never announces a boot outcome:
                    // `boot_tx` drops with the panicking closure, so `spawn`
                    // observes the boot as closed exactly as before.
                    let outcome = std::panic::catch_unwind(
                        std::panic::AssertUnwindSafe(|| {
                            let role = build(Stop(stop_rx), ready);
                            runtime.block_on(context.clone().wrap(role))
                        }),
                    );
                    match outcome {
                        Ok(outcome) => {
                            // The outcome must be observable before teardown
                            // completes: send it before dropping the runtime,
                            // whose drop joins blocking closures that may
                            // themselves wait for the outcome.
                            let _ = done_tx.send(outcome);
                            // Dropping the runtime ends every worker before
                            // it returns: leftover tasks are dropped
                            // synchronously on the workers and blocking
                            // closures are joined, so no registration can
                            // race the drain below.
                            drop(runtime);
                            drain_runtime
                                .block_on(cleanup::drain(Arc::clone(&cleanup_queue)));
                            #[cfg(test)]
                            probe::panic_after_outcome_if_armed();
                        }
                        Err(payload) => {
                            // A role thread that unwinds sends no outcome
                            // (its stop receiver drop already signals the
                            // end). Drop the runtime so blocking closures
                            // are joined, drain the queued closes, then
                            // resume the original panic.
                            drop(runtime);
                            drain_runtime
                                .block_on(cleanup::drain(Arc::clone(&cleanup_queue)));
                            std::panic::resume_unwind(payload);
                        }
                    }
                }
                _ => {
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
