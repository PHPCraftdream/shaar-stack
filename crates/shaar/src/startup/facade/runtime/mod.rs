//! The shared generation runtime for the retained roles.
//!
//! The roles are intentionally not `Send`, so they cannot be spawned onto the
//! caller's executor. `spawn` admits a role future into the ONE process-wide
//! generation: a single host thread drives all role futures on its `LocalSet`
//! (the `Send` workers they spawn run on the generation's one shared runtime),
//! and gives back a `Send` handle. The process-wide supervisor owns the host
//! thread from the first moment and dispatches its exit-time join to a
//! short-lived helper. The helper performs the join and its receipts, sends
//! `HelperDone` as its final work, and returns; the supervisor joins the
//! helper's ACTUAL OS thread from the retained handle and only then runs the
//! flip — the sole publication/reset-to-idle point. Idle is therefore never
//! published while a helper is alive: a generation restarting from idle
//! cannot overlap any helper. The reset-to-idle is durable and no caller
//! owns it.
//!
//! The MK-F2 per-role cleanup facility is preserved: each role gets its own
//! cleanup queue, carried by its composite [`SinkContext`] and entered
//! around every role poll, drop and wrapped blocking closure (restoring the
//! previous thread value), so `network::cleanup::submit` on any role thread
//! queues into that role's queue. The role task drains the queued closes
//! beside the live role future, and the queue to completion after it ends
//! (also on the panic path) BEFORE its joined receipt and the lease drop that
//! may start the host teardown, so the joined acknowledgement always follows
//! the drained closes. The
//! queue's per-role activity leases also count the role's wrapped SDK
//! descendants and blocking closures: before the final drain the role task
//! quiesces them, and a wrapped child that submits a cleanup after the main
//! role future ended is still awaited. Raw Tokio tasks an application spawns
//! on its own runtime carry no context or lease and are explicitly outside
//! the role's ownership. A sink-free [`Server::run`] round serves on the caller's runtime
//! (no SDK executor or thread) unless a process thread total is installed; with one, the
//! run is refused typed before anything starts. A managed `start` joins the shared
//! generation like any role.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use futures::FutureExt;
use tokio::sync::oneshot;
use tokio::task::LocalSet;

use super::SdkError;
use super::budget::{BudgetError, WorkLane, WorkRole, WorkRoute};
use crate::network::observe::{SinkContext, SinkHandle};
use std::num::NonZeroU32;

#[cfg(test)]
mod cleanup_tests;
mod generation;
#[cfg(test)]
mod generation_tests;
#[cfg(test)]
pub(super) mod probe;
mod reaping;
#[cfg(test)]
mod tests;

use generation::{Lease, RoleLease, RoleTask};

#[cfg(test)]
tokio::task_local! {
    pub(super) static JOINED_SHUTDOWNS: std::cell::Cell<usize>;
    pub(super) static BEGUN_SHUTDOWNS: std::cell::Cell<usize>;
}

/// Installs (or re-validates) the shared-runtime thread total before the
/// first generation; used by the process budget install while it holds the
/// budget singleton mutex. Typed: a conflicting total is
/// [`BudgetError::ConflictingProgramThreads`], and a Client-class weight
/// install against an already-created differing Client account is
/// [`BudgetError::ConflictingClientWeight`] — never translated. With an
/// explicit weight the validated install also publishes the installed
/// static under the generation `WORK` lock; without one the plain untyped
/// path re-reads the installed weight, preserving the previous behavior.
pub(in crate::startup) fn configure_total_threads(
    total: usize,
    client_weight: Option<NonZeroU32>,
) -> Result<(), BudgetError> {
    match client_weight {
        Some(weight) => generation::work::install_total_checked(total, Some(weight)),
        None => generation::configure_total_threads(total)
            .then_some(())
            .ok_or(BudgetError::ConflictingProgramThreads),
    }
}

/// Applies a changed Client-class weight to the CURRENT cell without
/// touching the configured total (the threads-less weight install), typed.
pub(in crate::startup) fn install_client_weight(
    client_weight: NonZeroU32,
) -> Result<(), BudgetError> {
    generation::work::install_client_weight(client_weight)
}

/// Worker and blocking-slot layout for a configured total, shared with the CLI.
pub(crate) fn layout_for_total(total: u32) -> Option<(usize, usize)> {
    generation::layout_for_total(total).ok()
}

/// Handle to a role running in the shared generation.
pub(super) struct Running<R> {
    stop: Mutex<Option<oneshot::Sender<()>>>,
    done: Option<oneshot::Receiver<Result<(), SdkError>>>,
    /// The role-side join receipt (the role task's own completion, including
    /// a contained panic). For the role that triggered the generation drain,
    /// the acknowledgement additionally follows the host/runtime teardown.
    joining: Option<oneshot::Receiver<JoinResult>>,
    /// The role outcome once received; held until a `wait` call has seen the
    /// role end and returned it exactly once.
    outcome: Option<Result<(), SdkError>>,
    /// The role join result once consumed from `joining`: retained across a
    /// cancellation that happens while awaiting the host completion, so a
    /// resumed `wait` cannot mistake an already-taken receipt for `Clean`.
    join_taken: Option<JoinResult>,
    /// The shared lifecycle lease of this role.
    lease: Arc<Lease>,
    /// The work-gate route of the unkeyed test-driver Server role: dropping the
    /// handle or requesting its stop retires that account. A keyed Server
    /// retires when the last clone of its route (the `RouteLease`) drops.
    retire: Option<WorkRoute>,
    pub(super) ready: R,
}

/// Result of joining a role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JoinResult {
    Clean,
    Panicked,
}

impl<R> Running<R> {
    /// Whether the role must no longer serve `connect`: it was asked to stop,
    /// or it has ended on its own. The stop sender leaves `stop` on the first
    /// `request_stop`; the host sends the role's outcome when the role ends,
    /// so a non-empty `done` (or an outcome already received by `wait`) means
    /// the role is over. A role that unwinds sends nothing, but its stop
    /// receiver is dropped, which the retained sender sees. A running role
    /// has sent nothing and keeps an open `stop`.
    pub(super) fn stopping(&self) -> bool {
        self.stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_none_or(oneshot::Sender::is_closed)
            || self.outcome.is_some()
            || self.done.as_ref().is_none_or(|done| !done.is_empty())
    }

    /// Asks the role to stop without waiting for it to end. Synchronous and
    /// idempotent: only the first call sends the signal; later calls do
    /// nothing. Combine with [`Running::wait`] to observe the outcome.
    pub(super) fn request_stop(&self) {
        let stop = self.stop.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(stop) = stop {
            let _ = stop.send(());
        }
        // The Server's stop point retires its work account: new gated
        // descendant polls run ungated, started ones settle, selected
        // unstarted grants refund.
        generation::work::retire(self.retire.as_ref());
    }

    /// Signals the role to stop and waits for its joined shutdown.
    /// cancel-safe: YES — the signal is sent once; a later call only waits.
    pub(super) async fn shutdown(&mut self) -> Result<(), SdkError> {
        #[cfg(test)]
        let _ = BEGUN_SHUTDOWNS.try_with(|count| count.set(count.get() + 1));
        self.request_stop();
        let result = self.wait().await;
        #[cfg(test)]
        if result.is_ok() {
            let _ = JOINED_SHUTDOWNS.try_with(|count| count.set(count.get() + 1));
        }
        result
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

    /// Resolves after the role is joined, returning the role's outcome. A
    /// panic of the role is [`SdkError::RolePanicked`]; a panic after the
    /// outcome takes precedence only over a successful one.
    /// When this role's finish triggered the generation drain, the host and
    /// the shared runtime are joined first: the last-role acknowledgement
    /// never precedes the teardown. The outcome and the joins are kept in
    /// `self` across cancellation.
    /// cancel-safe: YES — a dropped call is resumed by the next one, which
    /// returns the original outcome.
    pub(super) async fn wait(&mut self) -> Result<(), SdkError> {
        let received = self.receive_outcome().await;
        // The role is over (stopped, ended on its own or unwound): its work
        // account is freed now, not only at the stop request or the drop.
        generation::work::retire(self.retire.as_ref());
        if !received {
            return Err(SdkError::Closed);
        }
        let joined = if let Some(taken) = self.join_taken {
            // A cancelled earlier `wait` already consumed the receipt while
            // awaiting the host completion: the join result is retained.
            taken
        } else if let Some(joined) = self.joining.as_mut() {
            match joined.await {
                Ok(result) => {
                    self.joining = None;
                    // Stored BEFORE the host teardown await: a cancellation
                    // there keeps the consumed join result in `self`.
                    self.join_taken = Some(result);
                    result
                }
                Err(_) => {
                    // The host ended without reporting the join.
                    self.outcome = None;
                    return Err(SdkError::Closed);
                }
            }
        } else {
            JoinResult::Clean
        };
        let join_result = if self.lease.triggered() {
            match generation::await_host_teardown(self.lease.generation_id()).await {
                // A clean host join changes nothing; a panicked or failed host
                // join outranks this role's own (already successful) join.
                Ok(JoinResult::Clean) => joined,
                Ok(host) => host,
                Err(_) => {
                    // The supervisor ended without reporting the host join.
                    self.outcome = None;
                    return Err(SdkError::Closed);
                }
            }
        } else {
            joined
        };
        match (
            self.outcome.take().unwrap_or(Err(SdkError::Closed)),
            join_result,
        ) {
            // `Closed` also stands for a role that unwound and sent no outcome.
            (Ok(()) | Err(SdkError::Closed), JoinResult::Panicked) => Err(SdkError::RolePanicked),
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
        // Best effort: ask the role to stop; the generation joins the host.
        if let Some(stop) = self
            .stop
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = stop.send(());
        }
        generation::work::retire(self.retire.as_ref());
    }
}

/// What a role announces once it has started.
type Boot<R> = Result<R, SdkError>;

/// The test-only post-outcome panic hook, contained and mapped to a panicked
/// join; always clean outside tests.
fn post_outcome_join() -> JoinResult {
    #[cfg(test)]
    {
        if probe::post_outcome_panicked() {
            return JoinResult::Panicked;
        }
    }
    JoinResult::Clean
}

/// The production role admission: like [`spawn_admitted`], but the role
/// joins the async-poll work gate. A Server with an explicit builder weight
/// (including 1) stages its own account; the only new refusal is the
/// account cap, returned here as `SdkError::Budget` BEFORE the role root is
/// scheduled. The account becomes routable only when the caller accepts the
/// successful boot message below (the single commit point), and its stop
/// or this handle's drop retires it.
/// cancel-safe: NO — the same caveats as [`spawn_admitted`] apply.
pub(super) async fn spawn_with_role<R, B, F>(
    name: &str,
    sink: Option<SinkHandle>,
    role: WorkRole,
    build: B,
) -> Result<Running<R>, SdkError>
where
    R: Send + 'static,
    B: FnOnce(Stop, Ready<R>) -> F + Send + 'static,
    F: Future<Output = Result<(), SdkError>>,
{
    spawn_admitted(name, sink, Some(role), None, build).await
}

/// A process-wide resource of one role (e.g. a key lease) that its drop gives
/// back; `Send` so it can cross into the shared generation.
pub(super) type RoleGuard = Box<dyn Send + 'static>;

/// Like [`spawn_with_role`], but the role task owns `guard` and drops it at
/// its very end (after the F2 cleanup drain and context drop, and BEFORE the
/// role lease drop and the joined receipt), on every ending: normal stop,
/// failed boot, a dropped start future, a dropped handle or a contained panic.
/// cancel-safe: NO — the same caveats as [`spawn_admitted`] apply.
pub(super) async fn spawn_with_role_guard<R, B, F>(
    name: &str,
    sink: Option<SinkHandle>,
    role: WorkRole,
    guard: RoleGuard,
    build: B,
) -> Result<Running<R>, SdkError>
where
    R: Send + 'static,
    B: FnOnce(Stop, Ready<R>) -> F + Send + 'static,
    F: Future<Output = Result<(), SdkError>>,
{
    spawn_admitted(name, sink, Some(role), Some(guard), build).await
}

/// The test-only three-argument admission; all existing test callers keep
/// this signature; production starts call [`spawn_with_role`] or
/// [`spawn_with_role_guard`].
#[cfg(test)]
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
    spawn_admitted(name, sink, None, None, build).await
}

/// The shared spawn implementation of [`spawn`], [`spawn_with_role`] and
/// [`spawn_with_role_guard`].
/// cancel-safe: NO — startup cancellation does not guarantee the role has
/// ended before the future is dropped, but nothing is detached: the stop
/// sender drop asks the role to end, the generation tracks it as live until
/// its task really ends, and the host/runtime teardown follows the last end.
///
/// If the boot handshake yields a startup error, the spawn waits for the
/// role's join receipt before returning the error.
async fn spawn_admitted<R, B, F>(
    name: &str,
    sink: Option<SinkHandle>,
    role: Option<WorkRole>,
    guard: Option<RoleGuard>,
    build: B,
) -> Result<Running<R>, SdkError>
where
    R: Send + 'static,
    B: FnOnce(Stop, Ready<R>) -> F + Send + 'static,
    F: Future<Output = Result<(), SdkError>>,
{
    let (stop_tx, stop_rx) = oneshot::channel();
    let (boot_tx, boot_rx) = oneshot::channel::<Boot<R>>();
    let (done_tx, done_rx) = oneshot::channel();
    let (joined_tx, joined_rx) = oneshot::channel();
    // Work-gate admission happens INSIDE `generation::admit`'s critical
    // admission step (the one that stamps the generation lease): the only
    // new refusal (the typed account cap) surfaces there, and a reset can
    // never separate the staged route from the generation that admits it.
    // This role's own cleanup queue: the F2 per-role facility. It is
    // attached to the role's composite sink context and entered around every
    // role poll and blocking closure, so each role owns exactly one queue.
    let queue = crate::network::cleanup::new_queue();
    let drain_queue = queue.clone();
    let live_queue = queue.clone();
    // DECISION C: the staged route is held by a guard — a drop before the
    // commit (a failed `admit`, a failed or cancelled boot, a dropped
    // pending start future) unstages it, so no failed boot leaves a
    // reservation counting against the 64-Server cap, and a failed Client
    // boot never retires the shared Client account (unstage is kind-aware).
    // A retry of `admit` after a drain wait releases the earlier staging
    // first, so a refused or repeated stage never double-counts. The slot
    // (not a captured local) keeps the spawn future `Send`.
    let staged = Arc::new(Mutex::new(None));
    // The stage callback's handle on the slot; the outer handle resolves
    // the guard after `admit` returns.
    let stage_slot = Arc::clone(&staged);
    // The role's composite sink context is built by the stage callback from
    // the admitted route and handed to the role task through this slot; the
    // host runs the job strictly after the admission send, so it always
    // finds the context of the admitting generation there. The stage
    // callback moves its OWN `Arc` clone; the original stays with the job
    // closure below (each closure holds exactly one clone).
    let context_slot = Arc::new(Mutex::new(None));
    let stage_context_slot = Arc::clone(&context_slot);
    let stage = move || {
        *stage_slot
            .lock()
            .expect("the staged route slot is not poisoned") = None;
        // `None` routes nothing: no role, an unweighted Server, or no
        // installed thread total. A `Some` route is staged for the exact
        // generation this critical section stamps.
        let route = generation::work::admit_role(role).map_err(SdkError::Budget)?;
        let context = SinkContext::from_sink_option(sink.clone())
            .for_role(queue.clone())
            .for_work(route.clone());
        *stage_context_slot
            .lock()
            .expect("the role context slot is not poisoned") = Some(context);
        *stage_slot
            .lock()
            .expect("the staged route slot is not poisoned") =
            route.map(generation::work::StagedRouteGuard::new);
        Ok(())
    };
    let lease = generation::new_lease();
    let handle_lease = Arc::clone(&lease);
    // A second handle for the admission: `admit` stamps the lease with the
    // generation ID it reserved under the generation lock, so the role's
    // handles can only ever await THEIR OWN generation's teardown.
    let admit_lease = Arc::clone(&lease);
    // The role name stays on the boot request for receipts only; roles no
    // longer own OS threads, so it names nothing at the thread factory.
    let _ = name;
    // The first Client or Server generation start is serialized with the
    // budget install: a NEW program_threads total cannot install after this.
    let _ = super::ProgramBudget::claim_generation_start();
    #[cfg(test)]
    let stop_gate = STOP_GATE
        .try_with(|slot| slot.borrow_mut().take())
        .ok()
        .flatten();
    #[cfg(test)]
    probe::await_register_release().await;
    let job: RoleTask = Box::new(move |local: &LocalSet| {
        // Built by the admission stage callback; the host runs the job
        // strictly after the admission send, so this is always present.
        let context = context_slot
            .lock()
            .expect("the role context slot is not poisoned")
            .take()
            .expect("the role context is staged before the host runs the job");
        let role_lease = RoleLease::adopt(&lease);
        local.spawn_local(async move {
            // A panicking role future — or a panicking `build` closure — is
            // contained here: the host thread (and so every other live role)
            // survives, and the join reports the panic.
            let joined = std::panic::AssertUnwindSafe(async {
                // The SYNCHRONOUS `build` call itself runs inside the role's
                // composite context: its queue registration, sink visibility
                // and any panic unwinding (which drops the scope guard and
                // the closure's captures) all happen with the context
                // entered on the role thread.
                let role = {
                    let _build_scope = context.enter();
                    build(
                        Stop {
                            signal: stop_rx,
                            #[cfg(test)]
                            gate: stop_gate,
                        },
                        Ready {
                            boot: Some(boot_tx),
                            lease: Arc::clone(&lease),
                        },
                    )
                };
                let role =
                    std::panic::AssertUnwindSafe(context.clone().wrap_gated(role, WorkLane::Host))
                        .catch_unwind();
                // The role's closes are drained while it lives, not only at its end.
                let live = crate::network::cleanup::drain_beside(&live_queue, role);
                match context.clone().wrap_scope(live).await {
                    Ok(outcome) => {
                        // The outcome must be observable before the
                        // generation teardown: send it before the lease drop
                        // that may drain the shared runtime whose blocking
                        // closures can wait for the outcome.
                        let _ = done_tx.send(outcome);
                        // The test-only post-outcome panic hook; a contained
                        // panic there still reports a panicked join.
                        post_outcome_join()
                    }
                    Err(_) => JoinResult::Panicked,
                }
            })
            .catch_unwind()
            .await
            .unwrap_or(JoinResult::Panicked);
            // The F2 per-role teardown runs BEFORE this role's joined receipt
            // and before the lease drop that may start the host teardown:
            // every queued session close (also ones queued while this very
            // drain runs) is awaited to completion, on the panic path too —
            // a contained panic can never skip it. The drain is a SCOPED
            // future: the composite role context is entered inside each
            // poll (and around the future's destruction), never held across
            // an `.await`, and the drain acquires NO activity lease for
            // itself — it must stay invisible to the very quiescence count
            // it is draining. The role's own wrapped future already
            // released its lease, so the quiescence here waits only for the
            // role's still-running wrapped SDK descendants and blocking
            // closures, repeating with the drain while those create more
            // wrapped work or queue more closes.
            context
                .clone()
                .wrap_scope(crate::network::cleanup::drain_and_quiesce(drain_queue))
                .await;
            // Release the role's own captured composite context explicitly:
            // quiescence above guarantees every wrapped child future and
            // blocking closure (and so every cloned child context) has
            // already dropped, and dropping this last clone here releases
            // the role's sink BEFORE the lease drop below and before the
            // joined receipt — so sink release strictly precedes joined
            // receipt.
            drop(context);
            // The guard (e.g. the Server's process-wide key lease) drops AFTER
            // the F2 drain and BEFORE the joined receipt, so a same-key restart
            // can lease the key as soon as the shutdown is acknowledged.
            drop(guard);
            // The lease drop runs first: when this is the last live role it
            // drains the generation (and marks this handle as the drain
            // trigger), so the joined receipt below can only be observed
            // after the teardown began. A contained panic cannot skip it:
            // it is caught above, never here.
            drop(role_lease);
            let _ = joined_tx.send(joined);
        });
    });
    generation::admit(Some(job), &admit_lease, stage).await?;
    // The admitted generation accepted the staged route; take the guard out
    // of the slot and resolve the routing/retirement handles from it.
    let mut staged = std::mem::take(
        &mut *staged
            .lock()
            .expect("the staged route slot is not poisoned"),
    );
    let work_route = staged.as_ref().and_then(|guard| guard.route());
    let retire = match (role, work_route.as_ref()) {
        // The unkeyed Server role is a test driver; keyed Server boots
        // retire through the route's `RouteLease` drop instead.
        #[cfg(test)]
        (
            Some(WorkRole::Server {
                explicit_weight: Some(_),
            }),
            Some(route),
        ) => Some(route.clone()),
        _ => None,
    };
    match boot_rx.await {
        Ok(Ok(ready)) => {
            // The single account-live commit point: the caller accepted the
            // successful boot message; only now is the staged account
            // routable to new gated descendant polls. This also disarms
            // the staged guard, so its drop no longer unstages.
            if let Some(guard) = staged.as_mut() {
                guard.commit();
            }
            Ok(Running {
                stop: Mutex::new(Some(stop_tx)),
                done: Some(done_rx),
                joining: Some(joined_rx),
                outcome: None,
                join_taken: None,
                lease: handle_lease,
                retire,
                ready,
            })
        }
        Ok(Err(error)) => {
            // A failed boot never publishes a live account: the staged
            // guard unstages the reservation when this arm's scope ends.
            let _ = joined_rx.await;
            // A failed boot waits for the host join before returning when its
            // own end drained the generation.
            if handle_lease.triggered() {
                let _ = generation::await_host_teardown(handle_lease.generation_id()).await;
            }
            Err(error)
        }
        Err(_) => {
            // A cancelled or lost boot message never publishes a live
            // account: the staged guard unstages when this scope ends.
            // Distinguish a lost boot handshake (the role task ran and its
            // join receipt still arrived, e.g. a panicking `build` closure)
            // from a host that died before running the job: only the latter
            // waits for the host join and reports the typed factory failure.
            let job_ran = joined_rx.await.is_ok();
            if job_ran {
                return Err(SdkError::Closed);
            }
            let _ = generation::await_host_teardown(admit_lease.generation_id()).await;
            if generation::factory_alive() {
                Err(SdkError::Closed)
            } else {
                Err(SdkError::Setup("the shared role factory is gone"))
            }
        }
    }
}

/// The stop signal of a role; completes when `shutdown` is requested or
/// the handle is dropped.
pub(super) struct Stop {
    signal: oneshot::Receiver<()>,
    /// The test-only stop gate: taken from the [`STOP_GATE`] task-local at
    /// spawn time; `wait` awaits it after the stop signal, so a test can
    /// observe the stop's immediate effect while the role is still running.
    #[cfg(test)]
    gate: Option<oneshot::Receiver<()>>,
}

// The test-only stop gate receiver, staged by the start's caller scope;
// an empty slot (or no scope at all) leaves `Stop::wait` ungated.
#[cfg(test)]
tokio::task_local! {
    pub(in crate::startup::facade) static STOP_GATE:
        std::cell::RefCell<Option<oneshot::Receiver<()>>>;
}

impl Stop {
    pub(super) fn wait(self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let _ = self.signal.await;
            // The gate is awaited only after the stop signal, never before:
            // the role's stop is fully signalled, its end is what is held.
            #[cfg(test)]
            if let Some(gate) = self.gate {
                let _ = gate.await;
            }
        })
    }
}

/// Announces the started role (or its start failure) to `spawn`.
pub(super) struct Ready<R> {
    boot: Option<oneshot::Sender<Boot<R>>>,
    /// The role's lifecycle lease: a successful announcement feeds the
    /// generation's `running` phase.
    lease: Arc<Lease>,
}

impl<R> Ready<R> {
    /// Whether the outcome of the start has already been announced.
    pub(super) fn announced(&self) -> bool {
        self.boot.is_none()
    }

    pub(super) fn announce(&mut self, value: Boot<R>) {
        if value.is_ok() {
            self.lease.mark_announced();
        }
        if let Some(boot) = self.boot.take() {
            let _ = boot.send(value);
        }
    }
}
