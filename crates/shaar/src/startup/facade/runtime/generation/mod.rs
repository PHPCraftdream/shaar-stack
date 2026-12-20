//! One generation of the shared SDK role factory.
//!
//! Every [`super::spawn_with_role`](super::spawn_with_role) runs on ONE shared infrastructure
//! set: a supervisor thread, one host OS thread driving a `LocalSet` of the
//! `!Send` role futures, and one Tokio multi-thread runtime. Lifecycle:
//! idle -> starting -> running -> draining -> idle; no second generation
//! starts before the previous host thread is really joined. With a
//! configured process thread total `T`, `W = min(P, ceil((T-2)/2))`,
//! `B = min(512, T-2-W)`; without a total `W = P`, `B = min(P, 4)`.
//! Tests pin supervisor=1, host=1, `W=1`, `B=2`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::runtime::Builder as RuntimeBuilder;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::LocalSet;

use super::JoinResult;
#[cfg(test)]
use super::probe;
use super::reaping::{self, Reaping, ThreadExit};
use crate::startup::facade::SdkError;

/// A dequeued factory job: runs on the host thread inside the `LocalSet`.
pub(super) type RoleTask = Box<dyn FnOnce(&LocalSet) + Send>;

/// Bound of the factory ingress: a full factory delays `spawn` callers.
const FACTORY_BOUND: usize = 8;

/// One generation's shared lifecycle state.
struct GenInner {
    /// Admitted roles not yet finished; `ready` announced a boot.
    live: usize,
    /// Admitted roles that announced a successful boot.
    ready: usize,
    /// Set when the last live role finished, before the host join lands.
    draining: bool,
    /// Durable teardown results keyed by generation ID.
    completions: std::collections::BTreeMap<u64, JoinResult>,
    /// This generation's ID: matched against every lease and teardown flip,
    /// so a delayed handle only awaits ITS OWN generation's result.
    generation_id: u64,
    /// Ingress sender; `None` before the first host or after failure.
    factory: Option<mpsc::Sender<RoleTask>>,
    /// THIS generation's drain signal, recreated at every finalize so no
    /// stale permit can wake a new host.
    drain: Arc<Notify>,
    /// Publishes (generation ID, phase) on every lifecycle mutation: the
    /// versioned state admissions park on; the publication is DEFERRED
    /// to the lock guard's drop (see the `notify` module), so a receiver
    /// waker never runs under the generation lock; each send bumps the
    /// watch version so waiters wake on a CHANGE, not a stale record.
    state: Arc<watch::Sender<Published>>,
}

static GENERATION: Mutex<Option<GenInner>> = Mutex::new(None);
/// Monotonic allocator of generation IDs, bumped at each reset to idle.
static GENERATION_SEQ: AtomicU64 = AtomicU64::new(1);

/// The live lifecycle phase; receipts-only, never a synchronization point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Idle,
    Starting,
    Running,
    Draining,
}

mod notify;

#[cfg(test)]
pub(super) use notify::generation_lock_is_free_for_test;
use notify::{GenGuard, Published, lock, note_phase};

pub(super) mod work;

mod sizing;
#[cfg(test)]
pub(super) use sizing::TotalTooSmall;
pub(crate) use sizing::layout_for_total;
pub(super) use sizing::sized_to_total;

/// Installs a crate-internal process thread total; `false` when a different
/// total was already configured. Called only from the budget install under
/// the budget singleton mutex, so it never races a competing value.
pub(crate) fn configure_total_threads(total: usize) -> bool {
    work::install_total(total)
}

/// Starts the host thread under the generation lock.
fn ensure_host(guard: &mut GenGuard) -> Result<(), SdkError> {
    let (workers, blocking) = sizing::sizing()
        .map_err(|_| SdkError::Setup("the configured thread total is too small"))?;
    let supervisor_tx = reaping::supervisor()?;
    #[cfg(test)]
    if probe::host_spawn_forced_to_fail() {
        return Err(SdkError::Setup("could not start the shared host"));
    }
    let (factory_tx, factory_rx) = mpsc::channel(FACTORY_BOUND);
    let (join_tx, join_rx) = oneshot::channel::<JoinResult>();
    let host_id = reaping::next_role_id();
    // The supervisor's flip owns this ID's teardown: the join result
    // publishes only if the ID matches.
    let (generation_id, drain) = {
        let inner = guard.as_ref().expect("the generation is installed");
        (inner.generation_id, Arc::clone(&inner.drain))
    };
    let flip: reaping::Flip = Box::new(move |result| host_generation_joined(result, generation_id));
    let supervisor_for_host = supervisor_tx.clone();
    let host_handle = std::thread::Builder::new()
        .name("shaar-gen-host".to_owned())
        .spawn(move || {
            host_main(
                factory_rx,
                host_id,
                supervisor_for_host,
                drain,
                workers,
                blocking,
            )
        })
        .map_err(|_| SdkError::Setup("could not start the shared host"))?;
    #[cfg(test)]
    probe::note_runtime_start();
    let registered = supervisor_tx
        .send(Reaping::Register {
            id: host_id,
            handle: host_handle,
            joined: join_tx,
            host_done: None,
            flip: Some(flip),
        })
        .is_ok();
    if !registered {
        return Err(SdkError::Setup("could not register the shared host"));
    }
    guard.as_mut().expect("the generation is installed").factory = Some(factory_tx);
    // The receiver half of the host join is dropped: the flip owns the
    // `join_tx`; the durable record is the only visible join result.
    drop(join_rx);
    note_phase(guard);
    Ok(())
}

/// The host thread body: one shared runtime, one `LocalSet` of role
/// futures, and the drain teardown.
fn host_main(
    mut factory: mpsc::Receiver<RoleTask>,
    host_id: u64,
    supervisor: std::sync::mpsc::Sender<Reaping>,
    drain: Arc<Notify>,
    workers: usize,
    blocking: usize,
) {
    reaping::note_thread_start("shaar-gen-host");
    let _exit = ThreadExit::new(host_id, supervisor);
    #[cfg(test)]
    probe::note_sizing(workers, blocking);
    // The test seam refusing the shared runtime build: the receiver drops
    // EXPLICITLY first, so every queued job's armed reservation drop
    // provably precedes the `Exited` signal (then the test parks).
    #[cfg(test)]
    if probe::runtime_build_forced_to_fail() {
        probe::note_runtime_failure();
        drop(factory);
        probe::hold_before_host_exit();
        reaping::note_thread_end("shaar-gen-host");
        return;
    }
    let runtime = RuntimeBuilder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(blocking)
        .thread_name("shaar-gen-worker".to_owned())
        .on_thread_start(reaping::note_worker_start)
        .on_thread_stop(reaping::note_worker_stop)
        .enable_all()
        .build();
    match runtime {
        Ok(runtime) => {
            let local = LocalSet::new();
            // A sync host body cannot `.await`: `block_on` drives the
            // `LocalSet` (and its `!Send` futures) to completion.
            runtime.block_on(local.run_until(async {
                loop {
                    tokio::select! {
                        job = factory.recv() => match job {
                            Some(job) => job(&local),
                            None => break,
                        },
                        _ = drain.notified() => break,
                    }
                }
            }));
            drop(local);
            // Dropping the runtime ends every worker first: leftover tasks
            // drop on the workers and blocking closures join here.
            drop(runtime);
            reaping::note_thread_end("shaar-gen-host");
        }
        Err(_) => {
            #[cfg(test)]
            {
                probe::note_runtime_failure();
                // Same provable order as above; the end receipt always fires.
                drop(factory);
                reaping::note_thread_end("shaar-gen-host");
            }
        }
    }
}

/// One generation's ingress reservation: owns one live-count unit from
/// admission until the job reaches the host (then disarmed) or the
/// admission ends, so a cancelled, queued admission can't leak.
struct IngressLease {
    armed: bool,
    /// The generation whose live counter this reservation charged: a late
    /// drop from a superseded generation never mutates current state.
    generation_id: u64,
}

impl IngressLease {
    /// Reserves one live-count unit under the caller's held lock.
    fn reserve(guard: &mut GenGuard) -> Self {
        let generation_id = {
            let inner = guard.as_mut().expect("the generation is installed");
            inner.live += 1;
            inner.generation_id
        };
        note_phase(guard);
        Self {
            armed: true,
            generation_id,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}
impl Drop for IngressLease {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        {
            let mut guard = lock();
            {
                let inner = guard.as_mut().expect("the generation is installed");
                // A late reservation from a superseded generation never
                // touches the current one's counts, factory, drain, or state.
                if inner.generation_id != self.generation_id {
                    return;
                }
                inner.live -= 1;
            }
            let (live_zero, recorded, draining, has_factory) = {
                let inner = guard.as_ref().expect("the generation is installed");
                (
                    inner.live == 0,
                    inner.completions.contains_key(&inner.generation_id),
                    inner.draining,
                    inner.factory.is_some(),
                )
            };
            if live_zero {
                if recorded {
                    // The flip already ran for THIS generation: reset to
                    // idle HERE even if the failed-send arm set `draining`.
                    finalize_drain(&mut guard)
                } else if !draining && has_factory {
                    // Host alive and owns the drain: it (or its flip)
                    // finalizes after the join.
                    guard
                        .as_mut()
                        .expect("the generation is installed")
                        .draining = true;
                    note_phase(&mut guard);
                    guard
                        .as_ref()
                        .expect("the generation is installed")
                        .drain
                        .notify_one();
                } else {
                    // Already draining with no record: this generation's
                    // pending flip owns the finalize; or already idle.
                    note_phase(&mut guard);
                }
            } else {
                note_phase(&mut guard);
            }
        }
    }
}

/// One `admit` loop turn's decision; every await happens outside the lock.
enum Action {
    WaitDrain(u64),
    Send(mpsc::Sender<RoleTask>, RoleTask, u64),
}

/// The under-lock failed-send mutation, invoked verbatim by [`fail_send`]
/// (production handler and the stale-action regression alike). Returns `true`
/// — dropping
/// the dead ingress and, if not draining, marking draining and notifying —
/// only when `id` is still CURRENT.
fn note_failed_send(guard: &mut GenGuard, id: u64) -> bool {
    let not_draining = {
        let inner = guard.as_mut().expect("the generation is installed");
        if inner.generation_id != id {
            return false;
        }
        inner.factory = None;
        !inner.draining
    };
    if not_draining {
        guard
            .as_mut()
            .expect("the generation is installed")
            .draining = true;
        #[cfg(test)]
        probe::note_failed_send_drain();
        note_phase(guard);
        guard
            .as_ref()
            .expect("the generation is installed")
            .drain
            .notify_one();
    }
    true
}

/// The failed-send entry point: locks and invokes the exact under-lock
/// mutation helper. Returns `true` only when `generation_id` is still
/// CURRENT; a stale ID is rejected with no mutation.
pub(super) fn fail_send(generation_id: u64) -> bool {
    let mut guard = lock();
    note_failed_send(&mut guard, generation_id)
}

/// TEST-ONLY seam: the CURRENT generation's ID under the lock.
#[cfg(test)]
pub(super) fn current_generation_id_for_test() -> u64 {
    lock()
        .as_ref()
        .expect("the generation is installed")
        .generation_id
}

/// Admits one boot job: waits out a drain, keeps one host alive; `Err` when
/// the infrastructure cannot be provided. `stage` runs inside the SAME
/// critical section that stamps the lease (re-invoked after a drain wait),
/// so work-gate staging can never observe a generation older than the one
/// that admits the job.
pub(super) async fn admit(
    mut job: Option<RoleTask>,
    lease: &Arc<Lease>,
    mut stage: impl FnMut() -> Result<(), SdkError>,
) -> Result<(), SdkError> {
    loop {
        // All reads/mutations under the generation mutex happen here; the
        // guard ends before any await.
        let action: Action = {
            let mut guard = lock();
            if guard
                .as_ref()
                .expect("the generation is installed")
                .draining
            {
                // Receipt: polled while draining (test-only restart evidence).
                #[cfg(test)]
                probe::note_admission_drain_poll();
                Action::WaitDrain(
                    guard
                        .as_ref()
                        .expect("the generation is installed")
                        .generation_id,
                )
            } else {
                // Staged before the stamp: a refusal (the typed account cap)
                // neither spins up a host nor consumes a generation start.
                stage()?;
                if guard
                    .as_ref()
                    .expect("the generation is installed")
                    .factory
                    .is_none()
                {
                    ensure_host(&mut guard)?;
                }
                let (sender, generation_id) = {
                    let inner = guard.as_ref().expect("the generation is installed");
                    (
                        inner.factory.as_ref().expect("the host is up").clone(),
                        inner.generation_id,
                    )
                };
                // The draining check, stamp, and reservation are atomic.
                lease.stamp(generation_id);
                let reservation = IngressLease::reserve(&mut guard);
                // Cancellation-safe: the reservation disarms exactly when
                // the HOST runs the job; a refused send drops it armed.
                let job = job.take().expect("the job is pending until it is sent");
                let owned: RoleTask = Box::new(move |local: &LocalSet| {
                    reservation.disarm();
                    job(local);
                });
                Action::Send(sender, owned, generation_id)
            }
        };
        match action {
            Action::WaitDrain(draining_id) => {
                // Only its OWN generation's flip can wake it.
                let _ = await_host_teardown(draining_id).await;
                continue;
            }
            Action::Send(sender, owned, generation_id) => {
                // Test-only determinism: parked after the send decision,
                // BEFORE `try_send` (see the gate test).
                #[cfg(test)]
                probe::await_admission_send_release().await;
                // `try_send` first: a CLOSED host is handled atomically
                // below; a FULL queue falls back to async send, keeping
                // every job and the backpressure.
                let outcome = match sender.try_send(owned) {
                    Ok(()) => Ok(()),
                    Err(mpsc::error::TrySendError::Full(returned)) => sender.send(returned).await,
                    Err(mpsc::error::TrySendError::Closed(returned)) => {
                        Err(mpsc::error::SendError(returned))
                    }
                };
                let rejected = match outcome {
                    Ok(()) => return Ok(()),
                    Err(rejected) => rejected,
                };
                // Failed send: atomically move THIS generation to draining
                // / factory-unavailable — or no-op when already finalized
                // and superseded (unreachable in production). Either way, fail.
                let same_generation = fail_send(generation_id);
                let _ = same_generation;
                // Drop OUTSIDE the lock: the armed reservation may finalize.
                drop(rejected);
                // Await THIS exact generation's completion/join first.
                let _ = await_host_teardown(generation_id).await;
                return Err(SdkError::Setup("the shared role factory is gone"));
            }
        }
    }
}

/// The per-role lease: counts live roles, marks a successful boot as ready,
/// and remembers which role's finish triggered the drain.
pub(super) struct Lease {
    announced: AtomicBool,
    triggered: AtomicBool,
    /// This role's generation ID, stamped by admission under the lock.
    generation_id: AtomicU64,
}

pub(super) fn new_lease() -> Arc<Lease> {
    Arc::new(Lease {
        announced: AtomicBool::new(false),
        triggered: AtomicBool::new(false),
        generation_id: AtomicU64::new(0),
    })
}

impl Lease {
    /// Stamps the admitting generation's ID under the lock, before any
    /// handle can observe the lease.
    fn stamp(&self, generation_id: u64) {
        self.generation_id.store(generation_id, Ordering::SeqCst);
    }

    /// The generation this role was admitted into.
    pub(super) fn generation_id(&self) -> u64 {
        self.generation_id.load(Ordering::SeqCst)
    }

    /// Marks one successful boot announcement (a `Running` phase input).
    pub(super) fn mark_announced(&self) {
        if !self.announced.swap(true, Ordering::SeqCst) {
            let mut guard = lock();
            {
                let inner = guard.as_mut().expect("the generation is installed");
                inner.ready += 1;
            }
            note_phase(&mut guard);
        }
    }

    /// Whether this role's finish triggered the drain.
    pub(super) fn triggered(&self) -> bool {
        self.triggered.load(Ordering::SeqCst)
    }
}

/// Finishes one role: the lease drop runs after the role's outcome and
/// join report, so the last finish drains the generation.
pub(super) struct RoleLease(Arc<Lease>);

impl RoleLease {
    pub(super) fn adopt(lease: &Arc<Lease>) -> Self {
        Self(Arc::clone(lease))
    }
}

impl Drop for RoleLease {
    fn drop(&mut self) {
        {
            let mut guard = lock();
            let matched = {
                let inner = guard.as_mut().expect("the generation is installed");
                // A live role pins its generation, so IDs always match on a
                // real drop; the check stops a stray drop corrupting a newer one.
                if self.0.generation_id() == inner.generation_id {
                    inner.live -= 1;
                    if self.0.announced.load(Ordering::SeqCst) {
                        inner.ready -= 1;
                    }
                    true
                } else {
                    false
                }
            };
            if matched {
                let (live_zero, recorded, draining) = {
                    let inner = guard.as_ref().expect("the generation is installed");
                    (
                        inner.live == 0,
                        inner.completions.contains_key(&inner.generation_id),
                        inner.draining,
                    )
                };
                if live_zero {
                    if recorded {
                        // Defensive twin of the reservation path: reset
                        // to idle when THIS generation's record exists.
                        finalize_drain(&mut guard)
                    } else if !draining {
                        guard
                            .as_mut()
                            .expect("the generation is installed")
                            .draining = true;
                        self.0.triggered.store(true, Ordering::SeqCst);
                        note_phase(&mut guard);
                        guard
                            .as_ref()
                            .expect("the generation is installed")
                            .drain
                            .notify_one();
                    } else {
                        // Already draining with no record: the pending flip
                        // of this exact generation owns the finalize (a
                        // stale lease cannot reach here: `finalize_drain`
                        // bumps the ID, so the check above skips it).
                        note_phase(&mut guard);
                    }
                } else {
                    note_phase(&mut guard);
                }
            }
        }
        // Last retained role finish: bounded best-effort drain of the
        // bootstrap DNS cache writer (leaf DNS-CACHE-B3b).
        crate::startup::preflight::resolve::drain_last_role_finish();
    }
}

/// Resolves once generation `expected` is finalized, returning its
/// published host join result. A completion record alone does NOT settle
/// this: while the old generation still holds outstanding reservations or
/// roles it stays `draining` and its ID is not superseded, so `WaitDrain`
/// parks on the state `watch` instead of spinning the single-thread
/// executor that must run those reservation drops.
pub(super) async fn await_host_teardown(expected: u64) -> Result<JoinResult, SdkError> {
    // A fresh receiver baselines at the CURRENT version under the lock, so
    // a change between here and the first await is never missed.
    let mut state = state_rx();
    loop {
        let settled = {
            let guard = lock();
            let inner = guard.as_ref().expect("the generation is installed");
            // Settled only when the teardown owner superseded THIS ID
            // (`finalize_drain`); a recorded completion while still
            // draining does not count.
            inner.generation_id != expected
        };
        if settled {
            let guard = lock();
            let inner = guard.as_ref().expect("the generation is installed");
            return Ok(join_of(inner, expected));
        }
        // Park until the published (generation, phase) version changes;
        // the loop rechecks the CURRENT generation ID and draining phase.
        if state.changed().await.is_err() {
            return Err(SdkError::Setup("the shared generation state is gone"));
        }
    }
}

/// A fresh state-watch receiver baselined at the live version
/// (the publication itself is deferred to the lock guard's drop, see the `notify` module).
pub(super) fn state_rx() -> watch::Receiver<Published> {
    lock()
        .as_ref()
        .expect("the generation is installed")
        .state
        .subscribe()
}

/// TEST-ONLY: whether generation `id` already holds a completion record.
#[cfg(test)]
pub(super) fn host_joined_for_test(id: u64) -> bool {
    lock()
        .as_ref()
        .expect("the generation is installed")
        .completions
        .contains_key(&id)
}

/// The durable join result of generation `expected`: its own record, or a
/// clean join when none survives; never a newer record for an older ID.
fn join_of(inner: &GenInner, expected: u64) -> JoinResult {
    inner
        .completions
        .get(&expected)
        .copied()
        .unwrap_or(JoinResult::Clean)
}

/// Whether a fresh admission could reach a live host right now.
pub(super) fn factory_alive() -> bool {
    let guard = lock();
    let inner = guard.as_ref().expect("the generation is installed");
    !inner.draining && inner.factory.is_some()
}

/// Resets a draining generation to idle; called with the lock held by a
/// durable teardown owner or the last pinning drop. Allocates the next ID
/// and a fresh drain signal; the new phase publishes on the watch.
fn finalize_drain(guard: &mut GenGuard) {
    {
        let inner = guard.as_mut().expect("the generation is installed");
        inner.draining = false;
        // Its ingress sender is dead with the host; the next generation gets a
        // FRESH signal: no buffered permit of this drain reaches the new host.
        inner.factory = None;
        // DECISION C: the work gate's activation cell belongs to the
        // GENERATION — the reset replaces it with a fresh INACTIVE cell, so a
        // later Client-only generation never inherits an active gate.
        work::reset_activation();
        inner.generation_id = GENERATION_SEQ.fetch_add(1, Ordering::SeqCst);
        inner.drain = Arc::new(Notify::new());
    }
    note_phase(guard);
}

/// The durable teardown owner's publication on the supervisor thread after
/// the host join: the completion record is published on EVERY path.
fn host_generation_joined(result: JoinResult, generation_id: u64) {
    {
        let mut guard = lock();
        {
            let inner = guard.as_mut().expect("the generation is installed");
            // Publish only for the generation this flip owns: a stale flip
            // never touches a newer generation's state or records.
            if inner.generation_id != generation_id {
                return;
            }
            // The completion record is durable from this moment.
            inner.completions.insert(generation_id, result);
        }
        let (live_zero, draining) = {
            let inner = guard.as_ref().expect("the generation is installed");
            (inner.live == 0, inner.draining)
        };
        // Outstanding reservations or live roles pin the flip; never bump
        // while a rejected send's reservation is pending.
        if live_zero {
            finalize_drain(&mut guard)
        } else {
            if !draining {
                // Host gone with live units outstanding: hold admissions on
                // this generation's teardown; finalize on the last drop.
                {
                    let inner = guard.as_mut().expect("the generation is installed");
                    inner.draining = true;
                    inner.factory = None;
                }
                note_phase(&mut guard);
            }
            // The recorded completion alone does NOT settle a waiter: the
            // generation stays draining, so watch waiters keep parking
            // until the last pinning drop finalizes (bumps the ID).
        }
    }
}
