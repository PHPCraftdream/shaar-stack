//! One process-wide generation of the shared SDK role factory.
//!
//! Every [`super::spawn`](super::spawn) runs on ONE shared infrastructure
//! set: a supervisor thread, one host OS thread driving a `LocalSet` of the
//! `!Send` role futures, and one Tokio multi-thread runtime with `W` workers
//! and at most `B` blocking threads. The lifecycle is
//! idle -> starting -> running -> draining -> idle: the host and the runtime
//! are torn down after the last role ends, and no second generation starts
//! before the previous host thread is really joined. With a configured
//! process thread total `T` (crate-internal only; the public
//! `program_threads` field stays refused) the supervisor and host are
//! reserved first: `W = min(P, ceil((T-2)/2))`, `B = min(512, T-2-W)` in
//! checked wide math; without a total `W = P`, `B = min(P, 4)`. Tests pin
//! the private layout supervisor=1, host=1, `W=1`, `B=2`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tokio::runtime::Builder as RuntimeBuilder;
use tokio::sync::{Notify, mpsc, oneshot};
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
    /// Admitted roles not yet finished (booting or announced).
    live: usize,
    /// Admitted roles that announced a successful boot.
    ready: usize,
    /// Set when the last live role finished, before the host join lands.
    draining: bool,
    /// The durable teardown results, keyed by generation ID: one completion
    /// record per finished generation, published on EVERY host exit and (via
    /// the finalize-on-record path) on every rejected send whose reservation
    /// outlives the flip. A delayed handle of generation N reads generation
    /// N's own record even after newer generations started and joined.
    completions: std::collections::BTreeMap<u64, JoinResult>,
    /// This generation's monotonically allocated ID: matched against every
    /// lease and every teardown flip, so a delayed last-role handle can only
    /// ever await ITS OWN generation's durable result, never a newer
    /// generation's flip or join result.
    generation_id: u64,
    /// Ingress sender; `None` before the first host or after a failure.
    factory: Option<mpsc::Sender<RoleTask>>,
    /// Registered waiters for the next idle; each receives its own oneshot
    /// under the generation lock, so no flip can be missed (a `Notify`
    /// `notify_waiters` does not store a permit and would race).
    idle_waiters: Vec<oneshot::Sender<()>>,
}

static GENERATION: Mutex<Option<GenInner>> = Mutex::new(None);
/// Monotonic allocator of generation IDs: one ID per host generation. A new
/// ID is allocated when a generation's teardown flip resets the state to
/// idle, so no two host generations can ever share one identity.
static GENERATION_SEQ: AtomicU64 = AtomicU64::new(1);
/// Signals the host thread that the generation drained.
static DRAIN: OnceLock<Arc<Notify>> = OnceLock::new();
/// A crate-internal configured process thread total (`T`); never set by the
/// public configuration surface, which keeps refusing `program_threads`.
static CONFIGURED_TOTAL: Mutex<Option<usize>> = Mutex::new(None);

/// The live lifecycle phase; receipts-only, never a synchronization point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Idle,
    Starting,
    Running,
    Draining,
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

fn note_phase(inner: &GenInner) {
    let phase = match phase_of(inner) {
        Phase::Idle => "idle",
        Phase::Starting => "starting",
        Phase::Running => "running",
        Phase::Draining => "draining",
    };
    #[cfg(test)]
    probe::note_phase(phase);
    #[cfg(not(test))]
    let _ = phase;
}

fn lock() -> std::sync::MutexGuard<'static, Option<GenInner>> {
    let mut guard = GENERATION.lock().expect("the generation is not poisoned");
    if guard.is_none() {
        // First use installs the idle generation: no host, no receipts, no
        // live roles. Every later access sees the installed state.
        *guard = Some(GenInner {
            live: 0,
            ready: 0,
            draining: false,
            generation_id: GENERATION_SEQ.fetch_add(1, Ordering::SeqCst),
            completions: std::collections::BTreeMap::new(),
            factory: None,
            idle_waiters: Vec::new(),
        });
        #[cfg(test)]
        probe::note_phase("idle");
    }
    guard
}

fn drain_notify() -> Arc<Notify> {
    Arc::clone(DRAIN.get_or_init(|| Arc::new(Notify::new())))
}

/// Installs a crate-internal process thread total; `false` when a different
/// total was already configured. Not reachable from the public configuration
/// (no production caller exists yet; the sizing path is live for it).
#[cfg(test)]
pub(crate) fn configure_total_threads(total: usize) -> bool {
    let mut configured = CONFIGURED_TOTAL
        .lock()
        .expect("the thread total is not poisoned");
    if let Some(existing) = configured.as_ref() {
        return *existing == total;
    }
    *configured = Some(total);
    true
}

/// The private test layout: supervisor=1, host=1, one worker, two blocking
/// slots — the whole SDK topology then fits a five-live-thread ceiling.
#[cfg(test)]
fn test_layout() -> Option<(usize, usize)> {
    *probe::TEST_LAYOUT
        .lock()
        .expect("the test layout is not poisoned")
}

#[cfg(not(test))]
fn test_layout() -> Option<(usize, usize)> {
    None
}

/// The typed failure of a configured thread total: smaller than the reserved
/// supervisor and host threads plus at least one worker and one blocking
/// slot (minimum four). Never produces a zero-sized pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TotalTooSmall;

/// The worker/blocking sizing for one shared runtime (module documentation).
fn sizing() -> Result<(usize, usize), TotalTooSmall> {
    if let Some(layout) = test_layout() {
        return Ok(layout);
    }
    let parallelism = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    match CONFIGURED_TOTAL
        .lock()
        .expect("the thread total is not poisoned")
        .as_ref()
    {
        Some(total) => sized_to_total(*total, parallelism),
        None => Ok((parallelism, parallelism.min(4))),
    }
}

/// Checked wide-math split of a configured total `T`. Totals below the
/// minimum four (reserved supervisor + host, one worker, one blocking slot)
/// are rejected with [`TotalTooSmall`], never run on a zero-sized pool.
pub(super) fn sized_to_total(
    total: usize,
    parallelism: usize,
) -> Result<(usize, usize), TotalTooSmall> {
    let wide = total as u128;
    let reserved = 2u128;
    if wide < reserved + 2 {
        return Err(TotalTooSmall);
    }
    let share = (wide - reserved).div_ceil(2);
    let workers = (parallelism as u128).min(share);
    let blocking = (wide - reserved - workers).min(512);
    Ok((workers as usize, blocking as usize))
}

/// Starts the host thread under the generation lock (the caller saw no
/// factory yet). The supervisor owns the host handle from the first moment:
/// the host is never detached, and its exit-time join goes through the same
/// transient helper dispatch (with its forced-failure hook) as any other
/// thread.
fn ensure_host(inner: &mut GenInner) -> Result<(), SdkError> {
    // The configured total is validated BEFORE the supervisor or host is
    // started: a total below the minimum four refuses here and starts no
    // infrastructure at all.
    let (workers, blocking) =
        sizing().map_err(|_| SdkError::Setup("the configured thread total is too small"))?;
    let supervisor_tx = reaping::supervisor()?;
    // The test seam that refuses the host thread spawn, as under thread
    // exhaustion; nothing is installed when this fires.
    #[cfg(test)]
    if probe::host_spawn_forced_to_fail() {
        return Err(SdkError::Setup("could not start the shared host"));
    }
    let (factory_tx, factory_rx) = mpsc::channel(FACTORY_BOUND);
    let (join_tx, join_rx) = oneshot::channel::<JoinResult>();
    let host_id = reaping::next_role_id();
    // The supervisor's flip is the durable GENERATION-SPECIFIC teardown
    // owner: it captures this generation's ID, runs on the supervisor thread
    // after the host join, and publishes the join result and idle only for
    // the matching generation, regardless of which caller (if any) awaits
    // the teardown, so no caller owns reset-to-idle and a cancelled or
    // racing `wait` cannot strand the generation in `draining`.
    let generation_id = inner.generation_id;
    let flip: reaping::Flip = Box::new(move |result| host_generation_joined(result, generation_id));
    let supervisor_for_host = supervisor_tx.clone();
    let host_handle = std::thread::Builder::new()
        .name("shaar-gen-host".to_owned())
        .spawn(move || {
            host_main(
                factory_rx,
                host_id,
                supervisor_for_host,
                drain_notify(),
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
    inner.factory = Some(factory_tx);
    // The receiver half of the host join is intentionally dropped here: the
    // supervisor's registered flip owns the `join_tx`, and the durable
    // per-generation completion record (see `host_generation_joined`) is the
    // only join result any caller may observe. An explicit `drop` keeps that
    // ownership decision visible; `let _ =` would read as an accident.
    drop(join_rx);
    note_phase(inner);
    Ok(())
}

/// The host thread body: one shared runtime, one `LocalSet` of role futures,
/// and the drain teardown. The runtime drop joins the blocking pool before
/// the thread exits, so the supervisor's join follows every blocking closure.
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
    // The test seam that refuses the shared runtime build. On this path the
    // host still owns the factory receiver, whose queued jobs each carry an
    // armed `IngressLease`: the receiver is dropped EXPLICITLY here, before
    // returning, so those reservation drops provably precede the `Exited`
    // signal of the `ThreadExit` destructor. (Without the explicit drop the
    // function parameter would drop only after the locals — after `_exit`.)
    // The supervisor's durable flip publishes idle only after the host join,
    // so no late reservation drop can set `draining` with no host and no
    // teardown owner.
    #[cfg(test)]
    if probe::runtime_build_forced_to_fail() {
        probe::note_runtime_failure();
        // Drop the receiver together with every queued job's armed
        // reservation BEFORE the exit signal.
        drop(factory);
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
            // A sync host body cannot `.await`: the multi-thread runtime's
            // `block_on` drives the `LocalSet` (and its `!Send` role futures)
            // to completion, joining every local task before it returns.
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
            // Dropping the runtime ends every worker before returning:
            // leftover tasks are dropped on the workers and blocking
            // closures are joined here.
            drop(runtime);
            reaping::note_thread_end("shaar-gen-host");
        }
        Err(_) => {
            #[cfg(test)]
            probe::note_runtime_failure();
            // Same provable order as the forced-failure path above: the
            // queued jobs' armed reservations drop before `Exited` is sent.
            drop(factory);
        }
    }
}

/// The ingress reservation of one admission: owns one live-count unit from
/// admission until the job is handed to the host (then disarmed — the job's
/// role lease owns the unit), or until the admission ends (the drop
/// decrements and may drain). Cancelling an admission whose job is still
/// queued behind the bounded ingress therefore cannot leak the count.
struct IngressLease {
    armed: bool,
}

impl IngressLease {
    /// Reserves one live-count unit under the caller's already-held
    /// generation lock, so the draining check and the reservation are atomic.
    fn reserve(inner: &mut GenInner) -> Self {
        inner.live += 1;
        note_phase(inner);
        Self { armed: true }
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
        let waiters = {
            let mut guard = lock();
            let inner = guard.as_mut().expect("the generation is installed");
            inner.live -= 1;
            if inner.live == 0 && !inner.draining {
                if inner.completions.contains_key(&inner.generation_id) {
                    // The host already exited with a durable completion —
                    // this is the rejected-send path that outlived the flip
                    // (host/runtime failed before the first job was ever
                    // sent). Finalize the idle reset HERE: `draining` is
                    // never left set with no host owner to flip it back.
                    finalize_drain(inner)
                } else {
                    // The host is still alive: it owns the drain and its
                    // flip will finalize after the join.
                    inner.draining = true;
                    note_phase(inner);
                    if let Some(drain) = DRAIN.get() {
                        drain.notify_one();
                    }
                    Vec::new()
                }
            } else {
                note_phase(inner);
                Vec::new()
            }
        };
        for waiter in waiters {
            let _ = waiter.send(());
        }
    }
}

/// Admits one boot job into the current generation: waits out a drain, keeps
/// one host alive, and stays within the bounded ingress. `Err` when the
/// generation's infrastructure cannot be provided at all.
pub(super) async fn admit(job: RoleTask, lease: &Arc<Lease>) -> Result<(), SdkError> {
    loop {
        // EVERY read and mutation under the generation mutex happens inside
        // this one lexical block, which returns the owned ingress sender, the
        // role task carrying the armed reservation, and the stamped
        // generation ID. The guard ends with the block — structurally,
        // before the bounded `send` below — so no lock is ever held across
        // an await point of the admission.
        let (sender, owned, generation_id) = {
            let mut guard = lock();
            let inner = guard.as_mut().expect("the generation is installed");
            if inner.draining {
                let draining_id = inner.generation_id;
                drop(guard);
                // Receipt: this admission future was POLLED while the generation
                // was draining (test-only restart evidence; no production effect).
                #[cfg(test)]
                probe::note_admission_drain_poll();
                // Claims nothing: the durable teardown owner (the supervisor's
                // flip, or the finalize-on-record reservation drop) resets the
                // generation to idle; this waiter only observes its OWN
                // generation's flip, so a cancelled admission cannot strand
                // `draining`.
                let _ = await_host_teardown(draining_id).await;
                continue;
            }
            if inner.factory.is_none() {
                ensure_host(inner)?;
            }
            let sender = inner.factory.as_ref().expect("the host is up").clone();
            // The draining check and the live reservation happen under ONE lock:
            // no draining flip can slip between admission and the reservation.
            // The lease is stamped with THIS generation's ID while the same lock
            // is held, so its handle can only ever await this generation's
            // teardown — even if a delayed wait races a newer generation.
            lease.stamp(inner.generation_id);
            let reservation = IngressLease::reserve(inner);
            let generation_id = inner.generation_id;
            // Cancellation-safe ownership: the reservation travels inside the
            // job and disarms exactly when the HOST runs the job (the job's role
            // lease then owns the live unit). A cancelled admission, a refused
            // send, or a host that dies before dequeuing drops the job with its
            // armed reservation, so the live count can never leak.
            let owned: RoleTask = Box::new(move |local: &LocalSet| {
                reservation.disarm();
                job(local);
            });
            (sender, owned, generation_id)
        };
        return match sender.send(owned).await {
            Ok(()) => Ok(()),
            Err(_) => {
                // The returned job drops with its armed reservation here;
                // forget the dead host so the next admission starts a fresh
                // generation.
                {
                    let mut guard = lock();
                    let inner = guard.as_mut().expect("the generation is installed");
                    inner.factory = None;
                }
                // Await THIS exact generation's durable completion/join before
                // giving up: if the armed reservation drop outlived the flip,
                // its finalize-on-record path has already reset the generation,
                // and otherwise the supervisor's flip resolves here, so the
                // caller observes `Setup` only after the failed generation's
                // teardown is settled — never mid-drain.
                let _ = await_host_teardown(generation_id).await;
                Err(SdkError::Setup("the shared role factory is gone"))
            }
        };
    }
}

/// The per-role lease: counts live roles, marks a successful boot as ready,
/// and remembers which role's finish triggered the drain.
pub(super) struct Lease {
    announced: AtomicBool,
    triggered: AtomicBool,
    /// This role's generation ID, stamped by its admission under the
    /// generation lock and never rewritten afterwards.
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
    /// Stamps the admitting generation's ID; called by `admit` under the
    /// generation lock, before any handle can observe the lease.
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
            let inner = guard.as_mut().expect("the generation is installed");
            inner.ready += 1;
            note_phase(inner);
        }
    }

    /// Whether this role's finish triggered the drain; only such a role's
    /// joined acknowledgement follows the host/runtime teardown.
    pub(super) fn triggered(&self) -> bool {
        self.triggered.load(Ordering::SeqCst)
    }
}

/// Finishes one role: the lease drop runs after the role's outcome and join
/// report, so the last finish drains the generation afterwards.
pub(super) struct RoleLease(Arc<Lease>);

impl RoleLease {
    pub(super) fn adopt(lease: &Arc<Lease>) -> Self {
        Self(Arc::clone(lease))
    }
}

impl Drop for RoleLease {
    fn drop(&mut self) {
        let waiters = {
            let mut guard = lock();
            let inner = guard.as_mut().expect("the generation is installed");
            // A live role pins its generation, so the IDs always match on a real
            // drop; the check keeps a stray drop from corrupting a newer
            // generation's counts or drain.
            if self.0.generation_id() == inner.generation_id {
                inner.live -= 1;
                if self.0.announced.load(Ordering::SeqCst) {
                    inner.ready -= 1;
                }
                if inner.live == 0 && !inner.draining {
                    if inner.completions.contains_key(&inner.generation_id) {
                        // Defensive twin of the reservation path: the host's
                        // completion is already durable, so the idle reset
                        // happens here instead of parking `draining` with
                        // no host owner.
                        finalize_drain(inner)
                    } else {
                        inner.draining = true;
                        self.0.triggered.store(true, Ordering::SeqCst);
                        note_phase(inner);
                        DRAIN.get().expect("the drain signal exists").notify_one();
                        Vec::new()
                    }
                } else {
                    note_phase(inner);
                    Vec::new()
                }
            } else {
                Vec::new()
            }
        };
        for waiter in waiters {
            let _ = waiter.send(());
        }
    }
}

/// Resolves once the generation is not draining, returning the published
/// host join result. The reset-to-idle itself is owned by the durable
/// generation-specific teardown owner (the supervisor's flip), never by the
/// caller: this function only registers a waiter under the generation lock
/// and observes the flip, so cancelling it or racing it with a new `start`
/// cannot strand the generation in `draining` or lose a flip.
pub(super) async fn await_host_teardown(expected: u64) -> Result<JoinResult, SdkError> {
    loop {
        let waiter = {
            let mut guard = lock();
            let inner = guard.as_mut().expect("the generation is installed");
            // The only success condition is the EXPECTED generation's own
            // durable completion record: returning `join_of` merely because
            // the state is not draining would resolve before that generation
            // has actually joined (e.g. an `admit` bounded-send failure whose
            // host is still draining out, or a fresh generation already
            // started after finalize). Not on record yet: register a oneshot
            // waiter under the same lock, so the publication in
            // `host_generation_joined` — which takes the same lock before
            // releasing waiters — can never be missed.
            if inner.completions.contains_key(&expected) {
                return Ok(join_of(inner, expected));
            }
            let (flip_tx, flip_rx) = oneshot::channel::<()>();
            inner.idle_waiters.push(flip_tx);
            flip_rx
        };
        let _ = waiter.await;
        // The wake may come from a drain finalize whose completion is not yet
        // (or never will be) on record for `expected`; loop and re-check /
        // re-register under the lock instead of assuming the join landed.
    }
}

/// The durable join result of generation `expected`: its own completion
/// record (kept per generation ID), or a clean join when none survives (a
/// generation whose host never completed). A newer generation's record is
/// never returned for an older ID.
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

/// Resets a draining generation to idle and takes its idle waiters; called
/// with the generation lock held by a durable teardown owner: the
/// supervisor's flip after the host join, or — when the host's completion
/// is already on record — the drop of the last live reservation or role
/// lease, so `draining` never strands without a host owner. Allocates the
/// next generation ID, so no later flip or result is confused with this one.
fn finalize_drain(inner: &mut GenInner) -> Vec<oneshot::Sender<()>> {
    inner.draining = false;
    // The generation is over: its ingress sender is dead with the host.
    inner.factory = None;
    inner.generation_id = GENERATION_SEQ.fetch_add(1, Ordering::SeqCst);
    note_phase(inner);
    std::mem::take(&mut inner.idle_waiters)
}

/// The durable teardown owner's publication, run on the supervisor thread
/// after the host thread is really joined: the per-generation completion
/// record and idle are published on EVERY path — no caller owns
/// reset-to-idle. Releases every registered idle waiter with its own receipt.
fn host_generation_joined(result: JoinResult, generation_id: u64) {
    let waiters = {
        let mut guard = lock();
        let inner = guard.as_mut().expect("the generation is installed");
        // Publish only for the generation this flip owns: a stale flip (its
        // generation already superseded) must never touch a newer
        // generation's state or records.
        if inner.generation_id != generation_id {
            return;
        }
        // The completion record is durable from this moment, even when the
        // flip lands while `draining` is still false — the host/runtime
        // failed before the first job was ever sent and a rejected send's
        // armed reservation is still pending; that drop finds the record
        // and finalizes the idle reset.
        inner.completions.insert(generation_id, result);
        // ALWAYS release the waiters after publishing the completion — also
        // when not draining — so a waiter for this exact generation (e.g. the
        // `admit` bounded-send failure path) resolves against the record even
        // though the finalize-on-record reservation drop still owns the idle
        // reset. `finalize_drain` (and thus the ID bump and waiter takeover)
        // stays exclusive to the draining case.
        if inner.draining {
            finalize_drain(inner)
        } else {
            std::mem::take(&mut inner.idle_waiters)
        }
    };
    for waiter in waiters {
        let _ = waiter.send(());
    }
}
