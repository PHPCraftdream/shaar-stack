//! Test-only bookkeeping and gates for runtime teardown regressions.
//!
//! Counters track real thread starts and role joins; join-helper starts are
//! transient and occur only after role exit.
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::ThreadId;

use tokio::sync::oneshot;

pub(in crate::startup::facade) static SUPERVISOR_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static HOST_THREAD_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static WORKER_THREAD_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static ROLE_THREAD_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static ROLE_JOINER_THREAD_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static ROLE_JOINS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static RUNTIME_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static RUNTIME_FAILURES: AtomicUsize = AtomicUsize::new(0);
/// Receipts that an admission future was POLLED while the generation was
/// draining: the restart evidence that a newer `spawn` waited out a live
/// teardown, without any delay oracle.
pub(in crate::startup::facade) static ADMISSION_DRAIN_POLLS: AtomicUsize = AtomicUsize::new(0);
/// Receipts of the failed-send transition atomically setting `draining`:
/// the deterministic pre-admission barrier for the interleave test.
pub(in crate::startup::facade) static FAILED_SEND_DRAINS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static POST_OUTCOME_PANICS: AtomicUsize = AtomicUsize::new(0);
/// Receipts of the bootstrap DNS writer drains requested by a last role.
pub(in crate::startup::facade) static LAST_ROLE_DRAINS: AtomicUsize = AtomicUsize::new(0);
static FORCED_HELPER_FAILURES: Mutex<usize> = Mutex::new(0);
static PANIC_AFTER_OUTCOME: AtomicBool = AtomicBool::new(false);
/// The pinned private topology layout: `(workers, blocking)` = (1, 2).
pub(in crate::startup::facade) static TEST_LAYOUT: Mutex<Option<(usize, usize)>> = Mutex::new(None);
/// The lifecycle phase receipt log, in order, capped at the last 256 entries.
static PHASE_LOG: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
/// Live and peak thread counts per probe class, with the observed thread ids.
static CLASS_STATS: Mutex<BTreeMap<&'static str, ClassStats>> = Mutex::new(BTreeMap::new());
/// Aggregate simultaneous SDK OS-thread lifetimes across ALL classes
/// (supervisor, host, runtime workers and blocking threads, join helpers,
/// roles). Blocking-closure receipts are not OS threads and are excluded.
static SDK_THREADS_LIVE: AtomicUsize = AtomicUsize::new(0);
/// The aggregate peak, read only after a joined teardown.
static SDK_THREADS_PEAK: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
struct ClassStats {
    live: Vec<ThreadId>,
    peak: usize,
    starts: usize,
    /// Every ThreadId this class ever STARTED: the OS-thread lifecycle
    /// receipt, kept even after the thread stopped.
    seen: Vec<ThreadId>,
}

/// Maps a thread name to its probe class.
fn class_of(name: &str) -> &'static str {
    match name {
        "shaar-role-supervisor" => "supervisor",
        "shaar-gen-host" => "host",
        "shaar-role-join" => "join-helper",
        // The shared runtime's threads: task workers AND blocking-pool
        // threads fire the SAME tokio `on_thread_start`/`on_thread_stop`
        // hooks and share the runtime's thread name, so their OS lifetimes
        // are one class (distinct from the blocking CLOSURE entry class).
        "shaar-gen-worker" => "runtime-thread",
        _ => "role",
    }
}

/// Counts a real thread start at the plain-thread factory or a tokio
/// `on_thread_start` hook: one supervisor, one shared host for the whole
/// generation, one transient join helper per exit, or one shared-runtime
/// thread (task workers and blocking-pool threads share the
/// `runtime-thread` class).
pub(in crate::startup::facade) fn note_thread_start(name: &str) {
    let class = class_of(name);
    let counter = match class {
        "supervisor" => &SUPERVISOR_STARTS,
        "host" => &HOST_THREAD_STARTS,
        "runtime-thread" => &WORKER_THREAD_STARTS,
        "join-helper" => &ROLE_JOINER_THREAD_STARTS,
        _ => &ROLE_THREAD_STARTS,
    };
    counter.fetch_add(1, Ordering::SeqCst);
    if class == "host" {
        note_host_event("start");
    }
    let id = std::thread::current().id();
    let mut classes = CLASS_STATS
        .lock()
        .expect("the class stats are not poisoned");
    let stats = classes.entry(class).or_default();
    stats.live.push(id);
    stats.seen.push(id);
    stats.starts += 1;
    stats.peak = stats.peak.max(stats.live.len());
    let live = SDK_THREADS_LIVE.fetch_add(1, Ordering::SeqCst) + 1;
    SDK_THREADS_PEAK.fetch_max(live, Ordering::SeqCst);
}

/// The aggregate peak of simultaneous SDK OS-thread lifetimes (receipts, not
/// a timing oracle); meaningful only after every role, host and runtime is
/// really joined. The supervisor publishes idle only after joining a
/// helper's ACTUAL OS exit, so a restarted generation cannot overlap any
/// helper, and the peak stays the honest bound at the generation boundary.
pub(in crate::startup::facade) fn sdk_thread_peak() -> usize {
    SDK_THREADS_PEAK.load(Ordering::SeqCst)
}

/// Signals that one named thread really ended (live-count receipt).
pub(in crate::startup::facade) fn note_thread_end(name: &str) {
    let class = class_of(name);
    if class == "host" {
        note_host_event("end");
    }
    let id = std::thread::current().id();
    let mut classes = CLASS_STATS
        .lock()
        .expect("the class stats are not poisoned");
    if let Some(stats) = classes.get_mut(class) {
        stats.live.retain(|live| *live != id);
    }
    SDK_THREADS_LIVE.fetch_sub(1, Ordering::SeqCst);
}

/// The live/peak/starts receipt of one probe class, in a stable order.
pub(in crate::startup::facade) fn class_receipt(class: &str) -> (usize, usize, usize) {
    let classes = CLASS_STATS
        .lock()
        .expect("the class stats are not poisoned");
    classes
        .get(class)
        .map(|stats| (stats.live.len(), stats.peak, stats.starts))
        .unwrap_or((0, 0, 0))
}

/// Resolves once the supervisor thread has recorded its start: it does that in its own
/// body, which nothing orders before a role runs. The caller bounds the wait.
pub(in crate::startup::facade) async fn await_supervisor_start() {
    while class_receipt("supervisor").2 == 0 {
        tokio::task::yield_now().await;
    }
}

/// Every ThreadId a probe class ever started (its OS-thread lifecycle
/// receipt): a closure-entry ThreadId found here proves the tokio
/// start/stop hooks really observed that OS thread.
pub(in crate::startup::facade) fn runtime_thread_ids(class: &str) -> Vec<ThreadId> {
    let classes = CLASS_STATS
        .lock()
        .expect("the class stats are not poisoned");
    classes
        .get(class)
        .map(|stats| stats.seen.clone())
        .unwrap_or_default()
}

/// Records one shared-runtime construction attempt receipt.
pub(in crate::startup::facade) fn note_runtime_start() {
    RUNTIME_STARTS.fetch_add(1, Ordering::SeqCst);
}

/// Records one shared-runtime build failure receipt.
pub(in crate::startup::facade) fn note_runtime_failure() {
    RUNTIME_FAILURES.fetch_add(1, Ordering::SeqCst);
}

/// Records the worker/blocking sizing of the shared runtime.
pub(in crate::startup::facade) fn note_sizing(workers: usize, blocking: usize) {
    *SIZING.lock().expect("the sizing receipt is not poisoned") = Some((workers, blocking));
}

static SIZING: Mutex<Option<(usize, usize)>> = Mutex::new(None);

/// The last recorded `(workers, blocking)` sizing receipt.
pub(in crate::startup::facade) fn sizing_receipt() -> Option<(usize, usize)> {
    *SIZING.lock().expect("the sizing receipt is not poisoned")
}

/// Appends one lifecycle phase receipt (drained to the last 256 entries).
pub(in crate::startup::facade) fn note_phase(phase: &'static str) {
    let mut log = PHASE_LOG.lock().expect("the phase log is not poisoned");
    log.push(phase);
    let excess = log.len().saturating_sub(256);
    log.drain(..excess);
}

/// The lifecycle phase receipts observed so far.
pub(in crate::startup::facade) fn phases() -> Vec<&'static str> {
    PHASE_LOG
        .lock()
        .expect("the phase log is not poisoned")
        .clone()
}

/// Pins the private test topology layout: supervisor=1, host=1, one worker,
/// two blocking slots. Returns `false` when a different layout was pinned.
pub(in crate::startup::facade) fn pin_test_layout(workers: usize, blocking: usize) -> bool {
    let mut layout = TEST_LAYOUT.lock().expect("the layout is not poisoned");
    if let Some(existing) = layout.as_ref() {
        return *existing == (workers, blocking);
    }
    *layout = Some((workers, blocking));
    true
}

/// The forced host-thread-spawn failures: each of the next `count` host
/// spawns is refused, as if the OS refused the thread.
static FORCE_HOST_SPAWN: AtomicUsize = AtomicUsize::new(0);
/// The forced shared-runtime build failures.
static FORCE_RUNTIME_BUILD: AtomicUsize = AtomicUsize::new(0);

/// The next `count` host thread spawns fail, as if the OS refused the thread.
pub(in crate::startup::facade) fn force_host_spawn_failures(count: usize) {
    FORCE_HOST_SPAWN.store(count, Ordering::SeqCst);
}

/// Consumes one forced host spawn failure, if any is left.
pub(in crate::startup::facade) fn host_spawn_forced_to_fail() -> bool {
    consume_forced(&FORCE_HOST_SPAWN)
}

/// The next `count` shared-runtime builds fail.
pub(in crate::startup::facade) fn force_runtime_build_failures(count: usize) {
    FORCE_RUNTIME_BUILD.store(count, Ordering::SeqCst);
}

/// Consumes one forced runtime build failure, if any is left.
pub(in crate::startup::facade) fn runtime_build_forced_to_fail() -> bool {
    consume_forced(&FORCE_RUNTIME_BUILD)
}

fn consume_forced(counter: &AtomicUsize) -> bool {
    let left = counter.load(Ordering::SeqCst);
    if left == 0 {
        return false;
    }
    counter.store(left - 1, Ordering::SeqCst);
    true
}

/// Records one admission poll observed while the generation was draining.
pub(in crate::startup::facade) fn note_admission_drain_poll() {
    ADMISSION_DRAIN_POLLS.fetch_add(1, Ordering::SeqCst);
}

/// Records one last-role drain request.
pub(in crate::startup::facade) fn note_last_role_drain() {
    LAST_ROLE_DRAINS.fetch_add(1, Ordering::SeqCst);
}

/// Records one failed-send transition that set the generation `draining`.
pub(in crate::startup::facade) fn note_failed_send_drain() {
    FAILED_SEND_DRAINS.fetch_add(1, Ordering::SeqCst);
}

/// Registers one SDK blocking-closure admission on its blocking thread (the
/// saturation test instruments every closure through this hook, so the
/// `blocking` class receipts cover the SDK blocking pool) and returns the
/// RAII exit receipt: its Drop retires the admission when the closure's work
/// is really over — after the closure body, including its own cleanup — and
/// a closure that never runs, or is cancelled, retires exactly once.
/// Measurement boundary: these receipts count CLOSURE admissions and exits,
/// keyed by the executing thread id; they are NOT an OS thread start/stop
/// hook, so the `blocking` class measures executor closure activity, not
/// worker-thread lifetimes.
pub(in crate::startup::facade) fn note_blocking_enter() -> BlockingReceipt {
    let id = std::thread::current().id();
    let mut classes = CLASS_STATS
        .lock()
        .expect("the class stats are not poisoned");
    let stats = classes.entry("blocking").or_default();
    stats.live.push(id);
    stats.starts += 1;
    stats.peak = stats.peak.max(stats.live.len());
    BlockingReceipt(id)
}

/// The exit receipt of one blocking-closure admission (see
/// [`note_blocking_enter`]); the Drop fires after the closure's work and its
/// context/sink restoration order is the closure body's own.
pub(in crate::startup::facade) struct BlockingReceipt(ThreadId);

impl Drop for BlockingReceipt {
    fn drop(&mut self) {
        let id = self.0;
        let mut classes = CLASS_STATS
            .lock()
            .expect("the class stats are not poisoned");
        if let Some(stats) = classes.get_mut("blocking") {
            stats.live.retain(|live| *live != id);
        }
    }
}

/// Counts a real role-thread join, whether performed by a helper or fallback.
pub(in crate::startup::facade) fn note_join() {
    ROLE_JOINS.fetch_add(1, Ordering::SeqCst);
}

/// The next `count` attempts to start a join helper fail, as if the OS refused the thread.
pub(in crate::startup::facade) fn force_helper_spawn_failures(count: usize) {
    *FORCED_HELPER_FAILURES
        .lock()
        .expect("the hook is not poisoned") = count;
}

/// Consumes one forced helper-spawn failure, if any is left.
pub(in crate::startup::facade) fn helper_spawn_forced_to_fail() -> bool {
    let mut left = FORCED_HELPER_FAILURES
        .lock()
        .expect("the hook is not poisoned");
    let forced = *left > 0;
    *left = left.saturating_sub(1);
    forced
}

/// Arms a one-shot panic immediately after a role publishes its outcome.
pub(in crate::startup::facade) fn arm_panic_after_outcome() {
    PANIC_AFTER_OUTCOME.store(true, Ordering::SeqCst);
}

/// Triggers the armed post-outcome panic from the role side; `true` when the
/// hook fired (the panic is contained here, the caller maps the join result).
pub(in crate::startup::facade) fn post_outcome_panicked() -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if PANIC_AFTER_OUTCOME.swap(false, Ordering::SeqCst) {
            POST_OUTCOME_PANICS.fetch_add(1, Ordering::SeqCst);
            panic!("test hook: panic after role outcome");
        }
    }))
    .is_err()
}

/// Parks at the armed admission gate, if any; resolves immediately
/// otherwise. The lock is never held across the await.
pub(in crate::startup::facade) async fn await_register_release() {
    let receiver = REGISTER_GATE
        .lock()
        .expect("the register gate is not poisoned")
        .take();
    if let Some(receiver) = receiver {
        REGISTER_GATE_ENTRIES.fetch_add(1, Ordering::SeqCst);
        let _ = receiver.await;
    }
}

/// The armed-gate entry receipts observed so far (test-only getter).
#[cfg(test)]
pub(in crate::startup::facade) fn register_gate_entries() -> usize {
    REGISTER_GATE_ENTRIES.load(Ordering::SeqCst)
}

/// The test gate that parks `spawn` before its admission, so a test can
/// prove that nothing (supervisor, host, runtime) starts before admission.
static REGISTER_GATE: Mutex<Option<oneshot::Receiver<()>>> = Mutex::new(None);
/// Receipts that an ARMED register gate was actually entered: incremented
/// exactly when `await_register_release` takes a live receiver and parks, so
/// a test proves the spawn deterministically parked BEFORE its admission.
pub(in crate::startup::facade) static REGISTER_GATE_ENTRIES: AtomicUsize = AtomicUsize::new(0);

/// Arms the admission gate; the next `spawn` parks until it is released.
pub(in crate::startup::facade) fn hold_register_gate(receiver: oneshot::Receiver<()>) {
    REGISTER_GATE
        .lock()
        .expect("the register gate is not poisoned")
        .replace(receiver);
}

/// The ordered host-thread lifecycle receipts ("start" / "end"), in order:
/// an exact end-before-next-start witness of the never-overlap guarantee.
static HOST_EVENTS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

fn note_host_event(event: &'static str) {
    HOST_EVENTS
        .lock()
        .expect("the host receipts are not poisoned")
        .push(event);
}

/// The ordered host end/start receipts observed so far.
pub(in crate::startup::facade) fn host_events() -> Vec<&'static str> {
    HOST_EVENTS
        .lock()
        .expect("the host receipts are not poisoned")
        .clone()
}

/// Parks a host thread at the armed exit gate AFTER its ingress receiver is
/// closed but BEFORE its exit signal and join, so a test can hold one failed
/// generation's teardown deterministically. The armed guard releases the
/// gate in its Drop: an unwinding test can never leave the host parked.
static HOST_EXIT_GATE: Mutex<Option<std::sync::mpsc::Receiver<()>>> = Mutex::new(None);
/// Receipts of hosts actually parked at the armed exit gate.
pub(in crate::startup::facade) static HOST_EXIT_GATE_ENTRIES: AtomicUsize = AtomicUsize::new(0);

/// Arms the host-exit gate; the returned guard's Drop releases it.
pub(in crate::startup::facade) fn arm_host_exit_gate() -> HostExitGate {
    let (sender, receiver) = std::sync::mpsc::channel();
    HOST_EXIT_GATE
        .lock()
        .expect("the host exit gate is not poisoned")
        .replace(receiver);
    HostExitGate(sender)
}

/// The RAII release side of the host-exit gate: dropping it opens the gate.
pub(in crate::startup::facade) struct HostExitGate(std::sync::mpsc::Sender<()>);

impl Drop for HostExitGate {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// Parks the calling host thread at the armed gate; a no-op when none is
/// armed. The gate lock is released before the blocking wait.
pub(in crate::startup::facade) fn hold_before_host_exit() {
    let receiver = HOST_EXIT_GATE
        .lock()
        .expect("the host exit gate is not poisoned")
        .take();
    if let Some(receiver) = receiver {
        HOST_EXIT_GATE_ENTRIES.fetch_add(1, Ordering::SeqCst);
        let _ = receiver.recv();
    }
}

/// The test gate that parks the SUPERVISOR after it joined a flip-carrying
/// join helper's actual OS exit and before it runs the flip, so a test can
/// hold the supervisor's post-join, pre-flip state deterministically: the
/// helper OS thread is provably gone (the join already returned), idle is
/// not yet published, and no generation can restart while the gate is held.
/// Dropping the armed guard releases the gate: an unwinding test can never
/// leave the supervisor parked.
static HELPER_JOIN_GATE: Mutex<Option<std::sync::mpsc::Receiver<()>>> = Mutex::new(None);
/// Receipts of supervisor helper-join completions that reached the armed
/// gate; the helper's OS join has ALREADY returned when this increments.
pub(in crate::startup::facade) static HELPER_JOIN_COMPLETIONS: AtomicUsize = AtomicUsize::new(0);

/// Arms the helper-join gate; the returned guard's Drop releases it.
pub(in crate::startup::facade) fn arm_helper_join_gate() -> HelperJoinGate {
    let (sender, receiver) = std::sync::mpsc::channel();
    HELPER_JOIN_GATE
        .lock()
        .expect("the helper join gate is not poisoned")
        .replace(receiver);
    HelperJoinGate(sender)
}

/// The RAII release side of the helper-join gate: dropping it opens the gate.
pub(in crate::startup::facade) struct HelperJoinGate(std::sync::mpsc::Sender<()>);

impl Drop for HelperJoinGate {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// Parks the SUPERVISOR at the armed gate after joining a flip-carrying
/// helper's actual OS exit and before running its flip; a no-op when none
/// is armed or when the helper carries no flip (only the host-join helper
/// owns the teardown publication, so only it is held — the generation's
/// idle flip cannot publish while held). The gate lock is released before
/// the blocking wait.
pub(in crate::startup::facade) fn hold_after_helper_join(carries_flip: bool) {
    if !carries_flip {
        return;
    }
    let receiver = HELPER_JOIN_GATE
        .lock()
        .expect("the helper join gate is not poisoned")
        .take();
    if let Some(receiver) = receiver {
        HELPER_JOIN_COMPLETIONS.fetch_add(1, Ordering::SeqCst);
        let _ = receiver.recv();
    }
}

/// The test gate that parks one admission AFTER its lock-released
/// `Action::Send` decision but BEFORE `sender.try_send`, so a test can close
/// the host receiver FIRST and prove the `try_send` itself returns `Closed`.
static ADMISSION_SEND_GATE: Mutex<Option<oneshot::Receiver<()>>> = Mutex::new(None);

/// Arms the admission-send gate; the returned guard's Drop releases it: an
/// unwinding test can never leave an admission parked before its send.
pub(in crate::startup::facade) fn arm_admission_send_gate() -> AdmissionSendGate {
    let (sender, receiver) = oneshot::channel();
    ADMISSION_SEND_GATE
        .lock()
        .expect("the admission send gate is not poisoned")
        .replace(receiver);
    AdmissionSendGate(Some(sender))
}

/// The RAII release side of the admission-send gate: dropping it opens the
/// gate and the parked admission proceeds to its `try_send`.
pub(in crate::startup::facade) struct AdmissionSendGate(Option<oneshot::Sender<()>>);

impl Drop for AdmissionSendGate {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

/// Parks the calling admission at the armed send gate; resolves immediately
/// when none is armed. The lock is released before the async await, so the
/// caller's runtime is never blocked under the gate mutex.
pub(in crate::startup::facade) async fn await_admission_send_release() {
    let receiver = ADMISSION_SEND_GATE
        .lock()
        .expect("the admission send gate is not poisoned")
        .take();
    if let Some(receiver) = receiver {
        let _ = receiver.await;
    }
}
