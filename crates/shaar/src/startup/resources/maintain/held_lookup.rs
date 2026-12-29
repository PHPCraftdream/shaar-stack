//! The record lookup a dial attempt stopped waiting for (leaf LOOKUP-LATE-1).
//!
//! The lookup task owns its own report. When the dial's budget ends before the answer arrives,
//! the dial only marks the held lookup late and keeps it; the very task that runs the lookup
//! emits the one existing-format line as soon as it finishes — even without another dial — and
//! hands the answer over for the next dial to reuse (no second line). The lateness and the
//! single-report verdict are decided under one lock, so exactly one side reports, and the
//! elapsed time is measured from the original lookup start. Aborting the held lookup aborts
//! that same task, so an aborted lookup emits nothing and no logger survives it.
//!
//! A production lookup (`start`) re-walks only after an exact typed cache miss: at most three
//! further walks, one per five-second pause, never past sixty seconds from the first walk.
//! The growth-classified miss (the same typed miss seen while the ordinary DHT routing table
//! strictly grew) re-walks at once, without a pause; both discriminants share the walk budget.
//! Every completed walk emits its own line, a pending interim miss is retracted before the
//! next walk or finalized on the deadline, and the last walk's terminal answer is what a
//! later dial collects. The generic `spawn` seam keeps its one-shot, no-retry semantics; the
//! retry task itself lives in the child module `retry` (`held_lookup_retry.rs`), extracted
//! only to keep this file within its line bound.

/// The one-shot `spawn` seam (test-only) is the sole remaining `Future` user in this file.
#[cfg(test)]
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use iroh_base::EndpointId;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::native_discovery::runtime::owner::{ResolvedAddresses, RuntimeError, RuntimeOwner};
#[cfg(test)]
use crate::network::observe::SinkContext;
use crate::network::observe::{client_lookup, duration_ms, emit};
use crate::startup::resources::{MAX_SNAPSHOT_ADDRESSES, SharedResources};

#[path = "held_lookup_retry.rs"]
mod retry;

/// A typed cache miss may still resolve once the late publication lands, so a held lookup may
/// start at most this many further walks after the first one.
const CACHE_MISS_RETRIES: usize = 3;
/// Between cache-miss walks the lookup pauses, so a late publication can land without a
/// continuous request storm.
const CACHE_MISS_RETRY_PAUSE: Duration = Duration::from_secs(5);
/// No retry may start and no walk may continue past this age of the lookup, so one missing
/// record cannot walk forever.
const CACHE_MISS_DEADLINE: Duration = Duration::from_secs(60);

/// The answer of one finished lookup: how long it took (from the original start) and what it
/// found.
pub(crate) type LookupAnswer<T> = (Duration, Result<T, RuntimeError>);

/// Renders a finished lookup into the line's outcome token and record count.
pub(crate) type Describe<T> = fn(&Result<T, RuntimeError>) -> (String, usize);

/// What the lookup task does after it holds its answer (one-shot `spawn`, test-only).
#[cfg(test)]
enum Verdict {
    /// Someone else already reported the line.
    Done,
    /// The dial stopped waiting and nobody reported: this task reports.
    Report,
    /// The dial is still waiting: look again when the state changes.
    Wait,
}

/// The mutable verdict between the waiting dial and the lookup task.
struct HeldState<T> {
    answer: Option<LookupAnswer<T>>,
    version: u64,
    /// The dial stopped waiting before the answer arrived.
    late: bool,
    /// The one line has been emitted, by whichever side got there first.
    reported: bool,
    /// The stored answer's line was already emitted by an interim late report, so a later
    /// collector must take it silently (no duplicate line).
    line_done: bool,
}

/// The state and its change signal, shared by the dial and the lookup task.
struct Shared<T> {
    state: Mutex<HeldState<T>>,
    changed: watch::Sender<u64>,
    describe: Describe<T>,
    /// Test-only per-instance line sink, so parallel cases never share lines.
    #[cfg(test)]
    lines: Mutex<Vec<String>>,
    /// Test-only signal that a line was emitted, so a case can synchronize on the report.
    #[cfg(test)]
    line_signal: tokio::sync::Notify,
    /// Test-only signal that a completed walk's answer was stored uncollected, so a case can
    /// synchronize on the store without taking the answer.
    #[cfg(test)]
    stored_signal: tokio::sync::Notify,
    /// Test-only: the retrying task tells the first signal after its next look at the state and
    /// waits for the second one.
    #[cfg(test)]
    look_gate: Mutex<Option<LookGate>>,
}

#[cfg(test)]
pub(crate) type LookGate = (
    std::sync::Arc<tokio::sync::Notify>,
    std::sync::Arc<tokio::sync::Notify>,
);

/// One lookup at a time, on an abortable task of its own. An attempt that gives up waiting
/// leaves the task running and marked late; the next attempt collects the answer without a new
/// walk. `None` is an unfinished, failed or aborted lookup, exactly as before this leaf.
pub(crate) struct HeldLookup<T> {
    task: Option<JoinHandle<()>>,
    shared: std::sync::Arc<Shared<T>>,
}

impl<T> Drop for HeldLookup<T> {
    /// A dropped holder leaves no parked reporter task behind.
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn held<T>(shared: &Shared<T>) -> MutexGuard<'_, HeldState<T>> {
    shared.state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Marks the current wait abandoned (not collected) and the lookup late: its own task reports
/// the line when it finishes, and a pending miss is retried after the pause instead of
/// parking until the deadline.
fn mark_abandoned<T>(shared: &Shared<T>) {
    let mut state = held(shared);
    state.late = true;
    state.version += 1;
    let version = state.version;
    drop(state);
    let _ = shared.changed.send(version);
}

/// Drop guard of one `wait`: a `wait` future cancelled before a result or its normal timeout
/// is treated as not collected, so a cancelled dial cannot park a miss until the deadline.
/// Normal completion disarms it, so the mark happens exactly once.
struct WaitGuard<T> {
    shared: std::sync::Arc<Shared<T>>,
    armed: bool,
}

impl<T> Drop for WaitGuard<T> {
    fn drop(&mut self) {
        if self.armed {
            mark_abandoned(&self.shared);
        }
    }
}

/// Emits the one existing-format lookup line. In test builds the line is also kept in the
/// lookup's own sink, so the regression cases assert the actual line-producing path instead
/// of a fake of it.
fn report_line<T>(shared: &Shared<T>, outcome: &str, record: usize, late: bool, took: Duration) {
    let line = client_lookup(outcome, record, late, duration_ms(took));
    #[cfg(not(test))]
    let _ = shared;
    #[cfg(test)]
    shared
        .lines
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(line.clone());
    #[cfg(test)]
    shared.line_signal.notify_one();
    emit(line);
}

/// The outcome token and record count of a finished lookup, shared with the regression cases:
/// `record` counts the addresses the record held; `None` means the record was found.
pub(crate) fn lookup_outcome(record: usize, error: Option<&RuntimeError>) -> (String, usize) {
    use crate::native_discovery::RecordError;
    use crate::native_discovery::runtime::owner::ResolveError;
    match error {
        Some(RuntimeError::Resolve(ResolveError::Policy(RecordError::TooFarFuture))) => {
            ("failed:record-ahead".to_owned(), 0)
        }
        Some(RuntimeError::Resolve(ResolveError::Policy(RecordError::TooOld))) => {
            ("failed:record-old".to_owned(), 0)
        }
        Some(error) => (format!("failed:{}", error.trace_token()), 0),
        None => (
            if record == 0 {
                "not-found".to_owned()
            } else {
                "found".to_owned()
            },
            record,
        ),
    }
}

/// Production rendering of a finished Mainline resolve into the line's tokens.
fn render_resolved(answer: &Result<ResolvedAddresses, RuntimeError>) -> (String, usize) {
    match answer {
        Ok(resolved) => {
            lookup_outcome(resolved.addresses().len().min(MAX_SNAPSHOT_ADDRESSES), None)
        }
        Err(error) => lookup_outcome(0, Some(error)),
    }
}

impl HeldLookup<ResolvedAddresses> {
    /// Starts the dialer's real Mainline resolve — cached, or fresh after a loss — with the
    /// bounded cache-miss retry of this leaf; the miss re-walks stay inside the constants
    /// above and stop on any other outcome, a found record, the deadline or a close.
    pub(crate) fn start(resources: SharedResources, key: EndpointId, fresh: bool) -> Self {
        let status = resources.status_receiver();
        Self::spawn_retrying(
            // Each walk gets its own deadline: the caller's remaining budget capped by the
            // maintenance lookup bound, so the backend walk itself stops at the cutoff.
            move |walk_deadline| {
                let resources = resources.clone();
                async move { resources.resolve_until(key, fresh, walk_deadline).await }
            },
            render_resolved,
            status,
        )
    }
}

impl<T: Send + 'static> HeldLookup<T> {
    /// The seam: the work future is injected, so the regression cases drive a lookup to its
    /// answer by handshake instead of a sleep. One-shot, no retry; test-only.
    #[cfg(test)]
    pub(crate) fn spawn(
        work: impl Future<Output = Result<T, RuntimeError>> + Send + 'static,
        describe: Describe<T>,
    ) -> Self {
        let (changed, _) = watch::channel(0_u64);
        let shared = std::sync::Arc::new(Shared {
            state: Mutex::new(HeldState {
                answer: None,
                version: 0,
                late: false,
                reported: false,
                line_done: false,
            }),
            changed,
            describe,
            #[cfg(test)]
            lines: Mutex::new(Vec::new()),
            #[cfg(test)]
            line_signal: tokio::sync::Notify::new(),
            #[cfg(test)]
            stored_signal: tokio::sync::Notify::new(),
            #[cfg(test)]
            look_gate: Mutex::new(None),
        });
        let state = std::sync::Arc::clone(&shared);
        // SDK child (test-only seam): carry the captured sink into the lookup task
        // so its late `emit` lands on the same sink; the JoinHandle is unchanged.
        let task = tokio::spawn(SinkContext::capture().wrap(async move {
            let mut seen = state.changed.subscribe();
            // From the original lookup start, never from the dial that stopped waiting.
            let begun = Instant::now();
            let answer = work.await;
            let took = begun.elapsed();
            let (outcome, record) = (state.describe)(&answer);
            {
                let mut state_guard = held(&state);
                state_guard.answer = Some((took, answer));
                state_guard.version += 1;
                let _ = state.changed.send(state_guard.version);
            }
            // Exactly one report, decided under one lock: this task owns it only when the
            // dial has stopped waiting and no side has claimed the line yet. No await
            // while the lock is held.
            loop {
                // The guard lives only inside this block, so none is held across the await.
                let verdict = {
                    let mut state_guard = held(&state);
                    if state_guard.reported {
                        Verdict::Done
                    } else if state_guard.late {
                        state_guard.reported = true;
                        Verdict::Report
                    } else {
                        Verdict::Wait
                    }
                };
                match verdict {
                    Verdict::Done => return,
                    Verdict::Report => {
                        report_line(&state, &outcome, record, true, took);
                        return;
                    }
                    Verdict::Wait => {
                        let _ = seen.changed().await;
                    }
                }
            }
        }));
        Self {
            task: Some(task),
            shared,
        }
    }

    /// Waits for the held lookup's answer until `until`. On timeout the lookup is kept and
    /// marked late — its own task reports the one line when it finishes. An answer that no side
    /// has reported yet is reported here with the shared lateness (a dial that never gave up
    /// waiting reports `late=no`); an answer the task already reported late is collected
    /// silently for reuse. A `wait` whose future is dropped before a result or its normal
    /// timeout is treated as not collected: the drop guard marks the lookup abandoned (late)
    /// atomically, so a pending miss is still retried after the pause instead of parking.
    /// cancel-safe: a dropped wait leaves the lookup's answer and single report intact, and
    /// the next call re-checks the shared state first.
    pub(crate) async fn wait(&mut self, until: Instant) -> Option<LookupAnswer<T>> {
        let mut seen = self.shared.changed.subscribe();
        let mut guard = WaitGuard {
            shared: std::sync::Arc::clone(&self.shared),
            armed: true,
        };
        loop {
            // A stored answer is collected first, even when the budget is already spent, as a
            // finished lookup always was; only then does an expired budget mark the lookup
            // late. The answer and the finished flag are read under one lock, so a task that
            // commits its answer and exits can never be reported as empty after the fact.
            if let Some(step) = self.collect_step() {
                guard.armed = false;
                return step;
            }
            if Instant::now() >= until {
                guard.armed = false;
                self.mark_late();
                return None;
            }
            let _ = timeout_at(until, seen.changed()).await;
        }
    }

    /// One atomic wait step under the `HeldState` lock: takes a stored answer (reporting the
    /// one line if neither side has) and, in the same critical section, checks whether the
    /// task already finished. Returns `Some(Some(answer))` on collection, `Some(None)` when
    /// the task ended without an answer, `None` to keep waiting. The answer and the finished
    /// flag are decided in one synchronous critical section, so a task that commits its
    /// answer and exits can never be reported as empty after the fact, and a collected
    /// answer is never reported twice. The guard is dropped before any side effect runs.
    fn collect_step(&mut self) -> Option<Option<LookupAnswer<T>>> {
        let mut state_guard = held(&self.shared);
        let answer = state_guard.answer.take();
        let finished = self.task.as_ref().is_none_or(JoinHandle::is_finished);
        if let Some((took, result)) = answer {
            let fresh = !state_guard.reported && !state_guard.line_done;
            let late = state_guard.late;
            state_guard.reported = true;
            state_guard.version += 1;
            let version = state_guard.version;
            drop(state_guard);
            // Wake the task so it exits without a second report.
            let _ = self.shared.changed.send(version);
            if fresh {
                let (outcome, record) = (self.shared.describe)(&result);
                report_line(&self.shared, &outcome, record, late, took);
            }
            return Some(Some((took, result)));
        }
        if finished {
            drop(state_guard);
            self.task = None;
            return Some(None);
        }
        None
    }

    /// Whether a stored, uncollected answer is a success that `worth` accepts.
    pub(crate) fn holds(&self, worth: impl Fn(&T) -> bool) -> bool {
        held(&self.shared)
            .answer
            .as_ref()
            .is_some_and(|(_, answer)| answer.as_ref().is_ok_and(&worth))
    }

    /// Resolves once [`Self::holds`] is true, without taking the answer; any other end never
    /// resolves it. cancel-safe: yes — nothing changes here.
    pub(crate) async fn ready(&self, worth: impl Fn(&T) -> bool) {
        let mut seen = self.shared.changed.subscribe();
        while !self.holds(&worth) {
            // The sender lives in `shared`, so this cannot fail.
            let _ = seen.changed().await;
        }
    }

    /// Whether the lookup ended without an answer to collect (its task is gone), so the holder
    /// can be dropped and the next dial starts a fresh lookup.
    pub(crate) fn is_spent(&self) -> bool {
        self.task.is_none()
    }

    /// Marks the held lookup late and its current wait abandoned (not collected): its own
    /// task reports the line when it finishes.
    fn mark_late(&mut self) {
        mark_abandoned(&self.shared);
    }

    /// Test-only: performs the same `mark_late` a timed-out dial does, without a collection,
    /// so a case can reach the state of a dial that stops waiting while a completed miss
    /// still sits uncollected (`wait` itself would collect a pending miss first).
    #[cfg(test)]
    pub(crate) fn mark_late_for_tests(&mut self) {
        self.mark_late();
    }

    /// Aborts the held lookup task and joins it: nothing is reported and no logger task
    /// survives. The abort request is issued synchronously, before any await, and the
    /// `JoinHandle` stays in the slot while joining — `&mut JoinHandle` is a `Future` — so
    /// a join cancelled mid-await keeps the handle and a resumed call re-aborts (no-op) and
    /// joins the same task. Joining a cancelled task yields a `JoinError`, which is ignored
    /// — never panicked on.
    pub(crate) async fn abort_and_wait(&mut self) {
        if let Some(task) = self.task.as_mut() {
            task.abort();
            let _ = task.await;
        }
        self.task = None;
    }

    /// Whether the lookup task is still running.
    #[cfg(test)]
    pub(crate) fn has_task(&self) -> bool {
        self.task.is_some()
    }

    /// Whether the lookup task has emitted its first line, so a case can abort only after
    /// the report it asserts on is out.
    #[cfg(test)]
    pub(crate) async fn first_line(&self) {
        self.shared.line_signal.notified().await;
    }

    /// Whether a completed walk's answer has been stored for the dial while still uncollected,
    /// so a case can synchronize on the store without collecting the answer.
    #[cfg(test)]
    pub(crate) async fn first_stored_answer(&self) {
        self.shared.stored_signal.notified().await;
    }

    /// Holds the retrying task once, right after its next look at the state.
    #[cfg(test)]
    pub(crate) fn hold_next_look(&self) -> LookGate {
        let gate = LookGate::default();
        let mut slot = self
            .shared
            .look_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = Some(gate.clone());
        gate
    }

    /// Drains this lookup's own test line sink, so parallel cases never share lines.
    #[cfg(test)]
    pub(crate) fn taken_lines(&self) -> Vec<String> {
        let mut sink = self
            .shared
            .lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *sink)
    }

    /// Waits until the lookup task has exited, so a case can assert the report or the abort.
    #[cfg(test)]
    pub(crate) async fn finish(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// Runs one owner-leased walk; a cancel answers `Closed`, and the lease is
/// always handed back with the result.
pub(super) async fn resolve_owned(
    owner: &mut RuntimeOwner,
    key: EndpointId,
    deadline: Instant,
    mut canceled: oneshot::Receiver<()>,
    fresh: bool,
) -> (&mut RuntimeOwner, Result<ResolvedAddresses, RuntimeError>) {
    let mut operation = Box::pin(async {
        if fresh {
            owner.resolve_fresh_until(key, deadline).await
        } else {
            owner.resolve_until(key, deadline).await
        }
    });
    let result = tokio::select! {
        biased;
        _ = &mut canceled => Err(RuntimeError::Closed),
        result = &mut operation => result,
    };
    // End the backend borrow before the exclusive lease is moved out.
    drop(operation);
    (owner, result)
}

pub(super) async fn resolve_result<'a>(
    resolve: &mut Option<super::ResolveFuture<'a>>,
    output: &mut Option<(
        &'a mut RuntimeOwner,
        Result<ResolvedAddresses, RuntimeError>,
    )>,
) {
    match resolve.as_mut() {
        Some(future) => *output = Some(future.as_mut().await),
        None => std::future::pending::<()>().await,
    }
}
