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
//! Every completed walk emits its own line, a pending interim miss is retracted before the
//! next walk or finalized on the deadline, and the last walk's terminal answer is what a
//! later dial collects. The generic `spawn`
//! seam keeps its one-shot, no-retry semantics.

use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use iroh_base::EndpointId;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::native_discovery::runtime::owner::{ResolvedAddresses, RuntimeError};
use crate::network::observe::{client_lookup, duration_ms, emit};
use crate::startup::resources::{MAX_SNAPSHOT_ADDRESSES, SharedResources, Status};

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

/// What the lookup task does after it holds its answer.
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
}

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
    match error {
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

/// How one walk of the retrying lookup ended.
enum Walk<T> {
    /// The attempt future returned its result before the deadline.
    Done(Result<T, RuntimeError>),
    /// The absolute lookup deadline stopped the attempt in flight.
    Deadline,
    /// The composition closed while the attempt was in flight.
    Stopped,
}

/// What the retrying task does after a walk settles or a wait phase ends.
enum Step {
    /// The lookup is finished; nothing more starts and nothing more is reported.
    Stop,
    /// The next walk may start once its pause has elapsed.
    Retry,
    /// An interim miss is stored for the still-waiting dial; wait for its verdict.
    AwaitDial,
}

/// Reports one completed walk whose dial already stopped waiting. An interim report is
/// per-walk: it never sets the terminal latch, so the next walk still runs and the final
/// answer stays collectible by a later dial.
fn settle_interim<T>(
    state: &std::sync::Arc<Shared<T>>,
    outcome: &str,
    record: usize,
    took: Duration,
) {
    report_line(state, outcome, record, true, took);
}

/// Stores a terminal answer, reporting the one line when the dial already stopped waiting; a
/// still-waiting dial collects the stored answer and reports it itself.
fn settle_terminal<T>(
    state: &std::sync::Arc<Shared<T>>,
    answer: Result<T, RuntimeError>,
    took: Duration,
) {
    let (outcome, record) = (state.describe)(&answer);
    let mut held = held(state);
    // A dial already collected a result (and reported it): never overwrite it.
    if held.reported {
        return;
    }
    let say = held.late;
    if say {
        held.reported = true;
    }
    held.answer = Some((took, answer));
    held.version += 1;
    let version = held.version;
    drop(held);
    let _ = state.changed.send(version);
    if say {
        report_line(state, &outcome, record, true, took);
    }
}

impl HeldLookup<ResolvedAddresses> {
    /// Starts the dialer's real Mainline resolve — cached, or fresh after a loss — with the
    /// bounded cache-miss retry of this leaf; the miss re-walks stay inside the constants
    /// above and stop on any other outcome, a found record, the deadline or a close.
    pub(crate) fn start(resources: SharedResources, key: EndpointId, fresh: bool) -> Self {
        let status = resources.status_receiver();
        Self::spawn_retrying(
            move || {
                let resources = resources.clone();
                async move {
                    if fresh {
                        resources.resolve_fresh(key).await
                    } else {
                        resources.resolve(key).await
                    }
                }
            },
            render_resolved,
            status,
        )
    }
}

impl<T: Send + 'static> HeldLookup<T> {
    /// The seam: the work future is injected, so the regression cases drive a lookup to its
    /// answer by handshake instead of a sleep.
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
        });
        let state = std::sync::Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let mut seen = state.changed.subscribe();
            // From the original lookup start, never from the dial that stopped waiting.
            let begun = Instant::now();
            let answer = work.await;
            let took = begun.elapsed();
            let (outcome, record) = (state.describe)(&answer);
            {
                let mut held = held(&state);
                held.answer = Some((took, answer));
                held.version += 1;
                let _ = state.changed.send(held.version);
            }
            // Exactly one report, decided under one lock: this task owns it only when the
            // dial has stopped waiting and no side has claimed the line yet. No await
            // while the lock is held.
            loop {
                // The guard lives only inside this block, so none is held across the await.
                let verdict = {
                    let mut held = held(&state);
                    if held.reported {
                        Verdict::Done
                    } else if held.late {
                        held.reported = true;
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
        });
        Self {
            task: Some(task),
            shared,
        }
    }

    /// The retrying seam behind `start`: each walk comes from the injected factory, an exact
    /// typed cache miss allows at most `CACHE_MISS_RETRIES` further walks one pause apart,
    /// and nothing starts or continues past the absolute deadline. Every completed walk
    /// reports one line; while retrying, each later completed walk replaces the previous
    /// miss, but the last completed miss stays stored and is collectible by a later dial
    /// when the deadline ends retries. No lock is held across an await, the attempt
    /// future is pinned across status polls (a walk is never restarted), and pausing waits
    /// are capped by the deadline.
    pub(crate) fn spawn_retrying<F, Fut>(
        work: F,
        describe: Describe<T>,
        status: watch::Receiver<Status>,
    ) -> Self
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, RuntimeError>> + Send + 'static,
    {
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
        });
        let state = std::sync::Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let mut seen = state.changed.subscribe();
            let mut status = status;
            // Deadline and elapsed time run on the monotonic Tokio clock from before the
            // first walk, never from the dial that stopped waiting.
            let begun = Instant::now();
            let deadline = begun + CACHE_MISS_DEADLINE;
            let mut attempts = 0_usize;
            loop {
                if Instant::now() >= deadline {
                    // Pre-work guard: past the absolute deadline no walk is constructed or
                    // polled, and any stored result simply stays collectible as it is. This
                    // guard runs before the interim retraction below, so a deadline can
                    // never erase the last completed result.
                    return;
                }
                {
                    // Entering the next walk retracts the previous interim miss — but only
                    // here, after the deadline guard, and only when no dial collected it:
                    // while the answer is parked during the pause it stays collectible even
                    // after its line has already been emitted.
                    let mut held = held(&state);
                    if held.reported {
                        return;
                    }
                    if held.answer.is_some() {
                        held.answer = None;
                        held.line_done = false;
                    }
                }
                attempts += 1;
                let mut attempt = std::pin::pin!(work());
                let ended = loop {
                    tokio::select! {
                        biased;
                        result = &mut attempt => break Walk::Done(result),
                        _ = seen.changed() => {
                            // A dial verdict during a walk is read under the lock at settle
                            // time; the same attempt future is re-polled, never restarted.
                        }
                        changed = status.changed() => {
                            if changed.is_err() || matches!(*status.borrow(), Status::Closed) {
                                break Walk::Stopped;
                            }
                        }
                        _ = tokio::time::sleep_until(deadline) => break Walk::Deadline,
                    }
                };
                let answer = match ended {
                    Walk::Done(result) => result,
                    Walk::Deadline => Err(RuntimeError::DeadlineExceeded),
                    Walk::Stopped => Err(RuntimeError::Closed),
                };
                let took = begun.elapsed();
                let retry = answer
                    .as_ref()
                    .err()
                    .is_some_and(RuntimeError::is_cache_miss)
                    && attempts < 1 + CACHE_MISS_RETRIES
                    && Instant::now() < deadline;
                // `stored_report` keeps the line of the stored interim miss, so the walk is
                // reported once even when the pause ends before the dial collects it.
                let mut stored_report: Option<(String, usize)> = None;
                let step = {
                    let mut held = held(&state);
                    if held.reported {
                        // A dial already collected an earlier answer and reported the line.
                        Step::Stop
                    } else if held.late && retry {
                        // The dial already stopped waiting: this walk is reported now, but
                        // the miss also stays stored, so if the pause reaches the absolute
                        // deadline and ends the retries, the last completed walk's result
                        // remains collectible by a later dial. `line_done` marks the line
                        // as already emitted, so that collection is silent.
                        let (outcome, record) = (state.describe)(&answer);
                        held.line_done = true;
                        held.answer = Some((took, answer));
                        held.version += 1;
                        let version = held.version;
                        drop(held);
                        settle_interim(&state, &outcome, record, took);
                        let _ = state.changed.send(version);
                        Step::Retry
                    } else if retry {
                        // The dial is still waiting: it may collect this pending miss, which
                        // stops the retries, or the pause may elapse before it does.
                        stored_report = Some((state.describe)(&answer));
                        held.answer = Some((took, answer));
                        held.version += 1;
                        let version = held.version;
                        drop(held);
                        let _ = state.changed.send(version);
                        Step::AwaitDial
                    } else {
                        drop(held);
                        settle_terminal(&state, answer, took);
                        Step::Stop
                    }
                };
                if matches!(step, Step::Stop) {
                    return;
                }
                let stored = matches!(step, Step::AwaitDial | Step::Retry);
                // Whether the dial's late mark was already consumed when the walk settled
                // (`Step::Retry`): the replayed version bump of the settle itself must not
                // be taken for a new dial's late mark.
                let mut late_mark_seen = matches!(step, Step::Retry);
                // A late mark during the pause reports this completed walk's line at once
                // and marks it as such (`line_done`), but the answer itself stays stored:
                // it is the interim result a later dial must still be able to collect if
                // the deadline (or a close) ends the retries before the next walk begins.
                // The answer is only retracted when the next walk actually starts, under
                // the lock just after the outer pre-work deadline guard. Collection,
                // lateness and reporting are still decided under one lock: a dial that
                // took the pending miss sets `reported` atomically with the take, so the
                // task never reports a line the dial reported. A still-waiting dial keeps
                // its pending miss past the pause — it is never reported `late=yes` while
                // the dial has not given up. A late mark arriving after the pause already
                // elapsed reports the walk and starts the retry immediately, never parked
                // until the deadline. No lock is held across an await.
                let mut until = Instant::now() + CACHE_MISS_RETRY_PAUSE;
                // Whether the per-miss pause already elapsed while the dial had still not
                // given up. A late mark that arrives before this is set keeps waiting for
                // the original pause endpoint; one that arrives after it starts the retry
                // immediately instead of staying suppressed until the absolute deadline.
                let mut pause_elapsed = false;
                let next = loop {
                    tokio::select! {
                        biased;
                        _ = seen.changed(), if stored => {
                            let mut say: Option<(String, usize)> = None;
                            {
                                let mut held = held(&state);
                                if held.reported {
                                    break Step::Stop;
                                }
                                if held.late && !late_mark_seen {
                                    if Instant::now() >= deadline {
                                        // A late mark racing the absolute deadline must not
                                        // win the biased select over the ready deadline
                                        // sleep: no walk starts past the deadline, no line
                                        // is fabricated here, and the stored miss stays as
                                        // the last collectible result for a later dial.
                                        break Step::Stop;
                                    }
                                    late_mark_seen = true;
                                    // The line of this completed walk is emitted now, so
                                    // it is never reported twice; the answer itself stays
                                    // stored until the next walk actually begins.
                                    held.line_done = true;
                                    say = stored_report.take();
                                }
                            }
                            if let Some((outcome, record)) = say {
                                report_line(&state, &outcome, record, true, took);
                            }
                            if pause_elapsed {
                                // The pause already elapsed before the dial gave up:
                                // the retry must not stay suppressed until the
                                // deadline — it starts now, one pause late at most.
                                break Step::Retry;
                            }
                            // Swallow the settle or late-mark bump; before the pause ends
                            // the retry never starts early — the loop keeps waiting for
                            // the pause.
                            seen.borrow_and_update();
                        }
                        changed = status.changed() => {
                            if changed.is_err() || matches!(*status.borrow(), Status::Closed) {
                                // No walk is in flight during the pause: an uncollected
                                // completed miss stays as the lookup's pending result for
                                // the next dial, a collected result is not clobbered, and
                                // no `closed` outcome is invented for the finished walk.
                                return;
                            }
                        }
                        _ = tokio::time::sleep_until(until.min(deadline)) => {
                            if Instant::now() >= deadline {
                                // Past the deadline a stored miss stays as the last result.
                                break Step::Stop;
                            }
                            if !stored {
                                break Step::Retry;
                            }
                            {
                                let mut held = held(&state);
                                if held.reported {
                                    break Step::Stop;
                                }
                                if !held.late {
                                    // The dial is still waiting and has not given up: the
                                    // pending miss stays collectible and the task keeps
                                    // watching for the dial's verdict — it does not
                                    // report or start a retry here. The pause is
                                    // recorded as elapsed, so a late mark arriving later
                                    // starts the retry at once instead of parking until
                                    // the absolute deadline.
                                    pause_elapsed = true;
                                    until = deadline;
                                    continue;
                                }
                                // The dial gave up before the pause ended: this walk is
                                // reported late now, and its line is marked as done — the
                                // answer itself stays stored until the next walk begins.
                                held.line_done = true;
                                let say = stored_report.take();
                                drop(held);
                                if let Some((outcome, record)) = say {
                                    report_line(&state, &outcome, record, true, took);
                                }
                            }
                            break Step::Retry;
                        }
                    }
                };
                if matches!(next, Step::Stop) {
                    return;
                }
            }
        });
        Self {
            task: Some(task),
            shared,
        }
    }

    /// Waits for the held lookup's answer until `until`. On timeout the lookup is kept and
    /// marked late — its own task reports the one line when it finishes. An answer that no side
    /// has reported yet is reported here with the shared lateness (a dial that never gave up
    /// waiting reports `late=no`); an answer the task already reported late is collected
    /// silently for reuse.
    /// cancel-safe: yes — a dropped wait leaves the lookup, its answer and the single report
    /// intact, and the next call re-checks the shared state first.
    pub(crate) async fn wait(&mut self, until: Instant) -> Option<LookupAnswer<T>> {
        let mut seen = self.shared.changed.subscribe();
        loop {
            // A stored answer is collected first, even when the budget is already spent, as a
            // finished lookup always was; only then does an expired budget mark the lookup
            // late. No lock is held across the await below.
            if let Some(answer) = self.take_answer() {
                return answer;
            }
            if self.task.as_ref().is_none_or(JoinHandle::is_finished) {
                self.task = None;
                return None;
            }
            if Instant::now() >= until {
                self.mark_late();
                return None;
            }
            let _ = timeout_at(until, seen.changed()).await;
        }
    }

    /// Whether the lookup ended without an answer to collect (its task is gone), so the holder
    /// can be dropped and the next dial starts a fresh lookup.
    pub(crate) fn is_spent(&self) -> bool {
        self.task.is_none()
    }

    /// Takes the stored answer if one arrived, reporting the one line if neither side has.
    /// `None` — outer — keeps waiting.
    fn take_answer(&mut self) -> Option<Option<LookupAnswer<T>>> {
        let mut held = held(&self.shared);
        let answer = held.answer.take()?;
        let fresh = !held.reported && !held.line_done;
        let late = held.late;
        held.reported = true;
        held.version += 1;
        let version = held.version;
        drop(held);
        // Wake the task so it exits without a second report.
        let _ = self.shared.changed.send(version);
        if fresh {
            let (outcome, record) = (self.shared.describe)(&answer.1);
            report_line(&self.shared, &outcome, record, late, answer.0);
        }
        Some(Some(answer))
    }

    /// Marks the held lookup late: its own task reports the line when it finishes.
    fn mark_late(&mut self) {
        let mut held = held(&self.shared);
        held.late = true;
        held.version += 1;
        let version = held.version;
        drop(held);
        let _ = self.shared.changed.send(version);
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
