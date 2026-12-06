//! The record lookup a dial attempt stopped waiting for (leaf LOOKUP-LATE-1).
//!
//! The lookup task owns its own report. When the dial's budget ends before the answer arrives,
//! the dial only marks the held lookup late and keeps it; the very task that runs the lookup
//! emits the one existing-format line as soon as it finishes — even without another dial — and
//! hands the answer over for the next dial to reuse (no second walk, no second line). The
//! lateness and the single-report verdict are decided under one lock, so exactly one side
//! reports, and the elapsed time is measured from the original lookup start. Aborting the held
//! lookup aborts that same task, so an aborted lookup emits nothing and no logger survives it.

use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use iroh_base::EndpointId;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::native_discovery::runtime::owner::{ResolvedAddresses, RuntimeError};
use crate::network::observe::{client_lookup, duration_ms, emit};
use crate::startup::resources::{MAX_SNAPSHOT_ADDRESSES, SharedResources};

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
}

/// The state and its change signal, shared by the dial and the lookup task.
struct Shared<T> {
    state: Mutex<HeldState<T>>,
    changed: watch::Sender<u64>,
    describe: Describe<T>,
    /// Test-only per-instance line sink, so parallel cases never share lines.
    #[cfg(test)]
    lines: Mutex<Vec<String>>,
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

impl HeldLookup<ResolvedAddresses> {
    /// Starts the dialer's real Mainline resolve — cached, or fresh after a loss.
    pub(crate) fn start(resources: SharedResources, key: EndpointId, fresh: bool) -> Self {
        Self::spawn(
            async move {
                if fresh {
                    resources.resolve_fresh(key).await
                } else {
                    resources.resolve(key).await
                }
            },
            render_resolved,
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
            }),
            changed,
            describe,
            #[cfg(test)]
            lines: Mutex::new(Vec::new()),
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
        let fresh = !held.reported;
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
