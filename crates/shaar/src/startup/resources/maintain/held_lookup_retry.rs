//! The bounded retry task behind `HeldLookup::spawn_retrying` (leaf LOOKUP-RETRY-1).
//!
//! Extracted from `held_lookup` only to keep that file within its line bound: this child
//! module owns the retrying task loop, its per-walk deadline plumbing and the interim
//! reporting, and reaches the shared state through the parent's private items. No behavior
//! changed in the move.

use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::native_discovery::RecordError;
use crate::native_discovery::runtime::owner::{LOOKUP_BOUND, ResolveError, RuntimeError};
use crate::network::observe::SinkContext;
use crate::startup::facade::WorkLane;
use crate::startup::resources::Status;

use super::{Describe, HeldLookup, HeldState, Shared};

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

/// Whether the error walks again, and with which pause: the exact typed
/// empty-record cache miss is matched by enum structure, never by the rendered
/// trace token, and walks again after `CACHE_MISS_RETRY_PAUSE`; the
/// growth-classified miss (the same typed miss, observed while the ordinary
/// routing table strictly grew) walks again at once, with no pause at all.
fn miss_pause(error: &RuntimeError) -> Option<Duration> {
    match error {
        RuntimeError::Resolve(ResolveError::Policy(RecordError::CacheMiss)) => {
            Some(super::CACHE_MISS_RETRY_PAUSE)
        }
        RuntimeError::Resolve(ResolveError::CacheMissAfterGrowth) => Some(Duration::ZERO),
        _ => None,
    }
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
    super::report_line(state, outcome, record, true, took);
}

/// Stores a terminal answer, reporting the one line when the dial already stopped waiting; a
/// still-waiting dial collects the stored answer and reports it itself.
fn settle_terminal<T>(
    state: &std::sync::Arc<Shared<T>>,
    answer: Result<T, RuntimeError>,
    took: Duration,
) {
    let (outcome, record) = (state.describe)(&answer);
    let mut held = super::held(state);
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
    #[cfg(test)]
    notify_stored(state);
    if say {
        super::report_line(state, &outcome, record, true, took);
    }
}

/// Test-only: signals that a completed walk's answer was stored uncollected, so a case can
/// synchronize on the store without taking the answer.
#[cfg(test)]
fn notify_stored<T>(state: &std::sync::Arc<Shared<T>>) {
    state.stored_signal.notify_one();
}

/// Test-only: the hold of [`HeldLookup::hold_next_look`].
#[cfg(test)]
async fn held_look<T>(state: &std::sync::Arc<Shared<T>>) {
    let gate = state
        .look_gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some((looked, go_on)) = gate {
        looked.notify_one();
        go_on.notified().await;
    }
}

/// Stores one completed walk's answer for a dial that has not yet given up: no line is
/// emitted, the answer stays collectible, and the task keeps watching for the dial's verdict.
fn store_for_waiting_dial<T>(
    state: &std::sync::Arc<Shared<T>>,
    answer: Result<T, RuntimeError>,
    took: Duration,
) {
    let mut held = super::held(state);
    if held.reported {
        return;
    }
    held.answer = Some((took, answer));
    held.version += 1;
    let version = held.version;
    drop(held);
    let _ = state.changed.send(version);
    #[cfg(test)]
    notify_stored(state);
}

impl<T: Send + 'static> HeldLookup<T> {
    /// The retrying seam behind `start`: each walk comes from the injected factory, an exact
    /// typed cache miss allows at most `CACHE_MISS_RETRIES` further walks one pause apart
    /// (the growth-classified miss, the same typed miss seen while the ordinary routing
    /// table strictly grew, walks again at once — zero pause), and nothing starts or
    /// continues past the absolute deadline. Every completed walk
    /// reports one line; while retrying, each later completed walk replaces the previous
    /// miss, but the last completed miss stays stored and is collectible by a later dial
    /// when the deadline ends retries. A found record is terminal, and so is every other
    /// error: the answer is stored for the still-waiting dial (which collects and reports
    /// it), the task stays alive only until that dial's verdict, and no walk ever follows
    /// it — a late mark only moves the report to this task. No lock is held across an
    /// await, the attempt future is pinned across status polls (a walk is never
    /// restarted), and pausing waits are capped by the deadline.
    pub(crate) fn spawn_retrying<F, Fut>(
        work: F,
        describe: Describe<T>,
        status: watch::Receiver<Status>,
    ) -> Self
    where
        F: Fn(Instant) -> Fut + Send + 'static,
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
            #[cfg(test)]
            stored_signal: tokio::sync::Notify::new(),
            #[cfg(test)]
            look_gate: Mutex::new(None),
        });
        let state = std::sync::Arc::clone(&shared);
        // SDK child: carry the captured sink into the retrying task so its walk
        // reports (`emit`) land on the same sink; JoinHandle ownership unchanged.
        let task = tokio::spawn(SinkContext::capture().wrap_gated(
            async move {
                let mut seen = state.changed.subscribe();
                let mut status = status;
                // Deadline and elapsed time run on the monotonic Tokio clock from before the
                // first walk, never from the dial that stopped waiting.
                let begun = Instant::now();
                let deadline = begun + super::CACHE_MISS_DEADLINE;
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
                        let mut held = super::held(&state);
                        if held.reported {
                            return;
                        }
                        if held.answer.is_some() {
                            held.answer = None;
                            held.line_done = false;
                        }
                    }
                    attempts += 1;
                    // The walk's own cutoff: the maintenance lookup bound from now, never past
                    // the absolute deadline — the backend walk itself stops at this instant.
                    let walk_deadline = deadline.min(Instant::now() + LOOKUP_BOUND);
                    let mut attempt = std::pin::pin!(work(walk_deadline));
                    let ended = loop {
                        tokio::select! {
                            biased;
                            // The deadline is polled before the resolver attempt: at a tie the
                            // cutoff wins, so a walk started near the deadline is cut even when
                            // its result became ready in the same wake.
                            _ = tokio::time::sleep_until(walk_deadline) => break Walk::Deadline,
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
                        }
                    };
                    let answer = match ended {
                        Walk::Done(result) => result,
                        Walk::Deadline => Err(RuntimeError::DeadlineExceeded),
                        Walk::Stopped => Err(RuntimeError::Closed),
                    };
                    let took = begun.elapsed();
                    // Success is terminal: it is stored for the still-waiting dial and never
                    // retried — the task only keeps living to let that dial collect it.
                    let success = answer.is_ok();
                    // Both miss discriminants share one budget (`CACHE_MISS_RETRIES`); the
                    // growth-classified miss carries a zero pause, the plain miss the
                    // regular five-second one.
                    let pause = answer.as_ref().err().and_then(miss_pause);
                    let retry = pause.is_some()
                        && attempts < 1 + super::CACHE_MISS_RETRIES
                        && Instant::now() < deadline;
                    // `stored_report` keeps the line of the stored interim miss, so the walk is
                    // reported once even when the pause ends before the dial collects it.
                    let mut stored_report: Option<(String, usize)> = None;
                    let step = {
                        let mut held = super::held(&state);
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
                            #[cfg(test)]
                            notify_stored(&state);
                            Step::AwaitDial
                        } else if held.late {
                            // The dial already stopped waiting: report the terminal answer now
                            // and exit — no walk of any outcome follows a terminal answer.
                            drop(held);
                            settle_terminal(&state, answer, took);
                            Step::Stop
                        } else {
                            // The dial is still waiting: the terminal answer (a found record
                            // or any non-miss error) is stored uncollected and the task stays
                            // alive for the dial's verdict — no walk ever follows, only
                            // collection, a late mark or a close. The rendered line is kept
                            // for a late mark, which moves the report to this task.
                            stored_report = Some((state.describe)(&answer));
                            drop(held);
                            store_for_waiting_dial(&state, answer, took);
                            Step::AwaitDial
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
                    // The zero pause of a growth-classified miss starts the next walk at
                    // once; the plain miss waits out the five-second pause.
                    let mut until = Instant::now() + pause.unwrap_or(Duration::ZERO);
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
                                    let mut held = super::held(&state);
                                    if held.reported {
                                        break Step::Stop;
                                    }
                                    if held.late && !late_mark_seen {
                                        if !success && Instant::now() >= deadline {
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
                                #[cfg(test)]
                                held_look(&state).await;
                                if let Some((outcome, record)) = say {
                                    super::report_line(&state, &outcome, record, true, took);
                                    if success {
                                        // Success is terminal: the late mark only moved the
                                        // report to this task; the answer stays stored for the
                                        // next dial and no walk follows.
                                        break Step::Stop;
                                    }
                                }
                                if pause_elapsed {
                                    if success || !retry {
                                        // Success is terminal, and so is every non-miss
                                        // error: even past the pause, only the dial's verdict
                                        // ends them — never a new walk.
                                        break Step::Stop;
                                    }
                                    // The pause already elapsed before the dial gave up:
                                    // the retry must not stay suppressed until the
                                    // deadline — it starts now, one pause late at most.
                                    break Step::Retry;
                                }
                                // Before the pause ends the retry never starts early: the loop
                                // keeps waiting. `changed` has consumed the bump it woke for; a
                                // later one, such as a late mark set after the look above, must
                                // wake it again, or a stored success is never reported.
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
                                    let mut held = super::held(&state);
                                    if held.reported {
                                        break Step::Stop;
                                    }
                                    if !held.late || success {
                                        // The dial is still waiting and has not given up: the
                                        // pending answer stays collectible and the task keeps
                                        // watching for the dial's verdict — it does not
                                        // report or start a retry here. A success is terminal
                                        // regardless of any later verdict, so it is never
                                        // retried. The pause is recorded as elapsed, so a late
                                        // mark arriving later starts the retry at once (for a
                                        // miss) instead of parking until the deadline; a
                                        // success is never retried at all.
                                        pause_elapsed = true;
                                        until = deadline;
                                        continue;
                                    }
                                    // The dial gave up before the pause ended: this completed
                                    // miss walk is reported late now, and its line is marked as
                                    // done — the answer itself stays stored until the next walk
                                    // begins. (A terminal non-miss never reaches this branch:
                                    // it already stopped after its late mark above.)
                                    held.line_done = true;
                                    let say = stored_report.take();
                                    drop(held);
                                    if let Some((outcome, record)) = say {
                                        super::report_line(&state, &outcome, record, true, took);
                                    }
                                }
                                if retry {
                                    break Step::Retry;
                                }
                                // A terminal non-miss error never walks again: its line is
                                // out and the stored answer stays collectible — the task just
                                // keeps the answer for a later dial until a close.
                                break Step::Stop;
                            }
                        }
                    };
                    if matches!(next, Step::Stop) {
                        return;
                    }
                }
            },
            WorkLane::Worker,
        ));
        Self {
            task: Some(task),
            shared,
        }
    }
}
