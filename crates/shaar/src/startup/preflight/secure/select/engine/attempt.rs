//! One bounded attempt: permit acquisition, atomic epoch-gated admission,
//! the TOCTOU-free first-and-every-poll network gate, and the conditional
//! epoch-gated recording of the result. Split out of the shared resolve
//! work so each code file stays well under its line bound; every item here
//! is reachable only through the parent engine module.
//!
//! Deadlines are strictly separated: the per-attempt window starts BEFORE
//! admission and covers both semaphore waits, connect, TLS, and body. The
//! shared drive fixes its batch deadline once at leader start; batch expiry
//! is a drive-level halt and never charged against upstream health.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::watch;

use super::super::super::transport::{Limits, WireError};
use super::super::super::wire::AnswerSet;
use super::super::descriptor::EndpointDesc;
use super::super::health::{Availability, ProbeToken};
use super::super::outcome::Outcome;
use super::plan::{Step, Witness};
use super::{ATTEMPT_MS, ProbeGuard, Selector};

/// Why a permit acquisition gave up before admission.
enum PermitStop {
    Closed,
    /// The clipped attempt window (attempt deadline or batch deadline,
    /// whichever fires first) expired; classification happens on the live
    /// clock after `try_join!`.
    WindowExpired,
}

/// One bounded attempt: fixed per-attempt window opened BEFORE admission and
/// covering both semaphore waits plus connect/TLS/body, concurrent name and
/// process permit acquisition, and health revalidation at ACTUAL admission
/// inside one shared critical section (generation and closed included).
pub(super) async fn run_attempt(
    selector: &Selector,
    name: &str,
    endpoint: &EndpointDesc,
    batch_deadline: u64,
    permits: &Arc<super::NamePermit>,
    mut closed: watch::Receiver<bool>,
    generation: u64,
) -> Step {
    let started = selector.clock.now_ms();
    if *closed.borrow() {
        return Step::Halted(Outcome::Closed);
    }
    if started >= batch_deadline {
        return Step::Halted(Outcome::Deadline);
    }
    // Per-attempt window: pure attempt deadline from a saturating add on the
    // injected clock, and the operative window clipped to the absolute batch
    // deadline. The two are kept DISTINCT so batch expiry never masquerades
    // as an endpoint/admission timeout and never charges upstream health.
    let attempt_deadline = started.saturating_add(ATTEMPT_MS);
    let attempt_window_deadline = attempt_deadline.min(batch_deadline);
    let permit_results = {
        let (mut name_closed, mut process_closed) = (closed.clone(), closed.clone());
        tokio::try_join!(
            async {
                let permit = tokio::select! {
                    biased;
                    _ = name_closed.changed() => return Err(PermitStop::Closed),
                    _ = selector.clock.sleep_until_ms(attempt_window_deadline) => {
                        // Classification is deferred: the winner is decided by
                        // the absolute clock AFTER the select fires, so an exact
                        // tie between batch and attempt window resolves to batch
                        // expiry.
                        return Err(PermitStop::WindowExpired);
                    }
                    permit = Arc::clone(&permits.semaphore).acquire_owned() => permit,
                };
                permit.map_err(|_| PermitStop::Closed)
            },
            async {
                let permit = tokio::select! {
                    biased;
                    _ = process_closed.changed() => return Err(PermitStop::Closed),
                    _ = selector.clock.sleep_until_ms(attempt_window_deadline) => {
                        return Err(PermitStop::WindowExpired);
                    }
                    permit = Arc::clone(&selector.budget.attempts).acquire_owned() => permit,
                };
                permit.map_err(|_| PermitStop::Closed)
            },
        )
    };
    // Synchronous close-then-clock recheck AFTER `try_join!` returns, applied
    // to BOTH outcomes: a permit delivered exactly at/after its boundary must
    // not be used, and a window expiry is classified by the real clock (batch
    // expiry wins ties).
    if *closed.borrow() {
        return Step::Halted(Outcome::Closed);
    }
    let admitted_at = selector.clock.now_ms();
    if admitted_at >= batch_deadline {
        return Step::Halted(Outcome::Deadline);
    }
    if admitted_at >= attempt_deadline {
        return Step::AdmissionTimeout;
    }
    let (name_permit, process_permit) = match permit_results {
        Ok((name, process)) => (name, process),
        Err(PermitStop::Closed) => {
            return Step::Halted(Outcome::Closed);
        }
        // Window expiry: batch deadline and pure attempt deadline are
        // separated again on the live clock; batch expiry is never charged
        // against the upstream. Ties (`now == batch_deadline`) resolve to
        // batch expiry via the earlier synchronous recheck above.
        Err(PermitStop::WindowExpired) => {
            return Step::AdmissionTimeout;
        }
    };
    // Admission revalidation in ONE shared critical section, after the
    // permits are actually held: the closed flag and clocks under the
    // shared lock, then the generation gate, availability, and the half-open
    // probe reservation under ONE health critical section — a peer reset can
    // no longer slip a `clear` between the epoch check and `begin_probe`,
    // so a stale attempt can never reserve a probe in the new epoch.
    enum Admitted {
        Usable,
        Probe(ProbeToken),
        Failed,
    }
    let probe_guard = {
        let shared = selector.shared.lock().expect("selector mutex poisoned");
        if shared.closed {
            return Step::Halted(Outcome::Closed);
        }
        let now = selector.clock.now_ms();
        if now >= batch_deadline {
            // Batch expiry outranks the attempt window at an exact tie: it is
            // a drive-level halt and never an upstream health charge.
            return Step::Halted(Outcome::Deadline);
        }
        if now >= attempt_deadline {
            // Pure attempt-window expiry before admission: an admission
            // timeout, no upstream failure recorded.
            return Step::AdmissionTimeout;
        }
        let key = endpoint.endpoint_key();
        match shared.health.if_epoch(generation, |health| {
            match health.availability(key, endpoint.operator, now) {
                Availability::Usable => Admitted::Usable,
                Availability::ProbeReady => match health.begin_probe(key) {
                    Some(token) => Admitted::Probe(token),
                    None => Admitted::Failed,
                },
                _ => Admitted::Failed,
            }
        }) {
            Some(Admitted::Usable) => None,
            Some(Admitted::Probe(token)) => Some(ProbeGuard {
                shared: Arc::clone(&selector.shared),
                key,
                token,
            }),
            // Stale epoch (a peer reset landed): the whole pre-reset drive is
            // dead, so this attempt reports Halted(Closed) like every other
            // invalidated path. A saturated probe bookkeeping, ban, or active
            // cooldown is an endpoint failure, fail-closed as Step::Failed.
            // A stale generation can never reach an admission here.
            None => return Step::Halted(Outcome::Closed),
            Some(Admitted::Failed) => return Step::Failed,
        }
    };
    if *closed.borrow() {
        return Step::Halted(Outcome::Closed);
    }
    let remaining = attempt_window_deadline.saturating_sub(selector.clock.now_ms());
    if remaining == 0 {
        // Precedence: batch expiry first (ties included), then the pure
        // attempt deadline; neither path records upstream failure.
        return if selector.clock.now_ms() >= batch_deadline {
            Step::Halted(Outcome::Deadline)
        } else {
            Step::AdmissionTimeout
        };
    }
    let limits = Limits {
        attempt: Duration::from_millis(remaining),
        ..Limits::default()
    };
    // Gate ordering is explicit: expiry/close wake first, the network
    // result last, so a boundary hit always beats a same-tick answer.
    //
    // TOCTOU-free first-and-every poll gate: EACH poll acquires the
    // `Shared` mutex, then rechecks `closed`/`generation` under the SAME
    // health critical section that spans the synchronous construction
    // (first poll) and the synchronous `Future::poll` of the client future.
    // Close's sticky-flag write linearizes under the shared mutex, and a
    // peer reset serializes on the health mutex — so neither can linearize
    // between the gate check and an ask poll; any close/reset after a poll
    // is caught by the next poll's recheck (or the watch branch).
    enum Gated {
        Closed,
        /// Batch deadline elapsed before the ask future was ever polled:
        /// a drive-level halt, never charged against endpoint health.
        BatchDeadline,
        /// Attempt deadline elapsed before the ask future was ever polled:
        /// admission never happened, so no upstream failure is recorded.
        AdmissionTimeout,
        /// A client future was already started; any timeout here is an
        /// endpoint (attempt) timeout recorded against the upstream.
        Answer(Result<AnswerSet, WireError>),
    }
    type AskFuture = Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>>;
    let mut gated_ask: Option<AskFuture> = None;
    // Whether the gate has constructed and polled the ask future at least
    // once. An `AtomicBool` (not the `Option` itself) is read by the timer
    // branch's wake-time classifier: the poll_fn future holds
    // `&mut gated_ask` for the whole `select!`, so the timer handler could
    // not borrow it directly — and the flag must stay `Send` because the
    // drive future is boxed `+ Send`.
    let ask_started = AtomicBool::new(false);
    let gated = tokio::select! {
        biased;
        _ = closed.changed() => return Step::Halted(Outcome::Closed),
        _ = selector.clock.sleep_until_ms(attempt_window_deadline) => {
            // Classification by the LIVE injected clock at wake time: before
            // any client future exists a firing timer is a pre-network halt
            // (batch expiry first, then admission timeout); after a client
            // future started it is an endpoint (attempt) timeout.
            if !ask_started.load(Ordering::SeqCst) {
                if selector.clock.now_ms() >= batch_deadline {
                    Gated::BatchDeadline
                } else {
                    Gated::AdmissionTimeout
                }
            } else {
                Gated::Answer(Err(WireError::Deadline))
            }
        }
        gated = std::future::poll_fn(|cx| {
            let shared = selector.shared.lock().expect("selector mutex poisoned");
            if shared.closed {
                return Poll::Ready(Gated::Closed);
            }
            // Epoch gate AND the synchronous ask construction/first poll in
            // ONE health critical section: a peer `reset_generation` (its own
            // selector lock, then this health mutex) serializes against it,
            // so no ask can start across a reset boundary of ANY selector
            // sharing the budget. The health guard is released before
            // returning; only synchronous code runs under it — no
            // `AttemptClient` re-enters the health mutex — and no lock is
            // ever held across an `.await`. Lock order stays shared -> health.
            // Deadline enforcement shares the same critical section: neither
            // the gate check nor an ask poll may run (let alone start a
            // client future) once either deadline has elapsed on the live
            // injected clock. Batch expiry outranks the pure attempt deadline
            // (ties included), and neither is ever charged against endpoint
            // health.
            let polled = shared.health.if_epoch(generation, |_health| {
                let gate_now = selector.clock.now_ms();
                if gate_now >= batch_deadline {
                    return Poll::Ready(Gated::BatchDeadline);
                }
                if gate_now >= attempt_deadline {
                    // Attempt deadline observed after locking the shared
                    // mutex: classify by whether the network attempt has
                    // already started. A started ask is an endpoint
                    // (attempt) timeout — delivered as a `Deadline` wire
                    // error so it is charged against upstream health and
                    // reports `Step::AttemptTimeout`; before any start it
                    // is a pre-network admission timeout with no health
                    // charge. (The timer branch classifies identically via
                    // the `ask_started` flag.)
                    if ask_started.load(Ordering::SeqCst) {
                        return Poll::Ready(Gated::Answer(Err(WireError::Deadline)));
                    }
                    return Poll::Ready(Gated::AdmissionTimeout);
                }
                if gated_ask.is_none() {
                    gated_ask = Some(selector.client.ask(endpoint, name, limits.clone()));
                    ask_started.store(true, Ordering::SeqCst);
                }
                // The closure's return type is the whole `Poll<Gated>`: map
                // the inner ask poll into `Answer`/`Pending` HERE, so the
                // `if_epoch` result and the outer match share one type.
                match gated_ask
                    .as_mut()
                    .expect("gate constructed the ask future")
                    .as_mut()
                    .poll(cx)
                {
                    Poll::Ready(result) => Poll::Ready(Gated::Answer(result)),
                    Poll::Pending => Poll::Pending,
                }
            });
            match polled {
                None => Poll::Ready(Gated::Closed),
                Some(gated) => gated,
            }
        }) => gated,
    };
    let mut result = match gated {
        Gated::Closed => return Step::Halted(Outcome::Closed),
        // Pre-network halts: batch expiry is a drive-level Deadline and an
        // admission timeout records no upstream failure; both skip the
        // endpoint result path, releasing the permits first.
        Gated::BatchDeadline => {
            drop(process_permit);
            drop(name_permit);
            return Step::Halted(Outcome::Deadline);
        }
        Gated::AdmissionTimeout => {
            drop(process_permit);
            drop(name_permit);
            return Step::AdmissionTimeout;
        }
        Gated::Answer(result) => result,
    };
    // Permits released before any record/lock work.
    drop(process_permit);
    drop(name_permit);
    let shared = selector.shared.lock().expect("selector mutex poisoned");
    if shared.closed {
        return Step::Halted(Outcome::Closed);
    }
    let finished = selector.clock.now_ms();
    // Absolute re-checks AFTER the network returns, in fixed precedence:
    // shutdown (already checked above), batch expiry (never health-charged,
    // ties included), then the pure attempt deadline. Any response whose
    // finish time reaches either boundary cannot verify; an immediate or
    // delayed fake answer arriving exactly at a boundary is rejected.
    if finished >= batch_deadline {
        return Step::Halted(Outcome::Deadline);
    }
    if finished >= attempt_deadline {
        result = Err(WireError::Deadline);
    }
    match result {
        Ok(set) => {
            // Conditional record: the epoch gate and the mutation share ONE
            // health critical section, so a peer reset between the network
            // return and this lock can never charge the fresh epoch with a
            // pre-reset success.
            if shared
                .health
                .if_epoch(generation, |health| {
                    health.record_success(endpoint.endpoint_key(), finished);
                })
                .is_none()
            {
                return Step::Halted(Outcome::Closed);
            }
            drop(shared);
            drop(probe_guard);
            let mut addresses = set.addresses;
            addresses.sort_unstable();
            addresses.dedup();
            // Absolute expiry from the answer's own TTL, checked/saturating
            // seconds-to-milliseconds arithmetic on the injected clock.
            let expires_at_ms = match u64::from(set.min_ttl).checked_mul(1_000) {
                Some(ms) => finished.saturating_add(ms),
                None => u64::MAX,
            };
            // Empty answers are not witnesses (never witness, never cache);
            // zero TTL still witnesses, but the strict remaining-TTL rule in
            // `agree` means it can never be accepted for reuse or caching.
            if addresses.is_empty() {
                return Step::Failed;
            }
            Step::Witnessed(Witness {
                independence: endpoint.independence_key(),
                addresses,
                expires_at_ms,
            })
        }
        Err(error) => {
            // Same conditional failure path: epoch gate and the charge are
            // one atomic health critical section.
            if shared
                .health
                .if_epoch(generation, |health| {
                    health.record_failure(
                        endpoint.endpoint_key(),
                        endpoint.operator,
                        finished,
                        error,
                    );
                })
                .is_none()
            {
                return Step::Halted(Outcome::Closed);
            }
            drop(shared);
            // On cancellation the guard's Drop calls end_probe(key, token)
            // with no failure recorded.
            drop(probe_guard);
            if matches!(error, WireError::Deadline) {
                Step::AttemptTimeout
            } else {
                Step::Failed
            }
        }
    }
}

// The persisted-cache scenario tests that were housed here (purely to
// respect the per-file line bound) moved to `persist/selector_tests.rs`,
// declared by `preflight/persist/mod.rs` under `#[cfg(test)]`.
