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

/// Persisted-cache scenario tests (leaf DNS-CACHE-B2) at the ENGINE level.
/// (Housed here — not next to `work.rs`'s restore/export entry points —
/// purely to respect the per-file line bound; the `AnswerCache`-level
/// reload/export unit tests live next to the cache in `select/cache.rs`.)
/// The restored snapshot IS
/// the selector's own cache: reloaded hits answer with ZERO upstream
/// attempts and an exact age-preserving TTL, and the restored stale
/// fallback flows through the B1 `PendingStale` path with its ORIGINAL
/// agreement age (admission is never bypassed). No sleeps: the clock and
/// scripts are deterministic. (The save/reload round trip through the real
/// document and file is covered at the adapter level in
/// `select/tests/cache.rs`.)
#[cfg(test)]
mod persisted_cache_tests {
    use std::collections::HashMap;
    use std::future::Future;
    use std::net::Ipv4Addr;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    // SELECT-level siblings: three `super::` hops from this nested module.
    use super::super::super::descriptor::{EndpointDesc, EndpointKind, OperatorId, ProviderId};
    use super::super::super::outcome::{Outcome, StaleCause, VerifiedAddress};
    // SECURE-level cousins: four `super::` hops from this nested module.
    use super::super::super::super::transport::{Limits, WireError};
    use super::super::super::super::wire::AnswerSet;
    use super::super::{AttemptClient, Clock, Selector};

    /// Fixed Unix-millisecond "now" for every rebase in these tests.
    const UNIX_NOW: u64 = 1_700_000_000_000;
    const DAY_MS: u64 = 24 * 60 * 60 * 1_000;

    /// Scripted clock: a fixed value mutated explicitly by the tests; a
    /// sleep deadline at or before now fires immediately, a later one
    /// stays pending (so it never preempts a ready scripted answer).
    struct StepClock(AtomicU64);

    impl StepClock {
        fn at(ms: u64) -> Arc<Self> {
            Arc::new(Self(AtomicU64::new(ms)))
        }
    }

    impl Clock for StepClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }

        fn sleep_until_ms(
            &self,
            deadline_ms: u64,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            if self.now_ms() >= deadline_ms {
                Box::pin(std::future::ready(()))
            } else {
                Box::pin(std::future::pending())
            }
        }
    }

    /// Scripted per-provider client counting every invocation — the
    /// zero-attempt oracle of the reload test.
    struct ScriptedClient {
        answers: HashMap<u64, Result<Vec<Ipv4Addr>, WireError>>,
        calls: AtomicU64,
    }

    impl ScriptedClient {
        fn new(scripts: Vec<(u64, Result<Vec<Ipv4Addr>, WireError>)>) -> Arc<Self> {
            Arc::new(Self {
                answers: scripts.into_iter().collect(),
                calls: AtomicU64::new(0),
            })
        }

        fn call_count(&self) -> u64 {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl AttemptClient for ScriptedClient {
        fn ask(
            &self,
            endpoint: &EndpointDesc,
            _name: &str,
            _limits: Limits,
        ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let scripted = self.answers.get(&endpoint.provider.0).cloned();
            Box::pin(async move {
                match scripted {
                    Some(Ok(addresses)) => Ok(AnswerSet {
                        addresses,
                        min_ttl: 60,
                    }),
                    Some(Err(error)) => Err(error),
                    None => Err(WireError::Connect),
                }
            })
        }
    }

    /// Distinct /24 networks per provider, so the pair is independent.
    fn endpoint(provider: u64) -> EndpointDesc {
        EndpointDesc {
            provider: ProviderId(provider),
            operator: OperatorId(provider),
            tls_name: format!("p{provider}.test"),
            ip: Ipv4Addr::new(10, 0, provider as u8, 0),
            port: 853,
            kind: EndpointKind::Dot,
            region: None,
        }
    }

    fn selector_with(
        scripts: Vec<(u64, Result<Vec<Ipv4Addr>, WireError>)>,
        clock: Arc<StepClock>,
    ) -> (Selector, Arc<ScriptedClient>) {
        let client = ScriptedClient::new(scripts);
        let selector = Selector::with_parts(
            vec![endpoint(1), endpoint(2)],
            0x000A_11CE_5EED,
            clock,
            client.clone(),
        );
        (selector, client)
    }

    /// An entry agreed `age_ms` before the fixed Unix now.
    fn fresh_entry(address: Ipv4Addr, age_ms: u64) -> (String, Ipv4Addr, u64) {
        ("a.test".to_owned(), address, UNIX_NOW - age_ms)
    }
    async fn resolved(selector: &Selector) -> Outcome {
        tokio::time::timeout(Duration::from_secs(30), async {
            selector.resolve("a.test".into(), None).await
        })
        .await
        .expect("test timed out")
    }

    #[tokio::test]
    async fn restored_snapshot_answers_a_fresh_hit_with_zero_attempts_and_exact_ttl() {
        let clock = StepClock::at(1_000_000);
        let address = Ipv4Addr::new(5, 5, 5, 5);
        let (selector, client) = selector_with(
            vec![(1, Ok(vec![address])), (2, Ok(vec![address]))],
            clock.clone(),
        );
        // Agreed one second ago in the Unix domain (second granularity).
        selector.restore_persisted(vec![fresh_entry(address, 1_000)], UNIX_NOW);
        // The exact TTL oracle proves the AGE-PRESERVING rebase: agreed
        // 1_000 ms before now, so the reloaded capped DNS TTL countdown is
        // 300 - 1 = 299 (a wall-clock re-stamp would report 300).
        assert_eq!(
            resolved(&selector).await,
            Outcome::Verified(VerifiedAddress {
                address,
                ttl_secs: 299,
            })
        );
        // Zero upstream attempts: the snapshot IS the selector cache.
        assert_eq!(client.call_count(), 0);
    }

    #[tokio::test]
    async fn restored_stale_serves_through_b1_with_its_original_age() {
        // Agreement 20 days ago, refresh attempts fail: the B1 stale path
        // must publish the persisted address with the ORIGINAL age (a
        // wall-clock re-stamp would make the entry look fresh again and
        // this exact age would collapse to ~0).
        let clock = StepClock::at(40 * DAY_MS);
        let address = Ipv4Addr::new(5, 5, 5, 5);
        let (selector, client) = selector_with(
            vec![(1, Err(WireError::Connect)), (2, Err(WireError::Connect))],
            clock.clone(),
        );
        selector.restore_persisted(vec![fresh_entry(address, 20 * DAY_MS)], UNIX_NOW);
        assert_eq!(
            resolved(&selector).await,
            Outcome::StaleIfError {
                address,
                age_secs: 20 * 24 * 60 * 60,
                cause: StaleCause::NoQuorum,
            }
        );
        // Admission was never bypassed: both refresh attempts ran.
        assert_eq!(client.call_count(), 2);
    }

    // Signed-agreement tests (leaf DNS-CACHE-B2): the engine cache stores
    // each agreement as a SIGNED i128 coordinate against the injected clock,
    // so an imported entry older than the clock's zero keeps its TRUE age
    // (never clamped to zero), while ordinary live behavior is unchanged.

    #[tokio::test]
    async fn imported_31_day_age_at_zero_uptime_is_neither_fresh_nor_stale() {
        // Engine uptime is 0 and the imported agreement is 31 days old: the
        // signed coordinate is NEGATIVE (31 days before the clock's zero).
        // The old clamping rebase would have collapsed the age to 0 and the
        // stale gate would have served it as "fresh-looking" stale data;
        // with the signed coordinate the entry is one week past fresh AND
        // one day past the 30-day stale cutoff, so the resolve reports the
        // plain refresh failure.
        let clock = StepClock::at(0);
        let address = Ipv4Addr::new(5, 5, 5, 5);
        let (selector, client) = selector_with(
            vec![(1, Err(WireError::Connect)), (2, Err(WireError::Connect))],
            clock.clone(),
        );
        selector.restore_persisted(vec![fresh_entry(address, 31 * DAY_MS)], UNIX_NOW);
        let outcome = resolved(&selector).await;
        assert_ne!(
            outcome,
            Outcome::Verified(VerifiedAddress {
                address,
                ttl_secs: 0
            })
        );
        assert_ne!(
            outcome,
            Outcome::StaleIfError {
                address,
                age_secs: 0,
                cause: StaleCause::NoQuorum,
            }
        );
        assert_eq!(outcome, Outcome::NoQuorum);
        // Admission was never bypassed: the refresh pair ran.
        assert_eq!(client.call_count(), 2);
    }

    #[tokio::test]
    async fn imported_8_day_age_stales_through_b1_with_its_original_age() {
        // Same negative-coordinate import, 8 days old: inside the 30-day
        // stale cutoff, so the B1 publication gate serves the address with
        // its ORIGINAL age — not the clamped-to-zero age of a saturating
        // rebase.
        let clock = StepClock::at(0);
        let address = Ipv4Addr::new(5, 5, 5, 5);
        let (selector, client) = selector_with(
            vec![(1, Err(WireError::Connect)), (2, Err(WireError::Connect))],
            clock.clone(),
        );
        selector.restore_persisted(vec![fresh_entry(address, 8 * DAY_MS)], UNIX_NOW);
        assert_eq!(
            resolved(&selector).await,
            Outcome::StaleIfError {
                address,
                age_secs: 8 * 24 * 60 * 60,
                cause: StaleCause::NoQuorum,
            }
        );
        assert_eq!(client.call_count(), 2);
    }

    #[tokio::test]
    async fn imported_3_day_age_is_a_fresh_hit_with_zero_attempts() {
        // A 3-day-old import at uptime 0 is a fresh hit: the signed
        // coordinate makes the age exactly 3 days (not 0), so the fresh
        // window stands and the reported DNS TTL countdown is the restarted
        // capped maximum already elapsed (0 whole seconds remain).
        let clock = StepClock::at(0);
        let address = Ipv4Addr::new(5, 5, 5, 5);
        let (selector, client) = selector_with(
            vec![(1, Ok(vec![address])), (2, Ok(vec![address]))],
            clock.clone(),
        );
        selector.restore_persisted(vec![fresh_entry(address, 3 * DAY_MS)], UNIX_NOW);
        assert_eq!(
            resolved(&selector).await,
            Outcome::Verified(VerifiedAddress {
                address,
                ttl_secs: 0,
            })
        );
        assert_eq!(client.call_count(), 0);
    }

    #[tokio::test]
    async fn reexport_writes_the_original_agreement_seconds() {
        // Exact inverse of the signed rebase: an entry imported at uptime 0
        // exports back to its ORIGINAL Unix agreement seconds — including a
        // 31-day-old entry whose signed ENGINE coordinate is negative; a
        // clamped rebase would have re-exported `unix_now` instead.
        let clock = StepClock::at(0);
        let address = Ipv4Addr::new(5, 5, 5, 5);
        for age_ms in [8 * DAY_MS, 31 * DAY_MS] {
            let (selector, _client) = selector_with(vec![], clock.clone());
            selector.restore_persisted(vec![fresh_entry(address, age_ms)], UNIX_NOW);
            assert_eq!(
                selector.export_persisted(UNIX_NOW),
                vec![("a.test".to_owned(), address, UNIX_NOW - age_ms)]
            );
        }
    }
}
