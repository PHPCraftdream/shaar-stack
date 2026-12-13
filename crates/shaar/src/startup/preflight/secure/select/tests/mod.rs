//! Selector tests: fake attempt client and fake clock only, so no test opens
//! a socket or reads wall-clock timing. This module holds the shared fakes
//! and helpers; the coherent scenario groups live in its submodules.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use tokio::sync::{Notify, watch};

use super::super::transport::{Limits, WireError};
use super::super::wire::AnswerSet;
use super::descriptor::{EndpointDesc, EndpointKind, OperatorId, ProviderId};
use super::engine::{AttemptClient, Clock, ProcessBudget, Selector};
use super::health::MAX_ENDPOINTS;
use super::outcome::{Outcome, StaleCause, VerifiedAddress};

mod cache;
mod deadlines;
mod flight;
mod health;
mod quorum;
mod rotation;

// The relocated persistence test modules are NOT declared here anymore:
// `persist/selector_tests.rs` and `persist/restore_tests.rs` are declared
// by `preflight/persist/mod.rs` under `#[cfg(test)]`, with the select
// types they exercise visible at exactly `pub(in crate::startup::preflight)`.

// ---------------------------------------------------------------------------
// Deterministic cold-load gate (leaf DNS-CACHE-B2): the blocking loader in
// `load_and_restore` parks HERE while ITS snapshot path is armed, so the
// redacted `Timeout` path is proven without any timing sleep — and the
// gate is TEST-SPECIFIC: keyed to the arming test's unique temporary
// snapshot path, so any concurrent load of a different path proceeds
// immediately (never parked, never a spurious `Timeout`). `hold_if_armed`
// runs on the blocking task; the guard releases the gate on drop so no
// blocking-pool worker leaks. Visibility reaches only the preflight
// subtree (the relocated `persist` test modules arm it).
// ---------------------------------------------------------------------------

pub(in crate::startup::preflight) static COLD_LOAD_GATE: LazyLock<
    Mutex<HashMap<PathBuf, Arc<Notify>>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Called at the top of the blocking cold load (`cfg(test)` only): parks
/// the task ONLY while ITS snapshot path is armed; a path not present in
/// the gate map returns immediately. Lost-wake discipline: the `Notified`
/// is registered (`.enable()`) BEFORE the gate map is re-checked, so a
/// release landing anywhere in between can never be lost. `Notify` is
/// executor-agnostic, so `futures::executor::block_on` is safe here.
pub(in crate::startup::preflight) fn hold_if_armed(snapshot_path: &Path) {
    let notify = {
        let gates = COLD_LOAD_GATE.lock().expect("gate lock");
        match gates.get(snapshot_path) {
            Some(notify) => Arc::clone(notify),
            None => return,
        }
    };
    futures::executor::block_on(async {
        let mut notified = pin!(notify.notified());
        notified.as_mut().enable();
        if COLD_LOAD_GATE
            .lock()
            .expect("gate lock")
            .contains_key(snapshot_path)
        {
            notified.await;
        }
    });
}

/// Arm the cold-load gate for exactly `snapshot_path` (the arming test's
/// unique temporary snapshot path); the returned guard releases it on
/// drop, so the parked blocking worker always wakes (never a leaked pool
/// worker). Loads of any OTHER path never park.
pub(in crate::startup::preflight) fn arm_cold_load_gate(
    snapshot_path: PathBuf,
) -> ColdLoadGateGuard {
    // The path is CLONED before it enters the gate map: the guard owns the
    // original, the map owns the key, and neither borrows the other.
    let gate_key = snapshot_path.clone();
    COLD_LOAD_GATE
        .lock()
        .expect("gate lock")
        .entry(gate_key)
        .or_default();
    ColdLoadGateGuard(snapshot_path)
}

/// Releases only ITS snapshot path's gate entry on drop.
pub(in crate::startup::preflight) struct ColdLoadGateGuard(PathBuf);

impl Drop for ColdLoadGateGuard {
    fn drop(&mut self) {
        let notify = COLD_LOAD_GATE.lock().expect("gate lock").remove(&self.0);
        if let Some(notify) = notify {
            notify.notify_waiters();
        }
    }
}

/// Hang guard: bounds every wrapped test future at 30s so a regression that
/// deadlocks (e.g. a missed Notify release) fails fast instead of hanging
/// the suite. Every `#[tokio::test]` body in these submodules is wrapped in
/// `bounded(async { .. })`.
pub(crate) async fn bounded<F: Future>(fut: F) -> F::Output {
    tokio::time::timeout(std::time::Duration::from_secs(30), fut)
        .await
        .expect("test timed out after 30s")
}

/// The fixed rotation and jitter seed of every test selector.
const SEED: u64 = 0x000A_11CE_5EED;
/// Fake monotonic clock advanced explicitly by the tests; its watch also
/// drives absolute attempt-deadline waits without any wall-clock sleep.
struct FakeClock {
    now_ms: AtomicU64,
    ticks: watch::Sender<u64>,
}

impl FakeClock {
    fn at(now_ms: u64) -> Arc<Self> {
        let (ticks, _) = watch::channel(now_ms);
        Arc::new(Self {
            now_ms: AtomicU64::new(now_ms),
            ticks,
        })
    }

    fn advance(&self, ms: u64) {
        // Saturating: an absurd advance lands at u64::MAX, never overflows
        // (which would panic in debug and silently wrap to 0 in release).
        let mut prev = self.now_ms.load(Ordering::Relaxed);
        let now = loop {
            let next = prev.saturating_add(ms);
            match self.now_ms.compare_exchange_weak(
                prev,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break next,
                Err(actual) => prev = actual,
            }
        };
        // Publish only forward: never let a concurrent slower advance
        // overwrite the watch with an older tick.
        self.ticks.send_if_modified(|watched| {
            if now > *watched {
                *watched = now;
                true
            } else {
                false
            }
        });
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::Relaxed)
    }

    fn sleep_until_ms(&self, deadline_ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let mut ticks = self.ticks.subscribe();
        Box::pin(async move {
            loop {
                if *ticks.borrow_and_update() >= deadline_ms {
                    return;
                }
                if ticks.changed().await.is_err() {
                    return;
                }
            }
        })
    }
}

/// The scripted behavior of one provider's fake attempts.
#[derive(Clone)]
enum Script {
    Answer(Vec<Ipv4Addr>, u32),
    Fail(WireError),
}

fn answer(address: [u8; 4], ttl: u32) -> Script {
    Script::Answer(vec![Ipv4Addr::from(address)], ttl)
}

fn multi_answer(first: Ipv4Addr, second: Ipv4Addr, ttl: u32) -> Script {
    Script::Answer(vec![first, second], ttl)
}

/// Fake attempt client: scripted per provider, optionally gated so tests can
/// park in-flight attempts without any timing — either globally (`arm`) or
/// per provider (`park_provider`) — and counting fully consumed responses.
struct FakeClient {
    scripts: Mutex<HashMap<u64, Script>>,
    /// (provider, operator, name, attempt-window millis) of every invocation.
    calls: Mutex<Vec<(u64, u64, String, u64)>>,
    /// Owned explicitly so a cloned handle can move into the boxed future
    /// without borrowing `self`.
    gate: Arc<Notify>,
    /// Shared (not just owned) so the boxed future can re-check the flag
    /// AFTER its waiter registration, closing the lost-wake window of
    /// `notify_waiters` (which only reaches already-registered waiters).
    armed: Arc<AtomicBool>,
    /// Providers individually parked on their own gate.
    parked: Arc<Mutex<HashSet<u64>>>,
    provider_gates: Mutex<HashMap<u64, Arc<Notify>>>,
    /// Fully consumed (returned) fake responses.
    completed: Arc<AtomicUsize>,
}

impl FakeClient {
    fn new(scripts: Vec<(u64, Script)>) -> Arc<Self> {
        Arc::new(Self {
            scripts: Mutex::new(scripts.into_iter().collect()),
            calls: Mutex::new(Vec::new()),
            gate: Arc::new(Notify::new()),
            armed: Arc::new(AtomicBool::new(false)),
            parked: Arc::new(Mutex::new(HashSet::new())),
            provider_gates: Mutex::new(HashMap::new()),
            completed: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn set_script(&self, provider: u64, script: Script) {
        self.scripts
            .lock()
            .expect("script lock")
            .insert(provider, script);
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::Relaxed);
    }

    fn release_all(&self) {
        self.armed.store(false, Ordering::Relaxed);
        self.gate.notify_waiters();
    }

    /// Park every future attempt of one provider on its own gate until
    /// `release_provider`. Call before spawning the resolve.
    fn park_provider(&self, provider: u64) {
        self.parked.lock().expect("park lock").insert(provider);
        self.provider_gates
            .lock()
            .expect("gate lock")
            .entry(provider)
            .or_default();
    }

    /// Release one parked provider; a no-op when it was never parked.
    fn release_provider(&self, provider: u64) {
        let gate = {
            let mut gates = self.provider_gates.lock().expect("gate lock");
            let mut parked = self.parked.lock().expect("park lock");
            parked.remove(&provider);
            gates.remove(&provider)
        };
        if let Some(gate) = gate {
            gate.notify_waiters();
        }
    }

    fn completed_count(&self) -> usize {
        self.completed.load(Ordering::Relaxed)
    }

    fn call_count(&self) -> usize {
        self.calls.lock().expect("call lock").len()
    }

    fn call_map(&self) -> Vec<(u64, u64, String, u64)> {
        self.calls.lock().expect("call lock").clone()
    }

    /// (provider, operator) of every invocation, in call order.
    fn call_pairs(&self) -> Vec<(u64, u64)> {
        self.call_map()
            .into_iter()
            .map(|(provider, operator, _, _)| (provider, operator))
            .collect()
    }

    /// (provider, operator, name) of every invocation, in call order.
    fn call_log(&self) -> Vec<(u64, u64, String)> {
        self.call_map()
            .into_iter()
            .map(|(provider, operator, name, _)| (provider, operator, name))
            .collect()
    }

    fn call_providers(&self) -> Vec<u64> {
        self.call_map()
            .into_iter()
            .map(|(provider, _, _, _)| provider)
            .collect()
    }

    fn windows(&self) -> Vec<u64> {
        self.call_map()
            .into_iter()
            .map(|(_, _, _, window)| window)
            .collect()
    }
}

impl AttemptClient for FakeClient {
    fn ask(
        &self,
        endpoint: &EndpointDesc,
        name: &str,
        limits: Limits,
    ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>> {
        let provider = endpoint.provider.0;
        let operator = endpoint.operator.0;
        self.calls.lock().expect("call lock").push((
            provider,
            operator,
            name.to_owned(),
            u64::try_from(limits.attempt.as_millis()).unwrap_or(u64::MAX),
        ));
        let script = self
            .scripts
            .lock()
            .expect("script lock")
            .get(&provider)
            .cloned();
        let script = script.unwrap_or(Script::Fail(WireError::Connect));
        let provider_gate = self
            .provider_gates
            .lock()
            .expect("gate lock")
            .get(&provider)
            .cloned();
        let armed = Arc::clone(&self.armed);
        let parked_set = Arc::clone(&self.parked);
        let gate = Arc::clone(&self.gate);
        let completed = Arc::clone(&self.completed);
        Box::pin(async move {
            // Lost-wake discipline: pin both notified futures and REGISTER
            // them with `enable()` BEFORE re-checking the release flags.
            // `notify_waiters` wakes only already-registered waiters, and a
            // `Notified` is not registered until its first poll, so a release
            // landing between the flag check and the first poll would be lost.
            // `enable()` completes registration synchronously; after that the
            // flag re-check inside the same critical window either sees the
            // release (no await) or the waiter is guaranteed to be woken.
            let mut global_notified = pin!(gate.notified());
            if let Some(provider_gate) = provider_gate {
                let mut provider_notified = pin!(provider_gate.notified());
                provider_notified.as_mut().enable();
                if parked_set.lock().expect("park lock").contains(&provider) {
                    provider_notified.await;
                }
            }
            global_notified.as_mut().enable();
            if armed.load(Ordering::Relaxed) {
                global_notified.await;
            }
            let result = match script {
                Script::Answer(addresses, min_ttl) => Ok(AnswerSet { addresses, min_ttl }),
                Script::Fail(error) => Err(error),
            };
            completed.fetch_add(1, Ordering::Relaxed);
            result
        })
    }
}

/// One Dot endpoint with distinct provider, operator, address, and name.
fn endpoint(provider: u64, operator: u64) -> EndpointDesc {
    EndpointDesc {
        provider: ProviderId(provider),
        operator: OperatorId(operator),
        tls_name: format!("p{provider}.test"),
        ip: Ipv4Addr::new(10, (provider >> 8) as u8, provider as u8, 0),
        port: 853,
        kind: EndpointKind::Dot,
        region: None,
    }
}

fn shared_process_budget() -> ProcessBudget {
    ProcessBudget::new()
}

/// A selector with the fake clock, fake client, and an isolated attempt budget.
fn make_selector(
    endpoints: Vec<EndpointDesc>,
    scripts: Vec<(u64, Script)>,
) -> (Selector, Arc<FakeClient>, Arc<FakeClock>) {
    make_selector_with_budget(endpoints, scripts, shared_process_budget())
}

fn make_selector_with_budget(
    endpoints: Vec<EndpointDesc>,
    scripts: Vec<(u64, Script)>,
    budget: ProcessBudget,
) -> (Selector, Arc<FakeClient>, Arc<FakeClock>) {
    make_selector_with_seed(endpoints, scripts, SEED, budget)
}

/// A selector with an explicit rotation/jitter seed (rotation tests derive
/// their expected offsets from it) and an isolated process budget.
fn make_selector_with_seed(
    endpoints: Vec<EndpointDesc>,
    scripts: Vec<(u64, Script)>,
    seed: u64,
    budget: ProcessBudget,
) -> (Selector, Arc<FakeClient>, Arc<FakeClock>) {
    let client = FakeClient::new(scripts);
    let clock = FakeClock::at(0);
    let selector = Selector::with_parts_and_process_budget(
        endpoints,
        seed,
        clock.clone(),
        client.clone(),
        budget,
    );
    (selector, client, clock)
}

/// Yield until the fake client has recorded `target` calls.
async fn until_calls(client: &Arc<FakeClient>, target: usize) {
    for _ in 0..500 {
        if client.call_count() >= target {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("fake client never reached {target} calls");
}

/// Let freshly spawned tasks reach their first suspension points.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// Yield until the fake client has fully consumed `target` responses.
async fn until_completed(client: &Arc<FakeClient>, target: usize) {
    for _ in 0..500 {
        if client.completed_count() >= target {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("fake client never completed {target} responses");
}

fn stale(address: [u8; 4], age_secs: u64, cause: StaleCause) -> Outcome {
    // Build the expected value DIRECTLY so assertions pin each typed field
    // independently of the production `Outcome::stale_if_error` constructor.
    Outcome::StaleIfError {
        address: Ipv4Addr::from(address),
        age_secs,
        cause,
    }
}

fn verified(address: [u8; 4], ttl: u32) -> Outcome {
    Outcome::Verified(VerifiedAddress {
        address: Ipv4Addr::from(address),
        ttl_secs: ttl,
    })
}
