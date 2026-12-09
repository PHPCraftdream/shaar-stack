//! Selector tests: fake attempt client and fake clock only, so no test opens
//! a socket or reads wall-clock timing. This module holds the shared fakes
//! and helpers; the coherent scenario groups live in its submodules.

use std::collections::HashMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use tokio::sync::Notify;
use tokio::sync::watch;

use super::super::transport::{Limits, WireError};
use super::super::wire::AnswerSet;
use super::descriptor::{EndpointDesc, EndpointKind, OperatorId, ProviderId};
use super::engine::{AttemptClient, Clock, Selector};
use super::outcome::{Outcome, VerifiedAddress};

mod cache;
mod deadlines;
mod flight;
mod health;
mod quorum;
mod rotation;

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
        let now = self.now_ms.fetch_add(ms, Ordering::Relaxed) + ms;
        self.ticks.send_replace(now);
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
/// park in-flight attempts without any timing.
struct FakeClient {
    scripts: Mutex<HashMap<u64, Script>>,
    calls: Mutex<Vec<(u64, String, u64)>>,
    /// Owned explicitly so a cloned handle can move into the boxed future
    /// without borrowing `self`.
    gate: Arc<Notify>,
    armed: AtomicBool,
}

impl FakeClient {
    fn new(scripts: Vec<(u64, Script)>) -> Arc<Self> {
        Arc::new(Self {
            scripts: Mutex::new(scripts.into_iter().collect()),
            calls: Mutex::new(Vec::new()),
            gate: Arc::new(Notify::new()),
            armed: AtomicBool::new(false),
        })
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::Relaxed);
    }

    fn release_all(&self) {
        self.armed.store(false, Ordering::Relaxed);
        self.gate.notify_waiters();
    }

    fn call_count(&self) -> usize {
        self.calls.lock().expect("call lock").len()
    }

    fn call_map(&self) -> Vec<(u64, u64)> {
        self.calls
            .lock()
            .expect("call lock")
            .iter()
            .map(|(provider, _, window)| (*provider, *window))
            .collect()
    }

    fn call_providers(&self) -> Vec<u64> {
        self.call_map()
            .into_iter()
            .map(|(provider, _)| provider)
            .collect()
    }

    fn windows(&self) -> Vec<u64> {
        self.call_map()
            .into_iter()
            .map(|(_, window)| window)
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
        self.calls.lock().expect("call lock").push((
            provider,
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
        let armed = self.armed.load(Ordering::Relaxed);
        let gate = Arc::clone(&self.gate);
        Box::pin(async move {
            if armed {
                gate.notified().await;
            }
            match script {
                Script::Answer(addresses, min_ttl) => Ok(AnswerSet { addresses, min_ttl }),
                Script::Fail(error) => Err(error),
            }
        })
    }
}

/// One Dot endpoint with distinct provider, operator, address, and name.
fn endpoint(provider: u64, operator: u64) -> EndpointDesc {
    EndpointDesc {
        provider: ProviderId(provider),
        operator: OperatorId(operator),
        tls_name: format!("p{provider}.example.test"),
        ip: Ipv4Addr::new(10, 0, 0, provider as u8),
        port: 853,
        kind: EndpointKind::Dot,
        region: None,
    }
}

/// A selector with the fake clock, fake client, and the given endpoints.
fn make_selector(
    endpoints: Vec<EndpointDesc>,
    scripts: Vec<(u64, Script)>,
) -> (Selector, Arc<FakeClient>, Arc<FakeClock>) {
    let client = FakeClient::new(scripts);
    let clock = FakeClock::at(0);
    let selector = Selector::with_parts(endpoints, SEED, clock.clone(), client.clone());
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

fn verified(address: [u8; 4], ttl: u32) -> Outcome {
    Outcome::Verified(VerifiedAddress {
        address: Ipv4Addr::from(address),
        ttl_secs: ttl,
    })
}
