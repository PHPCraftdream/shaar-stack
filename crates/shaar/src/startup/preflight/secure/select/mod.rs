//! Resolver selection over catalog encrypted endpoints (leaf DNS-SELECT-1).
//!
//! The selector takes stable catalog descriptors and resolves one name by at
//! most three encrypted A attempts within one absolute batch deadline: the
//! first two start concurrently from the attempt windows that cover their own
//! admission, and an address is verified only when two answers whose
//! witnesses differ in both operator and provider agree on it. Failures cool
//! endpoints down with jittered exponential backoff, HTTP 429 cools the
//! operator down across roles through the cloneable shared state, and
//! certificate or scope violations make an endpoint ineligible for the
//! process. Agreed positives are cached with the smaller agreeing TTL capped
//! at five minutes; cache and health reset on a network-generation bump.
//! Equal names single-flight, and the outcome is a redacted bounded value
//! with no names, keys, or upstream text. Catalog composition and preflight
//! wiring are later leaves; the verified bootstrap adapter at the end of this
//! file is the only externally visible surface (a crate-private re-export).
//!
//! The parent module already allows dead code for this not-yet-wired layer.

mod cache;
pub(super) mod descriptor;
mod engine;
mod health;
mod outcome;

#[cfg(test)]
mod tests;

// ---------------------------------------------------------------------------
// Verified bootstrap adapter (leaf DNS-A2)
//
// Narrow adapter between the preflight bootstrap resolution and the private
// selector: it owns the only production construction of a verified
// `Selector`, maps the redacted `Outcome` classes onto one bounded failure
// enum, and exposes no selector type. One process-wide resolver is built once
// from the embedded catalog; catalog rejection is the `InvalidCatalog` class.
// ---------------------------------------------------------------------------

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

use super::catalog;
use engine::Selector;
use outcome::Outcome;

/// Fixed rotation/jitter seed of the process-wide verified selector; the
/// selector shares its attempt budget and health state through one
/// process-wide budget regardless of this value.
const SEED: u64 = 0;

/// Bounded verified-resolution failure class; the public typed payload of
/// `StartupError::BootstrapDns`. `Display` and `Debug` render only the class:
/// no host name, address, or upstream text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BootstrapDnsFailure {
    /// Every catalog endpoint is ineligible or cooling down.
    NoEligibleOperators,
    /// The absolute selection deadline elapsed first.
    Deadline,
    /// Attempts ran but no independent pair agreed.
    NoQuorum,
    /// The process-wide attempt or flight bound rejected the resolve.
    Overloaded,
    /// The shared selector state is closed.
    Closed,
    /// The configured host name is not a valid query name.
    InvalidName,
    /// The embedded resolver catalog is rejected.
    InvalidCatalog,
}

impl fmt::Display for BootstrapDnsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NoEligibleOperators => "no eligible resolvers",
            Self::Deadline => "selection deadline elapsed",
            Self::NoQuorum => "no independent agreement",
            Self::Overloaded => "selection bound exceeded",
            Self::Closed => "selector closed",
            Self::InvalidName => "invalid host name",
            Self::InvalidCatalog => "invalid resolver catalog",
        };
        write!(f, "verified bootstrap DNS: {text}")
    }
}

impl fmt::Debug for BootstrapDnsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted, identical to Display: no host, address, or upstream text.
        fmt::Display::fmt(self, f)
    }
}

/// Maps one selector outcome onto the bounded failure class; the address
/// outcomes are consumed by [`VerifiedResolver::resolve`] before this runs.
fn failure_class(outcome: Outcome) -> BootstrapDnsFailure {
    match outcome {
        Outcome::NoEligibleOperators => BootstrapDnsFailure::NoEligibleOperators,
        Outcome::Deadline => BootstrapDnsFailure::Deadline,
        Outcome::NoQuorum => BootstrapDnsFailure::NoQuorum,
        Outcome::Overloaded => BootstrapDnsFailure::Overloaded,
        Outcome::Closed => BootstrapDnsFailure::Closed,
        Outcome::InvalidName => BootstrapDnsFailure::InvalidName,
        Outcome::Verified(_) | Outcome::StaleIfError { .. } | Outcome::PendingStale { .. } => {
            unreachable!("address outcomes are handled by `resolve` before the mapping")
        }
    }
}

/// The one process-wide verified resolver, built once from the embedded
/// catalog; a rejected catalog is a permanent `InvalidCatalog` failure.
static RESOLVER: OnceLock<Result<VerifiedResolver, BootstrapDnsFailure>> = OnceLock::new();

/// The verified bootstrap resolver over the embedded encrypted catalog.
pub(crate) struct VerifiedResolver {
    selector: Selector,
}

/// Build (once) and return the process-wide verified resolver.
pub(crate) fn verified_resolver() -> Result<&'static VerifiedResolver, BootstrapDnsFailure> {
    RESOLVER
        .get_or_init(|| {
            let catalog = catalog::embedded().map_err(|_| BootstrapDnsFailure::InvalidCatalog)?;
            Ok(VerifiedResolver {
                selector: Selector::new(catalog.descriptors.clone(), SEED),
            })
        })
        .as_ref()
        .map_err(|error| *error)
}

impl VerifiedResolver {
    /// Resolve one host name to an agreed IPv4 address or a bounded failure
    /// class. cancel-safe: YES — dropping the future releases the flight and
    /// its permits; a later call starts a fresh registration.
    pub(crate) async fn resolve(&self, name: &str) -> Result<Ipv4Addr, BootstrapDnsFailure> {
        match self.selector.resolve(name.to_owned(), None).await {
            Outcome::Verified(verified) => Ok(verified.address),
            Outcome::StaleIfError { address, .. } => Ok(address),
            outcome => Err(failure_class(outcome)),
        }
    }
}

#[cfg(test)]
impl VerifiedResolver {
    /// Test-only assembly (leaf DNS-A3 campaign): a resolver over
    /// caller-built endpoints; never a production construction path.
    pub(in crate::startup::preflight::secure) fn for_test(selector: Selector) -> Self {
        Self { selector }
    }
}

/// cfg(test) helper of the A3 campaign: builds a verified resolver over the
/// given endpoints whose real transport attempts trust only the per-endpoint
/// root stores handed in here (the campaign fixtures' own throwaway CAs).
/// The selector runs with its own isolated process budget, so campaign
/// attempts never touch production health or the shared budget.
#[cfg(test)]
pub(in crate::startup::preflight::secure) fn a3_resolver_for_test(
    endpoints: Vec<descriptor::EndpointDesc>,
    roots_by_endpoint: std::collections::HashMap<(Ipv4Addr, u16), rustls::RootCertStore>,
) -> VerifiedResolver {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    use super::transport::{Limits, WireError, ask_a};
    use super::wire::AnswerSet;
    use engine::{AttemptClient, SystemClock};

    /// Real transport attempts whose TLS trust roots are the campaign
    /// fixtures' own CAs; production roots are never consulted.
    struct RootedAttempts {
        roots_by_endpoint: std::collections::HashMap<(Ipv4Addr, u16), rustls::RootCertStore>,
    }

    impl AttemptClient for RootedAttempts {
        fn ask(
            &self,
            endpoint: &descriptor::EndpointDesc,
            name: &str,
            mut limits: Limits,
        ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>> {
            let key = (endpoint.ip, endpoint.port);
            let roots = match self.roots_by_endpoint.get(&key) {
                Some(roots) => roots.clone(),
                None => {
                    // Fail closed: an endpoint without its explicitly
                    // supplied throwaway test root never attempts a
                    // connection and never falls back to the bundled
                    // production roots.
                    return Box::pin(async { Err(WireError::Identity) });
                }
            };
            limits.extra_roots = Some(roots);
            let resolver = endpoint.resolver();
            let name = name.to_owned();
            Box::pin(async move { ask_a(&resolver, &name, &limits).await })
        }
    }

    let client: Arc<dyn AttemptClient> = Arc::new(RootedAttempts { roots_by_endpoint });
    let selector = Selector::with_parts(endpoints, SEED, Arc::new(SystemClock::new()), client);
    VerifiedResolver::for_test(selector)
}

#[cfg(test)]
mod verified_tests {
    use std::future::Future;
    use std::net::Ipv4Addr;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use futures::task::noop_waker;

    use super::super::transport::{Limits, WireError};
    use super::super::wire::AnswerSet;
    use super::descriptor::{EndpointDesc, EndpointKind, OperatorId, ProviderId};
    use super::engine::{AttemptClient, Clock, Selector};
    use super::*;

    /// Fake attempt client: every attempt fails to connect, so no socket is
    /// opened.
    struct FailingClient;

    impl AttemptClient for FailingClient {
        fn ask(
            &self,
            _endpoint: &EndpointDesc,
            _name: &str,
            _limits: Limits,
        ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>> {
            Box::pin(async { Err(WireError::Connect) })
        }
    }

    /// Clock frozen at zero; cooldown bookkeeping stays deterministic.
    struct FrozenClock;

    impl Clock for FrozenClock {
        fn now_ms(&self) -> u64 {
            0
        }

        fn sleep_until_ms(
            &self,
            deadline_ms: u64,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            // Mirror the suite's fake clock: a deadline at or before the
            // frozen now (0) fires immediately, a later window stays pending.
            // The attempt `tokio::select!` is `biased` and checks the sleep
            // BEFORE the semaphore permit, so an always-ready sleep would
            // expire every window before `GatedClient::ask` is ever called;
            // a pending window lets the ready permit branch proceed.
            if deadline_ms == 0 {
                Box::pin(std::future::ready(()))
            } else {
                Box::pin(std::future::pending())
            }
        }
    }

    /// One DoT endpoint with distinct provider, operator, address, and name.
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

    /// A DoH endpoint with the same provider: never an independent witness.
    fn doh_alias(provider: u64, operator: u64) -> EndpointDesc {
        let mut endpoint = endpoint(provider, operator);
        endpoint.kind = EndpointKind::Doh {
            path: "/dns-query".to_owned(),
        };
        endpoint
    }

    /// A resolver over injected endpoints, client, and clock (test only).
    fn resolver_with(
        endpoints: Vec<EndpointDesc>,
        client: Arc<dyn AttemptClient>,
    ) -> VerifiedResolver {
        let selector = Selector::with_parts(endpoints, SEED, Arc::new(FrozenClock), client);
        VerifiedResolver { selector }
    }

    /// Fake attempt client whose attempts park on an in-memory gate (no
    /// Notify, no timing): a closed gate means the future returned by `ask`
    /// stays pending forever; an open gate answers immediately with one
    /// fixed, agreeing address. The call count drives every deterministic
    /// poll loop. The gate is an owned `Arc` clone inside each future (the
    /// trait's boxed future is `'static`, so nothing may borrow `self`).
    struct GatedClient {
        gate_open: Arc<AtomicBool>,
        calls: AtomicUsize,
    }

    impl GatedClient {
        fn calls(&self) -> usize {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl AttemptClient for GatedClient {
        fn ask(
            &self,
            _endpoint: &EndpointDesc,
            _name: &str,
            _limits: Limits,
        ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let gate_open = Arc::clone(&self.gate_open);
            Box::pin(async move {
                if !gate_open.load(Ordering::Relaxed) {
                    std::future::pending::<()>().await;
                }
                Ok(AnswerSet {
                    addresses: vec![Ipv4Addr::new(192, 0, 2, 7)],
                    min_ttl: 60,
                })
            })
        }
    }

    #[tokio::test]
    async fn dropping_a_parked_resolution_releases_the_flight_for_fresh_work() {
        let gate = Arc::new(AtomicBool::new(false));
        let client = Arc::new(GatedClient {
            gate_open: Arc::clone(&gate),
            calls: AtomicUsize::new(0),
        });
        // Two independent providers so the released resolve can actually agree.
        let resolver = resolver_with(vec![endpoint(1, 1), endpoint(2, 2)], client.clone());
        let mut parked = Box::pin(resolver.resolve("one.test"));

        // Park deterministically: poll with a no-op waker until at least one
        // attempt has registered inside the closed gate. No sleeps, no clocks.
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut registered = 0usize;
        for _ in 0..200 {
            if let Poll::Ready(outcome) = parked.as_mut().poll(&mut cx) {
                panic!("resolved while the gate was closed: {outcome:?}");
            }
            registered = client.calls();
            if registered >= 1 {
                break;
            }
        }
        assert!(registered >= 1, "no attempt registered before the drop");
        let calls_at_drop = client.calls();

        // THE MUTATION UNDER TEST: dropping the resolution future must drop
        // its in-flight attempt and its flight registration.
        drop(parked);

        // Open the gate. If the flight had survived the drop, this same-name
        // resolve would park as a waiter on the parked flight forever; only
        // a fresh registration can complete. The 30 s bound is a hang guard
        // (matching the selector suite), never a timing oracle.
        client.gate_open.store(true, Ordering::Relaxed);
        let address = tokio::time::timeout(Duration::from_secs(30), resolver.resolve("one.test"))
            .await
            .expect("the released resolve hung, so the flight was not dropped")
            .unwrap();
        assert_eq!(address, Ipv4Addr::new(192, 0, 2, 7));
        assert!(
            client.calls() > calls_at_drop,
            "fresh attempts must be registered, not joined to the old flight"
        );
    }

    #[tokio::test]
    async fn transport_aliases_of_one_provider_never_agree_and_map_to_no_quorum() {
        // Mirrors the selector quorum oracle: two endpoint keys of one
        // provider are not independent, so no attempt runs and the resolve
        // fails with `NoQuorum` — the adapter's typed class, zero sockets.
        let resolver = resolver_with(
            vec![endpoint(1, 1), doh_alias(1, 2)],
            Arc::new(FailingClient),
        );
        let error = resolver.resolve("one.test").await.unwrap_err();
        assert_eq!(error, BootstrapDnsFailure::NoQuorum);
    }

    #[tokio::test]
    async fn invalid_names_map_to_the_typed_class_without_any_attempt() {
        let resolver = resolver_with(vec![endpoint(1, 1)], Arc::new(FailingClient));
        let error = resolver.resolve("not a name").await.unwrap_err();
        assert_eq!(error, BootstrapDnsFailure::InvalidName);
    }

    #[test]
    fn the_failure_class_rendering_names_the_class_only() {
        let classes = [
            BootstrapDnsFailure::NoQuorum,
            BootstrapDnsFailure::InvalidCatalog,
        ];
        for class in classes {
            let shown = class.to_string();
            assert!(shown.starts_with("verified bootstrap DNS: "), "{shown}");
            let debug = format!("{class:?}");
            assert_eq!(debug, shown);
        }
        assert!(
            !BootstrapDnsFailure::NoQuorum
                .to_string()
                .contains("p1.test")
        );
    }
}
