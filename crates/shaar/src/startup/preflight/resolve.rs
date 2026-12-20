//! One bounded resolution of the Mainline bootstrap host names before the
//! composed startup. Numeric entries pass through unchanged; each host name
//! contributes its first usable IPv4 address. Lookup errors and host names
//! are never echoed. The mode comes from `network.bootstrap_dns`: `auto`
//! (the default) resolves through the encrypted catalog and, for every name
//! without a verified agreement, alone retries once through the system
//! resolver under its own 5 s budget (so the total lookup windows stay at
//! most 10 s); `verified` resolves through the encrypted catalog only and
//! never falls back; only explicit `system` uses the system resolver
//! exclusively.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::time::Duration;

use tokio::time::Instant;

use crate::config::{
    BootstrapDns, BootstrapDnsDowngrade, BootstrapDnsDowngradeReason, NetworkSettings,
};
use crate::network::observe::SinkContext;

use super::StartupError;
use super::secure::{BootstrapDnsFailure, verified_resolver};

// Best-effort persistence of agreed positives (leaf DNS-CACHE-B2). The
// `preflight` parent mod.rs is outside this leaf's file scope, so the
// module is declared here with an explicit path to its own directory.
#[path = "persist/mod.rs"]
pub(crate) mod persist;

// The crate-level last-role drain of the coalescing bootstrap DNS writer
// (leaf DNS-CACHE-B3b), re-exported here: the writer module path is
// preflight-private and the generation runtime (`facade`) reaches the
// preflight only through this module.
pub(crate) use crate::startup::preflight::secure::select::cache::program::writer::drain_last_role_finish;

// One truthful cold-load receipt line per verified-host preflight (leaf B3c).
use crate::startup::preflight::secure::select::cache::program::report::emit_receipt_line;

/// Upper bound for resolving every bootstrap host name; one absolute
/// deadline shared by the whole concurrent batch.
pub(crate) const RESOLVE_DEADLINE: Duration = Duration::from_secs(5);

/// The separate named budget of the `Auto` system last resort: every name
/// that did not reach a verified agreement retries alone under this bound
/// (the encrypted stage keeps its own [`RESOLVE_DEADLINE`], so the total
/// lookup windows stay at most 10 s).
pub(crate) const SYSTEM_RESOLVE_DEADLINE: Duration = Duration::from_secs(5);

// Test-only re-export (leaf DNS-A3): the campaign façade lives in the
// preflight-private `secure` module, so the role runtime tests reach it
// through this `pub(crate)` module instead. Nothing here exists outside
// test builds and no production path references it.
#[cfg(test)]
pub(crate) use super::secure::a3;

/// Resolves the host names of `network` in its configured mode; `None` when
/// there are no settings or they name no host, so nothing changes.
/// cancel-safe: YES — nothing is retained; a later call starts over.
pub(crate) async fn resolve_network(
    network: Option<&NetworkSettings>,
) -> Result<Option<NetworkSettings>, StartupError> {
    // The cold-start read (embedded catalog plus persisted snapshot load)
    // runs BEFORE the per-lookup deadline starts, so disk latency never
    // consumes the shared batch window. The verified and auto modes with
    // hosts reach the verified resolver; system mode and host-less settings
    // keep the exact old behavior (dispatch_mode returns early before either
    // resolver is contacted for them).
    let needs_verified = network.is_some_and(|network| {
        matches!(
            network.bootstrap_dns(),
            BootstrapDns::Verified | BootstrapDns::Auto
        ) && network
            .mainline()
            .is_some_and(|mainline| !mainline.hosts().is_empty())
    });
    if needs_verified {
        // The strict `verified` mode fails startup on a rejected catalog or
        // an unusable resolver; `auto` tolerates it and downgrades every
        // name to the system last resort instead.
        if network.is_some_and(|network| network.bootstrap_dns() == BootstrapDns::Verified) {
            // Leaf DNS-CACHE-B3c: the receipt line precedes the batch, so a
            // later resolution failure still carries it.
            let resolver = verified_resolver()
                .await
                .map_err(StartupError::BootstrapDns)?;
            emit_receipt_line(resolver);
        } else if let Ok(resolver) = verified_resolver().await {
            emit_receipt_line(resolver);
        }
    }
    let deadline = Instant::now() + RESOLVE_DEADLINE;
    dispatch_mode(
        network,
        deadline,
        // The real verified resolver; the catalog is loaded once and a
        // rejection is the typed `InvalidCatalog` failure. In test builds
        // the A3 seam may substitute its owned witness resolver and remap
        // the single accepted answer; it is identity otherwise.
        |network, deadline| async move {
            let resolver = verified_resolver()
                .await
                .map_err(StartupError::BootstrapDns)?;
            let resolved = resolve_verified_with(&network, deadline, |name| {
                #[cfg(not(test))]
                let pending = Box::pin(resolver.resolve(name));
                #[cfg(test)]
                let pending = a3_seam::answer(resolver, name);
                pending
            })
            .await;
            // Agreements are persisted by the resolver's coalescing writer
            // at insert time (leaf DNS-CACHE-B3b); a hit-only, stale or
            // failed batch writes nothing.
            resolved
        },
        // The real system lookup; the only path that calls the system resolver.
        |network, deadline| async move { resolve_with(&network, deadline, system_lookup).await },
        // The `auto` last resort: encrypted stage first, then the system
        // resolver alone for every name without a verified agreement. The
        // system lookup is the same production path as the `system` mode.
        |network, deadline| async move {
            let class = match verified_resolver().await {
                Ok(resolver) => {
                    let resolved = resolve_auto_with(
                        &network,
                        deadline,
                        |name| {
                            #[cfg(not(test))]
                            let pending = Box::pin(resolver.resolve(name));
                            #[cfg(test)]
                            let pending = a3_seam::answer(resolver, name);
                            pending
                        },
                        system_lookup,
                    )
                    .await;
                    // Agreements are persisted by the resolver's coalescing
                    // writer at insert time (leaf DNS-CACHE-B3b); only
                    // agreements reach the resolver's own cache, a system
                    // fallback answer never does.
                    return resolved;
                }
                // No usable encrypted resolver at all: the whole encrypted
                // stage fails with this one class and every name alone is
                // downgraded to the system stage.
                Err(class) => class,
            };
            resolve_auto_with(
                &network,
                deadline,
                move |_name: &str| Box::pin(async move { Err::<Ipv4Addr, _>(class) }),
                system_lookup,
            )
            .await
        },
    )
    .await
}

/// The production system lookup shared by the `system` mode and the `auto`
/// last resort; the only path that calls the system resolver.
async fn system_lookup(name: String, port: u16) -> io::Result<Vec<SocketAddr>> {
    // Test-only seam spy: counts every system lookup attempted by this
    // production path; the A3 campaign asserts zero.
    #[cfg(test)]
    a3_seam::note_system_lookup();
    tokio::net::lookup_host((name.as_str(), port))
        .await
        .map(Iterator::collect)
}

/// The single mode dispatch used by [`resolve_network`]; the injected mode
/// handlers keep it testable without touching any resolver. Numeric-only
/// settings (or no hosts) return before any mode is entered, so no resolver
/// is ever contacted for them.
pub(crate) async fn dispatch_mode<V, VF, S, SF, A, AF>(
    network: Option<&NetworkSettings>,
    deadline: Instant,
    verified: V,
    system: S,
    auto: A,
) -> Result<Option<NetworkSettings>, StartupError>
where
    V: FnOnce(NetworkSettings, Instant) -> VF,
    VF: Future<Output = Result<Option<NetworkSettings>, StartupError>>,
    S: FnOnce(NetworkSettings, Instant) -> SF,
    SF: Future<Output = Result<Option<NetworkSettings>, StartupError>>,
    A: FnOnce(NetworkSettings, Instant) -> AF,
    AF: Future<Output = Result<Option<NetworkSettings>, StartupError>>,
{
    let Some(network) = network else {
        return Ok(None);
    };
    let no_hosts = network.mainline().map(|m| m.hosts().is_empty());
    if no_hosts.unwrap_or(true) {
        return Ok(None);
    }
    match network.bootstrap_dns() {
        BootstrapDns::Verified => verified(network.clone(), deadline).await,
        BootstrapDns::System => system(network.clone(), deadline).await,
        BootstrapDns::Auto => auto(network.clone(), deadline).await,
    }
}

/// The `system` mode of [`resolve_network`] with an injected lookup (tests):
/// every lookup shares the one absolute batch deadline.
pub(crate) async fn resolve_with<S, F>(
    network: &NetworkSettings,
    deadline: Instant,
    lookup: S,
) -> Result<Option<NetworkSettings>, StartupError>
where
    S: Fn(String, u16) -> F,
    F: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let Some(mainline) = network.mainline() else {
        return Ok(None);
    };
    if mainline.hosts().is_empty() {
        return Ok(None);
    }
    let lookups = mainline.hosts().iter().map(|host| {
        let pending = lookup(host.name().to_owned(), host.port());
        async move {
            match tokio::time::timeout_at(deadline, pending).await {
                Ok(Ok(addresses)) => first_usable(&addresses),
                Ok(Err(_)) | Err(_) => None,
            }
        }
    });
    let resolved: Vec<SocketAddrV4> = futures::future::join_all(lookups)
        .await
        .into_iter()
        .flatten()
        .collect();
    let mainline = mainline.with_resolved(&resolved);
    if mainline.bootstrap().is_empty() {
        return Err(StartupError::BootstrapUnresolved);
    }
    Ok(Some(network.with_mainline(mainline)))
}

/// The `verified` mode of [`resolve_network`] with an injected per-name
/// resolver (tests): every selection shares the one absolute batch deadline.
pub(crate) async fn resolve_verified_with<R>(
    network: &NetworkSettings,
    deadline: Instant,
    resolve: R,
) -> Result<Option<NetworkSettings>, StartupError>
where
    R: for<'a> Fn(
        &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>> + 'a>>,
{
    let Some(mainline) = network.mainline() else {
        return Ok(None);
    };
    if mainline.hosts().is_empty() {
        return Ok(None);
    }
    // The configuration bounds hosts at four, so at most four selections run
    // concurrently, all clipped at the same absolute deadline.
    let selections = mainline.hosts().iter().map(|host| {
        let pending = resolve(host.name());
        let port = host.port();
        async move {
            match tokio::time::timeout_at(deadline, pending).await {
                Ok(Ok(address)) => Ok(Some(SocketAddrV4::new(address, port))),
                Ok(Err(class)) => Err(class),
                Err(_) => Err(BootstrapDnsFailure::Deadline),
            }
        }
    });
    let outcomes = futures::future::join_all(selections).await;
    let resolved: Vec<SocketAddrV4> = outcomes
        .iter()
        .filter_map(|entry| entry.as_ref().ok().and_then(Option::as_ref).copied())
        .collect();
    // Only a typed DNS failure when NEITHER numeric endpoints NOR any name
    // resolution produced a usable endpoint; numeric entries are preserved.
    if resolved.is_empty() && mainline.bootstrap().is_empty() {
        // First failure in configuration order; host names are never echoed.
        let first = outcomes
            .iter()
            .find_map(|entry| entry.as_ref().err().copied())
            .expect("no host resolved, so at least one failed");
        return Err(StartupError::BootstrapDns(first));
    }
    Ok(Some(
        network.with_mainline(mainline.with_resolved(&resolved)),
    ))
}

/// The redacted failure class of the `Auto` system last-resort stage; the
/// typed payload of the system half of
/// `StartupError::BootstrapDnsLastResort`. `Display` and `Debug` render only
/// the class: no host name, address, or upstream text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BootstrapSystemFailure {
    /// The last-resort budget elapsed before an answer.
    Deadline,
    /// The system lookup itself failed; upstream text is withheld.
    Lookup,
    /// The lookup answered but carried no usable IPv4 endpoint.
    NoAddress,
}

impl fmt::Display for BootstrapSystemFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Deadline => "last-resort deadline elapsed",
            Self::Lookup => "system lookup failed",
            Self::NoAddress => "no usable system address",
        };
        write!(f, "system bootstrap DNS: {text}")
    }
}

impl fmt::Debug for BootstrapSystemFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted, identical to Display: no host, address, or upstream text.
        fmt::Display::fmt(self, f)
    }
}

/// Maps one verified-stage failure class onto the downgrade line reason.
fn downgrade_reason(class: BootstrapDnsFailure) -> BootstrapDnsDowngradeReason {
    match class {
        BootstrapDnsFailure::Deadline => BootstrapDnsDowngradeReason::Deadline,
        BootstrapDnsFailure::NoEligibleOperators | BootstrapDnsFailure::InvalidCatalog => {
            BootstrapDnsDowngradeReason::NoResolver
        }
        BootstrapDnsFailure::NoQuorum
        | BootstrapDnsFailure::Overloaded
        | BootstrapDnsFailure::Closed
        | BootstrapDnsFailure::InvalidName => BootstrapDnsDowngradeReason::NoAgreement,
    }
}

/// The `auto` last-resort mode of [`resolve_network`] with an injected
/// per-name verified resolver and system lookup (tests): the encrypted
/// stage shares the one absolute batch deadline; every name without a
/// verified agreement is then retried ALONE through the system stage under
/// its own fresh budget. Agreed answers are never replaced and never sent
/// to the system stage, and a system answer never enters the resolver's
/// agreed cache or its persistence.
pub(crate) async fn resolve_auto_with<R, S, SF>(
    network: &NetworkSettings,
    deadline: Instant,
    resolve: R,
    lookup: S,
) -> Result<Option<NetworkSettings>, StartupError>
where
    R: for<'a> Fn(
        &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>> + 'a>>,
    S: Fn(String, u16) -> SF,
    SF: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let Some(mainline) = network.mainline() else {
        return Ok(None);
    };
    if mainline.hosts().is_empty() {
        return Ok(None);
    }
    // The configuration bounds hosts at four, so at most four selections run
    // concurrently, all clipped at the same absolute verified deadline.
    let selections = mainline.hosts().iter().map(|host| {
        let pending = resolve(host.name());
        let name = host.name().to_owned();
        let port = host.port();
        async move {
            let verified = match tokio::time::timeout_at(deadline, pending).await {
                Ok(Ok(address)) => Ok(SocketAddrV4::new(address, port)),
                Ok(Err(class)) => Err(class),
                Err(_) => Err(BootstrapDnsFailure::Deadline),
            };
            (name, port, verified)
        }
    });
    let outcomes = futures::future::join_all(selections).await;
    // The separate named budget of the system last resort starts only after
    // the encrypted stage ended, so the two windows never overlap.
    let system_deadline = Instant::now() + SYSTEM_RESOLVE_DEADLINE;
    // Each failed verified attempt is retried ALONE under the fresh system
    // budget; the source index keeps the configured name order intact.
    let fallbacks = outcomes
        .iter()
        .enumerate()
        .filter_map(|(index, (_, port, verified))| verified.err().map(|class| (index, port, class)))
        .map(|(index, port, class)| {
            let name = outcomes[index].0.clone();
            let pending = lookup(name, *port);
            async move {
                let outcome = match tokio::time::timeout_at(system_deadline, pending).await {
                    Ok(Ok(addresses)) => match first_usable(&addresses) {
                        Some(address) => Ok(address),
                        None => Err(BootstrapSystemFailure::NoAddress),
                    },
                    Ok(Err(_)) => Err(BootstrapSystemFailure::Lookup),
                    Err(_) => Err(BootstrapSystemFailure::Deadline),
                };
                (index, class, outcome)
            }
        });
    let fallbacks = futures::future::join_all(fallbacks).await;
    // One endpoint slot per configured host, in configuration order: a
    // verified answer and its name's system-fallback answer occupy the same
    // source position; numeric entries stay first via `with_resolved`.
    let mut endpoints: Vec<Option<SocketAddrV4>> = vec![None; outcomes.len()];
    // One typed marker per downgraded name, in configuration order (at most
    // the bootstrap bound); `answered` says whether the system stage really
    // answered — a failed system lookup is never telemetry `method=system`.
    let mut markers: Vec<BootstrapDnsDowngrade> = Vec::new();
    let mut first_verified: Option<BootstrapDnsFailure> = None;
    let mut first_system: Option<BootstrapSystemFailure> = None;
    for (index, class, outcome) in &fallbacks {
        endpoints[*index] = outcome.ok();
        markers.push(BootstrapDnsDowngrade {
            method: BootstrapDns::System,
            reason: downgrade_reason(*class),
            answered: outcome.is_ok(),
        });
        if first_verified.is_none() {
            first_verified = Some(*class);
        }
        if let Err(system) = outcome
            && first_system.is_none()
        {
            first_system = Some(*system);
        }
    }
    for (index, (_, _, verified)) in outcomes.iter().enumerate() {
        if let Ok(address) = verified {
            endpoints[index] = Some(*address);
        }
    }
    let resolved: Vec<SocketAddrV4> = endpoints.into_iter().flatten().collect();
    // Only a typed DNS failure when NEITHER numeric endpoints NOR any stage
    // produced a usable endpoint: the error names BOTH stages.
    if resolved.is_empty() && mainline.bootstrap().is_empty() {
        return Err(StartupError::BootstrapDnsLastResort {
            verified: first_verified
                .expect("no host resolved, so at least one verified attempt failed"),
            system: first_system.expect("no fallback answered, so at least one failed"),
        });
    }
    let mut settings = network.with_mainline(mainline.with_resolved(&resolved));
    if !markers.is_empty() {
        settings = settings.with_downgrades(markers);
    }
    Ok(Some(settings))
}

/// [`resolve_network`] plus the downgrade telemetry of the calling `role`.
/// cancel-safe: YES — the lines are emitted only after the resolution ends.
pub(crate) async fn resolve_for_role(
    role: &'static str,
    network: Option<&NetworkSettings>,
) -> Result<Option<NetworkSettings>, StartupError> {
    let resolved = resolve_network(network).await?;
    Ok(resolved.map(|settings| emit_downgrade_lines(role, settings)))
}

/// Emits exactly one redacted downgrade line per successfully ANSWERED
/// system-fallback name — each with that name's own verified failure
/// reason — through the caller's role-scoped [`SinkContext`], then returns
/// the settings unchanged (the typed markers stay on them). A system lookup
/// that failed did not answer and produces no `method=system` line. The line
/// names the method, the reason class and the role only — never a host
/// name, address, key, or path.
fn emit_downgrade_lines(role: &'static str, network: NetworkSettings) -> NetworkSettings {
    let context = SinkContext::capture();
    for downgrade in network.bootstrap_dns_downgrades() {
        if downgrade.answered {
            context.emit(downgrade_line(role, *downgrade));
        }
    }
    network
}

/// The exact redacted downgrade line: one per answered system-fallback name.
fn downgrade_line(role: &'static str, downgrade: BootstrapDnsDowngrade) -> String {
    format!(
        "shaar: bootstrap-dns-downgrade method=system reason={} role={role}",
        downgrade.reason.as_str(),
    )
}

/// The first IPv4 address a bootstrap node can be reached at.
fn first_usable(addresses: &[SocketAddr]) -> Option<SocketAddrV4> {
    addresses.iter().find_map(|address| match address {
        SocketAddr::V4(v4)
            if !v4.ip().is_unspecified()
                && !v4.ip().is_multicast()
                && !v4.ip().is_broadcast()
                && v4.port() != 0 =>
        {
            Some(*v4)
        }
        _ => None,
    })
}

/// Test-only seam (leaf DNS-A3): the ONLY production-path delta permitted
/// for the cold-start evidence campaign. Under `cfg(test)` it can substitute
/// an owned witness resolver for the process-wide catalog resolver and remap
/// exactly the one accepted public-shaped answer to the campaign's loopback
/// DHT socket. None of this exists in non-test builds; production loopback
/// and special-use answer rejection is untouched and is proven unchanged by
/// the seam-absent regression in the secure transport tests.
#[cfg(test)]
pub(crate) mod a3_seam {
    use std::future::Future;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Mutex, MutexGuard, OnceLock};

    use super::BootstrapDnsFailure;
    use crate::startup::preflight::secure::VerifiedResolver;

    /// One shared seam state; only the A3 campaign and its assertions touch
    /// it, and an empty state behaves exactly like the production path.
    struct State {
        resolver: Mutex<Option<Arc<VerifiedResolver>>>,
        remaps: Mutex<Vec<(Ipv4Addr, Ipv4Addr)>>,
        applications: AtomicU32,
        system_lookups: AtomicU32,
        /// The bootstrap names the installed witness resolver may answer;
        /// every other name fails closed while a resolver is installed.
        names: Mutex<Vec<String>>,
        /// Held for the whole lifetime of a [`ScopeGuard`]: serializes A3
        /// seam consumers so the reset on drop cannot race an install.
        serial: Mutex<()>,
    }

    fn state() -> &'static State {
        static STATE: OnceLock<State> = OnceLock::new();
        STATE.get_or_init(|| State {
            resolver: Mutex::new(None),
            remaps: Mutex::new(Vec::new()),
            applications: AtomicU32::new(0),
            system_lookups: AtomicU32::new(0),
            names: Mutex::new(Vec::new()),
            serial: Mutex::new(()),
        })
    }

    /// RAII scope over the A3 seam (cfg(test) only): acquiring it takes the
    /// process-wide serial lock, so two A3 seam consumers can never overlap,
    /// and dropping it resets the installed resolver, the remap table, the
    /// remap counter, the system-lookup spy, and every registered bootstrap
    /// name — no seam state outlives its owning scope and no later test can
    /// inherit witness roots or remaps. The guard owns only a `'static` lock
    /// handle, so it survives an awaited async body without any `Send`
    /// requirement on that body (the campaign futures are `block_on`-driven).
    pub(crate) struct ScopeGuard {
        _serial: MutexGuard<'static, ()>,
    }

    impl ScopeGuard {
        /// Acquire the exclusive A3 seam scope; blocks while another scope
        /// is alive. Panic poison is tolerated (the lock is a plain flag).
        pub(crate) fn acquire() -> ScopeGuard {
            ScopeGuard {
                _serial: state()
                    .serial
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()),
            }
        }
    }

    impl Drop for ScopeGuard {
        fn drop(&mut self) {
            let seam = state();
            *seam.resolver.lock().expect("seam resolver lock") = None;
            seam.remaps.lock().expect("seam remap lock").clear();
            seam.names.lock().expect("seam name lock").clear();
            seam.applications.store(0, Ordering::SeqCst);
            seam.system_lookups.store(0, Ordering::SeqCst);
        }
    }

    /// Installs the campaign witness resolver, replacing any previous one.
    pub(crate) fn install_resolver(resolver: VerifiedResolver) {
        *state().resolver.lock().expect("seam resolver lock") = Some(Arc::new(resolver));
    }

    /// Registers one bootstrap name the installed witness resolver is
    /// allowed to answer; registered per cold sample and cleared when the
    /// owning [`ScopeGuard`] scope ends.
    pub(crate) fn register_bootstrap_name(name: String) {
        state().names.lock().expect("seam name lock").push(name);
    }

    /// The seam-aware verified answer: while a witness resolver is installed
    /// the seam is exact-name scoped — a registered bootstrap name resolves
    /// through the witnesses, ANY other name fails closed (`NoQuorum`) and
    /// never reaches the embedded production resolver or performs a live
    /// attempt. With no resolver installed the seam is identity and the
    /// production resolver behavior is unchanged.
    pub(crate) fn answer<'a>(
        fallback: &'a VerifiedResolver,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>> + 'a>> {
        let witness = state().resolver.lock().expect("seam resolver lock").clone();
        let registered = witness.is_some()
            && state()
                .names
                .lock()
                .expect("seam name lock")
                .iter()
                .any(|known| known == name);
        Box::pin(async move {
            let answer = match &witness {
                Some(resolver) if registered => resolver.resolve(name).await,
                // Fail closed: an unregistered name is never resolved
                // through the production catalog under the seam.
                Some(_) => Err(BootstrapDnsFailure::NoQuorum),
                None => fallback.resolve(name).await,
            };
            answer.map(apply)
        })
    }

    /// Remaps an accepted address only when the campaign installed an entry
    /// for exactly that address; identity otherwise. Counts every applied
    /// remap so the campaign can assert exactly one per cold sample.
    pub(crate) fn apply(address: Ipv4Addr) -> Ipv4Addr {
        let remaps = state().remaps.lock().expect("seam remap lock");
        match remaps.iter().find(|(from, _)| *from == address) {
            Some((_, to)) => {
                state().applications.fetch_add(1, Ordering::SeqCst);
                *to
            }
            None => address,
        }
    }

    /// Installs (or replaces) one remap entry for the accepted answer
    /// address; `to` is the loopback DHT socket address of the sample.
    pub(crate) fn install_remap(from: Ipv4Addr, to: SocketAddrV4) {
        let mut remaps = state().remaps.lock().expect("seam remap lock");
        let target = *to.ip();
        if let Some(entry) = remaps.iter_mut().find(|(key, _)| *key == from) {
            entry.1 = target;
        } else {
            remaps.push((from, target));
        }
    }

    /// Forgets one remap entry (used by the identity regression).
    pub(crate) fn forget_remap(from: Ipv4Addr) {
        state()
            .remaps
            .lock()
            .expect("seam remap lock")
            .retain(|(key, _)| *key != from);
    }

    /// How many remaps were applied so far.
    pub(crate) fn applications() -> u32 {
        state().applications.load(Ordering::SeqCst)
    }

    /// Seam cache oracle (test-only): the installed witness resolver's own
    /// `cached_entry` view for `name` — `None` with no resolver installed.
    /// The traffic checks alone cannot distinguish an agreed answer that was
    /// cached from a fallback answer that leaked into the cache.
    pub(crate) fn cached_entry(name: &str) -> Option<(Ipv4Addr, i128)> {
        let witness = state().resolver.lock().expect("seam resolver lock").clone();
        witness.and_then(|resolver| resolver.cached_entry(name))
    }

    /// Seam spy: notes one system lookup attempted by the production path.
    pub(crate) fn note_system_lookup() {
        state().system_lookups.fetch_add(1, Ordering::SeqCst);
    }

    /// How many system lookups the production path attempted so far.
    pub(crate) fn system_lookups() -> u32 {
        state().system_lookups.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
#[path = "resolve_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "resolve_downgrade_tests.rs"]
mod downgrade_tests;
