//! One bounded resolution of the Mainline bootstrap host names of a composed
//! startup; only Mainline waits for it. Numeric entries pass through unchanged; each host name
//! contributes its first usable IPv4 address. Lookup errors and host names
//! are never echoed. The mode comes from `network.bootstrap_dns`: `auto`
//! (the default) resolves through the encrypted catalog and, for every name
//! without a verified agreement, alone retries once through the system
//! resolver under its own 5 s budget (so the total lookup windows stay at
//! most 10 s); `verified` resolves through the encrypted catalog only and
//! never falls back; only explicit `system` uses the system resolver
//! exclusively. The start does not wait for the slowest name (see `early`);
//! when no name resolves, `auto` and `system` try the warm DHT nodes (`warm`).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::time::Duration;

use tokio::time::Instant;

use crate::config::address_scope::is_unicast_ipv4;
use crate::config::{
    BootstrapDns, BootstrapDnsDowngrade, BootstrapDnsDowngradeReason, BootstrapStartNote,
    NetworkSettings,
};
use crate::native_discovery::runtime::publisher::warm_cache;
use crate::network::observe::SinkContext;

use super::StartupError;
use super::secure::{BootstrapDnsFailure, verified_resolver};

mod early;
mod warm;
use early::{Name, Stage, resolve_names};
use warm::warm_start;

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

/// Upper bound of the first stage of every bootstrap host name; one absolute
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
    let resolved = dispatch_mode(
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
    .await;
    warm_start(network, resolved, warm_cache::data_dir()).await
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
    let names = resolve_names(
        mainline.hosts(),
        !mainline.bootstrap().is_empty(),
        deadline,
        |_| None::<std::future::Ready<Result<Ipv4Addr, BootstrapDnsFailure>>>,
        |host| Some(lookup(host.name().to_owned(), host.port())),
    )
    .await;
    let resolved: Vec<SocketAddrV4> = names.iter().filter_map(|name| name.address).collect();
    let mainline = mainline.with_resolved(&resolved);
    if mainline.bootstrap().is_empty() {
        return Err(StartupError::BootstrapUnresolved);
    }
    Ok(Some(with_given_up(network.with_mainline(mainline), &names)))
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
    let names = resolve_names(
        mainline.hosts(),
        !mainline.bootstrap().is_empty(),
        deadline,
        |host| Some(resolve(host.name())),
        |_| None::<std::future::Ready<io::Result<Vec<SocketAddr>>>>,
    )
    .await;
    let resolved: Vec<SocketAddrV4> = names.iter().filter_map(|name| name.address).collect();
    // Only a typed DNS failure when NEITHER numeric endpoints NOR any name
    // resolution produced a usable endpoint; numeric entries are preserved.
    if resolved.is_empty() && mainline.bootstrap().is_empty() {
        // First failure in configuration order; host names are never echoed.
        let first = names
            .iter()
            .find_map(|name| name.verified)
            .expect("no host resolved, so at least one failed");
        return Err(StartupError::BootstrapDns(first));
    }
    let settings = network.with_mainline(mainline.with_resolved(&resolved));
    Ok(Some(with_given_up(settings, &names)))
}

/// Marks every name the early finish dropped, in configuration order.
fn with_given_up(settings: NetworkSettings, names: &[Name]) -> NetworkSettings {
    let notes = names
        .iter()
        .filter_map(|name| name.pending)
        .map(|stage| match stage {
            Stage::Encrypted => BootstrapStartNote::EncryptedGivenUp,
            Stage::System => BootstrapStartNote::SystemGivenUp,
        })
        .collect();
    settings.with_start_notes(notes)
}

/// The redacted failure class of the `Auto` system last-resort stage, the system
/// half of `StartupError::BootstrapDnsLastResort`. `Display` and `Debug` render
/// only the class: no host name, address, or upstream text.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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
/// verified agreement is retried ALONE through the system stage, at once and
/// under its own fresh budget; one still in the encrypted stage at the early
/// finish is never sent there. Agreed answers are never replaced and never sent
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
    let names = resolve_names(
        mainline.hosts(),
        !mainline.bootstrap().is_empty(),
        deadline,
        |host| Some(resolve(host.name())),
        |host| Some(lookup(host.name().to_owned(), host.port())),
    )
    .await;
    // One typed marker per name the system stage was tried for, in
    // configuration order; `answered` says whether it really answered.
    let markers: Vec<BootstrapDnsDowngrade> = names
        .iter()
        .filter(|name| name.pending != Some(Stage::Encrypted))
        .filter_map(|name| {
            name.verified.map(|class| BootstrapDnsDowngrade {
                method: BootstrapDns::System,
                reason: downgrade_reason(class),
                answered: name.address.is_some(),
            })
        })
        .collect();
    let resolved: Vec<SocketAddrV4> = names.iter().filter_map(|name| name.address).collect();
    // Only a typed DNS failure when NEITHER numeric endpoints NOR any stage
    // produced a usable endpoint: the error names BOTH stages.
    if resolved.is_empty() && mainline.bootstrap().is_empty() {
        return Err(StartupError::BootstrapDnsLastResort {
            verified: names
                .iter()
                .find_map(|name| name.verified)
                .expect("no host resolved, so at least one verified attempt failed"),
            system: names
                .iter()
                .find_map(|name| name.system)
                .expect("no fallback answered, so at least one failed"),
        });
    }
    let mut settings = network.with_mainline(mainline.with_resolved(&resolved));
    if !markers.is_empty() {
        settings = settings.with_downgrades(markers);
    }
    Ok(Some(with_given_up(settings, &names)))
}

/// [`resolve_network`] plus the downgrade telemetry of the calling `role`.
/// cancel-safe: YES — the lines are emitted only after the resolution ends.
pub(crate) async fn resolve_for_role(
    role: &'static str,
    network: Option<&NetworkSettings>,
) -> Result<Option<NetworkSettings>, StartupError> {
    #[cfg(test)]
    if let Some(answer) = crate::startup::resources::ROLE_RESOLVED
        .try_with(|slot| slot.borrow_mut().take())
        .ok()
        .flatten()
    {
        return answer
            .await
            .unwrap_or(Err(StartupError::BootstrapUnresolved));
    }
    #[cfg(test)]
    if crate::startup::resources::ROLE_START
        .try_with(|_| ())
        .is_ok()
    {
        return crate::startup::resources::held_role_resolution().await;
    }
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
    for note in network.bootstrap_start_notes() {
        context.emit(start_note_line(role, *note));
    }
    network
}

/// The redacted line of a given-up name or of a start from warm nodes.
fn start_note_line(role: &'static str, note: BootstrapStartNote) -> String {
    match note {
        BootstrapStartNote::EncryptedGivenUp => {
            format!("shaar: bootstrap-dns-given-up stage=encrypted role={role}")
        }
        BootstrapStartNote::SystemGivenUp => {
            format!("shaar: bootstrap-dns-given-up stage=system role={role}")
        }
        BootstrapStartNote::WarmNodes(nodes) => {
            format!("shaar: bootstrap-warm-start nodes={nodes} role={role}")
        }
    }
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
        SocketAddr::V4(v4) if is_unicast_ipv4(*v4.ip()) && v4.port() != 0 => Some(*v4),
        _ => None,
    })
}

#[cfg(test)]
pub(crate) mod a3_seam;
#[cfg(test)]
mod downgrade_tests;
#[cfg(test)]
mod early_tests;
#[cfg(test)]
mod tests;
