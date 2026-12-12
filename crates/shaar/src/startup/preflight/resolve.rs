//! One bounded resolution of the Mainline bootstrap host names before the
//! composed startup. Numeric entries pass through unchanged; each host name
//! contributes its first usable IPv4 address. Lookup errors and host names
//! are never echoed. The mode comes from `network.bootstrap_dns`: `verified`
//! (the default) resolves through the encrypted catalog only and never falls
//! back; only explicit `system` invokes the system resolver.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::time::Duration;

use tokio::time::Instant;

use crate::config::{BootstrapDns, NetworkSettings};

use super::secure::{BootstrapDnsFailure, verified_resolver};
use super::StartupError;

/// Upper bound for resolving every bootstrap host name; one absolute
/// deadline shared by the whole concurrent batch.
pub(crate) const RESOLVE_DEADLINE: Duration = Duration::from_secs(5);

/// A boxed mode-handler future; it may borrow the settings reference it is
/// handed, so the handler bounds below are higher-ranked over that lifetime.
pub(crate) type ModeFuture<'a> = Pin<
    Box<dyn Future<Output = Result<Option<NetworkSettings>, StartupError>> + 'a>,
>;

/// Resolves the host names of `network` in its configured mode; `None` when
/// there are no settings or they name no host, so nothing changes.
/// cancel-safe: YES — nothing is retained; a later call starts over.
pub(crate) async fn resolve_network(
    network: Option<&NetworkSettings>,
) -> Result<Option<NetworkSettings>, StartupError> {
    let deadline = Instant::now() + RESOLVE_DEADLINE;
    dispatch_mode(
        network,
        deadline,
        // The real verified resolver; the catalog is loaded once and a
        // rejection is the typed `InvalidCatalog` failure.
        |network, deadline| {
            Box::pin(async move {
                let resolver = verified_resolver().map_err(StartupError::BootstrapDns)?;
                resolve_verified_with(network, deadline, |name| {
                    Box::pin(resolver.resolve(name))
                })
                .await
            })
        },
        // The real system lookup; the only path that calls the system resolver.
        |network, deadline| {
            Box::pin(resolve_with(network, deadline, |name, port| async move {
                tokio::net::lookup_host((name.as_str(), port))
                    .await
                    .map(Iterator::collect)
            }))
        },
    )
    .await
}

/// The single mode dispatch used by [`resolve_network`]; the injected mode
/// handlers keep it testable without touching any resolver. Numeric-only
/// settings (or no hosts) return before either mode is entered, so neither
/// resolver is ever contacted for them.
pub(crate) async fn dispatch_mode<V, S>(
    network: Option<&NetworkSettings>,
    deadline: Instant,
    verified: V,
    system: S,
) -> Result<Option<NetworkSettings>, StartupError>
where
    V: for<'a> FnOnce(&'a NetworkSettings, Instant) -> ModeFuture<'a>,
    S: for<'a> FnOnce(&'a NetworkSettings, Instant) -> ModeFuture<'a>,
{
    let Some(network) = network else {
        return Ok(None);
    };
    let no_hosts = network.mainline().map(|m| m.hosts().is_empty());
    if no_hosts.unwrap_or(true) {
        return Ok(None);
    }
    match network.bootstrap_dns() {
        BootstrapDns::Verified => verified(network, deadline).await,
        BootstrapDns::System => system(network, deadline).await,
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
    Ok(Some(network.with_mainline(mainline.with_resolved(&resolved))))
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

#[cfg(test)]
#[path = "resolve_tests.rs"]
mod tests;
