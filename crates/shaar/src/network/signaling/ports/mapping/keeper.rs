//! Keeps a socket's mapping alive (leaf PORT-1, step 3) and releases it on stop.
//! PCP and NAT-PMP renew at least once per recheck, independently of gateway lookup.
//! A reset epoch or a change of gateway or local address triggers a new mapping.

use std::{future::Future, net::SocketAddr, time::Duration};

use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until, timeout},
};

use super::pcp::{EpochObservation, PcpEpoch};
use super::{
    Gateway, MapError, Mapping, Protocol, Transport, home_gateway, map_any_noting, release,
    renew_noting,
};
use crate::network::observe::SinkContext;

/// How the keeper paces itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// The lifetime asked for at every request.
    pub lifetime: Duration,
    /// The bound of one request.
    pub request_budget: Duration,
    /// The shortest wait before a renewal, however short the granted lifetime.
    pub min_renew: Duration,
    /// The wait before trying again after a refusal or a socket error.
    pub retry: Duration,
    /// The wait before trying again when the gateway did not answer at all.
    pub silent_retry: Duration,
    /// How often the home router is looked up while its mapping is held. The lookup is local,
    /// and a few minutes bounds how long a changed network keeps a stale port published.
    pub recheck: Duration,
}

/// The pace of the products: two hours asked and renewed at their half, three seconds per
/// request, and a new try after half a minute, or after ten minutes from a gateway that is silent.
pub const DEFAULT_TIMING: Timing = Timing {
    lifetime: Duration::from_secs(7200),
    request_budget: Duration::from_secs(3),
    min_renew: Duration::from_secs(30),
    retry: Duration::from_secs(30),
    silent_retry: Duration::from_secs(600),
    recheck: Duration::from_secs(180),
};

/// How long a stop waits for the answer of a first request that is in flight, so that a grant
/// the gateway has made is learned and released. The release that follows has its own bound.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// What the keeper holds now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// No mapping is known to be live: the first request is not answered yet, or the granted
    /// lease ended before the renewal was due.
    Pending,
    /// The gateway granted this mapping (its external port may differ from the one asked for).
    Mapped(Mapping),
    /// The last request failed; the keeper tries again.
    Unavailable(MapError),
}

/// The class of a request result: a line is printed only when it changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Granted(Protocol),
    Failed(MapError),
}

impl Outcome {
    pub(super) fn of(result: &Result<Mapping, MapError>) -> Self {
        match result {
            Ok(mapping) => Self::Granted(mapping.protocol),
            Err(error) => Self::Failed(*error),
        }
    }
}

/// The line for `result` when its class differs from `previous`, else nothing. A grant names the
/// protocol and the granted lifetime, a failure its reason; never an address or a port.
pub(super) fn outcome_line(
    previous: Option<Outcome>,
    result: &Result<Mapping, MapError>,
) -> Option<String> {
    if previous == Some(Outcome::of(result)) {
        return None;
    }
    Some(match result {
        Ok(mapping) => format!(
            "shaar: router mapping outcome=granted protocol={} lifetime_s={}",
            mapping.protocol.token(),
            mapping.lifetime.as_secs()
        ),
        Err(error) => format!("shaar: router mapping outcome=unavailable reason={error}"),
    })
}

fn announce(
    transport: Transport,
    reported: &mut Option<Outcome>,
    result: &Result<Mapping, MapError>,
) {
    if let Some(line) = reported_line(transport, *reported, result) {
        crate::network::observe::emit(line);
    }
    *reported = Some(Outcome::of(result));
}

/// A transport-specific line only when the request outcome changed.
pub(super) fn reported_line(
    transport: Transport,
    previous: Option<Outcome>,
    result: &Result<Mapping, MapError>,
) -> Option<String> {
    outcome_line(previous, result).map(|line| {
        if transport == Transport::Tcp {
            line.replace("router mapping outcome=", "router TCP mapping outcome=")
        } else {
            line
        }
    })
}

/// Which gateway the keeper asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// This one.
    Fixed(Gateway),
    /// The home router the system names, looked up by the task, again after a failure and
    /// periodically while its mapping is held.
    Home,
}

/// Whether a role asks its router for a mapping of the port its endpoint is bound to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouterMapping {
    /// No mapping is asked for.
    #[default]
    Off,
    /// The home router the system names is asked; the products use this.
    HomeRouter,
    /// This gateway is asked, at this pace: for tests and measurements.
    Gateway(Gateway, Timing),
}

impl RouterMapping {
    /// Starts keeping the TCP mapping of the port of `bound` when this setting asks for one.
    /// Only non-loopback IPv4 endpoints are eligible in this interface.
    #[must_use]
    pub fn start_tcp(self, bound: SocketAddr) -> Option<Keeper> {
        if bound.port() == 0 || !bound.is_ipv4() || bound.ip().is_loopback() {
            return None;
        }
        match self {
            Self::Off => None,
            Self::HomeRouter => Some(Keeper::spawn(
                Source::Home,
                bound.port(),
                Transport::Tcp,
                (!bound.ip().is_unspecified()).then_some(bound.ip()),
                DEFAULT_TIMING,
            )),
            Self::Gateway(gateway, timing) => Some(Keeper::spawn(
                Source::Fixed(gateway),
                bound.port(),
                Transport::Tcp,
                (!bound.ip().is_unspecified()).then_some(bound.ip()),
                timing,
            )),
        }
    }

    /// Starts keeping a mapping of the port of `bound` when this setting asks for one. An
    /// endpoint bound to loopback or to port zero has nothing to map. The gateway is looked up
    /// by the keeper's task, so this does not wait.
    #[must_use]
    pub fn start(self, bound: SocketAddr) -> Option<Keeper> {
        if bound.port() == 0 {
            return None;
        }
        match self {
            Self::Off => None,
            Self::HomeRouter if bound.ip().is_loopback() => None,
            Self::HomeRouter => Some(Keeper::spawn(
                Source::Home,
                bound.port(),
                Transport::Udp,
                None,
                DEFAULT_TIMING,
            )),
            Self::Gateway(gateway, timing) => Some(Keeper::spawn(
                Source::Fixed(gateway),
                bound.port(),
                Transport::Udp,
                None,
                timing,
            )),
        }
    }
}

/// The task that keeps a port mapping alive.
pub struct Keeper {
    state: watch::Receiver<State>,
    /// The gateway the task uses, published as soon as it is known. The watch is a plain
    /// single-value cell: the reader never waits on it, so nothing is held across an await.
    gateway: watch::Receiver<Option<Gateway>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Keeper {
    /// Starts keeping a mapping of `port` to the same external port at `gateway`.
    #[must_use]
    pub fn start(gateway: Gateway, port: u16, timing: Timing) -> Self {
        Self::spawn(Source::Fixed(gateway), port, Transport::Udp, None, timing)
    }

    /// Starts keeping a TCP mapping of `port` at `gateway`.
    #[must_use]
    pub fn start_tcp(gateway: Gateway, port: u16, timing: Timing) -> Self {
        Self::spawn(Source::Fixed(gateway), port, Transport::Tcp, None, timing)
    }

    fn spawn(
        source: Source,
        port: u16,
        transport: Transport,
        concrete_ip: Option<std::net::IpAddr>,
        timing: Timing,
    ) -> Self {
        let (sender, state) = watch::channel(State::Pending);
        // A named gateway is known before the task runs; a home router only after its lookup.
        let (gateway, seen) = watch::channel(match source {
            Source::Fixed(gateway) => Some(gateway),
            Source::Home => None,
        });
        let (stop, stopped) = oneshot::channel();
        // The keeper announces outcome changes through the thread-local sink;
        // carry the role sink captured at this spawn edge into the task.
        let task = tokio::spawn(SinkContext::capture().wrap(keep(
            (source, port, transport, concrete_ip, timing),
            sender,
            gateway,
            stopped,
            home_gateway,
        )));
        Self {
            state,
            gateway: seen,
            stop: Some(stop),
            task: Some(task),
        }
    }

    /// What the keeper holds now.
    #[must_use]
    pub fn state(&self) -> State {
        self.state.borrow().clone()
    }

    /// A receiver that wakes at every change of the state.
    #[must_use]
    pub fn watch(&self) -> watch::Receiver<State> {
        self.state.clone()
    }

    /// The first gateway the keeper uses, once it is known: at once for a named gateway, after
    /// the home-router lookup for the home-router source.
    #[must_use]
    pub fn gateway(&self) -> Option<Gateway> {
        *self.gateway.borrow()
    }

    /// A receiver of the first-gateway cell, cloned for the chain orchestrator
    /// (leaf PORT-CHAIN C3c-3): it reads the gateway without holding the keeper.
    #[must_use]
    pub fn gateway_watch(&self) -> watch::Receiver<Option<Gateway>> {
        self.gateway.clone()
    }

    /// Stops the task and deletes the mapping at the gateway, within a short bound: a first
    /// request in flight gets `STOP_GRACE` for its answer before the deletion.
    /// cancel-safe: yes — a cancelled stop leaves the task to delete the mapping by itself.
    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Keeper {
    /// A keeper that is dropped without `stop` is signalled the same way: the task is not
    /// aborted, so it still deletes the mapping within its short bound while the runtime runs.
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Publishes `Pending`, but only once: after a `Pending`, no identical state is published again
/// until another state was seen. A watch receiver keeps only the latest value, so a repeated
/// `Pending` would overwrite the first unseen one and could never be observed as a new change;
/// without the flag, `wait_for_renewal` could send a second `Pending` on top of the one the
/// expiry already published.
fn publish_pending(pending: &mut bool, state: &watch::Sender<State>) {
    if !*pending {
        state.send_replace(State::Pending);
        *pending = true;
    }
}

/// Publishes the expired mapping's transient failure, or the original pending state.
fn publish_expiry(pending: &mut bool, state: &watch::Sender<State>, transient: Option<MapError>) {
    if let Some(error) = transient {
        state.send_replace(State::Unavailable(error));
        *pending = false;
    } else {
        publish_pending(pending, state);
    }
}

/// Waits until `due`, leaving `Mapped` at the original grant's deadline even when that deadline
/// comes first.
async fn wait_until_due(
    deadline: Option<Instant>,
    due: Instant,
    state: &watch::Sender<State>,
    pending: &mut bool,
    transient: Option<MapError>,
) {
    if let Some(deadline) = deadline.filter(|deadline| *deadline <= due) {
        sleep_until(deadline).await;
        publish_expiry(pending, state, transient);
    }
    sleep_until(due).await;
}

/// Returns a changed gateway or local address, retaining a pending lookup across renewals.
async fn relocation<F, Fut>(
    granted: Option<Gateway>,
    every: Duration,
    next: &mut Instant,
    lookup: &mut F,
    checking: &mut Option<std::pin::Pin<Box<Fut>>>,
) -> Gateway
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<Gateway>>,
{
    let Some(granted) = granted else {
        return std::future::pending().await;
    };
    loop {
        if checking.is_none() {
            sleep_until(*next).await;
        }
        let found = checking.get_or_insert_with(|| Box::pin(lookup())).await;
        *checking = None;
        *next = Instant::now() + every;
        if let Some(found) = found.filter(|found| *found != granted) {
            return found;
        }
    }
}

/// Whether the grant of `mapping` is still live at the gateway.
fn is_live(mapping: &Mapping) -> bool {
    match mapping.details.lease_deadline {
        None => true,
        Some(deadline) => Instant::now() < deadline,
    }
}

/// The task of a keeper; `lookup` names the home router (a parameter so that a test can move the
/// router between two lookups).
async fn keep<F, Fut>(
    (source, port, transport, concrete_ip, timing): (
        Source,
        u16,
        Transport,
        Option<std::net::IpAddr>,
        Timing,
    ),
    state: watch::Sender<State>,
    seen: watch::Sender<Option<Gateway>>,
    mut stopped: oneshot::Receiver<()>,
    mut lookup: F,
) where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<Gateway>>,
{
    let mut held: Option<Mapping> = None;
    let mut known: Option<Gateway> = None;
    // The router of the last grant: a failed renewal forgets `known`, not where to delete.
    let mut granted_at: Option<Gateway> = None;
    let mut reported: Option<Outcome> = None;
    // Whether the last state published was `Pending`: watch receivers only keep the latest
    // value, so a consecutive identical `Pending` is suppressed until another state was seen.
    let mut pending = true;
    // When a home router with a held mapping is looked up next.
    let mut check_at = Instant::now() + timing.recheck;
    // The PCP epoch of the held grant and when its last response arrived: reset at every fresh
    // grant, so that the next answer is accepted as a new baseline.
    let mut epoch = PcpEpoch::new();
    let mut responded: Option<Instant> = None;
    // One outstanding periodic lookup at a time: a failed attempt leaves the job so that no
    // repeated blocking lookup is started while one is still in flight.
    let mut checking: Option<std::pin::Pin<Box<Fut>>> = None;
    // Why the last renewal failed, while the grant that it was for is still published.
    let mut transient: Option<MapError> = None;
    loop {
        // A home router is looked up until one is named; the mapping starts after that.
        let gateway = if let Some(found) = known {
            found
        } else {
            let found = match source {
                Source::Fixed(fixed) => Some(fixed),
                Source::Home => tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    found = checking.get_or_insert_with(|| Box::pin(lookup())) => {
                        checking = None;
                        found
                    },
                },
            };
            check_at = Instant::now() + timing.recheck;
            let Some(found) = found else {
                announce(transport, &mut reported, &Err(MapError::NoGateway));
                state.send_replace(State::Unavailable(MapError::NoGateway));
                pending = false;
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    () = sleep(if held.is_some() {
                        timing.silent_retry.min(timing.recheck)
                    } else {
                        timing.silent_retry
                    }) => {}
                }
                continue;
            };
            known = Some(found);
            // Expose the gateway as soon as it is known; a later lookup replaces the value.
            seen.send_replace(Some(found));
            found
        };
        // A grant of another router or local address is dropped, never renewed here.
        if let Some(old) = granted_at.filter(|old| *old != gateway)
            && let Some(mapping) = held.take()
        {
            transient = None;
            publish_pending(&mut pending, &state);
            reported = None;
            // At the same router address the deletion could reach another network's router.
            if old.address != gateway.address && is_live(&mapping) {
                let _ = release(old.address, old.local, &mapping).await;
            }
        }
        // A listener on one address is not reached by a mapping to another one.
        let elsewhere = concrete_ip.is_some_and(|ip| ip != gateway.local);
        let result = if elsewhere {
            Err(super::MapFailure::from(MapError::NoGateway))
        } else if let Some(mapping) = held.as_ref() {
            let mut made = None;
            let answered = {
                let mut request = Box::pin(renew_noting(
                    gateway.address,
                    gateway.local,
                    mapping,
                    timing.lifetime,
                    timing.request_budget,
                    &mut made,
                ));
                tokio::select! {
                    biased;
                    _ = &mut stopped => None,
                    result = async {
                        if let Some(deadline) = mapping.details.lease_deadline {
                            tokio::select! {
                                biased;
                                () = sleep_until(deadline) => {
                                    publish_expiry(&mut pending, &state, transient)
                                },
                                result = &mut request => return result,
                            }
                        }
                        request.await
                    } => Some(result),
                }
            };
            let rollback = super::discard_relocation(gateway.address, gateway.local, mapping, made);
            match answered {
                None => {
                    // Stop owns both leases. A slow old entry must not starve the new one.
                    let old = async {
                        if is_live(mapping) {
                            let _ =
                                Box::pin(release(gateway.address, gateway.local, mapping)).await;
                        }
                    };
                    let _ = timeout(super::RELEASE_BUDGET, async {
                        tokio::join!(rollback, old);
                    })
                    .await;
                    return;
                }
                Some(result) => {
                    if result.is_err() {
                        rollback.await;
                    }
                    result
                }
            }
        } else {
            let mut made = None;
            let answered = {
                let request = map_any_noting(
                    gateway,
                    port,
                    timing.lifetime,
                    timing.request_budget,
                    transport,
                    &mut made,
                );
                tokio::pin!(request);
                tokio::select! {
                    biased;
                    _ = &mut stopped => Err(timeout(STOP_GRACE, &mut request).await),
                    result = &mut request => Ok(result),
                }
            };
            match answered {
                Ok(result) => result.map_err(super::MapFailure::from),
                // Stopped: what the gateway granted is released below.
                Err(late) => {
                    // `map_any_noting` reports the grant with its PCP epoch.
                    held = late
                        .ok()
                        .and_then(|granted| granted.ok())
                        .map(|(mapping, _)| mapping)
                        .or(made);
                    granted_at = Some(gateway);
                    break;
                }
            }
        };
        let (result, observation) = match result {
            Ok((mapping, latest)) => {
                if held.as_ref().map(|old| old.protocol) != Some(mapping.protocol) {
                    epoch = PcpEpoch::new();
                }
                (Ok(mapping), latest)
            }
            Err(failure) => {
                let latest = failure.refusal.and_then(|(protocol, latest)| {
                    held.as_ref()
                        .filter(|m| m.protocol == protocol)
                        .map(|_| latest)
                });
                (Err(failure.error), latest)
            }
        };
        transient = None;
        if let Some(latest) = observation {
            let now = Instant::now();
            let elapsed = now - responded.replace(now).unwrap_or(now);
            if epoch.observe(latest, elapsed) == EpochObservation::GrantInvalidated {
                publish_pending(&mut pending, &state);
                held = result.ok().map(|mut mapping| {
                    mapping.external_port = port;
                    mapping
                });
                epoch = PcpEpoch::new();
                continue;
            }
        }
        announce(transport, &mut reported, &result);
        let (deadline, wait) = match result {
            Ok(mut mapping) => {
                // NAT-PMP names the address in a second answer. When that one is lost, the one
                // of the grant that this gateway has just renewed stands.
                if mapping.external_ip.is_none()
                    && mapping.protocol == Protocol::NatPmp
                    && let Some(old) = held.as_ref().filter(|old| old.protocol == Protocol::NatPmp)
                {
                    mapping.external_ip = old.external_ip;
                }
                let wait = (mapping.lifetime / 2).max(timing.min_renew);
                let live = is_live(&mapping);
                if live {
                    pending = false;
                    state.send_replace(State::Mapped(mapping.clone()));
                } else {
                    publish_pending(&mut pending, &state);
                }
                let deadline = mapping.details.lease_deadline;
                held = Some(mapping);
                granted_at = Some(gateway);
                (deadline, wait)
            }
            Err(error) => {
                // A grant that is still live stays held: it is renewed again, and a stop
                // releases it. One past its deadline it is gone.
                if !held.as_ref().is_some_and(is_live) {
                    held = None;
                }
                // The port of a live lease still works when one answer is lost: it stays
                // published until the lease ends. Without an end nothing would ever withdraw it.
                let lease = held.as_ref().and_then(|m| m.details.lease_deadline);
                if lease.is_some() && matches!(error, MapError::Silent | MapError::Io) {
                    transient = Some(error);
                }
                // Silence or a socket error may mean that the home router or the local address
                // changed; the next try looks the router up again. A named gateway stays.
                if matches!(source, Source::Home)
                    && (elsewhere || matches!(error, MapError::Silent | MapError::Io))
                {
                    if transient.is_some()
                        || held.as_ref().is_some_and(|m| m.protocol != Protocol::Upnp)
                    {
                        check_at = Instant::now();
                    } else {
                        known = None;
                    }
                }
                if transient.is_some() {
                    (lease, timing.retry)
                } else {
                    state.send_replace(State::Unavailable(error));
                    pending = false;
                    let wait = if elsewhere {
                        // Its own network may be back at any lookup.
                        timing.silent_retry.min(timing.recheck)
                    } else if matches!(
                        error,
                        MapError::Silent | MapError::Unsupported | MapError::NoGateway
                    ) {
                        timing.silent_retry
                    } else {
                        timing.retry
                    };
                    (None, wait)
                }
            }
        };
        let watched = granted_at.filter(|_| matches!(source, Source::Home) && held.is_some());
        let udp = held.as_ref().is_some_and(|m| m.protocol != Protocol::Upnp);
        let wait = if udp { wait.min(timing.recheck) } else { wait };
        let due = Instant::now() + wait;
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            found = relocation(
                watched,
                timing.recheck,
                &mut check_at,
                &mut lookup,
                &mut checking,
            ) => {
                if known != Some(found) {
                    known = Some(found);
                    seen.send_replace(Some(found));
                }
            }
            () = wait_until_due(deadline, due, &state, &mut pending, transient) => {}
        }
    }
    if let (Some(mapping), Some(gateway)) = (held, granted_at)
        && is_live(&mapping)
    {
        let _ = release(gateway.address, gateway.local, &mapping).await;
    }
}

#[cfg(test)]
#[path = "tests/relocation.rs"]
mod relocation_tests;
#[cfg(test)]
#[path = "tests/keeper.rs"]
mod tests;
