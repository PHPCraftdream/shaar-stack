//! Keeping one mapping alive for the life of a socket (leaf PORT-1, step 3): the keeper asks the
//! gateway for the mapping, renews it at half its granted lifetime with the same nonce, tries
//! again when the gateway failed or was silent, and deletes the mapping when it is stopped. A
//! change of the outcome class is reported on stderr in one line without any address or port.

use std::{future::Future, net::SocketAddr, time::Duration};

use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{sleep, sleep_until},
};

use super::{Gateway, MapError, Mapping, Protocol, home_gateway, map_any, release, renew};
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
}

/// The pace of the products: two hours asked and renewed at their half, three seconds per
/// request, and a new try after half a minute, or after ten minutes from a gateway that is silent.
pub const DEFAULT_TIMING: Timing = Timing {
    lifetime: Duration::from_secs(7200),
    request_budget: Duration::from_secs(3),
    min_renew: Duration::from_secs(30),
    retry: Duration::from_secs(30),
    silent_retry: Duration::from_secs(600),
};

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

fn announce(reported: &mut Option<Outcome>, result: &Result<Mapping, MapError>) {
    if let Some(line) = outcome_line(*reported, result) {
        crate::network::observe::emit(line);
    }
    *reported = Some(Outcome::of(result));
}

/// Which gateway the keeper asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// This one.
    Fixed(Gateway),
    /// The home router the system names, looked up by the task and again after a failure.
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
            Self::HomeRouter => Some(Keeper::spawn(Source::Home, bound.port(), DEFAULT_TIMING)),
            Self::Gateway(gateway, timing) => {
                Some(Keeper::spawn(Source::Fixed(gateway), bound.port(), timing))
            }
        }
    }
}

/// The task that keeps the mapping of one UDP port.
pub struct Keeper {
    state: watch::Receiver<State>,
    /// The first gateway the task uses, published as soon as it is known. The watch is a plain
    /// single-value cell: the reader never waits on it, so nothing is held across an await.
    gateway: watch::Receiver<Option<Gateway>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Keeper {
    /// Starts keeping a mapping of `port` to the same external port at `gateway`.
    #[must_use]
    pub fn start(gateway: Gateway, port: u16, timing: Timing) -> Self {
        Self::spawn(Source::Fixed(gateway), port, timing)
    }

    fn spawn(source: Source, port: u16, timing: Timing) -> Self {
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
            source,
            port,
            timing,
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

    /// Stops the task and deletes the mapping at the gateway, within a short bound.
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

/// Waits until the renewal pace is due, leaving `Mapped` at the original grant's deadline even
/// when that deadline comes first. Returns false when the keeper is stopped.
async fn wait_for_renewal(
    deadline: Option<tokio::time::Instant>,
    pace: Duration,
    stopped: &mut oneshot::Receiver<()>,
    state: &watch::Sender<State>,
    pending: &mut bool,
) -> bool {
    let now = tokio::time::Instant::now();
    let due = now + pace;
    if let Some(deadline) = deadline.filter(|deadline| *deadline <= due) {
        tokio::select! {
            biased;
            _ = &mut *stopped => return false,
            () = sleep_until(deadline) => {}
        }
        publish_pending(pending, state);
    }
    tokio::select! {
        biased;
        _ = &mut *stopped => return false,
        () = sleep_until(due) => {}
    }
    true
}

/// Whether the grant of `mapping` is still live at the gateway.
fn is_live(mapping: &Mapping) -> bool {
    match mapping.details.lease_deadline {
        None => true,
        Some(deadline) => tokio::time::Instant::now() < deadline,
    }
}

/// The task of a keeper; `lookup` names the home router (a parameter so that a test can move the
/// router between two lookups).
async fn keep<F, Fut>(
    source: Source,
    port: u16,
    timing: Timing,
    state: watch::Sender<State>,
    gateway: watch::Sender<Option<Gateway>>,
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
    'keeping: loop {
        // A home router is looked up until one is named; the mapping starts after that.
        let gateway = if let Some(found) = known {
            found
        } else {
            let found = match source {
                Source::Fixed(fixed) => Some(fixed),
                Source::Home => tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    found = lookup() => found,
                },
            };
            let Some(found) = found else {
                announce(&mut reported, &Err(MapError::NoGateway));
                state.send_replace(State::Unavailable(MapError::NoGateway));
                pending = false;
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    () = sleep(timing.silent_retry) => {}
                }
                continue;
            };
            known = Some(found);
            // Expose the gateway as soon as it is known; a later lookup replaces the value.
            gateway.send_replace(Some(found));
            found
        };
        let result = if let Some(mapping) = held.as_ref() {
            let request = renew(
                gateway.address,
                gateway.local,
                mapping,
                timing.lifetime,
                timing.request_budget,
            );
            tokio::pin!(request);
            let deadline = mapping.details.lease_deadline;
            match deadline {
                Some(deadline) => tokio::select! {
                    biased;
                    _ = &mut stopped => break 'keeping,
                    () = sleep_until(deadline) => {
                        publish_pending(&mut pending, &state);
                        tokio::select! {
                            biased;
                            _ = &mut stopped => break 'keeping,
                            result = &mut request => result,
                        }
                    }
                    result = &mut request => result,
                },
                None => tokio::select! {
                    biased;
                    _ = &mut stopped => break 'keeping,
                    result = &mut request => result,
                },
            }
        } else {
            tokio::select! {
                biased;
                _ = &mut stopped => break,
                result = map_any(gateway, port, timing.lifetime, timing.request_budget) => result,
            }
        };
        announce(&mut reported, &result);
        let wait = match result {
            Ok(mapping) => {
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
                if !wait_for_renewal(deadline, wait, &mut stopped, &state, &mut pending).await {
                    break 'keeping;
                }
                continue;
            }
            Err(error) => {
                // A grant that is still live stays held: it is renewed again, and a stop
                // releases it. One past its deadline it is gone.
                if !held.as_ref().is_some_and(is_live) {
                    held = None;
                }
                // Silence or a socket error may mean that the home router or the local address
                // changed; the next try looks the router up again. A named gateway stays.
                if matches!(source, Source::Home)
                    && matches!(error, MapError::Silent | MapError::Io)
                {
                    known = None;
                }
                state.send_replace(State::Unavailable(error));
                pending = false;
                if matches!(
                    error,
                    MapError::Silent | MapError::Unsupported | MapError::NoGateway
                ) {
                    timing.silent_retry
                } else {
                    timing.retry
                }
            }
        };
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            () = sleep(wait) => {}
        }
    }
    if let (Some(mapping), Some(gateway)) = (held, granted_at)
        && is_live(&mapping)
    {
        let _ = release(gateway.address, gateway.local, &mapping).await;
    }
}

#[cfg(test)]
#[path = "tests/keeper.rs"]
mod tests;
