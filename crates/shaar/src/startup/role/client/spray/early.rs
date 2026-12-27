//! The discovery of a spray socket ahead of an Offer: it runs as its own task beside the punch
//! rounds and its result is kept for a short time, so that the role and the endpoint are known
//! when the first Answer of a punch round arrives.

use std::net::SocketAddrV4;
use std::time::Duration;

use tokio::sync::OwnedSemaphorePermit;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant, timeout_at};

use super::Opening;
use crate::network::observe::SinkContext;
use crate::network::signaling::spray::{Found, Role};
use crate::startup::facade::WorkLane;

/// How long a learned endpoint is used: the mapping of an idle socket does not last.
const KEEP: Duration = Duration::from_secs(20);

/// A socket that would expire within this is not carried into a new dial: its first round could
/// outlast it.
const ROUND_MARGIN: Duration = Duration::from_secs(5);

/// A socket whose endpoint is known, and since when.
struct Ready<P> {
    port: P,
    found: Found,
    since: Instant,
}

impl<P> Ready<P> {
    fn stale(&self) -> bool {
        self.since.elapsed() > KEEP
    }
}

/// What a dial holds of its discovery: at most one that runs or one socket. Dropping it aborts
/// the task.
pub(super) struct Early<P> {
    running: Option<JoinSet<Option<Ready<P>>>>,
    ready: Option<Ready<P>>,
    /// This dial has had its discovery, started by it or carried over into it.
    spent: bool,
}

/// The one seam of the live-dialer cases (leaf #960): a dial whose discovery never ends.
#[cfg(test)]
impl super::SprayDial<super::Real> {
    pub(in crate::startup::role) fn install_running_discovery(&mut self) {
        self.early.start(Box::pin(std::future::pending()), None);
    }
}

impl<P: Send + 'static> Early<P> {
    pub(super) fn new() -> Self {
        Self {
            running: None,
            ready: None,
            spent: false,
        }
    }

    /// Takes over a finished discovery and drops a socket that is too old.
    pub(super) fn settle(&mut self) {
        if let Some(set) = &mut self.running
            && let Some(done) = set.try_join_next()
        {
            self.finish(done);
        }
        if self.ready.as_ref().is_some_and(Ready::stale) {
            self.ready = None;
        }
    }

    /// A new dial begins: what is held counts as its discovery.
    pub(super) fn new_dial(&mut self) {
        self.settle();
        let expiring = |ready: &Ready<P>| ready.since.elapsed() + ROUND_MARGIN > KEEP;
        if self.ready.as_ref().is_some_and(expiring) {
            self.ready = None;
        }
        self.spent = self.holds();
    }

    pub(super) fn holds(&self) -> bool {
        self.running.is_some() || self.ready.is_some()
    }

    pub(super) fn running(&self) -> bool {
        self.running.is_some()
    }

    pub(super) fn spent(&self) -> bool {
        self.spent
    }

    /// Marks that this dial gets no further discovery.
    pub(super) fn spend(&mut self) {
        self.spent = true;
    }

    /// Runs `opening` as a task; a lane's `right` is held while it runs, not while the socket
    /// is kept.
    pub(super) fn start(&mut self, opening: Opening<P>, right: Option<OwnedSemaphorePermit>) {
        let task = async move {
            let opened = opening.await;
            drop(right);
            opened.map(|(port, found)| Ready {
                port,
                found,
                since: Instant::now(),
            })
        };
        let mut set = JoinSet::new();
        set.spawn(SinkContext::capture().wrap_gated(task, WorkLane::Worker));
        self.running = Some(set);
    }

    /// Waits for a running discovery until `until`; one that is not done by then goes on.
    /// cancel-safe: yes — a result is stored in the poll that receives it.
    pub(super) async fn wait(&mut self, until: Instant) {
        if let Some(set) = &mut self.running
            && let Ok(Some(done)) = timeout_at(until, set.join_next()).await
        {
            self.finish(done);
        }
    }

    fn finish(&mut self, done: Result<Option<Ready<P>>, JoinError>) {
        self.running = None;
        self.ready = done.ok().flatten();
    }

    /// The role that the kept discovery showed.
    pub(super) fn hint(&self) -> Option<Role> {
        let ready = self.ready.as_ref().filter(|ready| !ready.stale())?;
        ready.found.role
    }

    /// The kept socket with its endpoint.
    pub(super) fn take(&mut self) -> Option<(P, SocketAddrV4)> {
        self.ready
            .take()
            .map(|ready| (ready.port, ready.found.endpoint))
    }

    pub(super) fn discard(&mut self) {
        self.running = None;
        self.ready = None;
    }
}
