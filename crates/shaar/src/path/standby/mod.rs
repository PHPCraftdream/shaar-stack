// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The standby owner: follows the payload route of one peer over a native dialer
//! and, in `Mode::Standby`, a hot fallback (Yggdrasil) dialer.
//!
//! The owner is a caller-driven coordinator. It spawns no task and detaches no
//! work: every dial and every loss watch is a boxed future parked inside the owner
//! and polled only by `follow` and `close`. Dropping the owner aborts that work, but
//! that is not a joined shutdown; `close` is. Work therefore progresses only while
//! the caller polls the owner; no hidden coordinator exists, and an attempt polled
//! after its deadline fails by timeout.
//!
//! `PathPolicy` alone owns selection, hysteresis and retry budgets. The owner turns
//! its decisions into dials and real observations into its events and adds no
//! switching rule. All state lives in the owner, so a cancelled `follow` loses
//! nothing and a native dial pending when a route is announced stays pending until
//! its original deadline. The fallback retry pause is a bound equal to
//! `PolicyConfig::backoff_cap`; it is retained, so repeated calls cannot bypass it.
//!
//! Routes are owned leases (`Arc` clones), so a consumer may keep a live forward
//! on a route while the owner keeps being polled and recovers the native path.
//! In-flight TCP streams are never migrated or replayed: a new route carries new
//! streams only. A lease may outlive the owner; its drop releases the consumer's
//! session handle, and leases are bounded by the consumer (a `Session` admits at
//! most 16 forwards). The caller must stop and drop its leases before relying on
//! the release of admission charges.

mod follow;
mod rounds;
mod side;

pub(crate) use rounds::Rounds;

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::model::{ConfigError, Event, Millis, Mode, PathKind, PolicyConfig};
use super::owner::{DialError, Dialer};
use super::policy::PathPolicy;

use side::Side;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeObservation {
    AttemptStarted {
        attempt: u64,
        at: Millis,
        deadline: Millis,
    },
    AttemptFailed {
        attempt: u64,
        at: Millis,
    },
    Exhausted {
        at: Millis,
    },
    Accepted {
        attempt: u64,
        generation: u64,
        at: Millis,
    },
}
/// Why `follow` could not produce a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StandbyError {
    /// The native budget is spent and this owner cannot use a fallback.
    Exhausted,
    /// The native budget is spent and no fallback route exists either.
    Unavailable,
    /// The owner is closed.
    Closed,
    /// The peer denied the key: nothing more is dialed.
    Denied,
}

/// The connection that carries payload now, as an owned lease.
#[derive(Debug)]
pub(crate) enum Route<N, Y> {
    Native(Arc<N>),
    Yggdrasil(Arc<Y>),
}

/// A native attempt requested by the policy and not yet started.
struct Cmd {
    attempt: u64,
    /// The original attempt deadline, never extended by a later start.
    deadline: Instant,
}

/// The longest a held-back fallback waits for the native path, counted from the owner's start,
/// so that a first open still ends within the failover criterion of 10 s.
const HOLD_BOUND: Duration = Duration::from_secs(7);

#[derive(Default, Clone)]
pub(crate) struct ActionState {
    /// Explicit route preference for future streams.
    preferred: Option<PathKind>,
    direct_requests: Vec<Instant>,
}

impl ActionState {
    pub(crate) fn request(&mut self) -> Result<(), crate::ConnectionActionError> {
        self.request_if(true)
    }

    fn request_if(&mut self, idle: bool) -> Result<(), crate::ConnectionActionError> {
        const WINDOW: Duration = Duration::from_secs(60);
        const MIN_SPACING: Duration = Duration::from_secs(1);
        const MAX_ROLLING: usize = 4;
        let now = Instant::now();
        self.direct_requests
            .retain(|at| now.saturating_duration_since(*at) < WINDOW);
        if self.direct_requests.len() >= MAX_ROLLING
            || self
                .direct_requests
                .last()
                .is_some_and(|at| now.saturating_duration_since(*at) < MIN_SPACING)
        {
            return Err(crate::ConnectionActionError::RateLimited);
        }
        if !idle {
            return Err(crate::ConnectionActionError::Busy);
        }
        self.direct_requests.push(now);
        Ok(())
    }
}

pub(crate) struct StandbyOwner<D, F>
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    policy: PathPolicy,
    config: PolicyConfig,
    started: Instant,
    native: Side<D>,
    fallback: Side<F>,
    /// The fallback is dialed and may carry payload (`Mode::Standby`).
    standby: bool,
    /// The fallback is held only while the native path is missing ([`Self::on_demand`]).
    on_demand: bool,
    /// The last native attempt failed, or the native link was lost.
    native_missing: bool,
    /// The native path has not had its first answer: the policy is not told of the fallback.
    hold: bool,
    /// A fallback link came up while held.
    untold: bool,
    /// One slot: the policy has already expired an older unstarted attempt.
    native_cmd: Option<Cmd>,
    /// The policy reported the native budget spent; cleared only after a stable hold or reset.
    native_exhausted: bool,
    actions: ActionState,
    route_changed: bool,
    /// The idle native dialer announced it is ready and the policy was told; cleared when a
    /// native task ends, so a refused announcement cannot make `follow` spin (leaf BDAY-6b).
    ready_seen: bool,
    /// `new_round` was requested while the native side was busy; applied to the dialer
    /// as soon as its task hands it back, before the next dial starts.
    round_pending: bool,
    dialer_closed: bool,
    fallback_closed: bool,
    closed: bool,
    connections: Option<Connections<D, F>>,
    connection_history: crate::network::History,
    resume_requested: bool,
    #[cfg(test)]
    observer: Option<Box<dyn FnMut(NativeObservation)>>,
}

struct Connections<D: Dialer, F: Dialer> {
    sender: tokio::sync::watch::Sender<crate::network::RouteLinks>,
    read_native: fn(&D::Link) -> crate::ConnectionObserver,
    read_fallback: fn(&F::Link) -> crate::ConnectionObserver,
}

impl<D, F> StandbyOwner<D, F>
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    /// Start with the policy clock at zero; the first native attempt is due at once.
    /// In `Mode::Signal` the fallback is never dialed, held or routed.
    pub(crate) fn new(
        dialer: D,
        fallback: F,
        mode: Mode,
        config: PolicyConfig,
    ) -> Result<Self, ConfigError> {
        Ok(Self {
            policy: PathPolicy::new(mode, config, 0)?,
            config,
            started: Instant::now(),
            native: Side::new(dialer),
            fallback: Side::new(fallback),
            standby: mode == Mode::Standby,
            on_demand: false,
            native_missing: false,
            hold: false,
            untold: false,
            native_cmd: None,
            native_exhausted: false,
            ready_seen: false,
            round_pending: false,
            dialer_closed: false,
            fallback_closed: false,
            closed: false,
            connections: None,
            connection_history: crate::network::History::default(),
            actions: ActionState::default(),
            route_changed: false,
            resume_requested: false,
            #[cfg(test)]
            observer: None,
        })
    }

    /// In `Mode::Standby` the fallback is not dialed with the first native attempt: its dial
    /// starts when an attempt has failed or the native link was lost, and the owner releases
    /// it once the native path carries payload and has stayed up for `stable_hold`.
    /// Consumers' leases are not revoked.
    pub(crate) fn on_demand(mut self) -> Self {
        self.on_demand = true;
        self
    }

    pub(crate) fn action_state(&self) -> crate::path::ActionState {
        self.actions.clone()
    }

    pub(crate) fn restore_actions(&mut self, state: crate::path::ActionState) {
        let previous = self.active();
        self.actions = state;
        self.route_changed |= previous != self.active();
        self.publish_connections();
    }

    /// Prefer a route for future streams; active streams are not migrated.
    pub(crate) fn prefer(
        &mut self,
        preferred: Option<PathKind>,
    ) -> Result<(), crate::ConnectionActionError> {
        if self.closed {
            return Err(crate::ConnectionActionError::Ended);
        }
        if let Some(PathKind::Backup(id)) = preferred
            && (id != super::model::BackupId::YGGDRASIL || !self.standby)
        {
            return Err(crate::ConnectionActionError::UnsupportedPath);
        }
        let previous = self.active();
        self.actions.preferred = preferred;
        self.route_changed |= previous != self.active();
        self.publish_connections();
        Ok(())
    }

    /// Request a direct native attempt now, subject to bounded request pacing. It starts over:
    /// the dialer has the configured addresses again, which an earlier failure or loss dropped.
    pub(crate) fn try_direct(&mut self) -> Result<(), crate::ConnectionActionError> {
        if self.closed {
            return Err(crate::ConnectionActionError::Ended);
        }
        if self.native.link.is_some() {
            return Err(crate::ConnectionActionError::AlreadyDirect);
        }
        self.actions
            .request_if(self.native.is_idle() && self.native_cmd.is_none())?;
        if let Some(dialer) = self.native.idle_dialer() {
            dialer.new_round();
        }
        let now = Instant::now();
        self.policy.request_direct(self.millis(now));
        self.resume_requested = true;
        Ok(())
    }

    /// Join both sides but retain their dialers for the next follow.
    pub(crate) async fn disconnect(
        &mut self,
        reason: &str,
    ) -> Result<(), crate::ConnectionActionError> {
        if self.closed {
            return Err(crate::ConnectionActionError::Ended);
        }
        self.native.cancel();
        self.fallback.cancel();
        self.native.join().await;
        self.fallback.join().await;
        if let Some(link) = self.native.link.take() {
            D::disconnect_link(&link, reason.as_bytes());
        }
        if let Some(link) = self.fallback.link.take() {
            F::disconnect_link(&link, reason.as_bytes());
        }
        self.hold = false;
        self.untold = false;
        self.ready_seen = false;
        self.round_pending = false;
        self.native_missing = false;
        self.route_changed = false;
        self.policy.forget_links();
        self.new_round();
        self.resume_requested = true;
        self.publish_connections();
        Ok(())
    }

    /// For an on-demand owner that knows no address yet: the fallback is dialed beside the
    /// first native attempts, while it leaves them room ([`Dialer::spare`]), and carries
    /// payload only once native has had its chance: it is up, a dial that had what it needs
    /// ([`Dialer::informed`]) has ended, or [`HOLD_BOUND`] has passed.
    pub(crate) fn before_native(mut self) -> Self {
        self.native_missing = true;
        self.hold = true;
        self
    }

    /// Tells the policy of a new application stream; the next `follow` acts on it.
    pub(crate) fn stream_opened(&mut self) {
        let now = self.millis(Instant::now());
        self.policy.stream_opened(now);
    }

    /// Whether the owner has a fallback to carry payload (`Mode::Standby`).
    pub(crate) fn has_standby(&self) -> bool {
        self.standby
    }

    /// Whether a fallback dial may start now.
    fn fallback_wanted(&self) -> bool {
        self.standby
            && (!self.on_demand
                || self.actions.preferred == Some(PathKind::Yggdrasil)
                || (self.native.link.is_none() && self.native_missing))
    }

    /// Whether either side holds a link that its own test accepts.
    pub(crate) fn holds(
        &self,
        native: impl FnOnce(&D::Link) -> bool,
        fallback: impl FnOnce(&F::Link) -> bool,
    ) -> bool {
        self.native.link.as_deref().is_some_and(native)
            || self.fallback.link.as_deref().is_some_and(fallback)
    }

    /// Whether the fallback holds a link or a task of it runs, so that it may hold a session
    /// slot.
    pub(crate) fn standby_in_use(&self) -> bool {
        self.fallback.link.is_some() || !self.fallback.is_idle()
    }

    /// The path designated to carry payload.
    // Keep automatic policy and maintenance running beneath the explicit choice.
    pub(crate) fn active(&self) -> Option<PathKind> {
        match self.actions.preferred {
            Some(PathKind::Native) if self.native.link.is_some() => self.actions.preferred,
            Some(PathKind::Yggdrasil) if self.fallback.link.is_some() => self.actions.preferred,
            _ => self.policy.active(),
        }
    }

    /// A lease on the link of the active path, if one is designated and held. It is
    /// `None` while that path's link is gone, for example during loss grace. Only
    /// the Yggdrasil standby has a side here; other backups have no carrier yet.
    pub(crate) fn route(&self) -> Option<Route<D::Link, F::Link>> {
        match self.active()? {
            PathKind::Native => self
                .native
                .link
                .as_ref()
                .map(|l| Route::Native(Arc::clone(l))),
            PathKind::Yggdrasil => self
                .fallback
                .link
                .as_ref()
                .map(|l| Route::Yggdrasil(Arc::clone(l))),
            PathKind::Backup(_) => None,
        }
    }

    /// The native budget was reported spent and has not been refilled by a stable hold.
    #[cfg(test)]
    pub(crate) fn native_exhausted(&self) -> bool {
        self.native_exhausted
    }

    fn millis(&self, at: Instant) -> Millis {
        u64::try_from(at.saturating_duration_since(self.started).as_millis()).unwrap_or(u64::MAX)
    }

    fn instant(&self, millis: Millis) -> Instant {
        self.started + Duration::from_millis(millis)
    }

    /// Express a fixture observation in the policy's monotonic clock coordinates.
    #[cfg(test)]
    pub(crate) fn observation_time(&self, at: Instant) -> Millis {
        self.millis(at)
    }

    #[cfg(test)]
    pub(crate) fn set_observer(&mut self, observer: impl FnMut(NativeObservation) + 'static) {
        self.observer = Some(Box::new(observer));
    }

    #[cfg(test)]
    pub(super) fn observe(&mut self, observation: NativeObservation) {
        if let Some(observer) = self.observer.as_mut() {
            observer(observation);
        }
    }

    #[cfg(test)]
    pub(crate) fn attempt_is_in_flight(&self) -> bool {
        self.policy.attempt_is_in_flight()
    }

    #[cfg(test)]
    pub(crate) fn attempts_used(&self) -> u32 {
        self.policy.attempts_used()
    }

    /// Installs observers for a standalone owner and returns a live aggregate observer.
    pub(crate) fn observe_connections(
        &mut self,
        read_native: fn(&D::Link) -> crate::ConnectionObserver,
        read_fallback: fn(&F::Link) -> crate::ConnectionObserver,
    ) -> crate::ConnectionObserver {
        let (sender, receiver) = tokio::sync::watch::channel((None, Vec::new()));
        self.connections = Some(Connections {
            sender,
            read_native,
            read_fallback,
        });
        self.publish_connections();
        crate::ConnectionObserver::dynamic_with_history(
            move || {
                if receiver.has_changed().is_err() {
                    None
                } else {
                    Some(receiver.borrow().clone())
                }
            },
            self.connection_history.clone(),
        )
    }

    /// Installs observers for a session-attached owner.
    pub(crate) fn install_connections(
        &mut self,
        sender: tokio::sync::watch::Sender<crate::network::RouteLinks>,
        read_native: fn(&D::Link) -> crate::ConnectionObserver,
        read_fallback: fn(&F::Link) -> crate::ConnectionObserver,
    ) {
        self.connections = Some(Connections {
            sender,
            read_native,
            read_fallback,
        });
        self.publish_connections();
    }

    /// Publishes the active route and observers for all currently held links.
    pub(crate) fn publish_connections(&self) {
        let Some(connections) = &self.connections else {
            return;
        };
        let route = self
            .active()
            .map(crate::path::StreamPath::from_kind)
            .filter(|path| match path {
                crate::path::StreamPath::Native => self.native.link.is_some(),
                crate::path::StreamPath::YggdrasilStandby => self.fallback.link.is_some(),
                _ => false,
            });
        let mut links = Vec::with_capacity(2);
        if let Some(link) = self.native.link.as_deref() {
            links.push((
                crate::path::StreamPath::Native,
                (connections.read_native)(link),
            ));
        }
        if let Some(link) = self.fallback.link.as_deref() {
            links.push((
                crate::path::StreamPath::YggdrasilStandby,
                (connections.read_fallback)(link),
            ));
        }
        let publication = (route, links);
        self.connection_history.publish(&publication);
        let _ = connections.sender.send(publication);
    }

    /// Shut down in dependency order: the policy is told first, then each side's
    /// task is cancelled and joined (which returns its dialer), then the native and
    /// the fallback dialer are closed. A failing close does not skip the other
    /// dialer; the first error is returned and a later call retries only what is
    /// still open. Idempotent. Leases held by consumers are not revoked.
    /// cancel-safe: yes — cancellation and joins resume, an interrupted backend
    /// close can be resumed.
    pub(crate) async fn close(&mut self) -> Result<(), DialError> {
        if self.closed {
            return Ok(());
        }
        let now = self.millis(Instant::now());
        self.policy.step(now, Event::Shutdown);
        self.native_cmd = None;
        self.native.cancel();
        self.native.join().await;
        self.native.link = None;
        self.fallback.cancel();
        self.fallback.join().await;
        self.fallback.link = None;
        self.publish_connections();

        let native = if self.dialer_closed {
            Ok(())
        } else {
            let result = match self.native.idle_dialer() {
                Some(dialer) => dialer.close().await,
                None => Err(DialError),
            };
            self.dialer_closed = result.is_ok();
            result
        };
        let fallback = if self.fallback_closed {
            Ok(())
        } else {
            let result = match self.fallback.idle_dialer() {
                Some(dialer) => dialer.close().await,
                None => Err(DialError),
            };
            self.fallback_closed = result.is_ok();
            result
        };
        native.and(fallback)?;
        self.closed = true;
        Ok(())
    }
}
