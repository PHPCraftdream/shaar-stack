//! The shared production role startup consumed by both binaries and
//! exercised by the 5c controlled fixtures. The roles are retained and
//! cancellation-safe: the `start`/`run`/`shutdown` waiters are cancel-safe
//! and `shutdown` stores its joined close as a boxed continuation on the
//! role. Both roles run the accepted composed startup (5b resources) and
//! drive real path policy; no legacy server address is required, no
//! fallback is rejected as unimplemented, and no silent direct-only
//! fallback exists.

pub(in crate::startup) mod client;
mod dialers;
pub(in crate::startup) mod server;
pub(in crate::startup) mod server_close;

#[cfg(test)]
use crate::path::{BackupId, NativeObservation, PathKind};
use crate::path::{ConfigError, Dialer, PolicyConfig, StandbyOwner};
use crate::startup::StartupError;
pub(crate) use client::OpenReply;
use dialers::ErasedClientOwner;
pub(in crate::startup) use dialers::LaneAddresses;
use dialers::RouteLink;

/// Tuning for a composed role's path policy. `policy: None` derives policy
/// fields from the role's connection settings; `Some(policy)` replaces the
/// policy exactly, including when it is `PolicyConfig::default()`. Both
/// choices are validated against the same field limits and the role's
/// connection settings. The 8500 ms interruption budget is checked only when
/// the role has payload standby, using its connection idle/check settings and
/// the chosen policy's loss grace; `slow_failover` controls that budget.
/// Production binaries use [`RoleOptions::default`]; controlled fixtures
/// tighten the same validated struct, never bypass it.
#[derive(Clone, Debug, Default)]
pub struct RoleOptions {
    pub policy: Option<PolicyConfig>,
    /// Whether the role asks its router to forward the port of its endpoint (leaf PORT-1, step
    /// 3c). The library default is off; the products turn it on.
    pub router_mapping: crate::network::ports::mapping::RouterMapping,
}

/// The environment variable that turns the router mapping of the products off (`off`, `0`, `no`
/// or `false`).
pub const ROUTER_MAPPING_ENV: &str = "SHAAR_ROUTER_MAPPING";

impl RoleOptions {
    /// The options of the products: the default policy, and the router mapping on unless the
    /// environment variable [`ROUTER_MAPPING_ENV`] says it is off. The mapping asks the home router
    /// for a forward of the port the endpoint is bound to and deletes it when the role closes.
    #[must_use]
    pub fn products() -> Self {
        Self {
            router_mapping: mapping_setting(std::env::var(ROUTER_MAPPING_ENV).ok().as_deref()),
            ..Self::default()
        }
    }

    /// Resolves and validates the role policy against the connection settings.
    /// An explicit policy is honored exactly, including an explicit default.
    pub(crate) fn effective_policy(
        &self,
        settings: crate::ConnectionSettings,
        payload_standby: bool,
    ) -> Result<PolicyConfig, StartupError> {
        let policy = self.policy.unwrap_or_else(|| settings.policy());
        let chosen_settings = crate::ConnectionSettings {
            loss_grace_ms: policy.loss_grace,
            retry_base_ms: policy.backoff_base,
            retry_cap_ms: policy.backoff_cap,
            maintenance_cap_ms: policy.maintenance_cap,
            max_attempts: u64::from(policy.max_attempts),
            ..settings
        };
        chosen_settings
            .validate(payload_standby)
            .map_err(StartupError::InvalidConnectionSetting)?;
        policy.validate().map_err(|error| match error {
            ConfigError::Zero(field) => StartupError::InvalidConnectionSetting(match field {
                "attempt_timeout" => "connection.attempt_timeout",
                "stable_hold" => "connection.stable_hold",
                _ => return StartupError::InvalidPolicy,
            }),
            ConfigError::BackoffAboveCap => {
                StartupError::InvalidConnectionSetting("connection.retry_cap_ms")
            }
        })?;
        Ok(policy)
    }
}

/// Application code that serves admitted streams instead of the fixed TCP target; it gets
/// the authenticated client key and one stream per request.
pub type StreamHandler = std::sync::Arc<
    dyn Fn(
            crate::identity::PeerKey,
            crate::network::ServiceStream,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// Waits for terminal composition cleanup; incomplete attempts retain the owner.
/// cancel-safe: YES — only the waiter borrows the retained startup handle.
async fn shutdown_start(
    start: &mut crate::startup::resources::SharedResourcesStart,
) -> Result<(), StartupError> {
    loop {
        let result = start.shutdown().await;
        if !start.shutdown_pending() {
            return result;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

/// Internal event seam, observed only by in-crate tests. Production callers
/// pass no observer; the run functions emit into `None` and behave identically.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoleEvent {
    Admitted,
    /// The server's independently bound native socket, not a client route choice.
    NativeBound(std::net::SocketAddr),
    ListenerReady(std::net::SocketAddr),
    RouteActive(PathKind),
    SessionAdmitted(PathKind),
    /// Test-only observation of a REAL overlay bearer refusal: a tracked
    /// acceptor dropped the bearer before any handler or target (no recorded
    /// provenance), so the rank is visible at the live loop.
    OverlayRefused(BackupId),
    /// Test-only observation of a REAL typed admission denial
    /// (`NetworkError::AccessDenied`) at the server accept seam.
    AdmissionDenied(PathKind),
    /// Test-only observation of a REAL admission-capacity refusal at the
    /// accept seam (one shared bounded pool across paths).
    AdmissionCapacity(PathKind),
    /// Test-only observation of a real pending composition close and the
    /// first retained close error stage in the server continuation.
    ClosePending {
        stage: &'static str,
    },
    /// Test-only observation of the REAL Yggdrasil payload-pair
    /// acquisition result (true = the pair was transferred live).
    YggPayloadAcquired(bool),
    /// Owner observations are emitted only at actual policy/dial progress;
    /// `observed_at` provides the common Tokio monotonic timeline for route holds.
    NativeOwner {
        observation: NativeObservation,
        observed_at: tokio::time::Instant,
    },
    /// The client role switched its active route to native at this instant.
    NativeRouteActive(tokio::time::Instant),
    /// A round of attempts ended and the pause before the next one began.
    RoundPaused,
    BirthdayResolve,
    BirthdayDirect,
    BirthdayPunch,
    BirthdayHitReceiverClosed,
    /// The leased path actually handed to a newly spawned TCP forward worker.
    ForwardStarted(PathKind),
}

/// Hard bound on recorded role events. Route switches can repeat without
/// limit, so an unbounded log is not acceptable: once the log holds
/// `MAX_ROLE_EVENTS` events it is sealed — further events are dropped while
/// the retained prefix keeps replaying truthfully. A wait for an event that
/// would only be recorded after the seal times out; bounded fixtures consume
/// events promptly, and the seal is observable behavior, not a silent lie.
#[cfg(test)]
pub(crate) const MAX_ROLE_EVENTS: usize = 4096;

/// One test-only trace marker of the dial path, with the kind of the step, the emitted line if
/// the step has one, and the virtual time the marker was recorded at.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct RoleTrace {
    pub(crate) kind: &'static str,
    pub(crate) line: Option<String>,
    pub(crate) at: tokio::time::Instant,
}

/// Bounded role-event log for the cfg(test) fixtures: the first
/// `MAX_ROLE_EVENTS` events are retained in insertion order and replay
/// truthfully (`find`/`snapshot`/`wait` keep their semantics over the
/// retained prefix); later events are dropped once sealed. `version` wakes
/// waiters. Waiters rescan under the mutex, so no retained event can be
/// missed regardless of scheduling.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct RoleEventLog {
    events: std::sync::Arc<std::sync::Mutex<Vec<RoleEvent>>>,
    traces: std::sync::Arc<std::sync::Mutex<Vec<RoleTrace>>>,
    version: std::sync::Arc<tokio::sync::watch::Sender<usize>>,
    native_frames: Option<std::sync::Arc<crate::network::RoleFrames>>,
}

#[cfg(test)]
impl RoleEventLog {
    pub(crate) fn new() -> Self {
        let (version, _) = tokio::sync::watch::channel(0usize);
        Self {
            events: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            traces: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            version: std::sync::Arc::new(version),
            native_frames: None,
        }
    }

    pub(crate) fn observe_native_frames(&mut self) -> std::sync::Arc<crate::network::RoleFrames> {
        assert!(
            self.native_frames.is_none(),
            "native observer already attached"
        );
        let capture = crate::network::RoleFrames::new();
        self.native_frames = Some(std::sync::Arc::clone(&capture));
        capture
    }

    pub(super) fn capture_native(&self, session: &crate::network::Session) {
        if let Some(capture) = &self.native_frames {
            capture.capture(session);
        }
    }

    /// Records one test-only trace marker, bounded like the events (the seal drops further
    /// markers silently; bounded fixtures consume them promptly). Synchronous (mutex only).
    pub(crate) fn record_trace(&self, kind: &'static str, line: Option<String>) {
        let mut traces = self
            .traces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if traces.len() >= MAX_ROLE_EVENTS {
            return;
        }
        traces.push(RoleTrace {
            kind,
            line,
            at: tokio::time::Instant::now(),
        });
    }

    /// Ordered snapshot of every recorded trace marker.
    pub(crate) fn trace_snapshot(&self) -> Vec<RoleTrace> {
        self.traces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Appends one event and wakes every waiter. Synchronous (mutex only).
    pub(crate) fn record(&self, event: RoleEvent) {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if events.len() >= MAX_ROLE_EVENTS {
            // Sealed: drop the event, no version bump, no wake.
            return;
        }
        events.push(event);
        drop(events);
        // Always notifies: bounded tests consume events promptly.
        self.version.send_modify(|version| *version += 1);
    }

    /// First recorded event matching `pred`, in insertion order.
    pub(crate) fn find(&self, pred: &dyn Fn(&RoleEvent) -> bool) -> Option<RoleEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .copied()
            .find(|event| pred(event))
    }

    /// Ordered snapshot of every recorded event.
    pub(crate) fn snapshot(&self) -> Vec<RoleEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Bounded-wakeup wait: the version mark is borrowed BEFORE the scan, so
    /// an event recorded between scan and wait still wakes this waiter.
    /// cancel-safe: YES — cancellation only abandons the waiter.
    pub(crate) async fn wait(&self, pred: impl Fn(&RoleEvent) -> bool) -> RoleEvent {
        let mut version = self.version.subscribe();
        loop {
            let _ = version.borrow_and_update();
            if let Some(event) = self.find(&pred) {
                return event;
            }
            let _ = version.changed().await;
        }
    }

    /// Cursor-aware bounded-wakeup wait: like `wait`, but only events at
    /// index `>= cursor` (the bounded retained prefix) can match, so a fresh
    /// event AFTER the cursor is required. The version mark is subscribed
    /// BEFORE the scan, so an event recorded between scan and wait still
    /// wakes this waiter. `cursor` must be `<= snapshot().len()` (the log
    /// never shrinks its retained prefix). cancel-safe: YES.
    pub(crate) async fn wait_after(
        &self,
        cursor: usize,
        pred: impl Fn(&RoleEvent) -> bool,
    ) -> RoleEvent {
        let mut version = self.version.subscribe();
        loop {
            let _ = version.borrow_and_update();
            {
                let events = self
                    .events
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(event) = events
                    .iter()
                    .skip(cursor)
                    .copied()
                    .find(|event| pred(event))
                {
                    return event;
                }
            }
            let _ = version.changed().await;
        }
    }
}

/// Forwards one event into the log when an observer is attached; a no-op
/// otherwise.
#[cfg(test)]
fn emit(events: Option<&RoleEventLog>, event: RoleEvent) {
    if let Some(events) = events {
        events.record(event);
    }
}

/// Test-only observation of the REAL Yggdrasil payload-pair acquisition
/// result; keeps role-side call sites short enough for one-line formatting.
#[cfg(test)]
fn emit_payload_acquired(events: Option<&RoleEventLog>, acquired: bool) {
    emit(events, RoleEvent::YggPayloadAcquired(acquired));
}

#[cfg(test)]
pub(crate) fn emit_hit_receiver_closed(events: Option<&RoleEventLog>) {
    emit(events, RoleEvent::BirthdayHitReceiverClosed);
}

/// The boxed joined-close continuation of the retained client role.
pub(super) type ClientCloseContinuation =
    dyn std::future::Future<Output = Result<(), StartupError>>;

/// Attaches the cfg(test) event observer without adding production API.
#[cfg(test)]
pub(super) fn observe_owner<D, F>(
    owner: Result<StandbyOwner<D, F>, ConfigError>,
    events: Option<RoleEventLog>,
) -> Result<StandbyOwner<D, F>, ConfigError>
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    owner.map(|mut owner| {
        if let Some(events) = events {
            owner.set_observer(move |observation| {
                events.record(RoleEvent::NativeOwner {
                    observation,
                    observed_at: tokio::time::Instant::now(),
                });
            });
        }
        owner
    })
}

/// Boxes a standby owner into the object-safe seam; the futures are NOT
/// `Send` and are polled inline, never spawned.
pub(super) fn boxed_owner<D, F>(owner: StandbyOwner<D, F>) -> Box<dyn ErasedClientOwner>
where
    D: Dialer + 'static,
    D::Link: RouteLink,
    F: Dialer + 'static,
    F::Link: RouteLink,
{
    Box::new(owner)
}

#[cfg(test)]
pub(crate) async fn serve_server_with_events(
    config: &crate::config::ServerConfig,
    identity: &crate::identity::Identity,
    allowlist: crate::network::Allowlist,
    limits: crate::network::Limits,
    options: RoleOptions,
    shutdown: impl std::future::Future<Output = ()>,
    events: RoleEventLog,
) -> Result<(), StartupError> {
    let mut role = server::ServerRole::with_events(
        config.clone(),
        identity,
        allowlist,
        limits,
        options,
        events,
    )?;
    let mut shutdown = std::pin::pin!(shutdown);
    let outcome = match role.start().await {
        Ok(()) => role.run(&mut shutdown).await,
        Err(error) => Err(error),
    };
    let close_result = role.shutdown().await;
    outcome.and(close_result)
}

#[cfg(test)]
pub(crate) async fn serve_client_with_events(
    config: &crate::config::ClientConfig,
    identity: &crate::identity::Identity,
    limits: crate::network::Limits,
    options: RoleOptions,
    shutdown: impl std::future::Future<Output = ()>,
    events: RoleEventLog,
) -> Result<(), StartupError> {
    let mut role =
        client::ClientRole::with_events(config.clone(), identity, limits, options, events)?;
    let mut shutdown = std::pin::pin!(shutdown);
    let outcome = match role.start().await {
        Ok(()) => role.run(&mut shutdown).await,
        Err(error) => Err(error),
    };
    let close_result = role.shutdown().await;
    outcome.and(close_result)
}

pub use client::ClientRole;
pub use server::ServerRole;

#[cfg(test)]
fn emit_server_admission(parts: &server::ServerParts) {
    emit(parts.events.as_ref(), RoleEvent::Admitted);
    if let Some(endpoint) = parts.endpoint.as_ref() {
        emit(
            parts.events.as_ref(),
            RoleEvent::NativeBound(endpoint.local_addr()),
        );
    }
    emit_payload_acquired(parts.events.as_ref(), parts.payload.is_some());
}

/// The router mapping a value of [`ROUTER_MAPPING_ENV`] asks for; no value means the home router.
fn mapping_setting(value: Option<&str>) -> crate::network::ports::mapping::RouterMapping {
    use crate::network::ports::mapping::RouterMapping;
    match value
        .map(|text| text.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("off" | "0" | "no" | "false") => RouterMapping::Off,
        _ => RouterMapping::HomeRouter,
    }
}

#[cfg(test)]
mod options_tests {
    use super::*;
    use crate::network::ports::mapping::RouterMapping;

    #[test]
    fn the_products_map_through_the_home_router_unless_the_environment_says_off() {
        assert_eq!(mapping_setting(None), RouterMapping::HomeRouter);
        for on in ["on", "1", "yes", "true", "", "anything"] {
            assert_eq!(
                mapping_setting(Some(on)),
                RouterMapping::HomeRouter,
                "{on:?}"
            );
        }
        for off in ["off", "OFF", " Off ", "0", "no", "false", "False"] {
            assert_eq!(mapping_setting(Some(off)), RouterMapping::Off, "{off:?}");
        }
    }

    #[test]
    fn zero_attempt_timeout_is_reported_as_a_connection_setting() {
        let options = RoleOptions {
            policy: Some(PolicyConfig {
                attempt_timeout: 0,
                ..PolicyConfig::default()
            }),
            ..RoleOptions::default()
        };
        assert!(matches!(
            options.effective_policy(crate::ConnectionSettings::default(), true),
            Err(StartupError::InvalidConnectionSetting(
                "connection.attempt_timeout"
            ))
        ));
    }

    #[test]
    fn zero_stable_hold_is_reported_as_a_connection_setting() {
        let options = RoleOptions {
            policy: Some(PolicyConfig {
                stable_hold: 0,
                ..PolicyConfig::default()
            }),
            ..RoleOptions::default()
        };
        assert!(matches!(
            options.effective_policy(crate::ConnectionSettings::default(), true),
            Err(StartupError::InvalidConnectionSetting(
                "connection.stable_hold"
            ))
        ));
    }

    #[test]
    fn explicit_policy_overbudget_is_allowed_for_slow_failover_or_without_standby() {
        let slow_failover = crate::ConnectionSettings {
            idle_ms: 20_000,
            slow_failover: true,
            ..crate::ConnectionSettings::default()
        };
        let no_slow_failover = crate::ConnectionSettings {
            idle_ms: 20_000,
            slow_failover: false,
            ..crate::ConnectionSettings::default()
        };
        let options = RoleOptions {
            policy: Some(PolicyConfig::default()),
            ..RoleOptions::default()
        };
        assert!(options.effective_policy(slow_failover, true).is_ok());
        assert!(options.effective_policy(no_slow_failover, false).is_ok());
    }

    #[test]
    fn the_library_default_asks_for_no_mapping() {
        assert_eq!(RoleOptions::default().router_mapping, RouterMapping::Off);
    }
}
