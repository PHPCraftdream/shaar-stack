//! The composed production server role: a retained, cancellation-safe phase machine.
//!
//! One shared bounded admission pool covers native/signaling and Yggdrasil
//! payload paths (the server contract: `start_shared(.., true)`). Sessions
//! on either path are served against the fixed loopback target with
//! watch-driven stop and a bounded, joined session set.
//!
//! Destination-relay reservation lifecycle: after the live transfer of the
//! native endpoint, the server reserves the configured pinned relay address
//! with a bounded retry, storing any in-flight reserve on the role so a
//! cancelled waiter parks it (the carrier record stays `Pending`) and a
//! resumed waiter polls the SAME operation. The reservation is what makes
//! key-directed negotiation through the relay reachable for connecting
//! clients; it is released during the role's joined close while signaling is
//! still alive, and reconciled carrier-side by the endpoint close otherwise.
//! This reservation lifecycle applies ONLY when a relay is configured: the
//! relay-optional composition (leaf L0) skips the reservation entirely and
//! goes live directly.
//!
//! Cancellation contract: waiter cancellation of [`ServerRole::start`],
//! [`ServerRole::run`] or [`ServerRole::shutdown`] never drops an owner —
//! ownership is retained across cancellation by keeping every owner inside
//! the phase. The native accept arm and the Yggdrasil accept arm are both
//! cancel-safe per their SDK contracts (`network/admission/mod.rs` and
//! `network/admission/ygg/mod.rs`): a losing select arm parks the polled
//! attempt in its endpoint's pending set and the next loop iteration
//! completes the SAME handshake, so no handshake is abandoned; a failed
//! parked handshake is returned as its own error. Dropping the whole role
//! restores the owned owners into the retained composition synchronously;
//! the composition owner task's ordered close (watcher stop + withdraw +
//! Mainline close, payload before bridge, native endpoint close last) then
//! closes them and drops still-parked handshakes.

use iroh_base::PublicKey;
use shaar_p2p::RelayAddr;
use shaar_ygg::YggPump;
use tokio::task::JoinSet;

use super::server_close::{
    RELAY_RESERVE_ATTEMPTS, ReserveOperation, ServerCloseContinuation, reserve_pause,
};
use crate::config::ServerConfig;
use crate::identity::{AddressKey, Identity};
use crate::network::{
    Allowlist, ForwardError, Limits, NetworkError, ServeReport, Session, SignaledEndpoint,
    YggEndpoint,
};
use crate::network::{observe, signaling::RelayOperations};
use crate::path::PathKind;
use crate::startup::StartupError;
use crate::startup::preflight::{preflight_server, resolve::resolve_network};
use crate::startup::resources::{SharedResources, SharedResourcesStart};
#[cfg(test)]
use crate::startup::role::{RoleEvent, RoleEventLog, emit};
use crate::startup::role::{RoleOptions, StreamHandler, server_close};

#[cfg(test)]
#[path = "server_seams.rs"]
mod test_seams;

/// Watch sender/receiver pair that stops the accept loop's session arms.
type StopWatch = (
    tokio::sync::watch::Sender<bool>,
    tokio::sync::watch::Receiver<bool>,
);

/// Everything the live role owns, kept together so cancellation strands nothing.
pub(super) struct ServerParts {
    pub(super) start: SharedResourcesStart,
    pub(super) resources: SharedResources,
    /// This Server identity's bootstrap hosts, carried to its spray responder independently of the
    /// process-global Mainline/NAT vote observation.
    pub(super) nodes: crate::network::signaling::spray::KnownNodes,
    /// Owned native endpoint; `accept` needs `&mut`, so exclusive.
    pub(super) endpoint: Option<SignaledEndpoint>,
    /// Owned Yggdrasil payload pair (endpoint, pump).
    pub(super) payload: Option<(YggEndpoint, YggPump)>,
    /// Relay operations handle cloned at the live transfer.
    pub(super) relay_ops: Option<RelayOperations>,
    /// The configured pinned relay address, if derivation succeeded.
    pub(super) relay_addr: Option<RelayAddr>,
    /// The destination reservation was established at startup.
    pub(super) reserved: bool,
    pub(super) stop: Option<StopWatch>,
    pub(super) sessions: JoinSet<(PathKind, Result<ServeReport, ForwardError>)>,
    /// Set once `YggPump::run` returned its cached outcome; disables the pump.
    pub(super) pump_finished: bool,
    /// Set after a Yggdrasil accept `Closed` or pump error; disables that arm.
    pub(super) ygg_down: bool,
    /// Cached fatal outcome; the loop breaks and `run` returns it.
    pub(super) outcome: Option<StartupError>,
    /// Set by the joined close so `Drop` skips the best-effort restore.
    pub(super) joined: bool,
    /// Role-side reserve attempts, retained across cancellation (the carrier
    /// caps one record at three attempts and forgets failed records).
    pub(super) reserve_attempts: usize,
    /// Earliest next reserve retry, on the controller's backoff scale
    /// (`500ms * 2^attempts + jitter`); retained across cancellation.
    pub(super) reserve_not_before: Option<tokio::time::Instant>,
    /// The stored in-flight reserve operation, if started and not yet resolved.
    pub(super) reserve_op: Option<ReserveOperation>,
    /// Leaf L4 punch responder task handle; joined with a bounded await on
    /// close (abort + join) and abort-only on degraded drop. Present only for
    /// relay-less compositions that retained a Yggdrasil bridge.
    pub(super) punch_task: Option<tokio::task::JoinHandle<()>>,
    /// Birthday-trial hit sessions (leaf BDAY-2c-2); the responder holds the sender side.
    pub(super) hits: Option<tokio::sync::mpsc::Receiver<Session>>,
    /// Set once every sender is gone, which disables the hit arm of the accept loop.
    pub(super) hits_down: bool,
    /// The keeper of the router mapping of the endpoint's port (leaf PORT-1, step 3c); stopped,
    /// which deletes the mapping, by the joined close, and ended by `Drop` otherwise.
    pub(super) mapping: Option<crate::network::ports::mapping::Keeper>,
    #[cfg(test)]
    pub(super) events: Option<RoleEventLog>,
}

impl ServerParts {
    pub(super) fn new(
        start: SharedResourcesStart,
        resources: SharedResources,
        relay_addr: Option<RelayAddr>,
        nodes: crate::network::signaling::spray::KnownNodes,
        #[cfg(test)] events: Option<RoleEventLog>,
    ) -> Self {
        Self {
            start,
            resources,
            nodes,
            endpoint: None,
            payload: None,
            relay_ops: None,
            relay_addr,
            reserved: false,
            stop: None,
            sessions: JoinSet::new(),
            pump_finished: false,
            ygg_down: false,
            outcome: None,
            joined: false,
            reserve_attempts: 0,
            reserve_not_before: None,
            reserve_op: None,
            punch_task: None,
            hits: None,
            hits_down: false,
            mapping: None,
            #[cfg(test)]
            events,
        }
    }
}

/// Retained server phase; owners live in the phase, so cancellation loses nothing.
enum ServerPhase {
    New,
    Starting(SharedResourcesStart),
    Admitted(Box<ServerParts>),
    Live(Box<ServerParts>),
    Closing(std::pin::Pin<Box<ServerCloseContinuation>>),
    Done(Result<(), StartupError>),
}

/// Public retained server role. Intentionally not `Send`: the accept loop
/// split-borrows its payload pair across `select!` arms and the phase holds
/// retained non-Send owners.
pub struct ServerRole {
    config: ServerConfig,
    identity: Identity,
    allowlist: Allowlist,
    limits: Limits,
    options: RoleOptions,
    /// Serves admitted streams in-process instead of the configured TCP target.
    handler: Option<StreamHandler>,
    /// The facade builder's in-memory address key, if any.
    address_key: Option<AddressKey>,
    #[cfg(test)]
    events: Option<RoleEventLog>,
    phase: ServerPhase,
}

impl ServerRole {
    /// Validates the options only; no I/O. The allowlist is taken by value
    /// (not `Clone`) and its keys preflight the composed plan.
    pub fn new(
        config: ServerConfig,
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        options: RoleOptions,
    ) -> Result<Self, StartupError> {
        options.validate()?;
        Ok(Self {
            config,
            identity: identity.clone(),
            allowlist,
            limits,
            options,
            handler: None,
            address_key: None,
            #[cfg(test)]
            events: None,
            phase: ServerPhase::New,
        })
    }

    /// Serves admitted streams with `handler` instead of the configured TCP target.
    pub fn with_handler(mut self, handler: StreamHandler) -> Self {
        self.handler = Some(handler);
        self
    }

    /// Installs the facade builder's in-memory address key for encrypted publication.
    pub(crate) fn with_address_key(mut self, key: AddressKey) -> Self {
        self.address_key = Some(key);
        self
    }

    /// Native (IPv4) endpoint address once started; `None` before start and
    /// after close. A wildcard IP means all interfaces. Call between
    /// `start` and `run`.
    pub fn native_addr(&self) -> Option<std::net::SocketAddr> {
        match &self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                parts.endpoint.as_ref().map(SignaledEndpoint::local_addr)
            }
            _ => None,
        }
    }

    /// Resumable startup: preflight, composition start, live transfer and
    /// the reservation. Cancel-safe: YES — ownership is retained across
    /// cancellation (state lives in the phase); `run`'s accept arms are
    /// individually cancel-safe per the SDK contracts.
    pub async fn start(&mut self) -> Result<(), StartupError> {
        loop {
            // Terminal phases are answered without touching the state.
            if !matches!(
                self.phase,
                ServerPhase::New | ServerPhase::Starting(_) | ServerPhase::Admitted(_)
            ) {
                return match &self.phase {
                    ServerPhase::Live(_) => Ok(()),
                    ServerPhase::Closing(_) => Err(StartupError::Close {
                        stage: "role-closing",
                    }),
                    ServerPhase::Done(result) => result.clone(),
                    _ => unreachable!("terminal phase handled above"),
                };
            }
            match std::mem::replace(&mut self.phase, ServerPhase::New) {
                ServerPhase::New => {
                    // Idempotent: already validated at construction.
                    self.options.validate()?;
                    // Cancel-safe: the phase stays `New` until the lookup completes.
                    if let Some(network) = resolve_network(self.config.network()).await? {
                        self.config.set_network(network);
                    }
                    let keys: Vec<PublicKey> = self.allowlist.keys().collect();
                    let mut plan = preflight_server(&self.config, &self.identity, &keys)?;
                    plan.install_in_memory_address_key(self.address_key.as_ref());
                    // The server contract: ONE shared bounded admission pool.
                    let start = SharedResourcesStart::start_shared(
                        &self.identity,
                        &plan,
                        self.limits,
                        true,
                    );
                    self.phase = ServerPhase::Starting(start);
                }
                ServerPhase::Starting(start) => {
                    // Re-seat before awaiting: state lives in the phase.
                    self.phase = ServerPhase::Starting(start);
                    let ServerPhase::Starting(start) = &mut self.phase else {
                        unreachable!("re-seated starting phase")
                    };
                    let resources = match start.wait().await {
                        Err(error) => return Err(error),
                        Ok(resources) => resources,
                    };
                    // Everything below is synchronous: take the phase back.
                    let start = match std::mem::replace(&mut self.phase, ServerPhase::New) {
                        ServerPhase::Starting(start) => start,
                        _ => unreachable!("re-seated starting phase"),
                    };
                    // `None` after preflight is a truthful startup failure.
                    let relay_addr = self
                        .config
                        .network()
                        .and_then(|network| network.signaling())
                        .and_then(|signaling| signaling.relay())
                        .and_then(|(peer_id, address)| RelayAddr::new(*peer_id, *address).ok());
                    let payload = resources.take_ygg_payload();
                    // Live-role transfer: `None` fails truthfully.
                    let transferred = resources.take_native_live();
                    let nodes = self
                        .config
                        .network()
                        .and_then(|network| network.mainline())
                        .map_or_else(
                            || crate::network::signaling::spray::remember_nodes(&[]),
                            |mainline| {
                                crate::network::signaling::spray::remember_nodes(
                                    mainline.bootstrap(),
                                )
                            },
                        );
                    let mut parts = ServerParts::new(
                        start,
                        resources,
                        relay_addr,
                        nodes,
                        #[cfg(test)]
                        self.events.clone(),
                    );
                    parts.payload = payload;
                    let outcome = match transferred {
                        Some((endpoint, relay_ops)) => {
                            // Starting the keeper does not wait, so the phase below stays cancel-safe.
                            parts.mapping =
                                self.options.router_mapping.start(endpoint.local_addr());
                            parts.endpoint = Some(endpoint);
                            parts.relay_ops = Some(relay_ops);
                            None
                        }
                        // Truthful startup failure, never a silent fallback.
                        None => Some(StartupError::Close {
                            stage: "native-transfer",
                        }),
                    };
                    if let Some(error) = outcome {
                        parts.outcome = Some(error);
                        return self.begin_close(Box::new(parts)).await;
                    }
                    self.phase = ServerPhase::Admitted(Box::new(parts));
                }
                ServerPhase::Admitted(parts) => {
                    // Re-seat before awaiting: state lives in the phase.
                    self.phase = ServerPhase::Admitted(parts);
                    let ServerPhase::Admitted(parts) = &mut self.phase else {
                        unreachable!("re-seated admitted phase")
                    };
                    // Grounded in the carrier controller: a cancelled waiter
                    // parks its in-flight reserve here (no abandonment while
                    // the role lives); the record is stopped only when the
                    // whole role drops the stored receiver. Each attempt
                    // checks `has_reservation` first and pauses on the
                    // controller's own scale; state lives in `parts`.
                    let mut reserve_failed = false;
                    // Relay-optional composition (L0): without configured relay
                    // settings the reservation phase does not exist — go live
                    // without any reserve attempt.
                    while let Some(relay_addr) = parts.relay_addr {
                        // An already-active record short-circuits for free.
                        if parts
                            .relay_ops
                            .as_ref()
                            .is_some_and(|ops| ops.has_reservation(relay_addr))
                        {
                            parts.reserved = true;
                            break;
                        }
                        // Poll the STORED in-flight operation first: a
                        // cancelled waiter parked its reserve here (command
                        // submitted once), so resumption polls the SAME
                        // future, spending no new attempt.
                        if parts.reserve_op.is_some() {
                            let result = match parts.reserve_op.as_mut() {
                                Some(op) => op.await,
                                None => unreachable!("stored reserve operation checked"),
                            };
                            parts.reserve_op = None;
                            if result.is_ok() {
                                parts.reserved = true;
                                break;
                            }
                            parts.reserve_not_before = Some(
                                tokio::time::Instant::now() + reserve_pause(parts.reserve_attempts),
                            );
                            continue;
                        }
                        if parts.reserve_attempts >= RELAY_RESERVE_ATTEMPTS {
                            reserve_failed = true;
                            break;
                        }
                        if let Some(not_before) = parts.reserve_not_before {
                            if tokio::time::Instant::now() < not_before {
                                tokio::time::sleep_until(not_before).await;
                                continue;
                            }
                            parts.reserve_not_before = None;
                        }
                        // Start ONE stored operation; `relay_ops` is cloned to end the borrow.
                        let ops = parts
                            .relay_ops
                            .clone()
                            .expect("admitted server holds relay operations");
                        parts.reserve_attempts += 1;
                        parts.reserve_op = Some(Box::pin(async move {
                            ops.reserve(relay_addr).await.map(|_| ())
                        }));
                    }
                    if reserve_failed {
                        let mut parts = match std::mem::replace(&mut self.phase, ServerPhase::New) {
                            ServerPhase::Admitted(parts) => parts,
                            _ => unreachable!("re-seated admitted phase"),
                        };
                        parts.outcome = Some(StartupError::RelayReserve);
                        return self.begin_close(parts).await;
                    }
                    self.phase = match std::mem::replace(&mut self.phase, ServerPhase::New) {
                        ServerPhase::Admitted(parts) => ServerPhase::Live(parts),
                        _ => unreachable!("re-seated admitted phase"),
                    };
                    return Ok(());
                }
                // These arms are loop invariants; the predicate above
                // already answered Live/Closing/Done.
                ServerPhase::Live(_) | ServerPhase::Closing(_) | ServerPhase::Done(_) => {
                    unreachable!("terminal phases are answered before the phase take")
                }
            }
        }
    }

    /// Resumable accept loop over the native endpoint and, while the
    /// transferred payload pair is live, the Yggdrasil endpoint, with the
    /// pump drive and a bounded session set. Cancel-safe: YES — ownership
    /// is retained across cancellation (the phase keeps every owner), and
    /// both accept arms are cancel-safe per `network/admission/mod.rs` and
    /// `network/admission/ygg/mod.rs`: a losing select arm parks the polled
    /// attempt in its endpoint (bounded by the pending cap), the next run
    /// completes the SAME handshake, and a failed parked handshake is
    /// returned as its own error; close drops still-parked handshakes.
    pub async fn run(
        &mut self,
        shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    ) -> Result<(), StartupError> {
        if !matches!(self.phase, ServerPhase::Live(_)) {
            // Terminal or not-yet-live phases are answered untouched.
            let phase = std::mem::replace(&mut self.phase, ServerPhase::Done(Ok(())));
            let error = match &phase {
                ServerPhase::Closing(_) => Some(StartupError::Close {
                    stage: "role-closing",
                }),
                ServerPhase::Done(result) => result.clone().err(),
                _ => Some(StartupError::Close {
                    stage: "role-not-started",
                }),
            };
            self.phase = phase;
            return match error {
                Some(error) => Err(error),
                None => Ok(()),
            };
        }
        let ServerPhase::Live(parts) = &mut self.phase else {
            unreachable!("re-seated live phase")
        };
        if parts.stop.is_none() {
            parts.stop = Some(tokio::sync::watch::channel(false));
        }
        // Relay-less compositions answer authenticated punch offers over the
        // retained Yggdrasil bridge (leaf L4), a pinned relay over the carrier
        // side channel (leaf L4b); the responder owns burst execution END TO
        // END, off the accept loop and capped (Finding 1): the accept loop
        // never runs a probe burst.
        if parts.punch_task.is_none() {
            server_close::spawn_responders(parts, &self.identity, &self.allowlist, self.limits);
        }
        let outcome = drive_loop(
            parts,
            self.limits,
            &self.config,
            self.handler.as_ref(),
            shutdown,
        )
        .await;
        let parts = match std::mem::replace(&mut self.phase, ServerPhase::Done(Ok(()))) {
            ServerPhase::Live(parts) => parts,
            _ => unreachable!("re-seated live phase"),
        };
        self.phase = ServerPhase::Live(parts);
        match outcome {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Resumable joined shutdown. The joined cleanup is stored as a boxed
    /// continuation, so cancelling this waiter keeps it resumable.
    /// Cancel-safe: YES.
    pub async fn shutdown(&mut self) -> Result<(), StartupError> {
        // Incomplete cleanup leaves the phase `Starting`, so command/join
        // routes stay owned for retry; the result is cached once.
        if let ServerPhase::Starting(start) = &mut self.phase {
            let result = super::shutdown_start(start).await;
            let cached = result.clone();
            self.phase = ServerPhase::Done(cached);
            return result;
        }
        loop {
            match std::mem::replace(&mut self.phase, ServerPhase::Done(Ok(()))) {
                ServerPhase::New => return Ok(()),
                // Handled above, before the phase take.
                ServerPhase::Starting(_) => unreachable!("Starting handled before the phase take"),
                ServerPhase::Done(result) => {
                    self.phase = ServerPhase::Done(result.clone());
                    return result;
                }
                ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                    self.phase = ServerPhase::Closing(Box::pin(server_close::close_parts(*parts)));
                }
                ServerPhase::Closing(continuation) => {
                    self.phase = ServerPhase::Closing(continuation);
                    let ServerPhase::Closing(continuation) = &mut self.phase else {
                        unreachable!("re-seated closing phase")
                    };
                    let result = continuation.as_mut().await;
                    self.phase = ServerPhase::Done(result.clone());
                    return result;
                }
            }
        }
    }

    /// Boxes the joined close continuation and awaits it; `parts.outcome` is seeded first.
    async fn begin_close(&mut self, parts: Box<ServerParts>) -> Result<(), StartupError> {
        self.phase = ServerPhase::Closing(Box::pin(server_close::close_parts(*parts)));
        self.shutdown().await
    }
}

/// Drives the accept loop until a terminal condition; cached outcome if any.
async fn drive_loop(
    parts: &mut ServerParts,
    limits: Limits,
    config: &ServerConfig,
    handler: Option<&StreamHandler>,
    shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Option<StartupError> {
    if let Some(error) = parts.outcome.clone() {
        return Some(error);
    }
    #[cfg(test)]
    super::emit_server_admission(parts);
    loop {
        // Reap finished sessions without blocking on the accept arms.
        while let Some(joined) = parts.sessions.try_join_next() {
            match joined {
                Ok(outcome) => {
                    if server_close::reap_session(&outcome) {
                        parts.outcome = Some(StartupError::Close {
                            stage: "session-serve",
                        });
                    }
                }
                Err(_) => {
                    parts.outcome = Some(StartupError::Close {
                        stage: "session-serve",
                    });
                }
            }
        }
        if parts.outcome.is_some() {
            break;
        }
        // Split borrows: Ygg `accept(&mut self)` requires the exclusive
        // mutable endpoint, so both the endpoint and the pump are
        // split-borrowed mutably.
        let (mut ygg_endpoint, mut pump) = match parts.payload.as_mut() {
            Some(pair) => (Some(&mut pair.0), Some(&mut pair.1)),
            None => (None, None),
        };
        let mut hits = parts.hits.as_mut();
        tokio::select! {
            biased;
            () = &mut *shutdown => break,
            // Bounded gate: sessions are reaped before admitting more.
            result = parts.sessions.join_next(), if parts.sessions.len() >= limits.sessions => {
                match result {
                    Some(Ok(outcome)) => {
                        if server_close::reap_session(&outcome) {
                            parts.outcome = Some(StartupError::Close { stage: "session-serve" });
                            break;
                        }
                    }
                    Some(Err(_)) => {
                        parts.outcome = Some(StartupError::Close { stage: "session-serve" });
                        break;
                    }
                    None => {}
                }
            }
            accepted = parts
                .endpoint
                .as_mut()
                .expect("server holds the native endpoint while live")
                .accept() => match accepted {
                Ok(session) => {
                    observe::emit(observe::server_route(observe::RoutePath::Native));
                    #[cfg(test)]
                    if let Some(events) = &parts.events {
                        events.capture_native(&session);
                    }
                    #[cfg(test)]
                    emit(parts.events.as_ref(), RoleEvent::SessionAdmitted(PathKind::Native));
                    server_close::spawn_session(
                        &mut parts.sessions,
                        PathKind::Native,
                        session,
                        config,
                        &parts.stop.as_ref().expect("server holds the stop watch").1,
                        handler,
                    );
                }
                // Endpoint closed: serving cannot continue truthfully.
                Err(NetworkError::Closed) => {
                    parts.outcome = Some(StartupError::Close {
                        stage: "native-accept",
                    });
                    break;
                }
                Err(NetworkError::AccessDenied) => {
                    #[cfg(test)]
                    emit(parts.events.as_ref(), RoleEvent::AdmissionDenied(PathKind::Native));
                    eprintln!("shaar: rejected/failed session");
                }
                Err(NetworkError::Capacity) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::AdmissionCapacity(PathKind::Native),
                    );
                    eprintln!("shaar: rejected/failed session");
                }
                // Single rejected/failed admission attempt; the loop serves on.
                Err(error) => eprintln!("{}", error.rejected_line()),
            },
            accepted = async {
                ygg_endpoint
                    .as_mut()
                    .expect("ygg accept arm is guarded")
                    .accept()
                    .await
            }, if ygg_endpoint.is_some() && !parts.ygg_down => match accepted {
                Ok(session) => {
                    observe::emit(observe::server_route(observe::RoutePath::YggStandby));
                    #[cfg(test)]
                    emit(parts.events.as_ref(), RoleEvent::SessionAdmitted(PathKind::Yggdrasil));
                    server_close::spawn_session(
                        &mut parts.sessions,
                        PathKind::Yggdrasil,
                        session,
                        config,
                        &parts.stop.as_ref().expect("server holds the stop watch").1,
                        handler,
                    );
                }
                Err(NetworkError::Closed) => parts.ygg_down = true,
                Err(NetworkError::Capacity) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::AdmissionCapacity(PathKind::Yggdrasil),
                    );
                    eprintln!("shaar: rejected/failed session");
                }
                Err(error) => eprintln!("{}", error.rejected_line()),
            },
            // A session that a birthday-trial hit made (leaf BDAY-2c-2): direct, so Native, and
            // counted by the same session cap as any other.
            hit = async {
                hits.as_mut()
                    .expect("hit arm is guarded")
                    .recv()
                    .await
            }, if hits.is_some() && !parts.hits_down && parts.sessions.len() < limits.sessions => match hit {
                Some(session) => {
                    observe::emit(observe::server_route(observe::RoutePath::Native));
                    #[cfg(test)]
                    emit(parts.events.as_ref(), RoleEvent::SessionAdmitted(PathKind::Native));
                    server_close::spawn_session(
                        &mut parts.sessions,
                        PathKind::Native,
                        session,
                        config,
                        &parts.stop.as_ref().expect("server holds the stop watch").1,
                        handler,
                    );
                }
                None => {
                    #[cfg(test)]
                    parts.note_hit_receiver_closed_for_tests().await;
                    parts.hits_down = true;
                }
            },
            driven = async {
                pump.as_mut()
                    .expect("pump arm is guarded")
                    .run()
                    .await
            }, if pump.is_some() && !parts.pump_finished => {
                parts.pump_finished = true;
                if driven.is_err() {
                    parts.ygg_down = true;
                }
            },
        }
    }
    parts.outcome.clone()
}
