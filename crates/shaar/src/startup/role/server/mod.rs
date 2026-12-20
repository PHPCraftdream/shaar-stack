//! The composed production server role: a retained, cancellation-safe phase machine.
//! One shared bounded admission pool (`start_shared(.., true)`) covers native/signaling
//! and Yggdrasil payload paths against the fixed loopback target, with watch-driven stop
//! and a bounded, joined session set. When a relay is configured (leaf L0 skips it), the
//! pinned relay address is reserved with bounded retry after the live transfer; an
//! in-flight reserve is stored on the role so cancellation parks it and a resumed waiter
//! polls the SAME operation, released during the joined close while signaling lives.
//! Cancellation of `start`/`run`/`shutdown` never drops an owner (owners stay in the
//! phase; both accept arms are cancel-safe — a losing select arm parks the attempt in
//! its endpoint's pending set and the next iteration completes the SAME handshake).
//! Dropping the role restores owners into the retained composition, closed in order
//! (watcher stop, withdraw, Mainline close, payload before bridge, native endpoint last).

use shaar_p2p::RelayAddr;

pub(super) use super::server_close::ServerParts;
use super::server_close::{RELAY_RESERVE_ATTEMPTS, ServerCloseContinuation, reserve_pause};
use crate::config::{Fallback, ServerConfig};
use crate::identity::{AddressKey, Identity, PeerKey};
use crate::network::{Allowlist, Limits, SignaledEndpoint};
#[cfg(test)]
use crate::path::PathKind;
use crate::path::{AdapterError, AdapterRegistryBuilder, BackupId, OverlayAdapter};
use crate::startup::StartupError;
use crate::startup::facade::{
    BudgetError, SdkError, ServerBudget, attach_config_budget, attach_sdk_config_budget,
};
use crate::startup::preflight::{preflight_server, resolve::resolve_for_role};
use crate::startup::resources::{SharedResources, SharedResourcesStart};
#[cfg(test)]
use crate::startup::role::{RoleEvent, RoleEventLog};
use crate::startup::role::{RoleOptions, StreamHandler, server_close};

#[cfg(test)]
#[path = "../server_seams.rs"]
mod test_seams;

pub(in crate::startup::role) mod chain;
pub(in crate::startup) mod dispatch;
pub(in crate::startup) mod overlay;
mod serve;

/// Bounded test-only log of the EXACT worker-completion labels: fed from each joined
/// session task's `(kind, result)`, capped at [`super::server_close::WORKER_LABEL_LOG_CAP`].
#[cfg(test)]
pub(in crate::startup::role) type WorkerLabelLog = std::sync::Arc<std::sync::Mutex<Vec<PathKind>>>;

/// Retained server phase; owners live in the phase, so cancellation loses nothing.
enum ServerPhase {
    New,
    Starting(SharedResourcesStart),
    Admitted(Box<ServerParts>),
    Live(Box<ServerParts>),
    Closing(std::pin::Pin<Box<ServerCloseContinuation>>),
    Done(Result<(), StartupError>),
}

/// Public retained server role. Intentionally not `Send`: the accept loop split-borrows
/// its payload pair across `select!` arms and the phase holds retained non-Send owners.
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
    /// The facade's stream-budget registration; moves into the live parts at start.
    budget: Option<ServerBudget>,
    /// Adapters registered on the role thread; built into the live parts'
    /// registry before intake starts. `None` once `start` transferred the
    /// builder into the live parts: registration is then refused with a typed
    /// `AdapterError::ClosedRegistry`, because a late-registered adapter
    /// would never be consumed. After `shutdown`, the closed adapter objects
    /// live again in the slot below (see its qualifier). The marker below
    /// also turns on the moment shutdown begins, so a shutdown BEFORE the
    /// start transfer (the builder still in hand) is refused too.
    overlay: Option<AdapterRegistryBuilder>,
    /// Set the moment shutdown begins (and when `start` consumes the builder
    /// into the live parts): after it is set, `with_overlay_adapter` is
    /// refused with the typed [`AdapterError::ClosedRegistry`] regardless of
    /// whether the builder is still held — a late adapter on a closed or
    /// already-started role could never be consumed.
    registry_closed: bool,
    /// The ServerRole-owned shared slot the closed adapters return to: each
    /// acceptor returns its adapter here after its own close, and a close of
    /// adapters never handed to acceptors returns them here too. So after
    /// `shutdown` the returned registry holds the registered objects for
    /// acceptors whose close completed and returned — an acceptor aborted
    /// after the bounded join deadline cannot return its object. The `Arc` is
    /// cloned into the live parts at start; the inner lock is only ever taken
    /// for a synchronous push, never across an await.
    overlay_returned: overlay::ReturnedAdapters,
    #[cfg(test)]
    events: Option<RoleEventLog>,
    /// Test-only bounded log of the exact worker-completion labels, shared
    /// with the live parts at start so the accessor below reads it even after
    /// shutdown consumed the parts.
    #[cfg(test)]
    worker_labels: WorkerLabelLog,
    phase: ServerPhase,
}

impl ServerRole {
    /// Validates the options only; no I/O. The allowlist is taken by value (not `Clone`)
    /// and its keys preflight the composed plan. Budget fields are honored via the shared
    /// crate helper `attach_config_budget` (same transaction as
    /// [`crate::startup::attach_server_budget`]): explicit `program_streams` reconciled/
    /// installed, `program_threads` accepted when valid, identity registered under
    /// `weight` — all before any I/O. Callers that ALREADY attached a budget (the SDK
    /// facade) must use `new_with_attached_budget` so the identity registers exactly once;
    /// the composed CLI's direct path keeps [`crate::startup::attach_server_budget`].
    pub fn new(
        config: ServerConfig,
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        options: RoleOptions,
    ) -> Result<Self, StartupError> {
        options.validate()?;
        let budget = attach_budget(&config, identity)?;
        Ok(Self::composed(
            config, identity, allowlist, limits, options, budget,
        ))
    }

    /// Crate-private variant for callers that already attached the process budget through
    /// the shared transaction (either the refusing `attach_config_budget` hook or the
    /// accepting SDK facade entry): the registration is taken as is, never duplicated.
    /// The composed CLI's direct path keeps its own
    /// [`crate::startup::attach_server_budget`] call.
    pub(crate) fn new_with_attached_budget(
        config: ServerConfig,
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        options: RoleOptions,
        budget: Option<ServerBudget>,
    ) -> Result<Self, StartupError> {
        options.validate()?;
        Ok(Self::composed(
            config, identity, allowlist, limits, options, budget,
        ))
    }

    /// The single field assembly; every constructor ends here.
    fn composed(
        config: ServerConfig,
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        options: RoleOptions,
        budget: Option<ServerBudget>,
    ) -> Self {
        Self {
            config,
            identity: identity.clone(),
            allowlist,
            limits,
            options,
            handler: None,
            address_key: None,
            budget,
            overlay: Some(AdapterRegistryBuilder::new()),
            registry_closed: false,
            overlay_returned: overlay::returned_adapters(),
            #[cfg(test)]
            events: None,
            #[cfg(test)]
            worker_labels: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            phase: ServerPhase::New,
        }
    }

    /// Serves admitted streams with `handler` instead of the configured TCP target.
    pub fn with_handler(mut self, handler: StreamHandler) -> Self {
        self.handler = Some(handler);
        self
    }

    /// Serves under the program stream budget: the account is activated at admission and
    /// released with the role. `budget` is the opaque registration for this Server's
    /// identity (from [`crate::startup::attach_server_budget`] or the SDK builder); a
    /// registration for another identity is refused before any start I/O with
    /// [`BudgetError::IdentityMismatch`] (identity-key comparison only, no key material).
    pub fn with_stream_budget(mut self, budget: ServerBudget) -> Result<Self, BudgetError> {
        if budget.identity_key() != PeerKey::of(&self.identity) {
            return Err(BudgetError::IdentityMismatch);
        }
        self.budget = Some(budget);
        Ok(self)
    }

    /// Installs the facade builder's in-memory address key for encrypted publication.
    pub(crate) fn with_address_key(mut self, key: AddressKey) -> Self {
        self.address_key = Some(key);
        self
    }

    /// Registers one overlay adapter on the role thread, before any start I/O and
    /// before intake starts. Only `Fallback::Standby` accepts adapters, and the
    /// carrier-owned backup ids are reserved. After the `start` transfer, or the
    /// moment `shutdown` begins (even with the builder still held), registration is
    /// refused with [`AdapterError::ClosedRegistry`]; the role is not consumed.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "a live carrier registers adapters; the composed CLI wires none yet"
        )
    )]
    pub(crate) fn with_overlay_adapter(
        &mut self,
        adapter: Box<dyn OverlayAdapter>,
    ) -> Result<(), AdapterError> {
        // Closed on the role thread BEFORE the start transfer or the moment
        // shutdown begins: both make a later registration unconsumable, so
        // the typed refusal must not depend on the builder being held.
        if self.registry_closed {
            return Err(AdapterError::ClosedRegistry);
        }
        let Some(builder) = self.overlay.as_mut() else {
            return Err(AdapterError::ClosedRegistry);
        };
        if self.config.fallback() != Fallback::Standby {
            return Err(AdapterError::InvalidConfig(
                "overlay adapters require the standby fallback",
            ));
        }
        let relay = BackupId::new(2).expect("the reserved relay rank is nonzero");
        if adapter.id() == BackupId::YGGDRASIL || adapter.id() == relay {
            return Err(AdapterError::InvalidConfig("the backup id is reserved"));
        }
        builder.register(adapter)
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

    /// Clone of the retained composition handle while the role is admitted or
    /// live; `None` before admission and after close.
    pub(crate) fn shared_resources(&self) -> Option<SharedResources> {
        match &self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                Some(parts.resources.clone())
            }
            _ => None,
        }
    }

    /// The live attach seam (MES-1a): the gate, a native dial handle sharing
    /// the endpoint socket without taking it, and the composition handle;
    /// `None` before admission, after close, or without a live endpoint.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "MES-1b attaches the first consumer; tests drive the seam now"
        )
    )]
    pub(crate) fn attached_stack(
        &self,
    ) -> Option<crate::startup::role::server::dispatch::attached::AttachedStack> {
        match &self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                dispatch::attached::stack_of(parts)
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
                    if let Some(network) = resolve_for_role("server", self.config.network()).await?
                    {
                        self.config.set_network(network);
                    }
                    let keys: Vec<PeerKey> = self.allowlist.keys().collect();
                    let mut plan = preflight_server(&self.config, &self.identity, &keys)?;
                    plan.install_in_memory_address_key(self.address_key.as_ref());
                    // The Server shares its pool and exact immutable allowlist across endpoints.
                    let start = SharedResourcesStart::start_shared_with_allowlist(
                        &self.identity,
                        &plan,
                        self.limits,
                        true,
                        self.allowlist.clone(),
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
                        .and_then(|(peer_id, address)| {
                            RelayAddr::new(peer_id.as_peer_id(), *address).ok()
                        });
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
                    // The bounded worker-label log is shared with the live
                    // parts; joined session tasks record their labels there.
                    #[cfg(test)]
                    {
                        parts.worker_labels = self.worker_labels.clone();
                    }
                    parts.budget = self.budget.take();
                    // The adapters registered on the role thread freeze into
                    // the live registry here, before intake starts. The
                    // builder is TAKEN, so a later registration is refused:
                    // a post-transfer adapter would never be consumed.
                    parts.overlay = self
                        .overlay
                        .take()
                        .map(|builder| builder.build())
                        .unwrap_or_else(|| AdapterRegistryBuilder::new().build());
                    // The builder was consumed here: a later registration is
                    // refused with the typed closed-registry error.
                    self.registry_closed = true;
                    parts.payload = payload;
                    // The returned-adapter slot is shared with the live parts.
                    parts.overlay_returned = self.overlay_returned.clone();
                    let outcome = match transferred {
                        Some((endpoint, relay_ops)) => {
                            // Starting the keeper does not wait, so the phase
                            // below stays cancel-safe.
                            let keeper = self.options.router_mapping.start(endpoint.local_addr());
                            let watch = keeper.as_ref().map(|keeper| keeper.watch());
                            parts.resources.hand_router_mapping_watch(watch);
                            // The chain orchestrator (leaf PORT-CHAIN C3c-3) watches the
                            // single-gateway keeper and extends a private or shared grant
                            // through the observed next gateway; no DHT vote is needed,
                            // the walk targets the granted episode's root-name-server
                            // destination. The joined close stops it
                            // BEFORE this keeper, releasing the outer grants first.
                            parts.chain = keeper.as_ref().map(|keeper| {
                                chain::ChainOrchestrator::spawn(
                                    keeper.watch(),
                                    keeper.gateway_watch(),
                                    &parts.resources,
                                )
                            });
                            parts.mapping = keeper;
                            parts.endpoint = Some(endpoint);
                            parts.relay_ops = Some(relay_ops);
                            // The account counts toward the shares only while its role can serve.
                            match parts
                                .budget
                                .as_ref()
                                .map(ServerBudget::activate_for_role)
                                .transpose()
                            {
                                Ok(activation) => {
                                    parts.activation = activation;
                                    None
                                }
                                Err(_) => Some(StartupError::Close {
                                    stage: "stream-budget",
                                }),
                            }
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
                    // ONE tracked acceptor task per adapter spawns at role START,
                    // not the first `run` poll (ADAPTER-B4 FOLLOW-UP-3): guarded to be
                    // idempotent, so a cancelled waiter re-seated here (or in `run`)
                    // never loses a channel or spawns twice.
                    if !parts.overlay.is_empty() && parts.acceptor_rx.is_none() {
                        let native_slots = parts
                            .endpoint
                            .as_ref()
                            .expect("server holds the native endpoint while live")
                            .admission_slots();
                        let (receiver, stop, tasks) = overlay::spawn_acceptors(
                            &mut parts.overlay,
                            &native_slots,
                            parts.overlay_returned.clone(),
                        );
                        parts.acceptor_rx = Some(receiver);
                        parts.acceptor_stop = Some(stop);
                        parts.acceptors = tasks;
                    }
                    // Grounded in the carrier controller: a cancelled waiter
                    // parks its in-flight reserve here (no abandonment while
                    // the role lives); the record is stopped only when the
                    // whole role drops the stored receiver. Each attempt
                    // checks `has_reservation` first and pauses on the
                    // controller's own scale.
                    let mut reserve_failed = false;
                    // Relay-less composition (L0): without configured relay
                    // settings, go live without any reserve attempt.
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
        // END, off the accept loop and capped (Finding 1).
        if parts.punch_task.is_none() {
            server_close::spawn_responders(parts, &self.identity, &self.allowlist, self.limits);
        }
        let budget = parts.budget.clone();
        // The single ingress provenance of this Server: its local key, the
        // exact bound pool the sessions are served through, the immutable
        // allowed-key storage and the live-session pool bound, with the
        // configured Target-or-Handler selection and the budget gate.
        let slots = parts
            .endpoint
            .as_ref()
            .expect("server holds the native endpoint while live")
            .admission_slots();
        let plan = match self.handler.clone() {
            Some(handler) => dispatch::ServicePlan::of_handler(handler),
            None => dispatch::ServicePlan::of_target(self.config.target()),
        };
        let dispatcher =
            dispatch::Dispatcher::new(&self.identity, &slots, &self.allowlist, plan, budget);
        let outcome = serve::drive_loop(parts, self.limits, &dispatcher, shutdown).await;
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
        // The registry is closed from the FIRST shutdown step onward, before
        // any phase branch: a shutdown before the start transfer must leave
        // `with_overlay_adapter` refused, even with the builder still held.
        // Regression: `a_shutdown_before_start_closes_the_registry` in
        // `overlay/role_cases.rs` turns red if this assignment is removed.
        self.registry_closed = true;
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

/// Shared attachment contract: [`ServerRole::new`] and the public attachment
/// hook use the same atomic transaction; configured threads are accepted through
/// the SDK entry; failures are reduced to typed [`StartupError::Budget`].
fn attach_budget(
    config: &ServerConfig,
    identity: &Identity,
) -> Result<Option<ServerBudget>, StartupError> {
    let result = if config.program_threads().is_some() {
        attach_sdk_config_budget(config, identity)
    } else {
        attach_config_budget(config, identity)
    };
    result.map_err(|error| match error {
        SdkError::Budget(budget) => StartupError::Budget(budget),
        // The shared attachment fails only with budget errors.
        _ => StartupError::Close {
            stage: "stream-budget",
        },
    })
}

// Named `budget_identity_tests` so the spawned `--ignored --exact` child names
// in `tests.rs` match the real nested test paths.
#[cfg(test)]
#[path = "tests.rs"]
mod budget_identity_tests;
