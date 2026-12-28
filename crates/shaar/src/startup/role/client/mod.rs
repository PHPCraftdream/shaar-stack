//! The composed production client role: key-only service location, retained
//! and cancellation-safe.
//!
//! The service key is the only required locator: without an explicit direct
//! address hint the first dial resolves the key through the owned Mainline
//! runtime. Native priority is fixed (direct, then punch coordination, then
//! relay negotiation, which
//! exists only when the signaling settings pin a relay); the
//! Yggdrasil fallback exists only in `Mode::Standby`. The client keeps
//! independent per-endpoint admission pools — route switching must not
//! contend with a held relay lease (shared admission is the server contract).
//!
//! Cancellation safety: no owner (composition start handle, path owner,
//! endpoint/payload owners, forward workers) ever lives in a waiter local
//! across an await — they all live in [`ClientParts`], inside the retained
//! [`ClientPhase`] or inside the boxed close continuation stored on the role.
//! Ownership retention is the guarantee for BOTH roles: the run-loop awaits
//! are cancel-safe primitives, while the shutdown contract is that the stored
//! continuation resumes the same owned operation until terminal. Cancelling a
//! waiter therefore never drops an owner, and a later call resumes the
//! retained state.
//! Dropping the whole [`ClientRole`] degrades to the synchronous best-effort
//! restore in [`ClientParts::drop`] (no async work in `Drop`): owners that can
//! still be unwrapped are restored into the composition slot, `Arc` clones
//! still shared with dialer tasks are recorded as orphans, and dropping
//! `SharedResourcesStart` hands the joined close to the composition owner
//! task. The pre-close `Side` drop inside the path owner is abort-only and is
//! only reached on that degraded path, never on the joined shutdown path.
//!
//! Ordering: the role never closes a live endpoint itself. The owned owners
//! are restored into the retained composition, and
//! `SharedResourcesStart::shutdown` performs the canonical ordered close
//! (watcher stop, publication withdraw, Mainline close, then native endpoint
//! close, payload before bridge) — see startup/resources/close/mod.rs.

use std::net::SocketAddr;
use std::sync::Arc;

use iroh_base::PublicKey;
use shaar_p2p::RelayAddr;
use shaar_ygg::YggPump;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::config::{ClientConfig, Fallback};
use crate::identity::{AddressKey, Identity, PeerKey};
use crate::network::observe;
use crate::network::signaling::punch;
use crate::network::{
    ConnectionObserver, ForwardError, ForwardStats, Limits, LocalForward, ServiceStream, Session,
    SignaledEndpoint, YggEndpoint,
};

fn missing_ygg_observer(_: &()) -> ConnectionObserver {
    ConnectionObserver::dynamic(|| Some((None, Vec::new())))
}

use crate::path::{Mode, PathKind, Rounds, StandbyError, StandbyOwner};
use crate::startup::StartupError;
use crate::startup::preflight::preflight_client;
use crate::startup::preflight::resolve::resolve_for_role;
use crate::startup::resources::{SharedResources, SharedResourcesStart};
use crate::startup::role::RoleOptions;
pub(super) mod candidates;
pub(super) mod route_link;
pub(in crate::startup) mod run_loop;
pub(super) mod spray;
#[cfg(test)]
mod spray_tests;
use run_loop::actions::ClientAction;
use run_loop::{close_parts, run_parts};

fn require_live_ingress(
    listen: Option<std::net::SocketAddr>,
    has_openings: bool,
) -> Result<(), StartupError> {
    if listen.is_none() && !has_openings {
        Err(StartupError::InvalidPolicy)
    } else {
        Ok(())
    }
}
use crate::startup::role::dialers::{
    ErasedClientOwner, MissingYggDialer, NativeDialer, RouteLink, YggDialer,
};
#[cfg(test)]
use crate::startup::role::{RoleEvent, RoleEventLog, emit, emit_payload_acquired};

#[cfg(test)]
#[path = "../client_seams.rs"]
mod test_seams;

/// Bound on concurrent local forward workers, mirroring the current binary.
const MAX_FORWARDS: usize = 16;

/// Reply channel of one tracked SDK open request: the worker answers
/// `(stream, captured path)` or the same classified forwarding error.
pub(crate) type OpenReply =
    tokio::sync::oneshot::Sender<Result<(ServiceStream, PathKind), ForwardError>>;

/// Retained live-role state used by both the `Live` phase and the close continuation.
struct ClientParts {
    start: SharedResourcesStart,
    resources: SharedResources,
    live: LiveParts,
    /// Exactly ONE Arc is owned here; the second clone lives in `NativeDialer`
    /// and is dropped by `drop(owner)` before the exclusive unwrap below.
    native: Option<Arc<SignaledEndpoint>>,
    joined: bool,
    /// The keeper of the router mapping of the endpoint's port (leaf PORT-1, step 3c); stopped,
    /// which deletes the mapping, by the joined close, and ended by `Drop` otherwise.
    mapping: Option<crate::network::ports::mapping::Keeper>,
}

/// The run-loop-owned slice of [`ClientParts`]: every field the loop itself
/// drives, split out so the loop is testable without starting the composition.
struct LiveParts {
    path_observer: Option<Box<dyn Fn(Option<PathKind>)>>,
    /// `None` once the joined owner close has run.
    owner: Option<Box<dyn ErasedClientOwner>>,
    /// Owned payload pair; one Arc clone lives in `YggDialer`.
    payload: Option<(Arc<YggEndpoint>, YggPump)>,
    listener: Option<TcpListener>,
    waiting: Option<TcpStream>,
    lease: Option<(PathKind, Arc<dyn RouteLink>)>,
    workers: JoinSet<(PathKind, Result<ForwardStats, ForwardError>)>,
    /// Tracked SDK open ingress (`connect_with_path`); `None` when absent or closed.
    openings: Option<tokio::sync::mpsc::Receiver<OpenReply>>,
    actions: Option<run_loop::actions::Inbox>,
    // Do not poll a finished pump again.
    pump_finished: bool,
    /// Terminal run error (truthful first error).
    outcome: Option<StartupError>,
    #[cfg(test)]
    events: Option<RoleEventLog>,
}

impl ClientParts {
    /// Degraded-path restore (no await, no spawn): unwrappable owners go back
    /// to the retained slot; still-shared Arc clones are recorded as orphans
    /// for the composition's ordered close. Dropping `start` afterwards hands
    /// rollback and close to the composition owner task.
    fn restore_owners_sync(&mut self) {
        // Release the dialers' Arc clones so the unwraps below see at most the pending ones.
        self.live.owner.take();
        let endpoint = match self.native.take() {
            Some(arc) => match Arc::try_unwrap(arc) {
                Ok(endpoint) => Some(endpoint),
                Err(arc) => {
                    self.resources.record_orphan_native(arc);
                    None
                }
            },
            None => None,
        };
        let payload = match self.live.payload.take() {
            Some((arc, pump)) => match Arc::try_unwrap(arc) {
                Ok(ygg) => Some((ygg, pump)),
                Err(arc) => {
                    self.resources.record_orphan_ygg((arc, pump));
                    None
                }
            },
            None => None,
        };
        self.resources.restore_live_owners(endpoint, payload);
    }
}

impl Drop for ClientParts {
    fn drop(&mut self) {
        if self.joined {
            return;
        }
        // No async work in `Drop`: workers are aborted by the `JoinSet` drop;
        // the abort-only `Side` drop is only reached here (see path/standby).
        self.restore_owners_sync();
    }
}

/// Retained phase machine of the client role.
enum ClientPhase {
    /// Built, nothing acquired.
    New,
    /// Composition admitted, construction wait in progress.
    Starting(SharedResourcesStart),
    /// Serving; all owners live in `ClientParts`.
    Live(Box<ClientParts>),
    /// Joined close continuation stored ON the role: a cancelled waiter
    /// parks the in-progress cleanup inside the role.
    Closing(std::pin::Pin<Box<super::ClientCloseContinuation>>),
    /// Terminal, truthfully cached result.
    Done(Result<(), StartupError>),
}

/// Public retained client entry point of the shared production role startup.
///
/// Unlike the former one-shot `serve_client`, this role is resumable:
/// `start`/`run`/`shutdown` may be driven by any caller, and every waiter is
/// cancel-safe (see the module doc). The role type is intentionally NOT
/// `Send` (the boxed owner futures are not); no task is spawned from this
/// file except the capped forward workers.
pub struct ClientRole {
    config: ClientConfig,
    identity: Identity,
    limits: Limits,
    options: RoleOptions,
    policy: crate::path::PolicyConfig,
    #[cfg(test)]
    events: Option<RoleEventLog>,
    /// Bound local listener address, published once by the run loop.
    listening: tokio::sync::watch::Sender<Option<SocketAddr>>,
    /// The facade builder's in-memory address key, if any.
    address_key: Option<AddressKey>,
    /// `Some` when a spent attempt budget starts a new round instead of ending the role.
    rounds: Option<Rounds>,
    phase: ClientPhase,
    connection_observer: Option<ConnectionObserver>,
}

impl ClientRole {
    /// The view of the route owner; it has ended for a role without one.
    pub(crate) fn connection_observer(&self) -> ConnectionObserver {
        let observer = self.connection_observer.clone();
        observer.unwrap_or_else(ConnectionObserver::ended)
    }

    pub(crate) fn observe_path(&mut self, observe: impl Fn(Option<PathKind>) + 'static) {
        // cfg(test) callback probe: a registered Client key gets a local task
        // that owns the same callback and serves scripted, acknowledged kinds.
        #[cfg(test)]
        let observe = crate::startup::tests::path_probe::attach(&self.identity, observe);
        if let ClientPhase::Live(parts) = &mut self.phase {
            parts.live.path_observer = Some(Box::new(observe));
        }
    }

    /// Builds the retained role. Policy resolution happens once at construction.
    pub fn new(
        config: ClientConfig,
        identity: &Identity,
        limits: Limits,
        options: RoleOptions,
    ) -> Result<Self, StartupError> {
        Self::build(
            config,
            identity,
            limits,
            options,
            #[cfg(test)]
            None,
        )
    }

    /// cfg(test) constructor attaching the observer; production behavior is identical.
    #[cfg(test)]
    pub(crate) fn with_events(
        config: ClientConfig,
        identity: &Identity,
        limits: Limits,
        options: RoleOptions,
        events: RoleEventLog,
    ) -> Result<Self, StartupError> {
        Self::build(
            config,
            identity,
            limits,
            options,
            #[cfg(test)]
            Some(events),
        )
    }

    fn build(
        config: ClientConfig,
        identity: &Identity,
        limits: Limits,
        options: RoleOptions,
        #[cfg(test)] events: Option<RoleEventLog>,
    ) -> Result<Self, StartupError> {
        let policy = options.effective_policy(
            config.connection(),
            config.network().is_some() && config.fallback() == Fallback::Standby,
        )?;
        Ok(Self {
            config,
            identity: identity.clone(),
            limits,
            options,
            policy,
            #[cfg(test)]
            events,
            listening: tokio::sync::watch::channel(None).0,
            address_key: None,
            rounds: None,
            phase: ClientPhase::New,
            connection_observer: None,
        })
    }

    /// Resumable startup.
    /// cancel-safe: YES — partial acquisitions stay owned by the role across
    /// cancelled waiters; a failed wait restores the `Starting` phase so a
    /// retry resumes truthfully.
    pub async fn start(&mut self) -> Result<(), StartupError> {
        // Preflight runs before taking the phase; `start_shared` copies what the owner task needs.
        if matches!(self.phase, ClientPhase::New) {
            let start = {
                let service_key = PublicKey::from_bytes(self.config.server_key_bytes())
                    .map_err(|_| StartupError::InvalidPolicy)?;
                let service_keys_peer = [PeerKey::from_iroh(service_key)];
                let mut plan = preflight_client(&self.config, &self.identity, &service_keys_peer)?;
                plan.install_in_memory_address_key(self.address_key.as_ref());
                SharedResourcesStart::start_shared_with_connection(
                    &self.identity,
                    &plan,
                    self.limits,
                    false,
                    self.config.connection(),
                )
            };
            self.phase = ClientPhase::Starting(start);
            return self.resume_start().await;
        }
        match std::mem::replace(&mut self.phase, ClientPhase::Done(Ok(()))) {
            ClientPhase::Starting(start) => self.phase = ClientPhase::Starting(start),
            // Handled above, before the phase take.
            ClientPhase::New => unreachable!("New handled before the phase take"),
            // Already serving: idempotent re-entry.
            phase @ ClientPhase::Live(_) => {
                self.phase = phase;
                return Ok(());
            }
            phase @ ClientPhase::Closing(_) => {
                self.phase = phase;
                return Err(StartupError::Close {
                    stage: "role-closing",
                });
            }
            ClientPhase::Done(result) => {
                self.phase = ClientPhase::Done(result.clone());
                return result;
            }
        }
        self.resume_start().await
    }

    /// Waits for admission, builds the live parts; a seed error enters the
    /// joined `Closing` rollback with its truthful first error.
    async fn resume_start(&mut self) -> Result<(), StartupError> {
        let ClientPhase::Starting(start) = &mut self.phase else {
            unreachable!("resume_start is only called on Starting")
        };
        // Cancel-safe: the config keeps its host names until the resolution succeeds.
        let resolution = resolve_for_role("client", self.config.network());
        let named = start.name_bootstrap(resolution).await;
        match named {
            Ok(Some(network)) => {
                self.config.set_network(network);
                #[cfg(test)]
                crate::startup::resources::record_installed_role_network(
                    self.config
                        .network()
                        .expect("a network section was installed"),
                );
            }
            Ok(None) => {}
            Err(unnamed) => {
                // A joined failure lets the next call resolve again.
                if unnamed.closed {
                    self.phase = ClientPhase::New;
                }
                return Err(unnamed.error);
            }
        }
        let ClientPhase::Starting(start) = &mut self.phase else {
            unreachable!("still starting")
        };
        // cancel-safe watch loop; a failed wait keeps the start handle for a retry.
        let resources = start.wait().await?;
        // Fallible validation keeps the phase `Starting`: the `?` retains the
        // start handle; later steps are infallible or seed the parts outcome.
        let service_key = PublicKey::from_bytes(self.config.server_key_bytes())
            .map_err(|_| StartupError::InvalidPolicy)?;
        // Same derivation as the composition; `None` is the relay-optional
        // composition (L0), not a failure.
        let relay_addr = self
            .config
            .network()
            .and_then(|network| network.signaling())
            .and_then(|signaling| signaling.relay())
            .and_then(|(peer_id, address)| RelayAddr::new(peer_id.as_peer_id(), *address).ok());
        // Punch channel (leaf L4): only the relay-less composition
        // coordinates punches, and only over a retained Yggdrasil bridge.
        // Opening is a bounded local registration; failure disables the
        // punch phase and preserves today's behavior exactly. With relay
        // fields present the channel does not exist at all (no behavior
        // change).
        let punch = if relay_addr.is_none() {
            match resources.ygg_bridge() {
                Some(bridge) => punch::PunchChannel::open(&bridge, *service_key.as_bytes())
                    .await
                    .ok(),
                None => None,
            }
        } else {
            None
        };
        let ClientPhase::Starting(start) =
            std::mem::replace(&mut self.phase, ClientPhase::Done(Ok(())))
        else {
            unreachable!("resume_start is only called on Starting")
        };
        let policy = self.policy;
        let mut seed: Option<StartupError> = None;
        // Live-role transfer; `None` is a truthful failure, never a fallback; the ops handle keeps relay reserve/release possible.
        let (native, ops) = match resources.take_native_live() {
            Some((endpoint, ops)) => (Some(endpoint), ops),
            None => {
                seed.get_or_insert(StartupError::Close {
                    stage: "native-transfer",
                });
                (None, None)
            }
        };
        // The pair exists only for `Standby`; presence selects the fallback
        // dialer type.
        let payload = resources
            .take_ygg_payload()
            .map(|(ygg_endpoint, pump)| (Arc::new(ygg_endpoint), pump));
        let mode = match self.config.fallback() {
            Fallback::Signal => Mode::Signal,
            Fallback::Standby => Mode::Standby,
        };
        // Direct-address hint, never required; no candidates means the first dial resolves the service key.
        let candidates: Vec<SocketAddr> = self.config.server_address().into_iter().collect();
        let nodes = self
            .config
            .network()
            .and_then(|network| network.mainline())
            .map_or_else(
                || crate::network::signaling::spray::remember_nodes(&[]),
                |mainline| crate::network::signaling::spray::remember_nodes(mainline.bootstrap()),
            );
        // The fallback dialer clones the payload Arc before the parts take ownership; `StandbyOwner::new` failure seeds `InvalidPolicy`.
        let mut owner: Option<Box<dyn ErasedClientOwner>> = None;
        let mut native_arc: Option<Arc<SignaledEndpoint>> = None;
        let mut mapping = None;
        if let Some(endpoint) = native {
            // Starting the keeper does not wait, so the construction stays cancel-safe.
            mapping = self.options.router_mapping.start(endpoint.local_addr());
            // Leaf L4b: with a pinned relay the punch rides the carrier link's side channel.
            let carrier_punch = relay_addr
                .and_then(|_| endpoint.punch_port())
                .and_then(|port| punch::CarrierPunch::new(port, &service_key));
            let arc = Arc::new(endpoint);
            // Relay-optional dialer (L0): the negotiation pair exists only
            // when the signaling settings pin a relay; the live transfer
            // always yields the ops handle together with the endpoint.
            let relay =
                relay_addr.and_then(|relay_addr| ops.as_ref().map(|ops| (relay_addr, ops.clone())));
            let ygg_arc = payload.as_ref().map(|(ygg, _)| Arc::clone(ygg));
            // OBS-1: one shared resolve observation — the native dialer writes
            // it after each decision; the standby fallback reads it for its
            // route line.
            let (resolve_note, fallback_note): (
                tokio::sync::watch::Sender<Option<observe::ResolveObservation>>,
                _,
            ) = tokio::sync::watch::channel(None);
            let native_dialer = NativeDialer::new(
                Arc::clone(&arc),
                service_key,
                resources.clone(),
                candidates,
                relay,
                resolve_note,
                punch,
                nodes,
                #[cfg(test)]
                self.events.clone(),
            )
            .with_record_peer_standby(payload.is_some())
            .with_carrier_punch(carrier_punch)
            // A birthday-trial hit becomes a session that the next dial returns (leaf BDAY-2c-3);
            // its pool is its own, as the pool of any endpoint that does not share one.
            .with_hit_handover(
                crate::network::Handover::new(
                    &self.identity,
                    &[service_key],
                    self.limits,
                    crate::network::AdmissionSlots::of(self.limits.sessions),
                )
                .with_settings(self.config.connection()),
            );
            let built = match ygg_arc {
                // Never dialed when absent: the standby gate blocks the fallback in `Mode::Signal`.
                Some(ygg) => {
                    let mut owner = StandbyOwner::new(
                        native_dialer,
                        YggDialer::new(ygg, service_key, fallback_note),
                        mode,
                        policy,
                    );
                    if let Ok(owner) = owner.as_mut() {
                        self.connection_observer = Some(owner.observe_connections(
                            Session::connection_observer,
                            Session::connection_observer,
                        ));
                    }
                    #[cfg(test)]
                    let owner = super::observe_owner(owner, self.events.clone());
                    owner.map(super::boxed_owner)
                }
                None => {
                    let mut owner =
                        StandbyOwner::new(native_dialer, MissingYggDialer, mode, policy);
                    if let Ok(owner) = owner.as_mut() {
                        self.connection_observer = Some(owner.observe_connections(
                            Session::connection_observer,
                            missing_ygg_observer,
                        ));
                    }
                    owner.map(super::boxed_owner)
                }
            };
            match built {
                Ok(built) => owner = Some(built),
                Err(_) => {
                    seed.get_or_insert(StartupError::InvalidPolicy);
                }
            }
            native_arc = Some(arc);
        }
        let parts = ClientParts {
            start,
            resources,
            native: native_arc,
            joined: false,
            mapping,
            live: LiveParts {
                owner,
                payload,
                listener: None,
                waiting: None,
                lease: None,
                workers: JoinSet::new(),
                openings: None,
                actions: None,
                path_observer: None,
                pump_finished: false,
                outcome: seed,
                #[cfg(test)]
                events: self.events.take(),
            },
        };
        if parts.live.outcome.is_some() {
            self.phase = ClientPhase::Closing(Box::pin(close_parts(parts)));
            self.await_closing().await
        } else {
            self.phase = ClientPhase::Live(Box::new(parts));
            Ok(())
        }
    }

    /// Resumable role loop (path policy, local listener, bounded forward
    /// workers, Ygg pump). A live role without a listener or retained SDK
    /// open receiver returns [`StartupError::InvalidPolicy`] instead of waiting.
    /// cancel-safe: YES — every arm await is a cancel-safe primitive and all
    /// state lives in the retained parts.
    pub async fn run(
        &mut self,
        shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    ) -> Result<(), StartupError> {
        self.run_with_openings(None, None, shutdown).await
    }

    /// [`ClientRole::run`] with the optional tracked-open ingress; `None` preserves plain
    /// behavior. `denied` is stored before the open queues close, so a composed caller
    /// observes the refusal without racing the facade's own store after the run returns.
    pub(in crate::startup) async fn run_with_openings_and_actions(
        &mut self,
        openings: Option<tokio::sync::mpsc::Receiver<OpenReply>>,
        actions: Option<tokio::sync::mpsc::Receiver<ClientAction>>,
        denied: Option<&std::sync::atomic::AtomicBool>,
        shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    ) -> Result<(), StartupError> {
        match std::mem::replace(&mut self.phase, ClientPhase::Done(Ok(()))) {
            phase @ ClientPhase::Live(_) => {
                self.phase = phase;
            }
            phase @ ClientPhase::Closing(_) => {
                self.phase = phase;
                return Err(StartupError::Close {
                    stage: "role-closing",
                });
            }
            phase @ (ClientPhase::New | ClientPhase::Starting(_)) => {
                self.phase = phase;
                return Err(StartupError::Close {
                    stage: "role-not-started",
                });
            }
            ClientPhase::Done(result) => {
                self.phase = ClientPhase::Done(result.clone());
                return result;
            }
        }
        let listen = self.config.listen();
        let ClientPhase::Live(parts) = &mut self.phase else {
            unreachable!("phase restored to Live above")
        };
        // Resumable runs: install an incoming receiver once; plain `run` never discards it.
        if parts.live.openings.is_none() {
            parts.live.openings = openings;
        }
        if parts.live.actions.is_none() {
            parts.live.actions = actions.map(Into::into);
        }
        require_live_ingress(listen, parts.live.openings.is_some())?;
        let rounds = self.rounds.as_mut();
        let client_idle = parts.resources.client_idle_sender();
        run_parts(
            &mut parts.live,
            listen,
            &self.listening,
            rounds,
            client_idle,
            denied,
            shutdown,
        )
        .await
    }

    /// Resumable joined shutdown.
    /// ownership-cancel-safe: YES — the close continuation is boxed and stored
    /// ON the role, so cancelling the waiter parks the in-progress joined
    /// cleanup inside the role and a later call resumes the SAME continuation.
    /// The phase terminalizes only when the continuation finished: joined
    /// cleanup, or a terminal close error. While composition cleanup is
    /// incomplete, the continuation keeps retrying the retained routes.
    pub async fn shutdown(&mut self) -> Result<(), StartupError> {
        // The `Starting` arm keeps the start handle in the phase across the
        // await: no irreplaceable owner lives in a waiter local, and an
        // incomplete composition close leaves the phase `Starting` for retry.
        if let ClientPhase::Starting(start) = &mut self.phase {
            let result = super::shutdown_start(start).await;
            let cached = result.clone();
            self.phase = ClientPhase::Done(cached);
            return result;
        }
        match std::mem::replace(&mut self.phase, ClientPhase::Done(Ok(()))) {
            ClientPhase::New => {
                self.phase = ClientPhase::Done(Ok(()));
                Ok(())
            }
            // Handled above, before the phase take.
            ClientPhase::Starting(_) => unreachable!("Starting handled before the phase take"),
            ClientPhase::Live(parts) => {
                // Store the continuation ON the role before awaiting it: a
                // cancelled waiter leaves the in-progress close parked in the
                // `Closing` phase.
                self.phase = ClientPhase::Closing(Box::pin(close_parts(*parts)));
                self.await_closing().await
            }
            ClientPhase::Closing(continuation) => {
                // Re-seat the removed continuation BEFORE awaiting: the take
                // above replaced the phase, and a resumed waiter must keep
                // polling the SAME stored close operation, not a fresh one.
                self.phase = ClientPhase::Closing(continuation);
                self.await_closing().await
            }
            ClientPhase::Done(result) => {
                self.phase = ClientPhase::Done(result.clone());
                result
            }
        }
    }

    /// Awaits the stored close continuation and terminalizes the phase ONLY
    /// when it finished (joined cleanup or a terminal close error): the
    /// continuation itself keeps retrying while composition cleanup is
    /// incomplete, so this await returns only a truthful terminal result.
    async fn await_closing(&mut self) -> Result<(), StartupError> {
        if let ClientPhase::Closing(continuation) = &mut self.phase {
            let result = continuation.as_mut().await;
            self.phase = ClientPhase::Done(result.clone());
            result
        } else {
            unreachable!("await_closing is only called on Closing")
        }
    }

    #[cfg(test)]
    pub(in crate::startup) fn idle_for_tests(&self) -> tokio::sync::watch::Receiver<bool> {
        match &self.phase {
            ClientPhase::Live(parts) => parts.resources.client_idle_sender().unwrap().subscribe(),
            _ => unreachable!("idle watch exists only on the Live phase"),
        }
    }
}
