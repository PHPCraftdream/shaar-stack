//! The Server facade: build a Server from typed values or from a configuration
//! file, serve it on the caller's runtime or through the shared generation,
//! and hand admitted streams to an application handler or to one fixed TCP target.

pub(in crate::startup) mod attached;
mod builder;
pub(in crate::startup) mod flex;
mod lane;
mod peer;

use crate::network::{ConnectionObserver, ConnectionSnapshot};
pub use builder::{Handler, ServerBuilder};
pub use peer::{HARD_PEER_LIMIT, MAX_PEERS, Peer, PeerError, PeerTarget};

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use tokio::task::JoinSet;

use self::flex::address::lease::KeyLease;
use self::flex::control::{ControlCell, ServerControl, StopGuard, stop_requested};
use self::flex::rotation::desk::RotationSettings;
use super::SdkLog;
use super::runtime::{self, Ready, Running};
use super::{
    AllowList, BudgetError, PeerKey, ProgramBudget, SdkError, ServerBudget, Service, WorkLane,
    WorkRole,
};
use crate::config::{PublishAddress, ServerConfig};
use crate::identity::{AddressKey, Identity};
use crate::network::observe::{self, LogSink, SinkContext, SinkHandle};
use crate::network::ports::mapping::RouterMapping;
use crate::network::{
    Accepted, Allowlist, ControlContext, ControlSlots, Endpoint, ForwardError, Limits,
    NetworkError, RefusalLines, RotationAnswers, ServeReport, spawn_control,
};
use crate::path::PathKind;
use crate::startup::resources::SharedResources;
use crate::startup::role::server::dispatch::attached::AttachedStack;
use crate::startup::role::server::dispatch::{
    AdmissionGate, AdmittedSession, Dispatcher, ServicePlan, admit_bounded,
};
use crate::startup::role::server_close::reap_session;
use crate::startup::{RoleOptions, ServerRole, StartupError, StreamHandler};
use std::num::NonZeroU32;

/// Most sessions a Server serves at once (the same bound as the binary).
const MAX_SESSIONS: usize = 32;

/// A configured Server. Nothing runs until [`Server::run`] or [`Server::start`].
#[derive(Debug)]
pub struct Server {
    config: ServerConfig,
    identity: Identity,
    allow: AllowList,
    /// The keys that take the fallback places first.
    priority: Vec<PeerKey>,
    service: Service,
    address_key: Option<AddressKey>,
    pub(super) log_sink: SdkLog,
    budget: Option<ServerBudget>,
    /// The explicit builder weight, kept independently of the stream
    /// budget: an explicit `.budget(handle, weight)`, INCLUDING 1, is what
    /// activates the async-poll work gate for this Server's start.
    explicit_weight: Option<NonZeroU32>,
    /// Crate-private admission gate for the direct shape's ingress; open by default.
    admission: AdmissionGate,
    /// Whether a composed Server starts publication withheld; false by default.
    publication_withheld: bool,
    /// Whether the Server starts bound and claimed but paused: no
    /// publication and no admission until the first resume.
    start_paused: bool,
    /// The mapping asked for at the composed role; off by default.
    router_mapping: RouterMapping,
    rotation: RotationSettings,
}

impl Server {
    /// Whether this Server draws on a program stream budget.
    #[cfg(test)]
    pub(crate) fn has_stream_budget(&self) -> bool {
        self.budget.is_some()
    }

    /// Sets or replaces the synchronous per-instance [`LogSink`] for this configured
    /// Server and its SDK threads. With a sink configured, [`Server::run`] serves through
    /// the shared generation like [`Server::start`]; without one, it retains caller-runtime
    /// behavior. Successful joined shutdown releases it; dropping while running is
    /// best-effort and may allow calls until exit.
    pub fn with_log_sink(mut self, sink: impl LogSink) -> Self {
        self.log_sink = SdkLog::Explicit(SinkHandle::new(sink));
        self
    }

    /// The public key clients use to find this Server.
    pub fn key(&self) -> PeerKey {
        PeerKey::of(&self.identity)
    }
    /// The validated configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The in-memory key that seals an encrypted address record, when the
    /// builder was given one instead of a key file.
    #[cfg(test)]
    pub(crate) fn address_key(&self) -> Option<&AddressKey> {
        self.address_key.as_ref()
    }

    /// Crate-private: replaces the admission gate (open by default).
    pub(in crate::startup) fn with_admission_gate(mut self, gate: AdmissionGate) -> Self {
        self.admission = gate;
        self
    }

    /// Crate-private: starts a composed Server with publication withheld.
    pub(in crate::startup) fn with_publication_withheld(mut self, withheld: bool) -> Self {
        self.publication_withheld = withheld;
        self
    }

    #[cfg(test)]
    pub(super) fn test_live_allowlist(&self) -> Result<Allowlist, SdkError> {
        self.live_allowlist()
    }

    /// The one live allowed-key table of this Server: the start list, the
    /// Server's own key and, on a composed Server, the pinned relay's peer
    /// identity refused by later mutations, within `MAX_ENTRIES` entries.
    fn live_allowlist(&self) -> Result<Allowlist, SdkError> {
        let reserved = self
            .config
            .network()
            .and_then(|network| network.signaling())
            .and_then(|signaling| signaling.relay_peer_id());
        let own = PeerKey::of(&self.identity);
        let live = self
            .allow
            .to_network(super::peers::MAX_ENTRIES, own, reserved)
            .map_err(SdkError::from)?;
        live.prioritize(&self.priority);
        self.rotation.restore_into(&live)?;
        Ok(live)
    }

    /// Serves on the caller's runtime when no sink is configured and no `program_threads`
    /// total is installed; with one installed, the run fails typed
    /// ([`BudgetError::SinkFreeRunThreadsInstalled`], whose Display names `program_threads`)
    /// BEFORE anything starts: no SDK runtime, thread or generation begins, and the caller's
    /// own runtime is never resized. A sink-free run still claims the generation-start slot,
    /// so a NEW thread total afterwards fails `ProgramThreadsAfterStart`. With a sink, serves
    /// through the same shared generation as [`Server::start`], selecting between this future
    /// and role completion, then joins shutdown on request. The shutdown future need not be
    /// `Send`; a sink callback must not call back into the same Server.
    /// A Server built with `start_paused` is refused with [`SdkError::Setup`] before any bind.
    /// A sink-free run also takes the process-wide key lease first: another live Server in
    /// this process holding the key is refused with `SdkError::Address(AddressError::KeyInUse)`
    /// before the generation claim or any bind, and the lease is released when the
    /// run ends or this future is dropped (a sink-free run holds the lease on the caller
    /// future itself). With a sink, the role task releases it instead.
    /// cancel-safe: NO — dropping it leaves the shutdown to a best-effort drop.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), SdkError> {
        if self.start_paused {
            return Err(SdkError::Setup(
                "a start-paused Server needs a control handle to resume it",
            ));
        }
        if !matches!(self.log_sink, SdkLog::Explicit(_)) {
            // The process-wide key lease comes FIRST: no claim, bind or budget
            // side effect happens when another live Server holds this key.
            // `_lease` lives across the whole sink-free drive and drops when
            // `run` returns or this future is dropped.
            let _lease = KeyLease::acquire(self.key())?;
            // The claim is atomic with the totals read: a declared
            // `program_threads` total refuses the sink-free run before any
            // start, while an uncapped claim keeps the caller-runtime path.
            if !ProgramBudget::claim_generation_start() {
                return Err(SdkError::Budget(BudgetError::SinkFreeRunThreadsInstalled));
            }
            let live = self.live_allowlist()?;
            let mut shutdown = std::pin::pin!(shutdown);
            let sink = self.log_sink.sink();
            let drive = self.drive(&mut shutdown, live, |_, _, _| {});
            return if sink.is_some() {
                SinkContext::from_sink_option(sink).wrap_scope(drive).await
            } else {
                drive.await
            };
        }
        let mut running = self.start().await?;
        let role_result = tokio::select! {
            result = running.running.wait() => Some(result),
            () = shutdown => None,
        };
        match role_result {
            Some(result) => result,
            None => running.running.shutdown().await,
        }
    }

    /// Runs the Server through the shared generation and returns once the Server is up; the
    /// handle is `Send`. With `start_paused`, the Server binds and claims its identity but
    /// advertises and admits nothing until the first `resume`; the ready announcement does
    /// not publish `Serving`. The process-wide key lease is taken before any bind, generation
    /// claim or budget side effect and is refused typed with
    /// `SdkError::Address(AddressError::KeyInUse)` when another live Server in this process
    /// holds the key. It is released at the role task tail, after the joined close, so
    /// `wait()`/`shutdown()` return after the release and a same-key restart succeeds
    /// directly without retry; a dropped handle releases asynchronously, and a dropped start
    /// future or failed start releases through the role tail. Honest scope limit: the lease
    /// covers only facade Servers in this process — not other processes, other devices
    /// holding the same seed, or crate-internal roles that bypass the facade.
    /// cancel-safe: NO — startup cancellation does not guarantee the
    /// role has ended: it is asked to stop but may outlive this future.
    pub async fn start(self) -> Result<RunningServer, SdkError> {
        let address = self.key();
        // Before any bind, generation claim or budget side effect: a refused
        // start leaves nothing behind.
        let lease = KeyLease::acquire(address)?;
        let explicit_weight = self.explicit_weight;
        let start_paused = self.start_paused;
        let admission = if start_paused {
            AdmissionGate::closed()
        } else {
            self.admission.clone()
        };
        let withheld = self.publication_withheld || start_paused;
        let live = self.live_allowlist()?;
        let observer = live.observer_view();
        let server = self
            .with_admission_gate(admission.clone())
            .with_publication_withheld(withheld);
        let sink = server.log_sink.sink();
        let cell = if start_paused {
            ControlCell::paused(admission, live.clone())
        } else {
            ControlCell::new(admission, live.clone())
        };
        let cell = Arc::new(cell.with_confirmation(server.rotation.confirm.is_some()));
        let role_cell = Arc::clone(&cell);
        let mut running = runtime::spawn_with_role_guard(
            "shaar-server",
            sink,
            // The Server's OWN key names its single work account, so a
            // same-key Client can share it instead of charging the Client class.
            WorkRole::ServerKeyed {
                key: address,
                explicit_weight,
            },
            Box::new(lease),
            move |stop, mut ready: Ready<ServerReady>| {
                let cell = Arc::clone(&role_cell);
                async move {
                    // The guard publishes `Stopped` whenever this role future
                    // ends: on a stop, on its own end, on an error or a panic.
                    let _stopped = StopGuard::new(Arc::clone(&cell));
                    let stop_cell = Arc::clone(&cell);
                    let mut stop = std::pin::pin!(async move {
                        let mut stopped = stop_cell.stop_receiver();
                        tokio::select! {
                            () = stop.wait() => {}
                            () = stop_requested(&mut stopped) => {}
                        }
                    });
                    let outcome = server
                        .drive(&mut stop, live, |bound, resources, stack| {
                            if let Some(resources) = resources.as_ref()
                                && let Some(publication) = resources.publication_control()
                            {
                                cell.install_publication(publication);
                            }
                            cell.serving();
                            ready.announce(Ok(ServerReady {
                                bound,
                                resources,
                                stack,
                            }))
                        })
                        .await;
                    match outcome {
                        // A start failure goes to the waiting `start` call.
                        Err(error) if !ready.announced() => {
                            ready.announce(Err(error));
                            Ok(())
                        }
                        other => other,
                    }
                }
            },
        )
        .await?;
        // Do not expose the control until maintenance has attached both event sources.
        if let Some(publication) = cell.publication()
            && cell.observe_publication(publication).await.is_err()
        {
            running.shutdown().await?;
            return Err(SdkError::Closed);
        }
        let stop_requests = cell.stop_receiver();
        Ok(RunningServer {
            address,
            running,
            control: ServerControl::from_cell(cell),
            stop_requests,
            observer,
        })
    }
    /// Start, serve and close; `ready` receives the bound native address once the Server is up.
    async fn drive(
        self,
        shutdown: &mut Pin<&mut impl Future<Output = ()>>,
        live: Allowlist,
        ready: impl FnOnce(Option<SocketAddr>, Option<SharedResources>, Option<AttachedStack>),
    ) -> Result<(), SdkError> {
        let Server {
            mut config,
            identity,
            allow: _,
            priority: _,
            service,
            address_key,
            log_sink: _,
            budget,
            explicit_weight: _,
            admission,
            publication_withheld,
            start_paused: _,
            router_mapping,
            rotation,
        } = self;
        let desk = rotation.desk(&identity, &live);
        // Encrypted publication needs a key from the builder or from the configuration's key file;
        // a rebuilt in-memory configuration carries neither. Refuse it before any shape binds.
        if config.publish_address() == PublishAddress::Encrypted
            && address_key.is_none()
            && config.address_key_file().is_none()
        {
            return Err(SdkError::Startup(StartupError::AddressKey));
        }
        // A fixed-target replacement must reach the configuration: the composed role serves
        // `config.forward_target()`, not the facade's service value. This validates through the
        // config rules before any networking, so an invalid target fails the fallible start/run.
        if let Service::Target(target) = &service {
            config.set_target(*target).map_err(SdkError::Config)?;
        }
        if config.network().is_some() {
            composed(
                &mut config,
                &identity,
                live,
                service,
                address_key.as_ref(),
                budget,
                (admission, desk),
                publication_withheld,
                router_mapping,
                shutdown,
                ready,
            )
            .await
        } else {
            let control = (admission, desk);
            direct(
                &config, &identity, live, service, budget, control, shutdown, ready,
            )
            .await
        }
    }
}

/// The composed shape: the shared role owns DHT publication, signaling and fallback.
#[expect(
    clippy::too_many_arguments,
    reason = "the composed shape takes the destructured parts of the Server as they are"
)]
async fn composed(
    config: &mut ServerConfig,
    identity: &Identity,
    live: Allowlist,
    service: Service,
    address_key: Option<&AddressKey>,
    budget: Option<ServerBudget>,
    (admission, desk): Control,
    publication_withheld: bool,
    router_mapping: RouterMapping,
    shutdown: &mut Pin<&mut impl Future<Output = ()>>,
    ready: impl FnOnce(Option<SocketAddr>, Option<SharedResources>, Option<AttachedStack>),
) -> Result<(), SdkError> {
    let limits = Limits::new(MAX_SESSIONS).map_err(SdkError::from)?;
    // The budget was attached once in `from_config` (or by the builder); hand it to the
    // crate-private constructor so the identity is never registered twice.
    let mut role = ServerRole::new_with_attached_budget(
        config.clone(),
        identity,
        live,
        limits,
        RoleOptions {
            router_mapping,
            ..RoleOptions::default()
        },
        budget,
    )
    .map_err(SdkError::from)?;
    if let Some(key) = address_key {
        role = role.with_address_key(key.duplicate());
    }
    role = role
        .with_gates(admission, publication_withheld)
        .with_rotation(desk);
    if let Service::Handler(handler) = service {
        role = role.with_handler(service_handler(handler));
    }
    let started = tokio::select! {
        biased;
        () = shutdown.as_mut() => None,
        result = role.start() => Some(result),
    };
    let mut primary = match started {
        Some(Ok(())) => {
            ready(
                role.native_addr(),
                role.shared_resources(),
                role.attached_stack(),
            );
            role.run(shutdown).await.err()
        }
        Some(Err(error)) => Some(error),
        None => None,
    };
    let secondary = role.shutdown().await.err();
    match (primary.take(), secondary) {
        (Some(error), _) | (None, Some(error)) => Err(SdkError::from(error)),
        (None, None) => Ok(()),
    }
}

/// The facade Handler trait object wrapped as the shared role StreamHandler.
fn service_handler(handler: Arc<dyn Handler>) -> StreamHandler {
    Arc::new(move |peer, stream| handler.handle(peer, stream))
}

/// What decides the control channel: the admission gate and the rotation desk.
type Control = (AdmissionGate, Option<Arc<dyn RotationAnswers>>);

/// The direct shape: one native socket, no DHT, no fallback.
#[expect(
    clippy::too_many_arguments,
    reason = "the direct shape takes the destructured parts of the Server as they are"
)]
async fn direct(
    config: &ServerConfig,
    identity: &Identity,
    live: Allowlist,
    service: Service,
    budget: Option<ServerBudget>,
    (admission, desk): Control,
    shutdown: &mut Pin<&mut impl Future<Output = ()>>,
    ready: impl FnOnce(Option<SocketAddr>, Option<SharedResources>, Option<AttachedStack>),
) -> Result<(), SdkError> {
    let limits = Limits::new(MAX_SESSIONS).map_err(SdkError::from)?;
    let mut endpoint = Endpoint::bind(identity, config.bind(), live.clone(), limits)
        .await
        .map_err(SdkError::from)?;
    // The control connections share the SAME gate clone as the ControlCell:
    // pause/resume closes and opens control admission with session admission.
    let control = ControlContext::new(ControlSlots::of(), admission.clone());
    endpoint.attach_control(control.clone().with_desk(desk));
    // The direct shape dispatches through the same single ingress and plan
    // as the composed role, bound to this endpoint's exact admission pool.
    let slots = endpoint.admission_slots();
    let dispatcher = Dispatcher::new(
        identity,
        &slots,
        &live,
        ServicePlan::of_facade(&service),
        budget.clone(),
    )
    .with_gate(admission);
    let activation = budget
        .as_ref()
        .map(ServerBudget::activate)
        .transpose()
        .map_err(SdkError::Budget)?;
    ready(Some(endpoint.local_addr()), None, None);
    let outcome = accept_loop(&mut endpoint, &dispatcher, shutdown).await;
    drop(activation);
    endpoint.close().await;
    control.flush_refusals();
    outcome
}

/// What a session task returns.
type SessionResult = Result<ServeReport, ForwardError>;

async fn accept_loop(
    endpoint: &mut Endpoint,
    dispatcher: &Dispatcher,
    shutdown: &mut Pin<&mut impl Future<Output = ()>>,
) -> Result<(), SdkError> {
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut sessions: JoinSet<SessionResult> = JoinSet::new();
    let mut controls: JoinSet<()> = JoinSet::new();
    let mut refusals = RefusalLines::default();
    let outcome = 'serve: loop {
        while let Some(joined) = sessions.try_join_next() {
            if let Err(error) = reaped(joined) {
                break 'serve Err(error);
            }
        }
        let due = refusals.deadline();
        tokio::select! {
            biased;
            () = shutdown.as_mut() => break Ok(()),
            () = RefusalLines::wait(due) => refusals.flush(),
            joined = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(Err(error)) = joined.map(reaped) {
                    break Err(error);
                }
            }
            accepted = endpoint.accept_any() => match accepted {
                // The data slots bound the live sessions, so a full set never waits here:
                // control must be served and a stop must be seen.
                Ok(Accepted::Data(session)) => {
                    // The shared ingress of both Server shapes drops a refusal itself.
                    if let Some(admitted) =
                        admit_bounded(dispatcher, session, &mut refusals)
                    {
                        observe::emit(observe::server_route(observe::RoutePath::Native));
                        spawn_admitted(&mut sessions, admitted, dispatcher, &stop_rx)
                    }
                }
                Ok(Accepted::Control(control)) => {
                    spawn_control(&mut controls, control, stop_rx.clone())
                }
                Err(NetworkError::Closed) => break Err(SdkError::Network(NetworkError::Closed)),
                // A rejected or failed admission never ends the Server.
                Err(error) => refusals.refused(&error.rejected_line()),
            },
            _ = controls.join_next(), if !controls.is_empty() => {},
        }
    };
    let _ = stop_tx.send(true);
    let mut drained = Ok(());
    while let Some(joined) = sessions.join_next().await {
        if let Err(error) = reaped(joined) {
            drained = Err(error);
        }
    }
    // The stop watch released every control task; a failed join is tolerated.
    while controls.join_next().await.is_some() {}
    outcome.and(drained)
}

/// A finished session task: its session line; only a broken worker ends the Server.
fn reaped(joined: Result<SessionResult, tokio::task::JoinError>) -> Result<(), SdkError> {
    let failed = match joined {
        Ok(result) => reap_session(&(PathKind::Native, result)),
        Err(_) => true,
    };
    if failed {
        return Err(SdkError::Forward(ForwardError::TaskFailure));
    }
    Ok(())
}

fn spawn_admitted(
    sessions: &mut JoinSet<SessionResult>,
    admitted: AdmittedSession,
    dispatcher: &Dispatcher,
    stop_rx: &tokio::sync::watch::Receiver<bool>,
) {
    let plan = dispatcher.plan().clone();
    let gate = dispatcher.gate();
    let mut session = admitted.into_inner();
    let mut stop = stop_rx.clone();
    sessions.spawn(SinkContext::capture().wrap_gated(
        async move {
            let stop = async move {
                if !*stop.borrow() {
                    let _ = stop.changed().await;
                }
            };
            crate::startup::role::server::dispatch::serve::serve_streams_of(
                &mut session,
                &plan,
                gate,
                stop,
            )
            .await
        },
        WorkLane::Worker,
    ));
}

/// A Server running through the shared generation; the handle is `Send`.
#[derive(Debug)]
pub struct RunningServer {
    address: PeerKey,
    running: Running<ServerReady>,
    control: ServerControl,
    stop_requests: tokio::sync::watch::Receiver<bool>,
    observer: crate::network::AllowlistObserver,
}

/// What a started Server announces: its bound native address, for a
/// composed Server the retained composition handle that [`Peer::resolve`]
/// looks address records up through, and the attached stack of the same
/// composed Server for key-only lanes (`None` for a Direct Server).
struct ServerReady {
    bound: Option<SocketAddr>,
    resources: Option<SharedResources>,
    stack: Option<AttachedStack>,
}

impl RunningServer {
    /// The view of the connection of `key`. It waits while the key has no session, follows the
    /// key over reconnects, keeps nothing alive and ends when this Server stops.
    pub fn watch_connection(&self, key: PeerKey) -> ConnectionObserver {
        let status = self.control.status();
        self.observer.watch_connection(key, move || {
            matches!(
                *status.borrow(),
                flex::ServingState::Stopping | flex::ServingState::Stopped
            )
        })
    }

    /// One sample of the connection of `key`.
    pub fn connection_snapshot(&self, key: PeerKey) -> ConnectionSnapshot {
        self.watch_connection(key).snapshot()
    }

    /// The public key clients use to find this Server.
    pub fn key(&self) -> PeerKey {
        self.address
    }

    /// The native (QUIC) socket address; a wildcard IP means all interfaces.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.running.ready.bound
    }

    /// A cloneable handle to this Server's lifecycle state, events and stop
    /// request; it stays usable after this handle is dropped or consumed by
    /// [`RunningServer::shutdown`].
    pub fn control(&self) -> ServerControl {
        self.control.clone()
    }

    /// Turns `true` at a stop request through this handle or any [`ServerControl`]
    /// of this Server, and never at an end on its own.
    pub(in crate::startup::facade) fn stop_requests(&self) -> tokio::sync::watch::Receiver<bool> {
        self.stop_requests.clone()
    }

    /// Crate-internal handle to the Server's composition resources for the
    /// facade's lookup; `None` for a Direct Server.
    pub(in crate::startup::facade) fn resources(&self) -> Option<&SharedResources> {
        self.running.ready.resources.as_ref()
    }

    /// Crate-internal handle to the attached stack of a composed Server for
    /// the facade's key-only lanes; `None` for a Direct Server.
    pub(in crate::startup::facade) fn attached_stack(&self) -> Option<AttachedStack> {
        self.running.ready.stack.clone()
    }

    /// Whether the Server ended or was asked to stop; a key-only lane checks
    /// this before registering a destination.
    pub(in crate::startup::facade) fn ended(&self) -> bool {
        self.running.stopping() || self.control.is_stopping()
    }

    /// Stops the Server and waits for its ordered shutdown.
    ///
    /// This consumes `self`: a cancelled `shutdown` future loses the handle and
    /// cannot resume the joined wait. Prefer [`RunningServer::request_stop`] plus
    /// [`RunningServer::wait`], which survive cancellation. cancel-safe: NO.
    pub async fn shutdown(mut self) -> Result<(), SdkError> {
        self.control.request_stop();
        self.running.shutdown().await
    }

    /// Asks the Server to stop without waiting; synchronous and idempotent.
    /// Combine with [`RunningServer::wait`] to observe the outcome. cancel-safe: N/A.
    pub fn request_stop(&mut self) {
        self.control.request_stop();
        self.running.request_stop();
    }

    /// Resolves when the Server ends on its own, exactly once; a later call
    /// yields [`SdkError::Closed`]. The role is joined before the outcome is
    /// returned; both survive cancellation. cancel-safe: YES.
    pub async fn wait(&mut self) -> Result<(), SdkError> {
        self.running.wait().await
    }
}
