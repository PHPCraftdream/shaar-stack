//! The Server facade: build a Server from typed values or from a configuration
//! file, serve it on the caller's runtime or through the shared generation,
//! and hand admitted streams to an application handler or to one fixed TCP target.

use std::future::Future;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use tokio::task::JoinSet;

use super::runtime::{self, Ready, Running};
use super::{
    AllowList, BudgetError, Network, PeerKey, ProgramBudget, ProgramTotals, SdkError, ServerBudget,
    Service, Text, attach_budget, preflight_builder_budget,
};
use crate::config::{Fallback, PublishAddress, ServerConfig, ServerOverrides, load_server};
use crate::identity::{AddressKey, Identity};
use crate::network::observe::{LogSink, SinkContext, SinkHandle};
use crate::network::{Endpoint, ForwardError, Limits, NetworkError, ServeReport, ServiceStream};
use crate::startup::role::server::dispatch::{
    AdmittedSession, Dispatcher, ServicePlan, admit_or_reject,
};
use crate::startup::{RoleOptions, ServerRole, StartupError, StreamHandler};

/// Most sessions a Server serves at once (the same bound as the binary).
const MAX_SESSIONS: usize = 32;

/// Application code that serves the streams of admitted clients.
///
/// Implemented for every `Fn(PeerKey, ServiceStream) -> impl Future<Output = ()>`.
/// A handler runs once per stream, at most 16 per client session at a time,
/// and sees only clients that passed the allowlist. A panic ends that stream
/// only. The `ServiceStream` is reset when dropped without `shutdown`.
pub trait Handler: Send + Sync + 'static {
    /// Serves one stream of `peer`.
    fn handle(
        &self,
        peer: PeerKey,
        stream: ServiceStream,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

impl<F, Fut> Handler for F
where
    F: Fn(PeerKey, ServiceStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    fn handle(
        &self,
        peer: PeerKey,
        stream: ServiceStream,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(self(peer, stream))
    }
}

/// Collects the settings of a [`Server`]; every value is validated by
/// [`ServerBuilder::build`] with the same rules as a configuration file.
#[derive(Debug)]
pub struct ServerBuilder {
    identity: Identity,
    allow: AllowList,
    service: Option<Service>,
    network: Network,
    fallback: Fallback,
    publish_address: PublishAddress,
    address_key_file: Option<PathBuf>,
    address_key: Option<AddressKey>,
    bind: Option<SocketAddr>,
    log_sink: Option<SinkHandle>,
    budget: Option<(ProgramBudget, u32)>,
    totals: Option<ProgramTotals>,
    /// Optional slowdown applied to this Server's per-session gates.
    slow: Option<(NonZeroU32, NonZeroU64)>,
}

impl ServerBuilder {
    fn new(identity: Identity) -> Self {
        Self {
            identity,
            allow: AllowList::empty(),
            service: None,
            network: Network::Direct,
            fallback: Fallback::default(),
            publish_address: PublishAddress::default(),
            address_key_file: None,
            address_key: None,
            bind: None,
            log_sink: None,
            budget: None,
            totals: None,
            slow: None,
        }
    }

    /// The clients to admit; the default list is empty and admits nobody.
    pub fn allow(mut self, allow: AllowList) -> Self {
        self.allow = allow;
        self
    }

    /// Forwards admitted streams to a loopback TCP service (required unless a handler is set).
    pub fn forward_to(mut self, target: SocketAddr) -> Self {
        self.service = Some(Service::Target(target));
        self
    }
    /// Serves admitted streams with application code.
    pub fn handler(mut self, handler: impl Handler) -> Self {
        self.service = Some(Service::Handler(Arc::new(handler)));
        self
    }

    /// The network shape: [`Network::Direct`] (the default) listens on one socket and
    /// publishes nothing; the others join the Mainline DHT and Yggdrasil as the
    /// configuration file's `network` object does.
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Fallback mode of the composed shape (default `standby`).
    pub fn fallback(mut self, fallback: Fallback) -> Self {
        self.fallback = fallback;
        self
    }

    /// Whether the DHT record carries the NAT-observed public address; `Encrypted`
    /// needs [`ServerBuilder::address_key`] or [`ServerBuilder::address_key_file`].
    pub fn publish_address(mut self, publish: PublishAddress) -> Self {
        self.publish_address = publish;
        self
    }

    /// File with the key that seals an encrypted address record.
    pub fn address_key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.address_key_file = Some(path.into());
        self
    }

    /// The key that seals an encrypted address record, held in memory; the configuration then
    /// carries no key file path. Mutually exclusive with [`ServerBuilder::address_key_file`].
    pub fn address_key(mut self, key: AddressKey) -> Self {
        self.address_key = Some(key);
        self
    }

    /// Listen address of the direct shape (default `0.0.0.0:0`); refused in the composed shape.
    pub fn bind(mut self, bind: SocketAddr) -> Self {
        self.bind = Some(bind);
        self
    }

    /// Sets or replaces the synchronous per-instance [`LogSink`] for this Server's SDK threads.
    /// With a sink configured, [`Server::run`] serves through the shared generation like
    /// [`Server::start`]; without one, it retains caller-runtime behavior. Callbacks follow the
    /// trait's order and lifecycle contract; successful joined shutdown releases the sink.
    pub fn log_sink(mut self, sink: impl LogSink) -> Self {
        self.log_sink = Some(SinkHandle::new(sink));
        self
    }

    /// Selects an explicit process budget and this Server's positive share weight.
    pub fn budget(mut self, handle: ProgramBudget, weight: u32) -> Self {
        self.budget = Some((handle, weight));
        self
    }

    /// Installs the process-wide totals via [`ProgramBudget::install`] at build time.
    pub fn program_totals(mut self, totals: ProgramTotals) -> Self {
        self.totals = Some(totals);
        self
    }

    /// Sets the optional slowdown of this Server's budget gate: `soft_streams` is the unpaced
    /// running-stream share, and `slow_bytes_per_second` is the paced band's aggregate byte rate.
    /// Needs a process stream budget at build time; absent, every admitted stream runs unpaced;
    /// the ktav pair of the same names produces the same gate policy.
    pub fn slow(mut self, soft_streams: NonZeroU32, slow_bytes_per_second: NonZeroU64) -> Self {
        self.slow = Some((soft_streams, slow_bytes_per_second));
        self
    }

    /// Validates everything and builds the Server; nothing is bound or contacted yet.
    pub fn build(self) -> Result<Server, SdkError> {
        if self.address_key.is_some() && self.address_key_file.is_some() {
            return Err(SdkError::Setup(
                "address_key and address_key_file cannot both be set",
            ));
        }
        let service = self
            .service
            .ok_or(SdkError::Setup("a Server needs forward_to or handler"))?;
        let mut text = Text::new();
        // A handler needs no TCP target; the placeholder satisfies the schema and is never dialed.
        let target = match &service {
            Service::Target(target) => *target,
            Service::Handler(_) => SocketAddr::from(([127, 0, 0, 1], 1)),
        };
        text.value("target", &target.to_string())?;
        if let Some(bind) = self.bind {
            text.value("bind", &bind.to_string())?;
        }
        text.value(
            "fallback",
            match self.fallback {
                Fallback::Standby => "standby",
                Fallback::Signal => "signal",
            },
        )?;
        let encrypted_in_memory = self.publish_address == PublishAddress::Encrypted
            && self.address_key.is_some()
            && self.address_key_file.is_none();
        text.value(
            "publish_address",
            match self.publish_address {
                PublishAddress::Off => "off",
                PublishAddress::Plain => "plain",
                // An in-memory key validates as `plain` (identical rule set) and is
                // marked encrypted afterwards, so no key file path is invented.
                PublishAddress::Encrypted if encrypted_in_memory => "plain",
                PublishAddress::Encrypted => "encrypted",
            },
        )?;
        if let Some(path) = &self.address_key_file {
            text.path("address_key_file", path)?;
        }
        text.network(&self.network)?;
        let mut config = ServerConfig::from_text(text.finish(), &ServerOverrides::default())
            .map_err(SdkError::Config)?;
        if encrypted_in_memory {
            config.set_in_memory_address_publish();
        }
        // Only the preflight-listed refusals (a zero weight, a slowdown with
        // no stream account) precede the totals install; the attachment step
        // below can still fail AFTER the proposed totals are installed.
        preflight_builder_budget(self.budget.as_ref(), self.slow, self.totals.as_ref())
            .map_err(SdkError::Budget)?;
        if let Some(totals) = self.totals {
            ProgramBudget::install(totals).map_err(SdkError::Budget)?;
        }
        let server_budget = attach_budget(self.budget, self.slow, &PeerKey::of(&self.identity))
            .map_err(SdkError::Budget)?;
        Ok(Server {
            config,
            identity: self.identity,
            allow: self.allow,
            service,
            address_key: self.address_key,
            log_sink: self.log_sink,
            budget: server_budget,
        })
    }
}

/// A configured Server. Nothing runs until [`Server::run`] or [`Server::start`].
#[derive(Debug)]
pub struct Server {
    config: ServerConfig,
    identity: Identity,
    allow: AllowList,
    service: Service,
    address_key: Option<AddressKey>,
    log_sink: Option<SinkHandle>,
    budget: Option<ServerBudget>,
}

impl Server {
    /// Starts collecting settings for a Server with this identity.
    pub fn builder(identity: Identity) -> ServerBuilder {
        ServerBuilder::new(identity)
    }

    /// Loads a Server from a configuration file: the identity from `key_file`,
    /// the clients from `allowlist_path`, the TCP service from `target`.
    pub async fn from_config_file(path: impl AsRef<Path>) -> Result<Self, SdkError> {
        let config = load_server(path.as_ref(), &ServerOverrides::default())
            .await
            .map_err(SdkError::Config)?;
        let identity = Identity::load(config.key_file())
            .await
            .map_err(SdkError::Identity)?;
        let allow = AllowList::read(config.allowlist_path())
            .await
            .map_err(SdkError::AllowList)?;
        Self::from_config(config, identity, allow)
    }

    /// [`Self::from_config_file`] for a key file that `key encrypt` made: `password` opens it.
    pub async fn from_config_file_with_password(
        path: impl AsRef<Path>,
        password: &str,
    ) -> Result<Self, SdkError> {
        let config = load_server(path.as_ref(), &ServerOverrides::default())
            .await
            .map_err(SdkError::Config)?;
        let identity = Identity::load_with_password(config.key_file(), password)
            .await
            .map_err(SdkError::Identity)?;
        let allow = AllowList::read(config.allowlist_path())
            .await
            .map_err(SdkError::AllowList)?;
        Self::from_config(config, identity, allow)
    }

    /// A Server over an already validated configuration; the service is its
    /// fixed `target`.
    pub fn from_config(
        config: ServerConfig,
        identity: Identity,
        allow: AllowList,
    ) -> Result<Self, SdkError> {
        let service = Service::Target(config.target());
        // One attachment per built Server: the budget is installed and the
        // identity registered exactly once, here.
        let budget = super::attach_config_budget(&config, &identity)?;
        Ok(Self {
            config,
            identity,
            allow,
            service,
            address_key: None,
            log_sink: None,
            budget,
        })
    }

    /// Whether this Server draws on a program stream budget.
    #[cfg(test)]
    pub(crate) fn has_stream_budget(&self) -> bool {
        self.budget.is_some()
    }

    /// Replaces the service, for example to serve a configuration file's Server with a handler.
    /// A fixed-target replacement is validated with the configuration's rules (`target`, loopback,
    /// non-zero port) when the Server starts; an invalid target fails that start or run.
    pub fn with_service(mut self, service: Service) -> Self {
        self.service = service;
        self
    }

    /// Sets or replaces the synchronous per-instance [`LogSink`] for this configured
    /// Server and its SDK threads. With a sink configured, [`Server::run`] serves through
    /// the shared generation like [`Server::start`]; without one, it retains caller-runtime
    /// behavior. Successful joined shutdown releases it; dropping while running is
    /// best-effort and may allow calls until exit.
    pub fn with_log_sink(mut self, sink: impl LogSink) -> Self {
        self.log_sink = Some(SinkHandle::new(sink));
        self
    }

    /// The address clients use to find this Server.
    pub fn address(&self) -> PeerKey {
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

    /// Serves on the caller's runtime when no sink is configured and no `program_threads`
    /// total is installed; with one installed, the run fails typed
    /// ([`BudgetError::SinkFreeRunThreadsInstalled`], whose Display names `program_threads`)
    /// BEFORE anything starts: no SDK runtime, thread or generation begins, and the caller's
    /// own runtime is never resized. A sink-free run still claims the generation-start slot,
    /// so a NEW thread total afterwards fails `ProgramThreadsAfterStart`. With a sink, serves
    /// through the same shared generation as [`Server::start`], selecting between this future
    /// and role completion, then joins shutdown on request. The shutdown future need not be
    /// `Send`; a sink callback must not call back into the same Server.
    /// cancel-safe: NO — dropping it leaves the shutdown to a best-effort drop.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), SdkError> {
        if self.log_sink.is_none() {
            // The claim is atomic with the totals read: a declared
            // `program_threads` total refuses the sink-free run before any
            // start, while an uncapped claim keeps the caller-runtime path.
            if !ProgramBudget::claim_generation_start() {
                return Err(SdkError::Budget(BudgetError::SinkFreeRunThreadsInstalled));
            }
            let mut shutdown = std::pin::pin!(shutdown);
            return self.drive(&mut shutdown, |_| {}).await;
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
    /// handle is `Send`. cancel-safe: NO — startup cancellation does not guarantee the role has
    /// ended: it is asked to stop but may outlive this future.
    pub async fn start(self) -> Result<RunningServer, SdkError> {
        let address = self.address();
        let running = runtime::spawn(
            "shaar-server",
            self.log_sink.clone(),
            move |stop, mut ready: Ready<Option<SocketAddr>>| async move {
                let mut stop = std::pin::pin!(stop.wait());
                let outcome = self
                    .drive(&mut stop, |bound| ready.announce(Ok(bound)))
                    .await;
                match outcome {
                    // A start failure goes to the waiting `start` call.
                    Err(error) if !ready.announced() => {
                        ready.announce(Err(error));
                        Ok(())
                    }
                    other => other,
                }
            },
        )
        .await?;
        Ok(RunningServer { address, running })
    }

    /// Start, serve and close; `ready` receives the bound native address once the Server is up.
    async fn drive(
        self,
        shutdown: &mut Pin<&mut impl Future<Output = ()>>,
        ready: impl FnOnce(Option<SocketAddr>),
    ) -> Result<(), SdkError> {
        let Server {
            mut config,
            identity,
            allow,
            service,
            address_key,
            log_sink: _,
            budget,
        } = self;
        // Encrypted publication needs a key from the builder or from the configuration's key file;
        // a rebuilt in-memory configuration carries neither. Refuse it before any shape binds.
        if config.publish_address() == PublishAddress::Encrypted
            && address_key.is_none()
            && config.address_key_file().is_none()
        {
            return Err(SdkError::Startup(StartupError::AddressKey));
        }
        // A fixed-target replacement must reach the configuration: the composed role serves
        // `config.target()`, not the facade's service value. This validates through the
        // config rules before any networking, so an invalid target fails the fallible start/run.
        if let Service::Target(target) = &service {
            config.set_target(*target).map_err(SdkError::Config)?;
        }
        if config.network().is_some() {
            composed(
                &mut config,
                &identity,
                &allow,
                service,
                address_key.as_ref(),
                budget,
                shutdown,
                ready,
            )
            .await
        } else {
            direct(&config, &identity, &allow, service, budget, shutdown, ready).await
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
    allow: &AllowList,
    service: Service,
    address_key: Option<&AddressKey>,
    budget: Option<ServerBudget>,
    shutdown: &mut Pin<&mut impl Future<Output = ()>>,
    ready: impl FnOnce(Option<SocketAddr>),
) -> Result<(), SdkError> {
    let limits = Limits::new(MAX_SESSIONS).map_err(SdkError::Network)?;
    // The budget was attached once in `from_config` (or by the builder); hand it to the
    // crate-private constructor so the identity is never registered twice.
    let mut role = ServerRole::new_with_attached_budget(
        config.clone(),
        identity,
        allow.to_network(),
        limits,
        RoleOptions::default(),
        budget,
    )
    .map_err(SdkError::Startup)?;
    if let Some(key) = address_key {
        role = role.with_address_key(key.duplicate());
    }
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
            ready(role.native_addr());
            role.run(shutdown).await.err()
        }
        Some(Err(error)) => Some(error),
        None => None,
    };
    let secondary = role.shutdown().await.err();
    match (primary.take(), secondary) {
        (Some(error), _) | (None, Some(error)) => Err(SdkError::Startup(error)),
        (None, None) => Ok(()),
    }
}

/// The facade Handler trait object wrapped as the shared role StreamHandler.
fn service_handler(handler: Arc<dyn Handler>) -> StreamHandler {
    Arc::new(move |peer, stream| handler.handle(peer, stream))
}

/// The direct shape: one native socket, no DHT, no fallback.
async fn direct(
    config: &ServerConfig,
    identity: &Identity,
    allow: &AllowList,
    service: Service,
    budget: Option<ServerBudget>,
    shutdown: &mut Pin<&mut impl Future<Output = ()>>,
    ready: impl FnOnce(Option<SocketAddr>),
) -> Result<(), SdkError> {
    let limits = Limits::new(MAX_SESSIONS).map_err(SdkError::Network)?;
    let allow_network = allow.to_network();
    let mut endpoint = Endpoint::bind(identity, config.bind(), allow_network.clone(), limits)
        .await
        .map_err(SdkError::Network)?;
    // The direct shape dispatches through the same single ingress and plan
    // as the composed role, bound to this endpoint's exact admission pool.
    let slots = endpoint.admission_slots();
    let dispatcher = Dispatcher::new(
        identity,
        &slots,
        &allow_network,
        ServicePlan::of_facade(&service),
        budget.clone(),
    );
    let activation = budget
        .as_ref()
        .map(ServerBudget::activate)
        .transpose()
        .map_err(SdkError::Budget)?;
    ready(Some(endpoint.local_addr()));
    let outcome = accept_loop(&mut endpoint, &dispatcher, shutdown).await;
    drop(activation);
    endpoint.close().await;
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
    let outcome = 'serve: loop {
        while let Some(joined) = sessions.try_join_next() {
            if let Err(error) = reaped(joined) {
                break 'serve Err(error);
            }
        }
        tokio::select! {
            biased;
            () = shutdown.as_mut() => break Ok(()),
            joined = sessions.join_next(), if sessions.len() >= MAX_SESSIONS => {
                if let Some(Err(error)) = joined.map(reaped) {
                    break Err(error);
                }
            }
            accepted = endpoint.accept(), if sessions.len() < MAX_SESSIONS => match accepted {
                Ok(session) => {
                    // The shared ingress of both Server shapes drops a refusal itself.
                    if let Some(admitted) =
                        admit_or_reject(dispatcher, session)
                    {
                        spawn_admitted(&mut sessions, admitted, dispatcher, &stop_rx)
                    }
                }
                Err(NetworkError::Closed) => break Err(SdkError::Network(NetworkError::Closed)),
                // A rejected or failed admission never ends the Server.
                Err(_) => {}
            },
        }
    };
    let _ = stop_tx.send(true);
    let mut drained = Ok(());
    while let Some(joined) = sessions.join_next().await {
        if let Err(error) = reaped(joined) {
            drained = Err(error);
        }
    }
    outcome.and(drained)
}

/// A finished session task: only a broken worker ends the Server.
fn reaped(joined: Result<SessionResult, tokio::task::JoinError>) -> Result<(), SdkError> {
    let failure = SdkError::Forward(ForwardError::TaskFailure);
    match joined {
        Ok(Err(ForwardError::TaskFailure)) | Err(_) => Err(failure),
        Ok(_) => Ok(()),
    }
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
    sessions.spawn(SinkContext::capture().wrap(async move {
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
    }));
}

/// A Server running through the shared generation; the handle is `Send`.
#[derive(Debug)]
pub struct RunningServer {
    address: PeerKey,
    running: Running<Option<SocketAddr>>,
}

impl RunningServer {
    /// The address clients use to find this Server.
    pub fn address(&self) -> PeerKey {
        self.address
    }

    /// The native (QUIC) socket address; a wildcard IP means all interfaces.
    /// Clients of the direct shape dial a reachable host address with this port.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.running.ready
    }

    /// Stops the Server and waits for its ordered shutdown.
    ///
    /// Because this consumes `self`, a cancelled `shutdown` future loses the handle: the
    /// stop signal is sent, but a dropped future cannot resume the joined wait. To keep
    /// the handle, prefer [`RunningServer::request_stop`] followed by
    /// [`RunningServer::wait`], which survive cancellation.
    /// cancel-safe: NO — consuming cancellation cannot resume the wait.
    pub async fn shutdown(mut self) -> Result<(), SdkError> {
        self.running.shutdown().await
    }

    /// Asks the Server to stop without waiting. Synchronous and idempotent: only the first
    /// call sends the stop signal; later calls do nothing. Combine with [`RunningServer::wait`]
    /// to observe the outcome. cancel-safe: not applicable — this never awaits.
    pub fn request_stop(&mut self) {
        self.running.request_stop();
    }

    /// Resolves when the Server ends on its own, with its outcome, exactly
    /// once; a call after the outcome was returned yields
    /// [`SdkError::Closed`]. The role is joined before the outcome is
    /// returned; the outcome and the join are kept across cancellation.
    /// cancel-safe: YES — the outcome is kept until it is received.
    pub async fn wait(&mut self) -> Result<(), SdkError> {
        self.running.wait().await
    }
}
