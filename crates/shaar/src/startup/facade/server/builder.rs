//! Typed building of a [`Server`]: every setting is validated by
//! [`ServerBuilder::build`] with the same rules as a configuration file, and
//! the configuration-file entry points load one the same way.

use std::future::Future;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use super::flex::rotation::desk::{RotationConfirm, RotationSettings};
use super::{RunningServer, SdkLog, Server, flex};
use crate::config::{
    ConfigError, Fallback, PublishAddress, ServerConfig, ServerOverrides, ServerParts,
    ValidationKind, load_server,
};
use crate::identity::{AddressKey, Identity};
use crate::network::observe::{LogSink, SinkHandle};
use crate::network::ports::mapping::RouterMapping;
use crate::network::{
    ConnectionObserver, ConnectionSnapshot, FALLBACK_PLACES, RotationOffer, RotationPhase,
    ServiceStream,
};
use crate::startup::facade::{
    AllowList, Network, PeerKey, ProgramBudget, ProgramTotals, RelayService, SdkError, Service,
    attach_builder_budget, attach_config_budget, network_file,
};
use crate::startup::role::server::dispatch::AdmissionGate;

/// Application code that serves the streams of admitted clients.
///
/// Implemented for every `Fn(PeerKey, ServiceStream) -> impl Future<Output = ()>`.
/// A handler runs once per stream, at most 16 per client session at a time,
/// and sees only clients that passed the allowlist. A panic ends that stream
/// only. The `ServiceStream` is reset when dropped without `shutdown`.
/// On stop, the Server aborts and joins running handlers rather than waiting
/// for them to finish their work.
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
    /// The keys that take the fallback places first.
    priority: Vec<PeerKey>,
    service: Option<Service>,
    network: Network,
    fallback: Fallback,
    publish_address: PublishAddress,
    address_key_file: Option<PathBuf>,
    address_key: Option<AddressKey>,
    bind: Option<SocketAddr>,
    router_mapping: RouterMapping,
    log_sink: Option<SinkHandle>,
    connection: super::ConnectionSettings,
    budget: Option<(ProgramBudget, u32)>,
    totals: Option<ProgramTotals>,
    /// Optional slowdown applied to this Server's per-session gates.
    slow: Option<(NonZeroU32, NonZeroU64)>,
    /// Whether an explicit `.budget(handle, weight)` was called, and its
    /// weight; independent of whether the transaction resolved a stream
    /// account. Explicit weight 1 counts for the work gate.
    explicit_weight: Option<NonZeroU32>,
    /// Whether the Server starts bound and claimed but paused.
    start_paused: bool,
    /// The rotation hook, proof validity and recorded rotations.
    rotation: RotationSettings,
    relay: Option<RelayService>,
}

impl ServerBuilder {
    fn new(identity: Identity) -> Self {
        Self {
            identity,
            allow: AllowList::empty(),
            priority: Vec::new(),
            service: None,
            network: Network::Direct,
            fallback: Fallback::default(),
            publish_address: PublishAddress::default(),
            address_key_file: None,
            address_key: None,
            bind: None,
            router_mapping: RouterMapping::Off,
            log_sink: None,
            connection: super::ConnectionSettings::default(),
            budget: None,
            totals: None,
            slow: None,
            explicit_weight: None,
            start_paused: false,
            rotation: RotationSettings::default(),
            relay: None,
        }
    }

    /// The key the Server will have.
    pub(in crate::startup::facade) fn key(&self) -> PeerKey {
        PeerKey::of(&self.identity)
    }

    /// The clients to admit; the default list is empty and admits nobody.
    /// [`ServerBuilder::build`] rejects a list containing the Server's own key.
    pub fn allow(mut self, allow: AllowList) -> Self {
        self.allow = allow;
        self
    }

    /// Names the start keys that hold the fallback places of a Server with a network
    /// (hole punching, Yggdrasil standby, relay carrier), in the order given; the other
    /// start keys follow in key order. At most 16 names, each in the allow list
    /// (checked by [`ServerBuilder::build`]); a repeated call replaces the names.
    pub fn fallback_priority(mut self, keys: impl IntoIterator<Item = PeerKey>) -> Self {
        // One more than the bound is enough to refuse.
        self.priority = keys.into_iter().take(FALLBACK_PLACES + 1).collect();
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

    /// Sets connection timing and failover settings.
    pub fn connection(mut self, settings: super::ConnectionSettings) -> Self {
        self.connection = settings;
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

    /// Adds an optional own relay service (composed network only).
    pub fn relay(mut self, relay: RelayService) -> Self {
        self.relay = Some(relay);
        self
    }

    /// Asks the home router to forward the Server's UDP port (PCP, NAT-PMP, then UPnP) while
    /// the Server runs; its joined shutdown deletes the mapping. Off by default, and refused by
    /// [`ServerBuilder::build`] without a network. It does not change
    /// [`ServerBuilder::publish_address`]: with `Off` the record does not carry the mapped port.
    /// Behind a second NAT (a private or shared grant) the Server also sends TTL-limited probes
    /// toward a public root name server and asks the next gateway found for a mapping.
    pub fn router_mapping(mut self) -> Self {
        self.router_mapping = RouterMapping::HomeRouter;
        self
    }

    /// Test seam: a fake gateway in place of the home router.
    #[cfg(test)]
    pub(crate) fn router_mapping_through(mut self, setting: RouterMapping) -> Self {
        self.router_mapping = setting;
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
        self.explicit_weight = NonZeroU32::new(weight);
        self
    }

    /// Installs the process-wide totals atomically with the build's budget
    /// attachment; a refused build installs neither totals field.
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

    /// Starts the Server bound and claimed but paused: no admission and no
    /// publication until the first `ServerControl::resume`; the first
    /// observable state is `Paused`, never `Serving`. Default false.
    pub fn start_paused(mut self) -> Self {
        self.start_paused = true;
        self
    }

    /// Installs the hook that records an accepted key rotation before the contact is
    /// told; [`ServerControl::offer_rotation`](crate::ServerControl::offer_rotation)
    /// needs it.
    pub fn rotation_confirm(mut self, hook: impl RotationConfirm) -> Self {
        self.rotation.replaced |= self.rotation.journal;
        self.rotation.confirm = Some(Arc::new(hook));
        self
    }

    /// How long one rotation proof is valid, in whole seconds: 5 minutes by default,
    /// from 1 second to 1 hour. A proof never outlives the offer's window.
    pub fn rotation_proof_validity(mut self, validity: Duration) -> Self {
        self.rotation.proof_validity = validity;
        self
    }

    /// Puts back a rotation recorded before a restart, so the Server starts with it.
    /// `contact` must be in the allow list and named once, and the Server needs
    /// [`ServerBuilder::rotation_confirm`]. A `Moved` contact gets the control channel
    /// only, never a data session. The window of a moved contact is not checked, and
    /// an offer that ends more than 30 days ahead (a clock set back) is shortened to
    /// that. Invalid records are refused by `build` or, for those checked against the
    /// Server's key table, by the start before any bind.
    pub fn restore_rotation(
        mut self,
        contact: PeerKey,
        offer: RotationOffer,
        phase: RotationPhase,
    ) -> Self {
        self.rotation.restored.push((contact, offer, phase));
        self
    }

    /// What a `Rotator` keeps for this Server: its confirmation hook, the recorded
    /// rotations and the hard-cut contacts.
    pub(in crate::startup::facade) fn rotation_records(
        mut self,
        hook: impl RotationConfirm,
        recorded: Vec<(PeerKey, RotationOffer, RotationPhase)>,
        cut: Vec<PeerKey>,
    ) -> Self {
        self.rotation.recorded = recorded;
        self.rotation.cut = cut;
        self.rotation.confirm = Some(Arc::new(hook));
        self.rotation.journal = true;
        self.rotation.replaced = false;
        self
    }

    /// Takes the cut contacts out of the allow list and restores the recorded
    /// rotations of the contacts that stay in it.
    fn apply_records(&mut self) {
        let RotationSettings {
            recorded,
            cut,
            restored,
            ..
        } = &mut self.rotation;
        if !cut.is_empty() {
            let kept = self.allow.keys().iter().copied();
            self.allow = AllowList::new(kept.filter(|key| !cut.contains(key)))
                .expect("a subset of a valid list is valid");
        }
        let allow = &self.allow;
        restored.extend(recorded.drain(..).filter(|(key, ..)| allow.contains(key)));
    }

    /// Validates everything and builds the Server; nothing is bound or contacted yet.
    pub fn build(mut self) -> Result<Server, SdkError> {
        let key = self.key();
        if self.allow.contains(&key) {
            return Err(SdkError::Setup(
                "the allowlist must not contain the Server's own key",
            ));
        }
        // Before the records take the cut contacts out: a cut name is skipped, not refused.
        if self.priority.len() > FALLBACK_PLACES {
            return Err(SdkError::Setup("fallback_priority names more than 16 keys"));
        }
        if self.priority.iter().any(|key| !self.allow.contains(key)) {
            return Err(SdkError::Setup(
                "fallback_priority names a key outside the allow list",
            ));
        }
        self.apply_records();
        if let Some(relay) = &self.relay {
            if self.network == Network::Direct {
                return Err(SdkError::Setup("relay needs a network"));
            }
            relay.validate(key, self.allow.keys())?;
        }
        if self.address_key.is_some() && self.address_key_file.is_some() {
            return Err(SdkError::Setup(
                "address_key and address_key_file cannot both be set",
            ));
        }
        let service = self
            .service
            .ok_or(SdkError::Setup("a Server needs forward_to or handler"))?;
        self.rotation.validate()?;
        if self.router_mapping != RouterMapping::Off && self.network == Network::Direct {
            return Err(SdkError::Setup("router_mapping needs a network"));
        }
        let target = match &service {
            Service::Target(target) => Some(*target),
            Service::Handler(_) => None,
        };
        let totals = self.totals;
        let config = ServerConfig::from_parts(ServerParts {
            fallback: self.fallback,
            publish_address: self.publish_address,
            address_key_file: self.address_key_file,
            memory_address_key: self.address_key.is_some(),
            target: Ok(target),
            bind: Ok(self.bind),
            // The identity and the allowlist are held in memory.
            key_file: None,
            allowlist_path: None,
            network: network_file(&self.network),
            connection: self.connection,
            program_streams: Ok(totals.and_then(|totals| totals.streams)),
            program_threads: Ok(totals.and_then(|totals| totals.threads)),
            // A zero weight is refused by the budget attachment below.
            weight: Ok(self.explicit_weight),
            soft_streams: Ok(self.slow.map(|(soft, _)| soft)),
            slow_bytes_per_second: Ok(self.slow.map(|(_, rate)| rate)),
        })
        .map_err(SdkError::Config)?;
        // One transactional attach: all fallible validation (fields, thread
        // conversion, runtime total, seal and weight compatibility, zero
        // weight, slowdown account) is read-only, then the totals and the
        // registration commit together — a refused build installs nothing.
        // The builder default weight is one; an explicit `.budget(handle,
        // weight)` carries its own weight and overrides it.
        let server_budget = attach_builder_budget(self.budget, self.slow, self.totals, 1, &key)
            .map_err(SdkError::Budget)?;
        Ok(Server {
            config,
            identity: self.identity,
            allow: self.allow,
            service,
            priority: self.priority,
            address_key: self.address_key,
            log_sink: SdkLog::from_builder(self.log_sink),
            budget: server_budget,
            // A zero explicit weight was refused by the attach above, so
            // the surviving `None` here can only mean no explicit call.
            explicit_weight: self.explicit_weight,
            admission: AdmissionGate::new(),
            publication_withheld: false,
            start_paused: self.start_paused,
            router_mapping: self.router_mapping,
            rotation: self.rotation,
            relay: self.relay,
        })
    }
}

fn missing(field: &'static str) -> SdkError {
    SdkError::Config(ConfigError::validation(
        field,
        ValidationKind::MissingRequired,
    ))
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
    pub(in crate::startup::facade) fn test_live_allowlist(
        &self,
    ) -> Result<crate::network::Allowlist, SdkError> {
        self.live_allowlist()
    }

    /// Starts collecting settings for a Server with this identity.
    pub fn builder(identity: Identity) -> ServerBuilder {
        ServerBuilder::new(identity)
    }

    /// Replaces the service, for example to serve a configuration file's Server with a handler.
    /// A fixed-target replacement is validated with the configuration's rules (`target`, loopback,
    /// non-zero port) when the Server starts; an invalid target fails that start or run.
    /// [`Server::config`] reports the replacement target, or none for a handler or an invalid one.
    pub fn with_service(mut self, service: Service) -> Self {
        self.config.replace_target(match &service {
            Service::Target(target) => Some(*target),
            Service::Handler(_) => None,
        });
        self.service = service;
        self
    }

    /// Loads a Server from a configuration file: the identity from `key_file`,
    /// the clients from `allowlist_path`, the TCP service from `target`.
    pub async fn from_config_file(path: impl AsRef<Path>) -> Result<Self, SdkError> {
        Box::pin(Self::load_config_file(path.as_ref(), None)).await
    }

    /// [`Self::from_config_file`] for a key file that `key encrypt` made: `password` opens it.
    pub async fn from_config_file_with_password(
        path: impl AsRef<Path>,
        password: &str,
    ) -> Result<Self, SdkError> {
        Box::pin(Self::load_config_file(path.as_ref(), Some(password))).await
    }

    async fn load_config_file(path: &Path, password: Option<&str>) -> Result<Self, SdkError> {
        let config = load_server(path, &ServerOverrides::default())
            .await
            .map_err(SdkError::Config)?;
        let key = config
            .identity_key_file()
            .ok_or_else(|| missing("key_file"))?;
        let identity = match password {
            Some(password) => Box::pin(Identity::load_with_password(key, password))
                .await
                .map_err(SdkError::Identity)?,
            None => Box::pin(Identity::load(key))
                .await
                .map_err(SdkError::Identity)?,
        };
        let path = config
            .allowlist_file()
            .ok_or_else(|| missing("allowlist_path"))?;
        let allow = AllowList::read(path).await.map_err(SdkError::AllowList)?;
        let relay = Box::pin(RelayService::from_config(
            &config,
            PeerKey::of(&identity),
            allow.keys(),
        ))
        .await?;
        Self::from_config_inner(config, identity, allow, relay)
    }

    /// A Server over an already validated configuration; the service is its
    /// fixed `target`. A configuration that holds its identity in memory (a
    /// built Server) stays silent without an explicit sink; one loaded from
    /// files keeps the stderr fallback. A configuration with `network.own_relay`
    /// must use [`Self::from_config_with_relay`] instead.
    pub fn from_config(
        config: ServerConfig,
        identity: Identity,
        allow: AllowList,
    ) -> Result<Self, SdkError> {
        Self::from_config_inner(config, identity, allow, None)
    }

    /// Builds from a validated configuration and an explicitly supplied own relay service.
    /// This accepts a custom relay service for any composed configuration, and is required
    /// when the configuration contains `network.own_relay`.
    pub fn from_config_with_relay(
        config: ServerConfig,
        identity: Identity,
        allow: AllowList,
        relay: RelayService,
    ) -> Result<Self, SdkError> {
        Self::from_config_inner(config, identity, allow, Some(relay))
    }

    fn from_config_inner(
        config: ServerConfig,
        identity: Identity,
        allow: AllowList,
        relay: Option<RelayService>,
    ) -> Result<Self, SdkError> {
        if relay.is_none()
            && config
                .network()
                .and_then(|network| network.own_relay())
                .is_some()
        {
            return Err(SdkError::Config(ConfigError::validation(
                "network.own_relay",
                ValidationKind::NotApplicable,
            )));
        }
        let from_file = config.identity_key_file().is_some();
        let target = config.forward_target().ok_or_else(|| missing("target"))?;
        let service = Service::Target(target);
        if let Some(relay) = &relay {
            if config.network().is_none() {
                return Err(SdkError::Setup("relay needs a network"));
            }
            relay.validate(PeerKey::of(&identity), allow.keys())?;
        }
        // One attachment per built Server: the budget is installed and the
        // identity registered exactly once, here.
        let budget = attach_config_budget(&config, &identity)?;
        // The config path gates exactly like the builder: only a weight
        // NAMED in the configuration is explicit (including weight 1);
        // an absent field keeps the ungated default. Derived before the
        // literal: `config` moves into the Server below.
        let explicit_weight = config.weight_named().then(|| config.weight());
        Ok(Self {
            config,
            identity,
            allow,
            service,
            address_key: None,
            log_sink: if from_file {
                SdkLog::Stderr
            } else {
                SdkLog::Silent
            },
            budget,
            explicit_weight,
            admission: AdmissionGate::new(),
            publication_withheld: false,
            start_paused: false,
            router_mapping: RouterMapping::Off,
            priority: Vec::new(),
            rotation: RotationSettings::default(),
            relay,
        })
    }

    #[cfg(test)]
    pub(crate) fn router_mapping_setting(&self) -> RouterMapping {
        self.router_mapping
    }
}

impl RunningServer {
    /// The view of the connection of `key`. It waits while the key has no session, follows the
    /// key over reconnects, keeps nothing alive and ends when this Server stops.
    pub fn watch_connection(&self, key: PeerKey) -> ConnectionObserver {
        let status = self.control.status();
        let observer = self.observer.watch_connection(key, move || {
            matches!(
                *status.borrow(),
                flex::ServingState::Stopping | flex::ServingState::Stopped
            )
        });
        if let Some(history) = self
            .running
            .ready
            .stack
            .as_ref()
            .map(|stack| stack.dial.history(key))
        {
            observer.bind_shared_history(history);
        }
        observer
    }

    /// One sample of the connection of `key`.
    pub fn connection_snapshot(&self, key: PeerKey) -> ConnectionSnapshot {
        self.watch_connection(key).snapshot()
    }
}
