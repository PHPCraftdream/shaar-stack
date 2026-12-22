//! Typed building of a [`Server`]: every setting is validated by
//! [`ServerBuilder::build`] with the same rules as a configuration file, and
//! the configuration-file entry points load one the same way.

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::flex::rotation::desk::{RotationConfirm, RotationSettings};
use super::{Handler, Server};
use crate::config::{Fallback, PublishAddress, ServerConfig, ServerOverrides, load_server};
use crate::identity::{AddressKey, Identity};
use crate::network::observe::{LogSink, SinkHandle};
use crate::network::ports::mapping::RouterMapping;
use crate::network::{FALLBACK_PLACES, RotationOffer, RotationPhase};
use crate::startup::facade::{
    AllowList, Network, PeerKey, ProgramBudget, ProgramTotals, SdkError, Service, Text,
    attach_builder_budget, attach_sdk_config_budget,
};
use crate::startup::role::server::dispatch::AdmissionGate;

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
            budget: None,
            totals: None,
            slow: None,
            explicit_weight: None,
            start_paused: false,
            rotation: RotationSettings::default(),
        }
    }

    /// The key the Server will have.
    pub(in crate::startup::facade) fn key(&self) -> PeerKey {
        PeerKey::of(&self.identity)
    }

    /// The clients to admit; the default list is empty and admits nobody.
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
        if self.address_key.is_some() && self.address_key_file.is_some() {
            return Err(SdkError::Setup(
                "address_key and address_key_file cannot both be set",
            ));
        }
        let service = self
            .service
            .ok_or(SdkError::Setup("a Server needs forward_to or handler"))?;
        self.rotation.validate()?;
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
        if self.router_mapping != RouterMapping::Off && self.network == Network::Direct {
            return Err(SdkError::Setup("router_mapping needs a network"));
        }
        text.network(&self.network)?;
        let mut config = ServerConfig::from_text(text.finish(), &ServerOverrides::default())
            .map_err(SdkError::Config)?;
        if encrypted_in_memory {
            config.set_in_memory_address_publish();
        }
        // One transactional attach: all fallible validation (fields, thread
        // conversion, runtime total, seal and weight compatibility, zero
        // weight, slowdown account) is read-only, then the totals and the
        // registration commit together — a refused build installs nothing.
        // The builder default weight is one; an explicit `.budget(handle,
        // weight)` carries its own weight and overrides it.
        let server_budget = attach_builder_budget(
            self.budget,
            self.slow,
            self.totals,
            1,
            &PeerKey::of(&self.identity),
        )
        .map_err(SdkError::Budget)?;
        Ok(Server {
            config,
            identity: self.identity,
            allow: self.allow,
            service,
            priority: self.priority,
            address_key: self.address_key,
            log_sink: self.log_sink,
            budget: server_budget,
            // A zero explicit weight was refused by the attach above, so
            // the surviving `None` here can only mean no explicit call.
            explicit_weight: self.explicit_weight,
            admission: AdmissionGate::new(),
            publication_withheld: false,
            start_paused: self.start_paused,
            router_mapping: self.router_mapping,
            rotation: self.rotation,
        })
    }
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
        // identity registered exactly once, here. The SDK entry shares the
        // refusing helper's transaction but ACCEPTS `program_threads`.
        let budget = attach_sdk_config_budget(&config, &identity)?;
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
            log_sink: None,
            budget,
            explicit_weight,
            admission: AdmissionGate::new(),
            publication_withheld: false,
            start_paused: false,
            router_mapping: RouterMapping::Off,
            priority: Vec::new(),
            rotation: RotationSettings::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn router_mapping_setting(&self) -> RouterMapping {
        self.router_mapping
    }
}
