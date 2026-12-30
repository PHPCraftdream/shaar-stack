//! Optional pinned libp2p relay service owned by a facade Server.

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use shaar_p2p::relay_server::{LiveKeys, Served, Server, State};

use super::NodeBoard;
use super::facade::SdkError;
use crate::config::{ConfigError, OwnRelayNetwork, ServerConfig, ValidationKind};
use crate::identity::{Identity, PeerKey};
use crate::network::{Allowlist, observe};

const KEY_FILE: &str = "network.own_relay.key_file";
const LISTEN: &str = "network.own_relay.listen";
const KEYS: &str = "network.own_relay.keys";

/// The limits of a [`RelayService`]; [`Self::default`] and the `with_*` setters make one.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayLimits {
    /// Maximum simultaneous reservations.
    pub max_reservations: usize,
    /// Maximum reservations of one peer.
    pub max_reservations_per_peer: usize,
    /// Lifetime of one reservation.
    pub reservation_duration: Duration,
    /// Maximum simultaneous circuits.
    pub max_circuits: usize,
    /// Maximum circuits opened by one source.
    pub max_circuits_per_source: usize,
    /// Maximum duration of one circuit.
    pub max_circuit_duration: Duration,
    /// Maximum bytes forwarded through one circuit.
    pub max_circuit_bytes: u64,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_reservations: 2,
            max_reservations_per_peer: 1,
            reservation_duration: Duration::from_secs(60),
            max_circuits: 4,
            max_circuits_per_source: 2,
            max_circuit_duration: Duration::from_secs(60),
            max_circuit_bytes: 128 * 1024,
        }
    }
}

impl RelayLimits {
    /// Sets the maximum simultaneous reservations.
    pub fn with_max_reservations(mut self, value: usize) -> Self {
        self.max_reservations = value;
        self
    }

    /// Sets the maximum reservations per peer.
    pub fn with_max_reservations_per_peer(mut self, value: usize) -> Self {
        self.max_reservations_per_peer = value;
        self
    }

    /// Sets the duration of one reservation.
    pub fn with_reservation_duration(mut self, value: Duration) -> Self {
        self.reservation_duration = value;
        self
    }

    /// Sets the maximum simultaneous circuits.
    pub fn with_max_circuits(mut self, value: usize) -> Self {
        self.max_circuits = value;
        self
    }

    /// Sets the maximum circuits per source.
    pub fn with_max_circuits_per_source(mut self, value: usize) -> Self {
        self.max_circuits_per_source = value;
        self
    }

    /// Sets the maximum duration of one circuit.
    pub fn with_max_circuit_duration(mut self, value: Duration) -> Self {
        self.max_circuit_duration = value;
        self
    }

    /// Sets the maximum bytes forwarded through one circuit.
    pub fn with_max_circuit_bytes(mut self, value: u64) -> Self {
        self.max_circuit_bytes = value;
        self
    }

    fn backend(self) -> shaar_p2p::relay_server::Config {
        shaar_p2p::relay_server::Config {
            max_reservations: self.max_reservations,
            max_reservations_per_peer: self.max_reservations_per_peer,
            reservation_duration: self.reservation_duration,
            max_circuits: self.max_circuits,
            max_circuits_per_source: self.max_circuits_per_source,
            max_circuit_duration: self.max_circuit_duration,
            max_circuit_bytes: self.max_circuit_bytes,
        }
    }
}

/// Why a relay cannot serve as it is set up.
enum Unfit {
    Unspecified,
    Multicast,
    NoKeys,
    Identity,
}

impl From<Unfit> for SdkError {
    fn from(unfit: Unfit) -> Self {
        Self::Setup(match unfit {
            Unfit::Unspecified => "relay bind address must not be unspecified",
            Unfit::Multicast => "relay bind address must not be multicast",
            Unfit::NoKeys => "relay keys must not be empty",
            Unfit::Identity => "relay identity conflicts with Server or selected key",
        })
    }
}

/// A relay bound to a concrete unicast socket with its own identity.
pub struct RelayService {
    identity: Identity,
    bind: SocketAddr,
    keys: Option<Vec<PeerKey>>,
    limits: RelayLimits,
}

impl RelayService {
    /// Serves the Active keys of the Server as they are at each moment; a relay started with
    /// [`Self::start_beside`] serves the keys given there.
    pub fn new(identity: Identity, bind: SocketAddr) -> Self {
        Self {
            identity,
            bind,
            keys: None,
            limits: RelayLimits::default(),
        }
    }

    /// Serves this nonempty list instead, whatever the Server's own list becomes.
    pub fn keys(mut self, keys: impl IntoIterator<Item = PeerKey>) -> Self {
        self.keys = Some(keys.into_iter().collect());
        self
    }

    /// Overrides the backend's reservation and circuit limits.
    pub fn limits(mut self, limits: RelayLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The relay that `network.own_relay` of a Server configuration asks for. Its key file is
    /// loaded and checked here, so that a bad one ends a start before anything binds.
    pub async fn from_config(
        config: &ServerConfig,
        server: PeerKey,
        defaults: &[PeerKey],
    ) -> Result<Option<Self>, SdkError> {
        match config.network().and_then(|network| network.own_relay()) {
            Some(settings) => Box::pin(Self::load(settings, Some(server), defaults))
                .await
                .map(Some),
            None => Ok(None),
        }
    }

    /// [`Self::from_config`] over the settings alone; without `server`, whose key file can be
    /// encrypted, that one collision is left to the start.
    pub(crate) async fn load(
        settings: &OwnRelayNetwork,
        server: Option<PeerKey>,
        defaults: &[PeerKey],
    ) -> Result<Self, SdkError> {
        let refused = |field, kind| SdkError::Config(ConfigError::validation(field, kind));
        let unusable = || refused(KEY_FILE, ValidationKind::RawRelayKeyRequired);
        let path = settings.key_file();
        if Identity::is_encrypted(path).await.map_err(|_| unusable())? {
            return Err(unusable());
        }
        let identity = Identity::load(path).await.map_err(|_| unusable())?;
        let mut service = Self::new(identity, settings.listen());
        service.keys = settings.keys().map(<[PeerKey]>::to_vec);
        if let Some(max) = settings.max_reservations() {
            service.limits = service.limits.with_max_reservations(max);
        }
        service
            .check(server, defaults)
            .map_err(|unfit| match unfit {
                Unfit::Unspecified | Unfit::Multicast => {
                    refused(LISTEN, ValidationKind::InvalidAddress)
                }
                Unfit::NoKeys => refused(KEYS, ValidationKind::TooFew),
                Unfit::Identity => refused(KEY_FILE, ValidationKind::InvalidKey),
            })?;
        Ok(service)
    }

    /// Runs the relay beside a `ServerRole` that the caller owns: start it after the role and stop
    /// it before the role. `None` when its port cannot be bound, which is reported once.
    pub async fn start_beside(self, defaults: &[PeerKey]) -> Result<Option<RelayHandle>, SdkError> {
        let relay = Box::pin(self.start(defaults, None, NodeBoard::default())).await?;
        Ok(relay.map(|relay| RelayHandle { relay }))
    }

    pub(super) fn validate(&self, server: PeerKey, defaults: &[PeerKey]) -> Result<(), SdkError> {
        self.check(Some(server), defaults).map_err(SdkError::from)
    }

    fn check(&self, server: Option<PeerKey>, defaults: &[PeerKey]) -> Result<(), Unfit> {
        if self.bind.ip().is_unspecified() {
            return Err(Unfit::Unspecified);
        }
        if self.bind.ip().is_multicast() {
            return Err(Unfit::Multicast);
        }
        let selected = self.keys.as_deref().unwrap_or(defaults);
        if selected.is_empty() {
            return Err(Unfit::NoKeys);
        }
        let own = PeerKey::of(&self.identity);
        if server == Some(own) || selected.contains(&own) {
            return Err(Unfit::Identity);
        }
        Ok(())
    }

    async fn start(
        self,
        defaults: &[PeerKey],
        live: Option<&Allowlist>,
        board: NodeBoard,
    ) -> Result<Option<Relay>, SdkError> {
        self.check(None, defaults)?;
        let own = PeerKey::of(&self.identity);
        let allowed = match (&self.keys, live) {
            (None, Some(live)) => {
                let changes = live.changes();
                let live = live.clone();
                Served::Live(LiveKeys::new(move |key| live.contains_bytes(key), changes))
            }
            (keys, _) => {
                let selected = keys.as_deref().unwrap_or(defaults).iter().map(relay_peer);
                Served::Fixed(Arc::new(selected.collect()))
            }
        };
        let key = self.identity.signaling_key().map_err(SdkError::Io)?;
        let ended_log = observe::SinkContext::capture();
        match Server::start_serving(
            key,
            self.bind,
            allowed,
            self.limits.backend(),
            on_listener_ended(ended_log, board.clone()),
        )
        .await
        {
            Ok(server) => {
                board.relay_started(true);
                let address = server.address();
                let server = Arc::new(Mutex::new(Some(server)));
                let status = RelayStatus {
                    id: own.peer_id(),
                    address,
                    server: Arc::downgrade(&server),
                };
                Ok(Some(Relay { server, status }))
            }
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                Err(SdkError::Setup("invalid relay limits"))
            }
            Err(_) => {
                board.relay_started(false);
                observe::emit("shaar-server: relay listener outcome=bind-failed".to_owned());
                Ok(None)
            }
        }
    }
}

impl fmt::Debug for RelayService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelayService(..)")
    }
}

fn relay_peer(key: &PeerKey) -> libp2p_identity::PeerId {
    key.peer_id()
        .parse()
        .expect("PeerKey derives a valid PeerId")
}

fn on_listener_ended(
    log: observe::SinkContext,
    board: NodeBoard,
) -> impl FnOnce() + Send + 'static {
    move || {
        board.relay_ended();
        let _scope = log.enter();
        observe::emit_str("shaar-server: relay listener outcome=ended");
    }
}

/// Starts the relay of a Server that has one; a port that cannot be bound leaves it without.
pub(super) async fn start(
    service: Option<RelayService>,
    live: &Allowlist,
    board: NodeBoard,
) -> Result<Option<Relay>, SdkError> {
    match service {
        Some(service) => {
            let defaults: Vec<PeerKey> = live.keys().collect();
            service.start(&defaults, Some(live), board).await
        }
        None => Ok(None),
    }
}

/// A relay that runs beside a `ServerRole`; dropping it ends the listener without a join.
pub struct RelayHandle {
    relay: Relay,
}

pub(super) struct Relay {
    server: Arc<Mutex<Option<Server>>>,
    pub(super) status: RelayStatus,
}

impl RelayHandle {
    /// Stops the listener and joins its shutdown.
    pub async fn stop(self) -> Result<(), SdkError> {
        self.relay.stop().await
    }
}

impl Relay {
    pub(super) async fn stop(self) -> Result<(), SdkError> {
        let server = self
            .server
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(server) = server {
            server.stop().await.map_err(SdkError::Io)?;
        }
        Ok(())
    }
}

/// A relay observation that does not keep the listener alive.
#[derive(Clone)]
pub struct RelayStatus {
    /// The relay's libp2p peer ID.
    pub id: String,
    /// The bound listener address.
    pub address: SocketAddr,
    server: Weak<Mutex<Option<Server>>>,
}

impl fmt::Debug for RelayStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelayStatus(..)")
    }
}

impl RelayStatus {
    fn read<T>(&self, inspect: impl FnOnce(&Server) -> T) -> Option<T> {
        let slot = self.server.upgrade()?;
        let server = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        server.as_ref().map(inspect)
    }

    /// Whether the backend still reports a listening socket.
    pub fn running(&self) -> bool {
        matches!(self.read(Server::state), Some(State::Listening(_)))
    }

    #[cfg(test)]
    pub(crate) fn max_reservations(&self) -> Option<usize> {
        self.read(|server| server.config().max_reservations)
    }

    #[cfg(test)]
    pub(crate) fn authenticated_refusals(&self) -> usize {
        self.read(Server::authenticated_refusals)
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn serves(&self, key: PeerKey) -> bool {
        self.read(|server| server.serves(&relay_peer(&key)))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::network::observe::SinkHandle;

    #[test]
    fn sdk_relay_limits_keep_backend_defaults_and_convert_all_fields_at_start() {
        let defaults = RelayLimits::default();
        let backend = defaults.clone().backend();
        let expected = shaar_p2p::relay_server::Config::default();
        assert_eq!(backend.max_reservations, expected.max_reservations);
        assert_eq!(
            backend.max_reservations_per_peer,
            expected.max_reservations_per_peer
        );
        assert_eq!(backend.reservation_duration, expected.reservation_duration);
        assert_eq!(backend.max_circuits, expected.max_circuits);
        assert_eq!(
            backend.max_circuits_per_source,
            expected.max_circuits_per_source
        );
        assert_eq!(backend.max_circuit_duration, expected.max_circuit_duration);
        assert_eq!(backend.max_circuit_bytes, expected.max_circuit_bytes);

        let configured = RelayLimits::default()
            .with_max_reservations(7)
            .with_max_reservations_per_peer(3)
            .with_reservation_duration(std::time::Duration::from_secs(120))
            .with_max_circuits(9)
            .with_max_circuits_per_source(4)
            .with_max_circuit_duration(std::time::Duration::from_secs(90))
            .with_max_circuit_bytes(256 * 1024);
        let backend = configured.backend();
        assert_eq!(backend.max_reservations, 7);
        assert_eq!(backend.max_reservations_per_peer, 3);
        assert_eq!(
            backend.reservation_duration,
            std::time::Duration::from_secs(120)
        );
        assert_eq!(backend.max_circuits, 9);
        assert_eq!(backend.max_circuits_per_source, 4);
        assert_eq!(
            backend.max_circuit_duration,
            std::time::Duration::from_secs(90)
        );
        assert_eq!(backend.max_circuit_bytes, 256 * 1024);
    }

    #[test]
    fn listener_end_is_written_to_the_captured_role_log() {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&lines);
        observe::install_sink(Some(SinkHandle::new(move |line: &str| {
            captured.lock().unwrap().push(line.to_owned());
        })));
        let log = observe::SinkContext::capture();
        observe::install_sink(None);

        let board = NodeBoard::default();
        let node = board.subscribe();
        std::thread::spawn(on_listener_ended(log, board))
            .join()
            .expect("relay end callback completes");

        assert_eq!(
            *lines.lock().unwrap(),
            ["shaar-server: relay listener outcome=ended"]
        );
        assert_eq!(node.borrow().relay, crate::ListenerState::Ended);
    }
}
