use std::{
    collections::HashSet,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures::StreamExt;
use libp2p::{
    Multiaddr, PeerId, Swarm, Transport,
    core::{Endpoint, muxing::StreamMuxerBox, transport::PortUse, upgrade},
    identity::{Keypair, PublicKey},
    multiaddr::Protocol,
    noise, relay,
    swarm::{
        ConnectionDenied, ConnectionId, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm, behaviour::FromSwarm,
    },
    tcp, yamux,
};
use tokio::sync::watch;

use crate::{ExecutorHandle, OwnedExecutor};

#[derive(Clone, Debug)]
pub struct Config {
    pub max_reservations: usize,
    pub max_reservations_per_peer: usize,
    pub reservation_duration: Duration,
    pub max_circuits: usize,
    /// Maximum simultaneous circuits associated with one key. The pinned
    /// relay counts circuits where the key is either source or destination,
    /// but checks this limit only for the requesting source key. `max_circuits`
    /// bounds the total across all destinations.
    pub max_circuits_per_source: usize,
    pub max_circuit_duration: Duration,
    pub max_circuit_bytes: u64,
}

impl Default for Config {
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

impl Config {
    fn validate(&self) -> io::Result<()> {
        if self.max_reservations == 0
            || self.max_reservations_per_peer == 0
            || self.max_reservations_per_peer > self.max_reservations
            || !reservation_duration(self.reservation_duration)
            || self.max_circuits == 0
            || self.max_circuits_per_source == 0
            || self.max_circuits_per_source > self.max_circuits
            || !protocol_duration(self.max_circuit_duration)
            || self.max_circuit_bytes == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay limits must be nonzero and internally consistent",
            ));
        }
        Ok(())
    }
}

fn protocol_duration(duration: Duration) -> bool {
    whole_seconds_at_most(duration, u32::MAX as u64)
}

fn reservation_duration(duration: Duration) -> bool {
    whole_seconds_at_most(duration, MAX_RESERVATION_SECONDS)
}

fn whole_seconds_at_most(duration: Duration, maximum: u64) -> bool {
    !duration.is_zero() && duration.subsec_nanos() == 0 && duration.as_secs() <= maximum
}

const MAX_RESERVATION_SECONDS: u64 = 86_400;

impl From<Config> for relay::Config {
    fn from(value: Config) -> Self {
        Self {
            max_reservations: value.max_reservations,
            max_reservations_per_peer: value.max_reservations_per_peer.saturating_sub(1),
            reservation_duration: value.reservation_duration,
            max_circuits: value.max_circuits,
            max_circuits_per_peer: value.max_circuits_per_source.saturating_sub(1),
            max_circuit_duration: value.max_circuit_duration,
            max_circuit_bytes: value.max_circuit_bytes,
            ..relay::Config::default()
        }
    }
}

const PENDING_INBOUND_LIMIT: usize = 32;
const ALLOWED_TASK_RESERVE: usize = PENDING_INBOUND_LIMIT;
// The swarm is the sole production submitter and synchronously adds each pending task.
// Keep one follow-on task per admitted ID reserved; unjoined tasks still count.
const INBOUND_TASK_BOUND: usize = crate::executor::TASK_LIMIT - ALLOWED_TASK_RESERVE;

/// The keys that a relay serves.
#[derive(Clone)]
pub enum Served {
    /// These keys, until the relay stops.
    Fixed(Arc<HashSet<PeerId>>),
    /// The keys of a list that changes while the relay runs.
    Live(LiveKeys),
}

type Allows = dyn Fn(&[u8; 32]) -> bool + Send + Sync;

/// A list of Ed25519 keys that is asked anew at each connection and after each change.
#[derive(Clone)]
pub struct LiveKeys {
    allows: Arc<Allows>,
    changes: watch::Receiver<u64>,
}

impl LiveKeys {
    /// `changes` has to be told after each removal: only then is `allows` asked about the peers
    /// that are connected.
    pub fn new(
        allows: impl Fn(&[u8; 32]) -> bool + Send + Sync + 'static,
        changes: watch::Receiver<u64>,
    ) -> Self {
        Self {
            allows: Arc::new(allows),
            changes,
        }
    }
}

impl Served {
    fn fixed(peers: impl IntoIterator<Item = PeerId>) -> Self {
        Self::Fixed(Arc::new(peers.into_iter().collect()))
    }

    fn contains(&self, peer: &PeerId) -> bool {
        match self {
            Self::Fixed(peers) => peers.contains(peer),
            Self::Live(keys) => ed25519_key(peer).is_some_and(|key| (keys.allows)(&key)),
        }
    }

    /// Resolves after a change of the list; never for a fixed one. Cancel-safe.
    async fn changed(&mut self) {
        if let Self::Live(keys) = self
            && keys.changes.changed().await.is_ok()
        {
            return;
        }
        std::future::pending().await
    }
}

/// The key that an Ed25519 peer ID spells out.
fn ed25519_key(peer: &PeerId) -> Option<[u8; 32]> {
    let key = PublicKey::try_decode_protobuf(peer.as_ref().digest()).ok()?;
    Some(key.try_into_ed25519().ok()?.to_bytes())
}

/// The executor that runs the connections, and how many it had no place for.
struct TaskBudget {
    executor: ExecutorHandle,
    refusals: Arc<AtomicUsize>,
}

impl TaskBudget {
    /// Whether one more inbound connection fits; a refusal is counted.
    fn admits(&self) -> bool {
        let fits = self
            .executor
            .unjoined_tasks()
            .is_ok_and(|unjoined| unjoined < INBOUND_TASK_BOUND);
        if !fits {
            self.refusals.fetch_add(1, Ordering::Relaxed);
        }
        fits
    }
}

/// Rejects non-allowlisted identities before delegating handler creation.
pub struct NamedKeyBehaviour {
    inner: relay::Behaviour,
    allowed: Served,
    budget: Option<TaskBudget>,
    /// Maximum inbound handshakes plus established inbound connections. Keeping
    /// established IDs charged prevents connection churn from outrunning the
    /// executor's bounded task group; the fixed array makes refusal allocation-free.
    pending_inbound: [Option<ConnectionId>; PENDING_INBOUND_LIMIT],
}

impl NamedKeyBehaviour {
    fn release_pending(&mut self, id: ConnectionId) {
        if let Some(slot) = self
            .pending_inbound
            .iter_mut()
            .find(|slot| **slot == Some(id))
        {
            *slot = None;
        }
    }

    pub fn new(local: PeerId, allowed: impl IntoIterator<Item = PeerId>, config: Config) -> Self {
        Self::new_shared(local, Served::fixed(allowed), config, None)
    }

    fn new_shared(
        local: PeerId,
        allowed: Served,
        config: Config,
        budget: Option<TaskBudget>,
    ) -> Self {
        Self {
            inner: relay::Behaviour::new(local, config.into()),
            allowed,
            budget,
            pending_inbound: [None; PENDING_INBOUND_LIMIT],
        }
    }
}

impl NetworkBehaviour for NamedKeyBehaviour {
    type ConnectionHandler = <relay::Behaviour as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = relay::Event;

    fn handle_pending_inbound_connection(
        &mut self,
        id: ConnectionId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let Some(slot) = self.pending_inbound.iter_mut().find(|slot| slot.is_none()) else {
            return Err(denied_capacity());
        };
        if self.budget.as_ref().is_some_and(|budget| !budget.admits()) {
            return Err(denied_capacity());
        }
        *slot = Some(id);
        if let Err(error) = self
            .inner
            .handle_pending_inbound_connection(id, local, remote)
        {
            self.release_pending(id);
            return Err(error);
        }
        Ok(())
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if !self.allowed.contains(&peer) {
            self.release_pending(id);
            return Err(denied_peer());
        }
        match self
            .inner
            .handle_established_inbound_connection(id, peer, local, remote)
        {
            Ok(handler) => Ok(handler),
            Err(error) => {
                self.release_pending(id);
                Err(error)
            }
        }
    }

    fn handle_pending_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: Option<PeerId>,
        addresses: &[Multiaddr],
        role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        if peer.is_some_and(|peer| !self.allowed.contains(&peer)) {
            return Err(denied_peer());
        }
        self.inner
            .handle_pending_outbound_connection(id, peer, addresses, role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        address: &Multiaddr,
        role: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if !self.allowed.contains(&peer) {
            return Err(denied_peer());
        }
        self.inner
            .handle_established_outbound_connection(id, peer, address, role, port_use)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ListenFailure(failure) => self.release_pending(failure.connection_id),
            FromSwarm::ConnectionClosed(closed) => self.release_pending(closed.connection_id),
            _ => {}
        }
        self.inner.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner.on_connection_handler_event(peer, id, event);
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(cx)
    }
}

fn denied_capacity() -> ConnectionDenied {
    ConnectionDenied::new(CapacityDenied)
}

#[derive(Debug)]
struct CapacityDenied;

impl std::fmt::Display for CapacityDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("relay pending inbound connection limit reached")
    }
}

impl std::error::Error for CapacityDenied {}

fn denied_peer() -> ConnectionDenied {
    ConnectionDenied::new(StrangerDenied)
}

#[derive(Debug)]
struct StrangerDenied;

impl std::fmt::Display for StrangerDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("peer key is not allowed")
    }
}

impl std::error::Error for StrangerDenied {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Starting,
    Listening(SocketAddr),
    Stopped,
}

/// Owns a named-key relay and its Swarm executor; no private key is retained after startup.
pub struct Server {
    address: SocketAddr,
    allowed: Served,
    authenticated_refusals: Arc<AtomicUsize>,
    busy_refusals: Arc<AtomicUsize>,
    config: Config,
    state: watch::Receiver<State>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<io::Result<()>>>,
    #[cfg(test)]
    executor: ExecutorHandle,
    #[cfg(test)]
    test_events: tokio::sync::mpsc::Sender<InjectedEvent>,
}

impl Server {
    /// Starts a relay. `on_ended` is called once if it ends by itself after it has listened,
    /// and never for [`Self::stop`]: nothing restarts it, so the caller has to say so.
    pub async fn start(
        key: Keypair,
        address: SocketAddr,
        allowed: impl IntoIterator<Item = PeerId>,
        config: Config,
        on_ended: impl FnOnce() + Send + 'static,
    ) -> io::Result<Self> {
        Self::start_serving(key, address, Served::fixed(allowed), config, on_ended).await
    }

    /// [`Self::start`] for keys that may change meanwhile. A key that a live list drops loses its
    /// connection, and with it its reservation and its circuits.
    pub async fn start_serving(
        key: Keypair,
        address: SocketAddr,
        allowed: Served,
        config: Config,
        on_ended: impl FnOnce() + Send + 'static,
    ) -> io::Result<Self> {
        config.validate()?;
        if address.ip().is_unspecified() || address.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay bind address must be a concrete unicast IP",
            ));
        }

        let authenticated_refusals = Arc::new(AtomicUsize::new(0));
        let busy_refusals = Arc::new(AtomicUsize::new(0));
        let (state_tx, state) = watch::channel(State::Starting);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        #[cfg(test)]
        let (test_events_tx, test_events_rx) = tokio::sync::mpsc::channel(4);
        let executor = OwnedExecutor::new();
        #[cfg(test)]
        let test_executor = executor.handle();
        let task = tokio::spawn(Box::pin(run(
            (key, address),
            AdmissionState {
                allowed: allowed.clone(),
                authenticated_refusals: authenticated_refusals.clone(),
                busy_refusals: busy_refusals.clone(),
            },
            config.clone(),
            RunControl {
                state: state_tx,
                ready: ready_tx,
                stop: stop_rx,
                executor,
                on_ended: Box::new(on_ended),
                #[cfg(test)]
                test_events: test_events_rx,
            },
        )));
        let bound = ready_rx
            .await
            .map_err(|_| io::Error::other("relay stopped before listening"))?;

        Ok(Self {
            address: bound,
            allowed,
            authenticated_refusals,
            busy_refusals,
            config,
            state,
            stop: Some(stop_tx),
            task: Some(task),
            #[cfg(test)]
            executor: test_executor,
            #[cfg(test)]
            test_events: test_events_tx,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn authenticated_refusals(&self) -> usize {
        self.authenticated_refusals.load(Ordering::Relaxed)
    }

    /// Inbound connections refused before their handshake because the relay was busy.
    pub fn busy_refusals(&self) -> usize {
        self.busy_refusals.load(Ordering::Relaxed)
    }

    /// Whether the relay serves `peer` now.
    pub fn serves(&self, peer: &PeerId) -> bool {
        self.allowed.contains(peer)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn state(&self) -> State {
        *self.state.borrow()
    }

    #[cfg(test)]
    async fn inject_event(&self, event: libp2p::swarm::SwarmEvent<relay::Event>) -> io::Result<()> {
        let (processed, acknowledged) = tokio::sync::oneshot::channel();
        self.test_events
            .send(InjectedEvent { event, processed })
            .await
            .map_err(|_| io::Error::other("relay event loop ended before injection"))?;
        acknowledged
            .await
            .map_err(|_| io::Error::other("relay event loop ended during injection"))
    }

    pub async fn stop(mut self) -> io::Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.await.map_err(io::Error::other)??;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct AdmissionState {
    allowed: Served,
    authenticated_refusals: Arc<AtomicUsize>,
    busy_refusals: Arc<AtomicUsize>,
}

#[cfg(test)]
struct InjectedEvent {
    event: libp2p::swarm::SwarmEvent<relay::Event>,
    processed: tokio::sync::oneshot::Sender<()>,
}

struct RunControl {
    state: watch::Sender<State>,
    ready: tokio::sync::oneshot::Sender<SocketAddr>,
    stop: tokio::sync::oneshot::Receiver<()>,
    executor: OwnedExecutor,
    on_ended: Box<dyn FnOnce() + Send>,
    #[cfg(test)]
    test_events: tokio::sync::mpsc::Receiver<InjectedEvent>,
}

async fn run(
    (key, bind): (Keypair, SocketAddr),
    admission: AdmissionState,
    limits: Config,
    control: RunControl,
) -> io::Result<()> {
    let RunControl {
        state,
        ready,
        stop,
        mut executor,
        on_ended,
        #[cfg(test)]
        mut test_events,
    } = control;
    let peer = key.public().to_peer_id();
    let transport = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true))
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(&key).map_err(io::Error::other)?)
        .multiplex(yamux::Config::default())
        .timeout(Duration::from_secs(10))
        .and_then({
            let admission = admission.clone();
            move |(peer, muxer), _| {
                std::future::ready(if admission.allowed.contains(&peer) {
                    Ok((peer, StreamMuxerBox::new(muxer)))
                } else {
                    admission
                        .authenticated_refusals
                        .fetch_add(1, Ordering::Relaxed);
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                })
            }
        })
        .boxed();
    let budget = TaskBudget {
        executor: executor.handle(),
        refusals: admission.busy_refusals,
    };
    let mut served = admission.allowed.clone();
    let mut swarm = Swarm::new(
        transport,
        NamedKeyBehaviour::new_shared(peer, admission.allowed, limits, Some(budget)),
        peer,
        libp2p::swarm::Config::with_executor(executor.handle()),
    );
    swarm
        .listen_on(socket_address(bind))
        .map_err(io::Error::other)?;

    let mut ready = Some(ready);
    let mut listening = false;
    tokio::pin!(stop);
    let result = loop {
        tokio::select! {
            biased;
            _ = &mut stop => break Ok(()),
            result = executor.next_result() => {
                if let Err(error) = result { break Err(error); }
            }
            () = served.changed() => {
                let gone: Vec<PeerId> = swarm
                    .connected_peers()
                    .filter(|peer| !served.contains(peer))
                    .copied()
                    .collect();
                for peer in gone {
                    let _ = swarm.disconnect_peer_id(peer);
                }
            }
            event = async {
                #[cfg(test)]
                {
                    tokio::select! {
                        biased;
                        injected = test_events.recv() => match injected {
                            Some(injected) => {
                                let _ = injected.processed.send(());
                                injected.event
                            }
                            None => std::future::pending().await,
                        },
                        event = swarm.select_next_some() => event,
                    }
                }
                #[cfg(not(test))]
                {
                    swarm.select_next_some().await
                }
            } => {
                match event {
                    libp2p::swarm::SwarmEvent::NewListenAddr { address, .. } => {
                        swarm.add_external_address(address.clone());
                        if let Some(sender) = ready.take() {
                            let Some(bound) = address_to_socket(&address) else {
                                break Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "listener returned a non-IP/TCP address",
                                ));
                            };
                            state.send_replace(State::Listening(bound));
                            listening = sender.send(bound).is_ok();
                        }
                    }
                    libp2p::swarm::SwarmEvent::ListenerClosed { reason, .. } => {
                        break match reason {
                            Ok(()) => Err(io::Error::new(
                                io::ErrorKind::NotConnected,
                                "relay listener closed",
                            )),
                            Err(error) => Err(error),
                        };
                    }
                    // One accept failed, as for a caller that is gone already: libp2p-tcp
                    // pauses for 100 ms and listens on.
                    libp2p::swarm::SwarmEvent::ListenerError { .. } => {}
                    _ => {}
                }
            }
        }
    };

    let ended = listening && result.is_err();
    drop(swarm);
    state.send_replace(State::Stopped);
    if ended {
        on_ended();
    }
    let joined = executor.shutdown().await;
    result.and(joined)
}

fn socket_address(address: SocketAddr) -> Multiaddr {
    match address {
        SocketAddr::V4(address) => Multiaddr::empty()
            .with(Protocol::Ip4(*address.ip()))
            .with(Protocol::Tcp(address.port())),
        SocketAddr::V6(address) => Multiaddr::empty()
            .with(Protocol::Ip6(*address.ip()))
            .with(Protocol::Tcp(address.port())),
    }
}

fn address_to_socket(address: &Multiaddr) -> Option<SocketAddr> {
    let mut protocols = address.iter();
    match (protocols.next()?, protocols.next()?) {
        (Protocol::Ip4(ip), Protocol::Tcp(port)) => Some(SocketAddr::new(ip.into(), port)),
        (Protocol::Ip6(ip), Protocol::Tcp(port)) => Some(SocketAddr::new(ip.into(), port)),
        _ => None,
    }
}

#[cfg(test)]
#[path = "tests/listener_outcomes.rs"]
mod listener_outcomes;

#[cfg(test)]
#[path = "tests/budget.rs"]
mod budget;
