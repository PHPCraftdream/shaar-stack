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
    identity::Keypair,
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
    allowed: Arc<HashSet<PeerId>>,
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
        Self::new_shared(local, Arc::new(allowed.into_iter().collect()), config, None)
    }

    fn new_shared(
        local: PeerId,
        allowed: Arc<HashSet<PeerId>>,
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
    allowed: Arc<HashSet<PeerId>>,
    authenticated_refusals: Arc<AtomicUsize>,
    busy_refusals: Arc<AtomicUsize>,
    config: Config,
    state: watch::Receiver<State>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<io::Result<()>>>,
    #[cfg(test)]
    executor: ExecutorHandle,
}

impl Server {
    pub async fn start(
        key: Keypair,
        address: SocketAddr,
        allowed: impl IntoIterator<Item = PeerId>,
        config: Config,
    ) -> io::Result<Self> {
        config.validate()?;
        if address.ip().is_unspecified() || address.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay bind address must be a concrete unicast IP",
            ));
        }

        let allowed_set: HashSet<_> = allowed.into_iter().collect();
        let allowed = Arc::new(allowed_set);
        let authenticated_refusals = Arc::new(AtomicUsize::new(0));
        let busy_refusals = Arc::new(AtomicUsize::new(0));
        let (state_tx, state) = watch::channel(State::Starting);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let executor = OwnedExecutor::new();
        #[cfg(test)]
        let test_executor = executor.handle();
        let task = tokio::spawn(run(
            (key, address),
            AdmissionState {
                allowed: allowed.clone(),
                authenticated_refusals: authenticated_refusals.clone(),
                busy_refusals: busy_refusals.clone(),
            },
            config.clone(),
            state_tx,
            ready_tx,
            stop_rx,
            executor,
        ));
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

    pub fn allowed_keys(&self) -> &HashSet<PeerId> {
        &self.allowed
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn state(&self) -> State {
        *self.state.borrow()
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
    allowed: Arc<HashSet<PeerId>>,
    authenticated_refusals: Arc<AtomicUsize>,
    busy_refusals: Arc<AtomicUsize>,
}

async fn run(
    (key, bind): (Keypair, SocketAddr),
    admission: AdmissionState,
    limits: Config,
    state: watch::Sender<State>,
    ready: tokio::sync::oneshot::Sender<SocketAddr>,
    stop: tokio::sync::oneshot::Receiver<()>,
    mut executor: OwnedExecutor,
) -> io::Result<()> {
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
    tokio::pin!(stop);
    let result = loop {
        tokio::select! {
            biased;
            _ = &mut stop => break Ok(()),
            result = executor.next_result() => {
                if let Err(error) = result { break Err(error); }
            }
            event = swarm.select_next_some() => match event {
                libp2p::swarm::SwarmEvent::NewListenAddr { address, .. } => {
                    swarm.add_external_address(address.clone());
                    if let Some(sender) = ready.take() {
                        let Some(bound) = address_to_socket(&address) else {
                            break Err(io::Error::new(io::ErrorKind::InvalidData, "listener returned a non-IP/TCP address"));
                        };
                        state.send_replace(State::Listening(bound));
                        let _ = sender.send(bound);
                    }
                }
                libp2p::swarm::SwarmEvent::ListenerClosed { reason, .. } => {
                    break match reason {
                        Ok(()) => Err(io::Error::new(io::ErrorKind::NotConnected, "relay listener closed")),
                        Err(error) => Err(error),
                    };
                }
                libp2p::swarm::SwarmEvent::ListenerError { error, .. } => break Err(error),
                _ => {}
            }
        }
    };

    drop(swarm);
    state.send_replace(State::Stopped);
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
#[path = "tests/budget.rs"]
mod budget;

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn protocol_duration_bounds_are_exact_seconds_and_u32() {
        assert!(!reservation_duration(Duration::ZERO));
        assert!(reservation_duration(Duration::from_secs(1)));
        assert!(reservation_duration(Duration::from_secs(
            MAX_RESERVATION_SECONDS
        )));
        assert!(!reservation_duration(Duration::from_secs(
            MAX_RESERVATION_SECONDS + 1
        )));
        assert!(!reservation_duration(Duration::new(1, 1)));
        assert!(!protocol_duration(Duration::ZERO));
        assert!(protocol_duration(Duration::from_secs(1)));
        assert!(protocol_duration(Duration::from_secs(u32::MAX as u64)));
        assert!(!protocol_duration(Duration::from_secs(u32::MAX as u64 + 1)));
        assert!(!protocol_duration(Duration::new(1, 1)));
        assert!(!protocol_duration(Duration::from_nanos(1)));
    }

    #[test]
    fn validate_rejects_unrepresentable_config_durations() {
        let config = Config {
            reservation_duration: Duration::new(1, 1),
            ..Config::default()
        };
        assert_eq!(
            config.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let config = Config {
            reservation_duration: Duration::from_secs(MAX_RESERVATION_SECONDS + 1),
            ..Config::default()
        };
        assert_eq!(
            config.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let config = Config {
            reservation_duration: Duration::from_secs(MAX_RESERVATION_SECONDS),
            ..Config::default()
        };
        assert!(config.validate().is_ok());

        let config = Config {
            max_circuit_duration: Duration::from_secs(u32::MAX as u64 + 1),
            ..Config::default()
        };
        assert_eq!(
            config.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let config = Config {
            max_circuit_duration: Duration::from_secs(u32::MAX as u64),
            ..Config::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn pending_inbound_limit_refuses_then_releases_exact_ids() {
        let local = Keypair::generate_ed25519().public().to_peer_id();
        let mut behaviour = NamedKeyBehaviour::new(local, [], Config::default());
        let loopback = std::net::Ipv4Addr::LOCALHOST;
        let local_addr = Multiaddr::empty().with(Protocol::Ip4(loopback));
        let remote_addr = Multiaddr::empty().with(Protocol::Ip4(loopback));

        for raw_id in 1..=PENDING_INBOUND_LIMIT {
            assert!(
                behaviour
                    .handle_pending_inbound_connection(
                        ConnectionId::new_unchecked(raw_id),
                        &local_addr,
                        &remote_addr,
                    )
                    .is_ok()
            );
        }
        let refused = ConnectionId::new_unchecked(PENDING_INBOUND_LIMIT + 1);
        assert!(
            behaviour
                .handle_pending_inbound_connection(refused, &local_addr, &remote_addr)
                .is_err()
        );

        let released = ConnectionId::new_unchecked(1);
        behaviour.release_pending(released);
        assert!(
            behaviour
                .handle_pending_inbound_connection(refused, &local_addr, &remote_addr)
                .is_ok()
        );
        assert!(behaviour.pending_inbound.contains(&Some(refused)));
        assert!(!behaviour.pending_inbound.contains(&Some(released)));
    }
}
