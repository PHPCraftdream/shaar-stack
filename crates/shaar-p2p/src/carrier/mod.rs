//! An explicitly driven, bounded TCP/Noise/Yamux carrier, not a QUIC payload policy.

mod admission;
mod driver;

use std::{io, net::SocketAddr};

use libp2p::{PeerId, swarm::ConnectionId};
use tokio::sync::{mpsc, oneshot, watch};

use crate::Datagram;
pub use driver::{Carrier, RelayAddr, RelayLease, Route};

const PEER_LIMIT: usize = 16;
const RELAY_LIMIT: usize = 8;
const PENDING_LIMIT: usize = 8;
const QUEUE_LIMIT: usize = 32;
const REQUEST_LIMIT: usize = 32;

/// A current application link observation, not authority to extend a connection's lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub peer: PeerId,
    pub connection: ConnectionId,
    pub route: Route,
}

/// Source identity and connection come from authenticated Swarm events, never packet bytes.
#[derive(Debug)]
pub struct Received {
    pub peer: PeerId,
    pub connection: ConnectionId,
    pub route: Route,
    pub packet: Datagram,
}

/// A HOP claim observed on an authenticated control, not a reservation or APP authority.
/// The carrier owns the control; retaining this value does not keep its socket alive.
#[cfg(any(test, feature = "relay-search"))]
#[derive(Debug)]
pub struct DiscoveredRelay {
    key: crate::discovery::roles::AttemptKey,
}

#[cfg(any(test, feature = "relay-search"))]
impl DiscoveredRelay {
    pub fn peer_id(&self) -> PeerId {
        self.key.peer
    }
}

/// Submission capability only; retaining it does not retain the carrier's sockets.
#[derive(Clone)]
pub struct CarrierHandle {
    commands: mpsc::Sender<Command>,
    listening: watch::Receiver<Option<SocketAddr>>,
    leases: watch::Receiver<Vec<RelayLease>>,
    links: watch::Receiver<Vec<Link>>,
    peer: PeerId,
}

type Reply<T> = oneshot::Sender<io::Result<T>>;

// At most 32 queued inline packets; boxing would add a needless per-packet allocation.
#[allow(clippy::large_enum_variant)]
enum Command {
    #[cfg(any(test, feature = "relay-search"))]
    Discover(Reply<Vec<DiscoveredRelay>>),
    Connect(PeerId, SocketAddr, Reply<ConnectionId>),
    Send(PeerId, Datagram, Reply<()>),
    SendOn(Link, Datagram, Reply<()>),
    Disconnect(PeerId, Reply<()>),
    Reserve(RelayAddr, Reply<RelayLease>),
    #[cfg(any(test, feature = "relay-search"))]
    ReserveDiscovered(DiscoveredRelay, Reply<RelayLease>),
    ReleaseRelay(PeerId, Reply<()>),
    ConnectVia(PeerId, RelayAddr, Reply<ConnectionId>),
    #[cfg(any(test, feature = "relay-search"))]
    Collect(Reply<Vec<crate::discovery::Referral>>),
}

impl CarrierHandle {
    pub fn peer_id(&self) -> PeerId {
        self.peer
    }

    /// cancel-safe: yes — observes readiness without altering the driver.
    pub async fn local_addr(&self) -> io::Result<SocketAddr> {
        let mut listening = self.listening.clone();
        loop {
            if self.commands.is_closed() {
                return Err(closed());
            }
            if let Some(address) = *listening.borrow_and_update() {
                return Ok(address);
            }
            listening.changed().await.map_err(|_| closed())?;
        }
    }

    /// Connects to an explicitly allowed peer, or reuses its authenticated connection.
    /// No automatic retries or address cache: a failed attempt is terminal.
    /// cancel-safe: NO — an admitted dial may finish after this waiter is dropped.
    pub async fn connect(&self, peer: PeerId, address: SocketAddr) -> io::Result<ConnectionId> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::Connect(peer, address, reply))?;
        result.await.map_err(|_| closed())?
    }

    /// Acknowledgement means admission to the remote bounded queue, not application processing.
    /// Queue saturation fails immediately; it never creates an unbounded channel waiter.
    /// cancel-safe: NO — an admitted packet may be delivered after waiter cancellation.
    /// Do not retry an ambiguous result as though delivery were impossible.
    pub async fn send(&self, peer: PeerId, packet: Datagram) -> io::Result<()> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::Send(peer, packet, reply))?;
        result.await.map_err(|_| closed())?
    }

    /// Admits a packet only on this exact current authenticated connection and route.
    /// Reopen never transfers queued work to a successor connection; no payload replay occurs.
    /// cancel-safe: NO — after admission, delivery may be ambiguous as with `send`.
    pub async fn send_on(&self, link: Link, packet: Datagram) -> io::Result<()> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::SendOn(link, packet, reply))?;
        result.await.map_err(|_| closed())?
    }

    /// Resolves after the connection-closed event, not merely after requesting close.
    /// cancel-safe: NO — cancellation does not undo an admitted disconnect.
    pub async fn disconnect(&self, peer: PeerId) -> io::Result<()> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::Disconnect(peer, reply))?;
        result.await.map_err(|_| closed())?
    }

    /// Bounded snapshots only; retaining a receiver does not own any network resource.
    pub fn relay_leases(&self) -> watch::Receiver<Vec<RelayLease>> {
        self.leases.clone()
    }

    /// At most 16 authenticated application links, sorted by peer; infrastructure is excluded.
    /// Closing links are omitted; driver destruction publishes an empty final snapshot.
    /// A copied snapshot does not pin a live link or authorize application data on QUIC.
    pub fn links(&self) -> watch::Receiver<Vec<Link>> {
        self.links.clone()
    }

    /// Checks a queued record against the current observation; future liveness is not promised.
    pub fn is_current(&self, received: &Received) -> bool {
        if self.commands.is_closed() {
            return false;
        }
        let links = self.links.borrow();
        links
            .binary_search_by_key(&received.peer, |link| link.peer)
            .is_ok_and(|index| {
                links[index].connection == received.connection
                    && links[index].route == received.route
            })
    }

    /// Requests or reuses one of at most two advertised relay reservations.
    /// cancel-safe: NO — cancellation may briefly create transport work before cleanup.
    pub async fn reserve(&self, relay: RelayAddr) -> io::Result<RelayLease> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::Reserve(relay, reply))?;
        result.await.map_err(|_| closed())?
    }

    /// Releases the listener and its relay control connection, including related circuits.
    /// cancel-safe: NO — cancellation does not undo an admitted release.
    pub async fn release_relay(&self, peer: PeerId) -> io::Result<()> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::ReleaseRelay(peer, reply))?;
        result.await.map_err(|_| closed())?
    }

    /// Opens a pinned end-to-end Noise connection through the specified relay.
    /// No payload is replayed; an existing different route must be disconnected first.
    /// cancel-safe: NO — an admitted circuit dial can finish after waiter cancellation.
    pub async fn connect_via(&self, peer: PeerId, relay: RelayAddr) -> io::Result<ConnectionId> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::ConnectVia(peer, relay, reply))?;
        result.await.map_err(|_| closed())?
    }

    fn submit(&self, command: Command) -> io::Result<()> {
        self.commands
            .try_send(command)
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => capacity(),
                mpsc::error::TrySendError::Closed(_) => closed(),
            })
    }
}

#[cfg(any(test, feature = "relay-search"))]
impl CarrierHandle {
    /// Runs one bounded discovery operation using only constructor-validated seeds.
    /// Claims remain tied to current controls and do not reserve a relay or permit APP traffic.
    /// cancel-safe: NO — the owner retires admitted work after observing waiter cancellation.
    pub async fn discover_relays(&self) -> io::Result<Vec<DiscoveredRelay>> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::Discover(reply))?;
        result.await.map_err(|_| closed())?
    }

    /// Consumes an observed candidate; the owner revalidates its exact live control.
    /// Pending admission retains the discovery deadline; an accepted lease owns its expiry.
    /// cancel-safe: NO — admitted reservation cleanup follows owner cancellation observation.
    pub async fn reserve_discovered_relay(
        &self,
        candidate: DiscoveredRelay,
    ) -> io::Result<RelayLease> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::ReserveDiscovered(candidate, reply))?;
        result.await.map_err(|_| closed())?
    }

    /// Runs one bounded referral collection: one seed, one query, at most two
    /// records. Collection never dials a referred peer. The result exposes only
    /// public `(PeerId, SocketAddr)` tuples, not private `Referral` values.
    /// cancel-safe: NO — the owner retires admitted work after observing waiter cancellation.
    pub async fn collect_referrals(&self) -> io::Result<Vec<(PeerId, SocketAddr)>> {
        let (reply, result) = oneshot::channel();
        self.submit(Command::Collect(reply))?;
        let referrals = result.await.map_err(|_| closed())??;
        Ok(referrals
            .into_iter()
            .map(|referral| (referral.peer, referral.endpoint))
            .collect())
    }
}

fn capacity() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "carrier admission limit reached")
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "carrier closed")
}

fn socket_address(address: &libp2p::Multiaddr) -> Option<SocketAddr> {
    use libp2p::multiaddr::Protocol;
    let mut parts = address.iter();
    let ip = match parts.next()? {
        Protocol::Ip4(ip) => ip.into(),
        Protocol::Ip6(ip) => ip.into(),
        _ => return None,
    };
    let Protocol::Tcp(port) = parts.next()? else {
        return None;
    };
    if parts.next().is_some() {
        return None;
    }
    Some(SocketAddr::new(ip, port))
}

fn multiaddr(address: SocketAddr) -> libp2p::Multiaddr {
    use libp2p::multiaddr::Protocol;
    let mut result = libp2p::Multiaddr::empty();
    match address.ip() {
        std::net::IpAddr::V4(ip) => result.push(Protocol::Ip4(ip)),
        std::net::IpAddr::V6(ip) => result.push(Protocol::Ip6(ip)),
    }
    result.push(Protocol::Tcp(address.port()));
    result
}
