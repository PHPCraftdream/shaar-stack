//! Punch coordination over the authenticated libp2p carrier link (leaf L4b).
//!
//! With a pinned relay the Client and the Server share an authenticated carrier link (Noise through
//! the relay circuit). The punch messages ride it as side-channel datagrams next to the QUIC
//! packets (`shaar_p2p::PunchPort`): the relay still carries signaling only, never application
//! data, and the candidates are probed over direct QUIC exactly as in the Yggdrasil exchange.
//! The peer of every message is the authenticated link's peer, never a claim of the bytes.

use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use iroh_base::PublicKey;
use libp2p_identity::PeerId;
use shaar_p2p::{PunchPort, PunchSender, RelayAddr};
use tokio::{
    sync::mpsc,
    time::{Instant, timeout},
};

use tokio::sync::watch;

use super::scan::{ScanEpoch, scan_then_connect};
use super::{PunchLink, PunchMessage, SendError, client_attempt, encode};
use crate::network::observe::{SignalLog, Via};
use crate::network::{NetworkError, RunningSlot, Session, SignaledEndpoint, signaling::peer_id};

/// Queued inbound messages per allowlisted peer; a full queue drops the message because the
/// peer repeats its Offer.
const PEER_QUEUE: usize = 8;

/// Sends already encoded bytes on the peer's current carrier link. No link yet, a saturated queue
/// and a timeout are transient (the link can come back and the Offer is repeated); only a closed
/// carrier is permanent.
async fn send_bytes(
    log: &SignalLog,
    sender: &PunchSender,
    peer: PeerId,
    bytes: &[u8],
    budget: Duration,
) -> Result<(), SendError> {
    let sending = log.sending(bytes);
    let sent = match timeout(budget, sender.send(peer, bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(match error.kind() {
            std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut => SendError::Refused,
            _ => SendError::Closed,
        }),
        Err(_) => Err(SendError::Refused),
    };
    sending.done(match sent {
        Ok(()) => "sent",
        Err(SendError::Refused) => "refused",
        Err(SendError::Closed) => "closed",
    });
    sent
}

/// The Client's punch link: the whole port, filtered to the one Server peer.
pub(crate) struct CarrierPunch {
    sender: PunchSender,
    port: PunchPort,
    peer: PeerId,
    log: SignalLog,
}

impl CarrierPunch {
    /// `None` when the service key is not a valid signaling key.
    pub(crate) fn new(port: PunchPort, service: &PublicKey) -> Option<Self> {
        Some(Self {
            sender: port.sender(),
            peer: peer_id(service).ok()?,
            log: SignalLog::new(Via::Carrier),
            port,
        })
    }
}

impl PunchLink for CarrierPunch {
    async fn send(&self, message: &PunchMessage, budget: Duration) -> Result<(), SendError> {
        let bytes = encode(message).ok_or(SendError::Closed)?;
        self.send_raw(&bytes, budget).await
    }

    async fn send_raw(&self, bytes: &[u8], budget: Duration) -> Result<(), SendError> {
        send_bytes(&self.log, &self.sender, self.peer, bytes, budget).await
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        loop {
            let inbound = self.port.recv().await?;
            if inbound.peer == self.peer {
                let raw = inbound.payload().to_vec();
                self.log.received(&raw);
                return Some(raw);
            }
        }
    }
}

/// One allowlisted peer of the Server: its routed inbound queue and the shared send half.
pub(crate) struct CarrierPeerLink {
    sender: PunchSender,
    peer: PeerId,
    inbound: mpsc::Receiver<Vec<u8>>,
    log: SignalLog,
}

impl PunchLink for CarrierPeerLink {
    async fn send(&self, message: &PunchMessage, budget: Duration) -> Result<(), SendError> {
        let bytes = encode(message).ok_or(SendError::Closed)?;
        self.send_raw(&bytes, budget).await
    }

    async fn send_raw(&self, bytes: &[u8], budget: Duration) -> Result<(), SendError> {
        send_bytes(&self.log, &self.sender, self.peer, bytes, budget).await
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        let raw = self.inbound.recv().await?;
        self.log.received(&raw);
        Some(raw)
    }
}

/// Splits the Server's port into one link per allowlisted peer plus the router that feeds them.
/// The router ends when the transport is gone, which closes every link. Messages from a peer
/// outside the list are dropped; the carrier admits only allowlisted peers anyway.
pub(crate) fn route(
    port: PunchPort,
    peers: &[([u8; 32], PeerId)],
) -> (
    Vec<([u8; 32], CarrierPeerLink)>,
    impl Future<Output = ()> + Send + use<>,
) {
    route_with(port, peers, None)
}

/// Test hook: like `route`, but the router reports on `watch` how many allowlisted messages it
/// has handled (queued or dropped when the queue is full), so a test can await completion of a
/// controlled flood instead of sampling a full queue, which cannot prove that every send was
/// processed. Production `route` passes no hook.
#[cfg(test)]
#[allow(clippy::type_complexity)]
pub(crate) fn route_with_ack(
    port: PunchPort,
    peers: &[([u8; 32], PeerId)],
) -> (
    Vec<([u8; 32], CarrierPeerLink)>,
    impl Future<Output = ()> + Send + use<>,
    watch::Receiver<u64>,
) {
    let (processed, seen) = watch::channel(0);
    let (links, router) = route_with(port, peers, Some(processed));
    (links, router, seen)
}

fn route_with(
    port: PunchPort,
    peers: &[([u8; 32], PeerId)],
    processed: Option<watch::Sender<u64>>,
) -> (
    Vec<([u8; 32], CarrierPeerLink)>,
    impl Future<Output = ()> + Send + use<>,
) {
    let sender = port.sender();
    let mut queues = Vec::with_capacity(peers.len());
    let mut links = Vec::with_capacity(peers.len());
    for (key, peer) in peers {
        let (queue, inbound) = mpsc::channel(PEER_QUEUE);
        queues.push((*peer, queue));
        links.push((
            *key,
            CarrierPeerLink {
                sender: sender.clone(),
                peer: *peer,
                inbound,
                log: SignalLog::new(Via::Carrier),
            },
        ));
    }
    let router = async move {
        let mut port = port;
        let mut handled = 0_u64;
        while let Some(inbound) = port.recv().await {
            if let Some((_, queue)) = queues.iter().find(|(peer, _)| *peer == inbound.peer) {
                let _ = queue.try_send(inbound.payload().to_vec());
                if let Some(processed) = processed.as_ref() {
                    handled += 1;
                    let _ = processed.send(handled);
                }
            }
        }
    };
    (links, router)
}

/// Relay negotiation; with a carrier punch link, a punch exchange runs between the carrier link
/// and the QUIC negotiation. The punch gets half of the remaining attempt, so the negotiation
/// keeps the rest; a punched session is a direct Native one, any failure falls through to the
/// unchanged negotiation.
/// cancel-safe: NO — admitted circuit and handshake work may finish after waiter cancellation.
// The scan epoch is per identity and joins the seven values the attempt already needed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_via_punched(
    endpoint: &Arc<SignaledEndpoint>,
    link: Option<&mut CarrierPunch>,
    peer: PublicKey,
    relay: RelayAddr,
    epoch: u32,
    candidates: Vec<SocketAddr>,
    deadline: Instant,
    scan_epoch: ScanEpoch,
) -> Result<Session, NetworkError> {
    let Some(link) = link else {
        return endpoint.connect_via(peer, relay).await;
    };
    endpoint.link_via(peer, relay).await?;
    let now = Instant::now();
    let punch_deadline = now + deadline.saturating_duration_since(now) / 2;
    let (punched, denied) = punch_linked(
        endpoint,
        link,
        peer,
        epoch,
        candidates,
        punch_deadline,
        scan_epoch,
    )
    .await;
    match punched {
        Some(session) => {
            #[cfg(test)]
            PUNCHED_FOR_TESTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(session)
        }
        // A denied key is not negotiated for again.
        None if denied => Err(NetworkError::AccessDenied),
        None => endpoint.connect_linked(peer).await,
    }
}

/// The punch exchange over a carrier link that stands: its session, and whether the peer denied
/// this key.
/// cancel-safe: NO — as [`connect_via_punched`].
async fn punch_linked(
    endpoint: &Arc<SignaledEndpoint>,
    link: &mut CarrierPunch,
    peer: PublicKey,
    epoch: u32,
    candidates: Vec<SocketAddr>,
    deadline: Instant,
    scan_epoch: ScanEpoch,
) -> (Option<Session>, bool) {
    let dialer = Arc::clone(endpoint);
    let denied = Arc::new(AtomicBool::new(false));
    let noted = Arc::clone(&denied);
    let slot = RunningSlot::default();
    let punched = client_attempt(
        link,
        move |address| {
            let endpoint = Arc::clone(&dialer);
            let scan_epoch = scan_epoch.clone();
            let noted = Arc::clone(&noted);
            let slot = slot.clone();
            async move {
                let connected = scan_then_connect(
                    address,
                    peer.as_bytes(),
                    scan_epoch.ring(epoch),
                    |probe_addresses| {
                        let probes = endpoint.probe_handle();
                        async move { probes.probe_any(peer, probe_addresses).await }
                    },
                    |dial_address| slot.dial(&endpoint, peer, dial_address),
                )
                .await;
                if matches!(connected, Err(NetworkError::AccessDenied)) {
                    noted.store(true, Ordering::Release);
                }
                connected
            }
        },
        candidates,
        epoch,
        deadline,
        "client",
    )
    .await;
    (punched, denied.load(Ordering::Acquire))
}

#[cfg(test)]
static PUNCHED_FOR_TESTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many sessions a carrier punch has produced in this process (test observable).
#[cfg(test)]
pub(crate) fn carrier_punched_for_tests() -> usize {
    PUNCHED_FOR_TESTS.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use tokio::time::timeout;

    use super::*;
    use crate::network::signaling::punch::{Kind, decode};
    use crate::{
        identity::{Identity, PeerKey},
        network::Limits,
    };

    fn loopback() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    fn key(identity: &Identity) -> PublicKey {
        identity.transport_key().public()
    }

    async fn endpoint(identity: &Identity, peers: &[PublicKey]) -> SignaledEndpoint {
        SignaledEndpoint::bind(identity, loopback(), loopback(), peers, Limits::default())
            .await
            .unwrap()
    }

    fn offer(epoch: u32) -> PunchMessage {
        PunchMessage {
            kind: Kind::Offer,
            epoch,
            candidates: vec!["10.0.0.1:4433".parse().unwrap()],
        }
    }

    /// The whole exchange over real carrier links: the Client offers, the routed per-peer link
    /// of the Server answers with its mapped endpoint, and the probe completes a direct session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_carrier_exchange_completes_a_direct_session() {
        timeout(Duration::from_secs(30), async {
            let (a_id, b_id) = (Identity::generate(), Identity::generate());
            let (a_key, b_key) = (key(&a_id), key(&b_id));
            let client = endpoint(&a_id, &[b_key]).await;
            let mut server = endpoint(&b_id, &[a_key]).await;
            client
                .link_direct_for_tests(b_key, server.signaling_addr())
                .await
                .unwrap();

            let mut link = CarrierPunch::new(client.punch_port().unwrap(), &b_key).unwrap();
            let peers = [(*a_key.as_bytes(), peer_id(&a_key).unwrap())];
            let (links, router) = route(server.punch_port().unwrap(), &peers);
            tokio::spawn(router);
            let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST, server.local_addr().port()));
            tokio::spawn(async move {
                for (_, mut peer_link) in links {
                    while let Some(raw) = peer_link.recv_raw().await {
                        let Some(PunchMessage {
                            kind: Kind::Offer,
                            epoch,
                            ..
                        }) = decode(&raw)
                        else {
                            continue;
                        };
                        let answer = PunchMessage {
                            kind: Kind::Answer,
                            epoch,
                            candidates: vec![mapped],
                        };
                        peer_link
                            .send(&answer, Duration::from_secs(1))
                            .await
                            .unwrap();
                    }
                }
            });

            let dial = client_attempt(
                &mut link,
                |address| client.connect(b_key, address),
                vec![client.local_addr()],
                7,
                Instant::now() + Duration::from_secs(10),
                "client",
            );
            let (session, accepted) = tokio::join!(dial, server.accept());
            let session = session.expect("the exchange over the carrier yields a session");
            let accepted = accepted.expect("the server accepts the probe");
            assert_eq!(session.peer_id(), PeerKey::from_iroh(server.id()));
            assert_eq!(accepted.peer_id(), PeerKey::from_iroh(client.id()));
            drop((session, accepted));
            client.close().await.unwrap();
            server.close().await.unwrap();
        })
        .await
        .expect("carrier exchange deadline");
    }

    /// Regression: the candidates of an Answer are dialed at the same time, but each took a place
    /// of the pool, and a Client has one: behind a silent candidate no other was ever dialed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_candidate_of_the_answer_does_not_stop_the_others() {
        timeout(Duration::from_secs(30), async {
            let (a_id, b_id) = (Identity::generate(), Identity::generate());
            let (a_key, b_key) = (key(&a_id), key(&b_id));
            let one = Limits::new(1).unwrap();
            let client = SignaledEndpoint::bind(&a_id, loopback(), loopback(), &[b_key], one)
                .await
                .unwrap();
            let client = Arc::new(client);
            let mut server = endpoint(&b_id, &[a_key]).await;
            client
                .link_direct_for_tests(b_key, server.signaling_addr())
                .await
                .unwrap();
            let mut link = CarrierPunch::new(client.punch_port().unwrap(), &b_key).unwrap();
            let peers = [(*a_key.as_bytes(), peer_id(&a_key).unwrap())];
            let (mut links, router) = route(server.punch_port().unwrap(), &peers);
            tokio::spawn(router);
            // Bound and never read: whoever dials it waits.
            let silent = std::net::UdpSocket::bind(loopback()).unwrap();
            let answered = vec![silent.local_addr().unwrap(), server.local_addr()];
            let (_, mut peer_link) = links.pop().expect("one listed peer");
            tokio::spawn(async move {
                while let Some(raw) = peer_link.recv_raw().await {
                    let epoch = decode(&raw).expect("an Offer").epoch;
                    let answer = PunchMessage {
                        kind: Kind::Answer,
                        epoch,
                        candidates: answered.clone(),
                    };
                    let sent = peer_link.send(&answer, Duration::from_secs(1)).await;
                    assert_eq!(sent, Ok(()));
                }
            });

            let offered = vec![client.local_addr()];
            let deadline = Instant::now() + Duration::from_secs(10);
            let scan = ScanEpoch::new();
            let dial = punch_linked(&client, &mut link, b_key, 7, offered, deadline, scan);
            // The punch ends by itself; the accept only drives the Server meanwhile.
            tokio::pin!(dial);
            let (session, denied) = tokio::select! {
                ended = &mut dial => ended,
                _held = async {
                    let _held = server.accept().await;
                    std::future::pending::<()>().await
                } => unreachable!("the accept side never ends"),
            };
            assert!(session.is_some() && !denied, "the second candidate answers");
            drop(session);
        })
        .await
        .expect("carrier exchange deadline");
    }

    /// No link yet is transient (the Offer is repeated and the link may come back); a message
    /// the codec refuses is permanent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_missing_link_is_a_transient_refusal_and_an_unencodable_message_is_permanent() {
        timeout(Duration::from_secs(20), async {
            let (a_id, b_id) = (Identity::generate(), Identity::generate());
            let b_key = key(&b_id);
            let client = endpoint(&a_id, &[b_key]).await;
            let link = CarrierPunch::new(client.punch_port().unwrap(), &b_key).unwrap();
            let budget = Duration::from_millis(500);
            assert_eq!(link.send(&offer(1), budget).await, Err(SendError::Refused));
            let unencodable = PunchMessage {
                kind: Kind::Offer,
                epoch: 1,
                candidates: vec!["0.0.0.0:0".parse().unwrap()],
            };
            assert_eq!(
                link.send(&unencodable, budget).await,
                Err(SendError::Closed)
            );
            assert!(client.punch_port().is_none(), "the port has one owner");
            client.close().await.unwrap();
        })
        .await
        .expect("refusal deadline");
    }

    /// The router feeds listed peers only; a full per-peer queue drops instead of blocking, the
    /// router keeps serving, and it ends with the transport, which closes every link.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_router_feeds_listed_peers_only_and_drops_on_overflow() {
        timeout(Duration::from_secs(40), async {
            let (a_id, c_id, b_id) = (
                Identity::generate(),
                Identity::generate(),
                Identity::generate(),
            );
            let (a_key, c_key, b_key) = (key(&a_id), key(&c_id), key(&b_id));
            let server = endpoint(&b_id, &[a_key, c_key]).await;
            let a = endpoint(&a_id, &[b_key]).await;
            let c = endpoint(&c_id, &[b_key]).await;
            a.link_direct_for_tests(b_key, server.signaling_addr())
                .await
                .unwrap();
            c.link_direct_for_tests(b_key, server.signaling_addr())
                .await
                .unwrap();
            let from_a = CarrierPunch::new(a.punch_port().unwrap(), &b_key).unwrap();
            let from_c = CarrierPunch::new(c.punch_port().unwrap(), &b_key).unwrap();

            let peers = [(*a_key.as_bytes(), peer_id(&a_key).unwrap())];
            let (mut links, router, mut processed) =
                route_with_ack(server.punch_port().unwrap(), &peers);
            let router = tokio::spawn(router);
            assert_eq!(links.len(), 1);
            let (routed_key, mut link) = links.pop().unwrap();
            assert_eq!(routed_key, *a_key.as_bytes());
            let budget = Duration::from_secs(1);
            let epoch_of = |raw: Vec<u8>| decode(&raw).expect("a punch message").epoch;

            // The stranger's message is dropped; the listed peer's arrives.
            from_c.send(&offer(1), budget).await.unwrap();
            from_a.send(&offer(2), budget).await.unwrap();
            let first = timeout(Duration::from_secs(5), link.recv_raw())
                .await
                .expect("the listed peer's message is routed")
                .expect("link open");
            assert_eq!(epoch_of(first), 2);
            // The router acknowledges each allowlisted message after it handles it, whether it
            // entered the queue or was dropped because the queue was full; wait until the setup
            // input of the listed peer is acknowledged before snapshotting the flood baseline.
            // The stranger's dropped input is never acknowledged, so a delayed setup packet
            // cannot be counted toward the flood.
            timeout(
                Duration::from_secs(5),
                processed.wait_for(|count| *count >= 1),
            )
            .await
            .expect("the router acknowledged the setup message")
            .expect("the router is alive");
            let before = *processed.borrow_and_update();

            // Flood without reading: nothing blocks and exactly one queue of messages is kept.
            // Each send waits for its own acknowledgment, so at most one message is ever in
            // flight upstream (nothing is lost before the router) and the drain below cannot
            // race a message still on its way.
            let flooded = 3 * PEER_QUEUE as u64;
            for (index, epoch) in (10..10 + flooded as u32).enumerate() {
                from_a
                    .send(&offer(epoch), budget)
                    .await
                    .expect("a flood send");
                let handled = before + index as u64 + 1;
                timeout(
                    Duration::from_secs(5),
                    processed.wait_for(|count| *count >= handled),
                )
                .await
                .expect("the router handled the flood message")
                .expect("the router is alive");
            }
            let mut kept = 0;
            while link.inbound.try_recv().is_ok() {
                kept += 1;
            }
            assert_eq!(
                kept, PEER_QUEUE,
                "kept {kept} of {flooded} acknowledged flood messages"
            );

            // The router still serves after the overflow.
            from_a.send(&offer(99), budget).await.unwrap();
            let after = timeout(Duration::from_secs(5), link.recv_raw())
                .await
                .expect("the router survived the overflow")
                .expect("link open");
            assert_eq!(epoch_of(after), 99);

            // The transport going away ends the router and closes the link.
            server.close().await.unwrap();
            timeout(Duration::from_secs(10), router)
                .await
                .expect("the router ends with the transport")
                .unwrap();
            assert!(link.recv_raw().await.is_none());
            a.close().await.unwrap();
            c.close().await.unwrap();
        })
        .await
        .expect("router deadline");
    }
}
