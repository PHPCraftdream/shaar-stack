//! The Direct messenger facade over real loopback QUIC: one started Server per
//! Peer, one lazily started Client per destination, concurrent opens, a joined
//! stop that leaves another peer's streams usable, and the typed 16 bound.
//!
//! Seed discipline: all cases start their identities with the four seed
//! bytes of `mess`, and each composed transit uses a `mesT` seed of this file,
//! so parallel tests never share an identity or a Ygg claim.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Barrier, mpsc};
use tokio::time::timeout;

use crate::config::{Fallback, PublishAddress};
use crate::identity::Identity;
use crate::network::ServiceStream;
use crate::startup::facade::{
    AllowList, Client, MAX_PEERS, Network, NetworkSpec, Peer, PeerError, PeerKey, PeerTarget,
    SdkError, Server, StreamPath,
};

pub(super) const WAIT: Duration = Duration::from_secs(20);

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// A distinct identity of this file: the `mess` prefix plus `tag`.
pub(super) fn marked(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"mess");
    seed[4] = tag;
    Identity::from_seed(seed)
}

pub(super) fn key(tag: u8) -> PeerKey {
    PeerKey::of(&marked(tag))
}

/// A distinct loopback transit identity of this file: the `mesT` prefix plus
/// `tag`.
pub(crate) fn transit_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"mesT");
    seed[4] = tag;
    seed
}

/// Handler evidence: the `hits` counter plus one signal per handler entry, so
/// a "not reached" assertion needs no sleep. An optional barrier holds every
/// handler until the expected number of streams is being served at once.
#[derive(Clone)]
pub(crate) struct Probe {
    hits: Arc<AtomicUsize>,
    signal: mpsc::UnboundedSender<PeerKey>,
    barrier: Option<Arc<Barrier>>,
}

impl Probe {
    pub(crate) fn new(barrier: Option<Arc<Barrier>>) -> (Self, mpsc::UnboundedReceiver<PeerKey>) {
        // Unbounded: a case that does not read the signals must not stall its handlers.
        let (signal, receiver) = mpsc::unbounded_channel();
        let probe = Self {
            hits: Arc::new(AtomicUsize::new(0)),
            signal,
            barrier,
        };
        (probe, receiver)
    }

    pub(super) fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

type BoxedHandler = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Answers with the authenticated client key, then `|`, then the exact request.
pub(super) fn handler(
    probe: Probe,
) -> impl Fn(PeerKey, ServiceStream) -> BoxedHandler + Send + Sync + 'static {
    move |peer, mut stream| {
        let probe = probe.clone();
        Box::pin(async move {
            probe.hits.fetch_add(1, Ordering::SeqCst);
            let _ = probe.signal.send(peer);
            let mut request = Vec::new();
            if stream.read_to_end(&mut request).await.is_err() {
                return;
            }
            if let Some(barrier) = probe.barrier.clone() {
                barrier.wait().await;
            }
            let mut reply = peer.to_string().into_bytes();
            reply.push(b'|');
            reply.extend_from_slice(&request);
            let _ = stream.write_all(&reply).await;
            let _ = stream.shutdown().await;
        })
    }
}

pub(super) async fn start_peer(tag: u8, allow: Vec<PeerKey>, probe: Probe) -> Peer {
    start_peer_at(tag, allow, probe, loopback()).await
}

/// One Direct test Peer of this file bound on `bind` (a fixed port lets a
/// restarted peer return on the same address).
pub(super) async fn start_peer_at(
    tag: u8,
    allow: Vec<PeerKey>,
    probe: Probe,
    bind: SocketAddr,
) -> Peer {
    let server = Server::builder(marked(tag))
        .allow(AllowList::new(allow).expect("the test allowlist is valid"))
        .bind(bind)
        .handler(handler(probe))
        .build()
        .expect("the test Server builds");
    timeout(WAIT, Peer::start(server))
        .await
        .expect("the Peer starts in time")
        .expect("the Peer starts")
}

/// One composed test Server of this file behind `handler(probe)`, in `signal`.
pub(super) fn composed_peer_server(
    tag: u8,
    allow: Vec<PeerKey>,
    probe: Probe,
    bootstrap: SocketAddrV4,
    transit_port: u16,
) -> Server {
    composed_server_in(Fallback::Signal, tag, allow, probe, bootstrap, transit_port)
}

/// [`composed_peer_server`] in the given fallback mode.
pub(super) fn composed_server_in(
    fallback: Fallback,
    tag: u8,
    allow: Vec<PeerKey>,
    probe: Probe,
    bootstrap: SocketAddrV4,
    transit_port: u16,
) -> Server {
    Server::builder(marked(tag))
        .allow(AllowList::new(allow).expect("the test allowlist is valid"))
        .handler(handler(probe))
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            ygg_listen: None,
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(fallback)
        .publish_address(PublishAddress::Off)
        .build()
        .expect("the composed test Server builds")
}

/// Starts one composed Peer of this file through the shared generation.
pub(crate) async fn start_composed_peer(
    tag: u8,
    allow: Vec<PeerKey>,
    probe: Probe,
    bootstrap: SocketAddrV4,
    transit_port: u16,
) -> Peer {
    let server = composed_peer_server(tag, allow, probe, bootstrap, transit_port);
    timeout(WAIT, Peer::start(server))
        .await
        .expect("the composed Peer starts in time")
        .expect("the composed Peer starts")
}

pub(super) fn target(peer: &Peer) -> PeerTarget {
    let address = peer
        .local_addr()
        .expect("a started Peer has a bound address");
    let address = if address.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    };
    PeerTarget::direct(peer.key(), address)
}

/// The two typed access denials; a generic `Closed` is not a denial witness.
fn is_denial(error: &SdkError) -> bool {
    matches!(error, SdkError::AccessDenied)
}

/// The reply of [`handler`]: 64 hex key characters, one `|`, then the request.
pub(super) fn assert_reply(reply: &[u8], client: PeerKey, payload: &[u8]) {
    let mut expected = client.to_string().into_bytes();
    expected.push(b'|');
    expected.extend_from_slice(payload);
    assert_eq!(
        reply,
        expected.as_slice(),
        "reply must carry the authenticated client key and the exact payload"
    );
    assert_eq!(reply.len(), 64 + 1 + payload.len());
}

pub(super) async fn stop(peer: &mut Peer) {
    peer.request_stop();
    timeout(WAIT, peer.wait())
        .await
        .expect("the joined stop resolves in time")
        .expect("the joined stop is clean");
}

#[tokio::test]
async fn distinct_direct_targets_open_concurrently_and_reuse_one_client_per_target() {
    const A: u8 = 1;
    const B: u8 = 2;
    const C: u8 = 3;
    // Four streams are served at once: A->B twice, A->C once, B->A once.
    let barrier = Arc::new(Barrier::new(4));
    let (a_probe, mut a_signal) = Probe::new(Some(Arc::clone(&barrier)));
    let (b_probe, mut b_signal) = Probe::new(Some(Arc::clone(&barrier)));
    let (c_probe, mut c_signal) = Probe::new(Some(Arc::clone(&barrier)));
    let bootstrap = UdpSocket::bind(loopback()).await.expect("bootstrap binds");
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().expect("bootstrap") else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = super::local_transit_listener_seed(transit_seed(1)).await;
    let mut a = start_composed_peer(
        A,
        vec![key(B), key(C)],
        a_probe.clone(),
        bootstrap_address,
        transit_port,
    )
    .await;
    let mut b = start_peer(B, vec![key(A)], b_probe.clone()).await;
    let mut c = start_peer(C, vec![key(A)], c_probe.clone()).await;

    assert_eq!(a.key(), key(A));
    let bound = a.local_addr().expect("a started Server has an address");
    assert!(
        bound.ip().is_unspecified(),
        "the composed fixture binds all interfaces: {bound}"
    );
    assert_ne!(bound.port(), 0, "the fixture binds an ephemeral port");
    let direct = b.local_addr().expect("a started Server has an address");
    assert!(
        direct.ip().is_loopback(),
        "the direct fixture binds loopback: {direct}"
    );

    let at = target(&a);
    let bt = target(&b);
    let ct = target(&c);
    // `connect` takes `&self`: these four opens borrow `a` and `b` immutably
    // at the same time, which a `&mut self` open could not compile.
    let (ab_one, ab_two, ac, ba) =
        tokio::join!(a.connect(bt), a.connect(bt), a.connect(ct), b.connect(at),);
    let ab_one = ab_one.expect("A's first stream to B opens");
    let ab_two = ab_two.expect("A's second stream to B opens");
    let ac = ac.expect("A's stream to C opens");
    let ba = ba.expect("B's stream to A opens");
    for opened in [&ab_one, &ab_two, &ac, &ba] {
        assert_eq!(opened.path(), StreamPath::Native, "Direct opens are Native");
    }

    let a_to_b_one: &[u8] = b"A->B one";
    let a_to_b_two: &[u8] = b"A->B two";
    let a_to_c: &[u8] = b"A->C";
    let b_to_a: &[u8] = b"B->A";
    let mut streams = [
        ab_one.into_stream(),
        ab_two.into_stream(),
        ac.into_stream(),
        ba.into_stream(),
    ];
    let payloads: [&[u8]; 4] = [a_to_b_one, a_to_b_two, a_to_c, b_to_a];
    let exchange = async {
        // Finish every request first: all four handlers read to end and then
        // meet at the barrier, so no handler waits for a later write.
        for (stream, payload) in streams.iter_mut().zip(payloads) {
            stream.write_all(payload).await.expect("request write");
            stream.shutdown().await.expect("request finish");
        }
        let mut replies = Vec::new();
        for stream in &mut streams {
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.expect("reply read");
            replies.push(reply);
        }
        replies
    };
    let replies = timeout(WAIT, exchange)
        .await
        .expect("the four exchanges finish in time");
    assert_reply(&replies[0], key(A), a_to_b_one);
    assert_reply(&replies[1], key(A), a_to_b_two);
    assert_reply(&replies[2], key(A), a_to_c);
    assert_reply(&replies[3], key(B), b_to_a);
    assert_eq!(a_probe.hits(), 1, "A served only B->A");
    assert_eq!(b_probe.hits(), 2, "B served both A->B streams");
    assert_eq!(c_probe.hits(), 1, "C served A->C once");
    // Two A->B opens raced for one destination: the lane count is two (B, C),
    // not three, so the same target reused its one live Client.
    assert_eq!(a.destination_count(), 2, "A holds B and C only");
    assert_eq!(b.destination_count(), 1, "B holds A only");
    assert_eq!(a_signal.try_recv().expect("one B->A handler entry"), key(B));
    assert!(matches!(
        a_signal.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(b_signal.try_recv().expect("first A->B stream"), key(A));
    assert_eq!(b_signal.try_recv().expect("second A->B stream"), key(A));
    assert_eq!(c_signal.try_recv().expect("one A->C stream"), key(A));

    stop(&mut a).await;
    stop(&mut b).await;
    stop(&mut c).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_denied_outbound_never_reaches_the_destination_handler() {
    const A: u8 = 10;
    const B: u8 = 11;
    const OTHER: u8 = 12;
    // B admits OTHER only; A's identity is not on B's inbound allowlist.
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, mut b_signal) = Probe::new(None);
    let mut a = start_peer(A, Vec::new(), a_probe.clone()).await;
    let mut b = start_peer(B, vec![key(OTHER)], b_probe.clone()).await;
    let mut other = start_peer(OTHER, Vec::new(), Probe::new(None).0).await;
    let bt = target(&b);
    // Positive control: B is up, reachable and serves the key it admits.
    let control = timeout(WAIT, other.connect(bt))
        .await
        .expect("the control open resolves in time")
        .expect("B admits OTHER");
    let mut control = control.into_stream();
    control.write_all(b"control").await.expect("control write");
    control.shutdown().await.expect("control shutdown");
    let mut reply = Vec::new();
    timeout(WAIT, control.read_to_end(&mut reply))
        .await
        .expect("the control reply arrives in time")
        .expect("control read");
    assert_reply(&reply, key(OTHER), b"control");
    // With the control proving B healthy, a refusal of A is witnessed by B's
    // allowlist: the typed denial, or the Client lane ending after B closed it.
    let error = timeout(WAIT, a.connect(bt))
        .await
        .expect("the refusal resolves in time")
        .expect_err("B must refuse A");
    assert!(
        is_denial(&error) || matches!(&error, SdkError::Closed),
        "unexpected refusal: {error}"
    );
    assert_eq!(b_probe.hits(), 1, "B's handler served the control only");
    assert_eq!(b_signal.try_recv().expect("control entry"), key(OTHER));
    assert!(matches!(
        b_signal.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    // The destination lane was registered before its Client start failed.
    assert_eq!(a.destination_count(), 1);

    // B is stopped, then a Client with B's key tries A's own empty allowlist:
    // A's outbound target must never have been added to its inbound list.
    stop(&mut other).await;
    stop(&mut b).await;
    let crossed = Client::builder(marked(B), a.key())
        .server_address(a.local_addr().expect("A has a bound address"))
        .build()
        .expect("the crossed Client builds")
        .start()
        .await;
    // The allowlist is enforced by the Server after the transport handshake:
    // the crossed start may be Ok and the denial may surface at open or end.
    match crossed {
        Err(error) => assert!(is_denial(&error), "unexpected crossed refusal: {error}"),
        Ok(mut client) => {
            match timeout(WAIT, client.connect())
                .await
                .expect("the crossed open resolves in time")
            {
                Err(error) if is_denial(&error) || matches!(&error, SdkError::Closed) => {}
                Err(error) => panic!("the crossed open failed unexpectedly: {error}"),
                Ok(mut stream) => {
                    let exchange = async {
                        stream.write_all(b"crossed").await?;
                        stream.shutdown().await?;
                        let mut reply = Vec::new();
                        stream.read_to_end(&mut reply).await?;
                        Ok::<_, std::io::Error>(reply)
                    };
                    if let Ok(reply) = timeout(WAIT, exchange)
                        .await
                        .expect("the crossed exchange completes in time")
                    {
                        assert!(reply.is_empty(), "A served a crossed payload: {reply:?}");
                    }
                }
            }
            match timeout(WAIT, client.wait())
                .await
                .expect("the crossed role ends in time")
            {
                Err(error) if is_denial(&error) => {}
                outcome => panic!("the crossed role ended without a denial: {outcome:?}"),
            }
        }
    }
    assert_eq!(a_probe.hits(), 0, "A's handler must never serve B's key");

    stop(&mut a).await;
}

#[tokio::test]
async fn stopping_b_leaves_an_open_a_to_c_stream_usable_and_allows_a_new_open() {
    const A: u8 = 20;
    const B: u8 = 21;
    const C: u8 = 22;
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, _b_signal) = Probe::new(None);
    let (c_probe, _c_signal) = Probe::new(None);
    let mut a = start_peer(A, vec![key(B), key(C)], a_probe).await;
    let mut b = start_peer(B, vec![key(A)], b_probe).await;
    let mut c = start_peer(C, vec![key(A)], c_probe.clone()).await;
    let ct = target(&c);

    let opened = timeout(WAIT, a.connect(ct))
        .await
        .expect("the first A->C open resolves in time")
        .expect("the first A->C open succeeds");
    assert_eq!(opened.path(), StreamPath::Native);
    let mut existing = opened.into_stream();
    // B is stopped and joined while A->C is still open.
    stop(&mut b).await;

    let after_b_stop: &[u8] = b"after B stopped";
    let exchange = async {
        existing
            .write_all(after_b_stop)
            .await
            .expect("the existing A->C stream writes");
        existing
            .shutdown()
            .await
            .expect("the existing A->C stream finishes");
        let mut reply = Vec::new();
        existing
            .read_to_end(&mut reply)
            .await
            .expect("the existing A->C stream reads");
        reply
    };
    let reply = timeout(WAIT, exchange)
        .await
        .expect("the existing A->C exchange finishes in time");
    assert_reply(&reply, key(A), after_b_stop);
    assert_eq!(c_probe.hits(), 1, "C served the pre-stop A->C stream");

    let new_payload: &[u8] = b"new after B stop";
    let opened = timeout(WAIT, a.connect(ct))
        .await
        .expect("the new A->C open resolves in time")
        .expect("the new A->C open succeeds after B stopped");
    let mut stream = opened.into_stream();
    let exchange = async {
        stream
            .write_all(new_payload)
            .await
            .expect("new request write");
        stream.shutdown().await.expect("new request finish");
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .await
            .expect("new reply read");
        reply
    };
    let reply = timeout(WAIT, exchange)
        .await
        .expect("the new A->C exchange finishes in time");
    assert_reply(&reply, key(A), new_payload);
    assert_eq!(c_probe.hits(), 2, "C served one more A->C stream");
    assert_eq!(a.destination_count(), 1, "C's destination was reused");

    stop(&mut a).await;
    stop(&mut c).await;
}

#[tokio::test]
async fn the_destination_limit_is_typed_and_checked_before_any_client_starts() {
    const A: u8 = 30;
    let bootstrap = UdpSocket::bind(loopback()).await.expect("bootstrap binds");
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().expect("bootstrap") else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = super::local_transit_listener_seed(transit_seed(2)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let mut a = start_composed_peer(A, Vec::new(), a_probe, bootstrap_address, transit_port).await;
    assert_eq!(MAX_PEERS, 16);
    for offset in 0..MAX_PEERS {
        let destination = key(100 + u8::try_from(offset).expect("a small offset"));
        a.reserve_destination(destination)
            .expect("a destination below the bound registers");
    }
    assert_eq!(a.destination_count(), MAX_PEERS);
    let over = a
        .reserve_destination(key(120))
        .expect_err("the seventeenth destination is refused");
    assert!(
        matches!(
            &over,
            SdkError::Peer(PeerError::LimitReached { limit }) if *limit == MAX_PEERS
        ),
        "unexpected refusal: {over}"
    );
    // 192.0.2.1 is TEST-NET: a Client started first would consume its start
    // retries. The typed `PeerError::LimitReached` result is the pre-I/O
    // oracle, because the bound is checked before any Client starts or dials;
    // `WAIT` is only a deadlock guard around that check, not evidence of it.
    let target = PeerTarget::direct(key(121), "192.0.2.1:9".parse().unwrap());
    let error = timeout(WAIT, a.connect(target))
        .await
        .expect("the limit refusal never dials, so it cannot hang")
        .expect_err("the seventeenth destination is refused");
    assert!(
        matches!(
            &error,
            SdkError::Peer(PeerError::LimitReached { limit }) if *limit == MAX_PEERS
        ),
        "unexpected refusal: {error}"
    );
    assert_eq!(a.destination_count(), MAX_PEERS, "no lane was added");
    assert!(error.to_string().contains("16"), "{error}");
    assert!(
        error.to_string().contains("distinct destination Clients"),
        "{error}"
    );

    stop(&mut a).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_direct_peer_has_no_lookup_for_resolve() {
    const A: u8 = 40;
    let (a_probe, _a_signal) = Probe::new(None);
    let mut a = start_peer(A, Vec::new(), a_probe).await;
    let error = timeout(WAIT, a.resolve(key(41)))
        .await
        .expect("the Direct refusal never hangs")
        .expect_err("a Direct Peer cannot resolve");
    assert!(
        matches!(error, SdkError::Peer(PeerError::NotComposed)),
        "unexpected refusal: {error}"
    );
    assert_eq!(
        a.destination_count(),
        0,
        "resolve registered no destination"
    );
    stop(&mut a).await;
}

// Value-level contract for the target conversion and the exact PeerError texts,
// pinned without starting a Peer.
#[test]
fn peer_target_conversion_and_peer_error_text_are_stable() {
    use std::error::Error;

    let address: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let target: PeerTarget = (key(200), address).into();
    assert_eq!(target.key(), key(200));
    assert_eq!(target.address(), Some(address));
    assert_eq!(PeerTarget::direct(key(201), address).key(), key(201));

    let not_composed = SdkError::Peer(PeerError::NotComposed);
    assert_eq!(
        not_composed.to_string(),
        "peer: a Direct Peer has no Mainline lookup"
    );
    assert!(
        not_composed.source().is_some(),
        "the typed cause is carried"
    );
    let not_found = SdkError::Peer(PeerError::NotFound);
    assert_eq!(
        not_found.to_string(),
        "peer: no address record was found for the key"
    );
    assert!(not_found.source().is_some(), "the typed cause is carried");
    let lookup_failed = SdkError::Peer(PeerError::LookupFailed);
    assert_eq!(
        lookup_failed.to_string(),
        "peer: the address record lookup failed"
    );
    assert!(
        lookup_failed.source().is_some(),
        "the typed cause is carried"
    );
    let limit = SdkError::Peer(PeerError::LimitReached { limit: MAX_PEERS });
    assert_eq!(
        limit.to_string(),
        "peer: the Peer holds at most 16 distinct destination Clients"
    );
    assert!(limit.source().is_some(), "the typed cause is carried");
    assert_ne!(PeerError::NotComposed, PeerError::NotFound);
    assert_ne!(PeerError::NotFound, PeerError::LookupFailed);
    assert_ne!(
        PeerError::LookupFailed,
        PeerError::LimitReached { limit: MAX_PEERS }
    );
    let peer_down = SdkError::Peer(PeerError::PeerDown);
    assert_eq!(
        peer_down.to_string(),
        "peer: the destination peer could not be reached"
    );
    assert!(peer_down.source().is_some(), "the typed cause is carried");
    assert_eq!(
        PeerError::PeerDown.to_string(),
        "the destination peer could not be reached"
    );
    assert_ne!(PeerError::PeerDown, PeerError::NotComposed);
    assert_ne!(PeerError::PeerDown, PeerError::NotFound);
    assert_ne!(PeerError::PeerDown, PeerError::LookupFailed);
    assert_ne!(
        PeerError::PeerDown,
        PeerError::LimitReached { limit: MAX_PEERS }
    );
}
