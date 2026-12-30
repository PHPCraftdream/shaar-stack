use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::net::UdpSocket;

use super::*;
use crate::identity::{Identity, PeerKey};
use crate::network::{Accepted, Allowlist, CONTROL_CONNECTIONS, Endpoint, Limits, Session};

#[path = "pending_history_tests.rs"]
mod history;
#[path = "refused_tests.rs"]
mod refused;

/// Seed tags: the established single-byte tags 90 and 91, and wide two-byte
/// tags in the unused 0x61xx range for the later cases.
const SERVER: u16 = 90;
const ALLOWED: u16 = 91;
/// The cap of these cases: half is 4 places, one proven source holds 2.
const CAP: usize = 8;

fn identity(seed: u16) -> Identity {
    if seed <= 255 {
        Identity::from_seed([seed as u8; 32])
    } else {
        let mut bytes = [0x61; 32];
        bytes[4] = seed as u8;
        bytes[5] = (seed >> 8) as u8;
        Identity::from_seed(bytes)
    }
}

fn key(seed: u16) -> PeerKey {
    PeerKey::of(&identity(seed))
}

async fn bind(seed: u16, allowed: &[PeerKey], sessions: usize) -> Endpoint {
    Endpoint::bind(
        &identity(seed),
        "127.0.0.1:0".parse().unwrap(),
        Allowlist::new(allowed).unwrap(),
        Limits::new(sessions).unwrap(),
    )
    .await
    .expect("bind SDK endpoint")
}

/// Sends the server the first Initial of a client that then stays silent.
async fn silent(seed: u16, server: SocketAddr, server_key: PeerKey) -> (Endpoint, UdpSocket) {
    let client = bind(seed, &[], 1).await;
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = [0u8; 2048];
    {
        let mut attempt = Box::pin(client.connect(server_key, proxy.local_addr().unwrap()));
        let size = tokio::select! {
            result = &mut attempt => panic!("completed before any peer response: {result:?}"),
            packet = proxy.recv_from(&mut packet) => packet.unwrap().0,
        };
        proxy.send_to(&packet[..size], server).await.unwrap();
    }
    (client, proxy)
}

/// Accepts for `time`, in which nothing may complete.
async fn drive(server: &mut Endpoint, time: Duration) {
    let completed = tokio::time::timeout(time, server.accept_any()).await;
    assert!(completed.is_err(), "no handshake completes here");
}

/// A long header of type Retry; header protection leaves these bits clear.
fn is_retry(packet: &[u8]) -> bool {
    packet.first().is_some_and(|first| first & 0xb0 == 0xb0)
}

/// Whether `packet` is an Initial that carries a token.
fn has_token(packet: &[u8]) -> bool {
    if packet.first().is_none_or(|first| first & 0xb0 != 0x80) {
        return false;
    }
    // First byte, version, then each connection ID behind its length.
    let destination = usize::from(packet[5]);
    let source = usize::from(packet[6 + destination]);
    packet[7 + destination + source] != 0
}

/// A silent client that answers the server's Retry, which proves its source, and then
/// sends nothing more.
async fn silent_proven(
    seed: u16,
    server: SocketAddr,
    server_key: PeerKey,
) -> (Endpoint, UdpSocket) {
    let client = bind(seed, &[], 1).await;
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = [0u8; 2048];
    {
        let mut attempt = Box::pin(client.connect(server_key, proxy.local_addr().unwrap()));
        let mut client_address = None;
        let mut retried = false;
        loop {
            let (size, from) = tokio::select! {
                result = &mut attempt => panic!("completed without a server flight: {result:?}"),
                received = proxy.recv_from(&mut packet) => received.unwrap(),
            };
            let datagram = &packet[..size];
            if from == server {
                assert!(is_retry(datagram), "half of the places are held");
                proxy
                    .send_to(datagram, client_address.expect("the client spoke first"))
                    .await
                    .unwrap();
                retried = true;
            } else if retried && has_token(datagram) {
                proxy.send_to(datagram, server).await.unwrap();
                break;
            } else if client_address.is_none() {
                client_address = Some(from);
                proxy.send_to(datagram, server).await.unwrap();
            }
        }
    }
    (client, proxy)
}

/// Forwards both directions and counts the server's Retry packets.
async fn relay(proxy: &UdpSocket, server: SocketAddr, retries: &mut usize) {
    let mut packet = [0u8; 2048];
    let mut client = None;
    loop {
        let (size, from) = proxy.recv_from(&mut packet).await.unwrap();
        let target = if from == server {
            *retries += usize::from(is_retry(&packet[..size]));
            client.expect("the client spoke first")
        } else {
            client = Some(from);
            server
        };
        proxy.send_to(&packet[..size], target).await.unwrap();
    }
}

/// Connects the allowed client through a counting relay; returns the sessions and the count.
async fn connect_counted(
    server: &mut Endpoint,
    client: &Endpoint,
    server_key: PeerKey,
) -> (Session, Session, usize) {
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr();
    let through = proxy.local_addr().unwrap();
    let mut retries = 0;
    let both = async { tokio::join!(server.accept(), client.connect(server_key, through)) };
    let (accepted, connected) = tokio::select! {
        both = both => both,
        () = relay(&proxy, address, &mut retries) => panic!("the relay never ends"),
    };
    (accepted.unwrap(), connected.unwrap(), retries)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retry_is_sent_only_from_half_of_the_places_upward() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(SERVER, &[key(ALLOWED)], CAP).await;
        let client = bind(ALLOWED, &[], 1).await;
        let (accepted, connected, retries) =
            connect_counted(&mut server, &client, key(SERVER)).await;
        assert_eq!(retries, 0, "an idle server costs no extra round trip");
        accepted.close();
        connected.close();

        let mut held = Vec::new();
        for seed in 100..104 {
            held.push(silent(seed, server.local_addr(), key(SERVER)).await);
        }
        drive(&mut server, Duration::from_millis(500)).await;
        assert_eq!(server.pending.len(), CAP / 2);
        // A new endpoint: the first one may hold a token that already proves its address.
        client.close().await;
        let client = bind(ALLOWED, &[], 1).await;
        let (accepted, connected, retries) =
            connect_counted(&mut server, &client, key(SERVER)).await;
        assert!(retries > 0, "the source had to prove itself");
        assert_eq!(accepted.peer_id(), key(ALLOWED));
        drop((accepted, connected, held));
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("retry threshold deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn one_proven_source_holds_a_few_places_and_frees_them_when_they_end() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut server = bind(SERVER, &[key(ALLOWED)], CAP).await;
        let address = server.local_addr();
        let mut held = Vec::new();
        for seed in 100..104 {
            held.push(silent(seed, address, key(SERVER)).await);
        }
        drive(&mut server, Duration::from_millis(500)).await;
        for seed in 110..113 {
            let peer = tokio::select! {
                peer = silent_proven(seed, address, key(SERVER)) => peer,
                completed = async { server.accept_any().await } => {
                    panic!("no handshake completes here: {:?}", completed.err())
                }
            };
            held.push(peer);
            drive(&mut server, Duration::from_millis(300)).await;
        }
        assert_eq!(server.pending.len(), CAP / 2 + per_source(CAP));
        assert_eq!(server.pending.held.len(), per_source(CAP));
        while !server.pending.none_running() {
            let completed: Result<Accepted, NetworkError> = server.accept_any().await;
            assert!(completed.is_err(), "a silent peer never completes");
        }
        // A failed handshake whose admission token is still alive keeps its
        // place until the token dies, so reap after the active set finishes:
        // wait a bounded cooperative yield for the drain to release the holds.
        let released = tokio::time::timeout(Duration::from_secs(10), async {
            while server.pending.len() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(released.is_ok(), "the drained places were released");
        assert!(server.pending.held.is_empty());
        drop(held);
        server.close().await;
    })
    .await
    .expect("per-source limit deadline");
}

/// The two datagrams of a dial whose peer never answers.
async fn first_flight(client: &Endpoint, relay: &UdpSocket) -> [Vec<u8>; 2] {
    let mut attempt = Box::pin(client.connect(key(SERVER), relay.local_addr().unwrap()));
    let mut flight = [Vec::new(), Vec::new()];
    for datagram in &mut flight {
        let mut packet = [0_u8; 2048];
        tokio::select! {
            result = &mut attempt => panic!("no server answered: {:?}", result.err()),
            received = relay.recv_from(&mut packet) => {
                *datagram = packet[..received.unwrap().0].to_vec();
            }
        }
    }
    assert_ne!(flight[0], flight[1]);
    flight
}

/// Waits for `count` datagrams from the server and returns the last one.
async fn answers(relay: &UdpSocket, server: SocketAddr, count: usize) -> Vec<u8> {
    let mut packet = [0_u8; 2048];
    let mut last = Vec::new();
    let mut seen = 0;
    while seen < count {
        let (size, from) = relay.recv_from(&mut packet).await.unwrap();
        if from == server {
            last = packet[..size].to_vec();
            seen += 1;
        }
    }
    last
}

/// A Retry may be lost: the same Initial, sent again, must get another one and no place.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_initial_gets_the_retry_again() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(SERVER, &[key(ALLOWED)], CAP).await;
        let client = bind(ALLOWED, &[], 1).await;
        let address = server.local_addr();
        let mut held = Vec::new();
        for seed in 120..120 + (CAP / 2) as u16 {
            held.push(silent(seed, address, key(SERVER)).await);
        }
        drive(&mut server, Duration::from_millis(500)).await;
        assert_eq!(server.pending.len(), CAP / 2);

        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let [first, _] = first_flight(&client, &relay).await;
        for _ in 0..2 {
            relay.send_to(&first, address).await.unwrap();
            tokio::select! {
                answer = answers(&relay, address, 1) => assert!(is_retry(&answer)),
                result = server.accept_any() => {
                    panic!("no handshake ends here: {:?}", result.err())
                }
            }
        }
        assert_eq!(server.pending.len(), CAP / 2);
        drop(held);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("repeated Retry deadline");
}

/// The second datagram of a refused first flight arrives after the refusal and after the only
/// place was freed: it must not take that place from the next peer.
#[tokio::test(flavor = "multi_thread")]
async fn the_late_half_of_a_refused_first_flight_takes_no_place() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(SERVER, &[key(ALLOWED), key(ALLOWED + 1)], 1).await;
        let first = bind(ALLOWED, &[], 1).await;
        let next = bind(ALLOWED + 1, &[], 1).await;
        let address = server.local_addr();
        let (accepted, connected) =
            tokio::join!(server.accept(), first.connect(key(SERVER), address));
        let held = (accepted.unwrap(), connected.unwrap());

        // The flight of a peer that never hears the server, delivered one datagram at a time.
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let flight = first_flight(&next, &relay).await;

        relay.send_to(&flight[0], address).await.unwrap();
        assert!(matches!(server.accept().await, Err(NetworkError::Capacity)));
        held.0.close();
        held.1.close();
        assert_eq!(server.slots.available_permits(), 1);
        relay.send_to(&flight[1], address).await.unwrap();
        // The second refusal is the sign that the server has seen the late half. The client
        // that gave up writes to the relay too.
        tokio::select! {
            _ = answers(&relay, address, 2) => {}
            result = server.accept() => panic!("nobody dialed: {:?}", result.err()),
        }
        assert_eq!(server.pending.len(), 0, "no admission place is retained");

        let (accepted, connected) =
            tokio::join!(server.accept(), next.connect(key(SERVER), address));
        assert_eq!(accepted.unwrap().peer_id(), key(ALLOWED + 1));
        drop(connected.unwrap());
        tokio::join!(server.close(), first.close(), next.close());
    })
    .await
    .expect("late half deadline");
}

/// Step 6 native TOTAL cap regression: with cap = 3, two unproven silent
/// Initials and one proven silent source (admitted through the Retry) fill
/// all three pending places. The next attempt of the SAME proven source
/// holds only 1 < per_source(3) = 2 of its share, so the TOTAL cap alone
/// refuses it: observably on the dialing side, while the pending set and
/// the free slots stay untouched.
#[tokio::test(flavor = "multi_thread")]
async fn the_total_cap_refuses_a_proven_source_below_its_own_share() {
    tokio::time::timeout(Duration::from_secs(60), async {
        // A distinct wide-tag server so this case shares no identity with the others.
        let mut server = bind(0x6150, &[key(0x6104)], 3).await;
        // Below the floor of a bound endpoint: the total cap is the subject here.
        server.pending_cap = 3;
        let address = server.local_addr();
        let server_key = key(0x6150);
        let mut held = Vec::new();
        let mut packet = [0u8; 2048];
        // Awaits the server's flight through the proxy, ignoring any datagram
        // that is not from the server, while the endpoint keeps consuming:
        // whether the client's own datagrams or the server's flight reach the
        // proxy first, only the server's flight is observed.
        async fn server_flight(
            server: &mut Endpoint,
            proxy: &UdpSocket,
            server_address: SocketAddr,
            packet: &mut [u8; 2048],
        ) -> usize {
            let consuming = async {
                let completed = server.accept_any().await;
                panic!("no handshake completes here: {:?}", completed.err());
            };
            tokio::pin!(consuming);
            loop {
                let (size, from) = tokio::select! {
                    _ = &mut consuming => unreachable!("the consuming loop never ends"),
                    received = proxy.recv_from(packet) => received.unwrap(),
                };
                if from == server_address {
                    return size;
                }
            }
        }
        for seed in [0x6101, 0x6102] {
            held.push(silent(seed, address, server_key).await);
            let size =
                server_flight(&mut server, &held.last().unwrap().1, address, &mut packet).await;
            assert!(
                !is_retry(&packet[..size]),
                "a parked source gets the flight"
            );
        }
        // The proven source answers the Retry, then stays silent: it parks.
        let proven = tokio::select! {
            peer = silent_proven(0x6103, address, server_key) => peer,
            completed = async { server.accept_any().await } => {
                panic!("no handshake completes here: {:?}", completed.err())
            }
        };
        held.push(proven);
        let size = server_flight(&mut server, &held.last().unwrap().1, address, &mut packet).await;
        assert!(
            !is_retry(&packet[..size]),
            "a parked source gets the flight"
        );
        assert_eq!(server.pending.len(), 3, "all places are taken");
        assert_eq!(server.pending.held.len(), 1);

        // The SAME proven source dials again under an allowlisted key: its
        // per-source share is not full (1 < 2), so ONLY the total cap
        // refuses it. Its proxy flight proves the server processed the
        // token-bearing attempt rather than timing out — without the total
        // cap it would be parked as a 4th place.
        let refused = tokio::select! {
            peer = silent_proven(0x6104, address, server_key) => peer,
            completed = async { server.accept_any().await } => {
                panic!("the beyond-cap dial must be refused, not parked: {:?}", completed.err())
            }
        };
        held.push(refused);
        let size = server_flight(&mut server, &held.last().unwrap().1, address, &mut packet).await;
        assert!(
            !is_retry(&packet[..size]),
            "the server answered the proven attempt"
        );
        assert_eq!(server.pending.len(), 3, "the refusal parks nothing");
        assert_eq!(server.pending.held.len(), 1, "the refusal holds no place");
        assert_eq!(server.slots.available_permits(), 3, "no slot was spent");
        drop(held);
        server.close().await;
    })
    .await
    .expect("total cap deadline");
}

/// A failed handshake whose admission token is still alive answers the
/// `next` consumer immediately yet keeps its place counted until the token
/// drops, at an arbitrary paused time; that retained load alone can push the
/// set to a Retry.
#[tokio::test(start_paused = true)]
async fn a_failed_handshake_keeps_its_place_until_its_token_dies() {
    let mut pending = Pending::new();
    let address: SocketAddr = "192.0.2.7:9".parse().unwrap();
    let ip = ip_source(&IncomingAddr::Ip(address));
    let tokens: Vec<Arc<()>> = (0..2).map(|_| Arc::new(())).collect();
    for token in &tokens {
        let weak = Arc::downgrade(token);
        pending.held.extend(ip);
        pending.push(Box::pin(async move {
            let source = IncomingAddr::Ip(address);
            HandshakeOutcome {
                source,
                held: ip,
                held_key: None,
                connection: Err(HandshakeFailure::Deadline),
                token: weak,
            }
        }));
    }
    assert_eq!(pending.len(), 2);
    assert_eq!(pending.held.len(), 2);
    assert!(!pending.none_running());

    let paused = tokio::time::Instant::now();
    for _ in 0..2 {
        let outcome = pending.next().await.expect("the failed handshake");
        assert!(
            matches!(outcome.connection, Err(HandshakeFailure::Deadline)),
            "the error is returned immediately"
        );
    }
    assert_eq!(paused, tokio::time::Instant::now(), "time stays paused");
    tokio::time::advance(Duration::from_secs(37)).await;
    assert!(pending.none_running());
    // The places stay counted under the live tokens, and that retained load
    // alone is enough to Retry the next attempt.
    assert_eq!(pending.len(), 2);
    assert_eq!(pending.held.len(), 2);
    assert_eq!(verdict(3, pending.len(), Source::Unproven), Verdict::Retry);

    // Dropping the tokens releases the held places.
    drop(tokens);
    assert_eq!(pending.len(), 0);
    assert!(pending.held.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_keyed_failed_handshake_holds_its_key_until_its_token_dies() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut server = bind(0x6153, &[], 4).await;
        let keyed = key(0x6154);
        let key_bytes = *keyed.as_bytes();
        let address = server.local_addr();
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        proxy.send_to(&first_close(0x6170), address).await.unwrap();

        let incoming = server
            .raw_endpoint()
            .accept()
            .await
            .expect("the endpoint stays open");
        let offer = server.offer().expect("a free pool offers");
        server
            .pending
            .push_keyed(park_keyed_handshake(incoming, offer, key_bytes), key_bytes);
        assert_eq!(server.pending.holds(key_bytes), 1, "the key is counted");
        assert!(!server.pending.none_running(), "the keyed handshake runs");

        let outcome = server.pending.next().await.expect("the failed handshake");
        let guard = outcome
            .token
            .upgrade()
            .expect("the token survives the drain");
        assert!(outcome.connection.is_err(), "the close fails the place");
        assert_eq!(
            outcome.held_key,
            Some(key_bytes),
            "the failure is counted under the carrier key"
        );
        assert_eq!(
            server.pending.holds(key_bytes),
            1,
            "draining keeps the key counted"
        );
        assert!(
            server.pending.none_running(),
            "nothing runs though a place is held"
        );
        assert_eq!(server.pending.len(), 1, "the drained place stays counted");
        drop(guard);
        tokio::time::timeout(Duration::from_secs(10), async {
            while outcome.token.strong_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("engine releases the token");
        assert_eq!(server.pending.holds(key_bytes), 0);
        assert_eq!(server.pending.len(), 0);
        assert!(server.pending.none_running());
        server.close().await;
    })
    .await
    .expect("keyed drain deadline");
}

/// Step 6 native TOTAL cap regression over real datagrams: more real first
/// datagrams than the transport's connection limit arrive within 1 s, every
/// dialing side closed by a rendered transport close the moment its first
/// datagram is on the wire, so each datagram's verdict depends only on how
/// many places are parked at its arrival — never on the order in which the
/// datagrams reach the endpoint. The retained load then costs the allowed
/// peer a Retry, and it still connects within 3 s.
#[tokio::test(flavor = "multi_thread")]
async fn real_first_datagrams_fill_the_parked_set_and_the_allowed_peer_still_connects() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let server_seed = 0x6151;
        let allowed_seed = 0x6152;
        let burst_seed = 0x6160u64;
        let mut server = bind(server_seed, &[key(allowed_seed)], 8).await;
        let cap = 8;
        let server_key = key(server_seed);
        let address = server.local_addr();
        // The transport's inbound headroom over one endpoint: the burst exceeds it.
        let attempts = 2 * cap + CONTROL_CONNECTIONS + 1;

        // One bound loopback socket carries the whole burst, from its own
        // address, so every verdict depends only on the arrival order.
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = bind(allowed_seed, &[], 1).await;

        // Every distinct datagram is a real QUIC v1 transport close, rendered
        // before the bounded burst starts.
        let dials: Vec<Vec<u8>> = (burst_seed..burst_seed + attempts as u64)
            .map(|id| {
                let datagram = first_close(id);
                assert_eq!(datagram.len(), 1200, "a padded datagram");
                datagram
            })
            .collect();
        assert_eq!(dials.len(), attempts);

        // The burst, bounded by 1 s. The parked half may only surface accept
        // errors; the rest of the burst then observes the Retry through the
        // proxy, selected against the accept side, because a datagram parks
        // only when the endpoint consumes it. No dial may ever complete.
        tokio::time::timeout(Duration::from_secs(1), async {
            let half = dials.len().min(cap.div_ceil(2));
            for datagram in &dials[..half] {
                proxy.send_to(datagram, address).await.unwrap();
                assert!(
                    server.accept_any().await.is_err(),
                    "the close only fails the place"
                );
                assert!(server.pending.none_running());
            }
            let mut packet = [0u8; 2048];
            for datagram in &dials[half..] {
                proxy.send_to(datagram, address).await.unwrap();
                let (size, _) = tokio::select! {
                    _ = server.accept_any() => {
                        panic!("unexpected handshake completion")
                    }
                    received = proxy.recv_from(&mut packet) => received.unwrap(),
                };
                assert!(is_retry(&packet[..size]), "the retained load is retried");
            }
        })
        .await
        .expect("the real first datagrams all arrive within 1 s");
        assert_eq!(
            server.pending.len(),
            cap.div_ceil(2),
            "unproven sources park up to half, and the total stays within the cap"
        );
        assert!(
            server.pending.held.is_empty(),
            "a silent source holds no proven place"
        );

        // The real allowed handshake, bounded by 3 s, through the counting relay.
        let (accepted, connected, retries) = tokio::time::timeout(
            Duration::from_secs(3),
            connect_counted(&mut server, &client, server_key),
        )
        .await
        .expect("the real allowed handshake deadline");
        assert_eq!(accepted.peer_id(), key(allowed_seed));
        assert_eq!(connected.peer_id(), key(server_seed));
        assert!(retries > 0, "the retained places cost the source a Retry");
        accepted.close();
        connected.close();

        // The retained places of the closed dials let go within 10 s.
        let release = tokio::time::timeout(Duration::from_secs(10), async {
            while server.pending.len() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(release.is_ok(), "the retained places release within 10 s");
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("burst deadline");
}

/// Renders one 1200-byte QUIC v1 Initial that carries a standard transport
/// close: a CONNECTION_CLOSE frame of a first flight under the Initial keys
/// that both sides derive from the destination connection ID, padded to the
/// minimum datagram size. The packet is built with the local packet and
/// header protection APIs of the pinned rustls, so the datagram decrypts like
/// a real first datagram of that connection.
fn first_close(id: u64) -> Vec<u8> {
    let dcid = id.to_be_bytes();
    let keys = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .quic_suite()
        .unwrap()
        .keys(&dcid, rustls::Side::Client, rustls::quic::Version::V1)
        .local;

    let mut header = vec![0xc3]; // long header, Initial, fixed bit set
    header.extend_from_slice(&1u32.to_be_bytes()); // QUIC v1
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(8);
    header.extend_from_slice(&[0u8; 8]); // a fixed source connection ID
    header.push(0); // the first flight carries no Retry token
    // The Length field covers the packet number, the payload and the tag; the
    // padded datagram always passes the one-byte varint range.
    let length = (0x4000u16 | (1200 - header.len() - 2) as u16).to_be_bytes();
    header.extend_from_slice(&length);
    header.extend_from_slice(&[0u8; 4]); // packet number 0, widest encoding

    let tag = keys.packet.tag_len();
    let mut payload = vec![0u8; 1200 - header.len() - tag];
    payload[0] = 0x1c; // CONNECTION_CLOSE: transport error 0, frame 0, no reason
    let returned = keys
        .packet
        .encrypt_in_place(0, &header, &mut payload)
        .unwrap();

    // Header protection over the packet number and the low bits of the first
    // byte, sampled from the encrypted payload past the packet number.
    let pn = header.len() - 4;
    let (prefix, pn_bytes) = header.split_at_mut(pn);
    keys.header
        .encrypt_in_place(
            &payload[..keys.header.sample_len()],
            &mut prefix[0],
            pn_bytes,
        )
        .unwrap();
    header.extend_from_slice(&payload);
    header.extend_from_slice(returned.as_ref());
    header
}
