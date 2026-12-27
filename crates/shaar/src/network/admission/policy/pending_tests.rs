use std::{net::SocketAddr, time::Duration};

use tokio::net::UdpSocket;

use super::*;
use crate::identity::{Identity, PeerKey};
use crate::network::{Accepted, Allowlist, Endpoint, Limits, Session};

const SERVER: u8 = 90;
const ALLOWED: u8 = 91;
/// The cap of these cases: half is 4 places, one proven source holds 2.
const CAP: usize = 8;

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PeerKey {
    PeerKey::of(&identity(seed))
}

async fn bind(seed: u8, allowed: &[PeerKey], sessions: usize) -> Endpoint {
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
async fn silent(seed: u8, server: SocketAddr) -> (Endpoint, UdpSocket) {
    let client = bind(seed, &[], 1).await;
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = [0u8; 2048];
    {
        let mut attempt = Box::pin(client.connect(key(SERVER), proxy.local_addr().unwrap()));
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
async fn silent_proven(seed: u8, server: SocketAddr) -> (Endpoint, UdpSocket) {
    let client = bind(seed, &[], 1).await;
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = [0u8; 2048];
    {
        let mut attempt = Box::pin(client.connect(key(SERVER), proxy.local_addr().unwrap()));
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
async fn connect_counted(server: &mut Endpoint, client: &Endpoint) -> (Session, Session, usize) {
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr();
    let through = proxy.local_addr().unwrap();
    let mut retries = 0;
    let both = async { tokio::join!(server.accept(), client.connect(key(SERVER), through)) };
    let (accepted, connected) = tokio::select! {
        both = both => both,
        () = relay(&proxy, address, &mut retries) => panic!("the relay never ends"),
    };
    (accepted.unwrap(), connected.unwrap(), retries)
}

#[test]
fn the_verdict_follows_the_places_and_the_proof_of_the_source() {
    let proven = |held| Source::Proven { held };
    for parked in 0..16 {
        assert_eq!(verdict(32, parked, Source::Unproven), Verdict::Park);
    }
    for parked in [16, 31, 32] {
        assert_eq!(verdict(32, parked, Source::Unproven), Verdict::Retry);
    }
    assert_eq!(verdict(32, 31, proven(7)), Verdict::Park);
    assert_eq!(verdict(32, 8, proven(8)), Verdict::Refuse);
    assert_eq!(verdict(32, 32, proven(0)), Verdict::Refuse);
    // A custom transport gets no Retry and has no per-source limit.
    assert_eq!(verdict(32, 31, Source::Other), Verdict::Park);
    assert_eq!(verdict(32, 32, Source::Other), Verdict::Refuse);
    assert_eq!(verdict(1, 0, Source::Unproven), Verdict::Park);
    assert_eq!(verdict(1, 0, proven(0)), Verdict::Park);
}

#[test]
fn one_source_never_holds_all_of_a_set_of_two_or_more() {
    assert_eq!(per_source(32), 8);
    assert_eq!(per_source(CAP), 2);
    assert_eq!(per_source(1), 1);
    for cap in 2..=32 {
        // Unproven places end at half, so these are all one address can reach.
        assert!(per_source(cap) < cap, "cap {cap}");
    }
}

#[test]
fn a_source_is_an_ipv4_address_or_an_ipv6_prefix_and_no_custom_address() {
    let ip = |text: &str| ip_source(&IncomingAddr::Ip(text.parse().unwrap()));
    assert_eq!(ip("192.0.2.1:1"), ip("192.0.2.1:2"));
    assert_ne!(ip("192.0.2.1:1"), ip("192.0.2.2:1"));
    assert_eq!(ip("[::ffff:192.0.2.1]:1"), ip("192.0.2.1:1"));
    assert_eq!(ip("[2001:db8:0:1::1]:1"), ip("[2001:db8:0:1:ffff::2]:2"));
    assert_ne!(ip("[2001:db8:0:1::1]:1"), ip("[2001:db8:0:2::1]:1"));
    let custom = iroh_base::CustomAddr::from_parts(1, &[7; 32]);
    assert_eq!(ip_source(&IncomingAddr::Custom(custom)), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retry_is_sent_only_from_half_of_the_places_upward() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(SERVER, &[key(ALLOWED)], CAP).await;
        let client = bind(ALLOWED, &[], 1).await;
        let (accepted, connected, retries) = connect_counted(&mut server, &client).await;
        assert_eq!(retries, 0, "an idle server costs no extra round trip");
        accepted.close();
        connected.close();

        let mut held = Vec::new();
        for seed in 100..104 {
            held.push(silent(seed, server.local_addr()).await);
        }
        drive(&mut server, Duration::from_millis(500)).await;
        assert_eq!(server.pending.len(), CAP / 2);
        // A new endpoint: the first one may hold a token that already proves its address.
        client.close().await;
        let client = bind(ALLOWED, &[], 1).await;
        let (accepted, connected, retries) = connect_counted(&mut server, &client).await;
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
            held.push(silent(seed, address).await);
        }
        drive(&mut server, Duration::from_millis(500)).await;
        for seed in 110..113 {
            let peer = tokio::select! {
                peer = silent_proven(seed, address) => peer,
                completed = async { server.accept_any().await } => {
                    panic!("no handshake completes here: {:?}", completed.err())
                }
            };
            held.push(peer);
            drive(&mut server, Duration::from_millis(300)).await;
        }
        assert_eq!(server.pending.len(), CAP / 2 + per_source(CAP));
        assert_eq!(server.pending.held.len(), per_source(CAP));
        while !server.pending.is_empty() {
            let completed: Result<Accepted, NetworkError> = server.accept_any().await;
            assert!(completed.is_err(), "a silent peer never completes");
        }
        assert!(server.pending.held.is_empty());
        drop(held);
        server.close().await;
    })
    .await
    .expect("per-source limit deadline");
}

#[test]
fn an_answer_covers_its_own_attempt_until_enough_newer_ones() {
    let id = |byte: u8| [byte; 21];
    let mut answered = Answered::new();
    assert_eq!(answered.covers(id(0), false), None);
    answered.note(id(1), Answer::Refused);
    answered.note(id(2), Answer::Retried);
    for proven in [false, true] {
        assert_eq!(answered.covers(id(1), proven), Some(Answer::Refused));
        assert_eq!(answered.covers(id(3), proven), None);
    }
    assert_eq!(answered.covers(id(2), false), Some(Answer::Retried));
    // The peer followed the Retry: its attempt is a new one, unless it was refused after that.
    assert_eq!(answered.covers(id(2), true), None);
    answered.note(id(2), Answer::Refused);
    assert_eq!(answered.covers(id(2), true), Some(Answer::Refused));
    for _ in 0..Answered::KEPT {
        answered.note(id(9), Answer::Refused);
    }
    assert_eq!(answered.covers(id(1), false), None);
    assert_eq!(answered.covers(id(2), true), None);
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
        for seed in 120..120 + (CAP / 2) as u8 {
            held.push(silent(seed, address).await);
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
        assert!(server.pending.is_empty());

        let (accepted, connected) =
            tokio::join!(server.accept(), next.connect(key(SERVER), address));
        assert_eq!(accepted.unwrap().peer_id(), key(ALLOWED + 1));
        drop(connected.unwrap());
        tokio::join!(server.close(), first.close(), next.close());
    })
    .await
    .expect("late half deadline");
}

/// A Wide two-byte test seed: unique identities under one `F3` family tag.
fn wide(tag: u8) -> Identity {
    let mut bytes = [0; 32];
    bytes[..2].copy_from_slice(&[0xF3, tag]);
    Identity::from_seed(bytes)
}

fn wide_key(tag: u8) -> PeerKey {
    PeerKey::of(&wide(tag))
}

async fn bind_wide(tag: u8, allowed: &[PeerKey], sessions: usize) -> Endpoint {
    Endpoint::bind(
        &wide(tag),
        "127.0.0.1:0".parse().unwrap(),
        Allowlist::new(allowed).unwrap(),
        Limits::new(sessions).unwrap(),
    )
    .await
    .expect("bind SDK endpoint")
}

/// Observation only, on the real accept path: with the endpoint's single
/// session slot held by an actual `try_admit` of the same module, ordinary
/// capacity refusals of unique legitimate dials — each a real dial through
/// the production client over its own relay, cut to its one first datagram —
/// leave a bounded, ring-shaped answer history in the production pending
/// object that a lookup answers. No packets are crafted and no production
/// code is touched — the child test module reads the private state of its
/// own module.
#[tokio::test(flavor = "multi_thread")]
async fn the_answer_history_of_a_real_endpoint_stays_bounded_and_lookupable() {
    tokio::time::timeout(Duration::from_secs(120), async {
        assert_eq!(Answered::KEPT, 64);
        // One real client identity per dial, all under the same Wide `F3`
        // family; a reused endpoint against the same synthetic remote could
        // trip the outstanding-connection cap, so each dial binds fresh.
        let client_keys: Vec<PeerKey> = (0..=Answered::KEPT)
            .map(|round| wide_key(0x02 + round as u8))
            .collect();
        let mut server = bind_wide(0x01, &client_keys, 1).await;
        let address = server.local_addr();

        // Hold the endpoint's single session slot by its real admission pool.
        let held_slot = server.slots.try_admit().expect("the only slot is free");

        let mut seen: Vec<[u8; 21]> = Vec::new();
        for round in 0..=Answered::KEPT {
            // One genuine dial through the production client, over its own
            // relay; wait for the first legitimate packet of the flight.
            let client = bind_wide(0x02 + round as u8, &[], 1).await;
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut attempt = Box::pin(client.connect(wide_key(0x01), relay.local_addr().unwrap()));
            let mut packet = [0u8; 2048];
            let (size, from) = tokio::select! {
                result = &mut attempt => {
                    panic!("a dial never completes against a silent server: {result:?}")
                }
                received = relay.recv_from(&mut packet) => received.unwrap(),
            };
            assert_ne!(from, address, "the server answered before any request");
            drop(attempt);
            // Send that one datagram once; never forward any response back.
            relay.send_to(&packet[..size], address).await.unwrap();
            let refused: Result<Session, NetworkError> = server.accept().await;
            assert!(
                matches!(refused, Err(NetworkError::Capacity)),
                "the held slot refuses the dial"
            );

            // The freshly recorded answer sits at the position `next` passed.
            let answered = &server.pending.answered;
            let slot = (answered.next + Answered::KEPT - 1) % Answered::KEPT;
            let (id, answer) = answered.last[slot].expect("the refusal was recorded");
            assert_eq!(answer, Answer::Refused);
            assert_eq!(
                slot,
                round % Answered::KEPT,
                "one answer per dial, in order"
            );
            assert!(!seen.contains(&id), "every dial carries its own attempt id");
            seen.push(id);
            if round + 1 == Answered::KEPT {
                // The ring is full and has not rolled over yet: the very
                // first answer is still retained.
                assert_eq!(answered.last[0].map(|(kept, _)| kept), Some(seen[0]));
            }
            drop(relay);
            client.close().await;
        }
        assert_eq!(seen.len(), Answered::KEPT + 1);

        // The last answer rolled over the oldest one: it is forgotten, ...
        let answered = &server.pending.answered;
        assert_eq!(
            answered.covers(seen[0], false),
            None,
            "the oldest rolled over"
        );
        // ... while its next-oldest neighbor and the newest stay lookupable.
        assert_eq!(answered.covers(seen[1], false), Some(Answer::Refused));
        assert_eq!(
            answered.covers(seen[Answered::KEPT], false),
            Some(Answer::Refused)
        );

        drop(held_slot);
        server.close().await;
    })
    .await
    .expect("answer-history deadline");
}
