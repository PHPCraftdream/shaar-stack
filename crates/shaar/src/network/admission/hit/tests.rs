//! Contract of the hit endpoint (leaf BDAY-2b): a session over loopback sockets that carries a
//! stream both ways on the custom path, the allowlist and the source checks, the admission pool,
//! the direct-path marker of the session, and the release of the socket. Real iroh endpoints and
//! real UDP sockets, no model.

use std::future::Future as _;
use std::net::SocketAddr;

use iroh::endpoint::PathStats;
use tokio::net::UdpSocket;

use super::handover::{Direction, Handover, HitSink};
use super::*;

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PeerKey {
    PeerKey::from_iroh(identity(seed).transport_key().public())
}

fn never(_: &[u8]) -> bool {
    false
}

fn pool(sessions: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(sessions))
}

async fn bind(seed: u8, allowed: &[PeerKey], slots: Arc<Semaphore>) -> HitEndpoint {
    HitEndpoint::bind(
        &identity(seed),
        Allowlist::new(allowed).unwrap(),
        Limits::new(2).unwrap(),
        slots,
    )
    .await
    .unwrap()
}

async fn socket() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(address) = socket.local_addr().unwrap() else {
        unreachable!("bound to an IPv4 address");
    };
    (socket, address)
}

/// Two endpoints that allow each other, attached to each other's loopback socket.
struct Pair {
    client: HitEndpoint,
    server: HitEndpoint,
    client_slots: Arc<Semaphore>,
    server_address: SocketAddrV4,
}

async fn pair() -> Pair {
    let (client_slots, server_slots) = (pool(2), pool(2));
    let mut client = bind(0xC1, &[key(0xC2)], client_slots.clone()).await;
    let mut server = bind(0xC2, &[key(0xC1)], server_slots).await;
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    client.attach(client_socket, server_address, never).unwrap();
    server.attach(server_socket, client_address, never).unwrap();
    Pair {
        client,
        server,
        client_slots,
        server_address,
    }
}

async fn open(pair: &Pair) -> (Session, Session) {
    let (connected, accepted) = tokio::join!(pair.client.connect(key(0xC2)), pair.server.accept());
    (connected.unwrap(), accepted.unwrap())
}

/// One request and its echo over one bidirectional stream, from `a` to `b`.
async fn echo(a: &Session, b: &Session) {
    let payload: Vec<u8> = (0..8 * 1024)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let asking = async {
        let (mut send, mut receive) = a.connection.open_bi().await.unwrap();
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
        receive.read_to_end(16 * 1024).await.unwrap()
    };
    let answering = async {
        let (mut send, mut receive) = b.connection.accept_bi().await.unwrap();
        let got = receive.read_to_end(16 * 1024).await.unwrap();
        send.write_all(&got).await.unwrap();
        send.finish().unwrap();
        got
    };
    let (echoed, got) = tokio::join!(asking, answering);
    assert_eq!(got, payload);
    assert_eq!(echoed, payload);
}

fn stats_of(session: &Session) -> Vec<(TransportAddr, PathStats)> {
    session
        .connection
        .paths()
        .iter()
        .map(|path| (path.remote_addr().clone(), path.stats()))
        .collect()
}

#[tokio::test]
async fn two_hit_endpoints_open_sessions_and_carry_a_stream_both_ways_on_the_custom_path() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let pair = pair().await;
        let (connected, accepted) = open(&pair).await;
        assert_eq!(connected.peer_id(), pair.server.id());
        assert_eq!(accepted.peer_id(), pair.client.id());
        echo(&connected, &accepted).await;
        // The one path of the session is the custom path of the hit peer, and
        // it carried the stream.
        let paths = stats_of(&connected);
        assert!(!paths.is_empty());
        for (remote, stats) in &paths {
            assert_eq!(
                remote,
                &TransportAddr::Custom(hit_custom_addr(pair.server_address))
            );
            assert!(stats.frame_tx.stream > 0 && stats.frame_rx.stream > 0);
        }
        drop((connected, accepted));
        pair.client.close().await;
        // Closing a hit endpoint leaves the admission pool of the main endpoints open and full.
        assert!(!pair.client_slots.is_closed());
        pair.server.close().await;
    })
    .await
    .expect("hit endpoint lifecycle deadline");
}

#[tokio::test]
async fn a_hit_session_counts_its_custom_path_as_direct_and_loses_it_with_the_connection() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let pair = pair().await;
        let (connected, accepted) = open(&pair).await;
        tokio::time::timeout(Duration::from_secs(5), connected.native_ready())
            .await
            .expect("a hit session is ready at once")
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), connected.native_lost())
                .await
                .is_err(),
            "a live hit session is not lost"
        );
        drop(connected);
        tokio::time::timeout(Duration::from_secs(10), accepted.native_lost())
            .await
            .expect("the loss is seen when the peer closes");
        pair.client.close().await;
        pair.server.close().await;
    })
    .await
    .expect("direct path deadline");
}

#[tokio::test]
async fn without_the_marker_a_custom_path_is_not_a_direct_path() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let pair = pair().await;
        let (mut connected, accepted) = open(&pair).await;
        connected.direct_custom = false;
        assert!(
            tokio::time::timeout(Duration::from_millis(500), connected.native_ready())
                .await
                .is_err(),
            "an ordinary session must not count a custom path"
        );
        // Without the marker the same live connection reads as already lost.
        tokio::time::timeout(Duration::from_secs(5), connected.native_lost())
            .await
            .expect("no eligible path, so the path is lost");
        drop((connected, accepted));
        pair.client.close().await;
        pair.server.close().await;
    })
    .await
    .expect("marker deadline");
}

#[tokio::test]
async fn a_peer_off_the_allowlist_is_refused_on_both_sides() {
    tokio::time::timeout(Duration::from_secs(30), async {
        // The dialer refuses a key it does not allow before anything is sent.
        let mut dialer = bind(0xC1, &[key(0xC9)], pool(2)).await;
        let (socket_a, _) = socket().await;
        let (_, address_b) = socket().await;
        dialer.attach(socket_a, address_b, never).unwrap();
        assert!(matches!(
            dialer.connect(key(0xC2)).await,
            Err(NetworkError::AccessDenied)
        ));
        dialer.close().await;
        // The acceptor closes a handshake of a key it does not allow, with the access-denied code.
        let mut client = bind(0xC1, &[key(0xC2)], pool(2)).await;
        let mut server = bind(0xC2, &[key(0xC9)], pool(2)).await;
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        client.attach(client_socket, server_address, never).unwrap();
        server.attach(server_socket, client_address, never).unwrap();
        let (connected, accepted) = tokio::join!(client.connect(key(0xC2)), server.accept());
        assert!(matches!(accepted, Err(NetworkError::AccessDenied)));
        match connected {
            Err(NetworkError::AccessDenied) => {}
            Ok(session) => {
                let closed = tokio::time::timeout(Duration::from_secs(5), session.closed()).await;
                assert!(matches!(closed, Ok(NetworkError::AccessDenied)));
            }
            Err(other) => panic!("unexpected dial result: {other:?}"),
        }
        client.close().await;
        server.close().await;
    })
    .await
    .expect("allowlist deadline");
}

#[tokio::test]
async fn a_source_other_than_the_hit_peer_never_gets_a_session() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(0xC2, &[key(0xC1), key(0xC3)], pool(2)).await;
        let (server_socket, server_address) = socket().await;
        let (_client_socket, client_address) = socket().await;
        server.attach(server_socket, client_address, never).unwrap();
        // A stranger with an allowed key dials the server's address from another socket.
        let mut stranger = bind(0xC3, &[key(0xC2)], pool(2)).await;
        let (stranger_socket, _) = socket().await;
        stranger
            .attach(stranger_socket, server_address, never)
            .unwrap();
        let attempt =
            tokio::time::timeout(Duration::from_secs(3), stranger.connect(key(0xC2))).await;
        assert!(attempt.is_err(), "the stranger got no answer");
        let accepted = tokio::time::timeout(Duration::from_secs(1), server.accept()).await;
        assert!(accepted.is_err(), "the server saw no handshake");
        stranger.close().await;
        server.close().await;
    })
    .await
    .expect("stranger deadline");
}

#[tokio::test]
async fn the_shared_pool_bounds_both_sides_and_is_not_closed_by_a_hit_endpoint() {
    tokio::time::timeout(Duration::from_secs(30), async {
        // A dialer with no free slot ends at once with the capacity error.
        let slots = pool(0);
        let mut dialer = bind(0xC1, &[key(0xC2)], slots.clone()).await;
        let (socket_a, _) = socket().await;
        let (_, address_b) = socket().await;
        dialer.attach(socket_a, address_b, never).unwrap();
        assert!(matches!(
            dialer.connect(key(0xC2)).await,
            Err(NetworkError::Capacity)
        ));
        dialer.close().await;
        assert!(!slots.is_closed());
        // An acceptor with no free slot refuses the handshake; the dialer gets an error.
        let mut client = bind(0xC1, &[key(0xC2)], pool(2)).await;
        let mut server = bind(0xC2, &[key(0xC1)], pool(0)).await;
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        client.attach(client_socket, server_address, never).unwrap();
        server.attach(server_socket, client_address, never).unwrap();
        let (connected, accepted) = tokio::join!(client.connect(key(0xC2)), server.accept());
        assert!(matches!(accepted, Err(NetworkError::Capacity)));
        // The dial may lose the race with the server's refusal before TLS returns, or complete
        // TLS and then be closed: a terminal refusal error, or a peer-closed session, both count.
        match connected {
            Err(_) => {}
            Ok(session) => {
                let closed = tokio::time::timeout(Duration::from_secs(5), session.closed()).await;
                assert!(matches!(closed, Ok(NetworkError::Closed)));
            }
        }
        client.close().await;
        server.close().await;
    })
    .await
    .expect("pool deadline");
}

#[tokio::test]
async fn attach_rules_one_socket_once_and_no_dial_before_it() {
    let mut endpoint = bind(0xC1, &[key(0xC2)], pool(2)).await;
    // Nothing attached: no usable address to dial.
    assert!(matches!(
        endpoint.connect(key(0xC2)).await,
        Err(NetworkError::InvalidAddress)
    ));
    let (first, first_address) = socket().await;
    let (_, peer) = socket().await;
    endpoint.attach(first, peer, never).unwrap();
    // One hit peer per endpoint: a second attach is refused and the first stays.
    let (second, _) = socket().await;
    assert!(matches!(
        endpoint.attach(second, peer, never),
        Err(NetworkError::InvalidAddress)
    ));
    // An IPv6 socket is refused where the host has IPv6 loopback at all.
    if let Ok(v6) = UdpSocket::bind("[::1]:0").await {
        let mut fresh = bind(0xC3, &[key(0xC2)], pool(2)).await;
        assert!(matches!(
            fresh.attach(v6, peer, never),
            Err(NetworkError::InvalidAddress)
        ));
        fresh.close().await;
    }
    endpoint.close().await;
    // The first socket was released with the endpoint.
    let rebound = UdpSocket::bind(first_address).await;
    assert!(rebound.is_ok(), "the attached socket was not released");
}

#[tokio::test]
async fn a_background_close_lets_go_of_the_socket_before_anything_yields() {
    let mut endpoint = bind(0xC1, &[key(0xC2)], pool(2)).await;
    let (kept, _) = socket().await;
    let (_other, peer) = socket().await;
    let kept = Arc::new(kept);
    endpoint
        .attach_shared(Arc::clone(&kept), peer, never)
        .unwrap();
    let handle = endpoint.handle.clone();
    assert!(handle.is_attached());
    endpoint.close_in_background();
    // The close task has not run yet on this runtime: the socket is free all the same, so that a
    // new endpoint over it never shares it with this one.
    assert!(!handle.is_attached());
    assert_eq!(Arc::strong_count(&kept), 1);
}

/// Seeds of the two binding tests only (iroh-only identities, no transport claim): server 0xC4,
/// allowed peer 0xC5, allowed-but-wrong 0xC6; cancellation server 0xC7, dialer 0xC8.
fn handover_of(seed: u8, allowed: &[u8], slots: Arc<Semaphore>) -> Handover {
    let allowed: Vec<_> = allowed.iter().map(|seed| key(*seed).to_iroh()).collect();
    Handover::new(&identity(seed), &allowed, Limits::new(2).unwrap(), slots)
}

/// Drives a rejected dial to a terminal outcome: an error, or a dial-side session that is closed
/// locally after the server returned its terminal refusal.
async fn rejected_dial(dialed: Result<Session, NetworkError>) {
    match dialed {
        Err(_) => {}
        Ok(session) => session.close(),
    }
}

/// Two allowed keys, one expected (leaf BDAY-2c-1 binding): a wrong key during the hit accept and
/// a wrong key during the server resume each end at the terminal mismatch, and the matching peer
/// then succeeds both ways with an exact stream echo.
#[tokio::test]
async fn hit_accept_and_resume_reject_a_different_allowed_key() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let slots = pool(4);
        let mut server = bind(0xC4, &[key(0xC5), key(0xC6)], slots.clone()).await;
        let (dialer_socket, dialer_address) = socket().await;
        let dialer_socket = Arc::new(dialer_socket);
        let (server_socket, server_address) = socket().await;
        server.attach(server_socket, dialer_address, never).unwrap();
        // The wrong key is otherwise allowed: only the accept binding refuses it.
        let wrong_dialer = handover_of(0xC6, &[0xC4], Arc::clone(&slots));
        let (accepted, dialed) = tokio::join!(
            server.accept_expected(key(0xC5)),
            wrong_dialer.open_shared(
                Arc::clone(&dialer_socket),
                server_address,
                Direction::Dial(key(0xC4).to_iroh()),
                Duration::from_secs(15),
            ),
        );
        assert!(
            matches!(accepted, Err(NetworkError::PeerMismatch)),
            "the accept bound to one key refuses another allowed key"
        );
        rejected_dial(dialed.0).await;
        // The matching peer is accepted and carries the exact echo.
        let good_dialer = handover_of(0xC5, &[0xC4], Arc::clone(&slots));
        let (accepted, dialed) = tokio::join!(
            server.accept_expected(key(0xC5)),
            good_dialer.open_shared(
                Arc::clone(&dialer_socket),
                server_address,
                Direction::Dial(key(0xC4).to_iroh()),
                Duration::from_secs(15),
            ),
        );
        let server_session = accepted.expect("the matching key is accepted");
        let client_session = dialed.0.expect("the matching dial opens");
        // The production resume binding is the shared constructor applied to the accepted
        // session's own peer: it names exactly the peer that was accepted, never another
        // allowlisted one.
        assert!(
            matches!(
                Direction::resume_of(server_session.peer_id()),
                Direction::AcceptExpected(peer) if peer == key(0xC5).to_iroh()
            ),
            "the production resume binding names exactly the accepted peer"
        );
        echo(&client_session, &server_session).await;
        drop((client_session, server_session));
        // The resume keeps the socket and the peer; the accept binding stays with the session.
        let wrong_resume = server
            .resume(Arc::new(handover_of(
                0xC4,
                &[0xC5, 0xC6],
                Arc::clone(&slots),
            )))
            .expect("the server keeps its hit socket for a resume");
        let good_resume = server
            .resume(Arc::new(handover_of(
                0xC4,
                &[0xC5, 0xC6],
                Arc::clone(&slots),
            )))
            .expect("the server keeps its hit socket for a resume");
        server.close().await;
        // A wrong key during the server resume ends at the same terminal mismatch.
        let wrong_resume_dialer = handover_of(0xC6, &[0xC4], Arc::clone(&slots));
        let (resumed, dialed) = tokio::join!(
            wrong_resume.open(Direction::resume_of(key(0xC5)), Duration::from_secs(15),),
            wrong_resume_dialer.open_shared(
                Arc::clone(&dialer_socket),
                server_address,
                Direction::Dial(key(0xC4).to_iroh()),
                Duration::from_secs(15),
            ),
        );
        assert!(
            matches!(resumed, Err("peer-mismatch")),
            "the resume accept bound to one key refuses another allowed key"
        );
        rejected_dial(dialed.0).await;
        // The matching resume then completes and carries the exact echo again.
        let good_resume_dialer = handover_of(0xC5, &[0xC4], slots);
        let (resumed, dialed) = tokio::join!(
            good_resume.open(Direction::resume_of(key(0xC5)), Duration::from_secs(15),),
            good_resume_dialer.open_shared(
                dialer_socket,
                server_address,
                Direction::Dial(key(0xC4).to_iroh()),
                Duration::from_secs(15),
            ),
        );
        let server_session = resumed.expect("the matching resume completes");
        let client_session = dialed.0.expect("the matching resume dial opens");
        echo(&client_session, &server_session).await;
        drop((client_session, server_session));
    })
    .await
    .expect("binding deadline");
}

/// A cancelled Server-side outbound hit dial (leaf BDAY-2c-1 cancel safety): the admission
/// permit the pending dial holds returns to the pool, nothing is delivered, and a valid
/// replacement is then admitted and echoes exactly.
#[tokio::test]
async fn cancelled_hit_admission_returns_the_slot_without_delivery() {
    tokio::time::timeout(Duration::from_secs(30), async {
        // Server-side outbound hit dial: the dialing HitEndpoint (identity C8, allowed C7) is the
        // Server's outbound path and dials through the tested admission pool `slots` — the one
        // permit whose return on cancellation is proven below. The remote accepting endpoint
        // (identity C7, allowed C8) carries a separate `remote_slots` pool, so the later accept
        // proves genuinely that no session was delivered (not vacuously a capacity refusal).
        let slots = pool(1);
        let (dialer_socket, dialer_address) = socket().await;
        let dialer_socket = Arc::new(dialer_socket);
        let remote_slots = pool(1);
        let mut remote = bind(0xC7, &[key(0xC8)], Arc::clone(&remote_slots)).await;
        let (remote_socket, remote_address) = socket().await;
        remote.attach(remote_socket, dialer_address, never).unwrap();
        let mut dialer = bind(0xC8, &[key(0xC7)], Arc::clone(&slots)).await;
        dialer
            .attach_shared(dialer_socket.clone(), remote_address, never)
            .unwrap();
        // A controlled pending handshake: polled BY HAND, one step at a time and never to
        // completion, until its QUIC Initial is on the wire; the accept side stays idle, so the
        // handshake itself must stay pending (a completion is a failure, not a stage).
        // The pinned dial future borrows `dialer`: it lives only inside this block, so the
        // borrow ends before the endpoint close below.
        {
            let mut pending = std::pin::pin!(dialer.connect(key(0xC7)));
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if dialer.counts().sent > 0 {
                        break;
                    }
                    let step = std::future::poll_fn(|cx| match pending.as_mut().poll(cx) {
                        std::task::Poll::Ready(_) => std::task::Poll::Ready(true),
                        std::task::Poll::Pending => std::task::Poll::Ready(false),
                    })
                    .await;
                    assert!(!step, "the dial completed without an acceptor");
                    // One yield per step keeps the timer and the endpoint
                    // driver live between polls.
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the pending dial sends its QUIC Initial");
            assert_eq!(
                slots.available_permits(),
                0,
                "the pending Server outbound dial holds the admission pool's last slot"
            );
            // Leaving the block drops the pinned dial: cancellation releases its owned permit,
            // and the accept side delivered nothing.
        }
        assert_eq!(
            slots.available_permits(),
            1,
            "cancellation returns the admission slot"
        );
        // Nothing was delivered: the oracle cancels the LOCAL `HitSink::deliver`
        // future itself while its real handover dial is pending. Progress of the
        // dial is observed before the drop: the remote acceptor keeps every
        // datagram out of QUIC (`never`), so the dial's QUIC Initial registers in
        // the dropped count of the remote hit socket the moment it is on the wire.
        // The same sink's own receiver then shows that no session was delivered
        // (a session reaches it only after a completed handover). No claim is
        // made about the remote side after the dial endpoint is shut down.
        let (probe_socket, _) = socket().await;
        let (sink, mut sink_rx) = HitSink::channel(handover_of(0xC8, &[0xC7], Arc::clone(&slots)));
        {
            let mut deliver = std::pin::pin!(sink.deliver(
                probe_socket,
                remote_address,
                Direction::Dial(key(0xC7).to_iroh()),
            ));
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if remote.counts().dropped > 0 {
                        break;
                    }
                    let step = std::future::poll_fn(|cx| match deliver.as_mut().poll(cx) {
                        std::task::Poll::Ready(outcome) => {
                            std::task::Poll::Ready(Err::<(), _>(outcome))
                        }
                        std::task::Poll::Pending => std::task::Poll::Ready(Ok(())),
                    })
                    .await;
                    assert!(step.is_ok(), "the deliver future ended before cancellation");
                    // One yield per step keeps the timer and the endpoint driver live.
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the pending deliver sends its QUIC Initial");
            assert_eq!(
                slots.available_permits(),
                0,
                "the pending Server outbound dial holds the admission pool's last slot"
            );
            // Leaving the block drops the pinned deliver: the cancellation of the
            // real handover releases its owned permit and delivers nothing.
        }
        assert_eq!(
            slots.available_permits(),
            1,
            "cancellation returns the admission slot"
        );
        assert!(
            sink_rx.try_recv().is_err(),
            "the cancelled deliver handed no session to its own receiver"
        );
        // Only after the probe: the dial side is closed, then the remote acceptor, so a pending
        // remote Initial cannot connect later; the replacement stage below gets a fresh acceptor
        // over the same pools.
        dialer.close().await;
        remote.close().await;
        // A valid replacement delivered through the SAME sink is admitted and echoes
        // exactly: the sink's handover dials over the shared `slots` pool, the fresh
        // remote acceptor draws from `remote_slots`.
        let mut remote = bind(0xC7, &[key(0xC8)], Arc::clone(&remote_slots)).await;
        let (remote_socket, replacement_remote_address) = socket().await;
        let (replacement_socket, replacement_local_address) = socket().await;
        // Attach the remote acceptor to the REPLACEMENT socket's actual local
        // address: the sink's handover dials from the fresh ephemeral socket, so
        // the expected peer source is that address, not the cancelled dialer's.
        remote
            .attach(remote_socket, replacement_local_address, never)
            .unwrap();
        let (delivered, accepted) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(
                sink.deliver(
                    replacement_socket,
                    replacement_remote_address,
                    Direction::Dial(key(0xC7).to_iroh()),
                ),
                remote.accept(),
            )
        })
        .await
        .expect("the replacement handover completes in time");
        assert!(
            delivered,
            "the replacement is delivered through the same sink"
        );
        let server_session = accepted.expect("the replacement is admitted");
        let client = sink_rx
            .recv()
            .await
            .expect("the replacement session reaches the sink receiver");
        echo(&client, &server_session).await;
        drop((client, server_session));
        remote.close().await;
    })
    .await
    .expect("cancellation deadline");
}

/// Late saturation (finding 2): the preflight passes on a pool with one free permit, the peer is
/// TLS-authenticated and allowlisted, the pool saturates before the definitive `admit()`, and the
/// accept must end at `Capacity` while the dialer sees its handshake closed with the plain
/// closed code (2) — never the access-denied code (1). The gate is per-endpoint, so parallel
/// tests are unaffected; the parked accept holds no permit while paused.
#[tokio::test]
async fn late_saturation_after_authentication_closes_with_the_closed_code() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let server_slots = pool(1);
        let mut server = bind(0xC2, &[key(0xC1)], Arc::clone(&server_slots)).await;
        let mut client = bind(0xC1, &[key(0xC2)], pool(1)).await;
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        client.attach(client_socket, server_address, never).unwrap();
        server.attach(server_socket, client_address, never).unwrap();
        let gate = AcceptGate::armed();
        server.gate = Some(gate.clone());
        let accepting = tokio::spawn(async move {
            let accepted = server.accept().await;
            (accepted, server)
        });
        // The dialing task reports readiness the moment `connect()` returns, so the main task can
        // order itself against the dial before touching the pool.
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let dialing = tokio::spawn(async move {
            let dialed = client.connect(key(0xC2)).await;
            ready_tx
                .send(matches!(&dialed, Ok(_)))
                .expect("the readiness signal is awaited");
            (dialed, client)
        });
        // The accept side reached the gate: preflight passed read-only with the permit intact.
        tokio::time::timeout(Duration::from_secs(5), gate.arrived.notified())
            .await
            .expect("the accept reached the gate after authentication");
        // The dial has fully returned before any permit moves: the client task cannot still be
        // unpolled when the gate is released.
        let ready = tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .expect("the dialing task reported readiness")
            .expect("the readiness signal is not dropped");
        assert!(
            ready,
            "the dial must have completed with Ok(Session) before the gate is released"
        );
        assert_eq!(
            server_slots.available_permits(),
            1,
            "the preflight took no permit"
        );
        // Saturate the pool while the authenticated handshake is parked, then resume.
        let _permit = server_slots
            .clone()
            .try_acquire_owned()
            .expect("the last permit is free before the definitive admit");
        gate.release();
        let (accepted, server) = accepting.await.expect("the accept task did not panic");
        let (dialed, client) = dialing.await.expect("the dial task did not panic");
        assert!(
            matches!(accepted, Err(NetworkError::Capacity)),
            "the saturated definitive admit must end at Capacity: {accepted:?}"
        );
        let client_session = dialed.expect("the dial completed before the server's late close");
        let closed =
            tokio::time::timeout(Duration::from_secs(5), client_session.closed()).await;
        assert!(
            matches!(closed, Ok(NetworkError::Closed)),
            "a late-saturated handshake closes with the closed code, never access-denied: {closed:?}"
        );
        client.close().await;
        server.close().await;
    })
    .await
    .expect("late saturation deadline");
}
