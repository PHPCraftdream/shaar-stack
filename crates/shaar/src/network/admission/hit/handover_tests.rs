//! Contract of the handover step (leaf BDAY-2c-1): two devices that hit each other get sessions
//! that carry a stream both ways although the trial's own datagrams keep arriving, the sessions
//! own their endpoints and sockets, the pool is the role's, an idle session stays alive, and a
//! handshake that never comes ends with the socket released. Real iroh endpoints and loopback UDP
//! sockets, no model.

use std::net::SocketAddr;

use iroh_base::PublicKey;
use tokio::net::UdpSocket;

use super::handover::{Direction, Handover, HitSink};
use super::*;
use crate::network::AdmissionSlots;
use crate::network::signaling::spray::{Mark, datagram, is_datagram};

const TOKEN: [u8; 16] = [7; 16];

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PublicKey {
    identity(seed).transport_key().public()
}

fn handover(seed: u8, allowed: u8, slots: AdmissionSlots) -> Handover {
    Handover::new(
        &identity(seed),
        &[key(allowed)],
        Limits::new(2).unwrap(),
        slots,
    )
}

async fn socket() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(address) = socket.local_addr().unwrap() else {
        unreachable!("bound to an IPv4 address");
    };
    (socket, address)
}

/// A socket for the handover and a clone of the same OS socket that only sends, so that the
/// trial's datagrams can keep arriving from the address the peer knows.
fn with_injector(socket: UdpSocket) -> (UdpSocket, std::net::UdpSocket) {
    let plain = socket.into_std().unwrap();
    let injector = plain.try_clone().unwrap();
    (UdpSocket::from_std(plain).unwrap(), injector)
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

struct Opened {
    client: Session,
    server: Session,
    client_slots: AdmissionSlots,
    client_address: SocketAddrV4,
}

/// The two ends of a hit: the dial side with `key(0xD2)` as its peer, the accept side with
/// `key(0xD1)` allowed, while each side's injector sends datagrams of the trial to the other.
async fn open_pair(settings: crate::ConnectionSettings) -> Opened {
    let (client_slots, server_slots) = (AdmissionSlots::of(2), AdmissionSlots::of(2));
    let client = handover(0xD1, 0xD2, client_slots.clone()).with_settings(settings);
    let server = handover(0xD2, 0xD1, server_slots).with_settings(settings);
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    let (client_socket, client_injector) = with_injector(client_socket);
    let (server_socket, server_injector) = with_injector(server_socket);
    let noise = tokio::spawn(async move {
        for mark in [Mark::Probe, Mark::Ack].into_iter().cycle().take(100) {
            let bytes = datagram(&TOKEN, mark);
            let _ = client_injector.send_to(&bytes, server_address);
            let _ = server_injector.send_to(&bytes, client_address);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let window = Duration::from_secs(15);
    let (dialed, accepted) = tokio::join!(
        client.open(
            client_socket,
            server_address,
            Direction::Dial(key(0xD2)),
            window
        ),
        server.open(server_socket, client_address, Direction::Accept, window),
    );
    noise.abort();
    Opened {
        client: dialed.unwrap(),
        server: accepted.unwrap(),
        client_slots,
        client_address,
    }
}

#[tokio::test]
async fn configured_transport_settings_reach_both_bound_hit_endpoints() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let settings = crate::ConnectionSettings {
            check_interval_ms: 2_500,
            path_idle_ms: 6_000,
            idle_ms: 9_000,
            ..crate::ConnectionSettings::default()
        };
        assert!(settings.validate(false).is_ok());
        let opened = open_pair(settings).await;
        assert_eq!(opened.client.peer_id(), PeerKey::from_iroh(key(0xD2)));
        assert_eq!(opened.server.peer_id(), PeerKey::from_iroh(key(0xD1)));
        for session in [&opened.client, &opened.server] {
            let endpoint = session.owner.as_ref().expect("hit endpoint owns session");
            assert!(
                endpoint
                    .transport_debug
                    .split(", ")
                    .any(|field| field == "default_path_keep_alive_interval: Some(2.5s)"),
                "{}",
                endpoint.transport_debug
            );
            assert!(
                endpoint
                    .transport_debug
                    .split(", ")
                    .any(|field| field == "default_path_max_idle_timeout: Some(6s)"),
                "{}",
                endpoint.transport_debug
            );
            assert!(
                endpoint
                    .transport_debug
                    .split(", ")
                    .any(|field| field == "max_idle_timeout: Some(9000)"),
                "{}",
                endpoint.transport_debug
            );
            assert!(
                endpoint
                    .transport_debug
                    .split(", ")
                    .any(|field| field == "keep_alive_interval: Some(2.5s)"),
                "{}",
                endpoint.transport_debug
            );
        }
        echo(&opened.client, &opened.server).await;
    })
    .await
    .expect("configured hit handover deadline");
}

#[tokio::test]
async fn two_hits_become_sessions_that_carry_a_stream_while_the_trial_datagrams_keep_coming() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let opened = open_pair(crate::ConnectionSettings::default()).await;
        assert_eq!(opened.client.peer_id(), PeerKey::from_iroh(key(0xD2)));
        assert_eq!(opened.server.peer_id(), PeerKey::from_iroh(key(0xD1)));
        // A session of a handover knows when it was established, and the age grows.
        let first = opened
            .client
            .established_age()
            .expect("a hit session has an age");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(opened.client.established_age().unwrap() > first);
        echo(&opened.client, &opened.server).await;
        echo(&opened.server, &opened.client).await;
        // The session holds a slot of the role's pool for as long as it lives, and gives it back.
        assert_eq!(opened.client_slots.available_permits(), 1);
        let slots = opened.client_slots.clone();
        drop(opened);
        tokio::time::timeout(Duration::from_secs(10), async {
            while slots.available_permits() != 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the slot is returned with the session");
        assert!(!slots.is_closed());
    })
    .await
    .expect("handover deadline");
}

#[tokio::test]
async fn dropping_a_session_releases_the_hit_socket() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let opened = open_pair(crate::ConnectionSettings::default()).await;
        let address = opened.client_address;
        drop(opened.client);
        // The endpoint of the session closes in the background, after the close frame went out.
        tokio::time::timeout(Duration::from_secs(10), async {
            while UdpSocket::bind(address).await.is_err() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the hit socket was not released with the session");
        // The peer sees the close.
        tokio::time::timeout(Duration::from_secs(10), opened.server.native_lost())
            .await
            .expect("the peer sees the session end");
    })
    .await
    .expect("release deadline");
}

#[tokio::test]
async fn an_idle_hit_session_stays_alive_on_its_keep_alive() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let opened = open_pair(crate::ConnectionSettings::default()).await;
        // Longer than the idle timeout of the native endpoint (5 s): only the keep-alive holds it.
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert!(opened.client.connection.close_reason().is_none());
        echo(&opened.client, &opened.server).await;
    })
    .await
    .expect("keep-alive deadline");
}

#[tokio::test]
async fn an_accept_side_that_hears_no_handshake_ends_with_its_socket_released() {
    let handover = handover(0xD2, 0xD1, AdmissionSlots::of(2));
    let (mine, address) = socket().await;
    // A socket that nothing reads stands for a peer that never speaks.
    let (_silent, peer) = socket().await;
    let started = tokio::time::Instant::now();
    let result = handover
        .open(mine, peer, Direction::Accept, Duration::from_millis(400))
        .await;
    assert!(matches!(result, Err(NetworkError::Deadline)));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(
        UdpSocket::bind(address).await.is_ok(),
        "the socket was not released after the failed handshake"
    );
}

#[test]
fn the_trial_shape_is_exact_and_no_other_payload_has_it() {
    for mark in [Mark::Probe, Mark::Ack] {
        for token in [[0_u8; 16], [0xFF; 16], TOKEN] {
            assert!(is_datagram(&datagram(&token, mark)));
        }
    }
    let good = datagram(&TOKEN, Mark::Probe);
    assert!(!is_datagram(&[]));
    assert!(!is_datagram(&good[..good.len() - 1]));
    let mut longer = good.to_vec();
    longer.push(0);
    assert!(!is_datagram(&longer));
    let mut other_magic = good;
    other_magic[0] ^= 1;
    assert!(!is_datagram(&other_magic));
    // A short-header QUIC packet of the same length does not have the magic.
    let mut quic = [0xAA_u8; 21];
    quic[0] = 0x40;
    assert!(!is_datagram(&quic));
}

#[tokio::test]
async fn a_delivered_hit_reaches_the_receiver_and_a_failed_one_delivers_nothing() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (client_slots, server_slots) = (AdmissionSlots::of(2), AdmissionSlots::of(2));
        let client = handover(0xD1, 0xD2, client_slots);
        let (sink, mut receiver) = HitSink::channel(handover(0xD2, 0xD1, server_slots));
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        let (delivered, dialed) = tokio::join!(
            sink.deliver(server_socket, client_address, Direction::Accept),
            client.open_counted(
                client_socket,
                server_address,
                Direction::Dial(key(0xD2)),
                Duration::from_secs(15)
            ),
        );
        assert!(delivered);
        let (dialed, counts) = dialed;
        let dialed = dialed.unwrap();
        // The handshake went both ways through the hit socket, and nothing was kept from QUIC.
        assert!(counts.sent > 0 && counts.received > 0, "{counts:?}");
        assert_eq!(counts.dropped, 0, "{counts:?}");
        let received = receiver
            .try_recv()
            .expect("the session reached the receiver");
        assert_eq!(received.peer_id(), PeerKey::from_iroh(key(0xD1)));
        echo(&dialed, &received).await;
        // A peer that never speaks: nothing is delivered and the receiver stays empty. The wait is
        // the window of the handover, so only the shape of the result is checked here.
        drop((dialed, received));
        let (mine, _) = socket().await;
        let (_silent, peer) = socket().await;
        let direct = handover(0xD2, 0xD1, AdmissionSlots::of(2));
        let failed = direct
            .open(mine, peer, Direction::Accept, Duration::from_millis(300))
            .await;
        assert!(matches!(failed, Err(NetworkError::Deadline)));
        assert!(receiver.try_recv().is_err());
    })
    .await
    .expect("sink deadline");
}

#[test]
fn the_handover_line_names_the_outcome_and_the_time_and_nothing_else() {
    use super::handover::{failure_token, outcome_line};
    let counts = HitCounts {
        sent: 12,
        received: 9,
        dropped: 3,
        foreign: 2,
        foreign_sources: 1,
        followed: false,
    };
    assert_eq!(
        outcome_line(Ok(()), Duration::from_millis(1234), counts, "dial"),
        "shaar: spray handover outcome=ok elapsed_ms=1234 quic_tx=12 quic_rx=9 quic_dropped=3 quic_foreign=2 foreign_sources=1 quic_follow=0 dir=dial"
    );
    assert_eq!(
        outcome_line(
            Err("deadline"),
            Duration::from_millis(15_001),
            HitCounts::default(),
            "accept"
        ),
        "shaar: spray handover outcome=failed:deadline elapsed_ms=15001 quic_tx=0 quic_rx=0 quic_dropped=0 quic_foreign=0 foreign_sources=0 quic_follow=0 dir=accept"
    );
    // The shape of run 174 of item 80: nothing reached QUIC, every datagram came from a source other
    // than the hit peer's, and the line shows it.
    let run174 = HitCounts {
        sent: 0,
        received: 0,
        dropped: 7,
        foreign: 5,
        foreign_sources: 1,
        followed: false,
    };
    assert_eq!(
        outcome_line(
            Err("deadline"),
            Duration::from_millis(15_023),
            run174,
            "accept"
        ),
        "shaar: spray handover outcome=failed:deadline elapsed_ms=15023 quic_tx=0 quic_rx=0 quic_dropped=7 quic_foreign=5 foreign_sources=1 quic_follow=0 dir=accept"
    );
    // A transport that followed the source of the first QUIC datagram says so (leaf HANDOVER-2).
    let followed = HitCounts {
        sent: 4,
        received: 5,
        dropped: 0,
        foreign: 0,
        foreign_sources: 0,
        followed: true,
    };
    assert_eq!(
        outcome_line(Ok(()), Duration::from_millis(480), followed, "accept"),
        "shaar: spray handover outcome=ok elapsed_ms=480 quic_tx=4 quic_rx=5 quic_dropped=0 quic_foreign=0 foreign_sources=0 quic_follow=1 dir=accept"
    );
    for (error, token) in [
        (NetworkError::Deadline, "deadline"),
        (NetworkError::AccessDenied, "access-denied"),
        (NetworkError::PeerMismatch, "peer-mismatch"),
        (NetworkError::Capacity, "capacity"),
        (NetworkError::Closed, "closed"),
        (NetworkError::Protocol, "handshake"),
        (NetworkError::InvalidAddress, "other"),
    ] {
        assert_eq!(failure_token(&error), token);
    }
}

/// A hit pair whose sessions know the handover that made them, as the sink leaves them.
async fn open_resumable_pair() -> (Session, Session) {
    let client = Arc::new(handover(0xD1, 0xD2, AdmissionSlots::of(2)));
    let server = Arc::new(handover(0xD2, 0xD1, AdmissionSlots::of(2)));
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    let window = Duration::from_secs(15);
    let (dialed, accepted) = tokio::join!(
        client.open(
            client_socket,
            server_address,
            Direction::Dial(key(0xD2)),
            window
        ),
        server.open(server_socket, client_address, Direction::Accept, window),
    );
    let (mut dialed, mut accepted) = (dialed.unwrap(), accepted.unwrap());
    dialed.resume = Some(client);
    accepted.resume = Some(server);
    (dialed, accepted)
}

/// The kept parts of a hit that has no session any more: two sockets that know each other.
async fn kept_pair(server_allows: u8) -> (HitResume, HitResume) {
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    let client = HitResume {
        socket: Arc::new(client_socket),
        peer: server_address,
        handover: Arc::new(handover(0xD1, 0xD2, AdmissionSlots::of(2))),
    };
    let server = HitResume {
        socket: Arc::new(server_socket),
        peer: client_address,
        handover: Arc::new(handover(0xD2, server_allows, AdmissionSlots::of(2))),
    };
    (client, server)
}

#[tokio::test]
async fn a_lost_hit_session_comes_back_over_its_own_socket_without_a_new_hit() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (dialed, accepted) = open_resumable_pair().await;
        echo(&dialed, &accepted).await;
        let client_kept = dialed.hit_resume().unwrap();
        let server_kept = accepted.hit_resume().unwrap();
        // The sessions end; only the sockets that hold the mappings are kept.
        drop((dialed, accepted));
        let window = Duration::from_secs(15);
        let (dialed, accepted) = tokio::join!(
            client_kept.open(Direction::Dial(key(0xD2)), window),
            server_kept.open(Direction::Accept, window),
        );
        let (dialed, accepted) = (dialed.unwrap(), accepted.unwrap());
        echo(&dialed, &accepted).await;
        // Both ends can be resumed again: the handover and the socket travel with the session.
        assert!(dialed.hit_resume().is_some() && accepted.hit_resume().is_some());
    })
    .await
    .expect("resume deadline");
}

#[tokio::test]
async fn a_resume_that_hears_nothing_fails_in_its_window_and_releases_the_socket() {
    let (client, server) = kept_pair(0xD1).await;
    let (client_socket, server_socket) = (client.socket.clone(), server.socket.clone());
    // The accepting side first: nothing has been sent to it yet.
    let accepted = server
        .open(Direction::Accept, Duration::from_millis(400))
        .await;
    assert_eq!(accepted.err(), Some("deadline"));
    let dialed = client
        .open(Direction::Dial(key(0xD2)), Duration::from_millis(400))
        .await;
    assert_eq!(dialed.err(), Some("deadline"));
    // The endpoints are closed: the clones held here are the last owners of the sockets.
    assert_eq!(Arc::strong_count(&client_socket), 1);
    assert_eq!(Arc::strong_count(&server_socket), 1);
}

#[tokio::test]
async fn a_resume_of_a_key_that_is_not_allowed_is_refused_with_access_denied() {
    tokio::time::timeout(Duration::from_secs(30), async {
        // The accepting side allows another key than the dialer's.
        let (client, server) = kept_pair(0xD9).await;
        let window = Duration::from_secs(15);
        let (dialed, accepted) = tokio::join!(
            client.open(Direction::Dial(key(0xD2)), window),
            server.open(Direction::Accept, window),
        );
        assert_eq!(accepted.err(), Some("access-denied"));
        // The close frame with the access-denied code leaves before the socket is detached: the
        // dialer reads it, in its connect or as the end of the session it already holds.
        match dialed {
            Ok(session) => {
                let ended = tokio::time::timeout(Duration::from_secs(10), session.closed())
                    .await
                    .expect("the denied session is closed");
                assert_eq!(ended, NetworkError::AccessDenied);
            }
            Err(token) => assert_eq!(token, "access-denied"),
        }
    })
    .await
    .expect("access denied deadline");
}

#[test]
fn only_a_lost_session_with_resumes_left_is_resumed() {
    use super::handover::{MAX_RESUMES, may_resume};
    assert!(may_resume(true, 0));
    assert!(may_resume(true, MAX_RESUMES - 1));
    assert!(!may_resume(true, MAX_RESUMES));
    assert!(!may_resume(false, 0));
}

#[test]
fn only_a_path_loss_is_resumable_by_its_token() {
    use super::handover::resumable_loss;
    for token in [
        "timed-out",
        "reset",
        "paths-gone",
        "transport-closed",
        "other",
    ] {
        assert!(resumable_loss(token), "{token}");
    }
    for token in ["peer-closed", "local"] {
        assert!(!resumable_loss(token), "{token}");
    }
}

#[test]
fn a_lost_link_keeps_its_resume_only_after_a_loss_of_the_path_and_says_why_it_keeps_none() {
    use super::handover::keep_resume;
    // A hit session lost by the path: kept, and no line.
    assert_eq!(keep_resume(Some(7_u8), "timed-out", true), (Some(7), None));
    assert_eq!(keep_resume(Some(7_u8), "paths-gone", true), (Some(7), None));
    // A hit session that the peer or this side closed: not resumed, and the line says so.
    assert_eq!(
        keep_resume(Some(7_u8), "peer-closed", true),
        (None, Some("not-resumable"))
    );
    // A hit session with no socket to resume over (the symptom of run 307): the line says so.
    assert_eq!(
        keep_resume(None::<u8>, "timed-out", true),
        (None, Some("not-kept"))
    );
    // A link that is not a hit session has nothing to resume and prints nothing.
    assert_eq!(keep_resume(None::<u8>, "timed-out", false), (None, None));
}

#[test]
fn a_dial_over_the_kept_socket_ends_short_of_the_deadline_of_its_attempt() {
    use super::handover::{RESUME_DIAL, RESUME_MARGIN, resume_window};
    use std::time::Duration;
    // The default attempt of 3 s: the window ends before the deadline, so the dial reports itself.
    let attempt = Duration::from_secs(3);
    assert_eq!(resume_window(attempt), Some(attempt - RESUME_MARGIN));
    assert!(resume_window(attempt).unwrap() < attempt);
    // Plenty of time left: the bound of one dial.
    assert_eq!(resume_window(Duration::from_secs(60)), Some(RESUME_DIAL));
    // A short attempt gives up half of what is left, not all of it; nothing left: no dial.
    assert_eq!(
        resume_window(RESUME_MARGIN * 2),
        Some(RESUME_MARGIN),
        "the margin is whole while half of the time left covers it"
    );
    assert_eq!(
        resume_window(Duration::from_millis(400)),
        Some(Duration::from_millis(200))
    );
    assert_eq!(resume_window(Duration::ZERO), None);
}

/// A report whose lines are collected, in the form `ok` or `failed:<token>`.
fn tracked(
    lines: &std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) -> super::handover::ResumeReport<impl FnOnce(Result<(), &str>, u64)> {
    let lines = std::sync::Arc::clone(lines);
    super::handover::ResumeReport::begin(move |outcome, _| {
        lines.lock().unwrap().push(match outcome {
            Ok(()) => "ok".to_owned(),
            Err(token) => format!("failed:{token}"),
        });
    })
}

#[test]
fn a_resume_attempt_is_reported_once_by_its_outcome() {
    let lines = Default::default();
    tracked(&lines).finish(Ok(()));
    tracked(&lines).finish(Err("deadline"));
    assert_eq!(*lines.lock().unwrap(), ["ok", "failed:deadline"]);
}

#[test]
fn a_resume_attempt_dropped_before_its_end_says_it_was_cancelled() {
    let lines = Default::default();
    drop(tracked(&lines));
    assert_eq!(*lines.lock().unwrap(), ["failed:cancelled"]);
}

#[tokio::test]
async fn a_resume_cancelled_by_the_deadline_of_its_attempt_still_leaves_its_line() {
    use std::time::Duration;
    let lines = Default::default();
    let report = tracked(&lines);
    let attempt = async move {
        std::future::pending::<()>().await;
        report.finish(Ok(()));
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(20), attempt)
            .await
            .is_err()
    );
    assert_eq!(*lines.lock().unwrap(), ["failed:cancelled"]);
}

#[tokio::test]
async fn a_stop_ends_the_wait_for_a_resume_and_releases_the_socket() {
    let (_client, server) = kept_pair(0xD1).await;
    let server_socket = server.socket.clone();
    let began = tokio::time::Instant::now();
    let accepted = server
        .open_until(
            Direction::Accept,
            Duration::from_secs(30),
            tokio::time::sleep(Duration::from_millis(300)),
        )
        .await;
    assert_eq!(accepted.err(), Some("closed"));
    assert!(began.elapsed() < Duration::from_secs(10));
    assert_eq!(Arc::strong_count(&server_socket), 1);
}

#[tokio::test]
async fn a_resume_of_a_removed_key_is_refused_at_the_resume_accept_check() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let allow = Allowlist::new(&[PeerKey::from_iroh(key(0xD1))]).expect("allowlist builds");
        let server_handover = Handover::with_allowlist(
            &identity(0xD2),
            allow.clone(),
            Limits::new(2).unwrap(),
            AdmissionSlots::of(2),
        );
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        let client_kept = HitResume {
            socket: Arc::new(client_socket),
            peer: server_address,
            handover: Arc::new(handover(0xD1, 0xD2, AdmissionSlots::of(2))),
        };
        let server_kept = HitResume {
            socket: Arc::new(server_socket),
            peer: client_address,
            handover: Arc::new(server_handover),
        };
        // The key is removed while the pair is parked: no session, no lease.
        allow
            .remove(PeerKey::from_iroh(key(0xD1)), false)
            .expect("removing a listed key succeeds");
        let window = Duration::from_secs(15);
        let (dialed, accepted) = tokio::join!(
            client_kept.open(Direction::Dial(key(0xD2)), window),
            server_kept.open_until(
                Direction::resume_of(PeerKey::from_iroh(key(0xD1))),
                window,
                std::future::pending()
            ),
        );
        assert_eq!(
            accepted.err(),
            Some("access-denied"),
            "a removed key never comes back through a resume"
        );
        drop(dialed);
    })
    .await
    .expect("resume removal deadline");
}
