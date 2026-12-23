//! Regression tests for birthday-trial handover through the real NativeDialer.

use std::sync::Arc;
use std::time::Duration;

use iroh_base::PublicKey;
use shaar_ygg::{YggConfig, YggError, YggTransport};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::config::{ClientConfig, ClientOverrides};
use crate::identity::{Identity, PeerKey};
use crate::network::signaling::punch::PunchChannel;
use crate::network::{Handover, HitDirection, HitSink, Limits, Session};
use crate::path::Dialer;
use crate::startup::preflight::preflight_client;
use crate::startup::resources::{HeldLookup, SharedResourcesStart};
use crate::startup::role::dialers::NativeDialer;

use super::DialLink;
use crate::startup::role::{RoleEvent, RoleEventLog};

impl NativeDialer {
    fn with_test_punch_channel(mut self, channel: PunchChannel) -> Self {
        self.punch = Some(DialLink::Own(channel));
        self
    }
}

/// The `bdYl` prefix plus `tag`: a transport claims its key process-wide.
fn listener_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"bdYl");
    seed
}

async fn start_ygg_listener(seed: u8) -> (YggTransport, u16) {
    for _ in 0..50 {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        let config = YggConfig {
            seed: listener_seed(seed),
            listen: vec![format!("tcp://127.0.0.1:{port}")],
            peers: Vec::new(),
            allowed_public_keys: Vec::new(),
            group_password: None,
        };
        match YggTransport::start(config).await {
            Ok(transport) => return (transport, port),
            Err(YggError::Start { .. }) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(error) => panic!("Ygg listener start failed: {error}"),
        }
    }
    panic!("Ygg loopback listener start exhausted retries");
}

async fn resources(
    seed: u8,
    peer: PublicKey,
) -> (
    SharedResourcesStart,
    crate::startup::resources::SharedResources,
    Arc<crate::network::SignaledEndpoint>,
    YggTransport,
) {
    let identity = Identity::from_seed([seed; 32]);
    let ygg_seed = seed.wrapping_add(0x80);
    let (listener, ygg_port) = start_ygg_listener(ygg_seed).await;
    let bootstrap = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let peer_hex: String = peer
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let config = ClientConfig::from_text(
        &format!(
            "server: {peer_hex}\nlisten: 127.0.0.1:0\nfallback: signal\nnetwork: {{\n    mainline: {{\n        \
             bind: 127.0.0.1:0\n        bootstrap: [\n            {bootstrap}\n        ]\n    }}\n    \
             signaling: {{\n        bind: 127.0.0.1:0\n    }}\n    ygg: {{\n        peers: [\n            \
             tcp://127.0.0.1:{ygg_port}\n        ]\n    }}\n}}\n",
        ),
        &ClientOverrides::default(),
    )
    .unwrap();
    let keys_peer = [PeerKey::from_iroh(peer)];
    let plan = preflight_client(&config, &identity, &keys_peer).unwrap();
    let mut start =
        SharedResourcesStart::start_shared(&identity, &plan, Limits::new(2).unwrap(), false);
    let shared = tokio::time::timeout(Duration::from_secs(30), start.wait())
        .await
        .unwrap()
        .unwrap();
    let (endpoint, _) = shared.take_native_live().unwrap();
    (start, shared, Arc::new(endpoint), listener)
}

async fn hit_pair(peer_seed: u8, client_seed: u8) -> (Session, Session, Handover, PublicKey) {
    let identity = |seed| Identity::from_seed([seed; 32]);
    let peer = identity(peer_seed).transport_key().public();
    let handover = |seed, allowed| {
        Handover::new(
            &identity(seed),
            &[identity(allowed).transport_key().public()],
            Limits::new(2).unwrap(),
            crate::network::AdmissionSlots::of(2),
        )
    };
    let bind = || async {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(address) = socket.local_addr().unwrap() else {
            unreachable!("loopback UDP socket is IPv4")
        };
        (socket, address)
    };
    let (client_socket, client_address) = bind().await;
    let (peer_socket, peer_address) = bind().await;
    let (sink, mut sessions) = HitSink::channel(handover(peer_seed, client_seed));
    let dial_handover = handover(client_seed, peer_seed);
    let (dialed, accepted) = tokio::join!(
        dial_handover.open(
            client_socket,
            peer_address,
            HitDirection::Dial(peer),
            Duration::from_secs(15),
        ),
        sink.deliver(peer_socket, client_address, HitDirection::Accept),
    );
    assert!(accepted);
    (
        dialed.unwrap(),
        sessions.try_recv().unwrap(),
        handover(client_seed, peer_seed),
        peer,
    )
}

async fn dialer(
    seed: u8,
    peer: PublicKey,
    handover: Handover,
    mailbox: Option<mpsc::Receiver<Session>>,
    events: RoleEventLog,
) -> (
    SharedResourcesStart,
    NativeDialer,
    Arc<crate::network::SignaledEndpoint>,
    YggTransport,
) {
    let (start, shared, endpoint, ygg_listener) = resources(seed, peer).await;
    let endpoint_for_close = Arc::clone(&endpoint);
    let bridge = shared.ygg_bridge().expect("retained local Ygg bridge");
    let punch = PunchChannel::open(&bridge, *peer.as_bytes()).await.unwrap();
    let (note, _) = tokio::sync::watch::channel(None);
    let mut dialer = NativeDialer::new(
        endpoint,
        peer,
        shared,
        Vec::new(),
        None,
        note,
        None,
        crate::network::signaling::spray::remember_nodes(&[]),
        Some(events),
    )
    .with_hit_handover(handover)
    .with_test_punch_channel(punch);
    if let Some(mailbox) = mailbox {
        dialer.spray = dialer.spray.map(|spray| spray.with_mailbox(mailbox));
    }
    (start, dialer, endpoint_for_close, ygg_listener)
}

#[tokio::test]
async fn open_hit_session_is_returned_by_native_dial_without_entering_search() {
    // Fixture seeds are unique and unused elsewhere in the crate: 0x04, 0x09, 0x0F, 0x11, 0x16, 0x1F, 0x27, 0x29, 0x2B, 0x2D, 0x2F, 0x46.
    let (session, _peer_session, handover, peer) = hit_pair(0x04, 0x09).await;
    let established_age = session.established_age().unwrap();
    let (sender, mailbox) = mpsc::channel(1);
    sender.send(session).await.unwrap();
    let (mut start, mut dialer, endpoint, _ygg_listener) =
        dialer(0x0F, peer, handover, Some(mailbox), RoleEventLog::new()).await;
    let returned = dialer
        .dial(Instant::now() + Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(returned.peer_id(), PeerKey::from_iroh(peer));
    assert!(returned.is_open());
    returned
        .native_ready()
        .await
        .expect("hit session is Native-ready");
    assert!(returned.established_age().unwrap() >= established_age);
    assert!(returned.established_age().unwrap() < established_age + Duration::from_secs(5));
    returned.close();
    dialer.close().await.unwrap();
    drop(dialer);
    Arc::try_unwrap(endpoint)
        .ok()
        .unwrap()
        .close()
        .await
        .unwrap();
    start.shutdown().await.unwrap();
    _ygg_listener.close().await.unwrap();
}

#[tokio::test]
async fn empty_closed_and_closed_session_mailboxes_enter_ordinary_resolution_and_direct_phase() {
    for (index, state) in [0, 1, 2].into_iter().enumerate() {
        let (peer_seed, client_seed) = [(0x11, 0x16), (0x1F, 0x27), (0x29, 0x2B)][index];
        let (session, peer_session, handover, peer) = hit_pair(peer_seed, client_seed).await;
        let (sender, mailbox) = mpsc::channel(1);
        if state == 2 {
            let observer = session.test_connection_observer();
            sender.send(session).await.unwrap();
            drop(peer_session);
            tokio::time::timeout(Duration::from_secs(10), observer.closed())
                .await
                .expect("client observes remote peer close while session remains queued");
        } else {
            drop(session);
            drop(peer_session);
        }
        if state == 1 {
            drop(sender);
        }
        let events = RoleEventLog::new();
        let dialer_seed = [0x2D, 0x2F, 0x46][index];
        let (mut start, mut dialer, endpoint, _ygg_listener) =
            dialer(dialer_seed, peer, handover, Some(mailbox), events.clone()).await;
        assert!(
            dialer
                .dial(Instant::now() + Duration::from_secs(12))
                .await
                .is_err(),
            "empty or closed mailboxes end in typed no-relay failure"
        );
        let recorded = events.snapshot();
        assert!(recorded.contains(&RoleEvent::BirthdayResolve));
        assert!(recorded.contains(&RoleEvent::BirthdayDirect));
        assert!(recorded.contains(&RoleEvent::BirthdayPunch));
        dialer.close().await.unwrap();
        drop(dialer);
        Arc::try_unwrap(endpoint)
            .ok()
            .unwrap()
            .close()
            .await
            .unwrap();
        start.shutdown().await.unwrap();
        _ygg_listener.close().await.unwrap();
    }
}

/// A lookup left pending by an earlier attempt costs nothing before the punch: its second of
/// waiting runs after the phases, so the attempt is not shorter.
#[tokio::test]
async fn a_pending_lookup_is_waited_for_after_the_punch_and_not_before_it() {
    let (session, peer_session, handover, peer) = hit_pair(0xA4, 0xE7).await;
    drop((session, peer_session));
    let events = RoleEventLog::new();
    let (mut start, mut dialer, endpoint, ygg_listener) =
        dialer(0x3E, peer, handover, None, events.clone()).await;
    dialer.pending_resolve = Some(HeldLookup::spawn(std::future::pending(), |_| {
        (String::new(), 0)
    }));
    tokio::time::pause();
    let begin = Instant::now();
    assert!(dialer.dial(begin + Duration::from_secs(3)).await.is_err());
    let elapsed = begin.elapsed();
    tokio::time::resume();
    let traces = events.trace_snapshot();
    let punch = traces.iter().find(|trace| trace.kind == "punch-entry");
    assert_eq!(punch.expect("the punch was reached").at, begin);
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    assert!(elapsed <= Duration::from_millis(2510), "{elapsed:?}");
    assert!(dialer.pending_resolve.is_some(), "the lookup is kept");
    dialer.close().await.unwrap();
    drop(dialer);
    Arc::try_unwrap(endpoint)
        .ok()
        .unwrap()
        .close()
        .await
        .unwrap();
    start.shutdown().await.unwrap();
    ygg_listener.close().await.unwrap();
}
