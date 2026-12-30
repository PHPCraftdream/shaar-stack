use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use libp2p::{core::transport::ListenerId, identity::Keypair, swarm::SwarmEvent};
use tokio::{sync::oneshot, task::JoinHandle};

use super::*;
use crate::{Carrier, Datagram, RelayAddr};

#[tokio::test(flavor = "current_thread")]
async fn listener_errors_keep_live_relay_reservations_and_circuit() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let a_key = Keypair::generate_ed25519();
    let b_key = Keypair::generate_ed25519();
    let c_key = Keypair::generate_ed25519();
    let a_peer = a_key.public().to_peer_id();
    let b_peer = b_key.public().to_peer_id();
    let c_peer = c_key.public().to_peer_id();
    let ended_calls = Arc::new(AtomicUsize::new(0));
    let observed_ended_calls = Arc::clone(&ended_calls);
    let server = Server::start(
        relay_key,
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        [a_peer, b_peer, c_peer],
        Config::default(),
        move || {
            observed_ended_calls.fetch_add(1, Ordering::Relaxed);
        },
    )
    .await
    .unwrap();
    let relay = RelayAddr::new(relay_peer, server.address()).unwrap();
    let (a_owner, a_handle, _a_incoming) = Carrier::bind(
        a_key,
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        vec![b_peer],
    )
    .unwrap();
    let (b_owner, b_handle, mut b_incoming) = Carrier::bind(
        b_key,
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        vec![a_peer],
    )
    .unwrap();
    let (c_owner, c_handle, _c_incoming) = Carrier::bind(
        c_key,
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        vec![],
    )
    .unwrap();
    let (a_stop, a_stopped) = oneshot::channel();
    let (b_stop, b_stopped) = oneshot::channel();
    let (c_stop, c_stopped) = oneshot::channel();
    let a_task: JoinHandle<io::Result<()>> = tokio::spawn(Box::pin(a_owner.run(async move {
        let _ = a_stopped.await;
    })));
    let b_task: JoinHandle<io::Result<()>> = tokio::spawn(Box::pin(b_owner.run(async move {
        let _ = b_stopped.await;
    })));
    let c_task: JoinHandle<io::Result<()>> = tokio::spawn(Box::pin(c_owner.run(async move {
        let _ = c_stopped.await;
    })));
    a_handle.local_addr().await.unwrap();
    b_handle.local_addr().await.unwrap();
    c_handle.local_addr().await.unwrap();

    b_handle.reserve(relay).await.unwrap();
    a_handle.connect_via(b_peer, relay).await.unwrap();
    for _ in 0..2 {
        server
            .inject_event(SwarmEvent::ListenerError {
                listener_id: ListenerId::next(),
                error: io::ErrorKind::ConnectionAborted.into(),
            })
            .await
            .unwrap();
        assert_eq!(server.state(), State::Listening(server.address()));
    }
    a_handle
        .send(b_peer, Datagram::new(b"relay remains live").unwrap())
        .await
        .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(10), b_incoming.recv())
        .await
        .expect("relay packet delivery deadline")
        .unwrap();
    assert_eq!(received.peer, a_peer);
    assert_eq!(received.packet.as_bytes(), b"relay remains live");
    assert_eq!(
        b_handle.relay_leases().borrow().len(),
        1,
        "existing reservation survives ListenerError"
    );
    c_handle.reserve(relay).await.unwrap();
    assert_eq!(c_handle.relay_leases().borrow().len(), 1);
    assert_eq!(server.state(), State::Listening(server.address()));

    server.stop().await.unwrap();
    assert_eq!(ended_calls.load(Ordering::Relaxed), 0);
    let _ = a_stop.send(());
    let _ = b_stop.send(());
    let _ = c_stop.send(());
    a_task.await.unwrap().unwrap();
    b_task.await.unwrap().unwrap();
    c_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn listener_closed_ends_live_relay_and_calls_on_ended_once() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let server = Server::start(
        Keypair::generate_ed25519(),
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        [],
        Config::default(),
        move || {
            observed.fetch_add(1, Ordering::Relaxed);
        },
    )
    .await
    .unwrap();
    let state = server.state.clone();
    server
        .inject_event(SwarmEvent::ListenerClosed {
            listener_id: ListenerId::next(),
            addresses: Vec::new(),
            reason: Ok(()),
        })
        .await
        .unwrap();
    assert_eq!(
        server.stop().await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(*state.borrow(), State::Stopped);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[cfg(test)]
mod config_tests {
    use super::super::*;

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
    fn a_source_at_its_share_is_refused_until_one_of_its_connections_ends() {
        let local = Keypair::generate_ed25519().public().to_peer_id();
        let mut behaviour = NamedKeyBehaviour::new(local, [], Config::default());
        let loopback = std::net::Ipv4Addr::LOCALHOST;
        let local_addr = Multiaddr::empty().with(Protocol::Ip4(loopback));
        let remote_addr = local_addr.clone().with(Protocol::Tcp(1));
        let other_addr = socket_address(SocketAddr::from(([192, 0, 2, 1], 1)));
        let share = INBOUND_PLACES / 4;

        for raw_id in 1..=share {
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
        let refused = ConnectionId::new_unchecked(share + 1);
        assert!(
            behaviour
                .handle_pending_inbound_connection(refused, &local_addr, &remote_addr)
                .is_err()
        );

        let released = ConnectionId::new_unchecked(1);
        let other = ConnectionId::new_unchecked(share + 2);
        assert!(
            behaviour
                .handle_pending_inbound_connection(other, &local_addr, &other_addr)
                .is_ok(),
            "the share of one source is not that of another"
        );
        behaviour.places.release(released);
        assert!(
            behaviour
                .handle_pending_inbound_connection(refused, &local_addr, &remote_addr)
                .is_ok()
        );
    }
}
