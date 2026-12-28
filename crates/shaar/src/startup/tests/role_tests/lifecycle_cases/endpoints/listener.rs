//! The local listener of the retained composed client: an occupied address, and the listener
//! of a client that retries while no path exists.

#![forbid(unsafe_code)]

use std::{future::pending, time::Duration};

use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

use crate::{
    config::{ClientConfig, ClientOverrides},
    native_discovery::runtime::owner::LoopbackPeer,
    network::{Limits, RelayFixture},
    path::PolicyConfig,
    startup::{
        ClientRole, RoleOptions, StartupError,
        role::{RoleEvent, RoleEventLog},
        tests::resources::Wide,
    },
};

use super::{
    super::fixtures::{
        bootstrap_v4, identity, pub_key_hex, reserve_tcp_port, reserve_udp_port, start_listener,
        start_unpublished, tuned_policy,
    },
    helpers::{assert_client_binds_released, assert_key_released_once},
};

// Distinct from the other role/resource fixtures; reused only after joined close.
const CLIENT: u8 = 0x37;
const TRANSIT: u8 = 0x38;
const SERVICE: u8 = 0x39;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn occupied_composed_listener_retains_error_and_joins_owners_in_both_modes() {
    tokio::time::timeout(Duration::from_secs(90), async {
        for fallback in ["signal", "standby"] {
            let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = occupied.local_addr().unwrap();
            let mut peer = LoopbackPeer::bind().await;
            let relay = RelayFixture::start().await;
            let relay_id = relay.address.peer_id().to_string();
            let relay_address = relay.address.socket_addr();
            let (transit, transit_port) = start_listener(TRANSIT).await;
            let client_identity = identity(CLIENT);
            let service_key = pub_key_hex(&identity(SERVICE));
            let bootstrap = bootstrap_v4(&peer);
            let mainline_port = reserve_udp_port();
            let signaling_port = reserve_tcp_port();
            let text = format!(
                "server: {service_key}\nlisten: {address}\nfallback: {fallback}\n\
                 network: {{\n    mainline: {{\n        bind: 127.0.0.1:{mainline_port}\n\
                 bootstrap: [\n            {bootstrap}\n        ]\n    }}\n\
                 signaling: {{\n        bind: 127.0.0.1:{signaling_port}\n\
                 relay: {relay_id}\n        relay_address: {relay_address}\n    }}\n\
                 ygg: {{\n        peers: [\n            tcp://127.0.0.1:{transit_port}\n\
                 ]\n    }}\n}}\n"
            );
            let config = ClientConfig::from_text(&text, &ClientOverrides::default()).unwrap();
            assert!(config.server_address().is_none());
            let mut role = ClientRole::new(
                config.clone(),
                &client_identity,
                Limits::new(1).unwrap(),
                tuned_policy(),
            )
            .unwrap();

            start_unpublished(&mut peer, role.start())
                .await
                .expect("real composition starts before local listener binding");
            let mut shutdown = std::pin::pin!(pending::<()>());
            let outcome = role.run(&mut shutdown).await;
            assert_eq!(outcome, Err(StartupError::Listener));
            let joined = role.shutdown().await;
            assert_eq!(joined, outcome, "joined close preserves the listener error");
            assert_eq!(role.shutdown().await, joined, "close result is retained");
            assert_client_binds_released(&config, fallback);
            assert_key_released_once(CLIENT, fallback).await;
            assert_eq!(occupied.local_addr().unwrap(), address);
            drop(occupied);
            TcpListener::bind(address).await.unwrap();

            transit.close().await.unwrap();
            relay.close().await;
            assert_key_released_once(TRANSIT, "listener fixture transit").await;
        }
    })
    .await
    .expect("composed busy-listener error and joined cleanup complete within the bound");
}

// Wide seeds: every one-byte seed is taken by another case of this test binary.
const RETRY_CLIENT: Wide = Wide(0xE7, 0x01);
const RETRY_TRANSIT: Wide = Wide(0xE7, 0x02);
const RETRY_SERVICE: Wide = Wide(0xE7, 0x03);

/// Attempts that fail by their short deadline, with `pause` as the first and longest round pause.
fn unreachable_options(pause: u64) -> RoleOptions {
    let pause = pause.clamp(100, 300_000);
    RoleOptions {
        policy: Some(PolicyConfig {
            attempt_timeout: 300,
            backoff_base: 100,
            backoff_cap: pause,
            maintenance_cap: pause,
            ..tuned_policy().policy.expect("fixture policy")
        }),
        ..RoleOptions::default()
    }
}

/// Connects to the local listener; returns once the client has closed the connection.
async fn connect_until_closed(address: std::net::SocketAddr) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut byte = [0; 1];
    let read = stream.read(&mut byte).await;
    assert!(matches!(read, Ok(0) | Err(_)), "no path, so no payload");
}

/// Three rounds with a short pause, then one with a pause far longer than the case, which the
/// stop has to interrupt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retrying_client_keeps_its_listener_closes_connections_and_stops_in_a_pause() {
    tokio::time::timeout(Duration::from_secs(120), async {
        for (fallback, pause, rounds) in [
            ("signal", 100, 3),
            ("standby", 100, 3),
            ("signal", 600_000, 1),
            ("standby", 600_000, 1),
        ] {
            let mut peer = LoopbackPeer::bind().await;
            let relay = RelayFixture::start().await;
            let relay_id = relay.address.peer_id().to_string();
            let relay_address = relay.address.socket_addr();
            let (transit, transit_port) = start_listener(RETRY_TRANSIT).await;
            let service_key = pub_key_hex(&identity(RETRY_SERVICE));
            let bootstrap = bootstrap_v4(&peer);
            let mainline_port = reserve_udp_port();
            let signaling_port = reserve_tcp_port();
            let text = format!(
                "server: {service_key}\nlisten: 127.0.0.1:0\nfallback: {fallback}\n\
                 network: {{\n    mainline: {{\n        bind: 127.0.0.1:{mainline_port}\n\
                 bootstrap: [\n            {bootstrap}\n        ]\n    }}\n\
                 signaling: {{\n        bind: 127.0.0.1:{signaling_port}\n\
                 relay: {relay_id}\n        relay_address: {relay_address}\n    }}\n\
                 ygg: {{\n        peers: [\n            tcp://127.0.0.1:{transit_port}\n\
                 ]\n    }}\n}}\n"
            );
            let config = ClientConfig::from_text(&text, &ClientOverrides::default()).unwrap();
            let log = RoleEventLog::new();
            let mut role = ClientRole::with_events(
                config.clone(),
                &identity(RETRY_CLIENT),
                Limits::new(1).unwrap(),
                unreachable_options(pause),
                log.clone(),
            )
            .unwrap()
            .retrying_after_exhaustion();
            start_unpublished(&mut peer, role.start())
                .await
                .expect("the composition starts with nothing reachable");

            let (stop, stopped) = oneshot::channel::<()>();
            let mut shutdown = std::pin::pin!(async move {
                let _ = stopped.await;
            });
            {
                let mut run = std::pin::pin!(role.run(&mut shutdown));
                let paused = |event: &RoleEvent| *event == RoleEvent::RoundPaused;
                let driven = async {
                    let mut cursor = 0;
                    for _ in 0..rounds {
                        log.wait_after(cursor, paused).await;
                        cursor = 1 + log
                            .snapshot()
                            .iter()
                            .rposition(|event| *event == RoleEvent::RoundPaused)
                            .expect("a recorded pause");
                    }
                    let Some(RoleEvent::ListenerReady(address)) =
                        log.find(&|event| matches!(event, RoleEvent::ListenerReady(_)))
                    else {
                        panic!("the listener was bound before the first attempt");
                    };
                    connect_until_closed(address).await;
                    // Still open for the next one.
                    connect_until_closed(address).await;
                };
                tokio::select! {
                    result = &mut run => panic!("{fallback}: the client ended: {result:?}"),
                    () = driven => {}
                }
                stop.send(()).unwrap();
                let result = tokio::time::timeout(Duration::from_secs(10), &mut run)
                    .await
                    .expect("a stop ends the run");
                assert_eq!(result, Ok(()), "{fallback}");
            }
            role.shutdown().await.expect("joined close");
            assert_client_binds_released(&config, fallback);
            assert_key_released_once(RETRY_CLIENT, fallback).await;

            transit.close().await.unwrap();
            relay.close().await;
            assert_key_released_once(RETRY_TRANSIT, "listener fixture transit").await;
        }
    })
    .await
    .expect("retrying clients pause, close connections and stop within the bound");
}
