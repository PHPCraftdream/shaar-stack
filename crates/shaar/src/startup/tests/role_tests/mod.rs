//! Controlled 5c role fixtures through the same production entrypoints the
//! binaries invoke ([`crate::startup::role::serve_server`] and
//! [`crate::startup::role::serve_client`] via their cfg(test)
//! `_with_events` wrappers). Infrastructure is real everywhere: a loopback
//! Mainline peer, a real Yggdrasil transit core, the real libp2p signaling
//! relay fixture and an owned echo target. No fake publisher, no fake
//! endpoint, no legacy server-address shortcut.

mod denial_cases;
pub(super) mod fixtures;
mod lifecycle_cases;
mod location_cases;
mod signal_cases;
mod standby_cases;

#[cfg(test)]
mod native_loss_case {
    use iroh_base::PublicKey;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;
    use tokio::sync::oneshot;

    use crate::config::ServerConfig;
    use crate::identity::PeerKey;
    use crate::native_discovery::runtime::owner::LoopbackPeer;
    use crate::network::{Allowlist, Limits, RelayFixture};
    use crate::path::PathKind;
    use crate::startup::role::{ClientRole, RoleEvent, RoleOptions, ServerRole};

    use super::fixtures::{
        Wide, client_role_config_with_connection, dead_relay_address, echo_target, identity,
        pub_key_hex, role_logs, server_role_config, silent_udp, start_listener, start_unpublished,
    };

    const BUDGET: Duration = Duration::from_secs(90);

    async fn one_case(
        loss_grace_ms: u64,
        server_seed: Wide,
        client_seed: Wide,
        transit_seed: Wide,
    ) -> Duration {
        tokio::time::timeout(BUDGET, async {
            let mut client_peer = LoopbackPeer::bind().await;
            let server_silent = silent_udp();
            let fixture = RelayFixture::start().await;
            let relay_id = fixture.address.peer_id().to_string();
            let relay_address = fixture.address.socket_addr();
            let (transit, transit_port) = start_listener(transit_seed).await;
            let transit_uri = format!("tcp://{}:{transit_port}", Ipv4Addr::LOCALHOST);
            let (echo, echo_address) = echo_target().await;
            let server_identity = identity(server_seed);
            let client_identity = identity(client_seed);
            let client_key = PublicKey::from_bytes(&client_identity.public_key_bytes())
                .expect("fixture client key");
            let server_bootstrap = match server_silent.address {
                SocketAddr::V4(address) => address,
                SocketAddr::V6(_) => panic!("silent bootstrap must bind IPv4"),
            };
            let server_config: ServerConfig = server_role_config(
                echo_address,
                server_bootstrap,
                &relay_id,
                relay_address,
                &transit_uri,
                "standby",
            );
            let (server_log, client_log) = role_logs();
            let mut server = ServerRole::with_events(
                server_config,
                &server_identity,
                Allowlist::new(&[PeerKey::from_iroh(client_key)]).expect("allowlist"),
                Limits::new(4).expect("limits"),
                RoleOptions::default(),
                server_log.clone(),
            )
            .expect("server role builds");
            tokio::time::timeout(BUDGET, server.start())
                .await
                .expect("server starts in bound")
                .expect("server starts");
            let native_port = server
                .native_addr()
                .expect("started server has native address")
                .port();
            let native = server
                .native_packet_gate_for_tests()
                .expect("server native gate");
            let resources = server.shared_resources().expect("server retained resources");
            let client_config = client_role_config_with_connection(
                &pub_key_hex(&server_identity),
                super::fixtures::bootstrap_v4(&client_peer),
                &relay_id,
                dead_relay_address(),
                &transit_uri,
                "standby",
                Some(SocketAddr::from((Ipv4Addr::LOCALHOST, native_port))),
                Some(loss_grace_ms),
                true,
            );
            let mut client = ClientRole::with_events(
                client_config,
                &client_identity,
                Limits::new(4).expect("limits"),
                RoleOptions::default(),
                client_log.clone(),
            )
            .expect("client role builds");
            tokio::time::timeout(BUDGET, start_unpublished(&mut client_peer, client.start()))
                .await
                .expect("client starts in bound")
                .expect("client starts");

            let native_event = |event: &RoleEvent| *event == RoleEvent::RouteActive(PathKind::Native);
            let admitted_event = |event: &RoleEvent| {
                *event == RoleEvent::SessionAdmitted(PathKind::Yggdrasil)
            };
            let changed = |event: &RoleEvent| *event == RoleEvent::RouteActive(PathKind::Yggdrasil);
            let (server_stop, server_stop_rx) = oneshot::channel::<()>();
            let (client_stop, client_stop_rx) = oneshot::channel::<()>();
            let cut_elapsed;
            {
                let mut server_shutdown =
                    std::pin::pin!(async move { let _ = server_stop_rx.await; });
                let mut client_shutdown =
                    std::pin::pin!(async move { let _ = client_stop_rx.await; });
                let mut server_run = std::pin::pin!(server.run(&mut server_shutdown));
                let mut client_run = std::pin::pin!(client.run(&mut client_shutdown));
                tokio::time::timeout(
                    BUDGET,
                    resources.ygg_bridge_probe_for_tests(
                        client_identity.public_key_bytes(),
                        BUDGET,
                    ),
                )
                .await
                .expect("standby probe finishes in bound")
                .expect("standby answers before cut");
                tokio::time::timeout(BUDGET, async {
                    tokio::select! {
                        result = &mut server_run => {
                            panic!("server ended before native route: {result:?}")
                        }
                        result = &mut client_run => {
                            panic!("client ended before native route: {result:?}")
                        }
                        _ = async {
                            tokio::join!(
                                client_log.wait(&native_event),
                                server_log.wait(&admitted_event),
                            );
                        } => (),
                    }
                })
                .await
                .expect("native route becomes active in bound");
                let cursor = client_log.snapshot().len();
                let allowed = native.counts();
                assert!(
                    allowed[0] > 0 && allowed[1] > 0,
                    "native gate passed real packets in both directions before the cut"
                );
                native.set_blocked(true);
                let cut = tokio::time::Instant::now();
                tokio::time::timeout(Duration::from_secs(25), async {
                    tokio::select! {
                        result = &mut server_run => {
                            panic!("server ended after packet cut: {result:?}")
                        }
                        result = &mut client_run => {
                            panic!("client ended after packet cut: {result:?}")
                        }
                        _ = client_log.wait_after(cursor, changed) => (),
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "route-change event timeout: loss_grace_ms={loss_grace_ms}, elapsed={:?}, native_counts={:?}, client_events={:?}",
                        cut.elapsed(),
                        native.counts(),
                        client_log.snapshot(),
                    )
                });
                cut_elapsed = cut.elapsed();
                let dropped = native.counts();
                assert!(
                    dropped[2] > 0 && dropped[3] > 0,
                    "both native directions dropped real packets after the gate cut: {dropped:?}"
                );
                let _ = client_stop.send(());
                let _ = server_stop.send(());
                let (server_result, client_result) = tokio::time::timeout(BUDGET, async {
                    tokio::join!(&mut server_run, &mut client_run)
                })
                .await
                .expect("roles close in bound");
                server_result.expect("server run succeeds");
                client_result.expect("client run succeeds");
            }
            tokio::time::timeout(BUDGET, client.shutdown())
                .await
                .expect("client shutdown in bound")
                .expect("client shuts down");
            tokio::time::timeout(BUDGET, server.shutdown())
                .await
                .expect("server shutdown in bound")
                .expect("server shuts down");
            echo.close().await;
            transit.close().await.expect("transit closes");
            fixture.close().await;
            cut_elapsed
        })
        .await
        .expect("takeover case completes within bounded diagnostic window")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn takeover_event_observes_configured_loss_grace() {
        let fast = one_case(200, Wide(0xD3, 0xE3), Wide(0xD4, 0xE4), Wide(0xD5, 0xE5)).await;
        let slow = one_case(6000, Wide(0xD6, 0xE6), Wide(0xD7, 0xE7), Wide(0xD8, 0xE8)).await;
        let difference = slow.saturating_sub(fast);
        eprintln!("same route-change event: 200ms={fast:?}, 6000ms={slow:?}, delta={difference:?}");
        assert!(
            difference >= Duration::from_millis(2900),
            "loss grace must affect the same post-cut route event: fast={fast:?}, slow={slow:?}"
        );
    }
}
