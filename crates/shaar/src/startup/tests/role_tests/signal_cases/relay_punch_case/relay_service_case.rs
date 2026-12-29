//! Two signal-only roles pin the relay of a separate SDK Server.

use super::super::super::fixtures::Wide;
use super::{
    Allowlist, ClientRole, Identity, Ipv4Addr, Limits, PathKind, PeerKey, PublicKey,
    RELAY_PUNCH_BUDGET, RelayAddr, RoleEvent, SocketAddr, bare_client, carrier_server,
    client_role_config, echo_target, forward_and_echo, oneshot, pub_key_hex, role_logs,
    silent_bootstrap, start_listener, tuned_policy,
};
use crate::config::{Fallback, PublishAddress};
use crate::startup::facade::tests::Flake959Guard;
use crate::startup::facade::{AllowList, Network, NetworkSpec, RelayService, Server};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sdk_owned_relay_negotiates_exact_payload_refuses_unlisted_key_and_joins_free() {
    let mut flake = Flake959Guard::new("setup", || "SDK-owned relay and pinned roles".into());
    tokio::time::timeout(
        RELAY_PUNCH_BUDGET,
        Box::pin(async {
            let (_silent, bootstrap) = silent_bootstrap();
            let (transit, port) = start_listener(Wide(0xA8, 0x01)).await;
            let uri = format!("tcp://{}:{port}", Ipv4Addr::LOCALHOST);
            let (echo, target) = echo_target().await;
            let service = Identity::generate();
            let caller = Identity::generate();
            let allowed = [PeerKey::of(&service), PeerKey::of(&caller)];
            let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            let owner = Server::builder(Identity::generate())
                // Another key than the relay serves: its own list decides, not this one.
                .allow(AllowList::new([PeerKey::of(&Identity::generate())]).expect("owner list"))
                .handler(|_: PeerKey, _: crate::network::ServiceStream| async {})
                .network(Network::Custom(NetworkSpec {
                    bootstrap: vec![bootstrap.to_string()],
                    ygg_peers: vec![uri.clone()],
                    ..NetworkSpec::default()
                }))
                .fallback(Fallback::Signal)
                .publish_address(PublishAddress::Off)
                .relay(RelayService::new(Identity::generate(), bind).keys(allowed))
                .build()
                .expect("owner builds");
            flake.mark("owner start");
            let owner = owner.start().await.expect("owner starts");
            let relay = owner.relay().expect("owner bound its relay").clone();
            let pin = RelayAddr::new(relay.id.parse().expect("relay peer id"), relay.address)
                .expect("usable relay address");

            flake.mark("pinned roles");
            let mut server = carrier_server(
                &service,
                Allowlist::new(&[PeerKey::of(&caller)]).expect("service allowlist"),
                pin,
                port,
                target,
                bootstrap,
            )
            .await;
            let (_, log) = role_logs();
            let config = client_role_config(
                &pub_key_hex(&service),
                bootstrap,
                &relay.id,
                relay.address,
                &uri,
                "signal",
                None,
            );
            let mut client = ClientRole::with_events(
                config,
                &caller,
                Limits::new(4).expect("limits"),
                tuned_policy(),
                log.clone(),
            )
            .expect("client builds");
            client.start().await.expect("client starts");

            flake.mark("relay negotiation");
            let (stop_server, stopped_server) = oneshot::channel::<()>();
            let (stop_client, stopped_client) = oneshot::channel::<()>();
            {
                let mut server_shutdown = std::pin::pin!(async move {
                    let _ = stopped_server.await;
                });
                let mut client_shutdown = std::pin::pin!(async move {
                    let _ = stopped_client.await;
                });
                let mut server_run = Box::pin(server.run(&mut server_shutdown));
                let mut client_run = Box::pin(client.run(&mut client_shutdown));
                // No direct hint, Mainline reply or injected punch candidates.
                let native =
                    |event: &RoleEvent| matches!(event, RoleEvent::RouteActive(PathKind::Native));
                tokio::select! {
                    result = &mut server_run => panic!("server ended negotiating: {result:?}"),
                    result = &mut client_run => panic!("client ended negotiating: {result:?}"),
                    _ = log.wait(&native) => {}
                }
                let ready = |event: &RoleEvent| matches!(event, RoleEvent::ListenerReady(_));
                let Some(RoleEvent::ListenerReady(listener)) = log.find(&ready) else {
                    panic!("client listener missing after negotiation");
                };
                flake.mark("forwarded echo");
                forward_and_echo(
                    listener,
                    b"sdk-owned-relay",
                    &mut server_run,
                    &mut client_run,
                    "owned relay",
                )
                .await;
                assert_eq!(echo.count(), 1);
                stop_server.send(()).expect("server running");
                stop_client.send(()).expect("client running");
                let (s, c) = tokio::join!(server_run, client_run);
                s.expect("server run joins");
                c.expect("client run joins");
            }
            let (s, c) = tokio::join!(server.shutdown(), client.shutdown());
            s.expect("server closes");
            c.expect("client closes");

            // Reserve directly: neither service admission nor an absent target can explain refusal.
            flake.mark("unlisted reservation");
            let key = PublicKey::from_bytes(&service.public_key_bytes()).expect("service key");
            let stranger = bare_client(&Identity::generate(), key).await;
            let before = relay.authenticated_refusals();
            assert!(stranger.reserve_relay(pin).await.is_err());
            assert!(
                relay.authenticated_refusals() > before,
                "relay refused the authenticated key"
            );
            stranger.close().await.expect("unlisted endpoint closes");

            flake.mark("joined owner shutdown");
            owner.shutdown().await.expect("owner joins");
            assert!(!relay.running());
            let _rebound = tokio::net::TcpListener::bind(relay.address)
                .await
                .expect("joined stop releases relay TCP port");
            echo.close().await;
            transit.close().await.expect("transit closes");
        }),
    )
    .await
    .expect("owned relay case completes in real time");
}
