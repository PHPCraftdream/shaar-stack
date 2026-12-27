//! Per-source fairness tests of the parked Yggdrasil accept mechanism over
//! real iroh endpoints and real local Yggdrasil transports.

use super::*;

/// A live-key seed tag spread over TWO bytes ("wide"), in the unused 0x60xx range.
pub(super) fn wide_seed(tag: u16) -> [u8; 32] {
    let mut seed = live_seed(0x60);
    seed[4] = tag as u8;
    seed[5] = (tag >> 8) as u8;
    seed
}

/// Step 6 regression over a real endpoint: with `per_source(cap) == 1` a gated
/// contact holds its key's single place, a second dial of the SAME key is
/// refused per-key (the endpoint signals the exact key), and an allowed second
/// client is admitted while parked.
#[tokio::test]
async fn a_parked_contact_holds_the_single_per_source_place_against_its_own_key_only() {
    tokio::time::timeout(Duration::from_secs(90), async {
        async fn bind(
            identity: &Identity,
            bridge: &YggBridge,
            allow: Allowlist,
        ) -> (YggEndpoint, YggPump) {
            YggEndpoint::bind(identity, bridge, allow, Limits::new(2).expect("limits build"))
                .await
                .expect("the Ygg endpoint binds")
        }
        let server_identity = Identity::from_seed(wide_seed(0x6071));
        let client_a_identity = Identity::from_seed(wide_seed(0x6072));
        let client_b_identity = Identity::from_seed(wide_seed(0x6073));
        let (server_transport, port) = live_listener(wide_seed(0x6071)).await;
        let client_a_transport = live_dialer(wide_seed(0x6072), port).await;
        let client_b_transport = live_dialer(wide_seed(0x6073), port).await;
        let server_bridge = YggBridge::new(
            server_transport,
            [client_a_identity.public_key_bytes(), client_b_identity.public_key_bytes()],
        );
        let client_a_bridge =
            YggBridge::new(client_a_transport, [server_identity.public_key_bytes()]);
        let client_b_bridge =
            YggBridge::new(client_b_transport, [server_identity.public_key_bytes()]);
        let server_key = PeerKey::from_iroh(server_identity.transport_key().public());
        let client_a_key = PeerKey::from_iroh(client_a_identity.transport_key().public());
        let client_b_key = PeerKey::from_iroh(client_b_identity.transport_key().public());
        let server_allow = Allowlist::new(&[client_a_key, client_b_key]).expect("allow");
        let client_allow = Allowlist::new(&[server_key]).expect("allow");
        let (mut server, mut server_pump) =
            bind(&server_identity, &server_bridge, server_allow).await;
        let (mut client_a, mut client_a_pump) =
            bind(&client_a_identity, &client_a_bridge, client_allow.clone()).await;
        let (mut client_b, mut client_b_pump) =
            bind(&client_b_identity, &client_b_bridge, client_allow).await;
        let (gate_tx, gate_rx) = watch::channel(false);
        server.install_release_gate_for_tests(gate_rx);
        let parked = server.parked_for_tests();
        let mut connect_a = Box::pin(client_a.connect(server.id()));
        let mut accepting = Box::pin(server.accept());
        tokio::select! {
            result = &mut connect_a => panic!("contact one completed before it parked: {result:?}"),
            _ = until_parked(&parked, 1) => {}
            result = client_a_pump.run() => panic!("client writer stopped: {result:?}"),
            result = server_pump.run() => panic!("server writer stopped: {result:?}"),
            result = &mut accepting => panic!("accept finished while contact one should stay parked: {result:?}"),
        }
        drop(accepting);
        server.gate = None;
        let mut refused = server.refused_key_for_tests();
        let mut connect_a2 = Box::pin(client_a.connect(server.id()));
        let mut accepting = Box::pin(server.accept());
        let key = tokio::select! {
            key = &mut refused => key.expect("the per-key refusal signals its key"),
            result = &mut connect_a2 => panic!("a per-key refusal must not connect: {result:?}"),
            result = client_a_pump.run() => panic!("client writer stopped: {result:?}"),
            result = server_pump.run() => panic!("server writer stopped: {result:?}"),
            result = &mut accepting => panic!("the refused contact must not park: {result:?}"),
        };
        assert_eq!(key, *client_a.id().as_bytes(), "the exact refused key");
        assert_eq!(parked_now(&parked), 1, "the held contact stays parked");
        drop((accepting, connect_a2));
        let mut connect_b = Box::pin(client_b.connect(server.id()));
        let (accepted, connected) = tokio::select! {
            pair = async { tokio::join!(server.accept(), &mut connect_b) } => pair,
            result = client_b_pump.run() => panic!("client writer stopped: {result:?}"),
            result = server_pump.run() => panic!("server writer stopped: {result:?}"),
        };
        assert_eq!(accepted.expect("admitted").peer_id(), PeerKey::from_iroh(client_b.id()));
        assert_eq!(connected.expect("connected").peer_id(), PeerKey::from_iroh(server.id()));
        assert_eq!(parked_now(&parked), 1, "contact one stays parked beside it");
        drop((gate_tx, connect_a, connect_b));
        server.close(&mut server_pump).await.expect("the Ygg server closes");
        client_a.close(&mut client_a_pump).await.expect("client A closes");
        client_b.close(&mut client_b_pump).await.expect("client B closes");
        server_bridge.close().await.expect("the server bridge closes");
        client_a_bridge.close().await.expect("client A's bridge closes");
        client_b_bridge.close().await.expect("client B's bridge closes");
    })
    .await
    .expect("per-source fairness deadline");
}
