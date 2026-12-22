//! The client-side control exchange against raw endpoints: the typed error
//! for a peer that never advertised the control ALPN, and the data ALPN of a
//! mixed-alpn endpoint unaffected by the control fixture.

use std::time::Duration;

use iroh::endpoint::{NetReportConfig, PortmapperConfig};

use super::*;
use crate::network::ALPN;
use crate::network::admission::pq_peer_builder;

/// Binds a raw data-only endpoint that advertises ONLY the data ALPN.
async fn data_only_endpoint(seed: u8) -> iroh::Endpoint {
    pq_peer_builder(&identity(seed))
        .alpns(vec![ALPN.to_vec()])
        .clear_ip_transports()
        .clear_relay_transports()
        .bind_addr(loopback())
        .expect("loopback bind address")
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .bind()
        .await
        .expect("the raw endpoint binds")
}

#[tokio::test(flavor = "multi_thread")]
async fn exchange_to_data_only_endpoint_is_typed_and_bounded() {
    timeout(WAIT, async {
        let raw_server = data_only_endpoint(1).await;
        let address = raw_server.bound_sockets()[0];
        let server_key = PeerKey::from_iroh(raw_server.id());
        let client = bind(2, &[], 1).await;

        // The peer really runs its handshake, so it is its ALPN list that refuses.
        let accept = async {
            let incoming = raw_server.accept().await.expect("the raw endpoint is open");
            assert!(incoming.await.is_err(), "no common ALPN, no connection");
        };
        let dial = super::super::exchange(
            client.raw_endpoint(),
            server_key,
            TransportAddr::Ip(address),
            &Request::AskProof,
        );
        let result = timeout(Duration::from_secs(12), async {
            tokio::join!(dial, accept).0
        })
        .await;
        assert!(
            result.is_ok(),
            "the exchange resolves within its handshake bound, never hangs"
        );
        let outcome = result.expect("checked above");
        assert!(
            outcome.is_err(),
            "a data-only peer serves no control answer"
        );
        assert!(
            matches!(
                outcome,
                Err(NetworkError::Connect { .. } | NetworkError::Handshake { .. })
            ),
            "the failure is typed transport/alpn: {outcome:?}"
        );

        tokio::join!(raw_server.close(), client.close());
    })
    .await
    .expect("data-only exchange deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn data_only_client_still_connects_to_endpoint_advertising_both_alpns() {
    timeout(WAIT, async {
        let raw_client = data_only_endpoint(3).await;
        let server = bind(4, &[key(3)], 1).await;
        let mut harness = Harness::start(server);
        let remote =
            EndpointAddr::from_parts(harness.key.to_iroh(), [TransportAddr::Ip(harness.address)]);

        let (accepted, connection) = tokio::join!(next_accepted(&mut harness), async {
            timeout(Duration::from_secs(10), raw_client.connect(remote, ALPN))
                .await
                .expect("the data dial resolves in time")
                .map_err(NetworkError::from_connect)
                .expect("the data handshake succeeds")
        },);
        let session = match accepted {
            Accepted::Data(session) => session,
            Accepted::Control(_) => panic!("a data-only dial was classified as control"),
        };
        assert_eq!(session.peer_id(), key(3));
        assert_eq!(connection.alpn(), ALPN);
        assert_eq!(
            harness.slots.available_permits(),
            0,
            "the data session took the only slot"
        );

        drop(session);
        drop(connection);
        harness.shutdown().await;
        raw_client.close().await;
    })
    .await
    .expect("data-only client deadline");
}
