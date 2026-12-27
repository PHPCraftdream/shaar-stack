//! #963.2 hit-path refusal-observer regression: only the bound absent data
//! peer is recorded; every denial closes with the literal access-denied code
//! and no denial holds a session permit. Real hit endpoints, no model.

use super::*;
use crate::network::KeyAccess;

/// Drives one denied exchange: a raw `inner.connect` dial joined with the
/// bound (or unbound) accept, asserting the terminal close code `1` with an
/// empty reason on the dialer connection.
async fn denial_close(
    dialer: &HitEndpoint,
    server: &HitEndpoint,
    target: &EndpointAddr,
    alpn: &'static [u8],
    expected: Option<PeerKey>,
) {
    let (outbound, accepted) = tokio::join!(dialer.inner.connect(target.clone(), alpn), async {
        match expected {
            Some(expected) => server.accept_any_expected(expected).await,
            None => server.accept_any().await,
        }
    },);
    if expected.is_some_and(|key| key != dialer.id()) {
        assert!(
            matches!(accepted, Err(NetworkError::PeerMismatch)),
            "unexpected accept result with expected {expected:?}"
        );
    } else {
        assert!(
            matches!(accepted, Err(NetworkError::AccessDenied)),
            "unexpected accept result with expected {expected:?}"
        );
    }
    let outbound = outbound.expect("the handshake completes before the denial close");
    match outbound.closed().await {
        iroh::endpoint::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                close.error_code,
                iroh::endpoint::VarInt::from_u32(1),
                "the denial carries the literal wire code"
            );
            assert!(close.reason.is_empty(), "the denial reason is empty");
        }
        other => panic!("expected the access-denied close, got {other:?}"),
    }
}

#[tokio::test]
async fn the_hit_observer_records_only_the_expected_unlisted_data_peer() {
    let stranger_key = key(0xD3);
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(0xD2, &[key(0xD1)], pool(2)).await;
        let receiver = server.allowlist.install_refusal_observer();
        let (server_socket, server_address) = socket().await;
        let (stranger_socket, stranger_address) = socket().await;
        server
            .attach(server_socket, stranger_address, never)
            .unwrap();
        let mut stranger = bind(0xD3, &[key(0xD2)], pool(2)).await;
        stranger
            .attach(stranger_socket, server_address, never)
            .unwrap();
        let target = EndpointAddr::from_parts(
            server.id().to_iroh(),
            [TransportAddr::Custom(hit_custom_addr(server_address))],
        );

        denial_close(&stranger, &server, &target, ALPN, Some(stranger_key)).await;
        let records = receiver.take();
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].key, stranger_key, "{records:?}");
        assert!(records[0].at_millis > 0, "{records:?}");
        assert_eq!(server.slots.available_permits(), 2);

        denial_close(&stranger, &server, &target, ALPN, None).await;
        assert!(
            receiver.take().is_empty(),
            "an unbound accept records nothing"
        );

        denial_close(
            &stranger,
            &server,
            &target,
            CONTROL_ALPN,
            Some(stranger_key),
        )
        .await;
        assert!(
            receiver.take().is_empty(),
            "a control-ALPN attempt records nothing"
        );

        denial_close(&stranger, &server, &target, ALPN, Some(key(0xD1))).await;
        assert!(
            receiver.take().is_empty(),
            "an expected-key mismatch records nothing"
        );

        server.allowlist.allow(stranger_key).unwrap();
        server
            .allowlist
            .set_access(stranger_key, KeyAccess::Refused)
            .unwrap();
        denial_close(&stranger, &server, &target, ALPN, Some(stranger_key)).await;
        assert!(
            receiver.take().is_empty(),
            "an explicit Refused key records nothing"
        );
        assert_eq!(server.slots.available_permits(), 2);

        stranger.close().await;
        server.close().await;
    })
    .await
    .expect("hit refusal-observer deadline");
}
