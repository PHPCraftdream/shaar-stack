#![forbid(unsafe_code)]

use super::*;

/// #963.1/.2 live regression: an authenticated but unlisted peer dialing the
/// native data path observes the access-denied close code with an empty
/// reason, the Server's accept answers `AccessDenied`, and no session is
/// published on either side. With the shared refusal observer installed on
/// the Server's live table before the second unlisted dial, that dial is
/// observed with a local timestamp, a later dial is observed again, and an
/// explicitly `Refused` key is denied but recorded nowhere. The known
/// contact's control connection is untouched.
///
/// Ordering note: the first unlisted dial runs before the shared refusal
/// observer is installed, so it is recorded nowhere; the observer only sees
/// the dials after installation.
/// cancel-safe: NO — the outer deadline aborts fixture tasks.
#[tokio::test(flavor = "multi_thread")]
async fn an_unlisted_peer_on_the_native_data_path_is_closed_with_the_denial_code() {
    use iroh::endpoint::{ConnectionError, VarInt};

    let unlisted = Identity::generate();
    let explicitly_refused = Identity::generate();
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut fixture = Fixture::start().await;
        // The actual server slot count: refusals must never change it.
        let server_permits = fixture.server.admission_slots().available_permits();
        assert!(server_permits > 0);
        // A present but explicitly refused key: denied, never recorded.
        let refused_key = PeerKey::from_iroh(explicitly_refused.transport_key().public());
        let refused_allowlist = fixture.server.allowlist();
        refused_allowlist.allow(refused_key).unwrap();
        refused_allowlist
            .set_access(refused_key, crate::network::KeyAccess::Refused)
            .unwrap();

        let stranger = Endpoint::bind(
            &unlisted,
            loopback(),
            Allowlist::default(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let stranger_key = PeerKey::from_iroh(unlisted.transport_key().public());
        let target = EndpointAddr::from_parts(
            fixture.server.id(),
            [TransportAddr::Ip(fixture.server.local_addr())],
        );
        // An async closure, so both arguments stay references: no move of
        // the shared target and no per-call borrow clash on the endpoint.
        let dial = async |endpoint: &Endpoint, target: &EndpointAddr| {
            endpoint.inner.connect(target.clone(), ALPN).await.unwrap()
        };
        let (outbound, denied) = tokio::join!(dial(&stranger, &target), fixture.server.accept());
        assert!(
            matches!(denied, Err(NetworkError::AccessDenied)),
            "the Server must deny the unlisted handshake, got {denied:?}"
        );
        assert_eq!(
            fixture.server.admission_slots().available_permits(),
            server_permits,
            "a refused data handshake takes no server session permit"
        );
        let closed = outbound.closed().await;
        match closed {
            ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, VarInt::from_u32(1));
                assert!(close.reason.is_empty(), "the denial reason must be empty");
            }
            other => panic!("expected the application denial close, got {other:?}"),
        }

        // #963.2: install the shared observer after the first dial has fully
        // closed — it sees just post-install refusals, with no backlog.
        let receiver = fixture.server.allowlist().install_refusal_observer();
        assert!(receiver.take().is_empty(), "no backlog at installation");

        // A second unlisted dial, now observed: the first recorded refusal.
        let (outbound, denied) = tokio::join!(dial(&stranger, &target), fixture.server.accept());
        assert!(matches!(denied, Err(NetworkError::AccessDenied)));
        let closed = outbound.closed().await;
        let ConnectionError::ApplicationClosed(close) = closed else {
            panic!("expected the application denial close, got {closed:?}")
        };
        assert_eq!(close.error_code, VarInt::from_u32(1));
        assert!(close.reason.is_empty());
        assert_eq!(
            fixture.server.admission_slots().available_permits(),
            server_permits,
            "no refusal changed the server slot count"
        );
        let records = receiver.take();
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].key, stranger_key);
        assert!(records[0].at_millis > 0, "the record carries a timestamp");

        // A third unlisted dial proves the observer re-records the stranger.
        let (outbound, denied) = tokio::join!(dial(&stranger, &target), fixture.server.accept());
        assert!(matches!(denied, Err(NetworkError::AccessDenied)));
        let closed = outbound.closed().await;
        assert!(matches!(closed, ConnectionError::ApplicationClosed(_)));
        let records = receiver.take();
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].key, stranger_key, "{records:?}");

        // The explicitly refused key gets the same denial but no record.
        let refused_client = Endpoint::bind(
            &explicitly_refused,
            loopback(),
            Allowlist::default(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let (outbound, denied) =
            tokio::join!(dial(&refused_client, &target), fixture.server.accept());
        assert!(matches!(denied, Err(NetworkError::AccessDenied)));
        let closed = outbound.closed().await;
        match closed {
            ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, VarInt::from_u32(1));
                assert!(close.reason.is_empty());
            }
            other => panic!("expected the application denial close, got {other:?}"),
        }
        assert!(
            receiver.take().is_empty(),
            "an explicit Refused key is never recorded"
        );
        assert_eq!(
            fixture.server.admission_slots().available_permits(),
            server_permits,
            "a refused data handshake takes no server session permit"
        );

        let (outbound, denied) = tokio::join!(
            stranger
                .inner
                .connect(target.clone(), crate::network::CONTROL_ALPN),
            fixture.server.accept()
        );
        assert!(
            matches!(denied, Err(NetworkError::AccessDenied)),
            "{denied:?}"
        );
        let closed = outbound.unwrap().closed().await;
        assert!(matches!(
            closed,
            ConnectionError::ApplicationClosed(close) if close.error_code == VarInt::from_u32(1)
        ));
        assert!(
            receiver.take().is_empty(),
            "a control-only attempt is never recorded"
        );
        refused_client.close().await;
        stranger.close().await;
        fixture.control_is_open().await;
        fixture.close().await;
    })
    .await
    .expect("bounded unlisted native denial fixture");
}
