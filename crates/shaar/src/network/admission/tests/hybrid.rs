#![forbid(unsafe_code)]

//! PQ-S1 hybrid key-exchange tests. Declared in `admission/mod.rs`
//! (`mod hybrid_tests`), NOT in `tests/base.rs` (which stays at its cap).

use super::*;
use crate::identity::PeerKey;
use std::net::SocketAddr;

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PeerKey {
    PeerKey::from_bytes(identity(seed).public_key_bytes()).expect("public fixture key")
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// The negotiated key-exchange group of a completed session: missing metadata, a
/// downcast failure or a classical group each fail loudly here.
fn negotiated_group(session: &Session) -> rustls::NamedGroup {
    connection_group(&session.connection)
}

/// The same oracle for a raw iroh connection (the positive raw-fixture controls).
fn connection_group(connection: &iroh::endpoint::Connection) -> rustls::NamedGroup {
    let data = connection
        .handshake_data()
        .expect("handshake metadata after a completed handshake");
    let data = data
        .downcast::<noq::crypto::rustls::HandshakeData>()
        .expect("rustls handshake metadata");
    data.negotiated_key_exchange_group
        .expect("key exchange group negotiated on a completed handshake")
}

/// A classical-only peer: the ring default provider with its key-exchange groups
/// replaced by ONLY the classical `X25519` group, passed explicitly to the iroh
/// builder — it never uses the whole Minimal ring provider as-is, so this side
/// can never complete a handshake with the hybrid-only peer policy.
fn classical_builder(seed: u8) -> iroh::endpoint::Builder {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    iroh::Endpoint::builder(presets::Minimal)
        .crypto_provider(Arc::new(provider))
        .secret_key(identity(seed).transport_key())
}

async fn bind_hybrid_server(seed: u8, allowed: PeerKey) -> Endpoint {
    Endpoint::bind(
        &identity(seed),
        loopback(),
        Allowlist::new(&[allowed]).unwrap(),
        Limits::new(1).unwrap(),
    )
    .await
    .expect("bind hybrid server")
}

async fn bind_hybrid_client(seed: u8, allowed: &[PeerKey]) -> Endpoint {
    Endpoint::bind(
        &identity(seed),
        loopback(),
        Allowlist::new(allowed).unwrap(),
        Limits::new(1).unwrap(),
    )
    .await
    .expect("bind hybrid client")
}

async fn bind_pair(server_seed: u8, client_seed: u8) -> (Endpoint, Endpoint, SocketAddr) {
    let server = bind_hybrid_server(server_seed, key(client_seed)).await;
    let client = bind_hybrid_client(client_seed, &[]).await;
    let address = server.local_addr();
    (server, client, address)
}

#[tokio::test(flavor = "multi_thread")]
async fn native_hybrid_endpoints_negotiate_x25519_mlkem768_and_exchange_bytes() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (mut server, client, address) = bind_pair(67, 68).await;
        let (accepted, connected) = tokio::join!(server.accept(), client.connect(key(67), address));
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(accepted.peer_id(), key(68));
        assert_eq!(connected.peer_id(), key(67));
        // Both TLS roles ran the hybrid-only provider: each side sees the same group.
        assert_eq!(
            negotiated_group(&accepted),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            negotiated_group(&connected),
            rustls::NamedGroup::X25519MLKEM768
        );
        // Exact owned bytes, verified in each direction (not only handshake metadata).
        let payload: Vec<u8> = (0..64 * 1024)
            .map(|i| u8::try_from(i % 249).unwrap())
            .collect();
        let client_side = async {
            let (mut send, mut receive) = connected.connection.open_bi().await.unwrap();
            send.write_all(&payload).await.unwrap();
            send.finish().unwrap();
            let echoed = receive.read_to_end(128 * 1024).await.unwrap();
            assert_eq!(echoed.as_slice(), payload.as_slice());
        };
        let server_side = async {
            let (mut echo_send, mut echo_receive) = accepted.connection.accept_bi().await.unwrap();
            let incoming = echo_receive.read_to_end(128 * 1024).await.unwrap();
            assert_eq!(incoming.as_slice(), payload.as_slice());
            echo_send.write_all(&incoming).await.unwrap();
            echo_send.finish().unwrap();
        };
        tokio::join!(client_side, server_side);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("hybrid native positive deadline");
}

/// Incompatible key-exchange groups must fail the handshake BEFORE any session exists.
/// No forwarding/handler is constructed in this fixture: with no session admitted there
/// is no target route to observe, so the failure is asserted at the endpoint/handshake
/// boundary and no handler-level oracle exists or is fabricated.
#[tokio::test(flavor = "multi_thread")]
async fn classical_and_hybrid_peers_never_complete_a_handshake_in_either_role() {
    tokio::time::timeout(Duration::from_secs(40), async {
        // Direction A: hybrid product server, classical raw client. Only these two
        // endpoints exist; no unused same-identity product peer is bound.
        let mut server = bind_hybrid_server(67, key(68)).await;
        let address = server.local_addr();
        let classical = classical_builder(68)
            .alpns(vec![ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(loopback())
            .unwrap()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .unwrap();
        let remote = EndpointAddr::from_parts(key(67).to_iroh(), [TransportAddr::Ip(address)]);
        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(server.accept(), classical.connect(remote, ALPN))
        })
        .await
        .expect("incompatible-group handshake must fail, not stall");
        // No session exists: the product server must surface its typed handshake-stage
        // failure (`Handshake { kind }`, `kind` Sha'ar-owned and possibly `Other`, which
        // is NOT read as proof of no-common-group). `from_handshake` maps ONLY a
        // `ConnectionError::TimedOut` to `Deadline`, so this shape excludes the timeout;
        // allowlist, wrong-key, ALPN and capacity outcomes are ruled out too.
        assert!(!matches!(accepted, Err(NetworkError::Deadline)));
        assert!(!matches!(accepted, Err(NetworkError::AccessDenied)));
        assert!(!matches!(accepted, Err(NetworkError::PeerMismatch)));
        assert!(!matches!(accepted, Err(NetworkError::Protocol)));
        assert!(!matches!(accepted, Err(NetworkError::Capacity)));
        assert!(
            matches!(accepted, Err(NetworkError::Handshake { .. })),
            "the server must report its typed handshake-stage failure"
        );
        match connected {
            Err(iroh::endpoint::ConnectError::Connecting { source, .. }) => {
                // A timeout cause is rejected outright; otherwise either a TLS-stage
                // handshake failure or a NON-timeout transport/alert cause is accepted
                // (the exact no-common-group cause is not exposed, and a generic one is
                // never equated with it).
                let timed_out = matches!(
                    source,
                    iroh::endpoint::ConnectingError::ConnectionError {
                        source: iroh::endpoint::ConnectionError::TimedOut,
                        ..
                    }
                );
                let tls_stage = matches!(
                    source,
                    iroh::endpoint::ConnectingError::ConnectionError { .. }
                ) || matches!(
                    source,
                    iroh::endpoint::ConnectingError::HandshakeFailure { .. }
                );
                assert!(!timed_out, "the failure must not be an idle timeout");
                assert!(tls_stage, "expected a TLS-stage connecting failure");
            }
            Err(_) => panic!("dial must fail in the connecting stage"),
            Ok(_) => panic!("the incompatible dial must not succeed"),
        }
        // The admission permit of the failed attempt is returned.
        assert_eq!(server.slots.available_permits(), 1);
        tokio::join!(server.close(), classical.close());

        // Positive control A: the SAME product server and raw client chain and identity
        // 67/68 as direction A, with ONLY the classical provider replaced by the shared
        // hybrid provider — this rules out a broken raw fixture (identity, ALPN,
        // address) behind the negative result above.
        let mut server = bind_hybrid_server(67, key(68)).await;
        let address = server.local_addr();
        let raw_client = pq_peer_builder(&identity(68))
            .alpns(vec![ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(loopback())
            .unwrap()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .unwrap();
        let remote = EndpointAddr::from_parts(key(67).to_iroh(), [TransportAddr::Ip(address)]);
        let (accepted, connected) = tokio::join!(server.accept(), raw_client.connect(remote, ALPN));
        let accepted = accepted.expect("hybrid control A must admit");
        let connected = connected.expect("hybrid control A must connect");
        assert_eq!(accepted.peer_id(), key(68));
        assert_eq!(connected.remote_id(), key(67).to_iroh());
        assert_eq!(
            connection_group(&accepted.connection),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            connection_group(&connected),
            rustls::NamedGroup::X25519MLKEM768
        );
        tokio::join!(server.close(), raw_client.close());

        // Direction B: classical raw server, hybrid PRODUCT SDK client.
        let classical_server = classical_builder(67)
            .alpns(vec![ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(loopback())
            .unwrap()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .unwrap();
        let client = bind_hybrid_client(68, &[key(67)]).await;
        let server_address = classical_server.bound_sockets()[0];
        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(
                async {
                    let incoming = classical_server.accept().await.unwrap();
                    incoming.await
                },
                client.connect(key(67), server_address),
            )
        })
        .await
        .expect("incompatible-group handshake must fail, not stall");
        assert!(accepted.is_err(), "no session may exist");
        // The raw classical server's incoming must resolve to a handshake-stage
        // `ConnectingError`: a timeout cause is rejected, and a TLS-stage alert or a
        // handshake failure is accepted; a generic cause is never equated with
        // no-common-group. Wrong-key, ALPN and capacity cannot arise here (identities,
        // ALPN and a real reachable socket are used), and a local reject is refused.
        match accepted {
            Err(iroh::endpoint::ConnectingError::ConnectionError { source, .. }) => {
                assert!(
                    !matches!(source, iroh::endpoint::ConnectionError::TimedOut),
                    "the failure must not be an idle timeout"
                );
            }
            Err(iroh::endpoint::ConnectingError::HandshakeFailure { .. }) => {}
            Err(_) => panic!("expected a handshake-stage connecting failure"),
            Ok(_) => panic!("no session may exist"),
        }
        // The product client's dial must fail. A rejected handshake surfaces either
        // as the typed connect-stage shape (`Connect { kind }`, where `kind` is
        // Sha'ar-owned and may be `Other`, which is NOT read as proof of
        // no-common-group) or as the dial's own `Deadline` (the product retries
        // until its deadline; observed in CI). The wrong-cause outcomes (allowlist,
        // wrong key, protocol, capacity) are ruled out explicitly; the raw server
        // above already proved a handshake-stage failure, and positive control B
        // below proves that the same chain connects with the hybrid provider.
        assert!(connected.is_err(), "the incompatible dial must not succeed");
        assert!(!matches!(connected, Err(NetworkError::AccessDenied)));
        assert!(!matches!(connected, Err(NetworkError::PeerMismatch)));
        assert!(!matches!(connected, Err(NetworkError::Protocol)));
        assert!(!matches!(connected, Err(NetworkError::Capacity)));
        match connected {
            Err(NetworkError::Connect { .. } | NetworkError::Deadline) => {}
            Err(_) => panic!("expected a connect-stage or deadline failure"),
            Ok(_) => panic!("the incompatible dial must not succeed"),
        }
        // The product client's admission permit is returned after the failure.
        assert_eq!(client.slots.available_permits(), 1);
        tokio::join!(classical_server.close(), client.close());

        // Positive control B: the SAME raw server chain (ALPN, no IP transports,
        // loopback bind, portmapper disabled, minimal net report) and product client
        // with identities 67/68 as direction B, with ONLY the classical provider
        // replaced by the shared hybrid provider.
        let raw_server = pq_peer_builder(&identity(67))
            .alpns(vec![ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(loopback())
            .unwrap()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .unwrap();
        let client = bind_hybrid_client(68, &[key(67)]).await;
        let server_address = raw_server.bound_sockets()[0];
        let (accepted, connected) = tokio::join!(
            async {
                let incoming = raw_server.accept().await.unwrap();
                incoming.await
            },
            client.connect(key(67), server_address),
        );
        let accepted = accepted.expect("hybrid control B must accept");
        let connected = connected.expect("hybrid control B must connect");
        assert_eq!(connected.peer_id(), key(67));
        assert_eq!(accepted.remote_id(), key(68).to_iroh());
        assert_eq!(
            connection_group(&accepted),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            negotiated_group(&connected),
            rustls::NamedGroup::X25519MLKEM768
        );
        tokio::join!(raw_server.close(), client.close());

        // Positive control: SAME identities, allowlist, ALPN and address semantics with
        // hybrid on BOTH sides completes — the failures above are the group mismatch,
        // not a broken fixture.
        let (mut server, client, address) = bind_pair(67, 68).await;
        let (accepted, connected) = tokio::join!(server.accept(), client.connect(key(67), address));
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(
            negotiated_group(&accepted),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            negotiated_group(&connected),
            rustls::NamedGroup::X25519MLKEM768
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("incompatible-group deadline");
}

/// Relocated from `tests/base.rs` (line cap): an unoffered ALPN cannot create a
/// product SDK Session. The raw dial's `connect` future is NOT required to resolve:
/// under the hybrid provider a rustls ALPN fatal alert can leave the raw client's
/// connection pending while the server side has already failed (the close packet
/// is queued only after path validation, which a fresh server path never gains),
/// so the oracle is the SERVER's typed handshake-stage error. The raw future is
/// dropped if it is still pending. A same-configuration positive control with the
/// valid ALPN proves the fixture (identity 67/68, allowlist, provider, address)
/// connects, so the sole negative change is the offered ALPN `b"shaar/tcp/1"`.
#[tokio::test(flavor = "multi_thread")]
async fn an_unoffered_alpn_cannot_produce_an_sdk_session() {
    tokio::time::timeout(Duration::from_secs(25), async {
        // Negative: identical chain to the positive control, only the dial ALPN differs.
        let mut server = bind_hybrid_server(67, key(68)).await;
        let address = server.local_addr();
        let raw = pq_peer_builder(&identity(68))
            .alpns(vec![ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(loopback())
            .unwrap()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .unwrap();
        let remote = EndpointAddr::from_parts(key(67).to_iroh(), [TransportAddr::Ip(address)]);
        let accepted = {
            let mut connect = Box::pin(raw.connect(remote, b"shaar/tcp/1"));
            let mut accept = Box::pin(server.accept());
            let mut dial_ended = false;
            loop {
                tokio::select! {
                    biased;
                    result = &mut accept => break result,
                    result = &mut connect, if !dial_ended => {
                        // The dial may resolve first, and only with the connect-stage
                        // shape; the server-side oracle below stays the decisive assertion.
                        assert!(
                            matches!(result, Err(iroh::endpoint::ConnectError::Connecting { .. })),
                            "an unoffered ALPN must fail while connecting: {result:?}"
                        );
                        dial_ended = true;
                    }
                }
            }
        };
        assert!(!matches!(accepted, Err(NetworkError::Deadline)));
        assert!(!matches!(accepted, Err(NetworkError::AccessDenied)));
        assert!(!matches!(accepted, Err(NetworkError::PeerMismatch)));
        assert!(!matches!(accepted, Err(NetworkError::Protocol)));
        assert!(!matches!(accepted, Err(NetworkError::Capacity)));
        assert!(
            matches!(accepted, Err(NetworkError::Handshake { .. })),
            "the server must report its typed handshake-stage ALPN failure: {accepted:?}"
        );
        assert_eq!(server.slots.available_permits(), 1);
        tokio::join!(server.close(), raw.close());

        // Positive control: SAME server policy helper, provider, identities, allowlist,
        // address semantics and raw fixture chain; only the offered ALPN is the valid
        // `ALPN`, and the group compatibility of the pair is verified.
        let mut server = bind_hybrid_server(67, key(68)).await;
        let address = server.local_addr();
        let raw_client = pq_peer_builder(&identity(68))
            .alpns(vec![ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(loopback())
            .unwrap()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .unwrap();
        let remote = EndpointAddr::from_parts(key(67).to_iroh(), [TransportAddr::Ip(address)]);
        let (accepted, connected) = tokio::join!(server.accept(), raw_client.connect(remote, ALPN));
        let accepted = accepted.expect("the valid-ALPN control must admit");
        let connected = connected.expect("the valid-ALPN control must connect");
        assert_eq!(accepted.peer_id(), key(68));
        assert_eq!(connected.remote_id(), key(67).to_iroh());
        assert_eq!(
            connection_group(&accepted.connection),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            connection_group(&connected),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(server.slots.available_permits(), 0);
        tokio::join!(server.close(), raw_client.close());
    })
    .await
    .expect("SDK ALPN rejection deadline");
}

/// An allowlist-ABSENT caller (identity 68, the allowlist holds only 69) that
/// dials with the CORRECT server pin (67) but only the classical X25519 group
/// fails the handshake on both sides — the same typed server oracle as the
/// incompatible-group direction A above. The refusal observer must stay
/// silent for a FAILED auth: no record, no overflow, and the admission slot
/// is returned.
#[tokio::test(flavor = "multi_thread")]
async fn an_absent_classical_caller_fails_the_handshake_without_a_record() {
    tokio::time::timeout(Duration::from_secs(40), async {
        let mut server = bind_hybrid_server(67, key(69)).await;
        let receiver = server.allowlist().install_refusal_observer();
        let address = server.local_addr();
        let classical = classical_builder(68)
            .alpns(vec![ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(loopback())
            .unwrap()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .unwrap();
        let remote = EndpointAddr::from_parts(key(67).to_iroh(), [TransportAddr::Ip(address)]);
        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(server.accept(), classical.connect(remote, ALPN))
        })
        .await
        .expect("the absent classical handshake must fail, not stall");
        assert!(connected.is_err(), "the classical dial must not succeed");
        assert!(
            matches!(accepted, Err(NetworkError::Handshake { .. })),
            "the server must report its typed handshake-stage failure: {accepted:?}"
        );
        assert!(
            receiver.take().is_empty(),
            "a failed auth must not be recorded as an unlisted refusal"
        );
        assert_eq!(receiver.overflow_count(), 0);
        assert_eq!(server.slots.available_permits(), 1);
        tokio::join!(server.close(), classical.close());
    })
    .await
    .expect("absent classical caller deadline");
}
