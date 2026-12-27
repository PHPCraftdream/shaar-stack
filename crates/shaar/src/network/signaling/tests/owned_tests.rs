#[path = "relay_fixture.rs"]
pub(super) mod relay_fixture;
#[path = "release.rs"]
mod release;

use super::*;
use crate::identity::PeerKey;
use crate::network::{ALPN, FailureKind, Session};
use futures::StreamExt;
use iroh::{EndpointAddr, TransportAddr, endpoint::QuicTransportConfig};
use std::{cell::Cell, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, UdpSocket},
};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}
fn public(identity: &Identity) -> PublicKey {
    identity.transport_key().public()
}

fn trace_paths(label: &str, session: &Session) {
    for path in session.connection.paths().iter() {
        let kind = match path.remote_addr() {
            TransportAddr::Ip(_) => "native",
            TransportAddr::Custom(_) => "custom",
            TransportAddr::Relay(_) => "relay",
            _ => "unknown",
        };
        eprintln!(
            "{label}: path={:?} kind={kind} selected={} rtt={:?}",
            path.id(),
            path.is_selected(),
            path.rtt()
        );
    }
}

#[tokio::test]
async fn explicit_native_bind_keeps_only_the_requested_socket_family() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for native in ["127.0.0.1:0", "[::1]:0"] {
            let endpoint = SignaledEndpoint::bind(
                &Identity::generate(),
                native.parse().unwrap(),
                loopback(),
                &[],
                Limits::new(1).unwrap(),
            )
            .await
            .unwrap();
            let sockets = endpoint.endpoint.bound_native_sockets();
            assert_eq!(sockets, vec![endpoint.local_addr()]);
            assert_eq!(sockets[0].is_ipv6(), native.starts_with('['));
            let witness = release::held_inodes(&sockets);
            endpoint.close().await.unwrap();
            release::assert_released(&sockets, &witness);
        }
    })
    .await
    .expect("explicit single-family binds and joined close finish within the bound");
}

#[tokio::test]
async fn composed_native_ipv6_carries_app_with_fresh_and_shared_admission() {
    tokio::time::timeout(Duration::from_secs(30), async {
        for shared in [false, true] {
            let a = Identity::generate();
            let b = Identity::generate();
            let limits = Limits::new(2).unwrap();
            let slots = crate::network::AdmissionSlots::of(2);
            // The opposite endpoint is IPv6-only, so IPv4 cannot rescue the test.
            let client = if shared {
                SignaledEndpoint::bind(
                    &a,
                    "[::1]:0".parse().unwrap(),
                    loopback(),
                    &[public(&b)],
                    limits,
                )
                .await
            } else {
                SignaledEndpoint::bind_composed(&a, loopback(), &[public(&b)], limits, None).await
            }
            .unwrap();
            let mut server = if shared {
                SignaledEndpoint::bind_composed(
                    &b,
                    loopback(),
                    &[public(&a)],
                    limits,
                    Some(slots.clone()),
                )
                .await
            } else {
                SignaledEndpoint::bind(
                    &b,
                    "[::1]:0".parse().unwrap(),
                    loopback(),
                    &[public(&a)],
                    limits,
                )
                .await
            }
            .unwrap();
            let composed = if shared { &server } else { &client };
            let composed_sockets = composed.endpoint.bound_native_sockets();
            assert_eq!(composed_sockets.len(), 2);
            assert!(composed.local_addr().is_ipv4());
            assert!(composed_sockets.iter().any(SocketAddr::is_ipv6));
            let server_v6 = server
                .endpoint
                .bound_native_sockets()
                .into_iter()
                .find(SocketAddr::is_ipv6)
                .expect("native IPv6 socket bound");
            let destination =
                SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), server_v6.port());
            let (connected, accepted) =
                tokio::join!(client.connect(server.id(), destination), server.accept(),);
            let connected = connected.unwrap();
            let accepted = accepted.unwrap();
            let payload = b"native IPv6 application bytes";
            let send = async {
                let (mut tx, mut rx) = connected.connection.open_bi().await.unwrap();
                tx.write_all(payload).await.unwrap();
                tx.finish().unwrap();
                assert_eq!(rx.read_to_end(128).await.unwrap(), payload);
            };
            let echo = async {
                let (mut tx, mut rx) = accepted.connection.accept_bi().await.unwrap();
                let bytes = rx.read_to_end(128).await.unwrap();
                assert_eq!(bytes, payload);
                tx.write_all(&bytes).await.unwrap();
                tx.finish().unwrap();
            };
            tokio::join!(send, echo);
            for session in [&connected, &accepted] {
                assert!(session.connection.paths().iter().any(|path| {
                    matches!(path.remote_addr(), TransportAddr::Ip(address) if address.is_ipv6())
                        && path.stats().frame_tx.stream > 0 && path.stats().frame_rx.stream > 0
                }), "real IPv6 APP transmit and receive must be observed");
            }
            drop((connected, accepted));
            if shared {
                assert_eq!(slots.available_permits(), 2);
            }
            let witness = release::held_inodes(&composed_sockets);
            let (a_close, b_close) = tokio::join!(client.close(), server.close());
            a_close.unwrap();
            b_close.unwrap();
            release::assert_released(&composed_sockets, &witness);
        }
    })
    .await
    .expect("composed IPv6 APP and joined close finish within the bound");
}

#[tokio::test(flavor = "current_thread")]
async fn native_app_and_both_joined_backends_close_with_sessions_and_factories_retained() {
    let phase = Cell::new("bind endpoints");
    let send_phase = Cell::new("not started");
    let receive_phase = Cell::new("not started");
    let control_connect = Cell::new("not started");
    let control_accept = Cell::new("not started");
    let native_connect = Cell::new("not started");
    let native_accept = Cell::new("not started");
    tokio::time::timeout(Duration::from_secs(25), async {
        let a = Identity::generate();
        let b = Identity::generate();
        let client =
            SignaledEndpoint::bind(&a, loopback(), loopback(), &[public(&b)], Limits::default())
                .await
                .unwrap();
        let mut server =
            SignaledEndpoint::bind(&b, loopback(), loopback(), &[public(&a)], Limits::default())
                .await
                .unwrap();
        let native = [client.local_addr(), server.local_addr()];
        let signaling = [client.signaling_addr(), server.signaling_addr()];
        let retained = client.signaling_owner().unwrap().factory.clone();
        phase.set("custom negotiation");
        let server_id = server.id();
        let server_signaling = server.signaling_addr();
        let (control, control_accepted) = tokio::join!(
            async {
                control_connect.set("waiting");
                let result = client.connect_signaling(server_id, server_signaling).await;
                control_connect.set(if result.is_ok() { "ok" } else { "error" });
                if let Err(error) = &result { eprintln!("control connect error: {error:?}"); }
                result
            },
            async {
                control_accept.set("waiting");
                let result = server.accept().await;
                control_accept.set(if result.is_ok() { "ok" } else { "error" });
                if let Err(error) = &result { eprintln!("control accept error: {error:?}"); }
                result
            }
        );
        let (control, control_accepted) = (control.unwrap(), control_accepted.unwrap());
        assert_eq!(control.peer_id(), PeerKey::from_iroh(server.id()));
        assert_eq!(control_accepted.peer_id(), PeerKey::from_iroh(client.id()));
        trace_paths("control client", &control);
        trace_paths("control server", &control_accepted);
        phase.set("native connection and accept");
        let server_native = server.local_addr();
        let (connected, accepted) = tokio::join!(
            async {
                native_connect.set("waiting");
                let result = client.connect(server_id, server_native).await;
                native_connect.set(if result.is_ok() { "ok" } else { "error" });
                if let Err(error) = &result { eprintln!("native connect error: {error:?}"); }
                result
            },
            async {
                native_accept.set("waiting");
                let result = server.accept().await;
                native_accept.set(if result.is_ok() { "ok" } else { "error" });
                if let Err(error) = &result { eprintln!("native accept error: {error:?}"); }
                result
            }
        );
        let (connected, accepted) = (connected.unwrap(), accepted.unwrap());
        trace_paths("native-request client", &connected);
        trace_paths("native-request server", &accepted);
        assert!(connected.connection.paths().iter().any(|path| matches!(path.remote_addr(), TransportAddr::Ip(address) if *address == server_native)));
        let ids: Vec<_> = connected.connection.paths().iter().map(|path| path.id()).collect();
        connected.connection.ensure_native_path(server_native).await.unwrap();
        assert_eq!(connected.connection.paths().iter().map(|path| path.id()).collect::<Vec<_>>(), ids);
        for invalid in ["0.0.0.0:1", "127.0.0.1:0", "224.0.0.1:1", "255.255.255.255:1", "[fd15:70a:510b::1]:1"] {
            assert_eq!(connected.connection.ensure_native_path(invalid.parse().unwrap()).await.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        }
        assert_eq!(accepted.connection.ensure_native_path(client.local_addr()).await.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        phase.set("native APP exchange");
        let payload = b"native APP while signaling ownership is installed";
        {
        let send = async {
            send_phase.set("open bidi");
            let (mut send, mut receive) = connected.connection.open_bi().await.unwrap();
            send_phase.set("write request");
            send.write_all(payload).await.unwrap();
            send.finish().unwrap();
            send_phase.set("read response");
            assert_eq!(receive.read_to_end(1024).await.unwrap(), payload);
            send_phase.set("complete");
        };
        let receive = async {
            receive_phase.set("accept bidi");
            let (mut send, mut receive) = accepted.connection.accept_bi().await.unwrap();
            receive_phase.set("read request");
            let bytes = receive.read_to_end(1024).await.unwrap();
            assert_eq!(bytes, payload);
            receive_phase.set("write response");
            send.write_all(&bytes).await.unwrap();
            send.finish().unwrap();
            receive_phase.set("complete");
        };
        let exchange = async { tokio::join!(send, receive); };
        tokio::pin!(exchange);
        let mut client_paths = connected.connection.path_events();
        let mut server_paths = accepted.connection.path_events();
        let (mut client_events_open, mut server_events_open) = (true, true);
        loop {
            tokio::select! {
                _ = &mut exchange => break,
                event = client_paths.next(), if client_events_open => {
                    client_events_open = event.is_some();
                    trace_paths("client path update", &connected);
                }
                event = server_paths.next(), if server_events_open => {
                    server_events_open = event.is_some();
                    trace_paths("server path update", &accepted);
                }
            }
        }
        }
        phase.set("joined close");
        let (a_closed, b_closed) = tokio::join!(client.close(), server.close());
        a_closed.unwrap();
        b_closed.unwrap();
        phase.set("kernel resource rebind");
        for address in native {
            let _rebound = UdpSocket::bind(address).await.unwrap();
        }
        for address in signaling {
            let _rebound = TcpListener::bind(address).await.unwrap();
        }
        assert!(
            retained
                .peer_address(peer_id(&public(&b)).unwrap())
                .is_err()
        );
        drop((control, control_accepted, connected, accepted));
    })
    .await
    .unwrap_or_else(|error| panic!("SDK deadline: {error}; phase={}; control_connect={}; control_accept={}; native_connect={}; native_accept={}; send={}; receive={}", phase.get(), control_connect.get(), control_accept.get(), native_connect.get(), native_accept.get(), send_phase.get(), receive_phase.get()));
}

/// cancel-safe: NO — the fixture retains its owner until explicit Iroh and carrier close.
async fn custom_client(owner: &Owned, identity: &Identity) -> iroh::Endpoint {
    crate::network::admission::pq_peer_builder(identity)
        .alpns(vec![ALPN.to_vec()])
        .clear_ip_transports()
        .clear_relay_transports()
        .add_custom_transport(owner.factory.clone())
        .transport_config(
            QuicTransportConfig::builder()
                .application_data_filter(|_| false)
                .build(),
        )
        .bind()
        .await
        .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn actual_custom_source_must_match_final_tls_key_even_when_both_keys_are_allowed() {
    tokio::time::timeout(Duration::from_secs(35), async {
        for (mismatch, absent) in [(false, false), (true, false), (true, true)] {
            let a = Identity::generate();
            let b = Identity::generate();
            let d = Identity::generate();
            let allowed: &[PublicKey] = if absent {
                &[public(&a)]
            } else {
                &[public(&a), public(&d)]
            };
            let mut server =
                SignaledEndpoint::bind(&b, loopback(), loopback(), allowed, Limits::default())
                    .await
                    .unwrap();
            let receiver = server.allowlist().install_refusal_observer();
            let owner = Owned::start(&a, loopback(), &[public(&b)], None).unwrap();
            owner.ready().await.unwrap();
            let remote = peer_id(&public(&b)).unwrap();
            owner
                .handle
                .connect(remote, server.signaling_addr())
                .await
                .unwrap();
            let factory = owner.factory.clone();
            let address = owner.factory.peer_address(remote).unwrap();
            let claimed = if mismatch { &d } else { &a };
            let client = custom_client(&owner, claimed).await;
            assert!(
                client.bound_sockets().is_empty(),
                "custom source proof requires no native client shortcut"
            );
            let target = EndpointAddr::from_parts(server.id(), [TransportAddr::Custom(address)]);
            let (connected, accepted) = tokio::join!(client.connect(target, ALPN), server.accept());
            let accepted: Option<Session> = if mismatch {
                if absent {
                    assert!(matches!(accepted, Err(NetworkError::AccessDenied)));
                } else {
                    assert!(matches!(accepted, Err(NetworkError::PeerMismatch)));
                }
                None
            } else {
                let accepted = accepted.unwrap();
                assert_eq!(accepted.peer_id(), PeerKey::from_iroh(public(&a)));
                assert_eq!(connected.as_ref().unwrap().remote_id(), public(&b));
                Some(accepted)
            };
            // A client error is not the rejection oracle; the SDK's typed source mismatch is.
            client.close().await;
            owner.close().await.unwrap();
            server.close().await.unwrap();
            assert!(receiver.take().is_empty());
            assert!(factory.peer_address(remote).is_err());
            drop((connected, accepted));
        }
    })
    .await
    .expect("actual carrier source/TLS identity binding deadline");
}

#[tokio::test(flavor = "current_thread")]
async fn sdk_negotiates_through_an_owned_relay_and_revokes_leases_on_joined_close() {
    tokio::time::timeout(Duration::from_secs(35), async {
        let relay = relay_fixture::RelayFixture::start().await;
        let a = Identity::generate();
        let b = Identity::generate();
        let client =
            SignaledEndpoint::bind(&a, loopback(), loopback(), &[public(&b)], Limits::default())
                .await
                .unwrap();
        let mut server =
            SignaledEndpoint::bind(&b, loopback(), loopback(), &[public(&a)], Limits::default())
                .await
                .unwrap();
        let udp = [client.local_addr(), server.local_addr()];
        let tcp = [client.signaling_addr(), server.signaling_addr()];
        let lease = server.reserve_relay(relay.address).await.unwrap();
        let leases = server.relay_leases();
        assert_eq!(leases.borrow().as_slice(), &[lease]);
        // The caller supplies only the relay, never the destination's direct TCP address.
        let (connected, accepted) = tokio::join!(
            client.connect_via(server.id(), relay.address),
            server.accept()
        );
        let (connected, accepted) = (connected.unwrap(), accepted.unwrap());
        assert_eq!(connected.peer_id(), PeerKey::from_iroh(server.id()));
        assert_eq!(accepted.peer_id(), PeerKey::from_iroh(client.id()));
        let (a_closed, b_closed) = tokio::join!(client.close(), server.close());
        a_closed.unwrap();
        b_closed.unwrap();
        assert!(leases.borrow().is_empty());
        for address in udp {
            let _rebound = UdpSocket::bind(address).await.unwrap();
        }
        for address in tcp {
            let _rebound = TcpListener::bind(address).await.unwrap();
        }
        relay.close().await;
        drop((connected, accepted));
    })
    .await
    .expect("SDK owned relay/bootstrap/joined resource deadline");
}

#[tokio::test(flavor = "current_thread")]
async fn startup_rejects_excess_input_and_failed_native_bind_joins_the_signaling_owner() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let identity = Identity::generate();
        let peer = public(&Identity::generate());
        let error = SignaledEndpoint::bind(
            &identity,
            loopback(),
            "127.0.0.1:20052".parse().unwrap(),
            &[peer; 17],
            Limits::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            NetworkError::Signaling {
                kind: FailureKind::Rejected
            }
        ));
        assert_eq!(error.to_string(), "signaling carrier initialization failed");

        let _not_started = TcpListener::bind("127.0.0.1:20052").await.unwrap();
        let busy = UdpSocket::bind(loopback()).await.unwrap();
        let error = SignaledEndpoint::bind(
            &identity,
            busy.local_addr().unwrap(),
            "127.0.0.1:20051".parse().unwrap(),
            &[],
            Limits::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            NetworkError::Bind {
                kind: FailureKind::AddressInUse
            }
        );
        let _joined_rebind = TcpListener::bind("127.0.0.1:20051").await.unwrap();
    })
    .await
    .expect("failed startup joined signaling cleanup deadline");
}

#[tokio::test(flavor = "current_thread")]
async fn high_pto_close_joins_native_socket_with_connecting_and_endpoint_aliases_retained() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let identity = Identity::generate();
        let remote = public(&Identity::generate());
        let blackhole = UdpSocket::bind(loopback()).await.unwrap();
        // Without peer responses, the initial RTT cannot shrink through ACK sampling.
        let transport = QuicTransportConfig::builder()
            .initial_rtt(Duration::from_secs(10))
            .build();
        let endpoint = crate::network::admission::pq_peer_builder(&identity)
            .alpns(vec![ALPN.to_vec()])
            .clear_ip_transports()
            .clear_relay_transports()
            .bind_addr(loopback())
            .unwrap()
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
            .net_report_config(iroh::endpoint::NetReportConfig::minimal())
            .transport_config(transport)
            .bind()
            .await
            .unwrap();
        let alias = endpoint.clone();
        let native = endpoint.bound_sockets();
        assert_eq!(native.len(), 1);
        let target =
            EndpointAddr::from_parts(remote, [TransportAddr::Ip(blackhole.local_addr().unwrap())]);
        // This admits the driver, but does not await the unavailable TLS peer.
        let connecting = endpoint
            .connect_with_opts(target, ALPN, Default::default())
            .await
            .unwrap();
        let mut bytes = [0; 2048];
        let (length, source) =
            tokio::time::timeout(Duration::from_secs(5), blackhole.recv_from(&mut bytes))
                .await
                .expect("HIGH_PTO_INITIAL_WITNESS_DEADLINE")
                .unwrap();
        assert!(length >= 1200, "expected a complete QUIC Initial datagram");
        assert_eq!(source, native[0]);
        eprintln!("HIGH_PTO_INITIAL_WITNESS_OK");
        // Initial RTT 10s gives PTO 30s and a 90s protocol-close period.
        tokio::time::timeout(Duration::from_secs(10), endpoint.close())
            .await
            .unwrap_or_else(|_| panic!("HIGH_PTO_JOINED_CLOSE_DEADLINE"));
        assert!(endpoint.is_closed() && alias.is_closed());
        let _rebound = UdpSocket::bind(native[0]).await.unwrap();
        drop((connecting, alias, endpoint));
    })
    .await
    .expect("HIGH_PTO_FIXTURE_DEADLINE");
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_of_an_admitted_control_handshake_does_not_defeat_explicit_joined_close() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let identity = Identity::generate();
        let remote = public(&Identity::generate());
        let endpoint = SignaledEndpoint::bind(&identity, loopback(), loopback(), &[remote], Limits::default()).await.unwrap();
        let native = endpoint.local_addr();
        let signaling = endpoint.signaling_addr();
        let listener = TcpListener::bind(loopback()).await.unwrap();
        let mut held = {
            let connect = endpoint.connect_signaling(remote, listener.local_addr().unwrap());
            tokio::pin!(connect);
            tokio::select! {
                accepted = listener.accept() => accepted.unwrap().0,
                _ = &mut connect => panic!("control handshake finished without the fixture responding"),
            }
        };
        endpoint.close().await.unwrap();
        let _udp = UdpSocket::bind(native).await.unwrap();
        let _tcp = TcpListener::bind(signaling).await.unwrap();
        let mut bytes = [0; 4096];
        let mut eof = false;
        for _ in 0..8 {
            match held.read(&mut bytes).await {
                Ok(0) => { eof = true; break; }
                Ok(_) => {}
                Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted) => { eof = true; break; }
                Err(error) => panic!("unexpected TCP closure observation: {error}"),
            }
        }
        assert!(eof, "joined close left the admitted TCP negotiation alive");
    }).await.expect("cancelled control operation joined close deadline");
}

/// Finding 3 regression: the accept future must stay `Send` (the
/// previous Mutex-guard-across-await design made it `!Send`) and the
/// punch probe handle must stay cloneable and shareable.
#[tokio::test(flavor = "current_thread")]
async fn accept_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    fn assert_sync<T: Sync>(_: &T) {}
    fn assert_clone<T: Clone>(_: &T) {}
    let mut endpoint = SignaledEndpoint::bind(
        &Identity::generate(),
        loopback(),
        loopback(),
        &[],
        Limits::new(1).unwrap(),
    )
    .await
    .unwrap();
    let probes = endpoint.probe_handle();
    assert_send(&probes);
    assert_sync(&probes);
    assert_clone(&probes);
    // Reference the accept future WITHOUT polling it: on the rejected
    // Mutex-guard-across-await design this temporary is `!Send`.
    assert_send(&endpoint.accept());
    endpoint.close().await.unwrap();
}

impl SignaledEndpoint {
    /// Test-only view of the live allowlist: the #963.2 refusal-observer
    /// fixture installs the observer on the Server's ONE shared table.
    pub(crate) fn allowlist(&self) -> &crate::network::Allowlist {
        self.endpoint.allowlist()
    }
}
