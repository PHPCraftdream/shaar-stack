//! Live key-table race cases: a key removed after a path's own check is
//! refused with the access-denied close code by the single ingress, and a key
//! removed before a parked endpoint check is refused at that endpoint.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::network::{
    AdmissionSlots, Allowlist, Endpoint, HitEndpoint, KeyAccess, Limits, NetworkError,
};
use crate::startup::role::server::dispatch::{Dispatcher, ServicePlan, admit_or_reject};

use super::helpers::{key_of, loopback, marked, pong_handler, session_exchange, udp_socket};

fn never(_: &[u8]) -> bool {
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_removed_after_the_endpoint_check_is_refused_at_ingress_with_access_denied() {
    timeout(Duration::from_secs(60), async {
        let server = marked(0x41);
        let client = marked(0x42);
        let (server_key, client_key) = (key_of(&server), key_of(&client));
        let limits = Limits::new(4).expect("limits build");
        let allow = Allowlist::new(&[client_key]).expect("allowlist builds");
        let mut server_endpoint = Endpoint::bind(&server, loopback(), allow.clone(), limits)
            .await
            .expect("the server endpoint binds");
        let client_endpoint = Endpoint::bind(
            &client,
            loopback(),
            Allowlist::new(&[server_key]).expect("client allowlist builds"),
            limits,
        )
        .await
        .expect("the client endpoint binds");
        let (client_session, server_session) = tokio::join!(
            client_endpoint.connect(server_key, server_endpoint.local_addr()),
            server_endpoint.accept()
        );
        let client_session = client_session.expect("the allowed client connects");
        let server_session = server_session.expect("the endpoint admitted the allowed client");
        assert_eq!(
            server_session.peer_id(),
            client_key,
            "the endpoint check passed"
        );
        // Built before the removal, as in a running Server: a copied list would admit it.
        let calls = Arc::new(AtomicUsize::new(0));
        let slots = server_endpoint.admission_slots();
        let dispatcher = Dispatcher::new(
            &server,
            &slots,
            &allow,
            ServicePlan::of_handler(pong_handler(Arc::clone(&calls))),
            None,
        );
        allow.remove(client_key);
        assert!(
            !allow.contains(&client_key),
            "the live table refuses the removed key"
        );
        let mut client_session = client_session;
        assert!(
            admit_or_reject(&dispatcher, server_session).is_none(),
            "the ingress refuses the session of a removed key"
        );
        assert_eq!(
            client_session.closed().await,
            NetworkError::AccessDenied,
            "the ingress refusal uses the access-denied close code"
        );
        assert!(
            session_exchange(&mut client_session, b"removed")
                .await
                .is_err(),
            "no stream is served"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the handler count did not grow"
        );
        drop(client_session);
        server_endpoint.close().await;
        client_endpoint.close().await;
    })
    .await
    .expect("ingress removal race deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_native_handshake_removed_before_the_endpoint_check_is_refused_there() {
    timeout(Duration::from_secs(60), async {
        let server = marked(0x43);
        let client = marked(0x44);
        let (server_key, client_key) = (key_of(&server), key_of(&client));
        let limits = Limits::new(2).expect("limits build");
        let allow = Allowlist::new(&[client_key]).expect("allowlist builds");
        let mut server_endpoint = Endpoint::bind(&server, loopback(), allow.clone(), limits)
            .await
            .expect("the server endpoint binds");
        let client_endpoint = Endpoint::bind(
            &client,
            loopback(),
            Allowlist::new(&[server_key]).expect("client allowlist builds"),
            limits,
        )
        .await
        .expect("the client endpoint binds");
        let address = server_endpoint.local_addr();
        let proxy = UdpSocket::bind(loopback())
            .await
            .expect("the proxy binds");
        let proxy_address = proxy.local_addr().expect("the proxy address");
        let mut packet = [0u8; 2048];
        let mut attempt = Box::pin(client_endpoint.connect(server_key, proxy_address));
        let (size, peer) = tokio::select! {
            result = &mut attempt => panic!("the dial completed before any peer response: {result:?}"),
            received = proxy.recv_from(&mut packet) => received.expect("the proxy receives the Initial"),
        };
        proxy
            .send_to(&packet[..size], address)
            .await
            .expect("the Initial reaches the server");
        let mut accepting = Box::pin(server_endpoint.accept());
        tokio::select! {
            result = &mut accepting => panic!("accept completed without the server reply: {result:?}"),
            () = async {
                loop {
                    let (_, source) = proxy
                        .recv_from(&mut packet)
                        .await
                        .expect("the proxy receives the reply");
                    if source == address {
                        break;
                    }
                }
            } => {}
        }
        drop(accepting);
        allow.remove(client_key);
        assert!(
            !allow.contains(&client_key),
            "the live table refuses the removed key"
        );
        let relay = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((size, source)) = proxy.recv_from(&mut buf).await else {
                    break;
                };
                let target = if source == address { peer } else { address };
                if proxy.send_to(&buf[..size], target).await.is_err() {
                    break;
                }
            }
        });
        let (accepted, connected) = tokio::join!(server_endpoint.accept(), &mut attempt);
        assert!(
            matches!(accepted, Err(NetworkError::AccessDenied)),
            "the endpoint refuses the removed key at its own check: {accepted:?}"
        );
        match connected {
            Ok(session) => {
                assert_eq!(
                    session.closed().await,
                    NetworkError::AccessDenied,
                    "the peer observes the access-denied close code"
                );
                session.close();
            }
            Err(error) => assert_eq!(
                error,
                NetworkError::AccessDenied,
                "the peer sees the typed access denial"
            ),
        }
        relay.abort();
        let _ = relay.await;
        drop(attempt);
        server_endpoint.close().await;
        client_endpoint.close().await;
    })
    .await
    .expect("parked native handshake deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_hit_removed_at_the_armed_gate_is_refused_at_ingress_with_access_denied() {
    timeout(Duration::from_secs(60), async {
        let server = marked(0x45);
        let client = marked(0x46);
        let (server_key, client_key) = (key_of(&server), key_of(&client));
        let limits = Limits::new(2).expect("limits build");
        let server_slots = AdmissionSlots::of(2);
        let allow = Allowlist::new(&[client_key]).expect("allowlist builds");
        let mut server_hit =
            HitEndpoint::bind(&server, allow.clone(), limits, server_slots.clone())
                .await
                .expect("the hit server binds");
        let mut client_hit = HitEndpoint::bind(
            &client,
            Allowlist::new(&[server_key]).expect("client allowlist builds"),
            limits,
            AdmissionSlots::of(2),
        )
        .await
        .expect("the hit client binds");
        let (client_socket, client_address) = udp_socket().await;
        let (server_socket, server_address) = udp_socket().await;
        client_hit
            .attach(client_socket, server_address, never)
            .expect("the client attaches the shared socket");
        server_hit
            .attach(server_socket, client_address, never)
            .expect("the server attaches the shared socket");
        let gate = server_hit.install_accept_gate_for_tests();
        let mut accepting = Box::pin(server_hit.accept());
        let mut dialing = Box::pin(client_hit.connect(server_key));
        let mut dialed = None;
        loop {
            tokio::select! {
                () = gate.wait_arrived() => break,
                result = &mut accepting => panic!("accept finished before the armed gate: {result:?}"),
                result = &mut dialing, if dialed.is_none() => dialed = Some(result),
            }
        }
        // Built before the removal, as in a running Server: a copied list would admit it.
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = Dispatcher::new(
            &server,
            &server_slots,
            &allow,
            ServicePlan::of_handler(pong_handler(Arc::clone(&calls))),
            None,
        );
        allow.remove(client_key);
        assert!(
            !allow.contains(&client_key),
            "the live table refuses the removed key"
        );
        gate.release();
        let server_session = (&mut accepting)
            .await
            .expect("the armed gate sits after the endpoint check, so the session exists");
        let client_session = match dialed {
            Some(result) => result.expect("the client handshake completed"),
            None => (&mut dialing)
                .await
                .expect("the client handshake completed"),
        };
        let mut client_session = client_session;
        assert!(
            admit_or_reject(&dispatcher, server_session).is_none(),
            "the ingress refuses the pending hit of a removed key"
        );
        assert_eq!(
            client_session.closed().await,
            NetworkError::AccessDenied,
            "the peer observes the access-denied close code"
        );
        assert!(
            session_exchange(&mut client_session, b"hit")
                .await
                .is_err(),
            "no stream is served"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the handler count did not grow"
        );
        drop(client_session);
        // Removal before the hit endpoint's own check is refused there too.
        let reconnecting = Box::pin(client_hit.connect(server_key));
        let reaccepting = Box::pin(server_hit.accept());
        let (reconnected, reaccepted) = tokio::join!(reconnecting, reaccepting);
        assert!(
            matches!(reaccepted, Err(NetworkError::AccessDenied)),
            "the hit endpoint refuses the removed key at its own check: {reaccepted:?}"
        );
        match reconnected {
            Ok(session) => {
                assert_eq!(
                    session.closed().await,
                    NetworkError::AccessDenied,
                    "the peer observes the access-denied close code"
                );
                session.close();
            }
            Err(error) => assert_eq!(
                error,
                NetworkError::AccessDenied,
                "the peer sees the typed access denial"
            ),
        }
        drop(accepting);
        drop(dialing);
        server_hit.close().await;
        client_hit.close().await;
    })
    .await
    .expect("pending hit ingress deadline");
}

#[test]
fn a_refused_key_is_refused_at_ingress_like_a_never_listed_one() {
    let server = marked(0x47);
    let client = marked(0x48);
    let stranger = marked(0x49);
    let (server_key, client_key, stranger_key) =
        (key_of(&server), key_of(&client), key_of(&stranger));
    let slots = AdmissionSlots::of(4);
    let allow = Allowlist::new(&[client_key]).expect("allowlist builds");
    let ingress =
        crate::startup::role::server::dispatch::ingress::Ingress::new(&server, &slots, &allow);
    let origin = || Some(crate::network::Origin::new(server_key, &slots));
    assert_eq!(ingress.decision(origin(), client_key), Ok(()));
    assert_eq!(
        ingress.decision(origin(), stranger_key),
        Err(crate::startup::role::server::dispatch::Rejection::NotAllowlisted)
    );
    allow
        .set_access(client_key, KeyAccess::Refused)
        .expect("a present key can be refused");
    assert_eq!(
        ingress.decision(origin(), client_key),
        Err(crate::startup::role::server::dispatch::Rejection::NotAllowlisted),
        "a refused key is refused at ingress like a never-listed one"
    );
    allow.remove(client_key);
    assert_eq!(
        ingress.decision(origin(), client_key),
        Err(crate::startup::role::server::dispatch::Rejection::NotAllowlisted),
        "a removed key is refused at ingress like a never-listed one"
    );
    assert!(
        !crate::startup::role::server::dispatch::Rejection::NotAllowlisted
            .line()
            .contains(&client_key.to_string()),
        "the rejection line names no key"
    );
}
