//! Live key-table race cases: a key removed after a path's own check is
//! refused with the access-denied close code by the single ingress, and a key
//! removed before a parked endpoint check is refused at that endpoint.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::network::{
    AdmissionSlots, Allowlist, Endpoint, ForwardError, HitEndpoint, KeyAccess, Limits,
    NetworkError, Refusal, ServeReport,
};
use crate::startup::role::server::dispatch::{
    AdmittedSession, Dispatcher, ServicePlan, admit_or_reject, serve::serve_streams_of,
};

use super::helpers::{
    WAIT, dialed, key_of, loopback, marked, pong_handler, session_exchange, stop_watch, udp_socket,
    wait_until,
};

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
        allow
            .remove(client_key, false)
            .expect("removing a listed key succeeds");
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
        allow.remove(client_key, false).expect("removing a listed key succeeds");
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
        allow.remove(client_key, false).expect("removing a listed key succeeds");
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
    allow
        .remove(client_key, false)
        .expect("removing a listed key succeeds");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operator_close_keeps_the_session_lease_but_removal_revokes_it() {
    timeout(Duration::from_secs(60), async {
        let server = marked(0x43);
        let client = marked(0x44);
        let (server_key, client_key) = (key_of(&server), key_of(&client));
        let limits = Limits::new(4).expect("limits build");
        let allow = Allowlist::new(&[client_key]).expect("allowlist builds");
        let mut server_endpoint = Endpoint::bind(&server, loopback(), allow.clone(), limits)
            .await
            .expect("server endpoint binds");
        let client_endpoint = Endpoint::bind(
            &client,
            loopback(),
            Allowlist::new(&[server_key]).expect("client allowlist builds"),
            limits,
        )
        .await
        .expect("client endpoint binds");
        let (client_session, mut server_session) =
            dialed(&mut server_endpoint, &client_endpoint, server_key).await;
        let lease = allow
            .register(client_key, server_session.close_handle())
            .expect("active session registers");
        server_session.attach_lease(lease);
        assert!(
            allow.contains(&client_key),
            "operator close keeps admission"
        );
        assert!(allow.close_sessions(client_key, b"operator"));
        assert!(
            !allow.close_sessions(client_key, b"operator"),
            "closed handles do not count as a new close"
        );
        assert!(
            !server_session.is_revoked(),
            "ordinary close preserves lease"
        );
        assert_eq!(client_session.closed().await, NetworkError::Closed);
        drop(server_session);

        let (client_session, mut server_session) =
            dialed(&mut server_endpoint, &client_endpoint, server_key).await;
        let lease = allow
            .register(client_key, server_session.close_handle())
            .expect("active session registers again");
        server_session.attach_lease(lease);
        allow
            .remove(client_key, true)
            .expect("key removal succeeds");
        assert!(
            server_session.is_revoked(),
            "membership removal revokes lease"
        );
        assert_eq!(client_session.closed().await, NetworkError::AccessDenied);

        drop(server_session);
        server_endpoint.close().await;
        client_endpoint.close().await;
    })
    .await
    .expect("operator-close regression deadline");
}

/// Spawns one admitted session against the dispatcher plan and gate, as the
/// Server roles do.
fn serve_admitted(
    serving: &mut JoinSet<Result<ServeReport, ForwardError>>,
    dispatcher: &Dispatcher,
    admitted: AdmittedSession,
    stop: watch::Receiver<bool>,
) {
    let mut session = admitted.into_inner();
    let plan = dispatcher.plan().clone();
    let gate = dispatcher.gate();
    serving
        .spawn(async move { serve_streams_of(&mut session, &plan, gate, stop_watch(stop)).await });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_lease_registers_under_the_table_lock_unregisters_idempotently_and_closes_on_close_live()
 {
    timeout(Duration::from_secs(60), async {
        let server = marked(0x51);
        let client = marked(0x52);
        let other = marked(0x53);
        let (server_key, client_key, other_key) =
            (key_of(&server), key_of(&client), key_of(&other));
        let limits = Limits::new(4).expect("limits build");
        let allow = Allowlist::new(&[client_key, other_key]).expect("allowlist builds");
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
        let (client_session, server_session) =
            dialed(&mut server_endpoint, &client_endpoint, server_key).await;
        let first = allow
            .register(client_key, server_session.close_handle())
            .expect("an active key registers");
        assert_eq!(first.id(), 0, "the first id is zero");
        assert_eq!(allow.live_session_count(), 1);
        assert_eq!(allow.live_sessions_of(&client_key), 1);
        assert_eq!(allow.live_sessions_of(&other_key), 0);
        let second = allow
            .register(client_key, server_session.close_handle())
            .expect("a second session of the same key registers");
        assert_eq!(second.id(), 1, "ids are monotonic and never reused");
        assert_eq!(allow.live_sessions_of(&client_key), 2);
        drop(first);
        assert_eq!(
            allow.live_session_count(),
            1,
            "a lease drop unregisters its id"
        );
        assert_eq!(allow.live_sessions_of(&client_key), 1);
        allow
            .set_access(client_key, KeyAccess::Refused)
            .expect("a present key can be refused");
        assert!(
            matches!(
                allow.register(client_key, server_session.close_handle()),
                Err(Refusal::Inactive)
            ),
            "a refused key registers no session"
        );
        allow
            .set_access(client_key, KeyAccess::Active)
            .expect("a present key reopens");
        allow
            .remove(client_key, true)
            .expect("removal of a listed key succeeds");
        assert_eq!(allow.live_session_count(), 0);
        assert_eq!(allow.live_sessions_of(&client_key), 0);
        assert_eq!(
            client_session.closed().await,
            NetworkError::AccessDenied,
            "the drained connection closes with the access-denied code"
        );
        drop(second);
        assert_eq!(
            allow.live_session_count(),
            0,
            "a drained id unregisters idempotently"
        );
        assert!(
            matches!(
                allow.register(client_key, server_session.close_handle()),
                Err(Refusal::Inactive)
            ),
            "a removed key registers no session"
        );
        drop(server_session);
        drop(client_session);
        server_endpoint.close().await;
        client_endpoint.close().await;
    })
    .await
    .expect("lease registry deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ingress_registers_a_session_and_close_live_closes_only_that_keys_session() {
    timeout(Duration::from_secs(60), async {
        let server = marked(0x61);
        let removed = marked(0x62);
        let kept = marked(0x63);
        let (server_key, removed_key, kept_key) =
            (key_of(&server), key_of(&removed), key_of(&kept));
        let limits = Limits::new(4).expect("limits build");
        let allow = Allowlist::new(&[removed_key, kept_key]).expect("allowlist builds");
        let mut server_endpoint = Endpoint::bind(&server, loopback(), allow.clone(), limits)
            .await
            .expect("the server endpoint binds");
        let removed_endpoint = Endpoint::bind(
            &removed,
            loopback(),
            Allowlist::new(&[server_key]).expect("removed client allowlist builds"),
            limits,
        )
        .await
        .expect("the removed client endpoint binds");
        let kept_endpoint = Endpoint::bind(
            &kept,
            loopback(),
            Allowlist::new(&[server_key]).expect("kept client allowlist builds"),
            limits,
        )
        .await
        .expect("the kept client endpoint binds");
        let slots = server_endpoint.admission_slots();
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = Dispatcher::new(
            &server,
            &slots,
            &allow,
            ServicePlan::of_handler(pong_handler(Arc::clone(&calls))),
            None,
        );
        let (mut removed_client, removed_server) =
            dialed(&mut server_endpoint, &removed_endpoint, server_key).await;
        let (mut kept_client, kept_server) =
            dialed(&mut server_endpoint, &kept_endpoint, server_key).await;
        let (late_client, late_server) =
            dialed(&mut server_endpoint, &removed_endpoint, server_key).await;
        // Order A, forced: the sessions register at the one ingress FIRST.
        let removed_admitted = admit_or_reject(&dispatcher, removed_server)
            .expect("the ingress admits the removed key's session");
        let kept_admitted = admit_or_reject(&dispatcher, kept_server)
            .expect("the ingress admits the kept key's session");
        assert_eq!(allow.live_session_count(), 2);
        assert_eq!(allow.live_sessions_of(&removed_key), 1);
        assert_eq!(allow.live_sessions_of(&kept_key), 1);
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut serving = JoinSet::new();
        serve_admitted(&mut serving, &dispatcher, removed_admitted, stop_rx.clone());
        serve_admitted(&mut serving, &dispatcher, kept_admitted, stop_rx.clone());
        let first = session_exchange(&mut removed_client, b"one")
            .await
            .expect("the removed key's session serves");
        assert_eq!(first.as_slice(), b"pong:one");
        let kept_first = session_exchange(&mut kept_client, b"kept")
            .await
            .expect("the kept key's session serves");
        assert_eq!(kept_first.as_slice(), b"pong:kept");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // A soft removal keeps the live session registered, so the hard one
        // that follows still finds and closes it.
        allow
            .remove(removed_key, false)
            .expect("a soft removal succeeds");
        assert_eq!(allow.live_sessions_of(&removed_key), 1);
        // The removal takes the lock AFTER the registrations: it drains this
        // key's sessions and closes them with the access-denied code.
        allow
            .remove(removed_key, true)
            .expect("a repeated removal succeeds");
        assert_eq!(allow.live_session_count(), 1);
        assert_eq!(allow.live_sessions_of(&removed_key), 0);
        assert_eq!(allow.live_sessions_of(&kept_key), 1);
        assert_eq!(
            timeout(WAIT, removed_client.closed())
                .await
                .expect("the removed client observes the close in time"),
            NetworkError::AccessDenied,
            "the closed contact observes the access-denied code"
        );
        assert!(
            session_exchange(&mut removed_client, b"after")
                .await
                .is_err(),
            "the removed key's session serves no further stream"
        );
        let still = session_exchange(&mut kept_client, b"still")
            .await
            .expect("the kept key's session still serves");
        assert_eq!(still.as_slice(), b"pong:still");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        // Order B, forced: this session passed the endpoint check before the
        // removal, so the ingress must refuse it and register nothing.
        assert!(
            admit_or_reject(&dispatcher, late_server).is_none(),
            "the ingress refuses a removed key before registration"
        );
        assert_eq!(
            timeout(WAIT, late_client.closed())
                .await
                .expect("the refused client observes the close in time"),
            NetworkError::AccessDenied,
            "the ingress refusal uses the access-denied close code"
        );
        assert_eq!(
            allow.live_session_count(),
            1,
            "no refused session was registered"
        );
        // The removed session's task reports the removal, never a lost path.
        let removed_outcome = timeout(WAIT, serving.join_next())
            .await
            .expect("the removed key's task ends without a stop")
            .expect("a session task is present")
            .expect("the session task does not panic");
        assert!(
            matches!(removed_outcome, Err(ForwardError::AccessDenied)),
            "a removal is not a lost path: {removed_outcome:?}"
        );
        let _ = stop_tx.send(true);
        let kept_outcome = timeout(WAIT, serving.join_next())
            .await
            .expect("the kept key's task ends after the stop")
            .expect("a session task is present")
            .expect("the session task does not panic");
        assert!(kept_outcome.is_ok(), "the kept key's session ended cleanly");
        wait_until(Duration::from_secs(5), || allow.live_session_count() == 0).await;
        assert_eq!(allow.live_sessions_of(&kept_key), 0);
        drop(removed_client);
        drop(kept_client);
        drop(late_client);
        server_endpoint.close().await;
        removed_endpoint.close().await;
        kept_endpoint.close().await;
    })
    .await
    .expect("ingress registration race deadline");
}
