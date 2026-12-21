//! Live key-table tests over the Direct loopback fixture: a key added,
//! removed, refused and reopened while the Server runs, the composed start
//! capacity, and the one typed client error for removed, refused and
//! never-listed keys.
#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::identity::{Identity, PeerKey};
use crate::network::{Allowlist, NetworkError, ServiceStream};
use crate::startup::StartupError;
use crate::startup::facade::tests::direct::{
    WAIT, client_of, exchange, key as direct_key, loopback, pong_handler,
};
use crate::startup::facade::{
    AllowList, Network, NetworkSpec, RunningClient, RunningServer, SdkError, Server,
};
use crate::{AccessError, KeyAccess, ServingState, SessionClose};

use super::pause_fixture::{
    at_or_after_stopping, clean_shutdown, composed_identity, composed_key, composed_server,
    native_client_of, pause_transit_seed, start_composed_recording, start_direct_with, wait_state,
};

fn live_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l3aK");
    seed[4] = tag;
    seed
}

fn live_identity(tag: u8) -> Identity {
    Identity::from_seed(live_seed(tag))
}

async fn start_server(
    identity: Identity,
    allow: AllowList,
    calls: Arc<AtomicUsize>,
) -> RunningServer {
    timeout(
        WAIT,
        Server::builder(identity)
            .allow(allow)
            .bind(loopback())
            .handler(pong_handler(calls))
            .build()
            .expect("the test Server builds")
            .start(),
    )
    .await
    .expect("the direct Server starts in time")
    .expect("the direct Server starts")
}

async fn exchange_ok(client: &RunningClient, request: &[u8], peer: PeerKey) {
    let reply = exchange(client, request).await;
    assert_eq!(
        reply,
        format!("pong:{}:{peer}", String::from_utf8_lossy(request)).into_bytes(),
        "the handler answers the peer it admitted"
    );
}

/// The typed error of a client the Server refuses; a refusal may surface at
/// start or on the session close, both typed `Network(AccessDenied)`.
async fn refusal_error(identity: Identity, server: &RunningServer) -> SdkError {
    match native_client_of(identity, server).await {
        Err(error) => error,
        Ok(mut client) => timeout(WAIT, client.wait())
            .await
            .expect("the refused client role ends in time")
            .expect_err("the Server refuses the new client"),
    }
}

#[tokio::test]
async fn live_key_add_remove_refuse_and_reopen_on_a_running_direct_server() {
    let server_identity = live_identity(1);
    let start_identity = live_identity(2);
    let other_identity = live_identity(3);
    let untouched_identity = live_identity(4);
    let added_identity = live_identity(5);
    let start_key = PeerKey::of(&start_identity);
    let other_key = PeerKey::of(&other_identity);
    let untouched_key = PeerKey::of(&untouched_identity);
    let added_key = PeerKey::of(&added_identity);
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_server(
        server_identity,
        AllowList::new([start_key, other_key, untouched_key]).expect("the test allowlist is valid"),
        Arc::clone(&calls),
    )
    .await;
    let control = server.control();

    // A key added at run time connects and exchanges; before the add it is refused.
    let refused = refusal_error(added_identity.clone(), &server).await;
    assert!(
        matches!(refused, SdkError::Network(NetworkError::AccessDenied)),
        "a key outside the start list is refused: {refused}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    control
        .allow_key(added_key)
        .expect("the live table admits the added key");
    let added = native_client_of(added_identity, &server)
        .await
        .expect("the added key starts");
    exchange_ok(&added, b"added", added_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // The start key still works.
    let start = native_client_of(start_identity.clone(), &server)
        .await
        .expect("the start key starts");
    exchange_ok(&start, b"start", start_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // A removed key: the live session keeps exchanging, a new client gets the
    // typed AccessDenied, and the handler count does not grow.
    control
        .remove_key(start_key, SessionClose::KeepLive)
        .expect("the live removal succeeds");
    exchange_ok(&start, b"live-removed", start_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let refused = refusal_error(start_identity.clone(), &server).await;
    assert!(
        matches!(refused, SdkError::Network(NetworkError::AccessDenied)),
        "a removed key is refused: {refused}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "the refused client reached no handler"
    );

    // A refused key: the live session keeps exchanging, a new client gets the
    // typed AccessDenied, allow does not reopen it, and an explicit
    // set_access does.
    let other = native_client_of(other_identity.clone(), &server)
        .await
        .expect("the other key starts");
    exchange_ok(&other, b"other", other_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    control
        .set_access(other_key, KeyAccess::Refused)
        .expect("a present key can be refused");
    exchange_ok(&other, b"still-live", other_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 5);
    assert_eq!(
        control.allow_key(other_key),
        Ok(()),
        "allow on a present key succeeds without reopening it"
    );
    let refused = refusal_error(other_identity.clone(), &server).await;
    assert!(
        matches!(refused, SdkError::Network(NetworkError::AccessDenied)),
        "a refused key stays refused until set_access reopens it: {refused}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        5,
        "the refused key did not reopen"
    );
    control
        .set_access(other_key, KeyAccess::Active)
        .expect("an explicit set_access reopens the key");
    let reopened = native_client_of(other_identity, &server)
        .await
        .expect("the reopened key starts");
    exchange_ok(&reopened, b"reopened", other_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 6);

    // Re-adding a removed key admits it again.
    control
        .allow_key(start_key)
        .expect("the removed key is admitted again");
    let readded = native_client_of(start_identity, &server)
        .await
        .expect("the re-added key starts");
    exchange_ok(&readded, b"readded", start_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 7);

    // Another key is untouched throughout.
    let untouched = native_client_of(untouched_identity, &server)
        .await
        .expect("the untouched key starts");
    exchange_ok(&untouched, b"untouched", untouched_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 8);

    for client in [added, start, other, reopened, readded, untouched] {
        let _ = timeout(WAIT, client.shutdown()).await;
    }
    timeout(WAIT, server.shutdown())
        .await
        .expect("the Server shuts down in time")
        .expect("the Server shuts down cleanly");
}

#[tokio::test]
async fn removed_refused_and_never_listed_keys_give_the_same_typed_client_error() {
    let removed_identity = live_identity(0x11);
    let refused_identity = live_identity(0x12);
    let never_identity = live_identity(0x13);
    let removed_key = PeerKey::of(&removed_identity);
    let refused_key = PeerKey::of(&refused_identity);
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_server(
        live_identity(0x10),
        AllowList::new([removed_key, refused_key]).expect("the test allowlist is valid"),
        Arc::clone(&calls),
    )
    .await;
    let control = server.control();
    control
        .remove_key(removed_key, SessionClose::KeepLive)
        .expect("the live removal succeeds");
    control
        .set_access(refused_key, KeyAccess::Refused)
        .expect("a present key can be refused");
    let removed = refusal_error(removed_identity, &server).await;
    let refused = refusal_error(refused_identity, &server).await;
    let never = refusal_error(never_identity, &server).await;
    for error in [&removed, &refused, &never] {
        assert!(
            matches!(error, SdkError::Network(NetworkError::AccessDenied)),
            "the refusal is the typed AccessDenied: {error}"
        );
    }
    assert_eq!(removed.to_string(), refused.to_string());
    assert_eq!(refused.to_string(), never.to_string());
    assert_eq!(removed.to_string(), "network: peer is not allowed");
    assert_eq!(format!("{removed:?}"), format!("{refused:?}"));
    assert_eq!(format!("{refused:?}"), format!("{never:?}"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no refused client reached the handler"
    );
    timeout(WAIT, server.shutdown())
        .await
        .expect("the Server shuts down in time")
        .expect("the Server shuts down cleanly");
}

#[tokio::test]
async fn a_composed_server_refuses_seventeen_start_keys_before_any_bind() {
    let keys: Vec<PeerKey> = (0..17u8)
        .map(|tag| PeerKey::of(&live_identity(0x40 + tag)))
        .collect();
    let server = Server::builder(live_identity(0x20))
        .allow(AllowList::new(keys).expect("seventeen keys fit the file list"))
        .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec!["127.0.0.1:1".to_owned()],
            ygg_peers: vec!["tcp://127.0.0.1:1".to_owned()],
            relay: None,
        }))
        .build()
        .expect("the composed test Server builds");
    let error = timeout(WAIT, server.start())
        .await
        .expect("the capacity refusal resolves in time")
        .expect_err("seventeen start keys exceed the composed capacity");
    assert!(
        matches!(
            error,
            SdkError::Startup(StartupError::TooManyAppPeers { count: 17 })
        ),
        "the composed refusal keeps the preflight error: {error}"
    );
}

/// Waits (bounded) until the live table holds `expected` registered sessions.
async fn wait_sessions(table: &Allowlist, expected: usize) {
    timeout(WAIT, async {
        while table.live_session_count() != expected {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the live-session registry reaches the expected count in time");
}

/// One request on a client that MUST NOT get a positive reply: `true` when
/// the stream is refused, fails or ends without a reply inside the bound.
async fn exchange_refused(client: &RunningClient, request: &[u8]) -> bool {
    let attempt = async {
        let Ok(stream) = client.connect().await else {
            return None;
        };
        let (mut read, mut write) = tokio::io::split(stream);
        if write.write_all(request).await.is_err() {
            return None;
        }
        if write.shutdown().await.is_err() {
            return None;
        }
        let mut reply = Vec::new();
        if read.read_to_end(&mut reply).await.is_err() {
            return None;
        }
        Some(reply.len())
    };
    match timeout(WAIT, attempt).await {
        Ok(Some(len)) => len == 0,
        Ok(None) => true,
        Err(_) => false,
    }
}

#[tokio::test]
async fn allow_key_refuses_the_server_own_key_and_unknown_changes_are_typed() {
    let server_identity = live_identity(0x31);
    let server_key = PeerKey::of(&server_identity);
    let start_identity = live_identity(0x32);
    let added_identity = live_identity(0x33);
    let added_key = PeerKey::of(&added_identity);
    let unknown_key = PeerKey::of(&live_identity(0x34));
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_server(
        server_identity,
        AllowList::new([PeerKey::of(&start_identity)]).expect("the test allowlist is valid"),
        Arc::clone(&calls),
    )
    .await;
    let control = server.control();
    assert_eq!(control.allow_key(server_key), Err(AccessError::OwnKey));
    assert_eq!(
        control.set_access(server_key, KeyAccess::Active),
        Err(AccessError::OwnKey)
    );
    assert_eq!(
        control.remove_key(server_key, SessionClose::KeepLive),
        Err(AccessError::OwnKey)
    );
    assert_eq!(
        control.set_access(unknown_key, KeyAccess::Refused),
        Err(AccessError::UnknownKey)
    );
    assert_eq!(
        control.set_access(unknown_key, KeyAccess::Active),
        Err(AccessError::UnknownKey)
    );
    assert_eq!(
        control.remove_key(unknown_key, SessionClose::CloseLive),
        Ok(())
    );
    control
        .allow_key(added_key)
        .expect("the added key is admitted");
    control
        .allow_key(added_key)
        .expect("a repeated allow is Ok");
    let client = native_client_of(added_identity, &server)
        .await
        .expect("the added key starts");
    exchange_ok(&client, b"once", added_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one client path serves");
    let _ = timeout(WAIT, client.shutdown()).await;
    clean_shutdown(server).await;
}

#[tokio::test]
async fn close_live_closes_the_removed_keys_sessions_and_leaves_another_key_serving() {
    let removed_identity = live_identity(0x41);
    let kept_identity = live_identity(0x42);
    let removed_key = PeerKey::of(&removed_identity);
    let kept_key = PeerKey::of(&kept_identity);
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_server(
        live_identity(0x40),
        AllowList::new([removed_key, kept_key]).expect("the test allowlist is valid"),
        Arc::clone(&calls),
    )
    .await;
    let control = server.control();
    let table = control.cell.allowlist();
    let removed = native_client_of(removed_identity.clone(), &server)
        .await
        .expect("the removed key starts");
    let kept = native_client_of(kept_identity.clone(), &server)
        .await
        .expect("the kept key starts");
    exchange_ok(&removed, b"before", removed_key).await;
    exchange_ok(&kept, b"kept", kept_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    wait_sessions(table, 2).await;
    assert_eq!(table.live_sessions_of(&removed_key), 1);
    assert_eq!(table.live_sessions_of(&kept_key), 1);
    control
        .remove_key(removed_key, SessionClose::CloseLive)
        .expect("the removal succeeds");
    assert_eq!(
        table.live_sessions_of(&removed_key),
        0,
        "the removal drained it"
    );
    assert_eq!(
        table.live_sessions_of(&kept_key),
        1,
        "the other key stays registered"
    );
    assert!(
        exchange_refused(&removed, b"after").await,
        "the session is closed"
    );
    exchange_ok(&kept, b"still", kept_key).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "only the kept key was served"
    );
    let refused = refusal_error(removed_identity, &server).await;
    assert!(
        matches!(refused, SdkError::Network(NetworkError::AccessDenied)),
        "{refused}"
    );
    assert_eq!(refused.to_string(), "network: peer is not allowed");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "no handler for the refused contact"
    );
    assert_eq!(
        control.remove_key(removed_key, SessionClose::CloseLive),
        Ok(())
    );
    let _ = timeout(WAIT, removed.shutdown()).await;
    let _ = timeout(WAIT, kept.shutdown()).await;
    wait_sessions(table, 0).await;
    clean_shutdown(server).await;
}

#[tokio::test]
async fn paused_server_keeps_live_sessions_and_a_stopped_server_refuses_changes() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut server = start_direct_with(Arc::clone(&calls), &[2, 3], false).await;
    let control = server.control();
    let mut status = control.status();
    let table = control.cell.allowlist();
    let client = client_of(2, &server).await.expect("the start key starts");
    assert_eq!(
        exchange(&client, b"live").await,
        format!("pong:live:{}", direct_key(2)).into_bytes()
    );
    wait_sessions(table, 1).await;
    timeout(WAIT, control.pause())
        .await
        .expect("pause resolves in time")
        .expect("pause resolves");
    assert_eq!(control.state(), ServingState::Paused);
    assert_eq!(
        exchange(&client, b"still").await,
        format!("pong:still:{}", direct_key(2)).into_bytes(),
        "the live session keeps running while paused"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    control
        .allow_key(direct_key(4))
        .expect("allow works while paused");
    control
        .remove_key(direct_key(3), SessionClose::CloseLive)
        .expect("remove works while paused");
    control
        .set_access(direct_key(4), KeyAccess::Active)
        .expect("set_access works while paused");
    assert_eq!(
        table.live_session_count(),
        1,
        "the live session stays registered"
    );
    control
        .remove_key(direct_key(2), SessionClose::CloseLive)
        .expect("CloseLive works");
    assert!(
        exchange_refused(&client, b"closed").await,
        "the live session closed"
    );
    wait_sessions(table, 0).await;
    timeout(WAIT, control.resume())
        .await
        .expect("resume resolves in time")
        .expect("resume resolves");
    let added = client_of(4, &server)
        .await
        .expect("the key allowed while paused starts");
    assert_eq!(
        exchange(&added, b"added").await,
        format!("pong:added:{}", direct_key(4)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let _ = timeout(WAIT, added.shutdown()).await;
    wait_sessions(table, 0).await;
    server.request_stop();
    assert!(
        at_or_after_stopping(control.state()),
        "the stop request is visible"
    );
    wait_state(&mut status, ServingState::Stopped).await;
    timeout(WAIT, server.wait())
        .await
        .expect("the Server ends in time")
        .expect("the Server ends cleanly");
    assert_eq!(
        table.live_session_count(),
        0,
        "the joined close emptied the registry"
    );
    assert_eq!(control.allow_key(direct_key(5)), Err(AccessError::Closed));
    assert_eq!(
        control.remove_key(direct_key(4), SessionClose::KeepLive),
        Err(AccessError::Closed)
    );
    assert_eq!(
        control.set_access(direct_key(4), KeyAccess::Refused),
        Err(AccessError::Closed),
        "a stopped Server refuses a state change"
    );
    let _ = timeout(WAIT, client.shutdown()).await;
}

fn panic_first_pong_handler(
    calls: Arc<AtomicUsize>,
) -> impl Fn(PeerKey, ServiceStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync + 'static
{
    move |peer, mut stream| {
        let calls = Arc::clone(&calls);
        Box::pin(async move {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("handler panicked while polled");
            }
            let mut request = Vec::new();
            stream
                .read_to_end(&mut request)
                .await
                .expect("handler reads");
            let mut reply = b"pong:".to_vec();
            reply.extend(request);
            reply.extend(format!(":{peer}").bytes());
            stream.write_all(&reply).await.expect("handler writes");
            stream.shutdown().await.expect("handler shuts down");
        })
    }
}

#[tokio::test]
async fn a_panicking_handler_keeps_its_session_registered_and_its_end_unregisters_it() {
    let server_identity = live_identity(0x51);
    let client_identity = live_identity(0x52);
    let client_key = PeerKey::of(&client_identity);
    let calls = Arc::new(AtomicUsize::new(0));
    let server = timeout(
        WAIT,
        Server::builder(server_identity)
            .allow(AllowList::new([client_key]).expect("the test allowlist is valid"))
            .bind(loopback())
            .handler(panic_first_pong_handler(Arc::clone(&calls)))
            .build()
            .expect("the test Server builds")
            .start(),
    )
    .await
    .expect("the direct Server starts in time")
    .expect("the direct Server starts");
    let control = server.control();
    let table = control.cell.allowlist();
    let client = native_client_of(client_identity.clone(), &server)
        .await
        .expect("the client starts");
    wait_sessions(table, 1).await;
    assert!(
        exchange_refused(&client, b"panic").await,
        "the panicking stream gets no reply"
    );
    exchange_ok(&client, b"second", client_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        table.live_session_count(),
        1,
        "the panic ended only the stream"
    );
    let _ = timeout(WAIT, client.shutdown()).await;
    wait_sessions(table, 0).await;
    let again = native_client_of(client_identity, &server)
        .await
        .expect("the Server still serves a fresh client");
    exchange_ok(&again, b"again", client_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let _ = timeout(WAIT, again.shutdown()).await;
    wait_sessions(table, 0).await;
    clean_shutdown(server).await;
}

#[test]
fn access_error_renders_fixed_text_and_carries_no_key_material() {
    fn assert_error<T>()
    where
        T: Send
            + Sync
            + 'static
            + Copy
            + Clone
            + PartialEq
            + Eq
            + std::fmt::Debug
            + std::fmt::Display
            + std::error::Error,
    {
    }
    fn assert_value<T: Send + Sync + 'static + Copy + Clone + PartialEq + Eq + std::fmt::Debug>() {}
    assert_error::<AccessError>();
    assert_value::<KeyAccess>();
    assert_value::<SessionClose>();
    let cases = [
        (
            AccessError::Closed,
            "the Server is stopping or has stopped",
            "Closed",
        ),
        (
            AccessError::KeyLimit { limit: 16 },
            "the allowed-key table is full (limit 16)",
            "KeyLimit { limit: 16 }",
        ),
        (
            AccessError::OwnKey,
            "the Server's own key is never a client",
            "OwnKey",
        ),
        (
            AccessError::Reserved,
            "the pinned relay's peer identity is reserved",
            "Reserved",
        ),
        (
            AccessError::UnknownKey,
            "the key is not in the allowed-key table",
            "UnknownKey",
        ),
    ];
    for (error, display, debug) in cases {
        assert_eq!(error.to_string(), display);
        assert_eq!(format!("{error:?}"), debug);
        assert!(std::error::Error::source(&error).is_none());
    }
    assert_ne!(KeyAccess::Active, KeyAccess::Refused);
    assert_ne!(SessionClose::KeepLive, SessionClose::CloseLive);
    assert_eq!(format!("{:?}", KeyAccess::Refused), "Refused");
    assert_eq!(format!("{:?}", SessionClose::CloseLive), "CloseLive");
}

#[tokio::test]
async fn a_composed_server_serves_a_key_added_at_run_time_over_native_quic() {
    use crate::native_discovery::runtime::owner::LoopbackPeer;
    use crate::startup::facade::tests::composed::local_transit_listener_seed;

    let mut bootstrap = LoopbackPeer::bind().await;
    let std::net::SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(pause_transit_seed(0x61)).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let builder = composed_server(
        composed_identity(0x61),
        &[composed_key(0x62)],
        bootstrap_address,
        transit_port,
        Arc::clone(&calls),
    );
    let (server, _addresses, _sequence) = start_composed_recording(builder, &mut bootstrap).await;
    let control = server.control();
    let added = composed_identity(0x63);
    let added_key = composed_key(0x63);
    let refused = refusal_error(added.clone(), &server).await;
    assert!(
        matches!(refused, SdkError::Network(NetworkError::AccessDenied)),
        "a key outside the composed start list is refused: {refused}"
    );
    control
        .allow_key(added_key)
        .expect("the live table admits the added key");
    let client = native_client_of(added, &server)
        .await
        .expect("the runtime-added key dials the composed Server natively");
    let reply = timeout(WAIT, exchange(&client, b"added"))
        .await
        .expect("the exchange finishes in time");
    assert_eq!(reply.as_slice(), b"ok:added");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let _ = timeout(WAIT, client.shutdown()).await;
    clean_shutdown(server).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}
