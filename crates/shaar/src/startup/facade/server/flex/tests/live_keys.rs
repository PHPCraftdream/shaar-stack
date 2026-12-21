//! Live key-table tests over the Direct loopback fixture: a key added,
//! removed, refused and reopened while the Server runs, the composed start
//! capacity, and the one typed client error for removed, refused and
//! never-listed keys.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::time::timeout;

use crate::identity::{Identity, PeerKey};
use crate::network::{KeyAccess, NetworkError};
use crate::startup::StartupError;
use crate::startup::facade::tests::direct::{WAIT, exchange, loopback, pong_handler};
use crate::startup::facade::{
    AllowList, Network, NetworkSpec, RunningClient, RunningServer, SdkError, Server,
};

use super::pause_fixture::native_client_of;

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
    control.remove_key(start_key);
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
    // set_key_access does.
    let other = native_client_of(other_identity.clone(), &server)
        .await
        .expect("the other key starts");
    exchange_ok(&other, b"other", other_key).await;
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    control
        .set_key_access(other_key, KeyAccess::Refused)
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
        "a refused key stays refused until set_key_access reopens it: {refused}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        5,
        "the refused key did not reopen"
    );
    control
        .set_key_access(other_key, KeyAccess::Active)
        .expect("an explicit set_key_access reopens the key");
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
    control.remove_key(removed_key);
    control
        .set_key_access(refused_key, KeyAccess::Refused)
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
