//! Live key-table tests over the Direct loopback fixture: a key added,
//! removed, refused and reopened while the Server runs, the composed start
//! capacity, and the one typed client error for removed, refused and
//! never-listed keys.
#![forbid(unsafe_code)]

mod lease;
mod registry;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::identity::{Identity, PeerKey};
use crate::network::{Allowlist, NetworkError, ServiceStream};
use crate::startup::facade::tests::direct::{
    WAIT, client_of, exchange, key as direct_key, loopback, pong_handler,
};
use crate::startup::facade::{AllowList, RunningClient, RunningServer, SdkError, Server};
use crate::{AccessError, KeyAccess, RotationOffer, ServingState, SessionClose};

use super::pause_fixture::{
    at_or_after_stopping, clean_shutdown, composed_identity, composed_key, composed_server,
    native_client_of, pause_transit_seed, start_composed_recording, start_direct_with, wait_state,
};

mod control;
mod desk;
mod rotation;
mod sessions;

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
        matches!(refused, SdkError::AccessDenied),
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
        matches!(refused, SdkError::AccessDenied),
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
        matches!(refused, SdkError::AccessDenied),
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
    let never_key = PeerKey::of(&never_identity);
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
    let first = control.refusal_observer();
    let removed = refusal_error(removed_identity, &server).await;
    let refused = refusal_error(refused_identity, &server).await;
    let never = refusal_error(never_identity, &server).await;
    let again = control.refusal_observer();
    for error in [&removed, &refused, &never] {
        assert!(
            matches!(error, SdkError::AccessDenied),
            "the refusal is the typed AccessDenied: {error}"
        );
    }
    assert_eq!(removed.to_string(), refused.to_string());
    assert_eq!(refused.to_string(), never.to_string());
    assert_eq!(removed.to_string(), "the peer denied this key");
    assert_eq!(format!("{removed:?}"), format!("{refused:?}"));
    assert_eq!(format!("{refused:?}"), format!("{never:?}"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no refused client reached the handler"
    );
    assert_eq!(
        again
            .take()
            .iter()
            .map(|record| record.key)
            .collect::<Vec<_>>(),
        [removed_key, never_key],
        "the log holds the removed then never-listed keys, FIFO"
    );
    assert!(first.take().is_empty(), "the log is shared and was drained");
    assert_eq!(first.overflow_count(), 0);
    assert_eq!(again.overflow_count(), 0);
    timeout(WAIT, server.shutdown())
        .await
        .expect("the Server shuts down in time")
        .expect("the Server shuts down cleanly");
}

/// A distinct client key outside the one-byte fixture seeds.
fn numbered_key(index: u16) -> PeerKey {
    let mut seed = live_seed(0xEE);
    seed[5..7].copy_from_slice(&index.to_le_bytes());
    PeerKey::of(&Identity::from_seed(seed))
}

#[tokio::test]
async fn a_composed_server_starts_with_seventeen_keys_and_holds_256_in_all() {
    use crate::config::Fallback;
    use crate::native_discovery::runtime::owner::LoopbackPeer;
    use crate::startup::facade::tests::composed::local_transit_listener_seed;

    let mut bootstrap = LoopbackPeer::bind().await;
    let std::net::SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(pause_transit_seed(0x81)).await;
    let mut clients: Vec<(PeerKey, Identity)> = (0xC0..=0xD0u8)
        .map(|tag| (composed_key(tag), composed_identity(tag)))
        .collect();
    clients.sort_unstable_by_key(|(key, _)| *key);
    let keys: Vec<PeerKey> = clients.iter().map(|(key, _)| *key).collect();
    assert_eq!(keys.len(), 17);
    let calls = Arc::new(AtomicUsize::new(0));
    // Standby builds the Yggdrasil payload bindings, which hold 16 keys.
    let builder = composed_server(
        composed_identity(0x81),
        &keys,
        bootstrap_address,
        transit_port,
        Arc::clone(&calls),
    )
    .fallback(Fallback::Standby);
    let (server, _addresses, _sequence) = start_composed_recording(builder, &mut bootstrap).await;
    let control = server.control();
    let table = control.cell.allowlist();
    assert_eq!(table.places(), keys[..16].to_vec());

    // The highest start key holds no place; a run-time key gets none either.
    let (_, outside) = clients.pop().expect("seventeen clients");
    let outside = native_client_of(outside, &server)
        .await
        .expect("the key without a place dials natively");
    assert_eq!(exchange(&outside, b"outside").await, b"ok:outside");
    control
        .allow_key(composed_key(0xD5))
        .expect("the live table admits the added key");
    let added = native_client_of(composed_identity(0xD5), &server)
        .await
        .expect("the run-time key dials natively");
    assert_eq!(exchange(&added, b"added").await, b"ok:added");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // 17 start keys and 1 added key leave room for 238 more.
    for index in 0..238 {
        control
            .allow_key(numbered_key(index))
            .expect("the table has room up to 256 keys");
    }
    assert_eq!(
        control.allow_key(numbered_key(238)),
        Err(AccessError::KeyLimit { limit: 256 })
    );
    assert_eq!(table.places(), keys[..16].to_vec());

    for client in [outside, added] {
        let _ = timeout(WAIT, client.shutdown()).await;
    }
    clean_shutdown(server).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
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
        matches!(refused, SdkError::AccessDenied),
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

#[tokio::test]
async fn fallback_priority_is_checked_at_build_and_orders_the_places() {
    let mut keys: Vec<PeerKey> = (0..17).map(numbered_key).collect();
    keys.sort_unstable();
    let highest = keys[16];
    let builder = || {
        Server::builder(live_identity(0x35))
            .allow(AllowList::new(keys.iter().copied()).expect("the test allowlist is valid"))
            .bind(loopback())
            .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
    };
    let refusal = |names: Vec<PeerKey>| {
        builder()
            .fallback_priority(names)
            .build()
            .expect_err("the names are refused")
    };
    let error = refusal(keys.clone());
    assert!(
        matches!(
            error,
            SdkError::Setup("fallback_priority names more than 16 keys")
        ),
        "{error}"
    );
    let error = refusal(vec![numbered_key(40)]);
    assert!(
        matches!(
            error,
            SdkError::Setup("fallback_priority names a key outside the allow list")
        ),
        "{error}"
    );
    // A name the rotation journal has cut from the list is skipped.
    builder()
        .fallback_priority([highest])
        .rotation_records(
            |_: PeerKey, _: RotationOffer| async { true },
            Vec::new(),
            vec![highest],
        )
        .build()
        .expect("a cut name is skipped");

    let server = builder()
        .fallback_priority([highest])
        .build()
        .expect("the test Server builds");
    let server = timeout(WAIT, server.start())
        .await
        .expect("the direct Server starts in time")
        .expect("the direct Server starts");
    let places = server.control().cell.allowlist().places();
    assert_eq!(places[0], highest, "the named key comes first");
    assert_eq!(places[1..].to_vec(), keys[..15].to_vec());
    clean_shutdown(server).await;
}
