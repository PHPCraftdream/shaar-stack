//! Live sessions under key changes: hard removal, pause and stop, a panicking handler.

use super::*;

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
    let mut server = start_direct_with(0x08, Arc::clone(&calls), &[2, 3], false).await;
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
