use super::*;

#[tokio::test]
async fn a_fixed_target_echoes_the_exact_bytes() {
    let (target, accepted) = echo_target().await;
    let server = server_builder()
        .forward_to(target)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let client = client_of(2, &server).await.unwrap();
    let payload: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();
    assert_eq!(exchange(&client, &payload).await, payload);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_key_outside_the_allowlist_reaches_neither_the_handler_nor_the_target() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (target, accepted) = echo_target().await;
    let handled = server_builder()
        .handler(pong_handler(Arc::clone(&calls)))
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let forwarded = server_builder()
        .forward_to(target)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    for server in [&handled, &forwarded] {
        // Client seed 3 is not allowlisted: the start or the first stream is refused.
        match client_of(3, server).await {
            Err(error) => assert!(matches!(error, SdkError::Network(_)), "{error}"),
            Ok(client) => {
                let result = timeout(WAIT, client.connect()).await.expect("answers");
                assert!(result.is_err(), "a denied client must not get a stream");
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    // The allowlisted client still works on the same Servers.
    let client = client_of(2, &forwarded).await.unwrap();
    assert_eq!(exchange(&client, b"ok").await, b"ok");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    handled.shutdown().await.unwrap();
    forwarded.shutdown().await.unwrap();
}

/// Asserts that a start failure is the config validation error for `target`.
fn assert_target_validation(error: SdkError, kind: ValidationKind) {
    match error {
        SdkError::Config(ConfigError::Validation { field, kind: got }) => {
            assert_eq!(field, "target");
            assert_eq!(got, kind);
        }
        other => panic!("expected a target validation error, got {other:?}"),
    }
}

#[tokio::test]
async fn a_target_replacement_serves_only_the_new_target() {
    let (original, original_accepted) = reply_target(b"reply from target A").await;
    let (replacement, replacement_accepted) = reply_target(b"reply from target B").await;
    let server = timeout(
        WAIT,
        server_builder()
            .forward_to(original)
            .build()
            .unwrap()
            .with_service(Service::Target(replacement))
            .start(),
    )
    .await
    .expect("replacement Server starts in time")
    .unwrap();
    let client = timeout(WAIT, client_of(2, &server))
        .await
        .expect("client starts in time")
        .unwrap();
    assert_eq!(exchange(&client, b"request").await, b"reply from target B");
    assert_eq!(replacement_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(original_accepted.load(Ordering::SeqCst), 0);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client shuts down in time")
        .unwrap();
    timeout(WAIT, server.shutdown())
        .await
        .expect("server shuts down in time")
        .unwrap();
}

#[tokio::test]
async fn an_invalid_target_replacement_fails_the_start_with_the_config_rules() {
    let (original, _) = reply_target(b"reply from target A").await;
    let cases = [
        ("192.0.2.1:80".parse().unwrap(), ValidationKind::NotLoopback),
        (loopback(), ValidationKind::InvalidPort),
    ];
    for (target, kind) in cases {
        let error = timeout(
            WAIT,
            server_builder()
                .forward_to(original)
                .build()
                .unwrap()
                .with_service(Service::Target(target))
                .start(),
        )
        .await
        .expect("an invalid replacement start resolves in time")
        .expect_err("an invalid replacement target must fail the start");
        assert_target_validation(error, kind);
    }
}

#[tokio::test]
async fn a_handler_replacement_still_serves_admitted_clients() {
    let (target, accepted) = reply_target(b"reply from target A").await;
    let calls = Arc::new(AtomicUsize::new(0));
    let server = timeout(
        WAIT,
        server_builder()
            .forward_to(target)
            .build()
            .unwrap()
            .with_service(Service::Handler(Arc::new(pong_handler(Arc::clone(&calls)))))
            .start(),
    )
    .await
    .expect("handler replacement Server starts in time")
    .unwrap();
    let client = timeout(WAIT, client_of(2, &server))
        .await
        .expect("client starts in time")
        .unwrap();
    assert_eq!(
        exchange(&client, b"ping").await,
        format!("pong:ping:{}", key(2)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client shuts down in time")
        .unwrap();
    timeout(WAIT, server.shutdown())
        .await
        .expect("server shuts down in time")
        .unwrap();
}
