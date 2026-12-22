use super::*;

#[tokio::test]
async fn direct_connect_with_path_reports_shared_budget_refusal_and_reopens_after_drop() {
    use std::num::NonZeroU32;

    use crate::startup::facade::ProgramBudget;

    let budget =
        ProgramBudget::isolated(NonZeroU32::new(1)).expect("create isolated one-stream budget");
    let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel(1);
    let (done_tx, mut done_rx) = tokio::sync::mpsc::channel(1);
    let server = timeout(
        WAIT,
        server_builder()
            .handler(move |_peer, mut stream: crate::network::ServiceStream| {
                let ready_tx = ready_tx.clone();
                let done_tx = done_tx.clone();
                async move {
                    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
                    ready_tx
                        .send(release_tx)
                        .await
                        .expect("test awaits handler readiness");
                    release_rx.await.expect("test releases handler");
                    let mut request = Vec::new();
                    stream.read_to_end(&mut request).await.unwrap();
                    assert_eq!(request, b"budget request");
                    stream.write_all(b"budget reply").await.unwrap();
                    stream.shutdown().await.unwrap();
                    drop(stream);
                    done_tx.send(()).await.expect("test awaits handler drop");
                }
            })
            .budget(budget, 1)
            .build()
            .unwrap()
            .start(),
    )
    .await
    .expect("server starts in time")
    .unwrap();
    let client = timeout(WAIT, client_of(2, &server))
        .await
        .expect("client starts in time")
        .unwrap();
    let held = timeout(WAIT, client.connect_with_path())
        .await
        .expect("acknowledged open resolves")
        .expect("first stream is admitted");
    let release_tx = timeout(WAIT, ready_rx.recv())
        .await
        .expect("handler readiness arrives in time")
        .expect("handler signals readiness");
    assert!(matches!(
        timeout(WAIT, client.connect())
            .await
            .expect("plain direct connect resolves"),
        Err(SdkError::Forward(
            crate::network::ForwardError::LimitReached
        ))
    ));
    let refused = timeout(WAIT, client.connect_with_path())
        .await
        .expect("refused acknowledged open resolves");
    assert!(matches!(
        refused,
        Err(SdkError::Forward(
            crate::network::ForwardError::LimitReached
        ))
    ));
    let (mut read, mut write) = tokio::io::split(held.into_stream());
    write.write_all(b"budget request").await.unwrap();
    write.shutdown().await.unwrap();
    release_tx.send(()).expect("handler is waiting");
    let mut reply = Vec::new();
    timeout(WAIT, read.read_to_end(&mut reply))
        .await
        .expect("exact reply arrives in time")
        .unwrap();
    assert_eq!(reply, b"budget reply");
    timeout(WAIT, done_rx.recv())
        .await
        .expect("handler drop confirmation arrives in time")
        .expect("handler confirms its stream was dropped");
    let reopened = timeout(WAIT, client.connect_with_path())
        .await
        .expect("replacement open resolves")
        .expect("handler drop releases its charge");
    drop(reopened);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client closes in time")
        .unwrap();
    timeout(WAIT, server.shutdown())
        .await
        .expect("server closes in time")
        .unwrap();
}

#[test]
fn the_handles_can_move_between_threads() {
    fn assert_send<T: Send>() {}
    assert_send::<RunningServer>();
    assert_send::<RunningClient>();
    assert_send::<Server>();
    assert_send::<Client>();
}

// TWO actual Servers and TWO Clients: each Server allowlists only its own
// Client's key, and each Client dials its Server's BOUND loopback address
// (never a wildcard). Both pairs exchange the exact payload both ways, and
// each pair's Client key — pointed at the OTHER pair's Server and its bound
// listener — is refused there after the transport handshake (the allowlist
// is enforced on the Server side): the typed `AccessDenied` is observed at
// the stream-open boundary or the role end, never as a forwarded crossed
// payload. Stopping one pair leaves the other pair serving. Each pair
// forwards to its OWN echo target, so accepted-connection counts attribute
// forwarded payload per Server.

/// A typed access denial: only the two typed `AccessDenied` errors count.
/// A generic `SdkError::Closed` is NOT accepted here — where the denial is
/// observable it is typed (ground truth: `network/admission/tests/base.rs`,
/// where the denied session's `closed()` resolves `AccessDenied`, and the
/// Client role propagates exactly that outcome through `wait`).
fn is_denial(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Network(crate::network::NetworkError::AccessDenied)
            | SdkError::Forward(crate::network::ForwardError::AccessDenied)
    )
}

/// One crossed start, observed at its ACTUAL typed boundary: the allowlist is
/// enforced on the SERVER side after the transport handshake, so `start` may
/// resolve `Ok` and the refusal surfaces at the stream-open boundary or the
/// role end — never as a successful crossed payload. A typed denial at
/// `start` is also a legitimate boundary. `accepted`/`allowed` are the
/// crossed-attempt's OWN target's accepted-connection count and its expected
/// value: the helper asserts the exact count at EVERY exit path, so the only
/// way a removed allowlist check survives is a forwarded crossed connection
/// (one extra accepted connection) — which fails the count.
async fn crossed_start_is_refused(
    start: impl std::future::Future<Output = Result<RunningClient, SdkError>>,
    what: &'static str,
    accepted: &AtomicUsize,
    allowed: usize,
) {
    // Start boundary: a typed denial here is legitimate, but NOT an early
    // return — the per-target count is asserted before returning. The
    // bounded start result is bound once — `start` cannot be awaited twice.
    let mut client = match timeout(WAIT, start)
        .await
        .expect("the crossed start resolves in time")
    {
        Err(error) => {
            assert!(
                is_denial(&error),
                "{what} failed for an unexpected reason: {error}"
            );
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                allowed,
                "{what}'s Server forwarded crossed traffic despite denying the start"
            );
            return;
        }
        // The start resolved Ok locally; the denial surfaces below, typed, at
        // the stream-open boundary.
        Ok(client) => client,
    };
    // The denial surfaces here, typed, at the stream-open boundary.
    match timeout(WAIT, client.connect())
        .await
        .expect("the crossed connect resolves in time")
    {
        Err(error) if is_denial(&error) => {}
        // The role may end on the denial before the open is answered; this
        // generic `Closed` is accepted ONLY because the exact per-target
        // accepted count below proves no crossed payload was forwarded.
        Err(SdkError::Closed) => {}
        Err(error) => panic!("{what} refused its stream for an unexpected reason: {error}"),
        Ok(mut stream) => {
            let exchange = async {
                stream.write_all(b"crossed").await?;
                stream.shutdown().await?;
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await?;
                Ok::<_, std::io::Error>(reply)
            };
            let reply = timeout(WAIT, exchange)
                .await
                .expect("the crossed exchange completes in time");
            // An error or an empty end of stream both mean refusal; the
            // accepted counts below are the payload oracle.
            if let Ok(reply) = reply {
                assert!(
                    reply.is_empty(),
                    "{what} delivered a crossed payload: {reply:?}"
                );
            }
        }
    }
    // Exact per-target witness for THIS attempt: if the allowlist check were
    // removed, the crossed stream would forward and add one accepted
    // connection — failing here regardless of which error shape appeared.
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        allowed,
        "{what}'s Server forwarded crossed traffic to its target"
    );
    // The underlying session was denied: the role ends on the denial, typed
    // `AccessDenied` (base.rs: the denied session's `closed()` resolves
    // `AccessDenied`, and the Client role propagates that exact outcome) —
    // a generic `Closed` here would be indistinguishable from an ordinary
    // stop and is NOT accepted.
    match timeout(WAIT, client.wait())
        .await
        .expect("the crossed role ends in time")
    {
        Err(error) if is_denial(&error) => {}
        outcome => panic!("{what} ended without a typed AccessDenied: {outcome:?}"),
    }
}

#[tokio::test]
async fn two_allowlisted_pairs_exchange_exactly_and_stop_independently() {
    let (target_one, accepted_one) = echo_target().await;
    let (target_two, accepted_two) = echo_target().await;
    let pair = |client_seed: u8, target: SocketAddr| {
        async move {
            let server = timeout(
                WAIT,
                Server::builder(fresh_identity())
                    .allow(AllowList::new([key(client_seed)]).expect("the allowlist builds"))
                    .bind(loopback())
                    .forward_to(target)
                    .build()
                    .expect("the Server builds")
                    .start(),
            )
            .await
            .expect("the Server starts in time")
            .expect("the Server starts");
            // The BOUND loopback address of this Server, not a wildcard.
            let bound = server.local_addr().expect("the Server bound loopback");
            assert_ne!(bound.port(), 0);
            let client = Client::builder(identity(client_seed), server.address())
                .server_address(bound)
                .build()
                .expect("the Client builds")
                .start()
                .await
                .expect("the Client starts");
            (server, client)
        }
    };
    let (first_server, first_client) = pair(2, target_one).await;
    let (second_server, second_client) = pair(4, target_two).await;
    let payload = b"two-pairs-exact-payload";
    // Exact payload both directions: the Client's bytes reach the echo
    // target and its exact bytes come back through both Servers — exactly
    // one accepted connection per target, never crossing pairs.
    assert_eq!(
        timeout(WAIT, exchange(&first_client, payload))
            .await
            .expect("pair one exchanges in time"),
        payload
    );
    assert_eq!(
        timeout(WAIT, exchange(&second_client, payload))
            .await
            .expect("pair two exchanges in time"),
        payload
    );
    assert_eq!(
        accepted_one.load(Ordering::SeqCst),
        1,
        "pair one's target saw exactly its own connection"
    );
    assert_eq!(
        accepted_two.load(Ordering::SeqCst),
        1,
        "pair two's target saw exactly its own connection"
    );
    // Cross-pair identity: each pair's CLIENT key — allowlisted only on its
    // OWN Server — dials the OTHER pair's Server at the other's BOUND
    // listener. The mismatched key genuinely reaches the other Server (not
    // its own): admission rejects AFTER the handshake, so `start` can
    // succeed and the typed denial is observed at the stream-open boundary
    // or the role end.
    crossed_start_is_refused(
        Client::builder(identity(2), second_server.address())
            .server_address(
                second_server
                    .local_addr()
                    .expect("pair two's bound listener"),
            )
            .build()
            .expect("the crossed Client builds")
            .start(),
        "pair one's Client key against pair two's Server",
        &accepted_two,
        1,
    )
    .await;
    crossed_start_is_refused(
        Client::builder(identity(4), first_server.address())
            .server_address(
                first_server
                    .local_addr()
                    .expect("pair one's bound listener"),
            )
            .build()
            .expect("the crossed Client builds")
            .start(),
        "pair two's Client key against pair one's Server",
        &accepted_one,
        1,
    )
    .await;
    assert_eq!(
        accepted_one.load(Ordering::SeqCst),
        1,
        "pair one's target saw no crossed traffic"
    );
    assert_eq!(
        accepted_two.load(Ordering::SeqCst),
        1,
        "pair two's target saw no crossed traffic"
    );
    // One role stop leaves the other pair serving: the whole first pair
    // stops and joins, then pair two exchanges the exact payload again.
    timeout(WAIT, first_client.shutdown())
        .await
        .expect("pair one's Client stops in time")
        .expect("pair one's Client stops cleanly");
    timeout(WAIT, first_server.shutdown())
        .await
        .expect("pair one's Server stops in time")
        .expect("pair one's Server stops cleanly");
    assert_eq!(
        timeout(WAIT, exchange(&second_client, payload))
            .await
            .expect("pair two still exchanges in time"),
        payload,
        "the stopped pair left the other pair serving"
    );
    // The re-exchange is pair two's second forwarded connection; pair one's
    // target stayed at one even after pair one stopped.
    assert_eq!(
        accepted_two.load(Ordering::SeqCst),
        2,
        "pair two's target counted its second accepted connection"
    );
    assert_eq!(
        accepted_one.load(Ordering::SeqCst),
        1,
        "pair one's target never accepted crossed traffic"
    );
    timeout(WAIT, second_client.shutdown())
        .await
        .expect("pair two's Client stops in time")
        .expect("pair two's Client stops cleanly");
    timeout(WAIT, second_server.shutdown())
        .await
        .expect("pair two's Server stops in time")
        .expect("pair two's Server stops cleanly");
}

/// Two-stream soft/hard-share oracle against a started Server: holds one
/// stream running below the soft share, then exchanges `payload` on a
/// second stream at the hard share and returns that exchange's elapsed
/// time. The token bucket starts with one burst of 8192 bytes, so a paced
/// 64 KiB exchange at 20 KiB/s cannot finish under two seconds, while an
/// unpaced loopback exchange finishes in milliseconds.
async fn paced_second_stream_exchange(
    server: &RunningServer,
    payload: &[u8],
) -> std::time::Duration {
    let client = timeout(WAIT, client_of(2, server))
        .await
        .expect("client starts in time")
        .expect("client starts");
    let held = timeout(WAIT, client.connect())
        .await
        .expect("held open resolves in time")
        .expect("the stream below the soft share is admitted");
    // The held stream must stay genuinely running: it is kept as-is, with
    // neither side written to or shut down, so the echo service cannot
    // finish and release its server charge before the second exchange.
    let started = tokio::time::Instant::now();
    let reply = timeout(WAIT, exchange(&client, payload))
        .await
        .expect("second-stream exchange finishes in time");
    let elapsed = started.elapsed();
    assert_eq!(reply, payload, "the second stream echoes exact bytes");
    drop(held);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client closes in time")
        .expect("client closes cleanly");
    elapsed
}

#[tokio::test]
async fn a_slow_budget_admits_between_soft_and_hard_share_as_paced_and_refuses_above() {
    use std::num::{NonZeroU32, NonZeroU64};

    use crate::network::ForwardError;
    use crate::startup::facade::ProgramBudget;

    let budget =
        ProgramBudget::isolated(NonZeroU32::new(2)).expect("create isolated two-stream budget");
    let (target, _accepted) = echo_target().await;
    let server = timeout(
        WAIT,
        server_builder()
            .forward_to(target)
            .budget(budget, 1)
            .slow(
                NonZeroU32::new(1).expect("positive soft_streams"),
                NonZeroU64::new(20_000).expect("positive slow_bytes_per_second"),
            )
            .build()
            .expect("a slow-configured Server builds")
            .start(),
    )
    .await
    .expect("server starts in time")
    .unwrap();
    let payload = vec![0xa5; 64_000];
    let elapsed = paced_second_stream_exchange(&server, &payload).await;
    assert!(
        elapsed >= Duration::from_secs(2),
        "the stream between the soft and the hard share is paced, took {elapsed:?}"
    );
    // With one stream running, the second open lands in the paced band and
    // is still admitted, while a third beyond the hard share is refused.
    let client = timeout(WAIT, client_of(2, &server))
        .await
        .expect("client starts in time")
        .unwrap();
    let first = timeout(WAIT, client.connect())
        .await
        .expect("first open resolves in time")
        .expect("the first stream is admitted");
    let second = timeout(WAIT, client.connect())
        .await
        .expect("second open resolves in time")
        .expect("the stream in the paced band is admitted, not refused");
    assert!(matches!(
        timeout(WAIT, client.connect())
            .await
            .expect("third open resolves in time"),
        Err(SdkError::Forward(ForwardError::LimitReached))
    ));
    drop(first);
    drop(second);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client closes in time")
        .unwrap();
    timeout(WAIT, server.shutdown())
        .await
        .expect("server closes in time")
        .unwrap();
}

#[tokio::test]
async fn a_budget_without_slow_fields_keeps_the_unpaced_legacy_behavior() {
    use std::num::NonZeroU32;

    use crate::startup::facade::ProgramBudget;

    let budget =
        ProgramBudget::isolated(NonZeroU32::new(2)).expect("create isolated two-stream budget");
    let (target, _accepted) = echo_target().await;
    let server = timeout(
        WAIT,
        server_builder()
            .forward_to(target)
            .budget(budget, 1)
            .build()
            .expect("a budgeted Server builds")
            .start(),
    )
    .await
    .expect("server starts in time")
    .unwrap();
    let payload = vec![0xa5; 64_000];
    let elapsed = paced_second_stream_exchange(&server, &payload).await;
    assert!(
        elapsed < Duration::from_secs(2),
        "without the slowdown pair the overlapping stream is not paced, took {elapsed:?}"
    );
    timeout(WAIT, server.shutdown())
        .await
        .expect("server closes in time")
        .unwrap();
}

#[tokio::test]
async fn a_handler_answers_an_admitted_client_with_the_authenticated_key() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server_identity = fresh_identity();
    let expected_key = PeerKey::of(&server_identity);
    let server = server_builder_for(server_identity)
        .handler(pong_handler(Arc::clone(&calls)))
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    assert_eq!(server.address(), expected_key);
    let client = client_of(2, &server).await.unwrap();
    assert_eq!(client.server(), expected_key);
    assert_eq!(
        exchange(&client, b"ping").await,
        format!("pong:ping:{}", key(2)).into_bytes()
    );
    // A second stream on the same session, sequentially and concurrently.
    assert_eq!(
        exchange(&client, b"").await,
        format!("pong::{}", key(2)).into_bytes()
    );
    let (a, b) = tokio::join!(exchange(&client, b"a"), exchange(&client, b"b"));
    assert_eq!(a, format!("pong:a:{}", key(2)).into_bytes());
    assert_eq!(b, format!("pong:b:{}", key(2)).into_bytes());
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn connect_with_path_direct_reports_native_after_service_ready() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = timeout(
        WAIT,
        server_builder()
            .handler(pong_handler(Arc::clone(&calls)))
            .build()
            .unwrap()
            .start(),
    )
    .await
    .expect("server starts in time")
    .unwrap();
    let client = timeout(WAIT, client_of(2, &server))
        .await
        .expect("client starts in time")
        .unwrap();
    // The ordinary direct exchange keeps working on the same Client.
    let plain = timeout(WAIT, exchange(&client, b"plain"))
        .await
        .expect("plain exchange in time");
    assert_eq!(plain, format!("pong:plain:{}", key(2)).into_bytes());
    let opened = timeout(WAIT, client.connect_with_path())
        .await
        .expect("tracked open answers in time")
        .expect("tracked open succeeds");
    assert_eq!(opened.path(), StreamPath::Native);
    assert_eq!(opened.path().as_str(), "native");
    assert_eq!(opened.path().to_string(), "native");
    // The returned stream serves exact bytes after its write half is shut down.
    let (mut read, mut write) = tokio::io::split(opened.into_stream());
    let exchange = async {
        write.write_all(b"pathed").await.unwrap();
        write.shutdown().await.unwrap();
        let mut reply = Vec::new();
        read.read_to_end(&mut reply).await.unwrap();
        reply
    };
    let reply = timeout(WAIT, exchange).await.expect("exchange in time");
    assert_eq!(reply, format!("pong:pathed:{}", key(2)).into_bytes());
    // One handler call per stream: the plain exchange and the tracked open.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client closes in time")
        .expect("joined client cleanup");
    timeout(WAIT, server.shutdown())
        .await
        .expect("server closes in time")
        .expect("joined server cleanup");
}
