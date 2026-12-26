use std::{
    collections::VecDeque,
    future::Future,
    net::SocketAddr,
    panic::AssertUnwindSafe,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};

use shaar::{
    identity::Identity,
    network::{Allowlist, Endpoint, Limits, NetworkError, Session},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    sync::oneshot,
    task::JoinSet,
    time::timeout,
};

struct ReadySessions {
    queued: VecDeque<Session>,
    admitted: Arc<AtomicUsize>,
}

impl super::super::SessionSource for ReadySessions {
    async fn next_session(&mut self) -> Result<Session, NetworkError> {
        if let Some(session) = self.queued.pop_front() {
            self.admitted.fetch_add(1, Ordering::SeqCst);
            Ok(session)
        } else {
            std::future::pending().await
        }
    }
}

async fn tcp_pair() -> Result<(TcpStream, TcpStream), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    let (app, accepted) = tokio::try_join!(TcpStream::connect(address), listener.accept())
        .map_err(|e| e.to_string())?;
    Ok((app, accepted.0))
}

#[tokio::test]
async fn ready_session_waits_for_server_worker_capacity() {
    let mut first = None;
    let mut second = None;
    let mut server = None;
    let mut workers = JoinSet::new();
    let outcome = {
        let scenario = async {
            for (slot, seed) in [(&mut first, 201), (&mut second, 202)] {
                *slot = Some(
                    Endpoint::bind(
                        &Identity::from_seed([seed; 32]),
                        "127.0.0.1:0".parse().unwrap(),
                        Allowlist::default(),
                        Limits::new(1).unwrap(),
                    )
                    .await
                    .map_err(|e| e.to_string())?,
                );
            }
            let first_endpoint = first.as_ref().unwrap();
            let second_endpoint = second.as_ref().unwrap();
            server = Some(
                Endpoint::bind(
                    &Identity::from_seed([203; 32]),
                    "127.0.0.1:0".parse().unwrap(),
                    Allowlist::new(&[first_endpoint.id(), second_endpoint.id()]).unwrap(),
                    Limits::new(2).unwrap(),
                )
                .await
                .map_err(|e| e.to_string())?,
            );
            let endpoint = server.as_mut().unwrap();
            let id = endpoint.id();
            let address = endpoint.local_addr();
            let (accepted, connected) =
                tokio::join!(endpoint.accept(), first_endpoint.connect(id, address));
            let first_session = connected.map_err(|e| e.to_string())?;
            let first_accepted = accepted.map_err(|e| e.to_string())?;
            let (accepted, connected) =
                tokio::join!(endpoint.accept(), second_endpoint.connect(id, address));
            let second_session = connected.map_err(|e| e.to_string())?;
            let second_accepted = accepted.map_err(|e| e.to_string())?;
            let admitted = Arc::new(AtomicUsize::new(0));
            let mut source = ReadySessions {
                queued: VecDeque::from([first_accepted, second_accepted]),
                admitted: admitted.clone(),
            };
            let target = TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| e.to_string())?;
            let target_address = target.local_addr().map_err(|e| e.to_string())?;
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let mut shutdown =
                Box::pin(async move { stop_rx.await.map_err(std::io::Error::other) });
            let runtime = super::super::server_loop_with_gate(
                &mut source,
                target_address,
                1,
                &mut shutdown,
                &mut workers,
                || std::future::ready(()),
                "shaar-server",
            );
            tokio::pin!(runtime);
            {
                let (mut app, bridge) = tcp_pair().await?;
                app.write_all(b"one").await.map_err(|e| e.to_string())?;
                let forward = async move { first_session.forward(bridge).await };
                tokio::pin!(forward);
                let (mut stream, _) = tokio::select! {
                    accepted = target.accept() => accepted.map_err(|e| e.to_string())?,
                    result = &mut runtime => return Err(format!("runtime ended early: {result:?}")),
                    result = &mut forward => {
                        return Err(format!("first stream ended early: {result:?}"))
                    }
                };
                let mut bytes = [0; 3];
                tokio::select! {
                    result = stream.read_exact(&mut bytes) => {
                        result.map_err(|e| e.to_string())?;
                    }
                    result = &mut runtime => return Err(format!("runtime ended early: {result:?}")),
                    result = &mut forward => {
                        return Err(format!("first stream ended early: {result:?}"))
                    }
                }
                if &bytes != b"one" {
                    return Err("incorrect first payload".into());
                }
                let pending =
                    std::future::poll_fn(|cx| Poll::Ready(runtime.as_mut().poll(cx).is_pending()))
                        .await;
                if !pending || admitted.load(Ordering::SeqCst) != 1 {
                    return Err("ready second session bypassed held worker capacity".into());
                }
            }
            let (mut app, bridge) = tcp_pair().await?;
            app.write_all(b"two").await.map_err(|e| e.to_string())?;
            let forward = async move { second_session.forward(bridge).await };
            tokio::pin!(forward);
            let (mut stream, _) = tokio::select! {
                accepted = target.accept() => accepted.map_err(|e| e.to_string())?,
                result = &mut runtime => {
                    return Err(format!("runtime ended before recovery: {result:?}"))
                }
                result = &mut forward => {
                    return Err(format!("second stream ended early: {result:?}"))
                }
            };
            let mut bytes = [0; 3];
            tokio::select! {
                result = stream.read_exact(&mut bytes) => {
                    result.map_err(|e| e.to_string())?;
                }
                result = &mut runtime => {
                    return Err(format!("runtime ended before payload: {result:?}"))
                }
                result = &mut forward => {
                    return Err(format!("second stream ended early: {result:?}"))
                }
            }
            if &bytes != b"two" || admitted.load(Ordering::SeqCst) != 2 {
                return Err("second ready session did not recover exactly once".into());
            }
            stop_tx.send(()).map_err(|_| "shutdown receiver closed")?;
            runtime.await?;
            Ok::<(), String>(())
        };
        tokio::pin!(scenario);
        timeout(
            Duration::from_secs(40),
            std::future::poll_fn(|cx| {
                match std::panic::catch_unwind(AssertUnwindSafe(|| scenario.as_mut().poll(cx))) {
                    Ok(result) => result,
                    Err(_) => Poll::Ready(Err("capacity scenario panicked".into())),
                }
            }),
        )
        .await
    };
    workers.abort_all();
    let drained = timeout(Duration::from_secs(15), async {
        while let Some(result) = workers.join_next().await {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                return Err(error.to_string());
            }
        }
        Ok::<(), String>(())
    })
    .await;
    let mut closed = true;
    for endpoint in [server, first, second].into_iter().flatten() {
        closed &= timeout(Duration::from_secs(15), endpoint.close())
            .await
            .is_ok();
    }
    assert!(
        matches!(drained, Ok(Ok(()))),
        "worker cleanup failed: {drained:?}"
    );
    assert!(closed, "endpoint cleanup deadline");
    assert!(
        matches!(outcome, Ok(Ok(()))),
        "capacity scenario failed: {outcome:?}"
    );
}

// ---- File-config weighted quota through the binary's own legacy loop seam ----
//
// Two Servers built from ktav text (`program_streams: 8`, weights 3 and 1)
// share ONE program budget with real 6:2 quotas, proven with live held
// service streams and exact typed `LimitReached` refusals. This drives
// `shaar::startup::attach_server_budget` plus the CLI crate's private direct
// legacy loop (`server_loop_with_options` + `GateLoopOptions` +
// `MAX_SESSIONS`) directly — the same calls `run_configured`'s no-network
// branch makes — so the binary's direct entry shape is exercised without
// spawning the process and without the composed `ServerRole` layer. The
// attachment installs the program budget singleton, so the whole case runs
// in a spawned child process; the parent test process never holds the
// install. Seed cohorts 0x71/0x73/0x74 (servers and B client) and 0x79-0x7F
// (seven distinct A clients) are unused elsewhere in this binary.
const QUOTA_SERVER_A: u8 = 0x71;
/// Seven distinct seeds, one per A client: the server's `after_serve` fires
/// once per accepted Session, so every held A stream must own its Session,
/// and each client uses its own seed.
const QUOTA_CLIENTS_A: [u8; 7] = [0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F];
const QUOTA_SERVER_B: u8 = 0x73;
const QUOTA_CLIENT_B: u8 = 0x74;
const QUOTA_CHILD: &str = "tests::capacity::file_config_quota_direct_shape_child";
const QUOTA_ENV: &str = "SHAAR_CAPACITY_FILE_QUOTA_CHILD";

/// A legacy (no network object) ktav configuration through the same parser a
/// file takes: the dynamically bound loopback target (a listener holds it,
/// and every connection the loop dials, so served streams stay charged), a
/// port-zero bind, and the file budget fields under test. The program
/// `total` and the server's `weight` are separate parameters so the
/// conflicting-total case can keep the joining server's weight unchanged.
fn quota_config(
    total: std::num::NonZeroU32,
    weight: u32,
    target: SocketAddr,
) -> shaar::config::ServerConfig {
    let text = format!(
        "target: {target}\nbind: 127.0.0.1:0\nprogram_streams: {total}\nweight: {weight}\n"
    );
    shaar::config::ServerConfig::from_text(&text, &shaar::config::ServerOverrides::default())
        .expect("a valid legacy server configuration")
}

#[test]
fn file_config_two_servers_share_a_weighted_quota_direct_shape() {
    use std::process::{Command, Stdio};
    let executable = std::env::current_exe().expect("locate the test harness executable");
    let mut command = Command::new(executable);
    command
        .args(["--ignored", "--exact", QUOTA_CHILD, "--nocapture"])
        .env(QUOTA_ENV, "file-quota")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // One spawned child is bounded at ninety seconds and killed past it.
    super::run_bounded_child(
        &mut command,
        QUOTA_CHILD,
        std::time::Duration::from_secs(90),
    );
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn file_config_quota_direct_shape_child() {
    use shaar::identity::PeerKey;
    use shaar::network::{Allowlist, Limits};
    use shaar::startup::attach_server_budget;
    use shaar::startup::facade::{BudgetError, Client, SdkError};

    assert_eq!(std::env::var(QUOTA_ENV).as_deref(), Ok("file-quota"));
    // The direct legacy loop genuinely dials its fixed target, so the test
    // owns a dynamically bound loopback port (never a privileged one) and
    // holds every connection the loop opens; only then do the served streams
    // stay charged for their whole lifetime instead of failing the dial and
    // releasing their charge.
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the loopback target");
    let target_address = target_listener
        .local_addr()
        .expect("read the bound target address");
    assert_ne!(target_address.port(), 0, "target port is nonzero");
    let held_target: std::sync::Arc<std::sync::Mutex<Vec<TcpStream>>> = Default::default();
    let (target_stop_tx, target_stop_rx) = oneshot::channel::<()>();
    // Requests to close exactly one held target socket, each acknowledged
    // after the socket is dropped so the release oracle can order itself.
    let (target_close_tx, mut target_close_rx) = mpsc::channel::<oneshot::Sender<()>>(8);
    // One signal per target socket the accept task has pushed, so each A
    // `connect_with_path` can deterministically bind its stream to the
    // matching held socket position.
    let (target_accept_tx, mut target_accept_rx) = mpsc::channel::<()>(8);
    let mut target_stop = Box::pin(async move {
        let _ = target_stop_rx.await;
    });
    let accept_task = tokio::spawn({
        let held_target = held_target.clone();
        async move {
            loop {
                tokio::select! {
                    accepted = target_listener.accept() => {
                        let Ok((socket, _)) = accepted else { break };
                        held_target
                            .lock()
                            .expect("target hold lock")
                            .push(socket);
                        let _ = target_accept_tx.send(()).await;
                    }
                    close_one = target_close_rx.recv() => {
                        let Some(ack) = close_one else { break };
                        // Dropping the socket ends that pump; the matching
                        // forward worker (and its budget charge) completes.
                        let _ = held_target
                            .lock()
                            .expect("target hold lock")
                            .pop();
                        let _ = ack.send(());
                    }
                    _ = &mut target_stop => break,
                }
            }
        }
    });

    let identity_a = Identity::from_seed([QUOTA_SERVER_A; 32]);
    let identity_b = Identity::from_seed([QUOTA_SERVER_B; 32]);
    let config_a = quota_config(std::num::NonZeroU32::new(8).unwrap(), 3, target_address);
    let config_b = quota_config(std::num::NonZeroU32::new(8).unwrap(), 1, target_address);

    // The first file attachment installs the eight-stream program total.
    let budget_a = attach_server_budget(&config_a, &identity_a)
        .expect("A attaches")
        .expect("A is capped by the file total");
    // Any other total is now refused: the file installed exactly eight. The
    // refusal keeps the joining server's weight identical to B's, so it is
    // the program *total* (seven vs eight) that conflicts, never a weight.
    let conflict = attach_server_budget(
        &quota_config(std::num::NonZeroU32::new(7).unwrap(), 1, target_address),
        &identity_b,
    )
    .expect_err("a conflicting program_streams is refused");
    assert!(matches!(
        conflict,
        SdkError::Budget(BudgetError::ConflictingProgramStreams)
    ));
    let budget_b = attach_server_budget(&config_b, &identity_b)
        .expect("B attaches")
        .expect("B joins the shared file total");

    let client_keys_a = QUOTA_CLIENTS_A.map(|seed| PeerKey::of(&Identity::from_seed([seed; 32])));
    let client_key_b = PeerKey::of(&Identity::from_seed([QUOTA_CLIENT_B; 32]));
    let mut endpoint_a = Endpoint::bind(
        &identity_a,
        config_a.bind(),
        Allowlist::new(&client_keys_a).unwrap(),
        Limits::new(super::super::MAX_SESSIONS).unwrap(),
    )
    .await
    .expect("A endpoint binds");
    let mut endpoint_b = Endpoint::bind(
        &identity_b,
        config_b.bind(),
        Allowlist::new(&[client_key_b]).unwrap(),
        Limits::new(super::super::MAX_SESSIONS).unwrap(),
    )
    .await
    .expect("B endpoint binds");
    let address_a = endpoint_a.local_addr();
    let address_b = endpoint_b.local_addr();

    // Activate both budget accounts once for the whole serving lifetime,
    // exactly like the direct branch of `run_configured`; without the guard
    // every admission is refused as inactive.
    let activation_a = budget_a.activate().expect("A budget activates");
    let activation_b = budget_b.activate().expect("B budget activates");

    let (stop_a, stop_rx_a) = oneshot::channel::<()>();
    let (stop_b, stop_rx_b) = oneshot::channel::<()>();
    let mut shutdown_a = Box::pin(async move { stop_rx_a.await.map_err(std::io::Error::other) });
    let mut shutdown_b = Box::pin(async move { stop_rx_b.await.map_err(std::io::Error::other) });
    let mut sessions_a = JoinSet::new();
    let mut sessions_b = JoinSet::new();
    // `after_serve` fires only once a whole `Session::serve_target` resolves
    // — one signal per accepted Session, not per stream — so the completion
    // signal is only a valid release oracle for a stream that owns its own
    // Session. Each holder client opens its own Session with its own seed
    // from QUOTA_CLIENTS_A; releasing one stream then ends exactly
    // one session and yields exactly one signal. Capacity 64 comfortably
    // covers the small number of sessions this test serves.
    let (serve_done_tx, mut serve_done_rx) = mpsc::channel::<()>(64);
    let after_serve = {
        let serve_done_tx = serve_done_tx.clone();
        move || {
            let serve_done_tx = serve_done_tx.clone();
            async move {
                let _ = serve_done_tx.send(()).await;
            }
        }
    };
    let mut refusals_a = shaar::network::RefusalLines::default();
    let mut refusals_b = shaar::network::RefusalLines::default();
    let loop_a = super::super::server_loop_with_options(
        &mut endpoint_a,
        config_a.forward_target().unwrap(),
        &mut shutdown_a,
        super::super::GateLoopOptions {
            session_limit: super::super::MAX_SESSIONS,
            serving_budget: Some(budget_a),
            program: "shaar-server",
        },
        &mut sessions_a,
        after_serve,
        &mut refusals_a,
    );
    let loop_b = super::super::server_loop_with_options(
        &mut endpoint_b,
        config_b.forward_target().unwrap(),
        &mut shutdown_b,
        super::super::GateLoopOptions {
            session_limit: super::super::MAX_SESSIONS,
            serving_budget: Some(budget_b),
            program: "shaar-server",
        },
        &mut sessions_b,
        || std::future::ready(()),
        &mut refusals_b,
    );

    let scenario = async {
        // Each held A stream runs on its own client (hence its own Session):
        // the server's `after_serve` fires once per accepted Session after
        // the entire `serve_target` resolves, so a per-session completion
        // signal can only prove one stream's release when that stream does
        // not share its Session with the others. Seven clients: six holders
        // plus one probe/replacement client.
        let mut clients_a = Vec::new();
        for seed in QUOTA_CLIENTS_A {
            let client = Client::builder(Identity::from_seed([seed; 32]), PeerKey::of(&identity_a))
                .server_address(address_a)
                .build()
                .expect("A client builds")
                .start()
                .await
                .expect("A client starts");
            clients_a.push(client);
        }
        let client_b = Client::builder(
            Identity::from_seed([QUOTA_CLIENT_B; 32]),
            PeerKey::of(&identity_b),
        )
        .server_address(address_b)
        .build()
        .expect("B client builds")
        .start()
        .await
        .expect("B client starts");

        // A holds its whole weighted share of six; the seventh is refused.
        // (After the release oracle below, A is topped back up to six held
        // streams before B takes any, so this remains a strict 6:2 proof.)
        let mut holders_a = clients_a.drain(0..6).collect::<Vec<_>>();
        let mut held_a = Vec::new();
        for client in &holders_a {
            let stream = timeout(Duration::from_secs(20), client.connect_with_path())
                .await
                .expect("A stream open resolves")
                .expect("A stream is admitted");
            held_a.push(stream);
            // The accept task pushes one target socket per connection; after
            // this signal, `held_target`'s last entry is this stream's
            // socket. Iterating in client order keeps `held_target.pop()`
            // below bound to the socket of the client/stream this oracle
            // also pops (the last holder).
            timeout(Duration::from_secs(10), target_accept_rx.recv())
                .await
                .expect("target accept signal resolves")
                .expect("target accept signal sent");
        }
        let client_a = clients_a.pop().expect("a probe A client remains");
        assert!(matches!(
            timeout(Duration::from_secs(20), client_a.connect_with_path())
                .await
                .expect("A seventh open resolves"),
            Err(SdkError::Forward(
                shaar::network::ForwardError::LimitReached
            ))
        ));

        // Release oracle: end ONE held A stream (client side shutdown, then
        // close its target-side socket so the forward pump surely ends) and
        // prove a replacement A stream is admitted while the program total
        // still has room — B holds nothing yet, so the following 6:2 share
        // proof keeps its exact arithmetic (A again holds 6, B then 2).
        {
            let released_client = holders_a.pop().expect("a held A client");
            let mut released = held_a.pop().expect("a held A stream to release");
            // By the accept signals above, the last pushed target socket is
            // exactly this popped stream's socket, so the pop below closes
            // the matching pump deterministically.
            let _ = released.stream_mut().shutdown().await;
            drop(released);
            let (ack_tx, ack_rx) = oneshot::channel::<()>();
            timeout(Duration::from_secs(10), target_close_tx.send(ack_tx))
                .await
                .expect("target closer accepts a close request")
                .expect("target closer channel open");
            timeout(Duration::from_secs(10), ack_rx)
                .await
                .expect("target close resolves")
                .expect("target close acknowledged");
            // Ending the released stream's own client ends exactly its one
            // Session; the server's `after_serve` then fires once that
            // Session's whole `serve_target` resolves. Await that completion
            // signal — truthfully one signal per released session — instead
            // of retrying.
            let _ = released_client.shutdown().await;
            timeout(Duration::from_secs(10), serve_done_rx.recv())
                .await
                .expect("serve completion resolves")
                .expect("serve completion signal sent");
            let stream = timeout(Duration::from_secs(5), client_a.connect_with_path())
                .await
                .expect("replacement A open resolves")
                .expect("replacement A is admitted after charge release");
            held_a.push(stream);
        }
        // B still has capacity: it takes its whole weighted share of two.
        let mut held_b = Vec::new();
        for _ in 0..2 {
            let stream = timeout(Duration::from_secs(20), client_b.connect_with_path())
                .await
                .expect("B stream open resolves")
                .expect("B stream is admitted");
            held_b.push(stream);
        }
        // B's share is exhausted exactly at two; the third is refused.
        assert!(matches!(
            timeout(Duration::from_secs(20), client_b.connect_with_path())
                .await
                .expect("B third open resolves"),
            Err(SdkError::Forward(
                shaar::network::ForwardError::LimitReached
            ))
        ));

        // Proper cleanup in the success path: end every held stream (which
        // releases its charge), drop the held target sockets, then signal
        // both loops to stop; the caller joins them and closes the
        // endpoints.
        for stream in held_a.iter_mut() {
            let _ = stream.stream_mut().shutdown().await;
        }
        for stream in held_b.iter_mut() {
            let _ = stream.stream_mut().shutdown().await;
        }
        for client in holders_a.drain(..) {
            let _ = client.shutdown().await;
        }
        let _ = client_a.shutdown().await;
        let _ = client_b.shutdown().await;
        held_target.lock().expect("target hold lock").clear();
        stop_a.send(()).expect("A stop channel open");
        stop_b.send(()).expect("B stop channel open");
        target_stop_tx
            .send(())
            .expect("target accept stop channel open");
    };

    tokio::pin!(scenario);
    timeout(Duration::from_secs(120), async {
        let (result_a, result_b, ()) = tokio::join!(loop_a, loop_b, &mut scenario);
        result_a.expect("A loop serves");
        result_b.expect("B loop serves");
    })
    .await
    .expect("the weighted file-config quota scenario completes");
    // The gated loop is not cancel-safe: abort and join the retained session
    // tasks before closing the endpoints and releasing the activations.
    sessions_a.abort_all();
    sessions_b.abort_all();
    while sessions_a.join_next().await.is_some() {}
    while sessions_b.join_next().await.is_some() {}
    accept_task
        .await
        .expect("target accept task joins after its stop signal");
    endpoint_a.close().await;
    endpoint_b.close().await;
    drop(activation_a);
    drop(activation_b);
}
