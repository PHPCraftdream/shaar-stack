use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::identity;
use crate::ServiceStream;
use crate::identity::Identity;
use crate::native_discovery::runtime::owner::{LoopbackPeer, RuntimeOwner};
use crate::network::observe::{self, LogSink, SinkContext, SinkHandle};
use crate::startup::facade::runtime;
use crate::startup::facade::{AllowList, Client, Network, PeerKey, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(20);

pub(super) type Lines = Arc<Mutex<Vec<String>>>;
pub(super) fn capture(lines: &Lines) -> impl Fn(&str) + Send + Sync + 'static {
    let lines = Arc::clone(lines);
    move |line: &str| lines.lock().unwrap().push(line.to_owned())
}
fn snapshot(lines: &Lines) -> Vec<String> {
    lines.lock().unwrap().clone()
}
fn count(lines: &[String], marker: &str) -> usize {
    lines.iter().filter(|line| *line == marker).count()
}
/// The serve loop prefers `stop` over a peer close it has not yet seen, so a case that asserts the
/// "serve ended" line waits for it before it stops the server.
async fn wait_for_line(lines: &Lines, prefix: &str) {
    timeout(WAIT, async {
        while !snapshot(lines).iter().any(|line| line.starts_with(prefix)) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no `{prefix}` line: {:?}", snapshot(lines)));
}

pub(super) const SERVER: &str = "shaar-server: route path=native";
pub(super) const CLIENT: &str = "shaar-client: route path=native candidates=";
const CASE: &str = "SHAAR_FACADE_LOG_CASE";

#[test]
fn builders_suppress_fallback_but_config_keeps_stderr() {
    use crate::startup::tests::child_support::run_bounded_child_stderr;
    use std::process::{Command, Stdio};

    let name = "startup::facade::tests::sink::logging_child";
    for mode in ["builder", "builder-clone", "file", "file-clone", "explicit"] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--ignored", "--exact", name, "--nocapture"])
            .env(CASE, mode)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let stderr = run_bounded_child_stderr(&mut command, name, Duration::from_secs(90));
        let done = format!("logging exchange complete: {mode}");
        assert!(stderr.lines().any(|line| line == done), "{mode}: {stderr}");
        if mode.starts_with("file") {
            assert!(stderr.lines().any(|line| line == SERVER), "{stderr}");
            assert!(
                stderr.lines().any(|line| line.starts_with(CLIENT)),
                "{stderr}"
            );
        } else {
            // Ygg writes its own diagnostics to stderr independently of the role sinks.
            for prefix in [SERVER, CLIENT] {
                assert!(
                    !stderr.lines().any(|line| line.starts_with(prefix)),
                    "{mode}: {stderr}"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "run by the bounded stderr regression"]
async fn logging_child() {
    let Ok(mode) = std::env::var(CASE) else {
        return;
    };
    timeout(WAIT * 3, super::exercise_logging(&mode))
        .await
        .expect("logging exchange and shutdown complete");
    eprintln!("logging exchange complete: {mode}");
}

#[tokio::test]
async fn silent_run_scopes_the_caller_runtime_and_restores_its_sink() {
    let server = Server::builder(super::wide(18))
        .allow(AllowList::new([PeerKey::of(&super::wide(19))]).unwrap())
        .bind(super::direct::loopback())
        .forward_to(SocketAddr::from(([127, 0, 0, 1], 8080)))
        .build()
        .unwrap();
    let lines = Lines::default();
    let outer = SinkContext::from_sink(SinkHandle::new(capture(&lines)));
    let mut polled = false;
    outer
        .wrap_scope(async {
            let stop = async {
                polled = true;
                assert!(observe::current_sink().is_some());
                observe::emit_str("inside");
                tokio::task::yield_now().await;
                SinkContext::capture().emit("resumed".into());
            };
            timeout(WAIT, server.run(stop)).await.unwrap().unwrap();
            observe::emit_str("restored");
        })
        .await;
    assert!(polled);
    assert_eq!(snapshot(&lines), ["restored"]);
}

#[tokio::test]
async fn t1_thread_local_sinks_are_isolated_and_no_sink_falls_back() {
    let first = Arc::new(Mutex::new(Vec::new()));
    let second = Arc::new(Mutex::new(Vec::new()));
    let a = first.clone();
    let b = second.clone();
    let thread_a = std::thread::spawn(move || {
        observe::install_sink(Some(SinkHandle::new(capture(&a))));
        observe::emit_str("a1");
        observe::emit_str("a2");
        observe::install_sink(None);
    });
    let thread_b = std::thread::spawn(move || {
        observe::install_sink(Some(SinkHandle::new(capture(&b))));
        observe::emit_str("b1");
        observe::emit_str("b2");
        observe::install_sink(None);
    });
    let no_sink = std::thread::spawn(|| {
        observe::install_sink(None);
        observe::emit_str("no-sink-marker");
    });
    timeout(
        WAIT,
        tokio::task::spawn_blocking(move || {
            thread_a.join().unwrap();
            thread_b.join().unwrap();
            no_sink.join().unwrap();
        }),
    )
    .await
    .expect("test threads join")
    .unwrap();
    assert_eq!(snapshot(&first), ["a1", "a2"]);
    assert_eq!(snapshot(&second), ["b1", "b2"]);
    assert!(observe::current_sink().is_none());
}

#[test]
fn t2_reentrant_callback_and_panicking_callback_remain_usable() {
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let nested_lines = lines.clone();
    let recurse = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let nested_once = recurse.clone();
    let sink = SinkHandle::new(move |line: &str| {
        nested_lines.lock().unwrap().push(line.to_owned());
        if line == "outer" && nested_once.swap(false, std::sync::atomic::Ordering::SeqCst) {
            observe::emit_str("nested");
        }
        if line == "panic-once" && nested_once.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("intentional sink panic");
        }
    });
    observe::install_sink(Some(sink));
    observe::emit_str("outer");
    assert_eq!(snapshot(&lines), ["outer", "nested"]);
    // Install a separate callback for the deliberate panic case.
    let panics = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let record = lines.clone();
    let panic_state = panics.clone();
    let call_state = calls.clone();
    let same_sink = SinkHandle::new(move |line: &str| {
        call_state.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        record.lock().unwrap().push(line.to_owned());
        if line == "panic-once"
            && panic_state.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
        {
            panic!("intentional sink panic");
        }
    });
    observe::install_sink(Some(same_sink));
    assert!(std::panic::catch_unwind(|| observe::emit_str("panic-once")).is_err());
    observe::emit_str("after-panic");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(snapshot(&lines).last().unwrap(), "after-panic");
    observe::install_sink(None);
}

#[test]
fn sink_handle_debug_is_redacted() {
    assert_eq!(
        format!("{:?}", SinkHandle::new(|_: &str| {})),
        "LogSink(..)"
    );
}

#[tokio::test]
async fn t3_concurrent_roles_propagate_sink_to_spawned_task_and_blocking_task() {
    async fn worker(name: &'static str, lines: Lines) {
        let mut running = timeout(
            WAIT,
            runtime::spawn(
                name,
                Some(SinkHandle::new(capture(&lines))),
                move |stop, mut ready| async move {
                    observe::emit_str(&format!("{name}:role"));
                    let context = SinkContext::capture();
                    let task = tokio::spawn(context.wrap(async move {
                        observe::emit_str(&format!("{name}:task"));
                    }));
                    timeout(WAIT, task)
                        .await
                        .expect("spawned task finishes")
                        .unwrap();
                    let context = SinkContext::capture();
                    let blocking = tokio::task::spawn_blocking(context.wrap_blocking(move || {
                        observe::emit_str(&format!("{name}:blocking"));
                    }));
                    timeout(WAIT, blocking)
                        .await
                        .expect("blocking task finishes")
                        .unwrap();
                    ready.announce(Ok(()));
                    timeout(WAIT, stop.wait())
                        .await
                        .expect("role stop signal arrives");
                    Ok(())
                },
            ),
        )
        .await
        .expect("role starts")
        .unwrap();
        timeout(WAIT, running.shutdown())
            .await
            .expect("role shutdown joins")
            .unwrap();
    }
    let left = Arc::new(Mutex::new(Vec::new()));
    let right = Arc::new(Mutex::new(Vec::new()));
    timeout(WAIT, async {
        tokio::join!(worker("left", left.clone()), worker("right", right.clone()))
    })
    .await
    .expect("both role workers complete");
    let a = snapshot(&left);
    let b = snapshot(&right);
    assert_eq!(a, ["left:role", "left:task", "left:blocking"]);
    assert_eq!(b, ["right:role", "right:task", "right:blocking"]);
    for marker in ["left:role", "left:task", "left:blocking"] {
        assert_eq!(count(&a, marker), 1);
        assert!(!b.contains(&marker.to_owned()));
    }
    for marker in ["right:role", "right:task", "right:blocking"] {
        assert_eq!(count(&b, marker), 1);
        assert!(!a.contains(&marker.to_owned()));
    }
}

#[tokio::test]
async fn t3b_same_runtime_role_interleaving_keeps_actor_dht_line_role_scoped() {
    let a = Arc::new(Mutex::new(Vec::new()));
    let b = Arc::new(Mutex::new(Vec::new()));
    let context_a = SinkContext::from_sink(SinkHandle::new(capture(&a)));
    let context_b = SinkContext::from_sink(SinkHandle::new(capture(&b)));
    let (started_tx, started_rx) = oneshot::channel();
    let (continue_tx, continue_rx) = oneshot::channel();
    let task_a = tokio::spawn(context_a.wrap(async move {
        let mut peer = LoopbackPeer::bind().await;
        let SocketAddr::V4(bootstrap) = peer.address else {
            panic!("the actor fixture uses IPv4 loopback");
        };
        let mut owner = RuntimeOwner::start_scoped_test(
            Identity::from_seed([0x71; 32]),
            "127.0.0.1:0".parse().expect("loopback bind"),
            &[bootstrap],
        )
        .await
        .expect("the DHT actor starts");
        let _ = started_tx.send(());
        let _ = continue_rx.await;
        let target_identity = Identity::from_seed([0xA1; 32]);
        let target = iroh_base::EndpointId::from_bytes(&target_identity.public_key_bytes())
            .expect("target key");
        let query = async {
            let (source, transaction) = peer
                .capture_get(n0_mainline::MutableItem::target_from_key(
                    target.as_bytes(),
                    None,
                ))
                .await;
            peer.reply_empty_get(source, &transaction).await;
        };
        let resolution = owner.resolve_until(
            target,
            tokio::time::Instant::now() + Duration::from_secs(10),
        );
        let (resolved, ()) = tokio::join!(resolution, query);
        assert!(crate::native_discovery::runtime::owner::is_cache_miss(
            &resolved
        ));
        owner.close().await.expect("the actor owner joins");
        observe::emit_str("A:after-actor-close");
    }));
    started_rx.await.expect("A's actor is started");
    let task_b = tokio::spawn(context_b.wrap(async move {
        observe::emit_str("B:interleaved-with-A-actor");
    }));
    task_b.await.expect("B completes while A is held");
    continue_tx.send(()).expect("A's actor gate opens");
    task_a.await.expect("A's DHT actor query completes");
    let a_lines = snapshot(&a);
    assert!(
        a_lines
            .iter()
            .any(|line| line.starts_with("shaar: dht query-done t="))
    );
    assert_eq!(
        a_lines.last().map(String::as_str),
        Some("A:after-actor-close")
    );
    assert_eq!(snapshot(&b), ["B:interleaved-with-A-actor"]);
}

#[tokio::test]
async fn t3b_context_poll_restoration_survives_a_panic_without_cross_role_delivery() {
    let a = Arc::new(Mutex::new(Vec::new()));
    let b = Arc::new(Mutex::new(Vec::new()));
    let panic_once = Arc::new(AtomicBool::new(true));
    let panic_state = Arc::clone(&panic_once);
    let a_lines = Arc::clone(&a);
    let context_a = SinkContext::from_sink(SinkHandle::new(move |line: &str| {
        if line == "A:panic" && panic_state.swap(false, Ordering::SeqCst) {
            panic!("A sink panic is scoped to its poll");
        }
        a_lines.lock().unwrap().push(line.to_owned());
    }));
    let context_b = SinkContext::from_sink(SinkHandle::new(capture(&b)));
    let (entered_tx, entered_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    let task_a = tokio::spawn(context_a.wrap(async move {
        observe::emit_str("A:before-panic");
        let _ = entered_tx.send(());
        let _ = resume_rx.await;
        observe::emit_str("A:panic");
    }));
    entered_rx.await.expect("A reaches the explicit gate");
    let task_b = tokio::spawn(context_b.clone().wrap(async move {
        observe::emit_str("B:while-A-held");
    }));
    task_b.await.expect("B completes while A is gated");
    resume_tx.send(()).expect("A panic gate opens");
    assert!(task_a.await.expect_err("A sink panic is joined").is_panic());
    assert!(
        observe::current_sink().is_none(),
        "poll guard restores after panic"
    );
    let task_b = tokio::spawn(context_b.wrap(async move {
        observe::emit_str("B:after-A-panic");
    }));
    task_b.await.expect("B completes after A panic");
    assert_eq!(snapshot(&a), ["A:before-panic"]);
    assert_eq!(snapshot(&b), ["B:while-A-held", "B:after-A-panic"]);
}

struct CountSink(Arc<std::sync::atomic::AtomicUsize>);
impl LogSink for CountSink {
    fn line(&self, _: &str) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test]
async fn t4_joined_shutdown_releases_trait_object_and_disables_callbacks() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let trait_arc: Arc<dyn LogSink> = Arc::new(CountSink(calls.clone()));
    let handle = SinkHandle::shared(trait_arc.clone());
    let mut running = timeout(
        WAIT,
        runtime::spawn(
            "sink-release",
            Some(handle.clone()),
            move |stop, mut ready| async move {
                observe::emit_str("before shutdown");
                ready.announce(Ok(()));
                timeout(WAIT, stop.wait())
                    .await
                    .expect("role stop signal arrives");
                Ok(())
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, running.shutdown()).await.unwrap().unwrap();
    drop(handle);
    assert_eq!(
        Arc::strong_count(&trait_arc),
        1,
        "only the test's trait-object Arc remains"
    );
    let before = calls.load(std::sync::atomic::Ordering::SeqCst);
    observe::install_sink(None);
    observe::emit_str("after shutdown");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), before);
}

/// A `wait` dropped while the role runs, resumed after `request_stop`, still
/// ends with the joined release of the sink.
#[tokio::test]
async fn t4b_a_resumed_wait_releases_the_sink_after_a_cancelled_one() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let trait_arc: Arc<dyn LogSink> = Arc::new(CountSink(calls.clone()));
    let handle = SinkHandle::shared(trait_arc.clone());
    let mut running = timeout(
        WAIT,
        runtime::spawn(
            "sink-resume",
            Some(handle.clone()),
            move |stop, mut ready| async move {
                ready.announce(Ok(()));
                timeout(WAIT, stop.wait())
                    .await
                    .expect("role stop signal arrives");
                Ok(())
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    // The wait branch is polled first, finds the role running and is dropped
    // when the ready branch wins.
    let cancelled = tokio::select! {
        biased;
        outcome = running.wait() => {
            panic!("the running role must not end yet: {outcome:?}");
        }
        () = std::future::ready(()) => true,
    };
    assert!(cancelled);
    running.request_stop();
    timeout(WAIT, running.wait()).await.unwrap().unwrap();
    drop(handle);
    assert_eq!(
        Arc::strong_count(&trait_arc),
        1,
        "only the test's trait-object Arc remains"
    );
}

#[tokio::test]
async fn t5_direct_loopback_exchange_keeps_server_and_client_sinks_separate() {
    use super::direct::{WAIT as DIRECT_WAIT, exchange, server_builder};
    let server_lines = Arc::new(Mutex::new(Vec::new()));
    let client_lines = Arc::new(Mutex::new(Vec::new()));
    let (target, _) = timeout(DIRECT_WAIT, super::direct::echo_target())
        .await
        .expect("echo target starts");
    let server = timeout(
        DIRECT_WAIT,
        server_builder()
            .forward_to(target)
            .log_sink(capture(&server_lines))
            .build()
            .unwrap()
            .start(),
    )
    .await
    .expect("server starts")
    .unwrap();
    let client = timeout(
        DIRECT_WAIT,
        Client::builder(identity(2), server.key())
            .server_address(server.local_addr().unwrap())
            .network(Network::Direct)
            .log_sink(capture(&client_lines))
            .build()
            .unwrap()
            .start(),
    )
    .await
    .expect("client starts")
    .unwrap();
    let payload: Vec<u8> = (0..=255u8).cycle().take(30_000).collect();
    assert_eq!(
        timeout(DIRECT_WAIT, exchange(&client, &payload))
            .await
            .expect("exchange in time"),
        payload
    );
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    wait_for_line(&server_lines, "shaar: serve ended").await;
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
    let server_out = snapshot(&server_lines);
    let client_out = snapshot(&client_lines);
    assert!(
        server_out
            .iter()
            .any(|line| line.starts_with("shaar: serve ended")),
        "{server_out:?}"
    );
    assert!(
        !client_out
            .iter()
            .any(|line| line.starts_with("shaar: serve ended"))
    );
    for line in &server_out {
        assert!(
            line.starts_with("shaar-server: ") || line.starts_with("shaar: "),
            "unexpected server line prefix: {line}"
        );
        assert!(!client_out.contains(line), "cross-delivery: {line}");
    }
    for line in &client_out {
        assert!(
            line.starts_with("shaar-client: ") || line.starts_with("shaar: "),
            "unexpected client line prefix: {line}"
        );
        assert!(!server_out.contains(line), "cross-delivery: {line}");
    }
}

#[tokio::test]
async fn t6_run_with_sink_uses_role_thread_and_resolves_on_shutdown() {
    // Probe the port with UDP, the protocol the direct QUIC endpoint actually binds;
    // a TCP reservation proves nothing about UDP occupancy or exclusions. The socket is
    // dropped before the server binds, so the port is free when the server takes it.
    let probe = timeout(WAIT, UdpSocket::bind(super::direct::loopback()))
        .await
        .unwrap()
        .unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let server_lines = Arc::new(Mutex::new(Vec::new()));
    let server = super::direct::server_builder()
        .bind(address)
        .log_sink(capture(&server_lines))
        .handler(move |_: PeerKey, mut stream: ServiceStream| async move {
            observe::emit_str("t6-handler-marker");
            let mut bytes = Vec::new();
            let _ = timeout(WAIT, stream.read_to_end(&mut bytes)).await;
            let _ = timeout(WAIT, async {
                stream.write_all(&bytes).await?;
                stream.shutdown().await
            })
            .await;
        })
        .build()
        .unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let server_key = server.key();
    let run = server.run(async move {
        let _ = stop_rx.await;
    });
    let client_flow = async move {
        let (client, mut stream) = loop {
            match Client::builder(identity(2), server_key)
                .server_address(address)
                .network(Network::Direct)
                .build()
                .unwrap()
                .start()
                .await
            {
                Ok(client) => match client.connect().await {
                    Ok(stream) => break (client, stream),
                    Err(_) => client.shutdown().await.unwrap(),
                },
                Err(_) => tokio::task::yield_now().await,
            }
        };
        stream.write_all(b"connected").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"connected");
        client.shutdown().await.unwrap();
        let _ = stop_tx.send(());
    };
    let (run_result, ()) = timeout(WAIT, async {
        tokio::pin!(run);
        // Both are polled together. The server ends on its own only when it fails (a bind
        // error) or stops early, and that is reported at once instead of being masked by the
        // client's startup retries; a normal end needs the stop signal the client sends last.
        tokio::select! {
            biased;
            () = client_flow => (run.await, ()),
            result = &mut run => {
                panic!("the server ended before the client asked it to stop: {result:?}")
            }
        }
    })
    .await
    .expect("combined Server::run and client flow complete");
    run_result.unwrap();
    assert!(
        snapshot(&server_lines)
            .iter()
            .any(|line| line == "t6-handler-marker")
    );
}

#[tokio::test]
async fn t7_from_config_instances_and_both_builders_accept_sinks() {
    let server_identity = super::direct::fresh_identity();
    let client_identity = identity(2);
    let server_lines = Arc::new(Mutex::new(Vec::new()));
    let client_lines = Arc::new(Mutex::new(Vec::new()));
    let (target, _) = timeout(WAIT, super::direct::echo_target())
        .await
        .expect("echo target starts");
    let configured_server = super::direct::server_builder()
        .forward_to(target)
        .log_sink(capture(&server_lines))
        .build()
        .unwrap();
    let server_config = configured_server.config().clone();
    let allow = AllowList::new([super::direct::key(2)]).unwrap();
    let server = Server::from_config(server_config, server_identity, allow)
        .unwrap()
        .with_log_sink(capture(&server_lines))
        .start();
    let server = timeout(WAIT, server).await.unwrap().unwrap();
    let client_seed = identity(2);
    let configured_client = Client::builder(client_identity, server.key())
        .server_address(server.local_addr().unwrap())
        .network(Network::Direct)
        .log_sink(capture(&client_lines))
        .build()
        .unwrap();
    let client = Client::from_config(configured_client.config().clone(), client_seed)
        .with_log_sink(capture(&client_lines))
        .start();
    let client = timeout(WAIT, client).await.unwrap().unwrap();
    let bytes = timeout(
        WAIT,
        super::direct::exchange(&client, b"t7-config-instance"),
    )
    .await
    .unwrap();
    assert_eq!(bytes, b"t7-config-instance");
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    wait_for_line(&server_lines, "shaar: serve ended").await;
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
    assert!(
        snapshot(&server_lines)
            .iter()
            .any(|line| line.starts_with("shaar: serve ended")),
        "{:?}",
        snapshot(&server_lines)
    );
    assert!(
        !snapshot(&client_lines)
            .iter()
            .any(|line| line.starts_with("shaar: serve ended"))
    );
}
