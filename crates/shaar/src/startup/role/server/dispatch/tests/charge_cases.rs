//! A native and hit session race through a live Server's shared stream budget.

use std::future::Future;
use std::net::SocketAddrV4;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use shaar_ygg::{YggConfig, YggError, YggTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Barrier, Notify, Semaphore};
use tokio::time::timeout;

use crate::config::{ServerConfig, ServerOverrides};
use crate::identity::PeerKey;
use crate::network::{
    Allowlist, ForwardError, Handover, HitDirection, HitSink, Limits, SignaledEndpoint,
};
use crate::startup::facade::{ProgramBudget, ProgramTotals};
use crate::startup::role::{RoleOptions, StreamHandler};
use crate::startup::{ServerRole, StartupError};

use super::helpers::{marked, udp_socket, wait_until};

const CHILD_ENV: &str = "SHAAR_DISPATCH_CHARGE_RACE_CHILD";
const RACE_CHILD: &str = concat!(
    "startup::role::server::dispatch::dispatch_tests::charge_cases::",
    "native_and_hit_race_one_stream_charge_child",
);
const CHILD_DEADLINE: Duration = Duration::from_secs(90);
const RACE_BOUND: Duration = Duration::from_secs(60);
const TRANSIT_SEED: u8 = 0xC8;

/// Counts handler entry and holds its service stream until released, then echoes and shuts down.
fn entry_handler(entries: Arc<AtomicUsize>, hold: Arc<Notify>) -> StreamHandler {
    Arc::new(move |_peer: PeerKey, mut stream| {
        let entries = Arc::clone(&entries);
        let hold = Arc::clone(&hold);
        Box::pin(async move {
            entries.fetch_add(1, Ordering::SeqCst);
            let mut buffer = Vec::new();
            let _ = stream.read_to_end(&mut buffer).await;
            hold.notified().await;
            let _ = stream.write_all(&buffer).await;
            let _ = stream.shutdown().await;
        }) as Pin<Box<dyn Future<Output = ()> + Send>>
    })
}

/// Awaits client I/O while continuing to drive the live role's accept loop.
async fn driven<T>(
    run: &mut (impl Future<Output = Result<(), StartupError>> + Unpin),
    future: impl Future<Output = T>,
) -> T {
    tokio::select! {
        result = &mut *run => panic!("Server loop ended while I/O progressed: {result:?}"),
        value = future => value,
    }
}

/// Retrieves the production HitSink while polling the role's run future.
async fn production_sink(
    run: &mut (impl Future<Output = Result<(), StartupError>> + Unpin),
    port: u16,
) -> HitSink {
    crate::startup::role::server_close::request_production_hit_sink_capture_for_tests(port);
    timeout(RACE_BOUND, async {
        loop {
            if let Some(sink) =
                crate::startup::role::server_close::take_production_hit_sink_for_tests(port)
            {
                return sink;
            }
            tokio::select! {
                result = &mut *run => panic!("Server loop ended before its HitSink: {result:?}"),
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
    })
    .await
    .expect("the production HitSink is built while the role runs")
}

/// Starts a real loopback Ygg listener for the production Server composition.
async fn transit_listener() -> (YggTransport, u16) {
    for _ in 0..50 {
        let reservation = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("reserve a loopback transit port");
        let port = reservation.local_addr().expect("transit address").port();
        drop(reservation);
        let uri = format!("tcp://127.0.0.1:{port}");
        let mut seed = [0_u8; 32];
        seed[0] = 0xB3;
        seed[1] = 0xC8;
        seed[2] = TRANSIT_SEED;
        let config = YggConfig {
            seed,
            listen: vec![uri],
            peers: Vec::new(),
            allowed_public_keys: Vec::new(),
            group_password: None,
        };
        match YggTransport::start(config).await {
            Ok(transport) => return (transport, port),
            Err(YggError::Start { .. }) => {
                tokio::time::sleep(Duration::from_millis(20)).await
            }
            Err(error) => panic!("transit listener failed: {error}"),
        }
    }
    panic!("no loopback transit port could be bound")
}

fn server_config(transit_port: u16, bootstrap: SocketAddrV4) -> ServerConfig {
    let text = format!(
        "target: 127.0.0.1:9\nfallback: signal\nprogram_streams: 1\n\
         network: {{\n    mainline: {{\n        bind: 127.0.0.1:0\n        \\
         bootstrap: [\n            {bootstrap}\n        ]\n    }}\n    \\
         signaling: {{\n        bind: 127.0.0.1:0\n    }}\n    ygg: {{\n        \\
         peers: [\n            tcp://127.0.0.1:{transit_port}\n        ]\n    }}\n}}\n"
    );
    ServerConfig::from_text(&text, &ServerOverrides::default())
        .expect("production role configuration parses")
}

#[test]
fn native_and_hit_race_one_stream_charge() {
    let executable = std::env::current_exe().expect("locate the test harness executable");
    let mut command = Command::new(executable);
    command
        .args(["--ignored", "--exact", RACE_CHILD, "--nocapture"])
        .env(CHILD_ENV, "race")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::startup::tests::child_support::run_bounded_child(
        &mut command,
        RACE_CHILD,
        CHILD_DEADLINE,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "runs only as a spawned child process"]
async fn native_and_hit_race_one_stream_charge_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("race"));
    timeout(RACE_BOUND, run_native_and_hit_race())
        .await
        .expect("the production Server budget race finishes in time");
}

async fn run_native_and_hit_race() {
    let budget = ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(1)))
        .expect("install one process stream total in this child");
    let (bootstrap, bootstrap_address) = udp_socket().await;
    let (transit, transit_port) = transit_listener().await;
    let server = marked(0x11);
    let client = marked(0x12);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client);
    let account = *server_key.as_bytes();
    let entries = Arc::new(AtomicUsize::new(0));
    let hold = Arc::new(Notify::new());
    let limits = Limits::new(4).expect("session limits");
    let allowlist = Allowlist::new(&[client_key]).expect("allowlist builds");
    let mut role = ServerRole::new(
        server_config(transit_port, bootstrap_address),
        &server,
        allowlist,
        limits,
        RoleOptions::default(),
    )
    .expect("production ServerRole constructor attaches the configured budget")
    .with_handler(entry_handler(Arc::clone(&entries), Arc::clone(&hold)));
    role.start().await.expect("production ServerRole starts");
    assert_eq!(
        budget.charges(account),
        Some(0),
        "the live role activated its production-registered account"
    );
    let native_port = role.native_addr().expect("live native address").port();
    let native_address = std::net::SocketAddr::from(([127, 0, 0, 1], native_port));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let mut run = std::pin::pin!(role.run(&mut shutdown));
        let sink = production_sink(&mut run, native_port).await;
        let client_native = driven(
            &mut run,
            SignaledEndpoint::bind(
                &client,
                "127.0.0.1:0".parse().expect("native loopback bind"),
                "127.0.0.1:0".parse().expect("signaling loopback bind"),
                &[server_key.to_iroh()],
                limits,
            ),
        )
        .await
        .expect("native client endpoint binds");
        let native_client = driven(
            &mut run,
            client_native.connect(server_key.to_iroh(), native_address),
        )
        .await
        .expect("native client session opens");
        let client_handover = Handover::new(
            &client,
            &[server_key.to_iroh()],
            limits,
            Arc::new(Semaphore::new(2)),
        );
        let ((server_socket, server_peer), (client_socket, client_peer)) =
            driven(&mut run, async { tokio::join!(udp_socket(), udp_socket()) }).await;
        let (delivered, hit_client) = driven(&mut run, async {
            tokio::join!(
                sink.deliver(
                    server_socket,
                    client_peer,
                    HitDirection::AcceptExpected(client_key.to_iroh()),
                ),
                client_handover.open(
                    client_socket,
                    server_peer,
                    HitDirection::Dial(server_key.to_iroh()),
                    Duration::from_secs(15),
                ),
            )
        })
        .await;
        assert!(
            delivered,
            "hit session delivered through the production sink"
        );
        let hit_client = hit_client.expect("hit client session opens");

        let start = Arc::new(Barrier::new(2));
        let (native_opened, hit_opened) = driven(&mut run, async {
            tokio::join!(
                {
                    let start = Arc::clone(&start);
                    async {
                        start.wait().await;
                        native_client.open_stream().await
                    }
                },
                {
                    let start = Arc::clone(&start);
                    async {
                        start.wait().await;
                        hit_client.open_stream().await
                    }
                },
            )
        })
        .await;
        let (winner, loser_is_hit) = match (native_opened, hit_opened) {
            (Ok(stream), Err(error)) => {
                assert_eq!(
                    error,
                    ForwardError::LimitReached,
                    "hit OPEN is refused typed"
                );
                (stream, true)
            }
            (Err(error), Ok(stream)) => {
                assert_eq!(
                    error,
                    ForwardError::LimitReached,
                    "native OPEN is refused typed"
                );
                (stream, false)
            }
            _ => panic!("exactly one OPEN wins the single program stream"),
        };
        let mut winner = winner;
        driven(&mut run, async {
            winner.write_all(b"winner").await.expect("winner writes");
            winner.shutdown().await.expect("winner half-closes");
        })
        .await;
        driven(
            &mut run,
            wait_until(RACE_BOUND, || entries.load(Ordering::SeqCst) == 1),
        )
        .await;
        assert_eq!(entries.load(Ordering::SeqCst), 1, "one handler entry");
        assert_eq!(
            budget.charges(account),
            Some(1),
            "winner holds the only charge"
        );

        drop(winner);
        hold.notify_one();
        driven(
            &mut run,
            wait_until(RACE_BOUND, || budget.charges(account) == Some(0)),
        )
        .await;
        let mut loser_stream = driven(&mut run, async {
            if loser_is_hit {
                hit_client.open_stream().await
            } else {
                native_client.open_stream().await
            }
        })
        .await
        .expect("the released charge admits the refused session");
        driven(&mut run, async {
            loser_stream
                .write_all(b"loser")
                .await
                .expect("loser writes");
            loser_stream
                .shutdown()
                .await
                .expect("loser half-closes");
        })
        .await;
        driven(
            &mut run,
            wait_until(RACE_BOUND, || entries.load(Ordering::SeqCst) == 2),
        )
        .await;
        assert_eq!(
            entries.load(Ordering::SeqCst),
            2,
            "loser reaches the handler"
        );
        hold.notify_one();
        let mut reply = Vec::new();
        driven(&mut run, loser_stream.read_to_end(&mut reply))
            .await
            .expect("released loser stream ends cleanly");
        assert_eq!(reply, b"loser", "released loser stream echoes its request");
        driven(
            &mut run,
            wait_until(RACE_BOUND, || budget.charges(account) == Some(0)),
        )
        .await;
        assert_eq!(
            budget.charges(account),
            Some(0),
            "all stream charges released"
        );

        native_client.close();
        hit_client.close();
        client_native
            .close()
            .await
            .expect("native client endpoint closes");
        let _ = stop_tx.send(());
        tokio::select! {
            result = &mut run => panic!("Server loop ended before shutdown: {result:?}"),
            result = timeout(RACE_BOUND, &mut run) => {
                result.expect("ServerRole::run exits after shutdown")
                    .expect("ServerRole::run succeeds");
            }
        }
    }
    role.shutdown().await.expect("ServerRole shuts down cleanly");
    transit.close().await.expect("loopback transit closes");
    drop(bootstrap);
}
