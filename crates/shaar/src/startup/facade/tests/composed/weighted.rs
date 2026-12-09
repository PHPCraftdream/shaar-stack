use super::super::FixtureDir;
use super::*;
use crate::identity::Identity;

// The file-config attachment case: TWO Servers loaded from real ktav files on
// disk through `Server::from_config_file` share ONE process budget of
// `program_streams: 8` under weights 3 and 1: real six-to-two quotas held with
// live streams forwarded to the actual configured loopback target. The ktav
// `target::` value is a real bound listener's nonzero address, and the Server
// dials it: every admitted stream surfaces there as a retained TCP connection.
// The attachment installs the program budget singleton,
// so the whole case runs in a spawned child process; the parent never holds
// the install. Server identities are freshly generated key files; the clients
// come from the free seed cohort 0x2C, 0x2E (clients) and 0x3A (transit),
// unused anywhere else in this test binary, so no server seed constant exists.
const FILE_CLIENT_A: u8 = 0x2C;
const FILE_CLIENT_B: u8 = 0x2E;
const FILE_TRANSIT: u8 = 0x3A;
const FILE_WEIGHTED_CHILD: &str = "startup::facade::tests::composed::weighted::\
                                   file_config_two_servers_share_a_weighted_quota_child";
const FILE_WEIGHTED_ENV: &str = "SHAAR_COMPOSED_FILE_WEIGHTED_CHILD";

#[test]
fn file_config_two_servers_share_a_weighted_quota_in_a_child_process() {
    use std::process::{Command, Stdio};
    let executable = std::env::current_exe().expect("locate the test harness executable");
    let output = Command::new(&executable)
        .args(["--ignored", "--exact", FILE_WEIGHTED_CHILD, "--nocapture"])
        .env(FILE_WEIGHTED_ENV, "file-weighted")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn the child test process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let summary = stdout
        .lines()
        .find(|l| l.contains(" passed;") && l.contains(" failed;"));
    assert!(
        output.status.success()
            && summary.is_some_and(|l| l
                .trim_start()
                .starts_with("test result: ok. 1 passed; 0 failed;")),
        "child {FILE_WEIGHTED_CHILD} did not pass exactly once (status={}): \
         stdout={stdout}; stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Every connection the target accepts is parked here, still open, so each
/// forwarded stream stays live (and quota-occupying) until the test lets go.
type TargetHolds = std::sync::Arc<std::sync::Mutex<Vec<tokio::net::TcpStream>>>;

/// A real loopback TCP target on `127.0.0.1:0` that accepts connections and
/// retains them. Returns the actual nonzero address, the retained connections,
/// an accept-count tracker the accept loop increments and signals through an
/// mpsc channel per accepted connection, a oneshot stop for the accept loop,
/// and its retained JoinHandle the caller awaits after sending the stop.
type TargetAcceptCount = std::sync::Arc<std::sync::atomic::AtomicUsize>;

/// Waits until the target accept loop has surfaced `expected` connections.
/// Each accepted connection produces one mpsc signal; the count is read only
/// after the corresponding signal arrives, so the oracle never races the
/// accept task's scheduling.
async fn wait_for_accepts(
    count: &TargetAcceptCount,
    signals: &mut tokio::sync::mpsc::UnboundedReceiver<()>,
    expected: usize,
) {
    use std::sync::atomic::Ordering;
    while count.load(Ordering::SeqCst) < expected {
        signals
            .recv()
            .await
            .expect("the target accept loop stays alive");
    }
    assert_eq!(
        count.load(Ordering::SeqCst),
        expected,
        "the target surfaced exactly {expected} connections"
    );
}

async fn hold_target() -> (
    SocketAddr,
    TargetHolds,
    TargetAcceptCount,
    tokio::sync::mpsc::UnboundedReceiver<()>,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    assert_ne!(address.port(), 0, "the target port is dynamically assigned");
    let holds: TargetHolds = Arc::new(std::sync::Mutex::new(Vec::new()));
    let accepts: TargetAcceptCount = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (accept_tx, accept_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let retained = Arc::clone(&holds);
    let accepted = Arc::clone(&accepts);
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted_conn = listener.accept() => {
                    let (stream, _) = accepted_conn.expect("the target accepts a connection");
                    accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    retained.lock().expect("the hold vector locks").push(stream);
                    let _ = accept_tx.send(());
                }
            }
        }
    });
    (address, holds, accepts, accept_rx, stop_tx, handle)
}

/// Writes the full on-disk fixture one `from_config_file` load consumes: a
/// freshly generated server key file, an allowlist naming the real client
/// key, and a ktav config with the real loopback target's actual nonzero
/// address (the Server dials it), the file budget fields, and the shared
/// loopback network (fake bootstrap, one transit peer; addresses enter as
/// `::` string scalars). No top-level `bind::` is emitted: `network` is set
/// and ServerConfig rejects a top-level bind alongside it. Returns the ktav
/// path.
async fn write_weighted_files(
    dir: &std::path::Path,
    allowed_client: PeerKey,
    weight: u32,
    target: SocketAddr,
    bootstrap: &SocketAddrV4,
    transit_port: u16,
) -> std::path::PathBuf {
    Identity::create_new(dir.join("server.key")).await.unwrap();
    std::fs::write(
        dir.join("allowed.txt"),
        format!("# clients\n{allowed_client}\n"),
    )
    .unwrap();
    let text = format!(
        "target:: {target}\nprogram_streams: 8\nweight: {weight}\n\
         key_file:: {}\nallowlist_path:: {}\nnetwork: {{\n    mainline: {{\n        \
         bootstrap: [\n            :: {bootstrap}\n        ]\n    }}\n    signaling: {{\n        \
         bind: 0.0.0.0:0\n    }}\n    ygg: {{\n        peers: [\n            \
         :: tcp://127.0.0.1:{transit_port}\n        ]\n    }}\n}}\n",
        dir.join("server.key").display(),
        dir.join("allowed.txt").display()
    );
    std::fs::write(dir.join("server.ktav"), &text).unwrap();
    dir.join("server.ktav")
}

/// Builds one Server exactly as a configuration file does: the ktav file is
/// loaded through `Server::from_config_file`, whose configured target is the
/// real one the Server forwards to; nothing is replaced.
async fn file_config_server(
    dir: &std::path::Path,
    client_seed: u8,
    weight: u32,
    target: SocketAddr,
    bootstrap: &SocketAddrV4,
    transit_port: u16,
) -> Server {
    let path = write_weighted_files(
        dir,
        key(client_seed),
        weight,
        target,
        bootstrap,
        transit_port,
    )
    .await;
    Server::from_config_file(path)
        .await
        .expect("the file configuration loads and attaches its budget")
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn file_config_two_servers_share_a_weighted_quota_child() {
    use crate::startup::facade::{ProgramBudget, ProgramTotals};
    use std::num::NonZeroU32;

    assert_eq!(
        std::env::var(FILE_WEIGHTED_ENV).as_deref(),
        Ok("file-weighted")
    );
    let dir_a = FixtureDir::new();
    let dir_b = FixtureDir::new();
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener(FILE_TRANSIT).await;
    let (target, target_holds, target_accepts, mut target_signals, target_stop, target_handle) =
        hold_target().await;

    let server_a = file_config_server(
        &dir_a.0,
        FILE_CLIENT_A,
        3,
        target,
        &bootstrap_address,
        transit_port,
    )
    .await;
    let server_a = timeout(WAIT, server_a.start())
        .await
        .expect("file-config Server A starts")
        .unwrap();
    // A's attachment installed the file total itself: any other total is refused.
    assert!(
        ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(7))).is_err(),
        "the first file attachment installed the eight-stream program total"
    );
    let server_b = file_config_server(
        &dir_b.0,
        FILE_CLIENT_B,
        1,
        target,
        &bootstrap_address,
        transit_port,
    )
    .await;
    let server_b = timeout(WAIT, server_b.start())
        .await
        .expect("file-config Server B starts")
        .unwrap();
    let client_a = client_of(FILE_CLIENT_A, &server_a).await.unwrap();
    let client_b = client_of(FILE_CLIENT_B, &server_b).await.unwrap();

    // A holds its whole weighted share of six; the seventh is refused.
    let mut held_a = Vec::new();
    for admitted in 1..=6 {
        held_a.push(
            timeout(WAIT, client_a.connect_with_path())
                .await
                .expect("A stream open resolves")
                .expect("A stream is admitted"),
        );
        wait_for_accepts(&target_accepts, &mut target_signals, admitted).await;
    }
    assert!(matches!(
        timeout(WAIT, client_a.connect_with_path())
            .await
            .expect("A seventh open resolves"),
        Err(SdkError::Forward(ForwardError::LimitReached))
    ));
    // B still has capacity: it takes its whole weighted share of two.
    let mut held_b = Vec::new();
    for admitted in 7..=8 {
        held_b.push(
            timeout(WAIT, client_b.connect_with_path())
                .await
                .expect("B stream open resolves")
                .expect("B stream is admitted"),
        );
        wait_for_accepts(&target_accepts, &mut target_signals, admitted).await;
    }
    // B's share is exhausted exactly at two; the third is refused.
    assert!(matches!(
        timeout(WAIT, client_b.connect_with_path())
            .await
            .expect("B third open resolves"),
        Err(SdkError::Forward(ForwardError::LimitReached))
    ));

    // Every admitted stream surfaced at the configured target: exactly eight
    // live target connections, six from A and two from B. The count oracle is
    // already exact at eight from the per-connect waits.
    assert_eq!(
        target_holds.lock().expect("the hold vector locks").len(),
        8,
        "the configured target holds exactly six A and two B connections"
    );

    for stream in held_a.iter_mut() {
        stream.stream_mut().shutdown().await.unwrap();
    }
    for stream in held_b.iter_mut() {
        stream.stream_mut().shutdown().await.unwrap();
    }
    drop(held_a);
    drop(held_b);
    drop(target_holds);
    client_a.shutdown().await.unwrap();
    client_b.shutdown().await.unwrap();
    server_a.shutdown().await.unwrap();
    server_b.shutdown().await.unwrap();
    target_stop
        .send(())
        .expect("the target accept loop is still running");
    timeout(WAIT, target_handle)
        .await
        .expect("the target accept loop ends in time")
        .expect("the target accept loop joined cleanly");
    transit.close().await.unwrap();
    drop(bootstrap);
    drop(dir_a);
    drop(dir_b);
}
