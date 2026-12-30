//! Facade contracts: value types, builders and the direct shape over real loopback QUIC.

mod builders;
pub(crate) mod composed;
pub(crate) mod direct;
mod guide;
mod peers;
mod sink;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::identity::Identity;

/// Emits one sanitized, failure-only Task 959 diagnostic on the owning test thread.
pub(crate) struct Flake959Guard<'a> {
    started: Instant,
    step_started: Instant,
    step: &'static str,
    completed: [Option<(&'static str, Duration)>; 32],
    completed_len: usize,
    detail: Option<Box<dyn FnOnce() -> String + 'a>>,
}

impl<'a> Flake959Guard<'a> {
    pub(crate) fn new(step: &'static str, detail: impl FnOnce() -> String + 'a) -> Self {
        let now = Instant::now();
        Self {
            started: now,
            step_started: now,
            step,
            completed: [None; 32],
            completed_len: 0,
            detail: Some(Box::new(detail)),
        }
    }

    pub(crate) fn mark(&mut self, step: &'static str) {
        let now = Instant::now();
        if self.completed_len < self.completed.len() {
            self.completed[self.completed_len] =
                Some((self.step, now.duration_since(self.step_started)));
            self.completed_len += 1;
        }
        self.step = step;
        self.step_started = now;
    }
}

impl Drop for Flake959Guard<'_> {
    fn drop(&mut self) {
        let Some(output) = render_flake959(
            std::thread::panicking(),
            self.started.elapsed(),
            self.step,
            self.step_started.elapsed(),
            &self.completed[..self.completed_len],
            self.detail.take(),
        ) else {
            return;
        };
        use std::io::Write as _;
        let stderr = std::io::stderr();
        let mut stderr = stderr.lock();
        let _ = writeln!(stderr, "{output}");
    }
}

fn render_flake959<'a>(
    panicking: bool,
    elapsed: Duration,
    step: &'static str,
    active: Duration,
    completed: &[Option<(&'static str, Duration)>],
    detail: Option<Box<dyn FnOnce() -> String + 'a>>,
) -> Option<String> {
    if !panicking {
        return None;
    }
    let detail = detail?;
    let detail = std::panic::catch_unwind(std::panic::AssertUnwindSafe(detail));
    let mut output = String::new();
    use std::fmt::Write as _;
    let _ = write!(output, "FLAKE959 elapsed={elapsed:?} timeline=[");
    for (index, entry) in completed.iter().enumerate() {
        if index != 0 {
            output.push_str(", ");
        }
        if let Some((step, duration)) = entry {
            let _ = write!(output, "{step}:{duration:?}");
        }
    }
    if !completed.is_empty() {
        output.push_str(", ");
    }
    let _ = write!(output, "{step}:active={active:?}] ");
    match detail {
        Ok(detail) => output.push_str(&detail),
        Err(_) => output.push_str("detail=unavailable"),
    }
    Some(output)
}

#[test]
fn flake959_rendering_is_failure_only_and_contains_safe_detail() {
    let completed = [Some(("ready", Duration::from_millis(3)))];
    let output = render_flake959(
        true,
        Duration::from_millis(7),
        "probe",
        Duration::from_millis(2),
        &completed,
        Some(Box::new(|| "marker=observed".into())),
    )
    .expect("panicking renders detail");
    assert_eq!(
        output,
        "FLAKE959 elapsed=7ms timeline=[ready:3ms, probe:active=2ms] marker=observed"
    );
    assert!(
        render_flake959(
            false,
            Duration::from_millis(7),
            "probe",
            Duration::from_millis(2),
            &completed,
            Some(Box::new(|| "marker=observed".into())),
        )
        .is_none()
    );
}

/// A per-test directory below `target/`, removed on drop.
pub(super) struct FixtureDir(pub(super) PathBuf);

impl FixtureDir {
    pub(super) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::current_dir()
            .expect("current directory")
            .join("target/facade-fixtures");
        std::fs::create_dir_all(&base).expect("fixture parent");
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("{}-{id}", std::process::id()));
        std::fs::create_dir(&path).expect("fresh fixture directory");
        Self(path)
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A deterministic identity; the seed byte names the actor in a test.
pub(super) fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

/// A direct Server emits on admission. A direct Client has no route diagnostic,
/// so dial the same endpoint through a composed Client with loopback-only peers.
async fn exercise_logging(mode: &str) {
    use super::{AllowList, Client, Network, NetworkSpec, PeerKey, Server};
    use std::fs::write;

    let (server_tag, client_tag, transit_tag) = match mode {
        "builder" => (14, 15, 21),
        "builder-clone" => (26, 27, 28),
        "file" => (16, 17, 22),
        "file-clone" => (29, 30, 31),
        "explicit" => (23, 24, 25),
        _ => panic!("unknown logging case"),
    };
    let dir = FixtureDir::new();
    let server_id = wide(server_tag);
    let caller = wide(client_tag);
    let allowed = PeerKey::of(&caller);
    let (target, _) = direct::echo_target().await;
    let server = if mode == "file" || mode == "file-clone" {
        let key = dir.0.join("server.key");
        let allow = dir.0.join("allowed.txt");
        let path = dir.0.join("server.ktav");
        Identity::import_text(&key, &server_id.export_text().unwrap())
            .await
            .unwrap();
        write(&allow, format!("{allowed}\n")).unwrap();
        write(
            &path,
            format!(
                "target:: {target}\nbind:: 127.0.0.1:0\nkey_file:: {}\nallowlist_path:: {}\n",
                key.display(),
                allow.display()
            ),
        )
        .unwrap();
        Server::from_config_file(path).await.unwrap()
    } else {
        Server::builder(server_id.clone())
            .allow(AllowList::new([allowed]).unwrap())
            .bind(direct::loopback())
            .forward_to(target)
            .build()
            .unwrap()
    };
    let server_lines = sink::Lines::default();
    let server = if mode == "explicit" {
        server.with_log_sink(sink::capture(&server_lines))
    } else if mode.ends_with("-clone") {
        let config = server.config().clone();
        drop(server);
        Server::from_config(config, server_id, AllowList::new([allowed]).unwrap()).unwrap()
    } else {
        server
    };
    let server = server.start().await.unwrap();
    let address = server.local_addr().unwrap();
    let socket = tokio::net::UdpSocket::bind(direct::loopback())
        .await
        .unwrap();
    let bootstrap = socket.local_addr().unwrap();
    let seed = wide(transit_tag).transport_key().to_bytes();
    let (transit, port) = composed::local_transit_listener_seed(seed).await;
    let peer = format!("tcp://127.0.0.1:{port}");
    let client = if mode == "file" || mode == "file-clone" {
        let key = dir.0.join("client.key");
        let path = dir.0.join("client.ktav");
        Identity::import_text(&key, &caller.export_text().unwrap())
            .await
            .unwrap();
        let text = format!(
            "server:: {}\nserver_address:: {address}\nlisten:: 127.0.0.1:0\nkey_file:: {}\n\
             network: {{\n    mainline: {{\n        bootstrap: [\n            :: {bootstrap}\n        ]\n    }}\n    \
             signaling: {{\n        bind: 0.0.0.0:0\n    }}\n    ygg: {{\n        peers: [\n            :: {peer}\n        ]\n    }}\n}}\n",
            server.key(),
            key.display()
        );
        write(&path, text).unwrap();
        Client::from_config_file(path).await.unwrap()
    } else {
        Client::builder(caller.clone(), server.key())
            .server_address(address)
            .listen(direct::loopback())
            .network(Network::Custom(NetworkSpec::new(
                vec![bootstrap.to_string()],
                vec![peer],
            )))
            .build()
            .unwrap()
    };
    let client_lines = sink::Lines::default();
    let client = if mode == "explicit" {
        client.with_log_sink(sink::capture(&client_lines))
    } else if mode.ends_with("-clone") {
        let config = client.config().clone();
        drop(client);
        Client::from_config(config, caller)
    } else {
        client
    };
    let client = client.start().await.unwrap();
    assert_eq!(direct::exchange(&client, b"logging").await, b"logging");
    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
    transit.close().await.unwrap();
    if mode == "explicit" {
        for (lines, prefix) in [(server_lines, sink::SERVER), (client_lines, sink::CLIENT)] {
            assert!(lines.lock().unwrap().iter().any(|s| s.starts_with(prefix)));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_client_without_ingress_is_refused() {
    use super::{Client, Network, NetworkSpec, PeerKey};

    let caller = wide(41);
    let server = PeerKey::of(&wide(42));
    let socket = tokio::net::UdpSocket::bind(direct::loopback())
        .await
        .unwrap();
    let bootstrap = socket.local_addr().unwrap();
    let seed = wide(43).transport_key().to_bytes();
    let (transit, port) = composed::local_transit_listener_seed(seed).await;
    let peer = format!("tcp://127.0.0.1:{port}");
    let client = Client::builder(caller.clone(), server)
        .network(Network::Custom(NetworkSpec::new(
            vec![bootstrap.to_string()],
            vec![peer],
        )))
        .fallback(crate::config::Fallback::Signal)
        .build()
        .unwrap();
    assert_eq!(client.config().listen(), None);
    let mut role = crate::startup::ClientRole::new(
        client.config().clone(),
        &caller,
        crate::network::Limits::new(1).unwrap(),
        crate::startup::RoleOptions::default(),
    )
    .unwrap();
    role.start().await.unwrap();
    let mut shutdown = std::pin::pin!(std::future::ready(()));
    let result = role.run(&mut shutdown).await;
    role.shutdown().await.unwrap();
    transit.close().await.unwrap();
    assert!(matches!(
        result,
        Err(crate::startup::StartupError::InvalidPolicy)
    ));
}

/// Two-byte seeds: 0xE7 marks this suite, and each actor gets a distinct tag.
fn wide(tag: u8) -> Identity {
    let mut seed = [0; 32];
    seed[..2].copy_from_slice(&[0xE7, tag]);
    Identity::from_seed(seed)
}

#[tokio::test]
async fn opened_stream_keeps_its_path_across_half_close() {
    use super::{OpenedStream, ServiceStream, StreamPath};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (stream, mut other) = ServiceStream::pair(2);
    let mut opened = OpenedStream {
        stream,
        path: StreamPath::YggdrasilStandby,
    };
    tokio::time::timeout(direct::WAIT, async {
        opened.write_all(b"ab").await.unwrap();
        opened.flush().await.unwrap();
        opened.shutdown().await.unwrap();
        assert_eq!(other.read_u16().await.unwrap(), u16::from_be_bytes(*b"ab"));
        assert_eq!(other.read(&mut [0]).await.unwrap(), 0);
        other.write_u8(42).await.unwrap();
        other.shutdown().await.unwrap();
        assert_eq!(opened.read_u8().await.unwrap(), 42);
        assert_eq!(opened.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
    })
    .await
    .expect("the exchange completes");
}

#[tokio::test]
async fn service_pair_bounds_writes_and_drains_on_drop() {
    use super::ServiceStream;
    use futures::FutureExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut left, mut right) = ServiceStream::pair(0);
    tokio::time::timeout(direct::WAIT, async {
        left.write_u8(1).await.unwrap();
        assert!(left.write_u8(2).now_or_never().is_none());
        assert_eq!(right.read_u8().await.unwrap(), 1);
        left.write_u8(3).await.unwrap();
        drop(left);
        assert_eq!(right.read_u8().await.unwrap(), 3);
        assert_eq!(right.read(&mut [0]).await.unwrap(), 0);
        let error = right.write_u8(4).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    })
    .await
    .expect("a read releases capacity");
}

/// Stop-then-connect: a joined stopped composed Client must answer `connect`
/// with `Closed` without dialing its stale loopback listener address.
mod stopped_connect {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::time::Duration;

    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::time::timeout;

    use super::identity;
    use crate::config::{Fallback, PublishAddress};
    use crate::network::ServiceStream;
    use crate::startup::facade::{
        AllowList, Client, Network, NetworkSpec, PeerKey, RunningServer, SdkError, Server,
    };
    use shaar_ygg::{YggConfig, YggError, YggTransport};

    const WAIT: Duration = Duration::from_secs(20);
    /// Identity cohort for this fixture only; disjoint from every other test.
    const SERVER_SEED: u8 = 0x0A;
    const CLIENT_SEED: u8 = 0x0B;
    const TRANSIT_SEED: u8 = 0x0C;

    fn loopback() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    async fn transit_listener() -> (YggTransport, u16) {
        for _ in 0..50 {
            let reservation = timeout(WAIT, TcpListener::bind(loopback()))
                .await
                .expect("the transit port reservation binds in time")
                .unwrap();
            let port = reservation.local_addr().unwrap().port();
            drop(reservation);
            let config = YggConfig {
                seed: [TRANSIT_SEED; 32],
                listen: vec![format!("tcp://127.0.0.1:{port}")],
                peers: Vec::new(),
                allowed_public_keys: Vec::new(),
                group_password: None,
            };
            // Never cancelled: dropping a start in flight can leave the core running.
            match YggTransport::start(config).await {
                Ok(transit) => return (transit, port),
                // Only a bind collision on the just-reserved port is retried.
                Err(YggError::Start { .. }) => {}
                Err(error) => panic!("loopback Ygg listener failed: {error}"),
            }
        }
        panic!("could not bind the loopback Ygg listener");
    }

    fn server(bootstrap: SocketAddrV4, transit_port: u16) -> Server {
        Server::builder(identity(SERVER_SEED))
            .allow(AllowList::new([PeerKey::of(&identity(CLIENT_SEED))]).unwrap())
            .handler(|_peer, mut stream: ServiceStream| async move {
                let mut request = Vec::new();
                let _ = timeout(WAIT, stream.read_to_end(&mut request)).await;
            })
            .network(Network::Custom(NetworkSpec {
                bootstrap: vec![bootstrap.to_string()],
                ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
                ygg_listen: None,
                ygg_listen_keys: None,
                ygg_advertise: None,
                bootstrap_dns: None,
                pkarr_relays: None,
                relay: None,
            }))
            .fallback(Fallback::Signal)
            .publish_address(PublishAddress::Off)
            .build()
            .unwrap()
    }

    async fn close(server: RunningServer, transit: YggTransport, bootstrap: UdpSocket) {
        timeout(WAIT, server.shutdown())
            .await
            .expect("the server shuts down in time")
            .unwrap();
        timeout(WAIT, transit.close())
            .await
            .expect("the transit closes in time")
            .unwrap();
        drop(bootstrap);
    }

    /// One full fixture round; `Err(())` retries with a completely fresh
    /// fixture (fresh ports, no sleeps). Only the probe rebind may fail.
    async fn attempt() -> Result<(), ()> {
        let bootstrap = timeout(WAIT, UdpSocket::bind(loopback()))
            .await
            .expect("the bootstrap socket binds in time")
            .unwrap();
        let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
            unreachable!("the bootstrap fixture is IPv4 loopback");
        };
        let (transit, transit_port) = transit_listener().await;
        let server = timeout(WAIT, server(bootstrap_address, transit_port).start())
            .await
            .expect("the composed Server starts in time")
            .expect("the composed Server starts");
        let address = server
            .local_addr()
            .expect("a started Server has an address");
        let address = if address.ip().is_unspecified() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
        } else {
            address
        };
        let client = timeout(
            WAIT,
            Client::builder(identity(CLIENT_SEED), server.key())
                .server_address(address)
                .listen(loopback())
                .network(Network::Custom(NetworkSpec {
                    bootstrap: vec![bootstrap_address.to_string()],
                    ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
                    ygg_listen: None,
                    ygg_listen_keys: None,
                    ygg_advertise: None,
                    bootstrap_dns: None,
                    pkarr_relays: None,
                    relay: None,
                }))
                .fallback(Fallback::Standby)
                .build()
                .expect("the composed Client builds")
                .start(),
        )
        .await
        .expect("the composed Client starts in time")
        .unwrap();
        let stale_address = client
            .local_addr()
            .expect("the composed Client listens on loopback");
        // The documented handle-preserving joined stop.
        let mut client = client;
        client.request_stop();
        // A stop request already rejects `connect`, before any TCP dial.
        let stopped = timeout(WAIT, client.connect())
            .await
            .expect("the stop-signalled connect resolves in time");
        assert!(
            matches!(&stopped, Err(SdkError::Closed)),
            "a stop-signalled Client must report Closed: {stopped:?}"
        );
        let stopped_with_path = timeout(WAIT, client.connect_with_path())
            .await
            .expect("the stop-signalled connect_with_path resolves in time");
        assert!(
            matches!(stopped_with_path, Err(SdkError::Closed)),
            "a stop-signalled Client must refuse connect_with_path too"
        );
        timeout(WAIT, client.wait())
            .await
            .expect("the joined stop resolves in time")
            .expect("the joined stop is clean");
        // The role thread is joined, so its listener socket is closed; rebind
        // the exact stale address as an outsider would.
        let probe = match timeout(WAIT, TcpListener::bind(stale_address)).await {
            Ok(Ok(probe)) => probe,
            _ => {
                close(server, transit, bootstrap).await;
                return Err(());
            }
        };
        let attempt = timeout(WAIT, client.connect())
            .await
            .expect("the post-stop connect resolves in time");
        assert!(
            matches!(&attempt, Err(SdkError::Closed)),
            "a joined stopped Client must report Closed: {attempt:?}"
        );
        // One-shot nonblocking accept probes queued readiness exactly:
        // a queued connection is returned at once, an empty backlog is
        // `WouldBlock`. `into_std` yields a nonblocking listener.
        let std_probe = probe
            .into_std()
            .expect("the probe converts to a std listener");
        match std_probe.accept() {
            Ok(_) => panic!("the stopped Client dialed the stale loopback address"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("the probe accept failed unexpectedly: {error}"),
        }
        drop(std_probe);
        drop(client);
        close(server, transit, bootstrap).await;
        Ok(())
    }

    #[tokio::test]
    async fn a_joined_stopped_client_connect_reports_closed_without_dialing() {
        for _ in 0..3 {
            if attempt().await.is_ok() {
                return;
            }
        }
        panic!("could not rebind the stale loopback address in three fresh fixtures");
    }
}
