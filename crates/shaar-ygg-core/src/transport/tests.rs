//! Core release observations that need private access to the transport.

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use super::{YggConfig, YggError, YggTransport};
use crate::LinksUp;
use crate::phases::Phase;

mod first_flight;
mod gate;
mod limits;
mod proof;

const STEP: Duration = Duration::from_millis(20);
const BUDGET: Duration = Duration::from_secs(10);
const PROBE: &[u8] = b"probe";

fn config(seed: [u8; 32], listen: Vec<String>, peers: Vec<String>) -> YggConfig {
    YggConfig {
        seed,
        listen,
        peers,
        allowed_public_keys: Vec::new(),
        group_password: None,
    }
}

fn reserve_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve probe listener");
    let port = listener.local_addr().expect("probe local addr").port();
    drop(listener);
    port
}

async fn start_listener(seed: [u8; 32]) -> (YggTransport, u16) {
    for _ in 0..50 {
        let port = reserve_port();
        let uri = format!("tcp://127.0.0.1:{port}");
        match YggTransport::start(config(seed, vec![uri], vec![])).await {
            Ok(transport) => return (transport, port),
            Err(YggError::Start { .. }) => tokio::time::sleep(STEP).await,
            Err(other) => panic!("listener start failed: {other}"),
        }
    }
    panic!("no reserved loopback port could be bound");
}

/// A probe datagram must flow before the pair counts as connected.
async fn wait_for_path(sender: &YggTransport, receiver: &YggTransport) {
    let key = receiver.public_key();
    let mut buffer = vec![0u8; receiver.mtu() + 1];
    let deadline = tokio::time::Instant::now() + BUDGET;
    let mut attempts = 0;
    loop {
        attempts += 1;
        let sent = tokio::time::timeout(Duration::from_secs(1), sender.send_to(&key, PROBE)).await;
        let read = tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buffer)).await;
        if matches!(read, Ok(Ok(_))) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "probe timeout: attempts={attempts}, sent={}, send_timeout={}, receive_timeout={}",
            matches!(sent, Ok(Ok(()))),
            sent.is_err(),
            read.is_err()
        );
    }
}

async fn assert_core_released(name: &str, weak: Weak<yggdrasil::core::Core>) {
    let deadline = tokio::time::Instant::now() + BUDGET;
    while weak.upgrade().is_some() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{name}: the core is still referenced after close and drop"
        );
        tokio::time::sleep(STEP).await;
    }
}

/// `close()` must break the internal Core/Links cycle on a live connection:
/// after the transport is dropped no strong reference to either core remains.
#[tokio::test]
async fn closing_a_connected_pair_releases_both_cores() {
    let (listener, port) = start_listener([0x71; 32]).await;
    let peer_uri = format!("tcp://127.0.0.1:{port}");
    let dialer = YggTransport::start(config([0x72; 32], vec![], vec![peer_uri]))
        .await
        .expect("dialer starts");
    wait_for_path(&dialer, &listener).await;
    wait_for_path(&listener, &dialer).await;

    let weak_listener = Arc::downgrade(&listener.core);
    let weak_dialer = Arc::downgrade(&dialer.core);
    for (who, transport) in [("listener", &listener), ("dialer", &dialer)] {
        let closed = tokio::time::timeout(BUDGET, transport.close()).await;
        assert!(
            closed.is_ok(),
            "{who} close() did not finish within {BUDGET:?}"
        );
        assert!(
            closed.expect("checked above").is_ok(),
            "{who} close() failed"
        );
    }
    drop(listener);
    drop(dialer);
    assert_core_released("listener", weak_listener).await;
    assert_core_released("dialer", weak_dialer).await;
}

/// The one-shot phases fire at the real boundaries: the core ready at the start, the first datagram
/// handed to the core by the sender, the first one received by the receiver.
#[tokio::test]
async fn one_shot_phases_fire_at_the_start_the_first_send_and_the_first_receive() {
    let (listener, port) = start_listener([0x75; 32]).await;
    let dialer = YggTransport::start(config(
        [0x76; 32],
        vec![],
        vec![format!("tcp://127.0.0.1:{port}")],
    ))
    .await
    .expect("dialer starts");
    for transport in [&listener, &dialer] {
        assert!(transport.phases.has_fired(Phase::CoreReady));
        assert!(!transport.phases.has_fired(Phase::FirstSend));
        assert!(!transport.phases.has_fired(Phase::FirstRecv));
    }
    wait_for_path(&dialer, &listener).await;
    assert!(dialer.phases.has_fired(Phase::FirstSend));
    assert!(listener.phases.has_fired(Phase::FirstRecv));
    for transport in [&listener, &dialer] {
        transport.close().await.expect("close");
    }
}

/// A configured link is reported up by its index once the dial succeeds, a dead peer never
/// counts, and the link is reported down once its peer is gone.
#[tokio::test]
async fn the_link_watch_follows_a_configured_link_up_and_down() {
    let (listener, port) = start_listener([0x73; 32]).await;
    let dead = reserve_port();
    let peers = vec![
        format!("tcp://127.0.0.1:{dead}"),
        format!("tcp://127.0.0.1:{port}"),
    ];
    let dialer = YggTransport::start(config([0x74; 32], vec![], peers))
        .await
        .expect("dialer starts");
    let watch = dialer.link_watch();
    let up = tokio::time::timeout(BUDGET, watch.next(LinksUp::default()))
        .await
        .expect("the live link comes up");
    assert!(
        up.contains(1) && !up.contains(0),
        "the live peer is index 1"
    );
    assert_eq!(up.count(), 1);
    assert_eq!(watch.up().await, up);
    let quiet = tokio::time::timeout(Duration::from_millis(300), watch.next(up)).await;
    assert!(quiet.is_err(), "nothing changed, so nothing is reported");
    listener.close().await.expect("listener closes");
    let down = tokio::time::timeout(BUDGET, watch.next(up))
        .await
        .expect("the link goes down with its peer");
    assert_eq!(down, LinksUp::default());
    drop(watch);
    dialer.close().await.expect("dialer closes");
}

/// A node whose only peer does not answer has no link up, and asking again reports no change.
#[tokio::test]
async fn a_dead_peer_never_counts_as_a_link() {
    let dead = reserve_port();
    let dialer = YggTransport::start(config(
        [0x77; 32],
        vec![],
        vec![format!("tcp://127.0.0.1:{dead}")],
    ))
    .await
    .expect("dialer starts");
    let watch = dialer.link_watch();
    assert_eq!(watch.up().await, LinksUp::default());
    let quiet = tokio::time::timeout(Duration::from_millis(300), watch.next(LinksUp::default()));
    assert!(quiet.await.is_err());
    drop(watch);
    dialer.close().await.expect("dialer closes");
}

#[test]
fn a_peer_uri_gets_the_backoff_limit_unless_it_names_one() {
    for (given, dialled) in [
        ("tcp://127.0.0.1:9001", "tcp://127.0.0.1:9001?maxbackoff=60"),
        (
            "tls://example.test:443?priority=1",
            "tls://example.test:443?priority=1&maxbackoff=60",
        ),
        (
            "tcp://127.0.0.1:9001?maxbackoff=5m",
            "tcp://127.0.0.1:9001?maxbackoff=5m",
        ),
        (
            "tcp://127.0.0.1:9001?priority=1&maxbackoff=10",
            "tcp://127.0.0.1:9001?priority=1&maxbackoff=10",
        ),
    ] {
        assert_eq!(super::bounded_peer_uri(given), dialled);
    }
}

/// The limit is on the link that the core really dials, and the link watch still finds it.
#[tokio::test]
async fn a_started_node_dials_its_peers_with_the_backoff_limit() {
    let (listener, port) = start_listener([0x7C; 32]).await;
    let uri = format!("tcp://127.0.0.1:{port}");
    let dialer = YggTransport::start(config([0x7D; 32], vec![], vec![uri.clone()]))
        .await
        .expect("dialer starts");
    let watch = dialer.link_watch();
    let up = tokio::time::timeout(BUDGET, watch.next(LinksUp::default()))
        .await
        .expect("the peer connects");
    assert!(up.contains(0) && up.count() == 1, "peer 0 is up");
    let dialled: Vec<String> = dialer
        .core
        .get_peers()
        .await
        .into_iter()
        .map(|peer| peer.uri)
        .collect();
    assert_eq!(dialled, [format!("{uri}?maxbackoff=60")]);
    drop(watch);
    dialer.close().await.expect("dialer closes");
    listener.close().await.expect("listener closes");
}

const INCOMING_LIMIT: usize = 32;
const HEALTHY_INBOUND: usize = 1;
const HEALTHY_SEED: [u8; 32] = [0x82; 32];
const OBSERVATION_DEADLINE: Duration = Duration::from_secs(10);

fn loopback_uri(scheme: &str, port: u16) -> String {
    format!("{scheme}://{}:{port}", std::net::Ipv4Addr::LOCALHOST)
}

async fn read_metadata(
    stream: &mut tokio::net::TcpStream,
) -> Result<yggdrasil::version::Metadata, std::io::Error> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 6];
    stream.read_exact(&mut header).await?;
    if &header[..4] != b"meta" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid metadata preamble",
        ));
    }
    let body_len = u16::from_be_bytes([header[4], header[5]]) as usize;
    let mut encoded = Vec::with_capacity(6 + body_len);
    encoded.extend_from_slice(&header);
    encoded.resize(6 + body_len, 0);
    stream.read_exact(&mut encoded[6..]).await?;
    yggdrasil::version::Metadata::decode(&mut std::io::Cursor::new(encoded), b"")
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

async fn read_metadata_bounded(
    stream: &mut tokio::net::TcpStream,
) -> Result<yggdrasil::version::Metadata, std::io::Error> {
    tokio::time::timeout(OBSERVATION_DEADLINE, read_metadata(stream))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "metadata read timed out"))?
}

async fn wait_for_inbound(transport: &YggTransport, key: [u8; 32], expected: usize) {
    let deadline = tokio::time::Instant::now() + OBSERVATION_DEADLINE;
    loop {
        let inbound = transport
            .core
            .get_peers()
            .await
            .into_iter()
            .filter(|peer| peer.inbound && peer.key == key)
            .count();
        if expected > 0 {
            assert!(inbound <= expected, "duplicate inbound key was registered");
        }
        if inbound == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "inbound link state timed out"
        );
        tokio::time::sleep(STEP).await;
    }
}

#[tokio::test]
async fn duplicate_inbound_identity_is_rejected_then_allowed_after_release() {
    use ed25519_dalek::SigningKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use yggdrasil::version::Metadata;

    let signing_key = SigningKey::from_bytes(&HEALTHY_SEED);
    let identity = signing_key.verifying_key().to_bytes();
    let (listener, primary_port) = start_listener([0x81; 32]).await;
    let duplicate_port = reserve_port();
    listener
        .core
        .listen(&loopback_uri("tcp", duplicate_port))
        .await
        .expect("second listener starts");
    let healthy = YggTransport::start(config(
        HEALTHY_SEED,
        vec![],
        vec![loopback_uri("tcp", primary_port)],
    ))
    .await
    .expect("healthy peer starts");
    wait_for_path(&healthy, &listener).await;
    wait_for_inbound(&listener, healthy.public_key(), HEALTHY_INBOUND).await;

    let mut duplicate = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, duplicate_port))
        .await
        .expect("duplicate socket connects");
    let server_meta = read_metadata_bounded(&mut duplicate)
        .await
        .expect("server metadata is valid");
    assert!(
        server_meta.public_key == listener.public_key(),
        "another key"
    );
    duplicate
        .write_all(&Metadata::new(identity, 0).encode(&signing_key, b""))
        .await
        .expect("send signed duplicate metadata");
    // It holds the key, so only the live link of the same key refuses it.
    proof::prove(&mut duplicate, &signing_key, listener.public_key())
        .await
        .expect("the duplicate proves its key");
    let mut rest = Vec::new();
    // A reset ends it as well as an end of the stream.
    let _ = tokio::time::timeout(Duration::from_secs(3), duplicate.read_to_end(&mut rest))
        .await
        .expect("the duplicate is closed at once, not when its proof is due");

    wait_for_path(&healthy, &listener).await;

    healthy.close().await.expect("healthy peer closes");
    wait_for_inbound(&listener, identity, 0).await;
    let reconnected = YggTransport::start(config(
        HEALTHY_SEED,
        vec![],
        vec![loopback_uri("tcp", primary_port)],
    ))
    .await
    .expect("same identity starts after prior link release");
    // Regression: it returns within a second of its last handshake, and its session request,
    // repeated unchanged, was dropped as an old one for up to a minute.
    wait_for_path(&reconnected, &listener).await;
    wait_for_inbound(&listener, identity, HEALTHY_INBOUND).await;
    reconnected.close().await.expect("reconnected peer closes");
    listener.close().await.expect("listener closes");
}

#[tokio::test]
async fn shared_incoming_budget_refuses_at_limit_and_releases_one_slot() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    let (listener, port) = start_listener([0x83; 32]).await;
    let peer = YggTransport::start(config([0x84; 32], vec![], vec![loopback_uri("tcp", port)]))
        .await
        .expect("healthy peer starts");
    wait_for_path(&peer, &listener).await;
    wait_for_inbound(&listener, peer.public_key(), HEALTHY_INBOUND).await;
    let mut occupied = Vec::with_capacity(INCOMING_LIMIT - HEALTHY_INBOUND);
    for _ in 0..INCOMING_LIMIT - HEALTHY_INBOUND {
        let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .expect("raw incoming socket connects");
        let metadata = read_metadata_bounded(&mut stream)
            .await
            .expect("admitted socket receives metadata");
        assert!(metadata.public_key == listener.public_key(), "another key");
        occupied.push(stream);
    }
    let mut refused = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .expect("over-limit TCP connect reaches listener");
    let mut byte = [0u8; 1];
    let eof = tokio::time::timeout(OBSERVATION_DEADLINE, refused.read(&mut byte))
        .await
        .expect("over-limit refusal deadline");
    assert!(
        matches!(eof, Ok(0) | Err(_)),
        "over-limit socket was not refused"
    );
    wait_for_path(&peer, &listener).await;
    wait_for_path(&listener, &peer).await;

    drop(occupied.pop().expect("one occupied slot"));
    let retry_deadline = tokio::time::Instant::now() + OBSERVATION_DEADLINE;
    let retry = loop {
        let mut connected = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .expect("retry socket connects");
        match tokio::time::timeout(Duration::from_millis(250), read_metadata(&mut connected)).await
        {
            Ok(Ok(metadata)) => {
                assert!(metadata.public_key == listener.public_key(), "another key");
                break connected;
            }
            Ok(Err(_)) | Err(_) => {
                assert!(
                    tokio::time::Instant::now() < retry_deadline,
                    "released slot was not admitted"
                );
            }
        }
    };
    drop(retry);
    wait_for_path(&peer, &listener).await;
    wait_for_path(&listener, &peer).await;
    drop(occupied);
    peer.close().await.expect("healthy peer closes");
    listener.close().await.expect("listener closes");
}

#[tokio::test]
async fn stalled_tls_wrapping_times_out_and_releases_admission() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    let (listener, tcp_port) = start_listener([0x85; 32]).await;
    let tls_port = reserve_port();
    listener
        .core
        .listen(&loopback_uri("tls", tls_port))
        .await
        .expect("TLS listener starts");
    let mut stalled = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, tls_port))
        .await
        .expect("stalled TLS socket connects");
    let mut byte = [0u8; 1];
    let started = tokio::time::Instant::now();
    let eof = tokio::time::timeout(Duration::from_secs(10), stalled.read(&mut byte))
        .await
        .expect("stalled TLS socket did not close within ten seconds");
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "stalled TLS socket closed before its timeout"
    );
    assert_eq!(
        eof.expect("read stalled TLS socket"),
        0,
        "TLS socket did not reach EOF"
    );

    let mut probe = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, tcp_port))
        .await
        .expect("TCP probe connects after TLS timeout");
    let metadata = read_metadata_bounded(&mut probe)
        .await
        .expect("TCP admission probe receives metadata");
    assert!(metadata.public_key == listener.public_key(), "another key");
    listener.close().await.expect("listener closes");
}

#[tokio::test]
async fn inbound_reader_limits_bytes_per_window_without_blocking_other_links() {
    let written = Arc::new(AtomicUsize::new(0));
    let counted = AtomicUsize::new(0);
    let transfer = bulk_transfer(Arc::clone(&written), &counted);
    let ended = tokio::time::timeout(Duration::from_secs(9), transfer).await;
    assert!(
        ended.is_ok(),
        "bulk transfer exceeded nine seconds: written={}, counted={}",
        written.load(Ordering::Relaxed),
        counted.load(Ordering::Relaxed)
    );
}

async fn bulk_transfer(written: Arc<AtomicUsize>, counted: &AtomicUsize) {
    use ed25519_dalek::SigningKey;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;
    use yggdrasil::version::Metadata;

    const WINDOW: usize = 16 * 1024 * 1024;
    const BATCH: usize = 64 * 1024;
    let signing_key = SigningKey::from_bytes(&[0x91; 32]);
    let identity = signing_key.verifying_key().to_bytes();
    let (listener, port) = start_listener([0x90; 32]).await;
    let healthy = YggTransport::start(config([0x92; 32], vec![], vec![loopback_uri("tcp", port)]))
        .await
        .expect("healthy peer starts");
    wait_for_path(&healthy, &listener).await;
    wait_for_inbound(&listener, healthy.public_key(), HEALTHY_INBOUND).await;

    let mut raw = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .expect("raw peer connects");
    let metadata = read_metadata_bounded(&mut raw)
        .await
        .expect("metadata read");
    assert!(
        metadata.public_key == listener.public_key(),
        "metadata key mismatch"
    );
    let started = tokio::time::Instant::now();
    let signed = Metadata::new(identity, 0).encode(&signing_key, b"");
    raw.write_all(&signed).await.expect("signed metadata write");
    proof::prove(&mut raw, &signing_key, listener.public_key())
        .await
        .expect("the raw peer proves its key");
    wait_for_inbound(&listener, identity, 1).await;

    let mut batch = vec![0u8; BATCH];
    batch[..3].copy_from_slice(&[0xfd, 0xff, 0x03]);
    let writer = tokio::spawn(async move {
        let mut stream = raw;
        let mut sent = 0usize;
        while sent < 34 * 1024 * 1024 {
            stream.write_all(&batch).await?;
            sent += batch.len();
            written.store(sent, Ordering::Relaxed);
        }
        Ok::<_, std::io::Error>((stream, sent))
    });
    let deadline = started + OBSERVATION_DEADLINE;
    let mut high = 0usize;
    loop {
        let peers = listener.core.get_peers().await;
        let count = peers
            .iter()
            .filter(|peer| peer.inbound && peer.key == identity)
            .count();
        let rx = peers
            .iter()
            .find(|peer| peer.inbound && peer.key == identity)
            .map_or(0, |peer| peer.rx_bytes);
        high = high.max(rx);
        counted.store(high, Ordering::Relaxed);
        assert!(count == 1, "raw inbound count={count}, max_rx={high}");
        if rx >= WINDOW - BATCH {
            assert!(rx <= WINDOW, "first window overshot: rx={rx}");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "first window timed out: max_rx={high}"
        );
        tokio::time::sleep(STEP).await;
    }
    let plateau = listener
        .core
        .get_peers()
        .await
        .into_iter()
        .find(|peer| peer.inbound && peer.key == identity)
        .map_or(0, |peer| peer.rx_bytes);
    assert!(
        (WINDOW - BATCH..=WINDOW).contains(&plateau),
        "first window plateau rx={plateau}"
    );

    let payload = b"independent";
    healthy
        .send_to(&listener.public_key(), payload)
        .await
        .expect("healthy payload send");
    let mut received = vec![0; listener.mtu() + 1];
    loop {
        let (len, sender) =
            tokio::time::timeout(Duration::from_secs(1), listener.recv(&mut received))
                .await
                .expect("healthy payload timed out")
                .expect("healthy payload receive");
        if sender == healthy.public_key() && &received[..len] == payload {
            break;
        }
    }
    let rx = listener
        .core
        .get_peers()
        .await
        .into_iter()
        .find(|peer| peer.inbound && peer.key == identity)
        .map_or(0, |peer| peer.rx_bytes);
    assert!(
        (WINDOW - BATCH..=WINDOW).contains(&rx),
        "first window changed during independent payload: rx={rx}"
    );

    loop {
        let rx = listener
            .core
            .get_peers()
            .await
            .into_iter()
            .find(|peer| peer.inbound && peer.key == identity)
            .map_or(0, |peer| peer.rx_bytes);
        counted.store(rx, Ordering::Relaxed);
        if rx >= 33 * 1024 * 1024 {
            assert!(
                started.elapsed() >= Duration::from_secs(2),
                "refill too early at rx={rx}"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "bulk stream stalled at rx={rx}"
        );
        tokio::time::sleep(STEP).await;
    }
    let (mut raw, sent) = tokio::time::timeout(OBSERVATION_DEADLINE, writer)
        .await
        .expect("bulk writer timed out")
        .expect("bulk writer task failed")
        .expect("bulk socket write failed");
    assert!(sent == 34 * 1024 * 1024, "writer sent {sent} bytes");
    raw.shutdown().await.expect("bulk socket shutdown");
    healthy.close().await.expect("healthy peer closes");
    listener.close().await.expect("listener closes");
}
