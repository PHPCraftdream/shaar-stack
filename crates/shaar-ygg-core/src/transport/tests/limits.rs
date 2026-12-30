//! The places for incoming links are shared by every listener and come back at once.
//!
//! A socket that holds a place is told apart from a refused one by what the core does with it:
//! it sends its metadata to the first and closes the second.

use std::io;
use std::net::Ipv4Addr;

use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{Instant, timeout};

use super::*;

/// Sockets that hold a place without a word keep it for six seconds; what comes back within
/// this time was not freed by that deadline.
const RELEASE: Duration = Duration::from_secs(3);
/// One attempt: a place is given or refused well within it.
const ATTEMPT: Duration = Duration::from_millis(500);

/// Connects from one of eight loopback addresses, by turns: 32 sockets in a row stay within the
/// share that one source has.
pub(super) async fn open(port: u16, turn: usize) -> io::Result<TcpStream> {
    let source = Ipv4Addr::new(127, 0, 0, 1 + (turn % 8) as u8);
    let socket = TcpSocket::new_v4()?;
    socket.bind((source, 0).into())?;
    socket.connect((Ipv4Addr::LOCALHOST, port).into()).await
}

/// A connection the core serves, or why it does not.
async fn served(port: u16, turn: usize) -> io::Result<TcpStream> {
    let attempt = async {
        let mut stream = open(port, turn).await?;
        read_metadata(&mut stream).await?;
        Ok(stream)
    };
    timeout(ATTEMPT, attempt)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// Takes `count` places on `ports` in turn and tries again while one is refused.
async fn take_places(ports: &[u16], count: usize, within: Duration, what: &str) -> Vec<TcpStream> {
    let started = Instant::now();
    let mut held = Vec::with_capacity(count);
    let mut refusals = 0;
    let mut last = None;
    while held.len() < count {
        assert!(
            started.elapsed() < within,
            "{what}: {} of {count} places after {:?}, refusals={refusals}, last={last:?}",
            held.len(),
            started.elapsed()
        );
        match served(ports[held.len() % ports.len()], held.len()).await {
            Ok(stream) => held.push(stream),
            Err(error) => {
                refusals += 1;
                last = Some(error.kind());
                tokio::time::sleep(STEP).await;
            }
        }
    }
    held
}

/// Neither a silent core nor a listener that is gone.
fn closed_by_the_core(kind: io::ErrorKind) -> bool {
    !matches!(
        kind,
        io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused
    )
}

/// The core closes the connection without its metadata.
async fn assert_refused(port: u16, what: &str) {
    let outcome = served(port, 0)
        .await
        .map(drop)
        .map_err(|error| error.kind());
    assert!(
        matches!(outcome, Err(kind) if closed_by_the_core(kind)),
        "{what}: {outcome:?}"
    );
}

async fn second_listener(listener: &YggTransport, scheme: &str) -> u16 {
    for _ in 0..50 {
        let port = reserve_port();
        if listener
            .core
            .listen(&loopback_uri(scheme, port))
            .await
            .is_ok()
        {
            return port;
        }
        tokio::time::sleep(STEP).await;
    }
    panic!("no reserved loopback port could be bound for {scheme}");
}

#[tokio::test]
async fn two_listeners_share_the_places_and_all_of_them_come_back() {
    let (listener, first) = start_listener([0xA1; 32]).await;
    let second = second_listener(&listener, "tcp").await;
    let ports = [first, second];

    let held = take_places(&ports, INCOMING_LIMIT, RELEASE, "first fill").await;
    assert_refused(first, "first listener when full").await;
    assert_refused(second, "second listener when full").await;

    drop(held);
    let again = take_places(&ports, INCOMING_LIMIT, RELEASE, "second fill").await;
    assert_refused(first, "first listener when full again").await;
    drop(again);
    listener.close().await.expect("listener closes");
}

/// A connection that never begins its TLS handshake holds a place like any other.
#[tokio::test]
async fn stalled_tls_connections_fill_the_places_and_give_them_back() {
    let (listener, tcp) = start_listener([0xA2; 32]).await;
    let tls = second_listener(&listener, "tls").await;

    let started = Instant::now();
    let mut stalled = Vec::with_capacity(2 * INCOMING_LIMIT);
    for turn in 0..INCOMING_LIMIT {
        stalled.push(open(tls, turn).await.expect("a TLS socket connects"));
    }
    // A peer that comes before the last of them is accepted takes its place: one more follows.
    let refusal = loop {
        match served(tcp, stalled.len()).await {
            Err(error) if closed_by_the_core(error.kind()) => break error.kind(),
            outcome => {
                // The place is given back before the next TLS socket asks for it.
                let last = outcome.map(drop).map_err(|error| error.kind());
                assert!(
                    started.elapsed() < RELEASE,
                    "TLS sockets={} left a place: last={last:?}",
                    stalled.len()
                );
                tokio::time::sleep(STEP).await;
                let next = open(tls, stalled.len()).await;
                stalled.push(next.expect("one more TLS socket connects"));
            }
        }
    };

    let sockets = stalled.len();
    drop(stalled);
    let what = format!("after {sockets} TLS sockets, refused with {refusal:?}");
    let peer = take_places(&[tcp], 1, RELEASE, &what).await;
    // Six seconds after the first socket its own deadline would have freed a place.
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "{what}: too late to tell a release from a deadline: {:?}",
        started.elapsed()
    );
    drop(peer);
    listener.close().await.expect("listener closes");
}

/// Silent sockets of one address leave places to a device that comes for the first time.
#[tokio::test]
async fn one_address_holds_a_quarter_of_the_places_with_its_handshakes() {
    const SILENT: usize = 1;
    let (listener, port) = start_listener([0xA3; 32]).await;
    let mut held = Vec::new();
    let mut refused = 0;
    for _ in 0..INCOMING_LIMIT {
        match served(port, SILENT).await {
            Ok(stream) => held.push(stream),
            Err(error) => {
                assert!(closed_by_the_core(error.kind()), "{error}");
                refused += 1;
            }
        }
    }
    let counts = (held.len(), refused);
    assert_eq!(counts, (INCOMING_LIMIT / 4, INCOMING_LIMIT * 3 / 4));

    let device = YggTransport::start(config([0xA4; 32], vec![], vec![loopback_uri("tcp", port)]))
        .await
        .expect("the device starts");
    let watch = device.link_watch();
    // Shorter than the first pause between two dials: the first dial is the one that links.
    let linked = timeout(Duration::from_millis(1500), watch.next(LinksUp::default())).await;
    assert!(linked.is_ok(), "a new device beside {counts:?}");
    drop((watch, held));
    device.close().await.expect("the device closes");
    listener.close().await.expect("listener closes");
}

#[test]
fn a_source_is_an_address_or_an_ipv6_network() {
    let handshakes = yggdrasil::links::Handshakes::default();
    let begin = |text: &str| handshakes.begin(text.parse().expect("an address"));
    for (source, same, other) in [
        ("192.0.2.1", "::ffff:192.0.2.1", "192.0.2.2"),
        ("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "2001:db8:1:3::1"),
    ] {
        let mut held: Vec<_> = (0..INCOMING_LIMIT / 4).map(|_| begin(source)).collect();
        assert!(held.iter().all(Option::is_some), "{source}");
        assert!(begin(same).is_none(), "{same} has a share of its own");
        assert!(begin(other).is_some(), "{other} has no share of its own");
        held.pop();
        assert!(begin(same).is_some(), "an ended handshake still counts");
    }
}
