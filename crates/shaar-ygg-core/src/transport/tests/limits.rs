//! The places for incoming links are shared by every listener and come back at once.
//!
//! A socket that holds a place is told apart from a refused one by what the core does with it:
//! it sends its metadata to the first and closes the second.

use std::io;
use std::net::Ipv4Addr;

use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

use super::*;

/// Sockets that hold a place without a word keep it for six seconds; what comes back within
/// this time was not freed by that deadline.
const RELEASE: Duration = Duration::from_secs(3);
/// One attempt: a place is given or refused well within it.
const ATTEMPT: Duration = Duration::from_millis(500);

async fn open(port: u16) -> io::Result<TcpStream> {
    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
}

/// A connection the core serves, or why it does not.
async fn served(port: u16) -> io::Result<TcpStream> {
    let attempt = async {
        let mut stream = open(port).await?;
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
        match served(ports[held.len() % ports.len()]).await {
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
    let outcome = served(port).await.map(drop).map_err(|error| error.kind());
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
    for _ in 0..INCOMING_LIMIT {
        stalled.push(open(tls).await.expect("a TLS socket connects"));
    }
    // A peer that comes before the last of them is accepted takes its place: one more follows.
    let refusal = loop {
        match served(tcp).await {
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
                stalled.push(open(tls).await.expect("one more TLS socket connects"));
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
