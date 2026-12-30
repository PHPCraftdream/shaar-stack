use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr},
};

use tokio::net::{TcpSocket, TcpStream};

use super::*;

const PENDING_INBOUND_LIMIT: usize = 32;
const EXECUTOR_LIMIT: usize = 64;
const RAW_HANDSHAKES: usize = EXECUTOR_LIMIT + 8;

struct FailureReport<'a> {
    server: &'a Server,
    attempts: std::cell::Cell<usize>,
    refusals: std::cell::Cell<usize>,
    exchanges: std::cell::Cell<usize>,
}

impl Drop for FailureReport<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "admission failure counts: attempts={}, client_refusals={}, authenticated_transport_refusals={}, allowed_exact_byte_exchanges={}",
                self.attempts.get(),
                self.refusals.get(),
                self.server.authenticated_refusals(),
                self.exchanges.get()
            );
        }
    }
}

async fn exchange(
    report: &FailureReport<'_>,
    a: &CarrierHandle,
    b: &mut Client,
    a_peer: PeerId,
    b_peer: PeerId,
    bytes: &[u8],
) {
    a.send(b_peer, Datagram::new(bytes).expect("valid exact payload"))
        .await
        .expect("allowed send during stranger activity");
    let received = tokio::time::timeout(Duration::from_secs(10), b.incoming.recv())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "allowed packet deadline; a_links={:?}; b_links={:?}; b_leases={:?}",
                a.links().borrow(),
                b.handle.links().borrow(),
                b.handle.relay_leases().borrow()
            )
        })
        .expect("allowed carrier receiver remained open");
    assert_eq!(
        received.peer,
        a_peer,
        "authenticated allowed peer: {received:?}; a_links={:?}; b_links={:?}; b_leases={:?}",
        a.links().borrow(),
        b.handle.links().borrow(),
        b.handle.relay_leases().borrow()
    );
    assert_eq!(
        received.packet.as_bytes(),
        bytes,
        "exact allowed payload: {received:?}; a_links={:?}; b_links={:?}; b_leases={:?}",
        a.links().borrow(),
        b.handle.links().borrow(),
        b.handle.relay_leases().borrow()
    );
    report.exchanges.set(report.exchanges.get() + 1);
}

/// Connects from the loopback address 127.0.0.`source`.
async fn raw_connect(address: SocketAddr, source: u8) -> std::io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    socket.bind((Ipv4Addr::new(127, 0, 0, source), 0).into())?;
    tokio::time::timeout(Duration::from_secs(5), socket.connect(address))
        .await
        .expect("raw stranger TCP connect timeout")
}

async fn closed_by_relay(stream: TcpStream) -> bool {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            stream
                .readable()
                .await
                .expect("socket readiness remains observable");
            match stream.try_read(&mut [0]) {
                Ok(0) => return true,
                Ok(_) => return false,
                Err(error) if error.kind() == ErrorKind::WouldBlock => continue,
                Err(_) => return true,
            }
        }
    })
    .await
    .unwrap_or(false)
}

#[tokio::test(flavor = "current_thread")]
async fn pending_raw_handshakes_and_authenticated_strangers_preserve_allowed_admission() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let a_key = Keypair::generate_ed25519();
    let b_key = Keypair::generate_ed25519();
    let a_peer = a_key.public().to_peer_id();
    let b_peer = b_key.public().to_peer_id();
    let server = Server::start(relay_key, loopback(), [a_peer, b_peer], config(), || {})
        .await
        .expect("relay starts for admission flood test");
    let report = FailureReport {
        server: &server,
        attempts: std::cell::Cell::new(0),
        refusals: std::cell::Cell::new(0),
        exchanges: std::cell::Cell::new(0),
    };
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");
    let a = client(a_key, vec![b_peer]).await;
    let mut b = client(b_key, vec![a_peer]).await;
    b.handle.reserve(relay).await.expect("target reservation");
    a.handle
        .connect_via(b_peer, relay)
        .await
        .expect("allowed circuit opens");

    // Simultaneous, incomplete TCP connections occupy the relay's pending
    // inbound budget while leaving their sockets open.
    // They come from many addresses, so that the share of one source is not what refuses them.
    let connect_tasks =
        (0..RAW_HANDSHAKES).map(|index| raw_connect(server.address(), 2 + index as u8 % 12));
    let outcomes = tokio::time::timeout(
        Duration::from_secs(10),
        futures::future::join_all(connect_tasks),
    )
    .await
    .expect("bounded concurrent raw-connect deadline");
    let mut raw = Vec::new();
    let mut refused_on_connect = 0;
    for outcome in outcomes {
        match outcome {
            Ok(stream) => raw.push(stream),
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => refused_on_connect += 1,
            Err(error) => panic!("raw stranger TCP connect failed: {error}"),
        }
    }
    assert!(
        raw.len() >= PENDING_INBOUND_LIMIT,
        "pending handshakes reached cap; open sockets={}, connect refusals={refused_on_connect}; links={:?}; leases={:?}",
        raw.len(),
        a.handle.links().borrow(),
        b.handle.relay_leases().borrow()
    );
    let excess_probes = raw.drain(PENDING_INBOUND_LIMIT..).map(closed_by_relay);
    let probe_results = tokio::time::timeout(
        Duration::from_secs(3),
        futures::future::join_all(excess_probes),
    )
    .await
    .expect("parallel excess-handshake refusal probes deadline");
    let probe_refusals = probe_results.into_iter().filter(|closed| *closed).count();
    let excess_refused = probe_refusals > 0;
    assert!(
        excess_refused || refused_on_connect > 0,
        "excess raw pending handshake was not refused by EOF/reset or TCP refusal; attempted={RAW_HANDSHAKES}; connect_refusals={refused_on_connect}; excess_probe_refusals={probe_refusals}; open_sockets={}; links={:?}; leases={:?}",
        raw.len(),
        a.handle.links().borrow(),
        b.handle.relay_leases().borrow()
    );
    exchange(
        &report,
        &a.handle,
        &mut b,
        a_peer,
        b_peer,
        b"allowed during raw pending handshake flood",
    )
    .await;

    drop(raw);

    let mut stranger_attempts = 0usize;
    let mut stranger_refusals = 0usize;
    let mut allowed_exchanges = report.exchanges.get();
    for wave in 0..12 {
        let strangers: Vec<_> = (0..8)
            .map(|_| {
                let key = Keypair::generate_ed25519();
                client(key, vec![b_peer])
            })
            .collect();
        let strangers = tokio::time::timeout(
            Duration::from_secs(10),
            futures::future::join_all(strangers),
        )
        .await
        .unwrap_or_else(|_| {
            panic!(
                "authenticated stranger startup timeout in wave {wave}; attempts={stranger_attempts}; refusals={stranger_refusals}; exchanges={allowed_exchanges}; a_links={:?}; b_links={:?}; b_leases={:?}",
                a.handle.links().borrow(),
                b.handle.links().borrow(),
                b.handle.relay_leases().borrow()
            )
        });
        stranger_attempts += strangers.len();
        report.attempts.set(stranger_attempts);
        let denial_futures = strangers
            .iter()
            .map(|stranger| stranger.handle.connect_via(b_peer, relay));
        let payload = format!("allowed during authenticated stranger wave {wave}");
        let (denials, ()) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(10),
                futures::future::join_all(denial_futures)
            ),
            exchange(
                &report,
                &a.handle,
                &mut b,
                a_peer,
                b_peer,
                payload.as_bytes(),
            ),
        );
        let denials = denials.unwrap_or_else(|_| {
            panic!(
                "authenticated stranger request timeout in wave {wave}; attempts={stranger_attempts}; refusals={stranger_refusals}; exchanges={allowed_exchanges}; a_links={:?}; b_links={:?}; b_leases={:?}",
                a.handle.links().borrow(),
                b.handle.links().borrow(),
                b.handle.relay_leases().borrow()
            )
        });
        let refused = denials.iter().filter(|result| result.is_err()).count();
        stranger_refusals += refused;
        report.refusals.set(stranger_refusals);
        allowed_exchanges = report.exchanges.get();
        assert_eq!(
            refused,
            denials.len(),
            "authenticated strangers denied in wave {wave}; wave_attempts={}; wave_refusals={refused}; attempts={stranger_attempts}; refusals={stranger_refusals}; exchanges={allowed_exchanges}; a_links={:?}; b_links={:?}; b_leases={:?}",
            denials.len(),
            a.handle.links().borrow(),
            b.handle.links().borrow(),
            b.handle.relay_leases().borrow()
        );
        close_clients(strangers).await;
    }
    let authenticated_refusals = server.authenticated_refusals();
    assert!(
        authenticated_refusals > EXECUTOR_LIMIT,
        "transport-level authenticated stranger rejects exceeded executor limit; observed={authenticated_refusals}; attempts={stranger_attempts}; client_refusals={stranger_refusals}; allowed_exact_byte_exchanges={}; a_links={:?}; b_links={:?}; b_leases={:?}",
        report.exchanges.get(),
        a.handle.links().borrow(),
        b.handle.links().borrow(),
        b.handle.relay_leases().borrow()
    );
    assert_eq!(
        stranger_attempts,
        96,
        "fresh authenticated stranger attempt count; refusals={stranger_refusals}; exchanges={allowed_exchanges}; a_links={:?}; b_links={:?}; b_leases={:?}",
        a.handle.links().borrow(),
        b.handle.links().borrow(),
        b.handle.relay_leases().borrow()
    );
    assert_eq!(
        stranger_refusals,
        stranger_attempts,
        "all fresh authenticated stranger attempts refused; attempts={stranger_attempts}; exchanges={allowed_exchanges}; a_links={:?}; b_links={:?}; b_leases={:?}",
        a.handle.links().borrow(),
        b.handle.links().borrow(),
        b.handle.relay_leases().borrow()
    );
    a.handle
        .disconnect(b_peer)
        .await
        .expect("close first circuit");
    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    tokio::time::timeout(
        Duration::from_secs(10),
        a.handle.connect_via(b_peer, relay),
    )
    .await
    .unwrap_or_else(|_| {
        panic!(
            "new allowed circuit after stranger churn timed out; attempts={stranger_attempts}; refusals={stranger_refusals}; exchanges={allowed_exchanges}; a_links={:?}; b_links={:?}; b_leases={:?}",
            a.handle.links().borrow(),
            b.handle.links().borrow(),
            b.handle.relay_leases().borrow()
        )
    })
    .unwrap_or_else(|error| {
        panic!(
            "new allowed circuit after stranger churn failed: {error}; attempts={stranger_attempts}; refusals={stranger_refusals}; exchanges={allowed_exchanges}; links={:?}; leases={:?}",
            a.handle.links().borrow(),
            b.handle.relay_leases().borrow()
        )
    });
    exchange(
        &report,
        &a.handle,
        &mut b,
        a_peer,
        b_peer,
        b"allowed after flood",
    )
    .await;
    a.handle
        .disconnect(b_peer)
        .await
        .expect("close final circuit");
    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    b.handle
        .release_relay(relay_peer)
        .await
        .expect("release target reservation");
    wait_no_leases(&b.handle).await;
    drop(report);
    server.stop().await.expect("relay shutdown");
    close_clients(vec![a, b]).await;
}

/// Sockets of one address that say nothing leave places to a device that comes for the first time.
#[tokio::test(flavor = "current_thread")]
async fn silent_sockets_of_one_address_do_not_close_the_relay_to_a_new_device() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let device = Keypair::generate_ed25519();
    let allowed = [device.public().to_peer_id()];
    let server = Server::start(relay_key, loopback(), allowed, config(), || {})
        .await
        .expect("relay starts");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");
    let connects = (0..PENDING_INBOUND_LIMIT).map(|_| raw_connect(server.address(), 2));
    let silent = futures::future::join_all(connects).await;
    let silent: Vec<_> = silent.into_iter().flatten().collect();
    assert!(silent.len() > PENDING_INBOUND_LIMIT / 4);

    let device = client(device, Vec::new()).await;
    let reserved = tokio::time::timeout(Duration::from_secs(5), device.handle.reserve(relay)).await;
    assert!(
        matches!(reserved, Ok(Ok(_))),
        "a new device beside {} silent sockets: {reserved:?}",
        silent.len()
    );
    let closed = futures::future::join_all(silent.into_iter().map(closed_by_relay)).await;
    let closed = closed.into_iter().filter(|closed| *closed).count();
    assert!(closed > 0, "the share of one address was not reached");
    close_clients(vec![device]).await;
    server.stop().await.expect("relay stops");
}
