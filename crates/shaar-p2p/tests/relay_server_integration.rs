#![forbid(unsafe_code)]

//! Real TCP/Noise/Yamux integration coverage for the owned relay server.

use std::{io, net::SocketAddr, time::Duration};

use libp2p::{PeerId, identity::Keypair};
use shaar_p2p::{
    Carrier, CarrierHandle, Datagram, Received, RelayAddr,
    relay_server::{Config, Server, State},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

struct Client {
    handle: CarrierHandle,
    incoming: mpsc::Receiver<Received>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<io::Result<()>>,
}

impl Drop for Client {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "client failure diagnostics: peer={}; links={:?}; relay_leases={:?}",
                self.handle.peer_id(),
                self.handle.links().borrow(),
                self.handle.relay_leases().borrow(),
            );
        }
    }
}

async fn client(key: Keypair, allowed: Vec<PeerId>) -> Client {
    let (owner, handle, incoming) =
        Carrier::bind(key, loopback(), allowed).expect("bind real carrier");
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(owner.run(async move {
        let _ = stopped.await;
    }));
    handle.local_addr().await.expect("carrier listening");
    Client {
        handle,
        incoming,
        stop: Some(stop),
        task,
    }
}

fn loopback() -> SocketAddr {
    SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0))
}

fn config() -> Config {
    Config {
        max_reservations: 4,
        max_reservations_per_peer: 1,
        reservation_duration: Duration::from_secs(60),
        max_circuits: 4,
        max_circuits_per_source: 2,
        max_circuit_duration: Duration::from_secs(60),
        max_circuit_bytes: 128 * 1024,
    }
}

async fn close_clients(clients: Vec<Client>) {
    for mut client in clients {
        let _ = client
            .stop
            .take()
            .expect("owned client stop sender")
            .send(());
        tokio::time::timeout(Duration::from_secs(10), &mut client.task)
            .await
            .expect("graceful carrier stop deadline")
            .expect("carrier task joined")
            .expect("carrier driver stopped successfully");
        assert!(
            client.handle.local_addr().await.is_err(),
            "joined carrier still reports listening"
        );
    }
}

async fn wait_packet(receiver: &mut mpsc::Receiver<Received>) -> Received {
    tokio::time::timeout(Duration::from_secs(10), receiver.recv())
        .await
        .expect("real carrier packet deadline")
        .expect("carrier receiver remained open")
}

async fn wait_no_links(handle: &CarrierHandle) {
    let mut links = handle.links();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let observed = links.borrow_and_update().clone();
            if observed.is_empty() {
                break;
            }
            links.changed().await.expect("link watch remains open");
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "link close observation deadline; observed links: {:?}",
            links.borrow()
        )
    });
}

async fn wait_no_leases(handle: &CarrierHandle) {
    let mut leases = handle.relay_leases();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let observed = leases.borrow_and_update().clone();
            if observed.is_empty() {
                break;
            }
            leases.changed().await.expect("lease watch remains open");
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "reservation close observation deadline; observed leases: {:?}",
            leases.borrow()
        )
    });
}

#[tokio::test(flavor = "current_thread")]
async fn allowed_carriers_exchange_exact_bytes_and_stranger_is_denied_in_both_roles() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let a_key = Keypair::generate_ed25519();
    let b_key = Keypair::generate_ed25519();
    let stranger_key = Keypair::generate_ed25519();
    let a_peer = a_key.public().to_peer_id();
    let b_peer = b_key.public().to_peer_id();
    let stranger_peer = stranger_key.public().to_peer_id();
    let server = Server::start(relay_key, loopback(), [a_peer, b_peer], config(), || {})
        .await
        .expect("owned relay starts");
    assert_eq!(
        server.state(),
        State::Listening(server.address()),
        "relay state/address observation"
    );
    let relay = RelayAddr::new(relay_peer, server.address()).expect("numeric relay address");
    let mut a = client(a_key, vec![b_peer, stranger_peer]).await;
    let mut b = client(b_key, vec![a_peer, stranger_peer]).await;
    let stranger = client(stranger_key.clone(), vec![b_peer]).await;

    let lease = b
        .handle
        .reserve(relay)
        .await
        .expect("allowed peer obtains real reservation");
    assert_eq!(lease.relay(), relay, "reservation observation");
    let connection = a
        .handle
        .connect_via(b_peer, relay)
        .await
        .expect("allowed circuit opens");
    let payloads: [&[u8]; 3] = [
        b"carrier relay round trip",
        &[0, 1, 127, 128, 255],
        &[0x5a; shaar_p2p::MAX_DATAGRAM],
    ];
    for bytes in payloads {
        a.handle
            .send(b_peer, Datagram::new(bytes).expect("valid exact payload"))
            .await
            .expect("send through pinned relay carrier");
        let received = wait_packet(&mut b.incoming).await;
        assert_eq!(
            received.peer, a_peer,
            "actual authenticated sender: {received:?}"
        );
        assert_eq!(
            received.packet.as_bytes(),
            bytes,
            "exact relay payload: {received:?}"
        );
        b.handle
            .send(a_peer, received.packet)
            .await
            .expect("reply on actual circuit");
        let reply = wait_packet(&mut a.incoming).await;
        assert_eq!(reply.peer, b_peer, "actual reply peer: {reply:?}");
        assert_eq!(reply.connection, connection, "pinned connection: {reply:?}");
        assert_eq!(
            reply.packet.as_bytes(),
            bytes,
            "exact return bytes: {reply:?}"
        );
    }

    let denied_reservation = stranger.handle.reserve(relay).await;
    assert!(
        denied_reservation.is_err(),
        "stranger reservation unexpectedly succeeded: {denied_reservation:?}"
    );
    let stranger_circuit = client(stranger_key, vec![b_peer]).await;
    let denied_circuit = stranger_circuit.handle.connect_via(b_peer, relay).await;
    assert!(
        denied_circuit.is_err(),
        "stranger circuit dial unexpectedly succeeded: {denied_circuit:?}"
    );
    let denied_target = a.handle.connect_via(stranger_peer, relay).await;
    assert!(
        denied_target.is_err(),
        "stranger circuit target unexpectedly succeeded: {denied_target:?}"
    );

    a.handle
        .disconnect(b_peer)
        .await
        .expect("disconnect circuit initiator before reservation release");
    b.handle
        .disconnect(a_peer)
        .await
        .expect("disconnect circuit target before reservation release");
    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    b.handle
        .release_relay(relay_peer)
        .await
        .expect("release actual reservation after circuit closure");
    wait_no_leases(&b.handle).await;
    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    server.stop().await.expect("joined relay shutdown");
    close_clients(vec![a, b, stranger, stranger_circuit]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn reservation_total_limit_is_released_and_retried_with_fresh_client() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let first_key = Keypair::generate_ed25519();
    let second_key = Keypair::generate_ed25519();
    let first_peer = first_key.public().to_peer_id();
    let second_peer = second_key.public().to_peer_id();
    let settings = Config {
        max_reservations: 1,
        max_reservations_per_peer: 1,
        ..config()
    };
    let server = Server::start(
        relay_key,
        loopback(),
        [first_peer, second_peer],
        settings,
        || {},
    )
    .await
    .expect("relay start with reservation total bound");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay address");
    let first = client(first_key.clone(), vec![]).await;
    let blocked = client(second_key.clone(), vec![]).await;
    first
        .handle
        .reserve(relay)
        .await
        .expect("first real reservation");
    let denial = blocked.handle.reserve(relay).await;
    assert!(
        denial.is_err(),
        "reservation total-limit observation: {denial:?}"
    );
    blocked
        .handle
        .release_relay(relay_peer)
        .await
        .expect("clean up first denied request");
    first
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release occupied total slot");
    wait_no_leases(&first.handle).await;
    close_clients(vec![blocked]).await;

    let fresh = client(second_key, vec![]).await;
    let available = fresh.handle.reserve(relay).await;
    assert!(
        available.is_ok(),
        "fresh client can use released total slot: {available:?}"
    );
    fresh
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release reused total slot");
    wait_no_leases(&fresh.handle).await;
    server.stop().await.expect("relay shutdown");
    close_clients(vec![first, fresh]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn reservation_per_peer_limit_applies_to_separate_carriers_and_recovers() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let peer_key = Keypair::generate_ed25519();
    let peer = peer_key.public().to_peer_id();
    let server = Server::start(
        relay_key,
        loopback(),
        [peer],
        Config {
            max_reservations: 4,
            max_reservations_per_peer: 1,
            ..config()
        },
        || {},
    )
    .await
    .expect("relay start with per-peer reservation bound");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");
    let first = client(peer_key.clone(), vec![]).await;
    let second = client(peer_key.clone(), vec![]).await;
    first
        .handle
        .reserve(relay)
        .await
        .expect("first same-peer reservation");
    let denied = second.handle.reserve(relay).await;
    assert!(denied.is_err(), "per-peer reservation bound: {denied:?}");
    first
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release first same-peer reservation");
    wait_no_leases(&first.handle).await;
    close_clients(vec![second]).await;

    let fresh_same_peer = client(peer_key, vec![]).await;
    let recovered = fresh_same_peer.handle.reserve(relay).await;
    assert!(
        recovered.is_ok(),
        "per-peer slot recovers after release with a fresh control: {recovered:?}"
    );
    fresh_same_peer
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release recovered same-peer reservation");
    wait_no_leases(&fresh_same_peer.handle).await;
    server.stop().await.expect("relay shutdown");
    close_clients(vec![first, fresh_same_peer]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn circuit_byte_limit_closes_a_real_pinned_link() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let a_key = Keypair::generate_ed25519();
    let b_key = Keypair::generate_ed25519();
    let a_peer = a_key.public().to_peer_id();
    let b_peer = b_key.public().to_peer_id();
    let server = Server::start(
        relay_key,
        loopback(),
        [a_peer, b_peer],
        Config {
            max_circuit_bytes: 2048,
            ..config()
        },
        || {},
    )
    .await
    .expect("bounded relay start");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");
    let a = client(a_key, vec![b_peer]).await;
    let mut b = client(b_key, vec![a_peer]).await;
    b.handle.reserve(relay).await.expect("target reservation");
    a.handle
        .connect_via(b_peer, relay)
        .await
        .expect("limited circuit opens");
    a.handle
        .send(
            b_peer,
            Datagram::new(b"below byte limit").expect("valid packet"),
        )
        .await
        .expect("below-limit carrier send");
    let received = wait_packet(&mut b.incoming).await;
    let old_connection = received.connection;
    assert_eq!(
        received.packet.as_bytes(),
        b"below byte limit",
        "below-limit packet: {received:?}"
    );

    let mut limit_seen = false;
    for index in 0..8 {
        let send = a
            .handle
            .send(
                b_peer,
                Datagram::new(&[0x31; shaar_p2p::MAX_DATAGRAM])
                    .expect("maximum-size packet is valid"),
            )
            .await;
        if send.is_err() {
            limit_seen = true;
            break;
        }
        let received = tokio::time::timeout(Duration::from_secs(2), b.incoming.recv())
            .await
            .expect("byte-limit packet delivery deadline")
            .expect("target remained connected before byte limit");
        assert_eq!(
            received.packet.as_bytes(),
            &[0x31; shaar_p2p::MAX_DATAGRAM],
            "byte-limit packet {index}: {received:?}"
        );
    }
    assert!(
        limit_seen,
        "byte limit did not reject a real send; links={:?}; leases={:?}",
        a.handle.links().borrow(),
        b.handle.relay_leases().borrow()
    );
    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    a.handle
        .connect_via(b_peer, relay)
        .await
        .expect("same keys reopen after byte-limit closure");
    let current_payload = b"reopened after byte limit";
    a.handle
        .send(
            b_peer,
            Datagram::new(current_payload).expect("valid payload"),
        )
        .await
        .expect("send after byte-limit reopen");
    let mut old_packets = 0;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let packet = b.incoming.recv().await.expect("target receiver remained open");
            if b.handle.is_current(&packet) {
                assert_ne!(
                    packet.connection, old_connection,
                    "current recovery packet uses a new connection: {packet:?}"
                );
                assert_eq!(
                    packet.packet.as_bytes(),
                    current_payload,
                    "exact bytes after byte-limit reopen: {packet:?}"
                );
                break;
            }
            assert_eq!(
                packet.connection, old_connection,
                "non-current packet must belong to the closed old connection: {packet:?}"
            );
            old_packets += 1;
            assert!(
                old_packets <= 1,
                "at most one admitted old-link packet may remain: {packet:?}"
            );
            assert_eq!(
                packet.packet.as_bytes(),
                &[0x31; shaar_p2p::MAX_DATAGRAM],
                "queued old-link bytes: {packet:?}"
            );
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "byte-limit recovery packet deadline; old_packets={old_packets}; old={old_connection:?}; links={:?}",
            b.handle.links().borrow()
        )
    });

    a.handle
        .disconnect(b_peer)
        .await
        .expect("close reopened circuit");
    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    b.handle
        .release_relay(relay_peer)
        .await
        .expect("release target reservation");
    wait_no_leases(&b.handle).await;
    server.stop().await.expect("joined relay stop");
    close_clients(vec![a, b]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn circuit_total_limit_is_released_for_a_fresh_destination() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let first_source_key = Keypair::generate_ed25519();
    let blocked_source_key = Keypair::generate_ed25519();
    let first_target_key = Keypair::generate_ed25519();
    let second_target_key = Keypair::generate_ed25519();
    let first_source_peer = first_source_key.public().to_peer_id();
    let blocked_source_peer = blocked_source_key.public().to_peer_id();
    let first_target_peer = first_target_key.public().to_peer_id();
    let second_target_peer = second_target_key.public().to_peer_id();
    let server = Server::start(
        relay_key,
        loopback(),
        [
            first_source_peer,
            blocked_source_peer,
            first_target_peer,
            second_target_peer,
        ],
        Config {
            max_circuits: 1,
            max_circuits_per_source: 1,
            ..config()
        },
        || {},
    )
    .await
    .expect("relay start with circuit total bound");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");
    let first_source = client(first_source_key, vec![first_target_peer]).await;
    let blocked_source = client(blocked_source_key.clone(), vec![second_target_peer]).await;
    let first_target = client(first_target_key, vec![first_source_peer]).await;
    let second_target = client(second_target_key, vec![blocked_source_peer]).await;
    first_target
        .handle
        .reserve(relay)
        .await
        .expect("first target reservation");
    second_target
        .handle
        .reserve(relay)
        .await
        .expect("second target reservation");
    first_source
        .handle
        .connect_via(first_target_peer, relay)
        .await
        .expect("first circuit consumes total slot");
    let denied = blocked_source
        .handle
        .connect_via(second_target_peer, relay)
        .await;
    assert!(
        denied.is_err(),
        "second source exceeds total bound: {denied:?}"
    );
    close_clients(vec![blocked_source]).await;
    first_source
        .handle
        .disconnect(first_target_peer)
        .await
        .expect("release circuit total slot");
    wait_no_links(&first_source.handle).await;
    wait_no_links(&first_target.handle).await;

    let fresh_source = client(blocked_source_key, vec![second_target_peer]).await;
    let recovered = fresh_source
        .handle
        .connect_via(second_target_peer, relay)
        .await;
    assert!(
        recovered.is_ok(),
        "released total circuit slot serves another source and destination: {recovered:?}"
    );
    fresh_source
        .handle
        .disconnect(second_target_peer)
        .await
        .expect("close circuit opened after total-slot release");
    wait_no_links(&fresh_source.handle).await;
    wait_no_links(&second_target.handle).await;
    first_target
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release first destination reservation");
    second_target
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release second destination reservation");
    wait_no_leases(&first_target.handle).await;
    wait_no_leases(&second_target.handle).await;
    server.stop().await.expect("joined relay stop");
    close_clients(vec![
        first_source,
        first_target,
        second_target,
        fresh_source,
    ])
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn circuit_per_source_limit_is_independent_of_total_and_recovers_after_close() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let source_key = Keypair::generate_ed25519();
    let first_target_key = Keypair::generate_ed25519();
    let second_target_key = Keypair::generate_ed25519();
    let source_peer = source_key.public().to_peer_id();
    let first_peer = first_target_key.public().to_peer_id();
    let second_peer = second_target_key.public().to_peer_id();
    let server = Server::start(
        relay_key,
        loopback(),
        [source_peer, first_peer, second_peer],
        Config {
            max_circuits: 4,
            max_circuits_per_source: 1,
            ..config()
        },
        || {},
    )
    .await
    .expect("relay start with per-source circuit bound");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");
    let source = client(source_key.clone(), vec![first_peer, second_peer]).await;
    let first = client(first_target_key, vec![source_peer]).await;
    let second = client(second_target_key, vec![source_peer]).await;
    first
        .handle
        .reserve(relay)
        .await
        .expect("first target reservation");
    second
        .handle
        .reserve(relay)
        .await
        .expect("second target reservation");
    source
        .handle
        .connect_via(first_peer, relay)
        .await
        .expect("first circuit within per-source limit");
    let denied = source.handle.connect_via(second_peer, relay).await;
    assert!(
        denied.is_err(),
        "second destination exceeds per-source bound: {denied:?}"
    );
    close_clients(vec![source]).await;
    wait_no_links(&first.handle).await;

    let recovered_source = client(source_key, vec![second_peer]).await;
    let recovered = recovered_source
        .handle
        .connect_via(second_peer, relay)
        .await;
    assert!(
        recovered.is_ok(),
        "per-source allowance recovers after prior circuit closes: {recovered:?}"
    );
    recovered_source
        .handle
        .disconnect(second_peer)
        .await
        .expect("close recovered source circuit");
    wait_no_links(&recovered_source.handle).await;
    wait_no_links(&second.handle).await;
    first
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release first target reservation");
    second
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release second target reservation");
    wait_no_leases(&first.handle).await;
    wait_no_leases(&second.handle).await;
    server.stop().await.expect("joined relay stop");
    close_clients(vec![first, second, recovered_source]).await;
}

#[path = "relay_server_integration/circuits.rs"]
mod circuits;

#[path = "relay_server_integration/admission.rs"]
mod admission;

#[path = "relay_server_integration/expiry.rs"]
mod expiry;
#[path = "relay_server_integration/lifecycle.rs"]
mod lifecycle;

#[path = "relay_server_integration/live.rs"]
mod live;
