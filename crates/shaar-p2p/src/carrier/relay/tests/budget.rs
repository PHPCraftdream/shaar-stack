use std::{io, net::SocketAddr, time::Duration};

use libp2p::{PeerId, identity::Keypair};
use libp2p_swarm::Executor;

use crate::{
    Carrier, CarrierHandle, Datagram, Received, RelayAddr,
    relay_server::{Config, Server},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

use super::INBOUND_TASK_BOUND;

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
                "relay executor budget diagnostics: peer={}; links={:?}; relay_leases={:?}",
                self.handle.peer_id(),
                self.handle.links().borrow(),
                self.handle.relay_leases().borrow(),
            );
        }
    }
}

fn loopback() -> SocketAddr {
    SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0))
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

async fn close_client(mut client: Client) {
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
            if links.borrow_and_update().is_empty() {
                break;
            }
            links.changed().await.expect("link watch remains open");
        }
    })
    .await
    .unwrap_or_else(|_| panic!("link-close deadline; observed links: {:?}", links.borrow()));
}

async fn wait_no_leases(handle: &CarrierHandle) {
    let mut leases = handle.relay_leases();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if leases.borrow_and_update().is_empty() {
                break;
            }
            leases.changed().await.expect("lease watch remains open");
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "lease-close deadline; observed leases: {:?}",
            leases.borrow()
        )
    });
}

async fn exchange_exact_bytes(
    sender: &CarrierHandle,
    receiver: &mut mpsc::Receiver<Received>,
    sender_peer: PeerId,
    receiver_peer: PeerId,
    payload: &[u8],
) {
    sender
        .send(
            receiver_peer,
            Datagram::new(payload).expect("valid exact payload"),
        )
        .await
        .expect("send on existing relay circuit");
    let packet = wait_packet(receiver).await;
    assert_eq!(packet.peer, sender_peer, "authenticated sender: {packet:?}");
    assert_eq!(
        packet.packet.as_bytes(),
        payload,
        "exact packet bytes: {packet:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn executor_budget_blocks_new_reservation_without_disrupting_existing_circuit() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let first_key = Keypair::generate_ed25519();
    let second_key = Keypair::generate_ed25519();
    let queued_key = Keypair::generate_ed25519();
    let first_peer = first_key.public().to_peer_id();
    let second_peer = second_key.public().to_peer_id();
    let queued_peer = queued_key.public().to_peer_id();
    let server = Server::start(
        relay_key,
        loopback(),
        [first_peer, second_peer, queued_peer],
        Config {
            max_reservations: 4,
            max_reservations_per_peer: 1,
            ..Config::default()
        },
        || {},
    )
    .await
    .expect("real relay starts on an ephemeral loopback port");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("numeric relay address");
    let mut first = client(first_key, vec![second_peer]).await;
    let mut second = client(second_key, vec![first_peer]).await;
    let blocked = client(queued_key.clone(), vec![]).await;

    second
        .handle
        .reserve(relay)
        .await
        .expect("allowed target obtains a real reservation");
    first
        .handle
        .connect_via(second_peer, relay)
        .await
        .expect("allowed peers establish a real circuit");
    let before = b"existing circuit before executor saturation";
    exchange_exact_bytes(
        &first.handle,
        &mut second.incoming,
        first_peer,
        second_peer,
        before,
    )
    .await;

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let actual = server
                .executor
                .unjoined_tasks()
                .expect("inspect server executor task count");
            if actual == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "established control-task count deadline; unjoined={:?}; first_links={:?}; second_links={:?}; second_leases={:?}",
            server.executor.unjoined_tasks(),
            first.handle.links().borrow(),
            second.handle.links().borrow(),
            second.handle.relay_leases().borrow(),
        )
    });

    let tasks_to_hold = INBOUND_TASK_BOUND - 2;
    let mut held = Vec::with_capacity(tasks_to_hold);
    for _ in 0..tasks_to_hold {
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        server.executor.exec(Box::pin(async move {
            let _ = started_tx.send(());
            let _ = release_rx.await;
        }));
        held.push((started_rx, release_tx));
    }
    for (started, _) in &mut held {
        tokio::time::timeout(Duration::from_secs(10), started)
            .await
            .expect("held executor task start deadline")
            .expect("held executor task started");
    }
    assert_eq!(
        held.len(),
        tasks_to_hold,
        "exact number of deliberately held executor tasks"
    );
    let occupied = server
        .executor
        .unjoined_tasks()
        .expect("inspect server executor task count");
    assert_eq!(
        occupied,
        INBOUND_TASK_BOUND,
        "exact executor occupancy including both established controls; held={}; first_links={:?}; second_links={:?}; second_leases={:?}",
        held.len(),
        first.handle.links().borrow(),
        second.handle.links().borrow(),
        second.handle.relay_leases().borrow(),
    );

    let refused_before = server.busy_refusals();
    let denied = blocked.handle.reserve(relay).await;
    assert!(
        denied.is_err(),
        "new allowed identity reserved while server executor was full: {denied:?}; unjoined={}; first_links={:?}; second_links={:?}; blocked_links={:?}; second_leases={:?}; blocked_leases={:?}",
        server.executor.unjoined_tasks().unwrap_or(usize::MAX),
        first.handle.links().borrow(),
        second.handle.links().borrow(),
        blocked.handle.links().borrow(),
        second.handle.relay_leases().borrow(),
        blocked.handle.relay_leases().borrow(),
    );
    assert!(
        server.busy_refusals() > refused_before,
        "the reservation failed for another reason than the full executor: {denied:?}; busy_refusals={refused_before}; unjoined={:?}",
        server.executor.unjoined_tasks(),
    );
    exchange_exact_bytes(
        &second.handle,
        &mut first.incoming,
        second_peer,
        first_peer,
        b"existing circuit remains usable at executor budget",
    )
    .await;

    for (_, release) in held {
        let _ = release.send(());
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let actual = server
                .executor
                .unjoined_tasks()
                .expect("inspect executor while held tasks finish");
            if actual < INBOUND_TASK_BOUND {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "executor did not join held tasks below budget; unjoined={:?}; first_links={:?}; second_links={:?}; blocked_links={:?}; second_leases={:?}; blocked_leases={:?}",
            server.executor.unjoined_tasks(),
            first.handle.links().borrow(),
            second.handle.links().borrow(),
            blocked.handle.links().borrow(),
            second.handle.relay_leases().borrow(),
            blocked.handle.relay_leases().borrow(),
        )
    });

    close_client(blocked).await;
    let fresh = client(queued_key, vec![]).await;
    let recovered = fresh.handle.reserve(relay).await;
    assert!(
        recovered.is_ok(),
        "same allowed identity reserves on a fresh carrier after executor recovery: {recovered:?}; unjoined={:?}; first_links={:?}; second_links={:?}; fresh_links={:?}; second_leases={:?}; fresh_leases={:?}",
        server.executor.unjoined_tasks(),
        first.handle.links().borrow(),
        second.handle.links().borrow(),
        fresh.handle.links().borrow(),
        second.handle.relay_leases().borrow(),
        fresh.handle.relay_leases().borrow(),
    );
    fresh
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release recovered reservation");
    wait_no_leases(&fresh.handle).await;
    first
        .handle
        .disconnect(second_peer)
        .await
        .expect("close existing circuit");
    wait_no_links(&first.handle).await;
    wait_no_links(&second.handle).await;
    second
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release original target reservation");
    wait_no_leases(&second.handle).await;
    server.stop().await.expect("joined relay server shutdown");
    close_client(first).await;
    close_client(second).await;
    close_client(fresh).await;
}
