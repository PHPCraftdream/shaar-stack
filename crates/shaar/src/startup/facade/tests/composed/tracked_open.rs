use super::*;
use crate::identity::Identity;
use crate::startup::facade::ClientBuilder;

/// A composed Client over the owned loopback bootstrap and transit with the
/// Server's native address as an explicit hint. Unlike `client_of` above,
/// which builds a Direct Client, this is the real composed SDK shape that
/// `connect_with_path` exercises.
fn composed_client_of(
    client_seed: u8,
    server: &RunningServer,
    bootstrap: SocketAddrV4,
    transit_port: u16,
) -> Client {
    let address = server
        .local_addr()
        .expect("a started Server has an address");
    let address = if address.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    };
    Client::builder(identity(client_seed), server.key())
        .server_address(address)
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
        .fallback(Fallback::Standby)
        .build()
        .expect("composed client builds")
}

#[tokio::test]
async fn connect_with_path_composed_target_failure_returns_no_path() {
    let bootstrap = timeout(WAIT, UdpSocket::bind(loopback()))
        .await
        .expect("the bootstrap socket binds in time")
        .unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = timeout(WAIT, local_transit_listener(TRACKED_TRANSIT))
        .await
        .expect("the transit listener starts in time");
    // A bound, non-listening target: the Server's connect fails (target unavailable).
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind(loopback()).unwrap();
    let held_address = held.local_addr().unwrap();
    let server = composed_forward_server(
        TRACKED_SERVER,
        TRACKED_CLIENT,
        held_address,
        bootstrap_address,
        transit_port,
    );
    let server = timeout(WAIT, server.start())
        .await
        .expect("composed Server starts in time")
        .unwrap();
    let builder = composed_client_of(TRACKED_CLIENT, &server, bootstrap_address, transit_port);
    let client = timeout(WAIT, builder.start())
        .await
        .expect("composed Client starts in time")
        .unwrap();
    let status = client.status();
    // A failed target must fail the tracked open exactly, never `Ok` + EOF.
    let tracked = timeout(WAIT, client.connect_with_path())
        .await
        .expect("tracked open answers in time");
    assert!(
        matches!(
            &tracked,
            Err(SdkError::Forward(ForwardError::TargetUnavailable))
        ),
        "a failed target must fail the tracked open: {tracked:?}"
    );
    // The reserved port starts listening and serves a distinctive reply; a
    // fresh tracked open then reports Native and exchanges it.
    let listener = held
        .listen(128)
        .expect("the reserved socket starts listening");
    tokio::spawn(async move {
        while let Ok(Ok((stream, _))) = timeout(WAIT, listener.accept()).await {
            let (mut read, mut write) = stream.into_split();
            tokio::spawn(async move {
                // Reply only to the exact request followed by end-of-file.
                let mut request = Vec::new();
                let read_ok = matches!(
                    timeout(WAIT, read.read_to_end(&mut request)).await,
                    Ok(Ok(_))
                );
                if read_ok && request == b"fresh" {
                    let _ = timeout(WAIT, write.write_all(b"reply after listening")).await;
                    let _ = timeout(WAIT, write.shutdown()).await;
                }
            });
        }
    });
    let opened = timeout(WAIT, client.connect_with_path())
        .await
        .expect("tracked open answers in time")
        .expect("tracked open succeeds after the target listens");
    assert_eq!(opened.path(), StreamPath::Native);
    let connection = client.connection_snapshot();
    assert!(
        connection.is_open(),
        "tracked-open snapshot: {connection:?}"
    );
    assert_eq!(
        connection.path,
        Some(opened.path()),
        "tracked-open snapshot: {connection:?}"
    );
    assert!(
        connection.usable_paths.contains(&opened.path()),
        "tracked-open snapshot: {connection:?}"
    );
    assert!(
        connection.rtt.is_some(),
        "tracked-open snapshot: {connection:?}"
    );
    assert_eq!(
        *status.borrow(),
        crate::ClientStatus::Running {
            path: Some(StreamPath::Native),
        }
    );
    assert!(!client.status().has_changed().expect("Client still running"));
    assert_eq!(opened.path().to_string(), "native");
    let (mut read, mut write) = tokio::io::split(opened.into_stream());
    let exchange = async {
        write.write_all(b"fresh").await.unwrap();
        write.shutdown().await.unwrap();
        let mut served = Vec::new();
        read.read_to_end(&mut served).await.unwrap();
        served
    };
    let served = timeout(WAIT, exchange).await.expect("exchange in time");
    assert_eq!(served, b"reply after listening");
    let closing = async {
        client.shutdown().await.expect("joined client close");
        server.shutdown().await.expect("joined server close");
        transit.close().await.unwrap();
    };
    timeout(WAIT, closing).await.expect("joined close in time");
    drop(bootstrap);
}

#[tokio::test]
async fn a_composed_target_replacement_serves_only_the_new_target() {
    let bootstrap = timeout(WAIT, UdpSocket::bind(loopback()))
        .await
        .expect("the bootstrap socket binds in time")
        .unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = timeout(WAIT, local_transit_listener(REPLACE_TRANSIT))
        .await
        .expect("the transit listener starts in time");
    let (original, original_accepted) = reply_target(b"reply from target A").await;
    let (replacement, replacement_accepted) = reply_target(b"reply from target B").await;
    let server = timeout(
        WAIT,
        composed_forward_server(
            REPLACE_SERVER,
            REPLACE_CLIENT,
            original,
            bootstrap_address,
            transit_port,
        )
        .with_service(Service::Target(replacement))
        .start(),
    )
    .await
    .expect("composed replacement Server starts in time")
    .unwrap();
    let client = timeout(WAIT, client_of(REPLACE_CLIENT, &server))
        .await
        .expect("client starts in time")
        .unwrap();
    assert_eq!(exchange(&client, b"request").await, b"reply from target B");
    assert_eq!(replacement_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(original_accepted.load(Ordering::SeqCst), 0);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client shuts down in time")
        .unwrap();
    timeout(WAIT, server.shutdown())
        .await
        .expect("server shuts down in time")
        .unwrap();
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .unwrap();
    drop(bootstrap);
}

#[tokio::test]
async fn a_composed_invalid_target_replacement_fails_the_start_with_the_config_rules() {
    let bootstrap = timeout(WAIT, UdpSocket::bind(loopback()))
        .await
        .expect("the bootstrap socket binds in time")
        .unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    // No transit is started: the invalid replacement must fail before any
    // networking, so this placeholder port is never dialed.
    let (original, _) = reply_target(b"reply from target A").await;
    let cases = [
        ("192.0.2.1:80".parse().unwrap(), ValidationKind::NotLoopback),
        (loopback(), ValidationKind::InvalidPort),
    ];
    for (target, kind) in cases {
        let error = timeout(
            WAIT,
            composed_forward_server(
                REPLACE_INVALID_SERVER,
                REPLACE_INVALID_CLIENT,
                original,
                bootstrap_address,
                1,
            )
            .with_service(Service::Target(target))
            .start(),
        )
        .await
        .expect("an invalid replacement start resolves in time")
        .expect_err("an invalid replacement target must fail the start");
        assert_target_validation(error, kind);
    }
}

/// A key of the listener cases; no other test of the binary uses this prefix.
fn own_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"h4Ln");
    seed
}

fn own_identity(tag: u8) -> Identity {
    Identity::from_seed(own_seed(tag))
}

/// A composed Client builder with a native address hint and no relay.
fn hinted_client(
    identity: Identity,
    server: PeerKey,
    address: SocketAddr,
    bootstrap: SocketAddrV4,
    transit_port: u16,
) -> ClientBuilder {
    Client::builder(identity, server)
        .server_address(address)
        .network(Network::Custom(NetworkSpec::new(
            vec![bootstrap.to_string()],
            vec![format!("tcp://127.0.0.1:{transit_port}")],
        )))
        .fallback(Fallback::Signal)
}

/// Turns red if a composed Client listens unasked, if `listen` stops working or
/// if a refused key reads as anything but the one denial.
/// Also check that the listener reports native loss without another open.
#[tokio::test]
async fn a_composed_client_listens_only_on_request_and_reports_a_refusal() {
    const SERVER: u8 = 1;
    const ALLOWED: u8 = 2;
    const REFUSED: u8 = 3;
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(own_seed(4)).await;
    let (target, _) = reply_target(b"served").await;
    let allowed = PeerKey::of(&own_identity(ALLOWED));
    let server = Server::builder(own_identity(SERVER))
        .allow(AllowList::new([allowed]).unwrap())
        .forward_to(target)
        .network(Network::Custom(NetworkSpec::new(
            vec![bootstrap_address.to_string()],
            vec![format!("tcp://127.0.0.1:{transit_port}")],
        )))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
        .build()
        .unwrap();
    let server = timeout(WAIT, server.start())
        .await
        .expect("the composed Server starts in time")
        .unwrap();
    let address = server.local_addr().expect("a bound address");
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port());
    let client = |tag| {
        hinted_client(
            own_identity(tag),
            server.key(),
            address,
            bootstrap_address,
            transit_port,
        )
    };

    let quiet = timeout(WAIT, client(ALLOWED).build().unwrap().start())
        .await
        .expect("starts in time")
        .unwrap();
    assert_eq!(quiet.local_addr(), None, "no port without listen()");
    assert_eq!(exchange(&quiet, b"request").await, b"served");
    timeout(WAIT, quiet.shutdown()).await.unwrap().unwrap();

    let listening = client(ALLOWED).listen(loopback()).build().unwrap();
    let listening = timeout(WAIT, listening.start())
        .await
        .expect("starts in time")
        .unwrap();
    let port = listening.local_addr().expect("a listener was requested");
    let mut local = timeout(WAIT, tokio::net::TcpStream::connect(port))
        .await
        .expect("connects in time")
        .unwrap();
    local.write_all(b"request").await.unwrap();
    local.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, local.read_to_end(&mut reply))
        .await
        .expect("the reply arrives")
        .unwrap();
    assert_eq!(reply, b"served");

    let mut refused = timeout(WAIT, client(REFUSED).build().unwrap().start())
        .await
        .expect("starts in time")
        .expect("a start without a listener does not wait for the Server");
    let answer = timeout(WAIT, refused.connect())
        .await
        .expect("the refusal arrives in time");
    assert!(matches!(answer, Err(SdkError::AccessDenied)), "{answer:?}");
    let ended = timeout(WAIT, refused.wait()).await.expect("the role ends");
    assert!(matches!(ended, Err(SdkError::AccessDenied)), "{ended:?}");
    let late = timeout(WAIT, refused.connect()).await.expect("answers");
    assert!(matches!(late, Err(SdkError::AccessDenied)), "{late:?}");

    // Mark Native seen before removing the only payload route. Signal
    // has no standby, and no further open can refresh this receiver.
    let mut status = listening.status();
    assert_eq!(
        *status.borrow_and_update(),
        crate::ClientStatus::Running {
            path: Some(StreamPath::Native),
        }
    );
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, status.changed())
        .await
        .expect("native loss wakes the watch")
        .expect("the Client stays running");
    assert_eq!(
        *status.borrow_and_update(),
        crate::ClientStatus::Running { path: None }
    );
    timeout(WAIT, listening.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, transit.close()).await.unwrap().unwrap();
    drop(bootstrap);
}

/// Turns red if a scripted Yggdrasil route stops reaching the composed
/// status through the real `observe_path` callback, or if an unchanged path
/// is reported as a status change.
#[tokio::test]
async fn a_scripted_yggdrasil_route_reaches_the_composed_status_once() {
    use crate::path::PathKind;
    use crate::startup::tests::path_probe;
    use crate::startup::tests::resources::{Seed, Wide, identity};

    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(address) = bootstrap.local_addr().unwrap() else {
        unreachable!("IPv4 fixture");
    };
    let (transit, port) = local_transit_listener_seed(Wide(0x7c, 0x12).bytes()).await;
    // Bound and never read: the native hint stays silent, so the only route
    // events are the scripted probe commands.
    let silent = UdpSocket::bind(loopback()).await.unwrap();
    let client_key = identity(Wide(0x7c, 0x10)).public_key_bytes();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    path_probe::install(client_key, rx);
    let client = hinted_client(
        identity(Wide(0x7c, 0x10)),
        PeerKey::of(&identity(Wide(0x7c, 0x11))),
        silent.local_addr().unwrap(),
        address,
        port,
    )
    .build()
    .unwrap();
    let client = timeout(WAIT, client.start())
        .await
        .expect("starts in time")
        .expect("a start without a listener does not wait for the Server");
    let mut status = client.status();
    assert_eq!(
        *status.borrow(),
        crate::ClientStatus::Running { path: None }
    );

    // First scripted route: acknowledged only after the exact registered
    // callback ran, so the watch must already carry the standby mapping.
    let command = async {
        let (ack, ack_rx) = tokio::sync::oneshot::channel();
        tx.send((PathKind::Yggdrasil, ack)).await.unwrap();
        timeout(WAIT, ack_rx)
            .await
            .expect("the probe acknowledges in time")
            .unwrap();
    };
    timeout(WAIT, command)
        .await
        .expect("the first command lands in time");
    assert_eq!(
        *status.borrow_and_update(),
        crate::ClientStatus::Running {
            path: Some(StreamPath::YggdrasilStandby),
        }
    );

    // Second identical route: acknowledged again, but the version must not move.
    let command = async {
        let (ack, ack_rx) = tokio::sync::oneshot::channel();
        tx.send((PathKind::Yggdrasil, ack)).await.unwrap();
        timeout(WAIT, ack_rx)
            .await
            .expect("the probe acknowledges in time")
            .unwrap();
    };
    timeout(WAIT, command)
        .await
        .expect("the second command lands in time");
    assert!(
        !status.has_changed().expect("the Client stays running"),
        "an unchanged path must not change the version"
    );
    assert_eq!(
        *status.borrow(),
        crate::ClientStatus::Running {
            path: Some(StreamPath::YggdrasilStandby),
        }
    );

    // Drop the command sender before the close, ending the probe task.
    drop(tx);
    timeout(WAIT, client.shutdown())
        .await
        .expect("shuts down in time")
        .unwrap();
    timeout(WAIT, transit.close()).await.unwrap().unwrap();
    drop((bootstrap, silent));
}

/// Turns red if an open to an absent Server succeeds, hangs or loses its type.
#[tokio::test]
async fn a_composed_open_to_an_absent_server_is_a_typed_path_failure() {
    // The whole native attempt budget of the default path policy, with room.
    const EXHAUSTED: Duration = Duration::from_secs(90);
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(own_seed(5)).await;
    // Bound and never read: nothing answers at the hinted address.
    let silent = UdpSocket::bind(loopback()).await.unwrap();
    let client = hinted_client(
        own_identity(6),
        PeerKey::of(&own_identity(7)),
        silent.local_addr().unwrap(),
        bootstrap_address,
        transit_port,
    );
    let client = timeout(WAIT, client.build().unwrap().start())
        .await
        .expect("starts in time")
        .unwrap();
    let answer = timeout(EXHAUSTED, client.connect())
        .await
        .expect("the attempt budget ends the open");
    assert!(
        matches!(
            answer,
            Err(SdkError::Forward(ForwardError::PathUnavailable))
        ),
        "{answer:?}"
    );
    // The role ended with its budget; its outcome is the startup error.
    let _ = timeout(WAIT, client.shutdown()).await;
    timeout(WAIT, transit.close()).await.unwrap().unwrap();
    drop((bootstrap, silent));
}

#[tokio::test]
async fn shared_stop_wakes_a_pending_open_without_waiting_for_a_path() {
    use crate::startup::facade::runtime::STOP_GATE;
    use crate::startup::tests::resources::{Seed, Wide, identity};
    use std::cell::RefCell;

    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(address) = bootstrap.local_addr().unwrap() else {
        unreachable!("IPv4 fixture");
    };
    let (transit, port) = local_transit_listener_seed(Wide(0xE8, 0x01).bytes()).await;
    let silent = UdpSocket::bind(loopback()).await.unwrap();
    let client = hinted_client(
        identity(Wide(0xE8, 0x02)),
        PeerKey::of(&identity(Wide(0xE8, 0x03))),
        silent.local_addr().unwrap(),
        address,
        port,
    )
    .build()
    .unwrap();
    // Gate the role's `Stop::wait`: after the stop signal the role keeps
    // running until the gate is released, so the test can observe the
    // pending open's immediate wake from the stop while the role is live.
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel();
    let client = Arc::new(
        STOP_GATE
            .scope(RefCell::new(Some(gate_rx)), timeout(WAIT, client.start()))
            .await
            .unwrap()
            .unwrap(),
    );
    let mut status = client.status();
    assert_eq!(
        *status.borrow(),
        crate::ClientStatus::Running { path: None }
    );
    let shared = Arc::clone(&client);
    let (polled, pending) = tokio::sync::oneshot::channel();
    let waiter = tokio::spawn(async move {
        let mut open = std::pin::pin!(shared.connect());
        tokio::select! {
            biased;
            _ = &mut open => panic!("no route yet"),
            () = std::future::ready(()) => polled.send(()).unwrap(),
        }
        assert!(matches!(open.await, Err(SdkError::Closed)));
    });
    timeout(WAIT, pending).await.unwrap().unwrap();
    client.request_stop();
    client.request_stop();
    // The stop wakes the pending open WITHOUT ending the role: the gate is
    // still held, so the role (and its shared stop) keeps running until it
    // is released below.
    timeout(Duration::from_secs(1), waiter)
        .await
        .expect("stop must wake the pending open promptly")
        .unwrap();
    assert_eq!(
        *status.borrow(),
        crate::ClientStatus::Running { path: None }
    );
    // Release the gate: the role may now end.
    drop(gate_tx);
    assert!(matches!(
        client.connect_with_path().await,
        Err(SdkError::Closed)
    ));
    timeout(WAIT, status.changed()).await.unwrap().unwrap();
    assert_eq!(*status.borrow(), crate::ClientStatus::Ended);
    let mut client = Arc::try_unwrap(client).unwrap();
    timeout(WAIT, client.wait()).await.unwrap().unwrap();
    assert!(matches!(client.wait().await, Err(SdkError::Closed)));
    timeout(WAIT, transit.close()).await.unwrap().unwrap();
}
