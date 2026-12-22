use super::*;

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
    Client::builder(identity(client_seed), server.address())
        .server_address(address)
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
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
