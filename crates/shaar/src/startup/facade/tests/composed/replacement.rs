use super::*;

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
                REPLACE_SERVER,
                REPLACE_CLIENT,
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
