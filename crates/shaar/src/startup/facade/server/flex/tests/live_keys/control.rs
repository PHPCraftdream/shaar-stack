//! FLEX-L4a facade integration tests: the control channel on a running
//! Server. The Direct Server admits and serves one control connection per
//! Active allowlisted contact outside the payload handler and the TCP target,
//! a paused Server refuses it, key changes close or keep an open control
//! connection, the shutdown drains it, and the composed Server serves and
//! drains it the same way.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::net::TcpListener;

use super::*;

// The client-side control exchange and wire types are `cfg(test)` re-exports
// of the network crate; `exchange` from the Direct fixtures is the payload
// client helper, so the raw one is imported under a distinct name here.
use crate::network::exchange as raw_exchange;
use crate::network::{Acceptance, Answer, Endpoint, Limits, Request};

/// The native address a client dials: the Server's bound address with a
/// wildcard IP normalized to loopback (the composed default bind is `0.0.0.0`).
fn normalized(server: &RunningServer) -> SocketAddr {
    let address = server
        .local_addr()
        .expect("a started Server has a native address");
    if address.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    }
}

/// One bounded control exchange against a running Server over the control ALPN.
async fn control_request(
    server: &RunningServer,
    server_key: PeerKey,
    client: &Endpoint,
    request: &Request,
) -> Result<Answer, NetworkError> {
    // A Server holds the slot of an answered connection until it sees it closed, and
    // closes a contact that comes back sooner for capacity. Wait for the slot here.
    wait_controls(server.control().cell.allowlist(), 0).await;
    timeout(
        WAIT,
        raw_exchange(
            client.raw_endpoint(),
            server_key,
            iroh::TransportAddr::Ip(normalized(server)),
            request,
        ),
    )
    .await
    .expect("the control exchange completes in time")
}

/// Dials the Server's control ALPN directly and returns the accepted
/// connection: the raw path a facade-less peer takes.
async fn open_control_connection(
    server: &RunningServer,
    server_key: PeerKey,
    client: &Endpoint,
) -> iroh::endpoint::Connection {
    let remote = iroh::EndpointAddr::from_parts(
        server_key.to_iroh(),
        [iroh::TransportAddr::Ip(normalized(server))],
    );
    let dial = timeout(
        WAIT,
        client.raw_endpoint().connect_with_opts(
            remote,
            crate::network::CONTROL_ALPN,
            Default::default(),
        ),
    )
    .await
    .expect("the control dial resolves in time")
    .expect("the control dial is accepted");
    timeout(WAIT, dial)
        .await
        .expect("the control handshake completes in time")
        .expect("the control handshake is accepted")
}

/// One raw AskProof request on an open control connection: write the frame,
/// finish the send side and read the whole answer.
async fn raw_ask(connection: &iroh::endpoint::Connection) -> Vec<u8> {
    let (mut send, mut recv) = timeout(WAIT, connection.open_bi())
        .await
        .expect("the request stream opens in time")
        .expect("the request stream opens");
    send.write_all(&[0, 4, 1, 1, 0, 0])
        .await
        .expect("the request frame is written");
    send.finish().expect("the send side finishes");
    timeout(WAIT, recv.read_to_end(4096))
        .await
        .expect("the answer arrives in time")
        .expect("the answer is read")
}

/// Waits (bounded) until the live table holds `wanted` registered control
/// connections.
async fn wait_controls(table: &Allowlist, wanted: usize) {
    timeout(WAIT, async {
        loop {
            if table.live_control_count() == wanted {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the control registration count reaches the expected value in time");
}

/// Whether the close reason is an application close with `code`.
fn is_code(reason: &iroh::endpoint::ConnectionError, code: u32) -> bool {
    matches!(
        reason,
        iroh::endpoint::ConnectionError::ApplicationClosed(close)
            if close.error_code == iroh::endpoint::VarInt::from_u32(code)
    )
}

/// Binds a throwaway raw client endpoint for the control channel.
async fn control_client(identity: &Identity) -> Endpoint {
    timeout(
        WAIT,
        Endpoint::bind(
            identity,
            loopback(),
            Allowlist::new(&[]).expect("the empty allowlist is valid"),
            Limits::new(1).expect("the client limits are valid"),
        ),
    )
    .await
    .expect("the client endpoint binds in time")
    .expect("the client endpoint binds")
}

#[tokio::test]
async fn direct_control_serves_outside_handler_and_pause_refuses_it() {
    let server_identity = live_identity(0x61);
    let server_key = PeerKey::of(&server_identity);
    let client_identity = live_identity(0x62);
    let client_key = PeerKey::of(&client_identity);
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_server(
        server_identity,
        AllowList::new([client_key]).expect("the test allowlist is valid"),
        Arc::clone(&calls),
    )
    .await;
    let control = server.control();
    let table = control.cell.allowlist();
    let client = control_client(&client_identity).await;

    assert_eq!(
        control_request(&server, server_key, &client, &Request::AskProof).await,
        Ok(Answer::NoRotation),
        "the running Server serves the control exchange"
    );
    assert_eq!(
        control_request(
            &server,
            server_key,
            &client,
            &Request::Accept(Acceptance {
                rotation_id: [0x11; 16],
                new: [0x22; 32],
                signature: [0x33; 64],
            }),
        )
        .await,
        Ok(Answer::Stale),
        "an acceptance is answered with the L4a stale reply"
    );
    wait_controls(table, 0).await;
    assert_eq!(
        table.live_session_count(),
        0,
        "the control channel opens no session"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the handler was not reached"
    );

    timeout(WAIT, control.pause())
        .await
        .expect("the pause resolves in time")
        .expect("the pause succeeds");
    assert!(
        matches!(
            control_request(&server, server_key, &client, &Request::AskProof).await,
            Err(NetworkError::AccessDenied)
        ),
        "a paused Server refuses the control channel with AccessDenied"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(table.live_session_count(), 0);
    assert_eq!(
        table.live_control_count(),
        0,
        "a refused control is not registered"
    );

    timeout(WAIT, control.resume())
        .await
        .expect("the resume resolves in time")
        .expect("the resume succeeds");
    assert_eq!(
        control_request(&server, server_key, &client, &Request::AskProof).await,
        Ok(Answer::NoRotation),
        "the resumed Server serves the control channel again"
    );
    wait_controls(table, 0).await;

    timeout(WAIT, client.close())
        .await
        .expect("the client endpoint closes in time");
    clean_shutdown(server).await;
}

#[tokio::test]
async fn direct_control_never_reaches_a_tcp_target() {
    let server_identity = live_identity(0x63);
    let server_key = PeerKey::of(&server_identity);
    let client_identity = live_identity(0x64);
    let client_key = PeerKey::of(&client_identity);
    let listener = TcpListener::bind(loopback())
        .await
        .expect("the target listener binds");
    let target = listener.local_addr().expect("the target address resolves");
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    let target_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    let server = timeout(
        WAIT,
        Server::builder(server_identity)
            .allow(AllowList::new([client_key]).expect("the test allowlist is valid"))
            .bind(loopback())
            .forward_to(target)
            .build()
            .expect("the forwarding test Server builds")
            .start(),
    )
    .await
    .expect("the forwarding Server starts in time")
    .expect("the forwarding Server starts");
    let control = server.control();
    let table = control.cell.allowlist();
    let client = control_client(&client_identity).await;

    assert_eq!(
        control_request(&server, server_key, &client, &Request::AskProof).await,
        Ok(Answer::NoRotation),
        "the forwarding Server still serves the control exchange"
    );
    assert_eq!(
        control_request(
            &server,
            server_key,
            &client,
            &Request::Accept(Acceptance {
                rotation_id: [0x11; 16],
                new: [0x22; 32],
                signature: [0x33; 64],
            }),
        )
        .await,
        Ok(Answer::Stale)
    );
    tokio::task::yield_now().await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "the control channel opened no target connection"
    );
    assert_eq!(table.live_session_count(), 0);

    target_task.abort();
    timeout(WAIT, client.close())
        .await
        .expect("the client endpoint closes in time");
    clean_shutdown(server).await;
}

#[tokio::test]
async fn remove_refuse_and_active_noop_close_or_keep_an_open_control_connection() {
    let server_identity = live_identity(0x65);
    let server_key = PeerKey::of(&server_identity);
    let client_identity = live_identity(0x66);
    let client_key = PeerKey::of(&client_identity);
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_server(
        server_identity,
        AllowList::new([client_key]).expect("the test allowlist is valid"),
        Arc::clone(&calls),
    )
    .await;
    let control = server.control();
    let table = control.cell.allowlist();
    let client = control_client(&client_identity).await;

    // (a) A hard removal closes the open control connection with the
    // access-denied code.
    let connection = open_control_connection(&server, server_key, &client).await;
    wait_controls(table, 1).await;
    control
        .remove_key(client_key, SessionClose::CloseLive)
        .expect("the removal succeeds");
    wait_controls(table, 0).await;
    let reason = timeout(WAIT, connection.closed())
        .await
        .expect("the client observes the close in time");
    assert!(
        is_code(&reason, 1),
        "the removal closes the control connection with code 1: {reason:?}"
    );
    drop(connection);

    // (b) A re-added key admits a second connection; refusing it closes it too.
    control
        .allow_key(client_key)
        .expect("the allow re-adds the key");
    let connection = open_control_connection(&server, server_key, &client).await;
    wait_controls(table, 1).await;
    control
        .set_access(client_key, KeyAccess::Refused)
        .expect("the refuse succeeds");
    wait_controls(table, 0).await;
    let reason = timeout(WAIT, connection.closed())
        .await
        .expect("the client observes the close in time");
    assert!(
        is_code(&reason, 1),
        "the refusal closes the control connection with code 1: {reason:?}"
    );
    drop(connection);

    // (c) An Active no-op keeps the connection open and serving.
    control
        .set_access(client_key, KeyAccess::Active)
        .expect("the reopen succeeds");
    let connection = open_control_connection(&server, server_key, &client).await;
    wait_controls(table, 1).await;
    control
        .set_access(client_key, KeyAccess::Active)
        .expect("the Active no-op succeeds");
    let answer = raw_ask(&connection).await;
    assert_eq!(
        answer,
        [0, 4, 1, 0, 0, 0],
        "the connection stayed open and serving after the Active no-op"
    );
    drop(connection);
    wait_controls(table, 0).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the handler was not reached"
    );
    assert_eq!(table.live_session_count(), 0);

    timeout(WAIT, client.close())
        .await
        .expect("the client endpoint closes in time");
    clean_shutdown(server).await;
}

#[tokio::test]
async fn shutdown_closes_and_joins_an_open_control_connection() {
    let server_identity = live_identity(0x67);
    let server_key = PeerKey::of(&server_identity);
    let client_identity = live_identity(0x68);
    let client_key = PeerKey::of(&client_identity);
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_server(
        server_identity,
        AllowList::new([client_key]).expect("the test allowlist is valid"),
        Arc::clone(&calls),
    )
    .await;
    let control = server.control();
    let table = control.cell.allowlist();
    let client = control_client(&client_identity).await;

    let connection = open_control_connection(&server, server_key, &client).await;
    wait_controls(table, 1).await;
    clean_shutdown(server).await;
    let reason = timeout(WAIT, connection.closed())
        .await
        .expect("the client observes the close in time");
    assert!(
        is_code(&reason, 0),
        "the stop closes the control connection with the clean code: {reason:?}"
    );
    assert_eq!(
        table.live_control_count(),
        0,
        "the shutdown released the control registration"
    );
    drop(connection);
    timeout(WAIT, client.close())
        .await
        .expect("the client endpoint closes in time");
}

#[tokio::test]
async fn composed_control_serves_and_shutdown_joins_it() {
    use crate::native_discovery::runtime::owner::LoopbackPeer;
    use crate::startup::facade::tests::composed::local_transit_listener_seed;

    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(pause_transit_seed(0x71)).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let builder = composed_server(
        composed_identity(0x70),
        &[composed_key(0x72)],
        bootstrap_address,
        transit_port,
        Arc::clone(&calls),
    );
    let (server, _addresses, _sequence) = start_composed_recording(builder, &mut bootstrap).await;
    let control = server.control();
    let table = control.cell.allowlist();
    let server_key = server.address();
    let client = control_client(&composed_identity(0x72)).await;

    assert_eq!(
        control_request(&server, server_key, &client, &Request::AskProof).await,
        Ok(Answer::NoRotation),
        "the composed Server serves the control exchange"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the handler was not reached"
    );
    assert_eq!(table.live_session_count(), 0);
    wait_controls(table, 0).await;

    let connection = open_control_connection(&server, server_key, &client).await;
    wait_controls(table, 1).await;
    clean_shutdown(server).await;
    let reason = timeout(WAIT, connection.closed())
        .await
        .expect("the client observes the close in time");
    assert!(
        is_code(&reason, 0),
        "the composed shutdown closes the control connection with the clean code: {reason:?}"
    );
    assert_eq!(
        table.live_control_count(),
        0,
        "the composed shutdown released the control registration"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(connection);

    timeout(WAIT, client.close())
        .await
        .expect("the client endpoint closes in time");
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}
