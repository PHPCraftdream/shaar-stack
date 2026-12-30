use super::*;

#[path = "../relay_expiry/codec.rs"]
mod hop_codec;

use futures::StreamExt;
use hop_codec::{Hop, HopCodec};
use libp2p::{
    Multiaddr, Swarm, Transport,
    core::{muxing::StreamMuxerBox, upgrade},
    multiaddr::Protocol,
    noise, request_response as rpc,
    swarm::SwarmEvent,
    tcp, yamux,
};

const WAIT: Duration = Duration::from_secs(10);

fn transport(key: &Keypair) -> libp2p::core::transport::Boxed<(PeerId, StreamMuxerBox)> {
    tcp::tokio::Transport::new(tcp::Config::default().nodelay(true))
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(key).expect("Noise key"))
        .multiplex(yamux::Config::default())
        .timeout(Duration::from_secs(5))
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed()
}

fn behaviour() -> rpc::Behaviour<HopCodec> {
    rpc::Behaviour::with_codec(
        HopCodec,
        [(
            libp2p::relay::HOP_PROTOCOL_NAME,
            rpc::ProtocolSupport::Outbound,
        )],
        rpc::Config::default()
            .with_request_timeout(Duration::from_secs(8))
            .with_max_concurrent_streams(1),
    )
}

async fn reserve_once(
    client: &mut Swarm<rpc::Behaviour<HopCodec>>,
    server: PeerId,
    address: Multiaddr,
) -> Result<Hop, String> {
    client
        .dial(address)
        .map_err(|error| format!("dial request: {error}"))?;
    tokio::time::timeout(WAIT, async {
        let mut request = None;
        loop {
            match client.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. }
                    if peer_id == server && request.is_none() =>
                {
                    request = Some(client.behaviour_mut().send_request(
                        &server,
                        Hop {
                            kind: Some(0),
                            ..Hop::default()
                        },
                    ));
                }
                SwarmEvent::Behaviour(rpc::Event::Message {
                    peer,
                    message:
                        rpc::Message::Response {
                            request_id,
                            response,
                        },
                    ..
                }) if peer == server && Some(request_id) == request => return Ok(response),
                SwarmEvent::Behaviour(rpc::Event::OutboundFailure { peer, error, .. })
                    if peer == server =>
                {
                    return Err(format!("HOP request failed: {error}"));
                }
                SwarmEvent::ConnectionClosed { peer_id, cause, .. } if peer_id == server => {
                    return Err(format!(
                        "relay connection closed before HOP response: {cause:?}"
                    ));
                }
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| {
        format!(
            "HOP response deadline; peer={server}; connected={}",
            client.is_connected(&server)
        )
    })?
}

fn relay_address(peer: PeerId, address: SocketAddr) -> Multiaddr {
    let mut result = Multiaddr::empty();
    match address.ip() {
        std::net::IpAddr::V4(ip) => result.push(Protocol::Ip4(ip)),
        std::net::IpAddr::V6(ip) => result.push(Protocol::Ip6(ip)),
    }
    result.push(Protocol::Tcp(address.port()));
    result.push(Protocol::P2p(peer));
    result
}

#[tokio::test(flavor = "current_thread")]
async fn unrenewed_reservation_expires_and_releases_slot_while_original_socket_is_held() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let first_key = Keypair::generate_ed25519();
    let blocked_key = Keypair::generate_ed25519();
    let fresh_key = Keypair::generate_ed25519();
    let first_peer = first_key.public().to_peer_id();
    let blocked_peer = blocked_key.public().to_peer_id();
    let fresh_peer = fresh_key.public().to_peer_id();
    let server = Server::start(
        relay_key,
        loopback(),
        [first_peer, blocked_peer, fresh_peer],
        Config {
            max_reservations: 1,
            reservation_duration: Duration::from_secs(5),
            ..config()
        },
        || {},
    )
    .await
    .expect("production relay server starts");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay address");
    let address = relay_address(relay_peer, server.address());
    let mut first = Swarm::new(
        transport(&first_key),
        behaviour(),
        first_peer,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(30)),
    );
    let blocked = client(blocked_key, vec![]).await;

    let initial = reserve_once(&mut first, relay_peer, address)
        .await
        .unwrap_or_else(|error| panic!("first raw HOP reservation: {error}"));
    let reservation_started = tokio::time::Instant::now();
    assert_eq!(
        initial.status,
        Some(100),
        "first reservation response: {initial:?}"
    );
    assert!(
        first.is_connected(&relay_peer),
        "original first socket connected to relay"
    );

    let fresh = tokio::time::timeout(Duration::from_secs(20), async {
        let operation = async {
            let denied = blocked.handle.reserve(relay).await;
            assert!(
                denied.is_err(),
                "competing client unexpectedly obtained occupied reservation: {denied:?}; leases={:?}",
                blocked.handle.relay_leases().borrow()
            );
            let fresh = client(fresh_key, vec![]).await;
            tokio::time::sleep_until(
                reservation_started + Duration::from_secs(5) + Duration::from_millis(300),
            )
            .await;
            let reused = fresh.handle.reserve(relay).await;
            assert!(
                reused.is_ok(),
                "fresh client could not reuse expired reservation slot: {reused:?}; leases={:?}",
                fresh.handle.relay_leases().borrow()
            );
            fresh
        };
        tokio::pin!(operation);
        loop {
            tokio::select! {
                biased;
                event = first.select_next_some() => {
                    match event {
                        SwarmEvent::ConnectionClosed { peer_id, cause, .. }
                            if peer_id == relay_peer =>
                        {
                            panic!("original reservation connection closed before reclamation: {cause:?}");
                        }
                        SwarmEvent::ConnectionEstablished { peer_id, .. }
                            if peer_id == relay_peer =>
                        {
                            panic!("original reservation connection unexpectedly re-established");
                        }
                        _ => assert!(
                            first.is_connected(&relay_peer),
                            "original reservation connection is no longer connected"
                        ),
                    }
                },
                fresh = &mut operation => break fresh,
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("reservation expiry and reclamation deadline"));
    assert!(
        first.is_connected(&relay_peer),
        "original nonrenewing HOP connection remains connected after reclamation"
    );

    drop(first);
    server
        .stop()
        .await
        .expect("joined production relay shutdown");
    close_clients(vec![blocked, fresh]).await;
}
