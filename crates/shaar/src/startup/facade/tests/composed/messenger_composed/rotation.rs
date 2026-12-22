//! A rotation asked and accepted by key: a composed Peer's control requests go
//! through its live Server's native stack, and no lane is built for them.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::time::timeout;

use super::super::messenger::{WAIT, key, marked, stop, transit_seed};
use super::start_recording;
use crate::config::{Fallback, PublishAddress};
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::network::ServiceStream;
use crate::startup::facade::server::flex::rotation::desk::unix_now;
use crate::startup::facade::{AllowList, Network, NetworkSpec, Peer, PeerKey, PeerTarget, Server};
use crate::{RotationNotice, RotationOffer, RotationPhase};

/// A composed Server that admits `allowed` and counts the confirmations of its hook.
fn server(
    tag: u8,
    allowed: PeerKey,
    bootstrap: SocketAddrV4,
    transit_port: u16,
    confirmed: Arc<AtomicUsize>,
) -> Server {
    Server::builder(marked(tag))
        .allow(AllowList::new([allowed]).expect("the test allowlist is valid"))
        .handler(|_: PeerKey, _: ServiceStream| async {})
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
        .rotation_confirm(move |_: PeerKey, _: RotationOffer| {
            confirmed.fetch_add(1, Ordering::SeqCst);
            std::future::ready(true)
        })
        .build()
        .expect("the composed test Server builds")
}

#[tokio::test]
async fn a_composed_peer_asks_and_accepts_by_key_without_a_lane() {
    const ME: u8 = 110;
    const OLD: u8 = 111;
    const TARGET: u8 = 112;
    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(15)).await;
    let confirmed = Arc::new(AtomicUsize::new(0));
    let old_server = server(
        OLD,
        key(ME),
        bootstrap_address,
        transit_port,
        Arc::clone(&confirmed),
    );
    let (mut old, old_item, _) = start_recording(old_server, &mut bootstrap).await;
    let target_server = server(
        TARGET,
        key(ME),
        bootstrap_address,
        transit_port,
        Arc::default(),
    );
    let (mut target, target_item, _) = start_recording(target_server, &mut bootstrap).await;
    let my_server = server(
        ME,
        key(OLD),
        bootstrap_address,
        transit_port,
        Arc::default(),
    );
    let mut me = timeout(WAIT, Peer::start(my_server))
        .await
        .expect("the composed contact starts in time")
        .expect("the composed contact starts");
    let offer = RotationOffer {
        rotation_id: [1; 16],
        target: key(TARGET),
        window_end: unix_now() + 600,
    };
    let control = old.server_control();
    control.offer_rotation(key(ME), offer).expect("offered");

    let notice = timeout(WAIT * 4, async {
        tokio::select! {
            notice = me.ask_rotation(PeerTarget::by_key(key(OLD))) => notice,
            _ = bootstrap.serve_record(&old_item) => {
                unreachable!("the record responder serves until the answer arrives")
            }
        }
    })
    .await
    .expect("asking by key resolves in time")
    .expect("the old address answers");
    let rotation = match notice {
        RotationNotice::Offered(rotation) => rotation,
        other => panic!("expected an offer: {other:?}"),
    };

    // The old address is dialed where it listens, the target by its key alone.
    let bound = old.local_addr().expect("a started Server is bound");
    let listening = if bound.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound.port())
    } else {
        bound
    };
    timeout(WAIT * 4, async {
        tokio::select! {
            accepted = me.accept_rotation(
                &rotation,
                PeerTarget::direct(key(OLD), listening),
                PeerTarget::by_key(key(TARGET)),
            ) => accepted,
            _ = bootstrap.serve_record(&target_item) => {
                unreachable!("the record responder serves until the answer arrives")
            }
        }
    })
    .await
    .expect("accepting resolves in time")
    .expect("the move is accepted");
    assert_eq!(confirmed.load(Ordering::SeqCst), 1);
    assert_eq!(
        control.rotation(&key(ME)),
        Some((offer, RotationPhase::Moved))
    );
    assert_eq!(me.destination_count(), 0);
    assert_eq!(me.attach_count(), Some(0));

    stop(&mut me).await;
    stop(&mut old).await;
    stop(&mut target).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}
