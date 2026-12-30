//! The publish gate of composed targets (FLEX-L8d): a source, a target and a
//! contact over one loopback DHT, on which the target's PUT fails and later
//! succeeds.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::time::timeout;

use super::super::{GroupFailure, RotationStage, RotatorError};
use super::loopback::{host_server, started, stop};
use super::*;
use crate::config::{Fallback, PublishAddress};
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::network::ServiceStream;
use crate::startup::facade::tests::composed::local_transit_listener_seed;
use crate::startup::facade::tests::direct::WAIT;
use crate::startup::facade::{Peer, PeerTarget};
use crate::{
    AllowList, ControlError, Network, NetworkSpec, PublicationFailure, RotationNotice,
    RotationPhase, RunningServer, Server, ServerBuilder,
};

const HOME: u16 = 0x120;
const CONTACT: u16 = 0x121;
const NEW: u16 = 0x122;

/// The only DHT node of the case. It answers only while [`Dht::answered`] or
/// [`Dht::serve`] is polled.
struct Dht {
    node: LoopbackPeer,
    /// Whether a PUT of the target's record is rejected now.
    refuse: bool,
    rejected: usize,
    /// The last acknowledged record of the target.
    record: Option<n0_mainline::MutableItem>,
}

impl Dht {
    async fn bind() -> Self {
        Self {
            node: LoopbackPeer::bind().await,
            refuse: false,
            rejected: 0,
            record: None,
        }
    }

    /// Answers every query. Only the target's PUT is ever rejected.
    async fn serve(&mut self) {
        let target = key(NEW);
        loop {
            let (source, transaction, put) = self.node.capture_put().await;
            let of_target = put.key == target.as_bytes();
            if of_target && self.refuse {
                self.rejected += 1;
                self.node.reject(source, &transaction).await;
            } else {
                if of_target {
                    self.record = Some(put.to_mutable_item());
                }
                self.node.acknowledge(source, &transaction).await;
            }
        }
    }

    /// Runs `action` while the node answers.
    async fn answered<T>(&mut self, action: impl Future<Output = T>) -> T {
        timeout(WAIT * 4, async {
            tokio::select! {
                done = action => done,
                () = self.serve() => unreachable!("the node serves until the action ends"),
            }
        })
        .await
        .expect("the action ends in time")
    }
}

fn composed(tag: u16, allowed: u16, dht: &Dht, transit_port: u16) -> ServerBuilder {
    Server::builder(identity(tag))
        .allow(AllowList::new([key(allowed)]).expect("a list"))
        .handler(|_: PeerKey, _: ServiceStream| async {})
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![dht.node.address.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            ygg_listen: None,
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
}

/// The native socket of a composed Server, which binds every interface.
fn at(server: &RunningServer) -> PeerTarget {
    let bound = server.local_addr().expect("a started Server is bound");
    let listening = if bound.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound.port())
    } else {
        bound
    };
    PeerTarget::direct(server.key(), listening)
}

#[tokio::test]
async fn a_composed_target_is_offered_only_once_its_record_is_published() {
    let mut dht = Dht::bind().await;
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(b"l8cT");
    let (transit, transit_port) = local_transit_listener_seed(seed).await;
    let scratch = Scratch::create();
    let script = Arc::new(Script::default());
    let rotator = Rotator::open(scratch.journal(), Arc::clone(&script))
        .await
        .expect("opened");

    let builder = rotator
        .attach(composed(HOME, CONTACT, &dht, transit_port))
        .await
        .expect("attached");
    let home = dht.answered(started(builder)).await;
    script.run(host_server(&home));
    let contact = composed(CONTACT, HOME, &dht, transit_port)
        .build()
        .expect("the Server builds");
    let mut peer = dht
        .answered(Peer::start(contact))
        .await
        .expect("the Peer starts");
    // Paused: only the gate makes it publish.
    dht.refuse = true;
    let builder = composed(NEW, CONTACT, &dht, transit_port).start_paused();
    let new = dht.answered(started(builder)).await;
    script.answer(0, host_server(&new));

    let known = [Contact {
        key: key(CONTACT),
        state: ContactState::Active,
    }];
    let planned = plan_rotation(&RotationRequest {
        source: key(HOME),
        contacts: &known,
        chosen: &[key(CONTACT)],
        grouping: Grouping::PerContact,
        targets: &[RotationTarget::Fresh],
        bounds: RotationBounds::DEFAULT,
    })
    .expect("plan");
    let id = rotator
        .begin(planned, Duration::from_secs(3600))
        .await
        .expect("begun");
    assert_eq!(dht.rejected, 0, "nothing was published before the gate");

    // The first advance resumes a paused target. The second finds it serving,
    // with the failed publication behind it.
    let failed = GroupFailure::Gate(ControlError::Publication(PublicationFailure::Failed));
    for attempt in 1..=2 {
        let outcome = dht.answered(rotator.advance(id)).await;
        assert_eq!(outcome, Err(RotatorError::Targets), "advance {attempt}");
        assert!(
            dht.rejected >= attempt,
            "advance {attempt} tried to publish"
        );
        let held = status(&rotator, id);
        assert_eq!(held.stage, RotationStage::Planned);
        assert_eq!(held.groups[0].failure, Some(failed));
        assert_eq!(progress(&rotator, id), [ContactProgress::Planned]);
        assert_eq!(home.control().rotation(&key(CONTACT)), None);
        let told = dht
            .answered(peer.ask_rotation(at(&home)))
            .await
            .expect("the source answers");
        assert_eq!(told, RotationNotice::NotOffered, "advance {attempt}");
    }

    dht.refuse = false;
    assert_eq!(dht.answered(rotator.advance(id)).await, Ok(()));
    let record = dht.record.take().expect("the target's record was stored");
    assert_eq!(progress(&rotator, id), [ContactProgress::Offered]);
    let (offer, phase) = home
        .control()
        .rotation(&key(CONTACT))
        .expect("offered on the source");
    assert_eq!(offer.target, new.key());
    assert_eq!(phase, RotationPhase::Offered);

    let told = dht
        .answered(peer.ask_rotation(at(&home)))
        .await
        .expect("the source answers");
    let RotationNotice::Offered(rotation) = told else {
        panic!("expected an offer: {told:?}");
    };
    assert_eq!(rotation.target(), new.key());
    // The contact has the new key only: the target is found by its stored record.
    timeout(WAIT * 4, async {
        tokio::select! {
            accepted = peer.accept_rotation(
                &rotation,
                at(&home),
                PeerTarget::by_key(new.key()),
            ) => accepted,
            () = dht.node.serve_record(&record) => {
                unreachable!("the record is served until the answer arrives")
            }
        }
    })
    .await
    .expect("accepting resolves in time")
    .expect("the move is accepted");
    assert_eq!(
        home.control().rotation(&key(CONTACT)),
        Some((offer, RotationPhase::Moved))
    );
    assert_eq!(progress(&rotator, id), [ContactProgress::Moved]);

    peer.request_stop();
    dht.answered(timeout(WAIT, peer.wait()))
        .await
        .expect("the joined stop resolves in time")
        .expect("the joined stop is clean");
    for server in [home, new] {
        dht.answered(stop(server)).await;
    }
    rotator.close().await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
}
