//! The node and the relay of a running Server follow its contact list.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use shaar_p2p::{Carrier, CarrierHandle, RelayAddr};
use shaar_ygg::{LinkWatch, LinksUp, YggConfig, YggTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use crate::Identity;
use crate::config::{Fallback, PublishAddress};
use crate::network::ServiceStream;
use crate::startup::facade::tests::direct::{WAIT, exchange};
use crate::startup::facade::{
    AllowList, Client, KeyAccess, ListenerState, Network, NetworkSpec, PeerKey, RelayService,
    RunningServer, Server, SessionClose,
};

/// Room for the pause of the core between two dials after a few refusals.
const REDIAL: Duration = Duration::from_secs(30);
/// Longer than the first redial of a refused device and than the flush of a removal.
const QUIET: Duration = Duration::from_secs(4);

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

/// A Server that is a node; its bootstrap socket only has to exist.
struct Node {
    server: RunningServer,
    port: u16,
    _bootstrap: UdpSocket,
}

impl Node {
    async fn start(
        allowed: &[PeerKey],
        listen_keys: Option<Vec<String>>,
        relay: Option<RelayService>,
    ) -> Self {
        let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
        let free = TcpListener::bind(loopback()).await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let mut builder = Server::builder(Identity::generate())
            .allow(AllowList::new(allowed.iter().copied()).unwrap())
            .handler(|_peer, mut stream: ServiceStream| async move {
                let mut request = Vec::new();
                if stream.read_to_end(&mut request).await.is_ok() {
                    let _ = stream.write_all(&request).await;
                    let _ = stream.shutdown().await;
                }
            })
            .network(Network::Custom(NetworkSpec {
                bootstrap: vec![bootstrap.local_addr().unwrap().to_string()],
                ygg_listen: Some(vec![format!("tcp://{}:{port}", Ipv4Addr::LOCALHOST)]),
                ygg_listen_keys: listen_keys,
                ..NetworkSpec::default()
            }))
            .fallback(Fallback::Signal)
            .publish_address(PublishAddress::Off);
        if let Some(relay) = relay {
            builder = builder.relay(relay);
        }
        let server = timeout(WAIT, builder.build().unwrap().start())
            .await
            .expect("the start resolves")
            .expect("the Server starts");
        Self {
            server,
            port,
            _bootstrap: bootstrap,
        }
    }

    /// The Yggdrasil side of a device that dials this node alone.
    async fn device(&self, seed: [u8; 32]) -> (YggTransport, LinkWatch) {
        let device = YggTransport::start(YggConfig {
            seed,
            listen: Vec::new(),
            peers: vec![format!("tcp://{}:{}", Ipv4Addr::LOCALHOST, self.port)],
            allowed_public_keys: Vec::new(),
            group_password: None,
        })
        .await
        .expect("the device starts");
        let watch = device.link_watch();
        (device, watch)
    }

    async fn stop(self) {
        timeout(WAIT, self.server.shutdown())
            .await
            .expect("the shutdown resolves")
            .expect("the Server stops");
    }
}

async fn links(watch: &LinkWatch) -> LinksUp {
    timeout(REDIAL, watch.next(LinksUp::default()))
        .await
        .expect("the device links to the node")
}

async fn loses(watch: &LinkWatch, up: LinksUp) {
    timeout(WAIT, watch.next(up))
        .await
        .expect("the link to the node ends");
}

async fn stays(watch: &LinkWatch, seen: LinksUp, what: &str) {
    assert!(timeout(QUIET, watch.next(seen)).await.is_err(), "{what}");
}

fn seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"live");
    seed
}

fn key(seed: [u8; 32]) -> PeerKey {
    PeerKey::of(&Identity::from_seed(seed))
}

#[tokio::test]
async fn the_node_links_a_key_that_is_added_and_drops_one_that_is_removed_or_refused() {
    let (first, second) = (seed(0x11), seed(0x12));
    let node = Node::start(&[key(first)], None, None).await;
    let control = node.server.control();
    let states = control.node();
    assert_eq!(states.borrow().yggdrasil, ListenerState::Listening);
    assert_eq!(states.borrow().relay, ListenerState::Off);
    let (first_device, first_watch) = node.device(first).await;
    let up = links(&first_watch).await;
    let (second_device, second_watch) = node.device(second).await;
    stays(&second_watch, LinksUp::default(), "a stranger has no link").await;

    control.allow_key(key(second)).unwrap();
    let second_up = links(&second_watch).await;
    control
        .remove_key(key(first), SessionClose::CloseLive)
        .unwrap();
    loses(&first_watch, up).await;
    stays(&first_watch, LinksUp::default(), "a removed key is out").await;
    control.pause_contact(key(second)).unwrap();
    stays(&second_watch, second_up, "a pause ends no link").await;
    control.set_access(key(second), KeyAccess::Refused).unwrap();
    loses(&second_watch, second_up).await;

    // Nobody is left: an empty list admits nobody, and a key that comes back is served again.
    control
        .remove_key(key(second), SessionClose::CloseLive)
        .unwrap();
    stays(&second_watch, LinksUp::default(), "an empty list").await;
    control.allow_key(key(second)).unwrap();
    links(&second_watch).await;
    drop((first_watch, second_watch));
    first_device.close().await.unwrap();
    second_device.close().await.unwrap();
    node.stop().await;
    assert_eq!(states.borrow().yggdrasil, ListenerState::Ended);
}

/// The session can run over the very link that the removal would end.
#[tokio::test]
async fn a_session_kept_by_a_removal_keeps_the_link_of_its_key_until_it_ends() {
    let kept = seed(0x21);
    let node = Node::start(&[key(kept)], None, None).await;
    let (device, watch) = node.device(kept).await;
    let up = links(&watch).await;
    let port = node.server.local_addr().unwrap().port();
    let client = Client::builder(Identity::from_seed(kept), node.server.key())
        .server_address(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    assert_eq!(exchange(&client, b"before").await, b"before");

    let control = node.server.control();
    control
        .remove_key(key(kept), SessionClose::KeepLive)
        .unwrap();
    stays(&watch, up, "the kept session keeps the link").await;
    assert_eq!(exchange(&client, b"after").await, b"after");
    client.shutdown().await.unwrap();
    loses(&watch, up).await;
    stays(&watch, LinksUp::default(), "the key is out").await;
    drop(watch);
    device.close().await.unwrap();
    node.stop().await;
}

#[tokio::test]
async fn named_listener_keys_do_not_follow_the_contact_list() {
    let (named, contact) = (seed(0x31), seed(0x32));
    let hex = |byte: &u8| format!("{byte:02x}");
    let listed = Some(vec![key(named).as_bytes().iter().map(hex).collect()]);
    let node = Node::start(&[key(named), key(contact)], listed, None).await;
    let control = node.server.control();
    let (named_device, named_watch) = node.device(named).await;
    let up = links(&named_watch).await;
    let (contact_device, contact_watch) = node.device(contact).await;
    control
        .remove_key(key(named), SessionClose::CloseLive)
        .unwrap();
    stays(&named_watch, up, "a named key stays").await;
    stays(&contact_watch, LinksUp::default(), "a contact is not named").await;
    drop((named_watch, contact_watch));
    named_device.close().await.unwrap();
    contact_device.close().await.unwrap();
    node.stop().await;
}

async fn carrier(identity: &Identity) -> (CarrierHandle, tokio::task::JoinHandle<()>) {
    let key = identity.signaling_key().unwrap();
    let (owner, handle, incoming) = Carrier::bind(key, loopback(), Vec::new()).unwrap();
    let task = tokio::spawn(async move {
        // The carrier ends with the receiver of its packets.
        let _incoming = incoming;
        let _ = owner.run(std::future::pending()).await;
    });
    handle.local_addr().await.expect("the carrier listens");
    (handle, task)
}

#[tokio::test]
async fn the_relay_of_a_server_serves_an_added_key_and_cuts_a_removed_one() {
    let (kept, added) = (seed(0x41), seed(0x42));
    let relay = RelayService::new(Identity::generate(), loopback());
    let node = Node::start(&[key(kept)], None, Some(relay)).await;
    let control = node.server.control();
    let status = node.server.relay().expect("the relay listens").clone();
    let relay = RelayAddr::new(status.id.parse().unwrap(), status.address).unwrap();
    let identity = Identity::from_seed(added);

    let (stranger, task) = carrier(&identity).await;
    let refused = timeout(WAIT, stranger.reserve(relay)).await.unwrap();
    assert!(refused.is_err(), "a stranger gets no place");
    let alive = stranger.local_addr().await;
    assert!(alive.is_ok(), "the relay refused, not a dead carrier");
    task.abort();
    let _ = task.await;

    control.allow_key(key(added)).unwrap();
    assert!(status.serves(key(added)) && status.serves(key(kept)));
    let (contact, task) = carrier(&identity).await;
    timeout(WAIT, contact.reserve(relay))
        .await
        .unwrap()
        .expect("an added key gets a place");
    let mut leases = contact.relay_leases();
    control
        .remove_key(key(added), SessionClose::CloseLive)
        .unwrap();
    timeout(WAIT, leases.wait_for(|leases| leases.is_empty()))
        .await
        .expect("the removed key loses its place")
        .expect("the carrier runs");
    assert!(!status.serves(key(added)) && status.serves(key(kept)));
    task.abort();
    let _ = task.await;
    node.stop().await;
}
