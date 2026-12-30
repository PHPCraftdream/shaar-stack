//! A relay over a live list: a key that is added is served, a key that is removed is cut.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use shaar_p2p::relay_server::{LiveKeys, Served};
use tokio::sync::watch;

use super::*;

/// The list of an owner: a set of keys and the counter that tells of each change.
struct Contacts {
    keys: Arc<Mutex<HashSet<[u8; 32]>>>,
    changes: watch::Sender<u64>,
}

impl Contacts {
    fn new() -> Self {
        Self {
            keys: Arc::default(),
            changes: watch::Sender::new(0),
        }
    }

    fn served(&self) -> Served {
        let keys = Arc::clone(&self.keys);
        let allows = move |key: &[u8; 32]| keys.lock().unwrap().contains(key);
        Served::Live(LiveKeys::new(allows, self.changes.subscribe()))
    }

    fn change(&self, edit: impl FnOnce(&mut HashSet<[u8; 32]>)) {
        edit(&mut self.keys.lock().unwrap());
        self.changes.send_modify(|count| *count += 1);
    }
}

fn raw(key: &Keypair) -> [u8; 32] {
    let key = key.public().try_into_ed25519().expect("an Ed25519 key");
    key.to_bytes()
}

#[tokio::test(flavor = "current_thread")]
async fn a_live_relay_serves_an_added_key_and_cuts_a_removed_one() {
    let contacts = Contacts::new();
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let a_key = Keypair::generate_ed25519();
    let b_key = Keypair::generate_ed25519();
    let (a_peer, b_peer) = (a_key.public().to_peer_id(), b_key.public().to_peer_id());
    let server = Server::start_serving(relay_key, loopback(), contacts.served(), config(), || {})
        .await
        .expect("a relay without a contact starts");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");

    let early = client(b_key.clone(), vec![a_peer]).await;
    let refused = early.handle.reserve(relay).await;
    assert!(refused.is_err(), "an empty list serves nobody: {refused:?}");
    close_clients(vec![early]).await;
    assert!(server.authenticated_refusals() > 0);

    contacts.change(|keys| {
        keys.insert(raw(&a_key));
        keys.insert(raw(&b_key));
    });
    assert!(server.serves(&a_peer) && server.serves(&b_peer));
    let mut b = client(b_key, vec![a_peer]).await;
    b.handle.reserve(relay).await.expect("an added key");
    let a = client(a_key.clone(), vec![b_peer]).await;
    a.handle.connect_via(b_peer, relay).await.expect("circuit");
    let payload = Datagram::new(b"both are contacts").expect("valid packet");
    a.handle.send(b_peer, payload).await.expect("live circuit");
    let received = wait_packet(&mut b.incoming).await;
    assert_eq!(received.packet.as_bytes(), b"both are contacts");

    contacts.change(|keys| {
        keys.remove(&raw(&a_key));
    });
    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    assert!(!server.serves(&a_peer));
    assert_eq!(
        b.handle.relay_leases().borrow().len(),
        1,
        "the key that stays keeps its reservation"
    );
    close_clients(vec![a]).await;
    let again = client(a_key.clone(), vec![b_peer]).await;
    let refused = again.handle.connect_via(b_peer, relay).await;
    assert!(refused.is_err(), "a removed key is out: {refused:?}");
    close_clients(vec![again]).await;

    contacts.change(|keys| {
        keys.insert(raw(&a_key));
    });
    let back = client(a_key, vec![b_peer]).await;
    back.handle
        .connect_via(b_peer, relay)
        .await
        .expect("a key that comes back");
    let payload = Datagram::new(b"a contact again").expect("valid packet");
    back.handle.send(b_peer, payload).await.expect("circuit");
    let received = wait_packet(&mut b.incoming).await;
    assert_eq!(received.packet.as_bytes(), b"a contact again");

    contacts.change(HashSet::clear);
    wait_no_links(&back.handle).await;
    wait_no_leases(&b.handle).await;
    close_clients(vec![back, b]).await;
    server.stop().await.expect("relay stops");
}
