//! Listeners that ask a live list: who may link, and which links are ended.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Mutex;

use ed25519_dalek::SigningKey;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use yggdrasil::version::Metadata;

use super::proof::{inbound_count, prove};
use super::*;

/// Room for the pause of the core between two dials after a few refusals.
const REDIAL: Duration = Duration::from_secs(30);

type List = Arc<Mutex<HashSet<[u8; 32]>>>;

async fn gated_listener(seed: [u8; 32], list: &List) -> (YggTransport, u16) {
    for _ in 0..50 {
        let port = reserve_port();
        let wanted = config(seed, vec![loopback_uri("tcp", port)], vec![]);
        let list = Arc::clone(list);
        let admits = move |key: &[u8; 32]| list.lock().unwrap().contains(key);
        let transport = YggTransport::start_gated_listen(wanted, admits)
            .await
            .expect("the node starts");
        if !transport.listen_failed() {
            return (transport, port);
        }
        transport.close().await.expect("the node closes");
        sleep(STEP).await;
    }
    panic!("no reserved loopback port could be bound");
}

async fn close_removed(listener: &YggTransport, list: &List) {
    let list = Arc::clone(list);
    let keep = move |key: &[u8; 32]| list.lock().unwrap().contains(key);
    listener.link_watch().close_inbound(keep).await;
}

#[tokio::test]
async fn a_gated_listener_links_an_added_key_and_ends_the_link_of_a_removed_one() {
    let list = List::default();
    let (listener, port) = gated_listener([0xE1; 32], &list).await;
    let start = |seed| {
        let uri = loopback_uri("tcp", port);
        YggTransport::start(config(seed, vec![], vec![uri]))
    };
    let other = start([0xE3; 32]).await.expect("the other device starts");
    let others = other.link_watch();
    // The first dials are refused three times from this address: that is no reason to ban it.
    sleep(Duration::from_secs(8)).await;
    assert_eq!(others.up().await.count(), 0, "an empty list links nobody");
    assert_eq!(inbound_count(&listener, other.public_key()).await, 0);

    list.lock().unwrap().insert(other.public_key());
    timeout(REDIAL, others.next(LinksUp::default()))
        .await
        .expect("the added key links");
    let device = start([0xE2; 32]).await.expect("the device starts");
    let watch = device.link_watch();
    list.lock().unwrap().insert(device.public_key());
    let up = timeout(REDIAL, watch.next(LinksUp::default()))
        .await
        .expect("the second added key links");
    wait_for_path(&device, &listener).await;

    list.lock().unwrap().remove(&device.public_key());
    close_removed(&listener, &list).await;
    timeout(BUDGET, watch.next(up))
        .await
        .expect("the link of the removed key ends");
    wait_for_inbound(&listener, device.public_key(), 0).await;
    let back = timeout(Duration::from_secs(4), watch.next(LinksUp::default())).await;
    assert!(back.is_err(), "a removed key links no more");
    assert_eq!(others.up().await.count(), 1, "the other link stays");

    list.lock().unwrap().insert(device.public_key());
    timeout(REDIAL, watch.next(LinksUp::default()))
        .await
        .expect("a key that comes back links again");
    wait_for_path(&device, &listener).await;
    drop((watch, others));
    for transport in [&device, &other, &listener] {
        transport.close().await.expect("close");
    }
}

/// Between the metadata and the proof there is no link that a removal could end.
#[tokio::test]
async fn a_key_removed_during_its_proof_gets_no_link() {
    let list = List::default();
    let device = SigningKey::from_bytes(&[0xE4; 32]);
    let key = device.verifying_key().to_bytes();
    list.lock().unwrap().insert(key);
    let (listener, port) = gated_listener([0xE5; 32], &list).await;
    let mut raw = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("the raw peer connects");
    read_metadata_bounded(&mut raw).await.expect("metadata");
    tokio::io::AsyncWriteExt::write_all(&mut raw, &Metadata::new(key, 0).encode(&device, b""))
        .await
        .expect("metadata leaves");
    // The core has admitted the metadata once it asks for the proof.
    let mut first = [0; 1];
    let asks = raw.peek(&mut first);
    timeout(BUDGET, asks)
        .await
        .expect("the core asks")
        .expect("a readable stream");
    list.lock().unwrap().clear();
    close_removed(&listener, &list).await;
    prove(&mut raw, &device, listener.public_key())
        .await
        .expect("the proof leaves");
    let mut rest = Vec::new();
    // A reset ends it as well as an end of the stream.
    let _ = timeout(Duration::from_secs(3), raw.read_to_end(&mut rest))
        .await
        .expect("the connection ends");
    assert_eq!(inbound_count(&listener, key).await, 0);
    listener.close().await.expect("listener closes");
}
