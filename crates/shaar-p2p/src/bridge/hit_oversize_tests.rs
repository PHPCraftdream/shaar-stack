//! A datagram longer than the receive buffer (2048 bytes in `receive`) is lost, never an error:
//! Windows fails the receive, Unix cuts the datagram.

use std::time::Duration;

use super::hit_tests::{never, receive, socket};
use super::*;

const OVERSIZE: [u8; 2100] = [7; 2100];
const WINDOW: Duration = Duration::from_secs(5);

#[tokio::test(flavor = "current_thread")]
async fn oversize_datagrams_of_a_stranger_do_not_fail_the_receive() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    let (stranger, _) = socket().await;
    handle.attach(mine, peer_addr, never).unwrap();
    for _ in 0..16 {
        stranger.send_to(&OVERSIZE, mine_addr).await.unwrap();
    }
    peer.send_to(b"the good one", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, WINDOW).await,
        [b"the good one".to_vec()]
    );
    let counts = handle.counts();
    assert_eq!((counts.received, counts.dropped), (1, 16), "{counts:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn oversize_datagrams_of_the_hit_peer_do_not_fail_the_receive() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    handle.attach(mine, peer_addr, never).unwrap();
    for _ in 0..16 {
        peer.send_to(&OVERSIZE, mine_addr).await.unwrap();
    }
    peer.send_to(b"the good one", mine_addr).await.unwrap();
    let mut cut = 0;
    loop {
        let batch = receive(&mut bound, WINDOW).await;
        assert!(!batch.is_empty(), "the good datagram never came");
        if batch.iter().any(|bytes| bytes == b"the good one") {
            break;
        }
        assert!(batch.iter().all(|bytes| bytes.len() == 2048));
        cut += batch.len();
    }
    // Windows drops them here; elsewhere QUIC gets them cut and discards them.
    let dropped = if cfg!(windows) { 16 } else { 0 };
    assert_eq!(handle.counts().dropped, dropped);
    if cfg!(windows) {
        assert_eq!(cut, 0);
    }
}
