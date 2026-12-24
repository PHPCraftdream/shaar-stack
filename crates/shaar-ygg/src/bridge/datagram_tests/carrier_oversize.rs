//! The carrier endpoint drops a datagram that does not fit its buffer instead of failing.

use std::io::{self, IoSliceMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use iroh::endpoint::transports::{CustomTransport, RecvInfo};
use tokio::time::{sleep, timeout};

use crate::test_support::{BUDGET, poll_until, start_dialer, start_listener};
use crate::{DatagramSender, YggBridge, YggCarrier};

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Sends until the bridge has queued `total` datagrams; extras of a full queue are dropped.
async fn queue(bridge: &YggBridge, sender: &DatagramSender, bytes: &[u8], total: u64) {
    timeout(BUDGET, async {
        while bridge.queued_datagrams() < total {
            sender.send(bytes, BUDGET).await.expect("carrier send");
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("queued datagrams deadline");
}

#[tokio::test]
async fn oversize_datagrams_of_one_peer_do_not_end_the_endpoint_for_another() {
    let (listener, port) = start_listener(0xB1).await;
    let flood = start_dialer(0xB2, port).await;
    let good = start_dialer(0xB3, port).await;
    let (flood_key, good_key) = (flood.public_key(), good.public_key());
    let bridge = YggBridge::new(listener, [flood_key, good_key]);
    let key = bridge.public_key();
    let flood = YggBridge::new(flood, [key]);
    let good = YggBridge::new(good, [key]);
    let flood_cap = flood.open_datagrams(key, BUDGET).await.unwrap();
    let good_cap = good.open_datagrams(key, BUDGET).await.unwrap();
    for (remote, remote_key) in [(&flood, flood_key), (&good, good_key)] {
        remote.probe(key, BUDGET).await.unwrap();
        bridge.probe(remote_key, BUDGET).await.unwrap();
    }
    // The flooding peer is polled first.
    let (carrier, mut pump) = YggCarrier::attach(&bridge, key, &[flood_key, good_key], BUDGET)
        .await
        .unwrap();
    let mut endpoint = carrier.bind().unwrap();
    queue(&bridge, &flood_cap.sender(), &[0; 9], 16).await;
    // Sent once: a repeat could queue a second copy and spoil the drain below.
    good_cap.sender().send(b"good", BUDGET).await.unwrap();
    poll_until("good datagram queued", || bridge.queued_datagrams() == 17).await;
    let before = bridge.dropped_datagrams();

    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    let mut bytes = [0; 8];
    let mut bufs = [IoSliceMut::new(&mut bytes)];
    let mut metas = [noq_udp::RecvMeta::default()];
    let mut infos = [RecvInfo::default()];
    assert!(matches!(
        endpoint.poll_recv(&mut cx, &mut bufs, &mut metas, &mut infos),
        Poll::Ready(Ok(1))
    ));
    assert_eq!(&bufs[0][..metas[0].len], b"good");
    // The rest of the queue is dropped one per call, each call asking to be polled again.
    let mut calls = 0;
    loop {
        let woken = wakes.0.load(Ordering::SeqCst);
        assert!(
            endpoint
                .poll_recv(&mut cx, &mut bufs, &mut metas, &mut infos)
                .is_pending()
        );
        if wakes.0.load(Ordering::SeqCst) == woken {
            break;
        }
        calls += 1;
        assert!(calls <= 16, "the queue never drained");
    }
    assert!(bridge.dropped_datagrams() >= before + 16);
    // A real close is still an error.
    bridge.close().await.unwrap();
    assert!(matches!(
        endpoint.poll_recv(&mut cx, &mut bufs, &mut metas, &mut infos),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe
    ));
    drop(endpoint);
    pump.close().await.unwrap();
    flood.close().await.unwrap();
    good.close().await.unwrap();
}
