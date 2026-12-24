//! The bounds of a peer queue, the batch of one receive poll and the line of a drop.

use std::io::IoSliceMut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::task::{Context, Poll, Waker};

use iroh::endpoint::transports::{CustomTransport, RecvInfo};
use tokio::sync::oneshot;

use super::super::datagrams::{QueueReceiver, Register, Registry, count_drop, queue};
use crate::test_support::{BUDGET, poll_until, start_dialer, start_listener};
use crate::{DATAGRAM_QUEUE_BYTES, DATAGRAM_QUEUE_CAPACITY, YggBridge, YggCarrier};

fn admit(registry: &mut Registry, peer: u8) -> QueueReceiver {
    let (sender, receiver) = queue();
    let (reply, mut answer) = oneshot::channel();
    registry.register(
        Register {
            peer: [peer; 32],
            live: Arc::new(AtomicBool::new(true)),
            sender,
            reply,
            control: false,
        },
        false,
    );
    assert_eq!(answer.try_recv(), Ok(Ok(())));
    receiver
}

/// A datagram of `len` bytes that carries its number.
fn numbered(number: u16, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    bytes
}

#[test]
fn a_burst_of_100_datagrams_of_one_peer_arrives_whole_and_in_order() {
    let mut registry = Registry::default();
    let mut receiver = admit(&mut registry, 1);
    for number in 0..100 {
        assert!(registry.deliver(&[1; 32], &numbered(number, 1280)));
    }
    for number in 0..100 {
        assert_eq!(receiver.try_recv(), Ok(numbered(number, 1280)));
    }
    assert!(receiver.try_recv().is_err());
}

#[test]
fn a_flood_stops_at_the_byte_bound_and_another_peer_keeps_its_share() {
    const LEN: usize = 1280;
    let fits = DATAGRAM_QUEUE_BYTES / LEN;
    assert!(
        fits < DATAGRAM_QUEUE_CAPACITY,
        "bytes bind before the count"
    );
    let mut registry = Registry::default();
    let mut flooded = admit(&mut registry, 1);
    let _other = admit(&mut registry, 2);
    let datagram = [0x5A; LEN];
    let accepted = (0..1000)
        .filter(|_| registry.deliver(&[1; 32], &datagram))
        .count();
    assert_eq!(accepted, fits);
    for _ in 0..100 {
        assert!(registry.deliver(&[2; 32], &datagram));
    }
    // A consumed datagram gives its bytes back, once.
    assert!(flooded.try_recv().is_ok());
    assert!(registry.deliver(&[1; 32], &datagram));
    assert!(!registry.deliver(&[1; 32], &datagram));
}

#[test]
fn each_drop_line_is_printed_once() {
    let dropped = AtomicU64::new(0);
    let lines: Vec<String> = (0..9).filter_map(|_| count_drop(&dropped)).collect();
    let expected = [1, 2, 4, 8].map(|total| format!("shaar: ygg receive dropped total={total}"));
    assert_eq!(lines, expected);
}

#[tokio::test]
async fn one_poll_fills_the_batch_taking_the_peers_in_turn() {
    let (listener, port) = start_listener(0x81).await;
    let first = start_dialer(0x82, port).await;
    let second = start_dialer(0x83, port).await;
    let (first_key, second_key) = (first.public_key(), second.public_key());
    let bridge = YggBridge::new(listener, [first_key, second_key]);
    let key = bridge.public_key();
    let first = YggBridge::new(first, [key]);
    let second = YggBridge::new(second, [key]);
    let first_cap = first.open_datagrams(key, BUDGET).await.unwrap();
    let second_cap = second.open_datagrams(key, BUDGET).await.unwrap();
    for (remote, remote_key) in [(&first, first_key), (&second, second_key)] {
        remote.probe(key, BUDGET).await.unwrap();
        bridge.probe(remote_key, BUDGET).await.unwrap();
    }
    let (carrier, mut pump) = YggCarrier::attach(&bridge, key, &[first_key, second_key], BUDGET)
        .await
        .unwrap();
    let mut endpoint = carrier.bind().unwrap();
    let mut queued = 0;
    for (sender, base) in [(first_cap.sender(), 0_u8), (second_cap.sender(), 10)] {
        for index in 0..3 {
            sender.send(&[base + index], BUDGET).await.unwrap();
            queued += 1;
            poll_until("datagram queued", || bridge.queued_datagrams() == queued).await;
        }
    }

    // The batch size is 1 on some targets; the order is the same for every size.
    let room = noq_udp::BATCH_SIZE.min(8);
    let mut storage = [[0_u8; 8]; 8];
    let mut bufs: Vec<IoSliceMut<'_>> = storage
        .iter_mut()
        .take(room)
        .map(|bytes| IoSliceMut::new(bytes))
        .collect();
    let mut metas = vec![noq_udp::RecvMeta::default(); room];
    let mut infos: Vec<RecvInfo> = (0..room).map(|_| RecvInfo::default()).collect();
    let mut cx = Context::from_waker(Waker::noop());
    let mut seen = Vec::new();
    while seen.len() < 6 {
        let left = 6 - seen.len();
        let Poll::Ready(Ok(count)) = endpoint.poll_recv(&mut cx, &mut bufs, &mut metas, &mut infos)
        else {
            panic!("queued datagrams are ready");
        };
        assert_eq!(count, room.min(left), "the batch is filled");
        for (buf, meta) in bufs.iter().zip(&metas).take(count) {
            assert_eq!(meta.len, 1);
            seen.push(buf[0]);
        }
    }
    assert_eq!(seen, [0, 10, 1, 11, 2, 12]);

    drop(endpoint);
    pump.close().await.unwrap();
    bridge.close().await.unwrap();
    first.close().await.unwrap();
    second.close().await.unwrap();
}
