//! What is written to a peer before the session with it stands arrives whole, and so do the
//! answers: a QUIC handshake begins with two datagrams and gets several back.

use std::time::SystemTime;

use tokio::time::{Instant, timeout};

use super::*;

const FLIGHT: [&[u8]; 2] = [b"first half", b"second half"];
const ANSWERS: [&[u8]; 3] = [b"answer 1", b"answer 2", b"answer 3"];
/// Far above a loopback exchange, below the second that a stale request costs.
const PROMPT: Duration = Duration::from_millis(700);

/// Everything that arrives until `count` datagrams are here or the time is over.
async fn arrivals(at: &YggTransport, count: usize, until: Instant) -> Vec<Vec<u8>> {
    let mut buffer = vec![0_u8; at.mtu() + 1];
    let mut got = Vec::new();
    while got.len() < count {
        match tokio::time::timeout_at(until, at.recv(&mut buffer)).await {
            Ok(Ok((length, _))) => got.push(buffer[..length].to_vec()),
            _ => break,
        }
    }
    got
}

/// Turns red if a second payload takes the place of the first while the session is set up, or if
/// it makes the two ends disagree about their keys, which drops the answers.
#[tokio::test]
async fn the_first_flight_to_a_cold_peer_and_its_answers_arrive_at_once() {
    for round in 0..3_u8 {
        let (listener, port) = start_listener([0xB0 + round; 32]).await;
        let uri = format!("tcp://127.0.0.1:{port}");
        let dialer = YggTransport::start(config([0xC0 + round; 32], vec![], vec![uri]))
            .await
            .expect("dialer starts");
        timeout(BUDGET, dialer.link_watch().next(LinksUp::default()))
            .await
            .expect("the link comes up");
        // Requests are compared in whole seconds: the exchange stays within one.
        let into = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("a clock after 1970")
            .subsec_millis();
        tokio::time::sleep(Duration::from_millis(u64::from(1_020 - into))).await;

        let (to, back) = (listener.public_key(), dialer.public_key());
        let until = Instant::now() + PROMPT;
        for half in FLIGHT {
            dialer.send_to(&to, half).await.expect("the flight leaves");
        }
        let flight = arrivals(&listener, FLIGHT.len(), until).await;
        for answer in ANSWERS {
            listener
                .send_to(&back, answer)
                .await
                .expect("an answer leaves");
        }
        let answers = arrivals(&dialer, ANSWERS.len(), until).await;
        assert!(
            flight == FLIGHT && answers == ANSWERS,
            "round {round}: flight={} of 2, answers={} of 3",
            flight.len(),
            answers.len()
        );
        listener.close().await.expect("listener closes");
        dialer.close().await.expect("dialer closes");
    }
}

/// Turns red if a long burst before the session loses its beginning or comes out of order. What
/// does not fit into the bounded wait is lost, as any datagram can be.
#[tokio::test]
async fn a_long_burst_to_a_cold_peer_keeps_its_beginning_and_its_order() {
    let (listener, port) = start_listener([0xB8; 32]).await;
    let uri = format!("tcp://127.0.0.1:{port}");
    let dialer = YggTransport::start(config([0xC8; 32], vec![], vec![uri]))
        .await
        .expect("dialer starts");
    timeout(BUDGET, dialer.link_watch().next(LinksUp::default()))
        .await
        .expect("the link comes up");
    let to = listener.public_key();
    for number in 0..64_u8 {
        dialer.send_to(&to, &[number]).await.expect("a write");
    }
    let got = arrivals(&listener, 64, Instant::now() + PROMPT).await;
    let order: Vec<u8> = got.iter().map(|payload| payload[0]).collect();
    assert_eq!(order.first(), Some(&0), "the first one is kept: {order:?}");
    assert!(order.is_sorted(), "in the order of the writes: {order:?}");
    listener.close().await.expect("listener closes");
    dialer.close().await.expect("dialer closes");
}
