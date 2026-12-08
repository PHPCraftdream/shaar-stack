use super::super::tests::{sessions, tcp_pair};
use crate::{
    identity::{Identity, PeerKey},
    network::admission::budget::{Activation, Budget, Registration},
};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn setup() -> (Budget, super::super::StreamGate, Registration, Activation) {
    let key = PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes()).unwrap();
    let budget = Budget::new(Some(2)).unwrap();
    let registration = budget.register(*key.as_bytes(), 1).unwrap();
    let activation = registration.activate().unwrap();
    let gate = super::super::StreamGate::new(budget.clone(), &key)
        .with_slow_policy(1, std::num::NonZeroU64::new(100_000).unwrap());
    (budget, gate, registration, activation)
}

async fn wait_charges(budget: &Budget, expected: u32) {
    while budget.total_charges() != u64::from(expected) {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn target_slow_stream_payloads_hard_refusal_and_charge_cleanup() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let (budget, gate, _registration, _activation) = setup();
        let key = *PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes())
            .unwrap()
            .as_bytes();
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let first_payload = vec![0x51; 9000];
        let second_payload = vec![0xa7; 9000];
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (first_held, first_held_rx) = tokio::sync::oneshot::channel();
        let (release_first, release_first_rx) = tokio::sync::oneshot::channel();
        let (second_held, second_held_rx) = tokio::sync::oneshot::channel();
        let (release_second, release_second_rx) = tokio::sync::oneshot::channel();
        let target_task = async {
            let (mut first, _) = target.accept().await.unwrap();
            let mut got = vec![0; first_payload.len()];
            first.read_exact(&mut got).await.unwrap();
            assert_eq!(got, first_payload);
            first_held.send(()).unwrap();
            let (mut second, _) = target.accept().await.unwrap();
            let mut got = vec![0; second_payload.len()];
            second.read_exact(&mut got).await.unwrap();
            assert_eq!(got, second_payload);
            let mut eof = Vec::new();
            second.read_to_end(&mut eof).await.unwrap();
            assert!(eof.is_empty());
            second.write_all(&second_payload).await.unwrap();
            second_held.send(()).unwrap();
            release_second_rx.await.unwrap();
            second.shutdown().await.unwrap();
            drop(second);
            release_first_rx.await.unwrap();
            let mut eof = Vec::new();
            first.read_to_end(&mut eof).await.unwrap();
            assert!(eof.is_empty());
            first.write_all(&first_payload).await.unwrap();
            first.shutdown().await.unwrap();
            drop(first);
        };
        let client_task = async {
            let (mut local_first, bridge_first) = tcp_pair().await;
            let first_exchange = async {
                let first_io = async {
                    local_first.write_all(&first_payload).await.unwrap();
                    local_first.shutdown().await.unwrap();
                    let mut got = vec![0; first_payload.len()];
                    local_first.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, first_payload);
                };
                let (forward_result, ()) = tokio::join!(connected.forward(bridge_first), first_io,);
                forward_result
            };
            let second_control = async {
                wait_charges(&budget, 1).await;
                assert_eq!(budget.charges(key), Some(1));
                first_held_rx.await.unwrap();
                let (mut local_second, bridge_second) = tcp_pair().await;
                let second_forward = connected.forward(bridge_second);
                let second_io = async {
                    local_second.write_all(&second_payload).await.unwrap();
                    local_second.shutdown().await.unwrap();
                    let mut got = vec![0; second_payload.len()];
                    local_second.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, second_payload);
                };
                let hard_refusal = async {
                    wait_charges(&budget, 2).await;
                    assert_eq!(
                        budget.charges(key),
                        Some(2),
                        "second admission overlaps first",
                    );
                    let (mut excess, mut excess_recv) =
                        connected.connection.open_bi().await.unwrap();
                    excess.write_all(&[1]).await.unwrap();
                    let mut status = [0];
                    excess_recv.read_exact(&mut status).await.unwrap();
                    assert_eq!(status, [3]);
                    assert!(excess_recv.read_to_end(16).await.unwrap().is_empty());
                    drop(excess);
                    second_held_rx.await.unwrap();
                    release_first.send(()).unwrap();
                    release_second.send(()).unwrap();
                };
                let (forward_result, (), ()) =
                    tokio::join!(second_forward, second_io, hard_refusal);
                forward_result.unwrap();
                wait_charges(&budget, 0).await;
                assert_eq!(budget.charges(key), Some(0));
                assert_eq!(budget.total_charges(), 0);
                stop.send(()).unwrap();
            };
            let (first_result, ()) = tokio::join!(first_exchange, second_control);
            first_result.unwrap();
        };
        let (report, (), ()) = tokio::join!(
            accepted.serve_gated(gate, address, async { stopped.await.unwrap() }),
            client_task,
            target_task,
        );
        report.unwrap();
        assert_eq!(budget.charges(key), Some(0));
        assert_eq!(budget.total_charges(), 0);
        tokio::join!(server.close(), client.close());
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn handler_slow_stream_keeps_reverse_response_after_forward_half_close() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let (budget, gate, _registration, _activation) = setup();
        let key = *PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes())
            .unwrap()
            .as_bytes();
        let first_payload = vec![0x62; 9000];
        let second_payload = vec![0xb8; 9000];
        let first_handler_payload = first_payload.clone();
        let second_handler_payload = second_payload.clone();
        let (first_read_tx, first_read_rx) = tokio::sync::oneshot::channel();
        let first_read_tx = Arc::new(tokio::sync::Mutex::new(Some(first_read_tx)));
        let release_first = Arc::new(tokio::sync::Semaphore::new(0));
        let release_second = Arc::new(tokio::sync::Semaphore::new(0));
        let handler_release_first = Arc::clone(&release_first);
        let handler_release_second = Arc::clone(&release_second);
        let handler = move |_peer: PeerKey, mut stream: super::super::ServiceStream| {
            let first_payload = first_handler_payload.clone();
            let second_payload = second_handler_payload.clone();
            let first_read_tx = Arc::clone(&first_read_tx);
            let release_first = Arc::clone(&handler_release_first);
            let release_second = Arc::clone(&handler_release_second);
            async move {
                let mut got = vec![0; first_payload.len()];
                stream.read_exact(&mut got).await.unwrap();
                let is_first = got == first_payload;
                assert!(is_first || got == second_payload);
                if is_first {
                    first_read_tx.lock().await.take().unwrap().send(()).unwrap();
                    release_first.acquire().await.unwrap().forget();
                }
                stream.write_all(&got).await.unwrap();
                stream.shutdown().await.unwrap();
                if !is_first {
                    release_second.acquire().await.unwrap().forget();
                }
            }
        };
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let client_task = async {
            let mut first = connected.open_stream().await.unwrap();
            wait_charges(&budget, 1).await;
            assert_eq!(budget.charges(key), Some(1));
            first.write_all(&first_payload).await.unwrap();
            first.shutdown().await.unwrap();
            first_read_rx.await.unwrap();
            let mut second = connected.open_stream().await.unwrap();
            wait_charges(&budget, 2).await;
            assert_eq!(
                budget.charges(key),
                Some(2),
                "second handler admission overlaps held first",
            );
            second.write_all(&second_payload).await.unwrap();
            second.shutdown().await.unwrap();
            let (mut excess, mut excess_recv) = connected.connection.open_bi().await.unwrap();
            excess.write_all(&[1]).await.unwrap();
            let mut status = [0];
            excess_recv.read_exact(&mut status).await.unwrap();
            assert_eq!(status, [3]);
            assert!(excess_recv.read_to_end(16).await.unwrap().is_empty());
            drop(excess);
            release_first.add_permits(1);
            release_second.add_permits(1);
            let mut first_response = vec![0; first_payload.len()];
            first.read_exact(&mut first_response).await.unwrap();
            assert_eq!(first_response, first_payload);
            let mut second_response = vec![0; second_payload.len()];
            second.read_exact(&mut second_response).await.unwrap();
            assert_eq!(second_response, second_payload);
            let mut eof = [0];
            assert_eq!(first.read(&mut eof).await.unwrap(), 0);
            assert_eq!(second.read(&mut eof).await.unwrap(), 0);
            drop(first);
            drop(second);
            wait_charges(&budget, 0).await;
            assert_eq!(budget.charges(key), Some(0));
            assert_eq!(budget.total_charges(), 0);
            stop.send(()).unwrap();
        };
        let (report, ()) = tokio::join!(
            accepted.serve_streams_gated(gate, handler, async { stopped.await.unwrap() }),
            client_task,
        );
        report.unwrap();
        assert_eq!(budget.charges(key), Some(0));
        assert_eq!(budget.total_charges(), 0);
        tokio::join!(server.close(), client.close());
    })
    .await
    .unwrap();
}
