//! Gated serving: the wire status of a refused stream and the lifetime of its budget charge.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{mpsc, oneshot},
};

use super::super::{ForwardError, tests::sessions};
use crate::{
    identity::{Identity, PeerKey},
    network::admission::budget::Budget,
};

/// Gate wire behavior at quota, over the real target path of
/// `Session::serve_gated`: a valid raw OPEN is refused with exactly status 3
/// then EOF, a malformed request still answers 2, the target is never dialed
/// for a refused or malformed open, and a released charge admits a fresh
/// stream that carries exact payload bytes.
#[tokio::test(flavor = "multi_thread")]
async fn gated_target_serve_refuses_3_and_2_at_quota_then_admits_after_release() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let server_peerkey =
            PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes()).unwrap();
        let budget = Budget::new(Some(1)).expect("quota-one budget");
        // The registration and activation must outlive the whole test: the
        // gate's charge account exists only while they are held.
        let registration = budget
            .register(*server_peerkey.as_bytes(), 1)
            .expect("server key registration");
        let _activation = registration.activate().expect("server key activation");
        let gate = super::super::StreamGate::new(budget.clone(), &server_peerkey);
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        const PAYLOAD: [u8; 19] = *b"gate-open-payload-A";
        const PAYLOAD_2: [u8; 19] = *b"gate-open-payload-B";
        let (no_dial_send, no_dial) = oneshot::channel();
        let (refusals_done_send, refusals_done) = oneshot::channel();
        let (second_read_send, second_read) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        // Target side: exactly two connections, with the exact payload bytes;
        // between them, no dial may arrive for the refused/malformed opens.
        let target_io = async {
            let (mut tcp, _) = target.accept().await.unwrap();
            let mut received = [0u8; 19];
            tcp.read_exact(&mut received).await.unwrap();
            assert_eq!(received, PAYLOAD);
            // Probe only after the driver saw every refusal answered.
            refusals_done.await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(200), target.accept())
                    .await
                    .is_err(),
                "the target was dialed for a refused or malformed open"
            );
            tcp.shutdown().await.unwrap();
            no_dial_send.send(()).unwrap();
            let (mut tcp, _) = target.accept().await.unwrap();
            let mut received = [0u8; 19];
            tcp.read_exact(&mut received).await.unwrap();
            assert_eq!(received, PAYLOAD_2);
            second_read_send.send(()).unwrap();
        };
        // Client side: raw opens with exact request/status bytes.
        let driver = async {
            let (mut send, mut recv) = connected.connection.open_bi().await.unwrap();
            send.write_all(&[1]).await.unwrap();
            let mut status = [0];
            recv.read_exact(&mut status).await.unwrap();
            assert_eq!(status, [0], "first open admitted with READY");
            send.write_all(&PAYLOAD).await.unwrap();
            // Quota occupied: a valid OPEN is refused with exactly [3], then EOF.
            let (mut extra, mut extra_recv) = connected.connection.open_bi().await.unwrap();
            extra.write_all(&[1]).await.unwrap();
            let mut status = [0];
            extra_recv.read_exact(&mut status).await.unwrap();
            assert_eq!(status, [3], "valid open at quota is refused with 3");
            assert_eq!(extra_recv.read_to_end(16).await.unwrap().len(), 0);
            drop(extra);
            assert!(matches!(
                connected.open_stream().await,
                Err(ForwardError::LimitReached)
            ));
            // A malformed request at quota still answers [2], then EOF.
            let (mut malformed, mut malformed_recv) = connected.connection.open_bi().await.unwrap();
            malformed.write_all(&[0]).await.unwrap();
            let mut status = [0];
            malformed_recv.read_exact(&mut status).await.unwrap();
            assert_eq!(status, [2], "malformed open answers 2 at any quota");
            assert_eq!(malformed_recv.read_to_end(16).await.unwrap().len(), 0);
            drop(malformed);
            refusals_done_send.send(()).unwrap();
            no_dial.await.unwrap();
            // Release the held charge by ending the admitted stream cleanly.
            send.finish().unwrap();
            drop(recv);
            while budget.total_charges() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // A freshly admitted stream after release carries exact bytes too.
            let (mut send, mut recv) = connected.connection.open_bi().await.unwrap();
            send.write_all(&[1]).await.unwrap();
            let mut status = [0];
            recv.read_exact(&mut status).await.unwrap();
            assert_eq!(status, [0], "open after release is admitted again");
            send.write_all(&PAYLOAD_2).await.unwrap();
            send.finish().unwrap();
            drop(recv);
            // Stopping aborts the pump: wait until the target has the bytes.
            second_read.await.unwrap();
            stop.send(()).unwrap();
        };
        let (report, (), ()) = tokio::join!(
            accepted.serve_gated(gate, address, async {
                stopped.await.unwrap();
            }),
            driver,
            target_io,
        );
        report.expect("gated serving ends cleanly with the session");
        assert_eq!(
            budget.total_charges(),
            0,
            "every charge released after join"
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("gate quota wire-protocol deadline");
}

/// Handler gate: the charge is owned by the `ServiceStream` handed to the
/// handler, so it survives the callback's return and a half-close, keeps
/// `open_stream` refused with the exact typed `LimitReached`, and releases on
/// drop; a refusal never calls the handler.
#[tokio::test(flavor = "multi_thread")]
async fn gated_handler_stream_charges_until_dropped_and_refusal_is_typed() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let server_peerkey =
            PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes()).unwrap();
        let budget = Budget::new(Some(1)).expect("quota-one budget");
        let registration = budget
            .register(*server_peerkey.as_bytes(), 1)
            .expect("server key registration");
        let _activation = registration.activate().expect("server key activation");
        let gate = super::super::StreamGate::new(budget.clone(), &server_peerkey);
        let calls = Arc::new(AtomicUsize::new(0));
        let (tx, mut rx) = mpsc::channel::<super::super::ServiceStream>(1);
        let handler_calls = Arc::clone(&calls);
        let handler = move |_peer: PeerKey, stream: super::super::ServiceStream| {
            let tx = tx.clone();
            let calls = Arc::clone(&handler_calls);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let _ = tx.send(stream).await;
            }
        };
        let (stop, stopped) = oneshot::channel();
        let client_side = async {
            let client_stream = connected.open_stream().await.expect("first open admitted");
            // Take the handler's handle out of the callback via the bounded
            // channel: the callback has returned, the stream is held here.
            let mut held = rx.recv().await.expect("handler delivered the stream");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(budget.total_charges(), 1, "admitted stream is charged");
            held.shutdown().await.expect("half-close the held stream");
            assert_eq!(
                budget.total_charges(),
                1,
                "the charge survives the callback return and the half-close"
            );
            assert!(
                matches!(
                    connected.open_stream().await,
                    Err(ForwardError::LimitReached)
                ),
                "the excess open is refused with the exact typed LimitReached"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "a refusal never invokes the handler"
            );
            drop(held);
            while budget.total_charges() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let reopened = connected.open_stream().await.expect("open after release");
            let _ = rx.recv().await.expect("second handler delivery");
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            drop(reopened);
            drop(client_stream);
            stop.send(()).unwrap();
        };
        let (report, ()) = tokio::join!(
            accepted.serve_streams_gated(gate, handler, async {
                stopped.await.unwrap();
            }),
            client_side
        );
        report.expect("gated handler serving ends cleanly on stop");
        assert_eq!(
            budget.total_charges(),
            0,
            "every charge released after join"
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("handler gate charge-lifecycle deadline");
}
