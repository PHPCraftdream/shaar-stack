//! Gated release: every stream ending returns its charge to zero and frees
//! its service slot, a slot-blocked open waits silently instead of receiving
//! a false budget refusal, and serving ends cleanly on stop, panic, reset
//! and session close.

use std::{
    sync::Arc,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Semaphore, mpsc, oneshot},
};

use futures::future::try_join_all;
use iroh::endpoint::VarInt;

use super::super::{ForwardError, ServiceStream, StreamGate, tests::sessions};
use crate::{
    identity::{Identity, PeerKey},
    network::{
        Session,
        admission::budget::{Activation, Budget, Registration},
    },
};

/// The served session's Server identity key (seed 71, as in `sessions`).
fn server_key() -> PeerKey {
    PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes()).unwrap()
}

/// A budget capped at `total` with the server key registered and active.
/// The registration and activation handles must outlive the whole test: the
/// gate's charge account exists only while they are held.
fn gated_budget(total: u32) -> (Budget, Registration, Activation) {
    let key = server_key();
    let budget = Budget::new(Some(total)).expect("positive total");
    let registration = budget.register(*key.as_bytes(), 1).expect("registration");
    let activation = registration.activate().expect("activation");
    (budget, registration, activation)
}

/// Waits until the live-charge state settles at `expected` charges for the
/// server key. This observes release, never timing: the caller's outer test
/// timeout bounds the wait.
async fn wait_total(budget: &Budget, key: &[u8; 32], expected: u32) {
    loop {
        if budget.total_charges() == u64::from(expected) && budget.charges(*key) == Some(expected) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// One raw valid OPEN on the client connection.
async fn raw_open(session: &Session) -> (iroh::endpoint::SendStream, iroh::endpoint::RecvStream) {
    let (mut send, recv) = session.connection.open_bi().await.unwrap();
    send.write_all(&[1]).await.unwrap();
    (send, recv)
}

/// Asserts an exact one-byte status on a raw stream.
async fn status(recv: &mut iroh::endpoint::RecvStream) -> u8 {
    let mut byte = [0];
    recv.read_exact(&mut byte).await.unwrap();
    byte[0]
}

/// Acceptance (4): budget total 2 admits two simultaneous target streams
/// with exact distinct payloads; the third valid OPEN is refused with exactly
/// status 3 then EOF and the handler path reports the typed `LimitReached`;
/// drop/reset, half-close+target close and full close each release the charge
/// and admit a fresh stream carrying its exact payload.
#[tokio::test(flavor = "multi_thread")]
async fn quota_two_admits_two_then_three_distinct_endings_release_and_readmit() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let key = *server_key().as_bytes();
        let (budget, _registration, _activation) = gated_budget(2);
        let gate = StreamGate::new(budget.clone(), &server_key());
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        const A: [u8; 19] = *b"gate-two-payload-A0";
        const B: [u8; 19] = *b"gate-two-payload-B0";
        const C: [u8; 19] = *b"gate-two-payload-C0";
        const D: [u8; 19] = *b"gate-two-payload-D0";
        const E: [u8; 19] = *b"gate-two-payload-E0";
        let (stop, stopped) = oneshot::channel();
        let (a_read_send, a_read) = oneshot::channel();
        // Exactly five target connections with exact payloads, each ended by
        // the client-driven mode of its phase.
        let target_io = async {
            // A: payload, then the client reset ends the pump.
            let (mut tcp, _) = target.accept().await.unwrap();
            let mut got = [0u8; 19];
            tcp.read_exact(&mut got).await.unwrap();
            assert_eq!(got, A);
            a_read_send.send(()).unwrap();
            let mut rest = Vec::new();
            let _ = tcp.read_to_end(&mut rest).await;
            // B: payload, clean client half-close, then the target closes.
            let (mut tcp, _) = target.accept().await.unwrap();
            tcp.read_exact(&mut got).await.unwrap();
            assert_eq!(got, B);
            let mut rest = Vec::new();
            tcp.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty(), "clean half-close reaches the target");
            tcp.shutdown().await.unwrap();
            // C, D, E: payload, EOF, target close.
            for expected in [C, D, E] {
                let (mut tcp, _) = target.accept().await.unwrap();
                tcp.read_exact(&mut got).await.unwrap();
                assert_eq!(got, expected);
                let mut rest = Vec::new();
                tcp.read_to_end(&mut rest).await.unwrap();
                assert!(rest.is_empty());
                tcp.shutdown().await.unwrap();
            }
        };
        let driver = async {
            // Two simultaneous admissions with exact distinct payloads.
            let (mut send_a, mut recv_a) = raw_open(&connected).await;
            assert_eq!(status(&mut recv_a).await, 0, "first READY");
            let (mut send_b, mut recv_b) = raw_open(&connected).await;
            assert_eq!(status(&mut recv_b).await, 0, "second READY");
            assert_eq!(budget.total_charges(), 2);
            send_a.write_all(&A).await.unwrap();
            send_b.write_all(&B).await.unwrap();
            // Third valid open at quota: exactly [3] then EOF.
            let (third, mut third_recv) = raw_open(&connected).await;
            assert_eq!(status(&mut third_recv).await, 3, "quota refusal");
            assert_eq!(third_recv.read_to_end(16).await.unwrap().len(), 0);
            drop(third);
            // Handler path: the typed refusal.
            assert!(matches!(
                connected.open_stream().await,
                Err(ForwardError::LimitReached)
            ));
            // Ending 1: a real client reset, after the target has read A (a reset
            // discards unread bytes).
            a_read.await.unwrap();
            send_a.reset(VarInt::from_u32(9)).unwrap();
            let _ = recv_a.stop(VarInt::from_u32(9));
            wait_total(&budget, &key, 1).await;
            let (mut send_c, mut recv_c) = raw_open(&connected).await;
            assert_eq!(status(&mut recv_c).await, 0, "admitted after reset");
            send_c.write_all(&C).await.unwrap();
            // Ending 2: client half-close, then the target close.
            send_b.finish().unwrap();
            drop(recv_b);
            wait_total(&budget, &key, 1).await;
            let (mut send_d, mut recv_d) = raw_open(&connected).await;
            assert_eq!(status(&mut recv_d).await, 0, "admitted after half-close");
            send_d.write_all(&D).await.unwrap();
            // Ending 3: full close of C.
            send_c.finish().unwrap();
            recv_c.read_to_end(16).await.unwrap();
            wait_total(&budget, &key, 1).await;
            let (mut send_e, mut recv_e) = raw_open(&connected).await;
            assert_eq!(status(&mut recv_e).await, 0, "admitted after full close");
            send_e.write_all(&E).await.unwrap();
            // End the last two streams, then stop exactly once.
            send_d.finish().unwrap();
            drop(recv_d);
            send_e.finish().unwrap();
            recv_e.read_to_end(16).await.unwrap();
            wait_total(&budget, &key, 0).await;
            stop.send(()).unwrap();
        };
        let (report, (), ()) = tokio::join!(
            accepted.serve_gated(gate, address, async {
                stopped.await.unwrap();
            }),
            driver,
            target_io,
        );
        report.expect("gated serving ends cleanly on stop");
        assert_eq!(budget.total_charges(), 0, "no charge survives the join");
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("quota-two release/readmit deadline");
}

/// Acceptance (6, first half): a failed target connect after admission
/// answers exactly `TARGET_FAILED` (1) then EOF, returns the key charge to
/// `Some(0)` and keeps the slot reusable; a client reset during running
/// service releases its charge; the stop signal ends the serving loop with a
/// joined serve return.
#[tokio::test(flavor = "multi_thread")]
async fn target_failure_and_client_reset_release_charges_and_stop_joins() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let key = *server_key().as_bytes();
        let (budget, _registration, _activation) = gated_budget(2);
        let gate = StreamGate::new(budget.clone(), &server_key());
        // A bound-but-never-listened loopback socket (project precedent in
        // `tests.rs`): connect fails after the charge, with no reliance on an
        // external port. The socket stays alive for the failure attempt.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dead = reserved.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let client_side = async {
            let (send, mut recv) = raw_open(&connected).await;
            assert_eq!(
                status(&mut recv).await,
                1,
                "failed target connect answers TARGET_FAILED"
            );
            assert_eq!(recv.read_to_end(16).await.unwrap().len(), 0);
            drop(send);
            // The [1] status and FIN can arrive before the aborted setup future
            // drops its charge, so release is awaited, never assumed.
            wait_total(&budget, &key, 0).await;
            assert_eq!(budget.charges(key), Some(0), "charge back to zero");
            // The slot is reusable on the SAME serve: a second OPEN to the
            // same dead target also fails, proving the worker slot freed.
            let (send2, mut recv2) = raw_open(&connected).await;
            assert_eq!(status(&mut recv2).await, 1, "second failure after release");
            assert_eq!(recv2.read_to_end(16).await.unwrap().len(), 0);
            drop(send2);
            wait_total(&budget, &key, 0).await;
            stop.send(()).unwrap();
        };
        let (report, ()) = tokio::join!(
            accepted.serve_gated(gate, dead, async {
                stopped.await.unwrap();
            }),
            client_side
        );
        let report = report.expect("joined serve return after the failure");
        assert_eq!(
            (report.completed, report.failed, report.cancelled),
            (0, 2, 0),
            "two failed target connects on the same serve"
        );
        // The first session ended with its serve loop; the second phase needs
        // a fresh session pair on the same budget account.
        tokio::join!(server.close(), client.close());
        let (server2, client2, mut accepted2, connected2) = sessions().await;
        // Second gated phase over a live target: the slot is reusable.
        let gate = StreamGate::new(budget.clone(), &server_key());
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        const PAYLOAD: [u8; 11] = *b"reset-pyld1";
        let (stop, stopped) = oneshot::channel();
        let (payload_read_send, payload_read) = oneshot::channel();
        let service = async {
            let (mut tcp, _) = target.accept().await.unwrap();
            let mut got = [0u8; 11];
            tcp.read_exact(&mut got).await.unwrap();
            assert_eq!(got, PAYLOAD);
            payload_read_send.send(()).unwrap();
            let mut rest = Vec::new();
            let _ = tcp.read_to_end(&mut rest).await;
        };
        let client_side = async {
            let (mut send, mut recv) = raw_open(&connected2).await;
            assert_eq!(status(&mut recv).await, 0, "slot reused after failure");
            send.write_all(&PAYLOAD).await.unwrap();
            // Reset during running service, after the target has the payload.
            payload_read.await.unwrap();
            send.reset(VarInt::from_u32(9)).unwrap();
            let _ = recv.stop(VarInt::from_u32(9));
            wait_total(&budget, &key, 0).await;
            stop.send(()).unwrap();
        };
        let (report, (), ()) = tokio::join!(
            accepted2.serve_gated(gate, address, async {
                stopped.await.unwrap();
            }),
            client_side,
            service,
        );
        let report = report.expect("joined serve return after the reset");
        assert_eq!(report.completed, 0);
        assert_eq!(report.failed, 1, "the reset stream is a counted failure");
        assert_eq!(report.cancelled, 0);
        assert_eq!(budget.total_charges(), 0);
        assert_eq!(
            budget.charges(key),
            Some(0),
            "reset path released the per-key charge"
        );
        tokio::join!(server2.close(), client2.close());
    })
    .await
    .expect("target-failure/reset/stop deadline");
}

/// Acceptance (6, second half): a panicking handler is one counted failure
/// and never ends the session; a session close while streams run ends the
/// serve loop cleanly and leaves no charge.
// One thread on purpose: the handler's charge is released while the panic unwinds, a few
// instructions BEFORE the worker task completes. On a multi-thread runtime the test could see
// the released charge, send `stop`, and win against that last stretch of the worker (a loaded
// runner made it lose the verdict: failed 0). On one thread the worker's poll finishes before
// the test can observe the release, so a worker whose charge is gone is already joinable.
#[tokio::test(flavor = "current_thread")]
async fn handler_panic_then_session_close_end_serving_with_no_charges() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let key = *server_key().as_bytes();
        let (budget, _registration, _activation) = gated_budget(2);
        let gate = StreamGate::new(budget.clone(), &server_key());
        let (stop, stopped) = oneshot::channel();
        // Phase 1: the handler panics on its first poll.
        let handler = |_peer: PeerKey, _stream: ServiceStream| async move {
            panic!("deliberate handler defect");
        };
        let client_side = async {
            // The handler's reset can overtake READY: either outcome is fine for
            // the client, the server-side accounting below is the contract.
            if let Ok(mut stream) = connected.open_stream().await {
                let mut byte = [0];
                assert!(
                    stream.read(&mut byte).await.is_err(),
                    "the panicking handler resets the admitted stream"
                );
            }
            wait_total(&budget, &key, 0).await;
            stop.send(()).unwrap();
        };
        let (report, ()) = tokio::join!(
            accepted.serve_streams_gated(gate, handler, async {
                stopped.await.unwrap();
            }),
            client_side
        );
        let report = report.expect("session survives the panicking handler");
        assert_eq!(report.failed, 1, "the panic is one counted failure");
        assert_eq!(report.completed + report.cancelled, 0);
        assert_eq!(
            budget.charges(key),
            Some(0),
            "panic phase released the per-key charge"
        );
        // The first serve closed its session on stop: phase 2 needs a fresh
        // pair on the same budget account.
        tokio::join!(server.close(), client.close());
        let (server, client, mut accepted, connected) = sessions().await;
        // Phase 2: an echoing handler with the stream running while the
        // client session closes.
        let gate = StreamGate::new(budget.clone(), &server_key());
        let handler = |_peer: PeerKey, mut stream: ServiceStream| async move {
            let mut byte = [0];
            stream.read_exact(&mut byte).await.unwrap();
            stream.write_all(&byte).await.unwrap();
            stream.shutdown().await.unwrap();
            // Hold the stream open: the session close must end it.
            std::future::pending::<()>().await;
        };
        const BYTE: u8 = 0x5e;
        // No stop signal here: the client session close itself ends serving.
        let client_side = async {
            let mut stream = connected.open_stream().await.expect("echo open admitted");
            stream.write_all(&[BYTE]).await.unwrap();
            let mut echo = [0];
            stream.read_exact(&mut echo).await.unwrap();
            assert_eq!(echo, [BYTE], "exact echo");
            // Session close while the handler stream still runs.
            drop(stream);
            drop(connected);
        };
        let (report, ()) = tokio::join!(
            accepted.serve_streams_gated(gate, handler, std::future::pending()),
            client_side
        );
        let report = report.expect("session close is a clean serve end");
        assert_eq!(report.cancelled, 1, "the running stream is cancelled");
        assert_eq!(report.failed, 0);
        assert_eq!(budget.total_charges(), 0, "close releases every charge");
        assert_eq!(
            budget.charges(key),
            Some(0),
            "session-close phase released the per-key charge"
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("panic/close deadline");
}

/// Acceptance (7): budget 32 with all 16 handler workers busy. The seventeenth
/// valid OPEN receives no status while the 16 worker slots are taken, is
/// admitted with READY (never refused: the budget has room) once one handler
/// returns, and reaches its handler with exact bytes. At most 16 handlers run
/// at once.
#[tokio::test(flavor = "multi_thread")]
async fn the_seventeenth_open_waits_for_a_worker_slot_then_admits_with_exact_echo() {
    tokio::time::timeout(Duration::from_secs(40), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let key = *server_key().as_bytes();
        let (budget, _registration, _activation) = gated_budget(32);
        let gate = StreamGate::new(budget.clone(), &server_key());
        let running = Arc::new(AtomicUsize::new(0));
        let high_water = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Semaphore::new(0));
        let (started_send, mut started) = mpsc::channel::<()>(32);
        let (bytes_send, mut bytes) = mpsc::channel::<[u8; 13]>(1);
        let running_observer = Arc::clone(&running);
        let high_water_observer = Arc::clone(&high_water);
        let release_handle = Arc::clone(&release);
        // Every handler keeps running (and holds its stream) until the test
        // releases it, or serves one exact 13-byte echo first.
        let handler = move |_peer: PeerKey, mut stream: ServiceStream| {
            let running = Arc::clone(&running);
            let high_water = Arc::clone(&high_water);
            let release = Arc::clone(&release);
            let started_send = started_send.clone();
            let bytes_send = bytes_send.clone();
            async move {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                high_water.fetch_max(now, Ordering::SeqCst);
                let _ = started_send.send(()).await;
                let mut got = [0u8; 13];
                tokio::select! {
                    permit = release.acquire() => {
                        permit.expect("release semaphore open").forget();
                    }
                    read = stream.read_exact(&mut got) => {
                        read.unwrap();
                        let _ = bytes_send.send(got).await;
                        stream.write_all(&got).await.unwrap();
                        stream.shutdown().await.unwrap();
                        release.acquire().await.expect("release semaphore open").forget();
                    }
                }
                running.fetch_sub(1, Ordering::SeqCst);
            }
        };
        const PAYLOAD: [u8; 13] = *b"slot-wait-byt";
        let (stop, stopped) = oneshot::channel();
        let client_side = async {
            // Sixteen simultaneous handler streams, every handler still running.
            let sixteen = try_join_all((0..16).map(|_| connected.open_stream()))
                .await
                .expect("sixteen admissions");
            for _ in 0..16 {
                started.recv().await.expect("handler started");
            }
            assert_eq!(budget.total_charges(), 16, "sixteen streams charged");
            assert_eq!(running_observer.load(Ordering::SeqCst), 16);
            // The seventeenth valid OPEN: no status while the slots are full. A
            // one-byte probe so a late status can never consume echo payload.
            let (mut send17, mut recv17) = raw_open(&connected).await;
            let mut one = [0u8; 1];
            assert!(
                tokio::time::timeout(Duration::from_millis(300), recv17.read_exact(&mut one))
                    .await
                    .is_err(),
                "a slot-blocked open must not receive any status"
            );
            assert_eq!(
                running_observer.load(Ordering::SeqCst),
                16,
                "no seventeenth handler runs while the slots are full"
            );
            // One handler returns: its worker slot admits the seventeenth.
            release_handle.add_permits(1);
            assert_eq!(
                status(&mut recv17).await,
                0,
                "a released slot admits the seventeenth with READY"
            );
            started.recv().await.expect("seventeenth handler started");
            send17.write_all(&PAYLOAD).await.unwrap();
            assert_eq!(
                bytes.recv().await.expect("bytes reach the handler"),
                PAYLOAD,
                "exact bytes reach the handler"
            );
            let mut echo = [0u8; 13];
            recv17.read_exact(&mut echo).await.unwrap();
            assert_eq!(echo, PAYLOAD, "exact echo back to the client");
            // Release everything and let every handler return before the client drops its
            // streams: a handler whose select sees the reset first would fail on its read.
            release_handle.add_permits(32);
            while running_observer.load(Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
            drop(sixteen);
            wait_total(&budget, &key, 0).await;
            // Stop exactly once.
            stop.send(()).unwrap();
        };
        let (report, ()) = tokio::join!(
            accepted.serve_streams_gated(gate, handler, async {
                stopped.await.unwrap();
            }),
            client_side
        );
        let report = report.expect("gated handler serving ends on stop");
        assert_eq!(report.failed, 0);
        assert_eq!(report.completed + report.cancelled, 17);
        assert_eq!(budget.total_charges(), 0);
        assert_eq!(
            high_water_observer.load(Ordering::SeqCst),
            16,
            "never more than sixteen handlers at once"
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("seventeenth-open slot wait deadline");
}

/// Acceptance (6, active stop): stop arrives while a gated worker is still
/// pumping a live target connection; `serve_gated` closes the session, aborts
/// and joins that worker, and the joined return observes the charge released.
#[tokio::test(flavor = "multi_thread")]
async fn stop_aborts_active_gated_worker_and_join_releases_charge() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let key = *server_key().as_bytes();
        let (budget, _registration, _activation) = gated_budget(2);
        let gate = StreamGate::new(budget.clone(), &server_key());
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        const BYTE: u8 = 0x4b;
        let (stop, stopped) = oneshot::channel();
        // Target: confirm the payload byte, then hold until the worker abort
        // resets the stream delivers EOF — that read is how this fixture ends.
        let target_io = async {
            let (mut tcp, _) = target.accept().await.unwrap();
            let mut got = [0u8; 1];
            tcp.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [BYTE]);
            tcp.write_all(&[BYTE]).await.unwrap();
            let mut rest = Vec::new();
            let _ = tcp.read_to_end(&mut rest).await;
        };
        let client_side = async {
            let (mut send, mut recv) = raw_open(&connected).await;
            assert_eq!(status(&mut recv).await, 0, "admitted while idle");
            send.write_all(&[BYTE]).await.unwrap();
            // The echoed byte proves the pump is live; the send half stays
            // held so no client FIN precedes the stop.
            let mut echo = [0u8; 1];
            recv.read_exact(&mut echo).await.unwrap();
            assert_eq!(echo, [BYTE], "active pump confirmed by the target");
            // Stop while the worker is still active.
            stop.send(()).unwrap();
        };
        let (report, (), ()) = tokio::join!(
            accepted.serve_gated(gate, address, async {
                stopped.await.unwrap();
            }),
            client_side,
            target_io,
        );
        // The client halves drop when the driver returns, so an I/O failure can
        // win against the abort: the outcome class is not asserted, only the
        // joined release.
        report.expect("joined serve return after the active stop");
        assert_eq!(budget.charges(key), Some(0), "charge released");
        assert_eq!(budget.total_charges(), 0);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("active-stop deadline");
}

/// Handler-path quota two (companion to the raw-OPEN quota test): budget
/// total 2 admits two handler streams whose callbacks return after handing
/// each `ServiceStream` to the test, the third `Session::open_stream()` is
/// the typed `LimitReached` refusal at no charge, and dropping the held
/// streams releases every charge to zero.
#[tokio::test(flavor = "multi_thread")]
async fn handler_quota_two_admits_two_then_typed_refusal_then_release() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let key = *server_key().as_bytes();
        let (budget, _registration, _activation) = gated_budget(2);
        let gate = StreamGate::new(budget.clone(), &server_key());
        let (tx, mut rx) = mpsc::channel::<ServiceStream>(2);
        let handler = move |_peer: PeerKey, stream: ServiceStream| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(stream).await;
            }
        };
        let (stop, stopped) = oneshot::channel();
        let client_side = async {
            let first = connected
                .open_stream()
                .await
                .expect("first handler admission");
            let second = connected
                .open_stream()
                .await
                .expect("second handler admission");
            let held_first = rx.recv().await.expect("first delivery");
            let held_second = rx.recv().await.expect("second delivery");
            assert_eq!(budget.total_charges(), 2, "two handler slots charged");
            assert!(
                matches!(
                    connected.open_stream().await,
                    Err(ForwardError::LimitReached)
                ),
                "the third handler open is the typed quota refusal"
            );
            assert_eq!(budget.total_charges(), 2, "the typed refusal is free");
            drop(held_first);
            drop(held_second);
            drop(first);
            drop(second);
            wait_total(&budget, &key, 0).await;
            stop.send(()).unwrap();
        };
        let (report, ()) = tokio::join!(
            accepted.serve_streams_gated(gate, handler, async {
                stopped.await.unwrap();
            }),
            client_side
        );
        let report = report.expect("handler serving ends on stop");
        assert_eq!(
            (report.failed, report.cancelled),
            (1, 0),
            "the refused open is the one failed worker"
        );
        assert_eq!(budget.total_charges(), 0);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("handler quota-two deadline");
}
