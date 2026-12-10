//! Gated serving: the wire status of a refused stream and the lifetime of its budget charge.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{mpsc, oneshot},
};

use iroh::endpoint::{ReadError, VarInt};

use super::super::{ForwardError, ServiceStream, StreamGate, tests::sessions};
use crate::{
    identity::{Identity, PeerKey},
    network::admission::budget::{Activation, Budget, Registration},
};

/// A quota-one gate over a fresh budget with the served key registered and
/// active; the registration and activation must outlive the whole test.
fn quota_one_gate() -> (StreamGate, Budget, Registration, Activation) {
    let key = PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes()).unwrap();
    let budget = Budget::new(Some(1)).expect("quota-one budget");
    let registration = budget
        .register(*key.as_bytes(), 1)
        .expect("server key registration");
    let activation = registration.activate().expect("server key activation");
    (
        StreamGate::new(budget.clone(), &key),
        budget,
        registration,
        activation,
    )
}

/// A quota-two gate: the same shape as [`quota_one_gate`] with room for a
/// second, independently held charge beside the one the canceled worker owns.
fn quota_two_gate() -> (StreamGate, Budget, Registration, Activation) {
    let key = PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes()).unwrap();
    let budget = Budget::new(Some(2)).expect("quota-two budget");
    let registration = budget
        .register(*key.as_bytes(), 2)
        .expect("server key registration");
    let activation = registration.activate().expect("server key activation");
    (
        StreamGate::new(budget.clone(), &key),
        budget,
        registration,
        activation,
    )
}

/// Waits until the live charges settle at `expected`; the outer timeout bounds the wait.
async fn wait_charges(budget: &Budget, expected: u64) {
    while budget.total_charges() != expected {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Gate wire behavior at quota over the real target path of `Session::serve_gated`:
/// a valid raw OPEN is refused with exactly status 3 then EOF, a malformed request
/// still answers 2, the target is never dialed for either, and a released charge
/// admits a fresh stream that carries exact payload bytes.
#[tokio::test(flavor = "multi_thread")]
async fn gated_target_serve_refuses_3_and_2_at_quota_then_admits_after_release() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let (gate, budget, _registration, _activation) = quota_one_gate();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        const PAYLOAD: [u8; 19] = *b"gate-open-payload-A";
        const PAYLOAD_2: [u8; 19] = *b"gate-open-payload-B";
        let (no_dial_send, no_dial) = oneshot::channel();
        let (refusals_done_send, refusals_done) = oneshot::channel();
        let (second_read_send, second_read) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        let target_io = async {
            let (mut tcp, _) = target.accept().await.unwrap();
            let mut received = [0u8; 19];
            tcp.read_exact(&mut received).await.unwrap();
            assert_eq!(received, PAYLOAD);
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
        let driver = async {
            let (mut send, mut recv) = connected.connection.open_bi().await.unwrap();
            send.write_all(&[1]).await.unwrap();
            let mut status = [0];
            recv.read_exact(&mut status).await.unwrap();
            assert_eq!(status, [0], "first open admitted with READY");
            send.write_all(&PAYLOAD).await.unwrap();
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
/// `open_stream` refused with `LimitReached`, and releases on drop.
#[tokio::test(flavor = "multi_thread")]
async fn gated_handler_stream_charges_until_dropped_and_refusal_is_typed() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let (gate, budget, _registration, _activation) = quota_one_gate();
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

/// One raw open with a written request byte.
async fn raw_write(
    session: &crate::network::Session,
    request: &[u8],
) -> (iroh::endpoint::SendStream, iroh::endpoint::RecvStream) {
    let (mut send, recv) = session.connection.open_bi().await.unwrap();
    send.write_all(request).await.unwrap();
    (send, recv)
}

/// Reads the exact one-byte status of an open; READY carries no FIN.
async fn read_status(recv: &mut iroh::endpoint::RecvStream) -> u8 {
    let mut byte = [0];
    recv.read_exact(&mut byte).await.unwrap();
    byte[0]
}

/// Asserts an exact rejection status and the FIN that immediately follows it.
async fn assert_refusal_then_fin(
    recv: &mut iroh::endpoint::RecvStream,
    expected: u8,
    what: &'static str,
) {
    assert_eq!(read_status(recv).await, expected, "{what}");
    assert_eq!(
        recv.read_to_end(16).await.unwrap().len(),
        0,
        "{what}: the stream ends with the status byte"
    );
}

/// THE binding test for the single OPEN worker: at full quota, in BOTH service
/// modes, a malformed byte is answered with exactly status 2 before any budget
/// admission, a valid over-quota OPEN is refused with exactly 3, an
/// empty/truncated request is a terminal protocol failure — and none of the
/// three enters the service (counted real target accepts / handler entries).
/// A subsequent allowed stream exchanges exact bytes.
#[tokio::test(flavor = "multi_thread")]
async fn malformed_open_at_quota_never_enters_either_service() {
    tokio::time::timeout(Duration::from_secs(40), async {
        // Target mode: the target listener accepts exactly the admitted streams.
        {
            let (server, client, mut accepted, connected) = sessions().await;
            let (gate, budget, _registration, _activation) = quota_one_gate();
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = target.local_addr().unwrap();
            const PAYLOAD: [u8; 12] = *b"quota-leaf-A";
            const PAYLOAD_2: [u8; 12] = *b"quota-leaf-B";
            let accepts = Arc::new(AtomicUsize::new(0));
            let (refusals_done_send, refusals_done) = oneshot::channel();
            let (second_read_send, second_read) = oneshot::channel();
            let (stop, stopped) = oneshot::channel();
            let accept_counter = Arc::clone(&accepts);
            let (serve_done_send, serve_done) = oneshot::channel();
            let target_io = async move {
                let (mut tcp, _) = target.accept().await.unwrap();
                accept_counter.fetch_add(1, Ordering::SeqCst);
                let mut got = [0u8; 12];
                tcp.read_exact(&mut got).await.unwrap();
                assert_eq!(got, PAYLOAD);
                refusals_done.await.unwrap();
                assert_eq!(
                    accept_counter.load(Ordering::SeqCst),
                    1,
                    "no rejected or truncated open dialed the target"
                );
                tcp.shutdown().await.unwrap();
                let (mut tcp, _) = target.accept().await.unwrap();
                accept_counter.fetch_add(1, Ordering::SeqCst);
                let mut got = [0u8; 12];
                tcp.read_exact(&mut got).await.unwrap();
                assert_eq!(got, PAYLOAD_2);
                // Round trip: reply with the same bytes, then close cleanly
                // so the second worker completes before stop.
                tcp.write_all(&PAYLOAD_2).await.unwrap();
                tcp.shutdown().await.unwrap();
                let mut rest = Vec::new();
                let _ = tcp.read_to_end(&mut rest).await;
                second_read_send.send(()).unwrap();
                // With the listener still alive, no extra connection may remain.
                serve_done.await.unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(200), target.accept())
                        .await
                        .is_err(),
                    "an unexpected extra connection was accepted by the target"
                );
            };
            let driver = async {
                let (mut send, mut recv) = raw_write(&connected, &[1]).await;
                assert_eq!(read_status(&mut recv).await, 0, "first open admitted");
                send.write_all(&PAYLOAD).await.unwrap();
                // Malformed byte at full quota: exactly [2] then FIN.
                let (bad, mut bad_recv) = raw_write(&connected, &[9]).await;
                assert_refusal_then_fin(&mut bad_recv, 2, "malformed open at quota").await;
                drop(bad);
                // Valid OPEN over quota: exactly [3] then FIN.
                let (over, mut over_recv) = raw_write(&connected, &[1]).await;
                assert_refusal_then_fin(&mut over_recv, 3, "valid over-quota open").await;
                drop(over);
                // Empty/truncated request: terminal protocol failure, no service.
                let (mut empty, mut empty_recv) = connected.connection.open_bi().await.unwrap();
                empty.finish().unwrap();
                assert!(
                    matches!(empty_recv.read_to_end(16).await,
                        Err(iroh::endpoint::ReadToEndError::Read(ReadError::Reset(code)))
                            if code == VarInt::from_u32(3)),
                    "the truncated request is a terminal protocol failure"
                );
                assert_eq!(
                    budget.total_charges(),
                    1,
                    "only the admitted stream holds a charge"
                );
                refusals_done_send.send(()).unwrap();
                // Release the quota, then an admitted stream carries exact bytes.
                send.finish().unwrap();
                drop(recv);
                wait_charges(&budget, 0).await;
                let (mut send2, mut recv2) = raw_write(&connected, &[1]).await;
                assert_eq!(
                    read_status(&mut recv2).await,
                    0,
                    "open after release admitted"
                );
                send2.write_all(&PAYLOAD_2).await.unwrap();
                send2.finish().unwrap();
                // The target's reply proves a full exact-byte round trip.
                let mut reply = [0u8; 12];
                recv2.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, PAYLOAD_2, "exact target reply round trip");
                drop(recv2);
                drop(send2);
                second_read.await.unwrap();
                stop.send(()).unwrap();
            };
            let (report, (), ()) = tokio::join!(
                async {
                    let report = accepted
                        .serve_gated(gate, address, async {
                            stopped.await.unwrap();
                        })
                        .await;
                    let _ = serve_done_send.send(());
                    report
                },
                driver,
                target_io,
            );
            report.expect("gated target serving ends on stop");
            assert_eq!(
                accepts.load(Ordering::SeqCst),
                2,
                "exactly two target accepts"
            );
            assert_eq!(budget.total_charges(), 0);
            tokio::join!(server.close(), client.close());
        }
        // Handler mode: the callback entries are counted, never logs or dials.
        {
            let (server, client, mut accepted, connected) = sessions().await;
            let (gate, budget, _registration, _activation) = quota_one_gate();
            let entries = Arc::new(AtomicUsize::new(0));
            let (entry_tx, mut entry_rx) = mpsc::channel::<()>(4);
            let release = Arc::new(tokio::sync::Notify::new());
            let release_for_handler = Arc::clone(&release);
            let handler_entries = Arc::clone(&entries);
            let handler = move |_peer: PeerKey, mut stream: ServiceStream| {
                let entries = Arc::clone(&handler_entries);
                let tx = entry_tx.clone();
                let release = Arc::clone(&release_for_handler);
                async move {
                    entries.fetch_add(1, Ordering::SeqCst);
                    let _ = tx.send(()).await;
                    let mut byte = [0u8; 1];
                    stream.read_exact(&mut byte).await.unwrap();
                    stream.write_all(&byte).await.unwrap();
                    stream.shutdown().await.unwrap();
                    // The first entry holds its stream — and the charge inside
                    // it — until the driver releases it explicitly.
                    if entries.load(Ordering::SeqCst) == 1 {
                        release.notified().await;
                    }
                }
            };
            const BYTE_A: u8 = 0x3a;
            const BYTE_B: u8 = 0x3b;
            let (stop, stopped) = oneshot::channel();
            let driver = async {
                let mut first = connected.open_stream().await.expect("first open admitted");
                entry_rx.recv().await.unwrap();
                first.write_all(&[BYTE_A]).await.unwrap();
                let mut echo = [0u8; 1];
                first.read_exact(&mut echo).await.unwrap();
                assert_eq!(echo, [BYTE_A], "quota occupied by a live handler stream");
                let (bad, mut bad_recv) = raw_write(&connected, &[9]).await;
                assert_refusal_then_fin(&mut bad_recv, 2, "malformed open at quota").await;
                drop(bad);
                let (over, mut over_recv) = raw_write(&connected, &[1]).await;
                assert_refusal_then_fin(&mut over_recv, 3, "valid over-quota open").await;
                drop(over);
                let (mut empty, mut empty_recv) = connected.connection.open_bi().await.unwrap();
                empty.finish().unwrap();
                assert!(
                    matches!(empty_recv.read_to_end(16).await,
                        Err(iroh::endpoint::ReadToEndError::Read(ReadError::Reset(code)))
                            if code == VarInt::from_u32(3)),
                    "the truncated request is a terminal protocol failure"
                );
                assert_eq!(
                    entries.load(Ordering::SeqCst),
                    1,
                    "no rejected or truncated open entered the handler"
                );
                // Release the held callback stream, then wait for quota zero.
                drop(first);
                release.notify_one();
                wait_charges(&budget, 0).await;
                let mut second = connected.open_stream().await.expect("open after release");
                entry_rx.recv().await.unwrap();
                second.write_all(&[BYTE_B]).await.unwrap();
                let mut echo = [0u8; 1];
                second.read_exact(&mut echo).await.unwrap();
                assert_eq!(echo, [BYTE_B], "exact exchange after release");
                drop(second);
                stop.send(()).unwrap();
            };
            let (report, ()) = tokio::join!(
                accepted.serve_streams_gated(gate, handler, async {
                    stopped.await.unwrap();
                }),
                driver,
            );
            report.expect("gated handler serving ends on stop");
            assert_eq!(
                entries.load(Ordering::SeqCst),
                2,
                "exactly two handler entries"
            );
            assert_eq!(budget.total_charges(), 0);
            tokio::join!(server.close(), client.close());
        }
    })
    .await
    .expect("malformed/over-quota/truncated rejection deadline");
}

/// The OPEN consumes exactly one byte: OPEN and the first payload byte in one
/// write must admit with READY and deliver the payload byte unchanged — to
/// the target and to the handler. A second OPEN read, or setup treating the
/// payload as the request, fails this test.
#[tokio::test(flavor = "multi_thread")]
async fn open_consumes_one_byte_and_preserves_first_payload_byte() {
    tokio::time::timeout(Duration::from_secs(30), async {
        // Target mode: the target reads exactly the two payload bytes.
        {
            let (server, client, mut accepted, connected) = sessions().await;
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = target.local_addr().unwrap();
            let (stop, stopped) = oneshot::channel();
            let target_io = async {
                let (mut tcp, _) = target.accept().await.unwrap();
                let mut got = [0u8; 2];
                tcp.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"xy", "only the payload bytes reach the target");
                tcp.write_all(b"z").await.unwrap();
                tcp.shutdown().await.unwrap();
            };
            let driver = async {
                let (_send, mut recv) = raw_write(&connected, &[1, b'x', b'y']).await;
                assert_eq!(read_status(&mut recv).await, 0, "admitted with READY");
                let mut reply = [0u8; 1];
                recv.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"z", "the target's reply returns unchanged");
                stop.send(()).unwrap();
            };
            let (report, (), ()) = tokio::join!(
                accepted.serve(address, async {
                    stopped.await.unwrap();
                }),
                driver,
                target_io,
            );
            report.expect("ungated target serving ends on stop");
            tokio::join!(server.close(), client.close());
        }
        // Handler mode: the handler's first byte is the payload byte, not OPEN.
        {
            let (server, client, mut accepted, connected) = sessions().await;
            let (entry_tx, mut entry_rx) = mpsc::channel::<()>(1);
            let handler = move |_peer: PeerKey, mut stream: ServiceStream| {
                let tx = entry_tx.clone();
                async move {
                    let _ = tx.send(()).await;
                    let mut byte = [0u8; 1];
                    stream.read_exact(&mut byte).await.unwrap();
                    assert_eq!(&byte, b"q", "the handler sees the first payload byte");
                    stream.write_all(&byte).await.unwrap();
                    stream.shutdown().await.unwrap();
                }
            };
            let (stop, stopped) = oneshot::channel();
            let driver = async {
                let (_send, mut recv) = raw_write(&connected, &[1, b'q']).await;
                assert_eq!(read_status(&mut recv).await, 0, "admitted with READY");
                entry_rx.recv().await.unwrap();
                let mut echo = [0u8; 1];
                recv.read_exact(&mut echo).await.unwrap();
                assert_eq!(&echo, b"q", "exact echo of the first payload byte");
                stop.send(()).unwrap();
            };
            let (report, ()) = tokio::join!(
                accepted.serve_streams(handler, async {
                    stopped.await.unwrap();
                }),
                driver,
            );
            report.expect("ungated handler serving ends on stop");
            tokio::join!(server.close(), client.close());
        }
    })
    .await
    .expect("one-byte OPEN payload preservation deadline");
}

/// Cancellation of the production worker AFTER the successful debit but
/// BEFORE the target connect releases its own charge exactly once — and only
/// its own: a second, independently held quota charge survives the cancel
/// untouched, proving the release was the canceled worker's, exactly one.
/// The independent charge is then released and the quota-one-per-worker gate
/// admits a fresh stream through the same gate.
#[tokio::test(flavor = "multi_thread")]
async fn cancel_after_charge_before_setup_releases_once() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, accepted, connected) = sessions().await;
        let (gate, budget, _registration, _activation) = quota_two_gate();
        let gate = Arc::new(gate);
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        const PAYLOAD: [u8; 12] = *b"after-cancel";
        // A second charge held by THIS test, independently of the worker: the
        // gate's own admission constructor, the one production charges through.
        let (independent_guard, _independent_admission) =
            gate.charge().expect("the independent charge is admitted");
        assert_eq!(
            budget.total_charges(),
            1,
            "only the independent charge is live before the worker"
        );
        let (_park_send, park) = oneshot::channel::<()>();
        let (entered_send, entered) = oneshot::channel::<()>();
        // Sequencing: `reopen` accepts the next OPEN only after the driver has
        // aborted, joined the parked worker and asserted budget zero.
        let (cancel_done_send, cancel_done) = oneshot::channel::<()>();
        // The channel halves are taken exactly once from shared one-shot state
        // so the setup factory stays `Fn`. The setup half signals its entry,
        // then parks after the worker's OPEN read and charge, before the
        // target connect; the park never resolves.
        let parked = Arc::new(std::sync::Mutex::new(Some((entered_send, park))));
        let parked_setup: super::super::SetupFactory<tokio::net::TcpStream> =
            Arc::new(move |stream: super::super::pump::Stream| {
                let parked = Arc::clone(&parked);
                Box::pin(async move {
                    // The std mutex is locked and released inside this block;
                    // no lock is held across the await below.
                    let (entered_send, park) = {
                        let taken = parked.lock().expect("park state lock").take();
                        taken.expect("setup entered exactly once")
                    };
                    let _ = entered_send.send(());
                    // The stream owns the charge: keep it alive across the
                    // park so the debit is observable while parked.
                    let held = stream;
                    let _ = park.await;
                    drop(held);
                    unreachable!("the parked worker is cancelled before any setup");
                })
            });
        let driver = async {
            let (_send, _recv) = raw_write(&connected, &[1]).await;
            let pair = accepted.connection.accept_bi().await.unwrap();
            let worker = tokio::spawn(super::super::spawn_worker(
                pair,
                Some(Arc::clone(&gate)),
                false,
                Arc::new(AtomicBool::new(false)),
                Arc::clone(&parked_setup),
                super::super::pump_run(),
            ));
            // The charge is observable while the setup is still parked; the
            // setup-entry signal proves the debit already happened.
            entered.await.unwrap();
            assert_eq!(
                budget.total_charges(),
                2,
                "both charges stay live at the parked setup point"
            );
            // Cancel and join before any setup progress.
            worker.abort();
            let error = worker
                .await
                .expect_err("the worker ended by cancellation, not completion");
            assert!(
                error.is_cancelled(),
                "the worker ended by cancellation, not another join error"
            );
            assert_eq!(
                budget.total_charges(),
                1,
                "the worker's charge releases; the independent charge is still held"
            );
            cancel_done_send.send(()).unwrap();
            // Reopen through the same gate at quota one, full production setup.
            let (mut send, mut recv) = raw_write(&connected, &[1]).await;
            assert_eq!(
                read_status(&mut recv).await,
                0,
                "quota one admits after the cancel"
            );
            send.write_all(&PAYLOAD).await.unwrap();
            send.finish().unwrap();
            // True exact exchange: the target echoes PAYLOAD back.
            let reply = recv.read_to_end(64).await.unwrap();
            assert_eq!(reply, PAYLOAD, "exact whole target reply on reopen");
        };
        let reopen = async {
            // Only the parked OPEN was accepted so far; the handshake above
            // guarantees the next accepted stream is this reopen OPEN.
            cancel_done.await.unwrap();
            let pair = accepted.connection.accept_bi().await.unwrap();
            let worker = super::super::spawn_worker(
                pair,
                Some(Arc::clone(&gate)),
                false,
                Arc::new(AtomicBool::new(false)),
                super::super::target_setup(address),
                super::super::pump_run(),
            );
            worker.await.expect("the reopened worker completes");
        };
        let target_io = async {
            let (mut tcp, _) = target.accept().await.unwrap();
            let mut got = [0u8; 12];
            tcp.read_exact(&mut got).await.unwrap();
            assert_eq!(got, PAYLOAD, "the reopened stream reaches the target");
            tcp.write_all(&PAYLOAD).await.unwrap();
            tcp.shutdown().await.unwrap();
        };
        tokio::join!(driver, reopen, target_io);
        // Cleanup: release the independently held charge and observe the
        // exact-zero settle before the endpoints close.
        drop(independent_guard);
        wait_charges(&budget, 0).await;
        assert_eq!(
            budget.total_charges(),
            0,
            "every charge, the canceled worker's and the independent one, released exactly once"
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("cancel-after-charge release deadline");
}
