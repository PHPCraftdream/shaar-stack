#![forbid(unsafe_code)]

use iroh::endpoint::{ConnectionError, ReadError, VarInt, WriteError};
use std::error::Error;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
};

use super::{
    ForwardError, ForwardStats, STREAM_LIMIT, ServeReport, protocol,
    tests::{sessions, tcp_pair},
};

#[test]
fn errors_preserve_types_without_parsing_remote_text() {
    assert!(matches!(
        ForwardError::from_io(ReadError::Reset(VarInt::from_u32(3)).into()),
        ForwardError::StreamReset
    ));
    assert!(matches!(
        ForwardError::from_io(WriteError::Stopped(VarInt::from_u32(3)).into()),
        ForwardError::StreamReset
    ));
    assert!(matches!(
        ForwardError::from_io(ReadError::ConnectionLost(ConnectionError::LocallyClosed).into()),
        ForwardError::PathUnavailable
    ));
    let ordinary = ForwardError::from_io(io::Error::other("target TCP connection failed"));
    assert_eq!(ordinary, ForwardError::Io(io::ErrorKind::Other));
    assert_eq!(ordinary.to_string(), "forwarding I/O failed");
    assert!(ordinary.source().is_none());
}

#[test]
fn an_ordinary_io_error_is_reduced_to_its_kind_without_a_source_or_text() {
    const SENTINEL: &str = "sentinel-secret-9d1c";
    // A representative recognized kind maps directly to the stored kind.
    let refused = ForwardError::from_io(io::Error::new(io::ErrorKind::ConnectionRefused, SENTINEL));
    assert_eq!(refused, ForwardError::Io(io::ErrorKind::ConnectionRefused));
    assert_eq!(refused.to_string(), "forwarding I/O failed");
    // The error value is never retained: no source, no text in any rendering.
    assert!(refused.source().is_none());
    let rendered = format!("{refused} {refused:?}");
    assert!(!rendered.contains(SENTINEL));
    // An unrecognized kind stores the plain kind value; nothing else survives.
    let unknown = ForwardError::from_io(io::Error::new(io::ErrorKind::WouldBlock, SENTINEL));
    assert_eq!(unknown, ForwardError::Io(io::ErrorKind::WouldBlock));
    assert!(unknown.source().is_none());
    assert_eq!(unknown.to_string(), "forwarding I/O failed");
    assert!(!format!("{unknown:?}").contains(SENTINEL));
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_status_rejects_before_any_tcp_payload_is_read() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (server, client, accepted, connected) = sessions().await;
        let (mut app, bridge) = tcp_pair().await;
        app.write_all(b"not before status").await.unwrap();
        let peer = async {
            let (mut send, mut recv) = accepted.connection.accept_bi().await.unwrap();
            let mut request = [0];
            recv.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [1]);
            let mut unexpected = [0];
            assert!(
                tokio::time::timeout(Duration::from_millis(100), recv.read(&mut unexpected))
                    .await
                    .is_err()
            );
            send.write_all(&[255]).await.unwrap();
            send.finish().unwrap();
            assert!(matches!(recv.read_to_end(32).await,
                Err(iroh::endpoint::ReadToEndError::Read(ReadError::Reset(code)))
                    if code == VarInt::from_u32(3)));
        };
        let (result, ()) = tokio::join!(connected.forward(bridge), peer);
        assert!(matches!(result, Err(ForwardError::Protocol)));
        assert_eq!(
            connected.streams.available_permits(),
            usize::from(STREAM_LIMIT)
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("forwarding status ordering deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_deadline_resets_stream_and_returns_client_slot() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (server, client, accepted, connected) = sessions().await;
        let (_app, bridge) = tcp_pair().await;
        let peer = async {
            let (_send, mut recv) = accepted.connection.accept_bi().await.unwrap();
            let mut request = [0];
            recv.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [1]);
            assert!(matches!(recv.read_to_end(32).await,
                Err(iroh::endpoint::ReadToEndError::Read(ReadError::Reset(code)))
                    if code == VarInt::from_u32(3)));
        };
        let (result, ()) = tokio::join!(connected.forward(bridge), peer);
        assert!(matches!(result, Err(ForwardError::Deadline)));
        assert_eq!(
            connected.streams.available_permits(),
            usize::from(STREAM_LIMIT)
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("forwarding setup deadline/reset proof");
}

#[tokio::test(flavor = "multi_thread")]
async fn server_greeting_deadline_opens_no_target_and_resets_the_stream() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (server, client, accepted, connected) = sessions().await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let (mut peer_send, mut peer_recv) = connected.connection.open_bi().await.unwrap();
        // Make the real stream visible, then consume this fixture-only marker.
        // The production greeting reader starts with no queued bytes and no FIN.
        peer_send.write_all(&[0x7f]).await.unwrap();
        let (send, mut recv) = accepted.connection.accept_bi().await.unwrap();
        let mut marker = [0];
        recv.read_exact(&mut marker).await.unwrap();
        assert_eq!(marker, [0x7f]);
        let started = tokio::time::Instant::now();
        // The production ungated worker: it reads the OPEN, dials the target
        // and pumps, under its own total setup deadline.
        let worker = super::spawn_worker(
            (send, recv),
            None,
            false,
            Arc::default(),
            super::target_setup(address),
            super::pump_run(),
        );
        let result = tokio::select! {
            biased;
            connection = target.accept() => panic!(
                "silent greeting opened the target: {connection:?}"
            ),
            result = worker => result,
        };
        assert!(matches!(result, Err(ForwardError::Deadline)));
        assert!(started.elapsed() >= Duration::from_secs(10));
        assert!(matches!(
            peer_recv.read_to_end(16).await,
            Err(iroh::endpoint::ReadToEndError::Read(ReadError::Reset(code)))
                if code == VarInt::from_u32(3)
        ));
        drop(peer_send);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("server greeting timeout and reset complete within the bound");
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_closes_active_tcp_workers_and_joins_their_results() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let (_app, bridge) = tcp_pair().await;
        let service = async {
            let (mut tcp, _) = target.accept().await.unwrap();
            stop.send(()).unwrap();
            let mut bytes = Vec::new();
            let _ = tcp.read_to_end(&mut bytes).await;
            assert!(bytes.is_empty());
        };
        let (report, result, ()) = tokio::join!(
            accepted.serve(address, async {
                stopped.await.unwrap();
            }),
            connected.forward(bridge),
            service
        );
        let report = report.unwrap();
        assert_eq!(report.completed, 0);
        // An error the stop's own teardown causes in a worker is counted as a cancel,
        // so the worker never shows up as failed.
        assert_eq!(report.cancelled, 1, "{report:?}");
        assert_eq!(report.failed, 0, "{report:?}");
        assert!(
            matches!(result, Err(ForwardError::PeerClosed)),
            "the server's clean application close is not a path failure"
        );
        assert_eq!(
            connected.streams.available_permits(),
            usize::from(STREAM_LIMIT)
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("joined forwarding shutdown deadline");
}

/// The peer reads nothing, so only its stream window decides how much a write takes.
#[tokio::test(flavor = "multi_thread")]
async fn an_unread_stream_takes_more_than_256_kib_and_stops_before_the_connection_window() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, _accepted, connected) = sessions().await;
        let (mut send, _recv) = connected.connection.open_bi().await.unwrap();
        let half = vec![0x42; 512 * 1024];
        send.write_all(&half).await.unwrap();
        // 1 MiB in total is above the 768 KiB stream window.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), send.write_all(&half))
                .await
                .is_err()
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("stream window deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_copy_loop_propagates_quic_backpressure_and_resumes_exactly_once() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, accepted, connected) = sessions().await;
        // Deterministic local capacity; production supplies borrowed TCP halves.
        let (mut app, local) = tokio::io::duplex(32);
        let (read, write) = tokio::io::split(local);
        let payload = vec![0x5a; 2 * 1024 * 1024];
        let (ready, observed) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let peer = async {
            let (mut send, mut recv) = accepted.connection.accept_bi().await.unwrap();
            let mut byte = [0];
            recv.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte, [1]);
            send.write_all(&[0]).await.unwrap();
            recv.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte, [0x5a]);
            ready.send(()).unwrap();
            released.await.unwrap();
            let rest = recv.read_to_end(payload.len()).await.unwrap();
            assert_eq!(rest.as_slice(), &payload[1..]);
            send.finish().unwrap();
            assert_eq!(send.stopped().await.unwrap(), None);
        };
        let application = async {
            let mut pending = Box::pin(app.write_all(&payload));
            tokio::select! {
                result = &mut pending => panic!(
                    "write exceeded bounded queues before peer read: {result:?}"
                ),
                result = observed => result.unwrap(),
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut pending)
                    .await
                    .is_err()
            );
            release.send(()).unwrap();
            pending.await.unwrap();
            app.shutdown().await.unwrap();
            let mut response = Vec::new();
            app.read_to_end(&mut response).await.unwrap();
            assert!(response.is_empty());
        };
        let forwarding = async {
            let stream = super::protocol::open(&connected.connection).await.unwrap();
            super::pump::copy_halves(stream, read, write).await.unwrap()
        };
        let (stats, (), ()) = tokio::join!(forwarding, application, peer);
        assert_eq!(
            stats,
            super::ForwardStats {
                to_peer: 2 * 1024 * 1024,
                from_peer: 0
            }
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("bounded pump backpressure/release deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn reverse_copy_backpressure_preserves_all_peer_bytes_after_release() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, accepted, connected) = sessions().await;
        let (mut app, local) = tokio::io::duplex(32);
        let (read, write) = tokio::io::split(local);
        let payload = vec![0x6b; 2 * 1024 * 1024];
        let (ready, observed) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let peer = async {
            let (mut send, mut recv) = accepted.connection.accept_bi().await.unwrap();
            let mut request = [0];
            recv.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [1]);
            send.write_all(&[0]).await.unwrap();
            assert!(recv.read_to_end(32).await.unwrap().is_empty());
            let mut pending = Box::pin(send.write_all(&payload));
            tokio::select! {
                result = &mut pending => panic!("peer write exceeded bounded queues: {result:?}"),
                result = observed => result.unwrap(),
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut pending)
                    .await
                    .is_err()
            );
            release.send(()).unwrap();
            pending.await.unwrap();
            send.finish().unwrap();
            assert_eq!(send.stopped().await.unwrap(), None);
        };
        let application = async {
            app.shutdown().await.unwrap();
            let mut first = [0];
            app.read_exact(&mut first).await.unwrap();
            assert_eq!(first, [0x6b]);
            ready.send(()).unwrap();
            released.await.unwrap();
            let mut rest = Vec::new();
            app.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest.as_slice(), &payload[1..]);
        };
        let forwarding = async {
            let stream = super::protocol::open(&connected.connection).await.unwrap();
            super::pump::copy_halves(stream, read, write).await.unwrap()
        };
        let (stats, (), ()) = tokio::join!(forwarding, application, peer);
        assert_eq!(
            stats,
            super::ForwardStats {
                to_peer: 0,
                from_peer: 2 * 1024 * 1024
            }
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("reverse pump backpressure deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_blocked_copy_resets_partial_data_instead_of_finishing_it() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, accepted, connected) = sessions().await;
        let (mut app, local) = tokio::io::duplex(32);
        let (read, write) = tokio::io::split(local);
        let payload = vec![0x7c; 2 * 1024 * 1024];
        let (ready, observed) = oneshot::channel();
        let (cancel, cancelled) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let peer = async {
            let (mut send, mut recv) = accepted.connection.accept_bi().await.unwrap();
            let mut byte = [0];
            recv.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte, [1]);
            send.write_all(&[0]).await.unwrap();
            recv.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte, [0x7c]);
            ready.send(()).unwrap();
            released.await.unwrap();
            assert!(matches!(recv.read_to_end(payload.len()).await,
                Err(iroh::endpoint::ReadToEndError::Read(ReadError::Reset(code)))
                    if code == VarInt::from_u32(3)));
        };
        let application = async {
            let mut pending = Box::pin(app.write_all(&payload));
            tokio::select! {
                result = &mut pending => panic!(
                    "copy was not backpressured before cancellation: {result:?}"
                ),
                result = observed => result.unwrap(),
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut pending)
                    .await
                    .is_err()
            );
            cancel.send(()).unwrap();
            release.send(()).unwrap();
            assert!(pending.await.is_err());
        };
        let forwarding = async {
            let stream = super::protocol::open(&connected.connection).await.unwrap();
            let copy = super::pump::copy_halves(stream, read, write);
            tokio::pin!(copy);
            tokio::select! {
                result = &mut copy => panic!(
                    "copy ended before requested cancellation: {result:?}"
                ),
                result = cancelled => result.unwrap(),
            }
        };
        tokio::join!(forwarding, application, peer);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("blocked-copy cancellation/reset deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn truncated_request_or_status_is_protocol_failure_not_generic_io() {
    tokio::time::timeout(Duration::from_secs(30), async {
        for truncated_request in [false, true] {
            let (server, client, accepted, connected) = sessions().await;
            if truncated_request {
                let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = target.local_addr().unwrap();
                let peer = async {
                    let (mut send, mut recv) = connected.connection.open_bi().await.unwrap();
                    send.finish().unwrap();
                    assert!(matches!(recv.read_to_end(32).await,
                        Err(iroh::endpoint::ReadToEndError::Read(ReadError::Reset(code)))
                            if code == VarInt::from_u32(3)));
                };
                let handler = async {
                    let pair = accepted.connection.accept_bi().await.unwrap();
                    assert!(matches!(
                        super::spawn_worker(
                            pair,
                            None,
                            false,
                            Arc::default(),
                            super::target_setup(address),
                            super::pump_run(),
                        )
                        .await,
                        Err(ForwardError::Protocol)
                    ));
                    assert!(
                        tokio::time::timeout(Duration::from_millis(100), target.accept())
                            .await
                            .is_err()
                    );
                };
                tokio::join!(handler, peer);
            } else {
                let (_app, bridge) = tcp_pair().await;
                let peer = async {
                    let (mut send, mut recv) = accepted.connection.accept_bi().await.unwrap();
                    let mut request = [0];
                    recv.read_exact(&mut request).await.unwrap();
                    assert_eq!(request, [1]);
                    send.finish().unwrap();
                    assert!(matches!(recv.read_to_end(32).await,
                        Err(iroh::endpoint::ReadToEndError::Read(ReadError::Reset(code)))
                            if code == VarInt::from_u32(3)));
                };
                let (result, ()) = tokio::join!(connected.forward(bridge), peer);
                assert!(matches!(result, Err(ForwardError::Protocol)));
                assert_eq!(
                    connected.streams.available_permits(),
                    usize::from(STREAM_LIMIT)
                );
            }
            tokio::join!(server.close(), client.close());
        }
    })
    .await
    .expect("truncated protocol fields deadline");
}

#[test]
fn decoded_target_failure_is_not_replaced_by_a_later_refusal_close() {
    use iroh::endpoint::ApplicationClose;

    let decoded = protocol::decode_status(1).unwrap_err();
    let refusal = ConnectionError::ApplicationClosed(ApplicationClose {
        error_code: VarInt::from_u32(crate::network::session::ACCESS_DENIED),
        reason: "".into(),
    });
    assert_eq!(
        ForwardError::classify_open_error(decoded, || Some(refusal)),
        ForwardError::TargetUnavailable
    );
    assert_eq!(
        ForwardError::classify_open_error(ForwardError::Protocol, || {
            Some(ConnectionError::LocallyClosed)
        }),
        ForwardError::PathUnavailable
    );
}

#[test]
fn tracked_failure_keeps_decoded_target_unavailable_under_denial_close() {
    use super::Session;
    use iroh::endpoint::ApplicationClose;

    let decoded = protocol::decode_status(1).unwrap_err();
    let refusal = ConnectionError::ApplicationClosed(ApplicationClose {
        error_code: VarInt::from_u32(crate::network::session::ACCESS_DENIED),
        reason: "".into(),
    });
    let (reply, mut response) = oneshot::channel();
    let worker = Session::failed_tracked(reply, decoded, || Some(refusal));
    assert_eq!(worker.unwrap_err(), ForwardError::TargetUnavailable);
    assert_eq!(
        response.try_recv().unwrap().unwrap_err(),
        ForwardError::TargetUnavailable
    );

    let (reply, mut response) = oneshot::channel();
    let worker = Session::failed_tracked(reply, ForwardError::Protocol, || {
        Some(ConnectionError::LocallyClosed)
    });
    assert_eq!(worker.unwrap_err(), ForwardError::PathUnavailable);
    assert_eq!(
        response.try_recv().unwrap().unwrap_err(),
        ForwardError::PathUnavailable
    );
}

/// The clean peer close classification, unit-checked without any network.
#[test]
fn from_connection_error_classifies_application_and_transport_closes() {
    use iroh::endpoint::ApplicationClose;
    assert!(matches!(
        ForwardError::from_connection_error(ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(0),
            reason: "".into(),
        })),
        ForwardError::PeerClosed
    ));
    assert!(matches!(
        ForwardError::from_connection_error(ConnectionError::LocallyClosed),
        ForwardError::PathUnavailable
    ));
    assert!(matches!(
        ForwardError::from_io(
            ReadError::ConnectionLost(ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: VarInt::from_u32(0),
                reason: "".into(),
            }))
            .into()
        ),
        ForwardError::PeerClosed
    ));
    assert!(matches!(
        ForwardError::from_io(ReadError::ConnectionLost(ConnectionError::LocallyClosed).into()),
        ForwardError::PathUnavailable
    ));
}

/// Byte sums are taken from fully completed streams only; failed streams add
/// nothing. Deterministic counterpart of the clean-close acceptance test.
#[test]
fn serve_report_sums_bytes_over_completed_streams_only() {
    let mut report = ServeReport::default();
    report
        .record(Ok(Ok(ForwardStats {
            to_peer: 3,
            from_peer: 5,
        })))
        .unwrap();
    report.record(Ok(Err(ForwardError::Protocol))).unwrap();
    assert_eq!(
        report,
        ServeReport {
            completed: 1,
            failed: 1,
            cancelled: 0,
            bytes_in: 5,
            bytes_out: 3,
        }
    );
}

/// THE acceptance test: the peer's clean application close (Session::drop,
/// code 0) ends serve() as Ok with the completed stream's byte sums. Fails on
/// the old code, where serve() returned Err(PathUnavailable).
#[tokio::test(flavor = "multi_thread")]
async fn a_clean_peer_close_ends_the_served_session_ok_with_completed_stream_bytes() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        const PAYLOAD: usize = 19;
        const REPLY: usize = 7;
        let target_io = async {
            let (mut tcp, _) = target.accept().await.unwrap();
            let mut received = [0u8; PAYLOAD];
            tcp.read_exact(&mut received).await.unwrap();
            tcp.write_all(&[0x21u8; REPLY]).await.unwrap();
            tcp.shutdown().await.unwrap();
        };
        let (report, (), ()) = tokio::join!(
            accepted.serve(address, std::future::pending()),
            async move {
                let (mut app, bridge) = tcp_pair().await;
                let (stats, ()) = tokio::join!(connected.forward(bridge), async {
                    app.write_all(&[0x42u8; PAYLOAD]).await.unwrap();
                    app.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    app.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply.len(), REPLY);
                });
                assert_eq!(
                    stats.expect("forward completed"),
                    ForwardStats {
                        to_peer: u64::try_from(PAYLOAD).unwrap(),
                        from_peer: u64::try_from(REPLY).unwrap(),
                    }
                );
                // The pump finished; the Session drop performs the clean
                // application close that ends the served session.
                drop(connected);
            },
            target_io,
        );
        let report = report.expect("a clean peer close ends the served session ok");
        // The peer's close can overtake the server worker's final bookkeeping:
        // the single stream is then cancelled instead of completed. It is never
        // failed, and byte sums come from completed streams only.
        assert_eq!(report.failed, 0);
        assert_eq!(report.completed + report.cancelled, 1);
        assert_eq!(
            report.bytes_in,
            report.completed * u64::try_from(PAYLOAD).unwrap()
        );
        assert_eq!(
            report.bytes_out,
            report.completed * u64::try_from(REPLY).unwrap()
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("clean peer close acceptance deadline");
}

/// Endpoint teardown is a LOCAL close, never a peer application close: serve()
/// must still report a lost path, proving the fix did not turn every close
/// into a clean end.
#[tokio::test(flavor = "multi_thread")]
async fn a_non_application_close_stays_a_path_error() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (server, _client, mut accepted, _connected) = sessions().await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let (result, ()) = tokio::join!(accepted.serve(address, std::future::pending()), async {
            // Give accept_bi a chance to arm before the local teardown.
            tokio::time::sleep(Duration::from_millis(100)).await;
            server.close().await;
        });
        assert!(matches!(result, Err(ForwardError::PathUnavailable)));
    })
    .await
    .expect("local endpoint teardown classification deadline");
}

mod extra_place;
mod gate;
mod gate_release;
mod rate_policy;
