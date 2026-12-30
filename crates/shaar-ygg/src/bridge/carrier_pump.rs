use std::{
    future::Future,
    io,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use tokio::task::JoinHandle;

use super::carrier_state::{Outgoing, Shared};
use super::write_stderr_line;
use crate::bridge::DatagramError;

/// Longest one datagram may take to leave through the core.
const SEND_BUDGET: Duration = Duration::from_secs(1);

/// Caller-driven owner of the bounded carrier writer task.
pub struct YggPump {
    shared: Arc<Shared>,
    task: Option<JoinHandle<io::Result<()>>>,
    finished: bool,
    outcome: Option<io::ErrorKind>,
    /// Test-only handle that lets a test hold the spawned writer right after
    /// its first dequeue. Always `None` outside `cfg(test)`.
    #[cfg(test)]
    gate: Option<Arc<TestCloseGate>>,
}

/// A deterministic close-race gate: the writer signals `dequeued` once it has
/// taken a datagram off the queue and parks on `release` until the test lets
/// it send. Lives in the writer task's task-local scope, so production builds
/// never touch it.
#[cfg(test)]
struct TestCloseGate {
    dequeued: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    parked: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
tokio::task_local! {
    static TEST_CLOSE_GATE: Option<Arc<TestCloseGate>>;
}

impl std::fmt::Debug for YggPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("YggPump(..)")
    }
}

impl YggPump {
    pub(super) fn new(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            task: None,
            finished: false,
            outcome: None,
            #[cfg(test)]
            gate: None,
        }
    }

    /// cancel-safe: yes — the retained writer handle survives cancellation.
    pub async fn run(&mut self) -> io::Result<()> {
        if self.finished {
            return self
                .outcome
                .map_or(Ok(()), |kind| Err(io::Error::from(kind)));
        }
        if self.task.is_none() && !self.shared.is_closed() {
            let shared = Arc::clone(&self.shared);
            #[cfg(test)]
            let gate = self.gate.take();
            self.task = Some(tokio::spawn(async move {
                #[cfg(test)]
                let result = TEST_CLOSE_GATE
                    .scope(gate, writer(Arc::clone(&shared)))
                    .await;
                #[cfg(not(test))]
                let result = writer(Arc::clone(&shared)).await;
                if let Err(error) = &result {
                    write_stderr_line(&ended_line(error, shared.dropped()));
                }
                shared.close();
                result
            }));
        }
        let Some(task) = &mut self.task else {
            self.finished = true;
            return Ok(());
        };
        let result = match task.await {
            Ok(result) => result,
            Err(_) => Err(io::ErrorKind::Other.into()),
        };
        self.task = None;
        self.finished = true;
        self.outcome = result.as_ref().err().map(io::Error::kind);
        self.shared.close();
        result
    }

    /// cancel-safe: yes — shutdown and join ownership remain in this pump.
    pub async fn close(&mut self) -> io::Result<()> {
        self.shared.close();
        self.run().await
    }
}

impl Drop for YggPump {
    fn drop(&mut self) {
        self.shared.close();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

async fn writer(shared: Arc<Shared>) -> io::Result<()> {
    #[cfg(test)]
    let gated = TEST_CLOSE_GATE
        .try_with(|gate| gate.is_some())
        .unwrap_or(false);
    write_all(&shared, |outgoing| async move {
        // Test gate: the first datagram taken off the queue signals the test
        // and parks in front of its send until the test releases it.
        #[cfg(test)]
        if gated {
            let gate = TEST_CLOSE_GATE
                .with(|gate| Arc::clone(gate.as_ref().expect("gated scope checked above")));
            if !gate.parked.swap(true, Ordering::SeqCst) {
                gate.dequeued.notify_one();
                gate.release.notified().await;
            }
        }
        let result = outgoing.sender.send(&outgoing.bytes, SEND_BUDGET).await;
        #[cfg(test)]
        if gated {
            assert_eq!(result, Err(DatagramError::Revoked));
        }
        result
    })
    .await
}

/// Sends what the queue yields. A refused or late datagram, or one whose binding the carrier took
/// away, is lost, which an unreliable carrier allows and QUIC repairs; only a closed, revoked or
/// misused carrier ends the writer.
async fn write_all<F, Fut>(shared: &Shared, mut send: F) -> io::Result<()>
where
    F: FnMut(Outgoing) -> Fut,
    Fut: Future<Output = Result<(), DatagramError>>,
{
    while let Some(outgoing) = shared.next().await? {
        let retired = Arc::clone(&outgoing.retired);
        let Err(failure) = send(outgoing).await else {
            continue;
        };
        // Only the revocation that taking the binding away causes; any other failure counts.
        if matches!(failure, DatagramError::Revoked) && retired.load(Ordering::Acquire) {
            continue;
        }
        let Some(reason) = drop_reason(&failure) else {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, failure));
        };
        let total = shared.note_dropped();
        if reports(total) {
            write_stderr_line(&dropped_line(reason, total));
        }
    }
    Ok(())
}

/// Whether the drop that brought the total to `total` is printed: the 1st, 2nd, 4th, 8th and so
/// on, so a carrier that drops all the time prints at most 64 lines in the life of a process.
pub(super) fn reports(total: u64) -> bool {
    total.is_power_of_two()
}

/// The word for a send failure that costs one datagram and not the carrier; `None` ends the writer.
fn drop_reason(failure: &DatagramError) -> Option<&'static str> {
    match failure {
        DatagramError::Busy => Some("busy"),
        DatagramError::TimedOut => Some("timed-out"),
        DatagramError::Transport(_) => Some("transport"),
        _ => None,
    }
}

/// The operator line of a dropped datagram, printed at the 1st, 2nd, 4th, 8th drop and so on.
fn dropped_line(reason: &str, total: u64) -> String {
    format!("shaar: ygg carrier-send dropped reason={reason} total={total}")
}

/// The word for why the writer ended with an error; never an address, a key or upstream text.
fn stop_reason(error: &io::Error) -> &'static str {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<DatagramError>())
    {
        Some(DatagramError::Closed) => "closed",
        Some(DatagramError::Revoked) => "revoked",
        Some(DatagramError::AlreadyRegistered) => "registered",
        _ => "other",
    }
}

/// The operator line of a writer that ended with an error, with the datagrams it dropped before.
fn ended_line(error: &io::Error, dropped: u64) -> String {
    format!(
        "shaar: ygg carrier-pump ended reason={} dropped={dropped}",
        stop_reason(error)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::DatagramError;
    use crate::test_support::{BUDGET, start_listener};
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_close_retains_writer_join_until_repeat_call() {
        let (transport, _) = start_listener(0xDA).await;
        let bridge = crate::YggBridge::new(transport, []);
        let cap = bridge.open_datagrams([0x5A; 32], BUDGET).await.unwrap();
        let shared = Arc::new(Shared::new(vec![([0x5A; 32], cap.sender())]).unwrap());
        let mut pump = YggPump::new(Arc::clone(&shared));
        let mut run = Box::pin(pump.run());
        poll_fn(|cx| {
            assert!(run.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(run);
        let mut closing = Box::pin(pump.close());
        poll_fn(|cx| {
            assert!(closing.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(closing);
        tokio::time::timeout(BUDGET, pump.close())
            .await
            .expect("retained writer join deadline")
            .unwrap();
        assert!(shared.is_closed());
        assert!(pump.task.is_none());
        bridge.close().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn writer_send_failure_closes_all_capabilities_and_is_cached() {
        let (transport, _) = start_listener(0xD9).await;
        let bridge = crate::YggBridge::new(transport, []);
        let capability = bridge.open_datagrams([0x59; 32], BUDGET).await.unwrap();
        let sender = capability.sender();
        let shared = Arc::new(Shared::new(vec![([0x59; 32], sender.clone())]).unwrap());
        let address = shared.peer_address(&[0x59; 32]).unwrap();
        let mut pump = YggPump::new(Arc::clone(&shared));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(matches!(
            shared.poll_send(&mut cx, &address, b"will fail after revoke"),
            std::task::Poll::Ready(Ok(()))
        ));
        sender.revoke();
        tokio::time::timeout(BUDGET, pump.run())
            .await
            .expect("writer failure deadline")
            .expect_err("revoked queued sender fails");
        assert!(shared.is_closed());
        assert_eq!(
            sender.send(b"late", BUDGET).await,
            Err(DatagramError::Revoked)
        );
        assert_eq!(
            pump.close().await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        bridge.close().await.unwrap();
    }

    /// A carrier over a real bridge with `count` one-byte datagrams (0, 1, 2, ...) queued. The seed
    /// is the transport key of the whole test process: no other case of the crate may use it.
    async fn queued(seed: u8, count: u8) -> (crate::YggBridge, Arc<Shared>) {
        let (transport, _) = start_listener(seed).await;
        let bridge = crate::YggBridge::new(transport, []);
        let capability = bridge.open_datagrams([seed; 32], BUDGET).await.unwrap();
        let shared = Arc::new(Shared::new(vec![([seed; 32], capability.sender())]).unwrap());
        let address = shared.peer_address(&[seed; 32]).unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        for index in 0..count {
            assert!(matches!(
                shared.poll_send(&mut cx, &address, &[index]),
                Poll::Ready(Ok(()))
            ));
        }
        (bridge, shared)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_or_late_datagram_is_dropped_and_the_writer_goes_on() {
        const CHILD: &str = "SHAAR_YGG_CLOSED_STDERR_CHILD";
        const MARKER: &str = "YGG_DROP_SCENARIO_COMPLETED";
        if std::env::var_os(CHILD).is_none() {
            use std::process::{Command, Stdio};

            let (reader, writer) = std::io::pipe().expect("make stderr pipe");
            drop(reader);
            let output = Command::new(std::env::current_exe().expect("locate test harness"))
                .args([
                    "--exact",
                    "bridge::carrier_pump::tests::a_refused_or_late_datagram_is_dropped_and_the_writer_goes_on",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::from(writer))
                .output()
                .expect("run child with closed stderr");
            assert!(
                output.status.success(),
                "drop scenario child failed: {}",
                output.status
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains(MARKER),
                "child did not complete the live drop scenario"
            );
            return;
        }

        let (bridge, shared) = queued(0xE4, 5).await;
        let mut script = std::collections::VecDeque::from([
            Err(DatagramError::Busy),
            Err(DatagramError::TimedOut),
            Err(DatagramError::Transport(crate::YggError::Io(
                "refused".to_owned(),
            ))),
            Ok(()),
            Ok(()),
        ]);
        let mut seen = Vec::new();
        let closer = Arc::clone(&shared);
        let result = tokio::time::timeout(
            BUDGET,
            write_all(&shared, |outgoing| {
                seen.push(outgoing.bytes[0]);
                let last = seen.len() == 5;
                let closer = Arc::clone(&closer);
                let next = script
                    .pop_front()
                    .expect("one scripted result per datagram");
                async move {
                    // The fifth datagram is the last one queued: closing the carrier ends the writer.
                    if last {
                        closer.close();
                    }
                    next
                }
            }),
        )
        .await
        .expect("writer deadline");
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            seen,
            [0, 1, 2, 3, 4],
            "every datagram was offered, in order"
        );
        assert_eq!(shared.dropped(), 3);
        bridge.close().await.unwrap();
        if std::env::var_os("SHAAR_YGG_CLOSED_STDERR_CHILD").is_some() {
            println!("YGG_DROP_SCENARIO_COMPLETED");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_closed_revoked_or_misused_carrier_ends_the_writer_and_the_count_stays() {
        for (seed, failure, reason) in [
            (0xE5, DatagramError::Closed, "closed"),
            (0xE6, DatagramError::Revoked, "revoked"),
            (0xE7, DatagramError::AlreadyRegistered, "registered"),
            (0xE8, DatagramError::Oversize { len: 9, mtu: 8 }, "other"),
        ] {
            let (bridge, shared) = queued(seed, 3).await;
            // One datagram is dropped first, then the terminal failure ends the writer at once.
            let mut script =
                std::collections::VecDeque::from([Err(DatagramError::Busy), Err(failure.clone())]);
            let mut calls = 0;
            let result = tokio::time::timeout(
                BUDGET,
                write_all(&shared, |_| {
                    calls += 1;
                    let next = script.pop_front().expect("no datagram after the failure");
                    async move { next }
                }),
            )
            .await
            .expect("writer deadline");
            let error = result.expect_err("a terminal failure ends the writer");
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{failure:?}");
            assert_eq!(
                calls, 2,
                "the third datagram is never sent after {failure:?}"
            );
            assert_eq!(shared.dropped(), 1, "{failure:?}");
            assert_eq!(
                ended_line(&error, shared.dropped()),
                format!("shaar: ygg carrier-pump ended reason={reason} dropped=1")
            );
            bridge.close().await.unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_datagram_of_a_binding_that_was_taken_away_does_not_end_the_writer() {
        let (transport, _) = start_listener(0xE9).await;
        let bridge = crate::YggBridge::new(transport, []);
        let peer = [0xE9; 32];
        let capability = bridge.open_datagrams(peer, BUDGET).await.unwrap();
        let shared = Arc::new(Shared::new(vec![(peer, capability.sender())]).unwrap());
        let address = shared.peer_address(&peer).unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        for index in 0..2 {
            assert!(matches!(
                shared.poll_send(&mut cx, &address, &[index]),
                Poll::Ready(Ok(()))
            ));
        }
        // Taken away as the carrier does it: retired first, then revoked.
        assert_eq!(shared.retire_except(&[]), [peer]);
        drop(capability);
        // A later send to the address is accepted and lost, not an error of the endpoint.
        assert!(matches!(
            shared.poll_send(&mut cx, &address, b"late"),
            Poll::Ready(Ok(()))
        ));
        let closer = Arc::clone(&shared);
        let mut calls = 0;
        let result = tokio::time::timeout(
            BUDGET,
            write_all(&shared, |outgoing| {
                calls += 1;
                let last = calls == 2;
                let closer = Arc::clone(&closer);
                async move {
                    // The real send over the revoked registration.
                    let sent = outgoing.sender.send(&outgoing.bytes, SEND_BUDGET).await;
                    assert_eq!(sent, Err(DatagramError::Revoked));
                    if last {
                        closer.close();
                    }
                    sent
                }
            }),
        )
        .await
        .expect("writer deadline");
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(calls, 2, "both queued datagrams were offered and lost");
        assert_eq!(shared.dropped(), 0);
        bridge.close().await.unwrap();
    }

    /// `Shared::close` retires a binding before revoking its sender, so a send
    /// already in flight at the close fails `Revoked` without ending the writer.
    #[tokio::test(flavor = "current_thread")]
    async fn a_carrier_close_during_an_in_flight_send_ends_the_writer_cleanly() {
        // Two-byte wide identity: no other fixture seed starts with 0xEB 0x17.
        let mut seed = [0x17_u8; 32];
        seed[..2].copy_from_slice(&[0xEB, 0x17]);
        let transport = crate::YggTransport::start(crate::YggConfig {
            seed,
            listen: Vec::new(),
            peers: Vec::new(),
            allowed_public_keys: Vec::new(),
            group_password: None,
        })
        .await
        .expect("transport starts");
        let bridge = crate::YggBridge::new(transport, []);
        let peer = [0xB7; 32];
        let capability = bridge.open_datagrams(peer, BUDGET).await.unwrap();
        let shared = Arc::new(Shared::new(vec![(peer, capability.sender())]).unwrap());
        let address = shared.peer_address(&peer).unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            shared.poll_send(&mut cx, &address, b"in flight"),
            Poll::Ready(Ok(()))
        ));
        let closer = Arc::clone(&shared);
        let mut calls = 0;
        let result = tokio::time::timeout(
            BUDGET,
            write_all(&shared, |outgoing| {
                calls += 1;
                let closer = Arc::clone(&closer);
                async move {
                    closer.close();
                    let sent = outgoing.sender.send(&outgoing.bytes, SEND_BUDGET).await;
                    assert_eq!(sent, Err(DatagramError::Revoked));
                    sent
                }
            }),
        )
        .await
        .expect("writer deadline");
        assert!(
            result.is_ok(),
            "the close-race revoke must not end the writer: {result:?}"
        );
        assert_eq!(calls, 1, "the closed carrier offers no further datagrams");
        assert_eq!(
            shared.dropped(),
            0,
            "a retired revoke is not counted as a drop"
        );
        assert!(shared.is_closed());
        bridge.close().await.unwrap();
    }

    /// The real pump, parked by a test gate between the dequeue and the send,
    /// is closed underneath it and still ends cleanly with nothing counted as
    /// dropped.
    #[tokio::test(flavor = "current_thread")]
    async fn a_close_racing_a_parked_pump_ends_it_cleanly_with_no_drops() {
        // Two-byte wide identity: no other fixture seed starts with 0xF2 0x01.
        let mut seed = [0_u8; 32];
        seed[..2].copy_from_slice(&[0xF2, 1]);
        let transport = crate::YggTransport::start(crate::YggConfig {
            seed,
            listen: Vec::new(),
            peers: Vec::new(),
            allowed_public_keys: Vec::new(),
            group_password: None,
        })
        .await
        .expect("transport starts");
        let bridge = crate::YggBridge::new(transport, []);
        let peer = [0xB9; 32];
        let capability = bridge.open_datagrams(peer, BUDGET).await.unwrap();
        let shared = Arc::new(Shared::new(vec![(peer, capability.sender())]).unwrap());
        let address = shared.peer_address(&peer).unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            shared.poll_send(&mut cx, &address, b"parked"),
            Poll::Ready(Ok(()))
        ));
        let gate = Arc::new(TestCloseGate {
            dequeued: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
            parked: std::sync::atomic::AtomicBool::new(false),
        });
        let mut pump = YggPump::new(Arc::clone(&shared));
        pump.gate = Some(Arc::clone(&gate));
        // The real close retires and revokes the binding while the writer sits
        // parked in front of its send.
        let (result, ()) = tokio::time::timeout(BUDGET, async {
            tokio::join!(pump.run(), async {
                gate.dequeued.notified().await;
                shared.close();
                gate.release.notify_one();
            })
        })
        .await
        .expect("pump completion deadline");
        result.expect("the close-race pump ends cleanly");
        assert!(shared.is_closed());
        assert_eq!(
            shared.dropped(),
            0,
            "the revoked send of a retired binding is not a drop"
        );
        bridge.close().await.unwrap();
    }

    /// The close hides the revocation that it causes and no other terminal failure.
    #[tokio::test(flavor = "current_thread")]
    async fn a_carrier_close_does_not_hide_another_terminal_failure() {
        // Two-byte wide identity: no other fixture seed starts with 0xEB 0x18.
        let mut seed = [0x18_u8; 32];
        seed[..2].copy_from_slice(&[0xEB, 0x18]);
        let transport = crate::YggTransport::start(crate::YggConfig {
            seed,
            listen: Vec::new(),
            peers: Vec::new(),
            allowed_public_keys: Vec::new(),
            group_password: None,
        })
        .await
        .expect("transport starts");
        let bridge = crate::YggBridge::new(transport, []);
        let peer = [0xB8; 32];
        let capability = bridge.open_datagrams(peer, BUDGET).await.unwrap();
        let shared = Arc::new(Shared::new(vec![(peer, capability.sender())]).unwrap());
        let address = shared.peer_address(&peer).unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            shared.poll_send(&mut cx, &address, b"in flight"),
            Poll::Ready(Ok(()))
        ));
        let closer = Arc::clone(&shared);
        let result = tokio::time::timeout(
            BUDGET,
            write_all(&shared, |_outgoing| {
                let closer = Arc::clone(&closer);
                async move {
                    closer.close();
                    Err(DatagramError::Closed)
                }
            }),
        )
        .await
        .expect("writer deadline");
        let failure = result.expect_err("a closed bridge still ends the writer");
        assert_eq!(failure.kind(), io::ErrorKind::BrokenPipe);
        bridge.close().await.unwrap();
    }

    #[test]
    fn only_a_refused_or_late_send_costs_a_datagram_and_not_the_carrier() {
        let yggdrasil = crate::YggError::Io("x".to_owned());
        for (failure, reason) in [
            (DatagramError::Busy, Some("busy")),
            (DatagramError::TimedOut, Some("timed-out")),
            (DatagramError::Transport(yggdrasil), Some("transport")),
            (DatagramError::Closed, None),
            (DatagramError::Revoked, None),
            (DatagramError::AlreadyRegistered, None),
            (DatagramError::Oversize { len: 9, mtu: 8 }, None),
        ] {
            assert_eq!(drop_reason(&failure), reason, "{failure:?}");
        }
    }

    #[test]
    fn the_drop_line_prints_at_powers_of_two_only_and_has_one_grammar() {
        let printed: Vec<u64> = (0..=9_u64).filter(|total| reports(*total)).collect();
        assert_eq!(printed, [1, 2, 4, 8]);
        assert!(reports(1 << 63) && !reports(u64::MAX));
        assert_eq!(
            dropped_line("timed-out", 4),
            "shaar: ygg carrier-send dropped reason=timed-out total=4"
        );
        // An error that carries no datagram failure (a panicked writer, a carrier that vanished)
        // reads as `other`, never as its text.
        let other = io::Error::other("secret text");
        assert_eq!(
            ended_line(&other, 0),
            "shaar: ygg carrier-pump ended reason=other dropped=0"
        );
    }
}
