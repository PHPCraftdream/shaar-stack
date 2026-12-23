// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
//! One-client loopback UDP gate for real silent native packet loss.

use crate::network::signaling::ports::recv_past_reset;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// Per-direction relay counters, the first receive error and task completion.
struct GateState {
    client_passed: AtomicUsize,
    client_dropped: AtomicUsize,
    server_passed: AtomicUsize,
    server_dropped: AtomicUsize,
    errors: AtomicUsize,
    first_error: Mutex<Option<GateError>>,
    finished: AtomicBool,
}

impl GateState {
    fn new() -> Self {
        Self {
            client_passed: AtomicUsize::new(0),
            client_dropped: AtomicUsize::new(0),
            server_passed: AtomicUsize::new(0),
            server_dropped: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
            first_error: Mutex::new(None),
            finished: AtomicBool::new(false),
        }
    }

    /// Records one receive error before the relay keeps its existing panic.
    fn fail(&self, direction: &'static str, error: &io::Error, local: SocketAddr) {
        self.errors.fetch_add(1, Ordering::SeqCst);
        let mut first = self
            .first_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if first.is_none() {
            *first = Some(GateError {
                direction,
                os_code: error.raw_os_error(),
                local,
            });
        }
    }
}

/// One direction, raw OS code and local address of a gate receive error.
#[derive(Clone, Copy, Debug)]
pub(in crate::network) struct GateError {
    pub(in crate::network) direction: &'static str,
    pub(in crate::network) os_code: Option<i32>,
    pub(in crate::network) local: SocketAddr,
}

/// Relay counters and task state read at one checkpoint; observation only.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::network) struct GateSnapshot {
    pub(in crate::network) client_passed: usize,
    pub(in crate::network) client_dropped: usize,
    pub(in crate::network) server_passed: usize,
    pub(in crate::network) server_dropped: usize,
    pub(in crate::network) errors: usize,
    pub(in crate::network) finished: bool,
    pub(in crate::network) error: Option<GateError>,
}

/// Cloneable read handle of a running gate, kept by the failure-only trace.
#[derive(Clone)]
pub(in crate::network) struct GateHandle {
    state: Arc<GateState>,
}

impl GateHandle {
    pub(in crate::network) fn snapshot(&self) -> GateSnapshot {
        let error = *self
            .state
            .first_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        GateSnapshot {
            client_passed: self.state.client_passed.load(Ordering::SeqCst),
            client_dropped: self.state.client_dropped.load(Ordering::SeqCst),
            server_passed: self.state.server_passed.load(Ordering::SeqCst),
            server_dropped: self.state.server_dropped.load(Ordering::SeqCst),
            errors: self.state.errors.load(Ordering::SeqCst),
            finished: self.state.finished.load(Ordering::SeqCst),
            error,
        }
    }
}

/// Marks the relay task as finished on a normal end and on a panic unwind.
struct Finished(Arc<GateState>);

impl Drop for Finished {
    fn drop(&mut self) {
        self.0.finished.store(true, Ordering::SeqCst);
    }
}

pub(crate) struct NativeGate {
    pub(crate) address: SocketAddr,
    blocked: Arc<AtomicBool>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<(usize, usize)>,
    state: Arc<GateState>,
}

impl NativeGate {
    /// cancel-safe: YES — no task exists until both owned loopback binds finish.
    pub(crate) async fn start(upstream: SocketAddr) -> Self {
        assert!(upstream.ip().is_loopback() && upstream.is_ipv4());
        let front = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("gate front binds");
        let back = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("gate back binds");
        let address = front.local_addr().expect("gate address");
        let back_address = back.local_addr().expect("gate back address");
        let blocked = Arc::new(AtomicBool::new(false));
        let state = Arc::new(GateState::new());
        let gate = Arc::clone(&state);
        let signal = Arc::clone(&blocked);
        let (stop, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _finished = Finished(Arc::clone(&gate));
            let mut from_client = vec![0_u8; 65_536];
            let mut from_server = vec![0_u8; 65_536];
            let mut client = None;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    received = recv_past_reset(&front, &mut from_client) => {
                        let (size, source) = received.unwrap_or_else(|error| {
                            gate.fail("c2s", &error, address);
                            panic!("gate receives client packet: {error:?}")
                        });
                        assert!(source.ip().is_loopback());
                        assert_eq!(
                            *client.get_or_insert(source),
                            source,
                            "one pinned client per gate"
                        );
                        if signal.load(Ordering::SeqCst) {
                            gate.client_dropped.fetch_add(1, Ordering::SeqCst);
                        } else {
                            back.send_to(&from_client[..size], upstream)
                                .await
                                .expect("gate passes upstream");
                            gate.client_passed.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    received = recv_past_reset(&back, &mut from_server) => {
                        let (size, source) = received.unwrap_or_else(|error| {
                            gate.fail("s2c", &error, back_address);
                            panic!("gate receives server packet: {error:?}")
                        });
                        assert_eq!(source, upstream, "only the owned upstream may reply");
                        if signal.load(Ordering::SeqCst) {
                            gate.server_dropped.fetch_add(1, Ordering::SeqCst);
                        } else {
                            front
                                .send_to(
                                    &from_server[..size],
                                    client.expect("client preceded reply"),
                                )
                                .await
                                .expect("gate passes downstream");
                            gate.server_passed.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            }
            let passed = gate.client_passed.load(Ordering::SeqCst)
                + gate.server_passed.load(Ordering::SeqCst);
            let dropped = gate.client_dropped.load(Ordering::SeqCst)
                + gate.server_dropped.load(Ordering::SeqCst);
            (passed, dropped)
        });
        Self {
            address,
            blocked,
            stop,
            task,
            state,
        }
    }

    /// Starts silent loss without closing either endpoint or emitting an error.
    pub(crate) fn block(&self) -> Instant {
        let started = Instant::now();
        self.blocked.store(true, Ordering::SeqCst);
        started
    }

    /// Ends the silent loss: datagrams pass again from now on.
    pub(crate) fn unblock(&self) {
        self.blocked.store(false, Ordering::SeqCst);
    }

    /// Read handle of the relay counters; it never drives the relay.
    pub(in crate::network) fn handle(&self) -> GateHandle {
        GateHandle {
            state: Arc::clone(&self.state),
        }
    }

    /// cancel-safe: NO — consumes the join handle; callers retain this stop to completion.
    pub(crate) async fn stop(self) -> (usize, usize) {
        let _ = self.stop.send(());
        self.task.await.expect("gate task joins")
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// Regression: on Windows a reply forwarded to the closed port of a client came back as an
    /// error of the next receive, and the relay panicked while a case closed its two ends.
    #[tokio::test]
    async fn a_client_that_closed_first_does_not_end_the_relay() {
        let upstream = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("the upstream binds");
        let gate = NativeGate::start(upstream.local_addr().expect("its address")).await;
        let client = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("the client binds");
        client
            .send_to(b"a", gate.address)
            .await
            .expect("the client sends");
        let mut packet = [0_u8; 8];
        let (_, relay) = upstream
            .recv_from(&mut packet)
            .await
            .expect("the upstream hears the client");
        drop(client);
        let handle = gate.handle();
        // The relay reads its front before its back, so the report of the first reply is read
        // before the second reply passes.
        for passed in 1..=2 {
            upstream
                .send_to(b"b", relay)
                .await
                .expect("the upstream replies");
            tokio::time::timeout(Duration::from_secs(10), async {
                while handle.snapshot().server_passed < passed {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the relay forwards the reply");
        }
        assert_eq!(gate.stop().await, (3, 0));
    }
}
