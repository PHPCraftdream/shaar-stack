//! The `T=4` blocking-slot saturation-round fixture, shared by the ceiling
//! scenario in the parent `threads` module.
//!
//! One gated closure occupies the generation's ONE blocking slot, two excess
//! closures queue unstarted, and the entry counter of the queued closures
//! proves they cannot run while the slot is owned.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::identity::{Identity, PeerKey};
use crate::startup::facade::runtime::generation_tests::{
    PAYLOAD, await_receipt, bounded, loopback, peer_key,
};
use crate::startup::facade::runtime::probe;
use crate::startup::facade::{Client, RunningServer, Server, ServiceStream};

/// Builds one saturation-round Server plus its observation channels: the
/// gated closure occupies the generation's ONE blocking slot, two excess
/// closures queue unstarted, and the entry counter of the queued closures
/// proves they cannot run while the slot is owned.
pub(super) fn saturating_server(
    seed: u8,
) -> (
    Server,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
    Arc<AtomicUsize>,
) {
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (submitted_tx, submitted_rx) = tokio::sync::mpsc::channel(1);
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    // The oneshot entered sender and the non-Clone std gate receiver are
    // parked in slots and taken exactly once, on the first handler
    // invocation, then moved owned into the blocking closure.
    let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
    let gate_slot = Arc::new(Mutex::new(Some(gate_rx)));
    let excess_entered = Arc::new(AtomicUsize::new(0));
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler_armed = Arc::clone(&armed);
    let handler_entered = Arc::clone(&entered_slot);
    let handler_gate = Arc::clone(&gate_slot);
    let handler_excess = Arc::clone(&excess_entered);
    let server = Server::builder(Identity::from_seed([seed; 32]))
        .allow(allowlist_of(seed))
        .bind(loopback())
        .handler(move |_peer: PeerKey, mut stream: ServiceStream| {
            let armed = Arc::clone(&handler_armed);
            let entered_slot = Arc::clone(&handler_entered);
            let submitted = submitted_tx.clone();
            let gate_slot = Arc::clone(&handler_gate);
            let excess_entered = Arc::clone(&handler_excess);
            async move {
                // The REAL round: read the request bytes before the blocking
                // saturation starts, so the echo is this stream's own payload.
                let mut request = Vec::new();
                let _ = stream.read_to_end(&mut request).await;
                // Only the FIRST stream drives the blocking saturation.
                if !armed.swap(true, Ordering::SeqCst) {
                    let entered = entered_slot
                        .lock()
                        .expect("the entered slot is not poisoned")
                        .take()
                        .expect("the entered sender is armed exactly once");
                    let gate = gate_slot
                        .lock()
                        .expect("the gate slot is not poisoned")
                        .take()
                        .expect("the gate receiver is armed exactly once");
                    let gated = tokio::task::spawn_blocking(move || {
                        let _exit = probe::note_blocking_enter();
                        // A oneshot send is synchronous: no dropped future.
                        let _ = entered.send(());
                        // Hold the ONE blocking slot until the gate opens.
                        let _ = gate.recv();
                    });
                    // These two queue unstarted: the blocking pool has one
                    // slot. Their bodies increment the entry counter the
                    // moment they actually run.
                    let excess_counter = Arc::clone(&excess_entered);
                    let excess_a = tokio::task::spawn_blocking(move || {
                        excess_counter.fetch_add(1, Ordering::SeqCst);
                        let _exit = probe::note_blocking_enter();
                    });
                    let excess_counter = Arc::clone(&excess_entered);
                    let excess_b = tokio::task::spawn_blocking(move || {
                        excess_counter.fetch_add(1, Ordering::SeqCst);
                        let _exit = probe::note_blocking_enter();
                    });
                    let _ = submitted.send(()).await;
                    let _ = gated.await;
                    let _ = excess_a.await;
                    let _ = excess_b.await;
                }
                // Echo the exact request only after the gated and queued
                // closures finished; shutdown then ends the reply side.
                let _ = stream.write_all(&request).await;
                let _ = stream.shutdown().await;
            }
        })
        .build()
        .expect("the Server builds");
    (server, entered_rx, submitted_rx, gate_tx, excess_entered)
}

/// The allowlist of one saturation-round Server: only its paired Client's
/// key (`seed + 1`, as the round's Client is seeded).
fn allowlist_of(seed: u8) -> crate::startup::facade::AllowList {
    crate::startup::facade::AllowList::new([peer_key(seed.wrapping_add(1))])
        .expect("the allowlist builds")
}

/// Drives one full blocking-slot saturation round on a freshly built
/// saturating Server: starts it, runs the real gated round (asserting the
/// single blocking slot at the gated boundary and that the queued closures
/// only entered after the gate opened), stops the Client, and returns the
/// still-running Server for the caller's joined shutdown.
pub(super) async fn drive_saturation_round(seed: u8) -> RunningServer {
    let (server, entered, mut submitted, gate_tx, excess) = saturating_server(seed);
    let server_key = server.address();
    let server = server.start().await.expect("the Server starts");
    let client = Client::builder(Identity::from_seed([seed.wrapping_add(1); 32]), server_key)
        .server_address(server.local_addr().expect("the Server bound loopback"))
        .build()
        .expect("the Client builds")
        .start()
        .await
        .expect("the Client starts");
    let mut stream = bounded("connect resolves in time", client.connect())
        .await
        .expect("connect succeeds");
    stream
        .write_all(PAYLOAD)
        .await
        .expect("the payload is sent");
    stream.shutdown().await.expect("the write side closes");
    // The gated closure holds the slot; the excess closures are submitted.
    bounded("the gated closure enters", entered)
        .await
        .expect("the gated closure entered");
    bounded("the excess is submitted", submitted.recv())
        .await
        .expect("the excess closures were submitted");
    // Hand arithmetic for the expected start delta: `note_blocking_enter()`
    // receipts count CLOSURE ENTRIES, and the gated closure's entry is
    // already included in `blocking_before` (the read happens at the gated
    // boundary, after the oneshot above fired). Only the TWO queued
    // closures are still expected to enter, so the awaited delta below is
    // exactly `blocking_before + 2`. `saturating_sub` keeps the compare
    // overflow-safe if a gated receipt retired before a queued entry lands.
    let blocking_before = probe::class_receipt("blocking").2;
    let (live, peak, _) = probe::class_receipt("blocking");
    assert_eq!((live, peak), (1, 1), "at most one closure runs; two queue");
    assert_eq!(
        excess.load(Ordering::SeqCst),
        0,
        "a queued closure entered while the gate owned the only slot",
    );
    let _ = gate_tx.send(());
    bounded(
        "the queued closures complete after the gate opens",
        await_receipt(|| {
            // Overflow-safe: delta = starts - before, expected exactly 2
            // (see the hand arithmetic comment above).
            probe::class_receipt("blocking")
                .2
                .saturating_sub(blocking_before)
                == 2
        }),
    )
    .await;
    assert_eq!(
        excess.load(Ordering::SeqCst),
        2,
        "both queued closures entered only after the gate opened",
    );
    // The round is real: the handler echoed this stream's exact payload
    // after the blocking closures finished; the bounded await is only a
    // hang watchdog, the reply content is the oracle.
    let mut reply = Vec::new();
    bounded("the echo arrives in time", stream.read_to_end(&mut reply))
        .await
        .expect("the echo reads");
    assert_eq!(reply, PAYLOAD, "the round echoed the exact payload");
    client.shutdown().await.expect("the Client stops");
    server
}
