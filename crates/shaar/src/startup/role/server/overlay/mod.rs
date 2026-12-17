// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The overlay adapter ingress of the live Server (ADAPTER-B4).
//!
//! The registry is empty by default, so a Server without adapters runs the
//! previous loop unchanged. When the live role ingress starts, ONE
//! long-lived tracked acceptor task is spawned per registered adapter. Each
//! acceptor owns its adapter outright and loops `accept(deadline, slots)`
//! with the Server's exact shared admission pool; a yielded `Quic` bearer is
//! consumed into the adapter's own bounded carrier handshake under its own
//! deadline, and every completed outcome (`Session`, `Refused`, `Capacity`)
//! is sent through ONE bounded mpsc channel to the accept loop. A full
//! channel blocks only that acceptor — no other acceptor, no other select
//! arm. The live accept loop receives the message as one more select arm
//! under the default (unbiased, uniformly random) `tokio::select!` order, so
//! no arm can starve another and the native, Yggdrasil, hit, pump and
//! shutdown processing are preserved exactly as before; the completed
//! `Session` still goes through the SAME dispatcher ingress
//! (`admit_or_reject` exactly once) and, once admitted, is served under its
//! distinct `PathKind::Backup(id)` label. A bearer without a carrier
//! handshake carries no authenticated Session and no recorded provenance, so
//! it is refused before any handler or target is reached.
//!
//! The acceptor tasks are tracked on `ServerParts` together with the
//! receiver and their stop watch; the joined close signals stop, waits for
//! every acceptor to execute `adapter.close` within a shared TOTAL deadline
//! for the whole join phase, and joins them, recording an unexpected panic or
//! close failure. An acceptor whose own close hangs past the total deadline
//! is aborted once, and the aborted handles are joined under ONE shared
//! abort-grace deadline, so the grace extends the close by a fixed bound at
//! most — never multiplied per task. Stop-cancellation during a pending
//! accept or handshake is normal
//! (the stop arm wins the acceptor's own select) and is never a close
//! failure. If the `run` waiter is cancelled, the tasks and the bounded
//! receiver stay on the parts, so the next `run` resumes them with no lost
//! channel. When the role closes before the acceptors were started, the
//! registry's adapters are still there and are closed directly by the joined
//! close.
//!
//! Honest capability note (ADAPTER-B4 FOLLOW-UP-4): the admission pool the
//! Server hands across the acceptance/handshake boundary is now the
//! encapsulated [`AdmissionSlots`] handle — the raw semaphore stays
//! private to `network/admission`, so a carrier can clone the handle,
//! compare its `pool_token` (pointer-identical provenance), read its
//! permits via `available_permits`, and acquire a slot through its
//! non-queued `try_admit`, but never receives the raw `Arc` itself.
//! Carriers build sessions over exactly the pool capability the native
//! path uses, through these provided methods.

#[cfg(test)]
mod acceptor_cases;
#[cfg(test)]
mod dispatch_cases;
#[cfg(test)]
mod pool_cases;
#[cfg(test)]
mod registry_cases;
#[cfg(test)]
mod role_cases;
#[cfg(test)]
mod tests;

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::network::Session;
use crate::path::{AdapterError, AdmissionSlots, BackupId, Bearer, OverlayAdapter};

use super::dispatch::Rejection;

use crate::network::observe::SinkContext;
use crate::startup::facade::WorkLane;

/// Bound of one adapter acceptance attempt, per acceptor turn.
pub(in crate::startup::role) const ACCEPT_WINDOW: Duration = Duration::from_secs(5);
/// Bound of one bearer's carrier handshake. Production keeps the five-second
/// window; test builds widen it to one hour so a test that injects its own
/// hour-long deadline into the carrier future cannot have the OUTER wrapper
/// here expire first and mask the behavior under test (e.g. the stop arm in
/// `acceptor_task`) — with the wrapper widened, only removing that arm keeps
/// a pending handshake's drop gate held beyond the tests' bounded waits.
#[cfg(not(test))]
pub(in crate::startup::role) const HANDSHAKE_WINDOW: Duration = Duration::from_secs(5);
/// The test-build widening of [`HANDSHAKE_WINDOW`]: one hour.
#[cfg(test)]
pub(in crate::startup::role) const HANDSHAKE_WINDOW: Duration = Duration::from_secs(3600);
/// Bounded pause after a `Capacity` answer or a bounded deadline miss, so a
/// saturated or silent adapter does not spin its acceptor task.
pub(in crate::startup::role) const IDLE_WINDOW: Duration = Duration::from_millis(10);
/// Capacity of the ONE bounded acceptor result channel. There are at most
/// `MAX_BACKUPS` (8) acceptor tasks, so the channel can hold one message per
/// acceptor and no acceptor is ever structurally unable to report. Kept as a
/// local constant because `MAX_BACKUPS` lives in the private `path::model`
/// module without a crate-wide re-export; the registry builder already caps
/// registrations at that same 8.
pub(in crate::startup::role) const ACCEPTOR_CHANNEL_CAP: usize = 8;

/// The ServerRole-owned shared slot the closed adapters return to. Each
/// acceptor owns its adapter outright while live; when its own close
/// completes it pushes the object back here, so after `shutdown` the role
/// can observe the exact registered adapter objects again. The lock is
/// taken only for a synchronous push of one entry — never held across an
/// await — and holds at most `MAX_BACKUPS` (8) entries.
pub(in crate::startup::role) type ReturnedAdapters =
    std::sync::Arc<std::sync::Mutex<Vec<(BackupId, Box<dyn OverlayAdapter>)>>>;

/// A fresh, empty returned-adapter slot.
pub(in crate::startup::role) fn returned_adapters() -> ReturnedAdapters {
    std::sync::Arc::new(std::sync::Mutex::new(Vec::new()))
}

/// Returns one closed adapter to the shared ServerRole-owned slot. Called
/// synchronously after the adapter's own close resolved, so the lock is
/// never held across an await.
pub(in crate::startup::role) fn return_adapter(
    slot: &ReturnedAdapters,
    id: BackupId,
    adapter: Box<dyn OverlayAdapter>,
) {
    slot.lock()
        .expect("the returned-adapter slot locks")
        .push((id, adapter));
}

/// One completed overlay turn, as reported by an acceptor task.
#[derive(Debug)]
pub(in crate::startup::role) enum AcceptorMessage {
    /// A carrier handshake finished: admit once or classify the refusal.
    /// A `Capacity` error is the adapter's own admission answer and is
    /// surfaced so the loop can emit the capacity event, like any other arm.
    /// The session is boxed to keep this large enum's variant size bounded.
    Session(BackupId, Result<Box<Session>, AdapterError>),
    /// A bearer without a carrier handshake: dropped before any service.
    Refused(BackupId),
}

/// The ONE bounded channel from the acceptor tasks to the accept loop.
pub(in crate::startup::role) type AcceptorReceiver = mpsc::Receiver<AcceptorMessage>;

/// The tracked acceptor tasks: one per registered adapter, at most
/// `MAX_BACKUPS` (8) of them; the joined close signals stop, joins them under
/// a shared total deadline, and aborts only an acceptor whose own
/// `adapter.close` hangs (the aborted handles share one abort-grace
/// deadline, so the grace is bounded globally, not per task).
pub(in crate::startup::role) type AcceptorTasks =
    Vec<tokio::task::JoinHandle<Result<(), AdapterError>>>;
/// The legacy tracked carrier handshakes of the previous in-loop design; the
/// live loop no longer spawns into it, but the bounded joined-close drain
/// over it is kept so the close totals stay as bounded as before.
pub(in crate::startup::role) type HandshakeSet =
    tokio::task::JoinSet<(BackupId, Result<Session, AdapterError>)>;

/// Completes when the stop signal is set or its sender is gone.
async fn stopped(mut stop: watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    let _ = stop.changed().await;
}

/// One bounded channel send that stays interruptible by the stop signal: a
/// send parked on a full channel ends as soon as close drops the receiver
/// (`send().await` returns `Err` on a closed receiver) or stop fires, and a
/// stop while parked is normal shutdown, never a close failure. Returns
/// `false` only when the acceptor must exit the loop.
async fn send_or_stop(
    stop: watch::Receiver<bool>,
    results: &mpsc::Sender<AcceptorMessage>,
    message: AcceptorMessage,
) -> bool {
    tokio::select! {
        biased;
        _ = stopped(stop) => false,
        sent = results.send(message) => sent.is_ok(),
    }
}

/// ONE long-lived acceptor task for a single registered adapter. It owns
/// `adapter` outright. Each turn selects between the stop signal and one
/// bounded `accept(deadline, slots)`; a yielded `Quic` bearer is consumed
/// into the adapter's own bounded carrier handshake (own deadline), raced
/// under a biased select against the same stop watch so close cancels a
/// pending handshake immediately, and the completed outcome goes through the
/// one bounded channel — a full channel blocks only this acceptor and every
/// send stays interruptible by stop. `Deadline`/`Closed` answers just continue
/// the loop (a fresh bounded attempt each turn, no per-turn recreated future
/// polled by hand: the task awaits the real future). On stop the adapter is
/// closed and the object returns to the ServerRole-owned slot; the task ends.
pub(in crate::startup::role) async fn acceptor_task(
    id: BackupId,
    mut adapter: Box<dyn OverlayAdapter>,
    slots: AdmissionSlots,
    stop: watch::Receiver<bool>,
    results: mpsc::Sender<AcceptorMessage>,
    returned: ReturnedAdapters,
) -> Result<(), AdapterError> {
    loop {
        tokio::select! {
            // Stop-cancellation while a pending accept or handshake waits is
            // normal: this arm wins, no partial bearer is kept, and the
            // owned close below runs.
            _ = stopped(stop.clone()) => break,
            offered = adapter.accept(Instant::now() + ACCEPT_WINDOW, slots.clone()) => {
                match offered {
                    Ok(Bearer::Quic(path)) => {
                        let deadline = Instant::now() + HANDSHAKE_WINDOW;
                        // The pending carrier handshake is raced against the
                        // same stop watch under a biased order, so close can
                        // cancel it immediately instead of waiting out the
                        // handshake deadline; stop winning is normal and the
                        // dropped handshake is discarded with the loop exit.
                        let result = tokio::select! {
                            biased;
                            _ = stopped(stop.clone()) => break,
                            result = path.handshake(deadline, slots.clone()) => result,
                        };
                        // A full channel blocks only this acceptor.
                        if !send_or_stop(stop.clone(), &results,
                            AcceptorMessage::Session(id, result.map(Box::new))).await
                        {
                            break;
                        }
                    }
                    Ok(bearer) => {
                        // No carrier handshake, no authenticated Session, no
                        // recorded provenance: the bearer is refused before
                        // any handler or target, exactly like an ingress
                        // refusal.
                        drop(bearer);
                        crate::network::observe::emit_str(Rejection::NoProvenance.line());
                        if !send_or_stop(stop.clone(), &results,
                            AcceptorMessage::Refused(id)).await
                        {
                            break;
                        }
                    }
                    Err(AdapterError::Capacity) => {
                        if !send_or_stop(stop.clone(), &results,
                            AcceptorMessage::Session(id, Err(AdapterError::Capacity))).await
                        {
                            break;
                        }
                        // Back off so a saturated adapter does not spin.
                        tokio::time::sleep(IDLE_WINDOW).await;
                    }
                    Err(AdapterError::Deadline | AdapterError::Closed) => {
                        // A silent or paused adapter: park briefly and make
                        // the next bounded attempt.
                        tokio::time::sleep(IDLE_WINDOW).await;
                    }
                    Err(error) => {
                        if !send_or_stop(stop.clone(), &results,
                            AcceptorMessage::Session(id, Err(error))).await
                        {
                            break;
                        }
                        tokio::time::sleep(IDLE_WINDOW).await;
                    }
                }
            }
        }
    }
    // The acceptor owns its adapter and closes it exactly here, idempotently;
    // the joined close records the close result through the task's output.
    // After the close resolves (success or failure), the adapter object
    // itself returns to the ServerRole-owned slot: the returned registry
    // again holds the exact registered object, id included. The push is a
    // synchronous lock-and-release, never held across an await.
    let result = adapter.close().await;
    if result.is_err() {
        crate::network::observe::emit_str("shaar: rejected/failed session");
    }
    return_adapter(&returned, id, adapter);
    result
}

/// Spawns one tracked acceptor task per registered adapter, moving each
/// adapter out of `overlay`, and returns the bounded receiver, the stop
/// sender and the task handles. Called exactly once per live parts, before
/// the accept loop's first `select!`; a cancelled `run` waiter leaves the
/// tasks, the stop sender and the receiver on the parts.
pub(in crate::startup::role) fn spawn_acceptors(
    overlay: &mut crate::path::AdapterRegistry,
    slots: &AdmissionSlots,
    returned: ReturnedAdapters,
) -> (AcceptorReceiver, watch::Sender<bool>, AcceptorTasks) {
    let (results, receiver) = mpsc::channel(ACCEPTOR_CHANNEL_CAP);
    let (stop, stop_rx) = watch::channel(false);
    let mut tasks = AcceptorTasks::new();
    // Captured on the spawning role's context; each acceptor task charges
    // its polls to that account when the work gate is live.
    let context = SinkContext::capture();
    for (id, adapter) in overlay.take_adapters() {
        tasks.push(tokio::spawn(context.clone().wrap_gated(
            acceptor_task(
                id,
                adapter,
                slots.clone(),
                stop_rx.clone(),
                results.clone(),
                returned.clone(),
            ),
            WorkLane::Worker,
        )));
    }
    (receiver, stop, tasks)
}

/// Test-only seam for the work-gate raw-seam cases: spawns the acceptor
/// tasks for a caller-built registry over fresh admission slots, exactly
/// as the production start path does. The result receiver is dropped here
/// on purpose: the raw-seam cases assert through the gate counters, and a
/// dropped receiver makes every later result send fail, which only ends
/// the acceptor loop early.
#[cfg(test)]
pub(crate) fn test_spawn_acceptors(
    overlay: &mut crate::path::AdapterRegistry,
) -> (watch::Sender<bool>, AcceptorTasks) {
    let (receiver, stop, tasks) =
        spawn_acceptors(overlay, &AdmissionSlots::of(4), returned_adapters());
    drop(receiver);
    (stop, tasks)
}
