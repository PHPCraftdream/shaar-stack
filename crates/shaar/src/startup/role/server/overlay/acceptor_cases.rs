// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The ADAPTER-B4 acceptor-supervision live-role cases: the tracked acceptor
//! tasks are entered at role START (before the first `run` poll) and are
//! closed through the joined close, and a continuously producing acceptor
//! never starves the native intake arm of the DEFAULT (unbiased)
//! `ServerRole` accept loop. Both run the REAL loop through `with_events` +
//! `with_overlay_adapter` + `start` + `run` (never detached parts).
//!
//! Identity cohort 0xB4/0x20/0x6x; Yggdrasil transit listener seeds 0xD3,
//! 0x19 and 0x1A (used as fixture seeds nowhere else in the crate — none
//! occur outside fixed hex test vectors). No fixed sleeps:
//! every wait is a bounded event, close
//! or EOF observation under `tokio::time::timeout`.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::network::{
    Allowlist, Limits, arm_native_accept_probe_for_tests, native_accept_probe_report_for_tests,
};
use crate::path::{
    AdapterError, AdapterRegistryBuilder, AdmissionSlots, BackupId, Bearer, OverlayAdapter,
};
use crate::startup::role::RoleOptions;
use crate::startup::role::server::ServerRole;
use crate::startup::role::{MAX_ROLE_EVENTS, RoleEvent, RoleEventLog};

use super::tests::{
    AlwaysReadyAdapter, RuntimeTicker, ScriptedAdapter, WAIT, client_endpoint, echo_target,
    exchange, marked, pong_handler, shared_endpoint, standby_role_config, stop_echo_target,
    transit_listener, yielding_handshake,
};
use super::{AcceptorMessage, returned_adapters, spawn_acceptors};

/// Hard bound for one whole live-role case.
const CASE: Duration = Duration::from_secs(120);

/// Bounded failure-only event rendering; address-bearing events are redacted.
fn compact_events(events: &[RoleEvent]) -> String {
    let mut runs: Vec<(String, usize)> = Vec::new();
    for event in events {
        let label = match event {
            RoleEvent::NativeBound(_) => "NativeBound".to_owned(),
            RoleEvent::ListenerReady(_) => "ListenerReady".to_owned(),
            RoleEvent::NativeOwner { .. } => "NativeOwner".to_owned(),
            other => format!("{other:?}"),
        };
        match runs.last_mut() {
            Some((last, count)) if *last == label => *count += 1,
            _ => runs.push((label, 1)),
        }
    }
    runs.iter()
        .map(|(label, count)| format!("{label} x{count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Failure-only flood evidence; observations do not imply a cause.
fn flood_failure_report(
    events: &RoleEventLog,
    sweeps_before: usize,
    sweeps: &AtomicUsize,
    started: Instant,
    ticker: &RuntimeTicker,
    native_address: SocketAddr,
) -> String {
    let (elapsed, initial, max_gap, ticks) = ticker.snapshot(started);
    let sweeps_after = sweeps.load(Ordering::SeqCst);
    let snapshot = events.snapshot();
    let event_count = snapshot.len();
    let sealed = event_count >= MAX_ROLE_EVENTS;
    let rendered = compact_events(&snapshot);
    let native_progress = native_accept_probe_report_for_tests(native_address);
    format!(
        "elapsed={elapsed:?}; sweeps={sweeps_before}/{sweeps_after}; native_probe=[{native_progress}]; events={event_count} sealed={sealed} ordered=[{rendered}]; ticker_ticks={ticks} ticker_initial={initial:?} ticker_max_gap={max_gap:?}; zero incoming cannot distinguish undelivered from unpolled; sealed log is not the channel"
    )
}

/// A purpose-built START probe adapter (ADAPTER-B4 FOLLOW-UP-3): the FIRST
/// `accept` sends the `accepted` oneshot — positive proof that a tracked
/// acceptor task spawned and reached the adapter at role START — then waits
/// on the explicit `release` gate (never a fixed sleep) before yielding one
/// bearer whose peer half is dropped (EOF). Its close signals `closed`
/// exactly once.
struct StartProbeAdapter {
    id: BackupId,
    accepted: Option<oneshot::Sender<()>>,
    release: watch::Receiver<bool>,
    closed: Option<oneshot::Sender<()>>,
}

impl OverlayAdapter for StartProbeAdapter {
    fn id(&self) -> BackupId {
        self.id
    }

    fn dial(
        &mut self,
        _expected: PeerKey,
        _deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>> {
        Box::pin(async { Err(AdapterError::Closed) })
    }

    fn accept(
        &mut self,
        _deadline: Instant,
        _slots: AdmissionSlots,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>> {
        Box::pin(async move {
            if let Some(accepted) = self.accepted.take() {
                let _ = accepted.send(());
            }
            let mut release = self.release.clone();
            while !*release.borrow_and_update() {
                // The watch sender lives in the case; a dropped sender means
                // the bearer can never be armed, so answer `Closed`.
                release.changed().await.map_err(|_| AdapterError::Closed)?;
            }
            let (_peer, served) = tokio::io::duplex(8);
            Ok(Bearer::Bytes(Box::new(served)))
        })
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = Result<(), AdapterError>> + Send + '_>> {
        Box::pin(async move {
            if let Some(closed) = self.closed.take() {
                let _ = closed.send(());
            }
            Ok(())
        })
    }
}

/// Turns red if the acceptor tasks spawn lazily at the first `run` poll
/// instead of at role START: after `role.start()` returns and BEFORE any
/// `role.run()` call, the adapter's `accept` must already have been entered
/// (observed through the purpose-built oneshot signal under a bounded
/// timeout, no fixed sleeps). The gate is then released and the role is shut
/// down through the joined close — the tracked acceptor task's own
/// `adapter.close` must run and be observed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptor_accepts_at_start_before_the_first_run_poll() {
    let receipt = std::cell::Cell::new("setup");
    let mut flake = crate::startup::facade::tests::Flake959Guard::new("setup", || {
        format!("receipt={}", receipt.get())
    });
    timeout(CASE, acceptor_starts_at_start(&mut flake, &receipt))
        .await
        .expect("the start-probe case finishes in time");
}

async fn acceptor_starts_at_start(
    flake: &mut crate::startup::facade::tests::Flake959Guard<'_>,
    receipt: &std::cell::Cell<&'static str>,
) {
    let server = marked(0x61);
    let client_identity = marked(0x62);
    let client_key = PeerKey::of(&client_identity);
    let (target, _accepts, _accept_loop) = echo_target().await;
    let (transit, transit_port) = transit_listener(0xD3).await;
    let events = RoleEventLog::new();
    let (accepted_tx, accepted_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = watch::channel(false);
    let (closed_tx, closed_rx) = oneshot::channel::<()>();
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        Limits::new(4).expect("the limits build"),
        RoleOptions::default(),
        events.clone(),
    )
    .expect("the standby role builds");
    role.with_overlay_adapter(Box::new(StartProbeAdapter {
        id: BackupId::new(3).expect("a valid fixture id"),
        accepted: Some(accepted_tx),
        release: release_rx,
        closed: Some(closed_tx),
    }))
    .expect("adapter 3 registers");
    flake.mark("role_start");
    role.start().await.expect("the real role starts");
    // BEFORE any `role.run()` poll: the acceptor task spawned at START is
    // already inside the adapter's `accept`, observed positively through the
    // oneshot signal (bounded, no fixed sleep).
    receipt.set("accept_entered_wait");
    flake.mark("accept_entered_wait");
    timeout(WAIT, accepted_rx)
        .await
        .expect("accept entered in time")
        .expect("the accept start signal was not dropped");
    receipt.set("accept_entered");
    // Release the explicit gate, then shut the role down through the joined
    // close: the tracked acceptor task's own `adapter.close` must run and be
    // observed through its oneshot signal.
    release_tx.send_replace(true);
    flake.mark("shutdown_supervision_wait");
    role.shutdown().await.expect("the role closes");
    receipt.set("closed_receipt_wait");
    flake.mark("closed_receipt_wait");
    timeout(WAIT, closed_rx)
        .await
        .expect("the adapter close ran in time")
        .expect("the adapter close signal was not dropped");
    receipt.set("adapter_closed");
    flake.mark("transit_close");
    transit.close().await.expect("the transit listener closes");
}

/// The real accept loop must admit a native session while adapter 3 floods a
/// bounded channel with immediately refused bearers. Bounded event waits prove
/// the native session is served; default unbiased select policy is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_continuously_producing_acceptor_does_not_starve_native_intake() {
    let events = RoleEventLog::new();
    let ticker = std::cell::OnceCell::<(RuntimeTicker, Instant)>::new();
    let probe = std::cell::OnceCell::new();
    let native_address = std::cell::OnceCell::new();
    let sweeps = std::cell::OnceCell::<Arc<AtomicUsize>>::new();
    let sweeps_before = std::cell::OnceCell::new();
    let mut flake = crate::startup::facade::tests::Flake959Guard::new("setup", || {
        let _probe_guard = probe.get();
        match (native_address.get(), sweeps.get()) {
            (Some(address), Some(sweeps)) => {
                let before = sweeps_before.get().copied().unwrap_or_default();
                match ticker.get() {
                    Some((ticker, started)) => {
                        flood_failure_report(&events, before, sweeps, *started, ticker, *address)
                    }
                    None => format!(
                        "flood evidence before native dial; sweeps={before}/{}; native_probe=[{}]; events=[{}]",
                        sweeps.load(Ordering::SeqCst),
                        native_accept_probe_report_for_tests(*address),
                        compact_events(&events.snapshot()),
                    ),
                }
            }
            _ => format!(
                "flood evidence unavailable; events={:?}",
                compact_events(&events.snapshot())
            ),
        }
    });
    timeout(CASE, async {
        let server = marked(0x63);
        let client_identity = marked(0x64);
        let server_key = PeerKey::of(&server);
        let client_key = PeerKey::of(&client_identity);
        let limits = Limits::new(4).expect("the limits build");
        flake.mark("target_setup");
        let (target, accepts, accept_loop) = echo_target().await;
        flake.mark("transit_setup");
        let (transit, transit_port) = transit_listener(0x19).await;
        let events = events.clone();
        let (adapter3, producer_sweeps) = AlwaysReadyAdapter::new(3);
        sweeps.set(Arc::clone(&producer_sweeps)).ok();
        let mut role = ServerRole::with_events(
            standby_role_config(target, transit_port),
            &server,
            Allowlist::new(&[client_key]).expect("the allowlist builds"),
            limits,
            RoleOptions::default(),
            events.clone(),
        )
        .expect("the standby role builds");
        role.with_overlay_adapter(Box::new(adapter3))
            .expect("adapter 3 registers");
        flake.mark("role_start");
        role.start().await.expect("the real role starts");
        let native_listen = role
            .native_addr()
            .expect("the live role holds the native endpoint");
        native_address.set(native_listen).ok();
        let address = SocketAddr::from(([127, 0, 0, 1], native_listen.port()));
        probe.set(arm_native_accept_probe_for_tests(native_listen)).ok();
        flake.mark("client_setup");
        let client = client_endpoint(&client_identity, &[server_key], limits).await;

        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        {
            let mut shutdown = std::pin::pin!(async move {
                let _ = stop_rx.await;
            });
            let mut run = std::pin::pin!(role.run(&mut shutdown));
            flake.mark("initial_flood_wait");
            timeout(WAIT, async {
                loop {
                    if producer_sweeps.load(Ordering::SeqCst) >= 1 {
                        return;
                    }
                    tokio::select! {
                        () = tokio::task::yield_now() => {}
                        outcome = &mut run => {
                            panic!("the loop ended before the flood: {outcome:?}")
                        }
                    }
                }
            })
            .await
            .expect("the acceptor floods in time");
            let sweeps_before_native_dial = producer_sweeps.load(Ordering::SeqCst);
            sweeps_before.set(sweeps_before_native_dial).ok();
            flake.mark("native_dial");
            let dial_started = Instant::now();
            ticker.set((RuntimeTicker::start(), dial_started)).ok();
            let mut client_session = timeout(WAIT, async {
                tokio::select! {
                    session = client.connect(server_key, address) => match session {
                        Ok(session) => session,
                        Err(error) => panic!("the native dial failed: {error:?}"),
                    },
                    outcome = &mut run => {
                        panic!("the loop ended under the flood (loop_ok={})", outcome.is_ok())
                    }
                }
            })
            .await
            .expect("the native dial completes in time despite the flood");
            flake.mark("native_admission");
            timeout(WAIT, async {
                tokio::select! {
                    event = events.wait(|event| matches!(
                        event,
                        RoleEvent::SessionAdmitted(crate::path::PathKind::Native)
                    )) => event,
                    outcome = &mut run => {
                        panic!("the loop ended before native admission (loop_ok={})", outcome.is_ok())
                    }
                }
            })
            .await
            .expect("native admission arrives in time");
            assert!(
                producer_sweeps.load(Ordering::SeqCst) > sweeps_before_native_dial,
                "the acceptor kept producing across native completion"
            );
            flake.mark("native_exchange");
            assert_eq!(
                exchange(&mut client_session, b"native").await,
                b"native",
                "the target answered the native session despite the flood"
            );
            let _ = stop_tx.send(());
            flake.mark("loop_shutdown");
            let outcome = timeout(WAIT, &mut run).await.expect("the loop breaks");
            assert!(outcome.is_ok(), "the loop ended with an error: {outcome:?}");
        }
        flake.mark("target_shutdown");
        stop_echo_target(accept_loop).await;
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "the native session reached the configured target exactly once");
        assert!(producer_sweeps.load(Ordering::SeqCst) >= 1, "the acceptor really produced across the case");
        flake.mark("role.shutdown");
        role.shutdown().await.expect("the role closes");
        flake.mark("transit.close");
        transit.close().await.expect("the transit listener closes");
    })
    .await
    .expect("the fairness case finishes in time");
    flake.mark("complete");
}

/// Adapter 3 continuously produces; independently gated adapter 4 must still
/// reach the shared handler and return `pong:four`, while adapter 3 keeps
/// sweeping. Bounded event waits observe both ranks through the real loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_continuously_producing_acceptor_does_not_starve_a_gated_second_acceptor() {
    timeout(CASE, multi_acceptor_fairness())
        .await
        .expect("the multi-acceptor fairness case finishes in time");
}

async fn multi_acceptor_fairness() {
    let server = marked(0x65);
    let client_identity = marked(0x66);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client_identity);
    let limits = Limits::new(4).expect("the limits build");
    let (tx4, rx4) = mpsc::channel(1);
    let (target, accepts, accept_loop) = echo_target().await;
    let (transit, transit_port) = transit_listener(0x1A).await;
    let events = RoleEventLog::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let (gate_tx, gate_rx) = watch::channel(false);
    let (adapter3, sweeps) = AlwaysReadyAdapter::new(3);
    let (adapter4, _closes4) = ScriptedAdapter::gated_quic(4, yielding_handshake(rx4), gate_rx);
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        limits,
        RoleOptions::default(),
        events.clone(),
    )
    .expect("the standby role builds")
    .with_handler(pong_handler(Arc::clone(&calls)));
    role.with_overlay_adapter(Box::new(adapter3))
        .expect("adapter 3 registers");
    role.with_overlay_adapter(Box::new(adapter4))
        .expect("adapter 4 registers");
    role.start().await.expect("the real role starts");
    // The carrier endpoint is bound over the ROLE's own admission pool, so
    // the server-side session of the fixture dial carries the role's exact
    // provenance and is admitted through the one shared ingress.
    let slots = role
        .admission_slots_for_tests()
        .expect("the live role exposes its admission pool");
    let mut carrier = shared_endpoint(&server, &[client_key], limits, slots).await;
    let carrier_address = carrier.local_addr();
    let client = client_endpoint(&client_identity, &[server_key], limits).await;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let mut run = std::pin::pin!(role.run(&mut shutdown));
        // Positively observe the continuous producer FIRST: the gate of the
        // second acceptor opens only under an already-running flood.
        timeout(WAIT, async {
            loop {
                if sweeps.load(Ordering::SeqCst) >= 1 {
                    return;
                }
                tokio::select! {
                    () = tokio::task::yield_now() => {}
                    outcome = &mut run => {
                        panic!("the loop ended before the flood: {outcome:?}")
                    }
                }
            }
        })
        .await
        .expect("the continuous producer produces in time");
        // Snapshot the producer's sweep counter at gate-open: the gated
        // admission below is awaited under an actively polled `run`, so any
        // counter growth past this snapshot is producer activity concurrent
        // with the gated service path, never a counter read while `run`
        // was left unpolled.
        let sweeps_at_gate_open = sweeps.load(Ordering::SeqCst);
        // The independent gate of adapter 4 opens mid-flood.
        gate_tx.send_replace(true);
        // A FRESH rank-3 refusal receipt AFTER the gate opened, observed while
        // `run` stays actively polled: the producer's bearer was really
        // serviced by the live loop in the gated window, not merely attempted.
        // The cursor is captured from the event snapshot AFTER the gate opens,
        // so only a refusal RECORDED after the gate opened can match — the
        // receipt is exactly time-bounded (it cannot predate gate-open).
        let gate_cursor = events.snapshot().len();
        timeout(WAIT, async {
            tokio::select! {
                event = events.wait_after(gate_cursor, |event| matches!(
                    event,
                    RoleEvent::OverlayRefused(id) if id.raw() == 3
                )) => event,
                outcome = &mut run => {
                    panic!("the loop ended before the fresh rank-3 refusal: {outcome:?}")
                }
            }
        })
        .await
        .expect("rank 3 collects a fresh refusal receipt after the gate opens");
        // Feed adapter 4's armed carrier handshake over the ROLE pool.
        let feeder = async {
            let (dialed, accepted) = tokio::join!(
                client.connect(server_key, carrier_address),
                carrier.accept(),
            );
            let dialed = dialed.expect("the client dials the carrier endpoint");
            tx4.try_send(accepted.expect("the carrier accepts adapter 4"))
                .expect("handshake 4 receives its session");
            dialed
        };
        tokio::pin!(feeder);
        let mut client_session = timeout(WAIT, async {
            tokio::select! {
                session = &mut feeder => session,
                outcome = &mut run => {
                    panic!("the loop ended before adapter 4: {outcome:?}")
                }
            }
        })
        .await
        .expect("the carrier feeder finishes in time");
        // The gated second acceptor is admitted under its exact label.
        timeout(WAIT, async {
            tokio::select! {
                event = events.wait(|event| matches!(
                    event,
                    RoleEvent::SessionAdmitted(crate::path::PathKind::Backup(id)) if id.raw() == 4
                )) => event,
                outcome = &mut run => {
                    panic!("the loop ended before adapter 4 was admitted: {outcome:?}")
                }
            }
        })
        .await
        .expect("adapter 4 is admitted despite the continuous flood");
        // FRESH producer activity concurrent with the gated admission: the
        // event wait above kept `run` polled, so the producer really kept
        // sweeping while adapter 4's session reached the shared ingress.
        assert!(
            sweeps.load(Ordering::SeqCst) > sweeps_at_gate_open,
            "the producer stayed active through the gated admission"
        );
        // EXACT dispatch receipt of the gated acceptor: the shared handler
        // answered exactly once, with the exact echo reply. The exchange is
        // never awaited while `run` is idle: one bounded loop races the
        // exchange, the live loop, and a FRESH rank-3 refusal recorded after
        // a cursor captured before the exchange — so the gated service is
        // provably concurrent with continued producer servicing.
        let exchange_cursor = events.snapshot().len();
        let (reply, refusal) = timeout(WAIT, async {
            let mut exchange = std::pin::pin!(exchange(&mut client_session, b"four"));
            let mut reply: Option<Vec<u8>> = None;
            let mut refusal: Option<RoleEvent> = None;
            loop {
                tokio::select! {
                    data = &mut exchange, if reply.is_none() => {
                        reply = Some(data);
                        if let Some(fresh) = refusal.take() {
                            return (reply.take().expect("the pong reply"), fresh);
                        }
                    }
                    event = events.wait_after(exchange_cursor, |event| matches!(
                        event,
                        RoleEvent::OverlayRefused(id) if id.raw() == 3
                    )), if refusal.is_none() => {
                        refusal = Some(event);
                        if let Some(pong) = reply.take() {
                            return (pong, refusal.take().expect("the fresh refusal"));
                        }
                    }
                    outcome = &mut run => {
                        panic!("the loop ended before the gated exchange finished: {outcome:?}")
                    }
                }
            }
        })
        .await
        .expect("the gated exchange collects its reply and a fresh producer refusal in time");
        assert_eq!(
            reply,
            b"pong:four".to_vec(),
            "the shared handler served the gated adapter's session exactly"
        );
        let _ = refusal;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the shared handler served exactly one session (the gated adapter's)"
        );
        let _ = stop_tx.send(());
        let outcome = timeout(WAIT, &mut run).await.expect("the loop breaks");
        assert!(outcome.is_ok(), "the loop ended with an error: {outcome:?}");
    }
    stop_echo_target(accept_loop).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "the handler shape never forwards to the configured target"
    );
    role.shutdown().await.expect("the role closes");
    transit.close().await.expect("the transit listener closes");
    // EXACT worker receipts after the joined shutdown: only the gated
    // adapter's session was ever served, under its own label.
    let mut labels: Vec<u8> = role
        .worker_labels_for_tests()
        .iter()
        .filter_map(|kind| match kind {
            crate::path::PathKind::Backup(id) => Some(id.raw()),
            _ => None,
        })
        .collect();
    labels.sort_unstable();
    assert_eq!(
        labels,
        vec![4],
        "the exact worker-completion receipts of the multi-acceptor case: {labels:?}"
    );
}

/// The per-adapter tracked tasks must service both ranks: drain all buffered
/// rank-3 receipts before opening rank 4's gate, then require fresh receipts
/// from each. Bounded event waits only; stop and join every acceptor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptor_tasks_service_both_ranks_despite_an_always_ready_lower() {
    timeout(WAIT, acceptor_fairness_oracle())
        .await
        .expect("the fairness oracle finishes in time");
}

async fn acceptor_fairness_oracle() {
    let slots: AdmissionSlots = AdmissionSlots::of(4);
    let (adapter3, _sweeps3) = AlwaysReadyAdapter::new(3);
    let (gate_tx, gate_rx) = watch::channel(false);
    let (bytes4, _bytes_peer) = tokio::io::duplex(8);
    let (adapter4, _closes4) = ScriptedAdapter::gated_stream(4, bytes4, gate_rx);
    let mut builder = AdapterRegistryBuilder::new();
    builder
        .register(Box::new(adapter3))
        .expect("the lower rank 3 registers");
    builder
        .register(Box::new(adapter4))
        .expect("the higher rank 4 registers");
    let mut overlay = builder.build();
    let (mut receiver, stop, tasks) = spawn_acceptors(&mut overlay, &slots, returned_adapters());
    let mut serviced3 = 0_usize;
    let mut serviced4 = 0_usize;
    // PHASE 1 — pre-gate drain: the rank-3 producer is observed servicing
    // once, then EVERY message buffered before the gate opens is drained
    // (`try_recv` until the channel is empty), so the receipt cursor taken
    // below sits strictly past all pre-gate traffic. Adapter 4 cannot be
    // serviced here: its gate is still closed, so `serviced4` is 0.
    timeout(WAIT, async {
        loop {
            let message = receiver
                .recv()
                .await
                .expect("the acceptor channel stays open");
            match message {
                AcceptorMessage::Refused(id) if id.raw() == 3 => serviced3 += 1,
                other => panic!("only rank-3 refusals are expected before the gate: {other:?}"),
            }
            if serviced3 >= 1 {
                while let Ok(message) = receiver.try_recv() {
                    match message {
                        AcceptorMessage::Refused(id) if id.raw() == 3 => serviced3 += 1,
                        other => {
                            panic!("only rank-3 refusals are expected before the gate: {other:?}")
                        }
                    }
                }
                return;
            }
        }
    })
    .await
    .expect("the pre-gate producer service and drain finish in time");
    // The receipt cursor: both ranks' receipt counts at the moment the gate
    // opens, after the buffered backlog was fully drained.
    let (cursor3, cursor4) = (serviced3, serviced4);
    // The independent gate of rank 4 opens only AFTER the cursor: any rank-4
    // receipt past this point is provably post-gate.
    gate_tx.send_replace(true);
    // PHASE 2 — post-cursor bounded receipts from BOTH ranks under one
    // continuous consumer: a fresh rank-3 receipt (the producer was serviced
    // again after the cursor, i.e. after the gate opened) AND the gated
    // rank-4 receipt (exactly one armed bearer) — receipt-based, never
    // inferred from the sweep counter, and no scheduling-dependent sweep
    // assertion is made at any point.
    timeout(WAIT, async {
        while serviced3 <= cursor3 || serviced4 <= cursor4 {
            let message = receiver
                .recv()
                .await
                .expect("the acceptor channel stays open");
            match message {
                AcceptorMessage::Refused(id) if id.raw() == 3 => serviced3 += 1,
                AcceptorMessage::Refused(id) if id.raw() == 4 => serviced4 += 1,
                other => {
                    panic!("only rank-3/rank-4 refusals are expected after the gate: {other:?}")
                }
            }
        }
    })
    .await
    .expect("both ranks collect a fresh receipt after the cursor");
    assert_eq!(
        serviced4,
        cursor4 + 1,
        "the gated rank 4 was serviced exactly once after the cursor"
    );
    // Close and JOIN every tracked acceptor task: stop first, then a bounded
    // join — each acceptor must end with its own adapter close success.
    stop.send_replace(true);
    for task in tasks {
        let result = timeout(WAIT, task)
            .await
            .expect("every acceptor task joins in time")
            .expect("no acceptor task panicked");
        assert!(result.is_ok(), "the adapter close failed: {result:?}");
    }
}
