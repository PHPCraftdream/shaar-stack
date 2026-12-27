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
use crate::startup::role::RoleEvent;
use crate::startup::role::RoleEventLog;
use crate::startup::role::RoleOptions;
use crate::startup::role::server::ServerRole;

use super::tests::{
    AlwaysReadyAdapter, RuntimeTicker, ScriptedAdapter, WAIT, client_endpoint, echo_target,
    exchange, marked, pong_handler, shared_endpoint, standby_role_config, stop_echo_target,
    transit_listener, yielding_handshake,
};
use super::{AcceptorMessage, returned_adapters, spawn_acceptors};

/// Hard bound for one whole live-role case.
const CASE: Duration = Duration::from_secs(120);

/// Compact failure-only rendering (Task 959): consecutive identical event
/// variants collapse into `Debug xN` runs, keeping the flood a bounded summary.
fn compact_events(events: &[RoleEvent]) -> String {
    let mut runs: Vec<(RoleEvent, usize)> = Vec::new();
    for event in events {
        match runs.last_mut() {
            Some((last, count)) if *last == *event => *count += 1,
            _ => runs.push((*event, 1)),
        }
    }
    runs.iter()
        .map(|(name, count)| format!("{name:?} x{count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The failure-only diagnostic bundle of the flood case (Task 959): dial
/// elapsed, sweeps before/after, native accept progress (with pending before
/// admission), compact role events, ticker gaps. Panic paths only.
fn flood_failure_report(
    events: &RoleEventLog,
    sweeps_before: usize,
    sweeps: &AtomicUsize,
    dial_started: Instant,
    ticker: &RuntimeTicker,
    native_address: SocketAddr,
) -> String {
    let (dial_elapsed, initial, max_gap, ticks) = ticker.snapshot(dial_started);
    let sweeps_after = sweeps.load(Ordering::SeqCst);
    let native_progress = native_accept_probe_report_for_tests(native_address);
    let events_compact = compact_events(&events.snapshot());
    format!(
        "diagnostics: dial elapsed={dial_elapsed:?}; \
         sweeps before/after={sweeps_before}/{sweeps_after}; \
         native accept progress [{native_progress}]; \
         events=[{events_compact}]; \
         runtime ticker [ticks={ticks} initial={initial:?} max_gap={max_gap:?}]"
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
    timeout(CASE, acceptor_starts_at_start())
        .await
        .expect("the start-probe case finishes in time");
}

async fn acceptor_starts_at_start() {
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
    role.start().await.expect("the real role starts");
    // BEFORE any `role.run()` poll: the acceptor task spawned at START is
    // already inside the adapter's `accept`, observed positively through the
    // oneshot signal (bounded, no fixed sleep).
    timeout(WAIT, accepted_rx)
        .await
        .expect("accept entered in time")
        .expect("the accept start signal was not dropped");
    // Release the explicit gate, then shut the role down through the joined
    // close: the tracked acceptor task's own `adapter.close` must run and be
    // observed through its oneshot signal.
    release_tx.send_replace(true);
    role.shutdown().await.expect("the role closes");
    timeout(WAIT, closed_rx)
        .await
        .expect("the adapter close ran in time")
        .expect("the adapter close signal was not dropped");
    transit.close().await.expect("the transit listener closes");
}

/// Turns red if a continuously producing overlay acceptor starves the
/// native intake arm of the DEFAULT (unbiased) `ServerRole` accept loop:
/// adapter 3 answers every acceptance attempt at once with a fresh bearer,
/// each one refused for missing provenance, so the acceptor floods the one
/// bounded channel nonstop. Under that pressure the native dial must still
/// connect, be admitted and be served through the configured target. The
/// oracle is event state under bounded timeouts — never a fixed sleep; a
/// starved native arm simply exhausts its bound and fails the case. The
/// default select policy itself is unchanged: the case only proves it is
/// honored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_continuously_producing_acceptor_does_not_starve_native_intake() {
    timeout(CASE, acceptor_flood_native_fairness())
        .await
        .expect("the fairness case finishes in time");
}

async fn acceptor_flood_native_fairness() {
    let server = marked(0x63);
    let client_identity = marked(0x64);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client_identity);
    let limits = Limits::new(4).expect("the limits build");
    let (target, accepts, accept_loop) = echo_target().await;
    let (transit, transit_port) = transit_listener(0x19).await;
    let events = RoleEventLog::new();
    let (adapter3, sweeps) = AlwaysReadyAdapter::new(3);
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
    role.start().await.expect("the real role starts");
    let native_listen = role
        .native_addr()
        .expect("the live role holds the native endpoint");
    let native_address = SocketAddr::from(([127, 0, 0, 1], native_listen.port()));
    let _probe = arm_native_accept_probe_for_tests(native_listen);
    let client = client_endpoint(&client_identity, &[server_key], limits).await;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let mut run = std::pin::pin!(role.run(&mut shutdown));
        // Positively observe that the acceptor is producing while the loop
        // is polled: its sweep counter grows under a bounded wait (no fixed
        // sleep), and the loop must stay alive beside it.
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
        .expect("the acceptor floods in time");
        // Snapshot the acceptor's production counter right before the native
        // dial: the flood must keep advancing past it while the native
        // session completes, proving the acceptor really produced DURING the
        // native completion rather than only before it.
        let sweeps_before_native_dial = sweeps.load(Ordering::SeqCst);
        // The dial must complete despite the flood; on failure the Task 959
        // diagnostics bundle is reported in the panic (failure-only).
        let dial_started = Instant::now();
        let ticker = RuntimeTicker::start();
        let report = || {
            flood_failure_report(
                &events,
                sweeps_before_native_dial,
                &sweeps,
                dial_started,
                &ticker,
                native_listen,
            )
        };
        let mut client_session = timeout(WAIT, async {
            tokio::select! {
                session = client.connect(server_key, native_address) => match session {
                    Ok(session) => session,
                    Err(error) => panic!("the native dial failed: {error:?}; {}", report()),
                },
                outcome = &mut run => {
                    panic!("the loop ended under the flood: {outcome:?}; {}", report())
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the native dial did not complete in time despite the flood; {}",
                report()
            )
        });
        // The native session is ADMITTED while the acceptor keeps flooding:
        // the unbiased select must still serve the native arm.
        timeout(WAIT, async {
            tokio::select! {
                event = events.wait(|event| matches!(
                    event,
                    RoleEvent::SessionAdmitted(crate::path::PathKind::Native)
                )) => event,
                outcome = &mut run => {
                    panic!("the loop ended before the native admission: {outcome:?}")
                }
            }
        })
        .await
        .expect("the native session is admitted in time despite the flood");
        assert!(
            sweeps.load(Ordering::SeqCst) > sweeps_before_native_dial,
            "the acceptor kept producing across the native completion"
        );
        assert_eq!(
            exchange(&mut client_session, b"native").await,
            b"native",
            "the target answered the native session despite the flood"
        );
        let _ = stop_tx.send(());
        let outcome = timeout(WAIT, &mut run).await.expect("the loop breaks");
        assert!(outcome.is_ok(), "the loop ended with an error: {outcome:?}");
    }
    stop_echo_target(accept_loop).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "the native session reached the configured target exactly once"
    );
    assert!(
        sweeps.load(Ordering::SeqCst) >= 1,
        "the acceptor really produced across the case"
    );
    role.shutdown().await.expect("the role closes");
    transit.close().await.expect("the transit listener closes");
}

/// Turns red if one of TWO tracked acceptors is starved on the REAL live
/// accept loop while the other produces continuously: adapter 3 is the
/// positive continuous producer (a fresh always-ready bearer per attempt,
/// each refused for missing provenance), adapter 4 is the independently
/// gated second acceptor whose armed carrier handshake yields a REAL session
/// of the role's own admission pool. The gate opens only after adapter 3 is
/// positively observed producing; then adapter 4 must be admitted under its
/// exact `Backup(4)` label, served by the shared handler with the exact
/// `pong:four` dispatch receipt, while adapter 3 keeps sweeping during and
/// after the gated service. The sweep counter is read only where `run` is
/// actively polled (before the gate, through the admission event wait, and
/// before/after the gated service), and a fresh `Backup(4)` admission event
/// is required under that polled window. No fixed sleeps: bounded event
/// waits only, always selecting on the live `run`.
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

/// The deterministic fairness oracle of the per-adapter tracked acceptor
/// tasks, strong enough to fail if EITHER acceptor is starved: adapter 3 is
/// the positive continuous producer (immediately ready across every sweep),
/// adapter 4 is the independently gated second acceptor. EVERY message
/// buffered before the gate opens is drained first, then a receipt cursor
/// (both ranks' receipt counts at gate-open) is taken, and the case requires
/// a fresh bounded receipt from BOTH ranks strictly after that cursor: a
/// fresh rank-3 receipt proves the producer was serviced again after the
/// gate opened, and exactly one rank-4 receipt proves the gated service. No
/// immediate sweep-count assertion is made anywhere, and nothing requires an
/// unscheduled producer sweep: the receipts are the only progress proof.
/// No fixed sleeps: only bounded
/// timeouts and event state. The stop sender and a bounded join close every
/// acceptor task at the end.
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
