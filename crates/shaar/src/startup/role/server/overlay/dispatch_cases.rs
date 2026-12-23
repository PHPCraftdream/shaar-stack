// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The ADAPTER-B4 detached unit cases: an adapter competes for the one
//! shared final admission slot over the shared dispatcher, and the joined
//! close runs every adapter close exactly once. It also carries the live
//! fixed-TARGET-plan case: an admitted overlay session on the REAL
//! `ServerRole` path is forwarded to the configured TCP target (transit
//! listener seed 0xF7), and the live case of the accept loop's bound on
//! refused-session lines (seed 0xE8). (The other positive dispatch and
//! refusal cases live in `role_cases`.)

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::network::observe::{SinkContext, SinkHandle};
use crate::network::{AdmissionSlots, Allowlist, Limits, NetworkError};
use crate::path::{AdapterRegistryBuilder, PathKind};
use crate::startup::role::RoleEvent;
use crate::startup::role::RoleEventLog;
use crate::startup::role::RoleOptions;
use crate::startup::role::server::ServerRole;
use crate::startup::role::server::dispatch::{
    AdmissionGate, Dispatcher, Rejection, ServicePlan, admit_or_reject,
};
use crate::startup::role::server::serve::drive_loop;

use super::tests::{
    AlwaysReadyAdapter, GateFlag, ScriptedAdapter, WAIT, client_endpoint, echo_target, exchange,
    fixture_parts, gated_pending_handshake, marked, pong_handler, probing_handshake,
    shared_endpoint, standby_role_config, stop_echo_target, transit_listener, yielding_handshake,
};
use super::{returned_adapters, spawn_acceptors};

/// Hard bound for the live target-plan case.
const CASE: Duration = Duration::from_secs(120);

/// Turns red if an adapter could obtain a second admission slot while a
/// native session holds the one shared final slot: the shared pool must
/// answer capacity to the carrier handshake, and only the native session
/// stays admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adapter_competes_for_the_one_shared_final_admission_slot() {
    timeout(Duration::from_secs(90), shared_slot_competition())
        .await
        .expect("the shared-slot case finishes in time");
}

async fn shared_slot_competition() {
    let server = marked(0x09);
    let client_identity = marked(0x0A);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client_identity);
    let limits = Limits::new(1).expect("the limits build");
    // The ONE shared pool, shared exactly once through the encapsulated handle.
    let slots = AdmissionSlots::of(1);

    let native = shared_endpoint(&server, &[client_key], limits, slots.clone()).await;
    let native_address = native.local_addr();

    let (gate_tx, gate_rx) = watch::channel(false);
    let (adapter8, _) = ScriptedAdapter::gated_quic(
        8,
        probing_handshake(server.clone(), client_identity.clone(), server_key, limits),
        gate_rx,
    );
    let mut builder = AdapterRegistryBuilder::new();
    builder
        .register(Box::new(adapter8))
        .expect("adapter 8 registers");

    let calls = Arc::new(AtomicUsize::new(0));
    let dispatcher = Dispatcher::new(
        &server,
        &slots,
        &Allowlist::new(&[client_key]).expect("the allowlist builds"),
        ServicePlan::of_handler(pong_handler(Arc::clone(&calls))),
        None,
    );

    let client = client_endpoint(&client_identity, &[server_key], limits).await;

    let events = RoleEventLog::new();
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut parts = fixture_parts(
        events.clone(),
        Some(native),
        builder.build(),
        (stop_tx.clone(), stop_rx),
    );

    // FOLLOW-UP-3: the acceptor tasks spawn at role START (`ServerRole::start`),
    // not lazily at the first loop poll, so this detached harness spawns them
    // itself, exactly as the role start does, before the first `drive_loop` poll.
    if !parts.overlay.is_empty() && parts.acceptor_rx.is_none() {
        let native_slots = parts
            .endpoint
            .as_ref()
            .expect("the fixture holds its endpoint")
            .admission_slots();
        let returned = returned_adapters();
        let (receiver, stop, tasks) = spawn_acceptors(&mut parts.overlay, &native_slots, returned);
        parts.acceptor_rx = Some(receiver);
        parts.acceptor_stop = Some(stop);
        parts.acceptors = tasks;
    }

    // The dialing side Session is RETAINED in a local through the capacity
    // assertions: dropping it would let the server session observe closure
    // and release the sole permit before the carrier attempt.
    let mut native_client_session: Option<crate::network::Session> = None;
    {
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let shutdown = async move {
            let _ = shutdown_rx.await;
        };
        tokio::pin!(shutdown);
        let loop_fut = drive_loop(&mut parts, limits, &dispatcher, &mut shutdown);
        tokio::pin!(loop_fut);
        let dial = client.connect(server_key, native_address);
        tokio::pin!(dial);
        timeout(WAIT, async {
            tokio::select! {
                session = &mut dial => {
                    let dialed = session.expect("the client dials the native endpoint");
                    native_client_session = Some(dialed);
                }
                outcome = &mut loop_fut => {
                    panic!("the loop ended before the native dial: {outcome:?}")
                }
            }
        })
        .await
        .expect("the native dial completes in time");
        let admitted = timeout(WAIT, async {
            tokio::select! {
                event = events.wait(|event| matches!(
                    event,
                    crate::startup::role::RoleEvent::SessionAdmitted(PathKind::Native)
                )) => event,
                outcome = &mut loop_fut => {
                    panic!("the loop ended before the native admission: {outcome:?}")
                }
            }
        })
        .await
        .expect("the native session is admitted in time");
        assert_eq!(
            admitted,
            crate::startup::role::RoleEvent::SessionAdmitted(PathKind::Native)
        );
        assert_eq!(
            slots.available_permits(),
            0,
            "the native session holds the final slot"
        );

        // The adapter's carrier handshake receives the ROLE pool from the server
        // itself, at the acceptance/handshake boundary: binding its probe endpoint
        // over the RECEIVED pool must answer capacity, because the native session
        // holds the only slot of that same pool. Had the server passed nothing or
        // a foreign pool, the probe would admit (or be refused as foreign without
        // any capacity event) and this wait would time out — red either way.
        gate_tx.send_replace(true);
        let capacity = timeout(WAIT, async {
            tokio::select! {
                event = events.wait(|event| matches!(
                    event,
                    crate::startup::role::RoleEvent::AdmissionCapacity(PathKind::Backup(_))
                )) => event,
                outcome = &mut loop_fut => {
                    panic!("the loop ended before the capacity refusal: {outcome:?}")
                }
            }
        })
        .await
        .expect("the adapter is refused at the shared pool in time");
        assert!(matches!(
            capacity,
            crate::startup::role::RoleEvent::AdmissionCapacity(PathKind::Backup(_))
        ));
        let admitted_events = events
            .snapshot()
            .into_iter()
            .filter(|event| matches!(event, crate::startup::role::RoleEvent::SessionAdmitted(_)))
            .count();
        assert_eq!(admitted_events, 1, "no second session was admitted");
        let _ = shutdown_tx.send(());
        let outcome = timeout(WAIT, &mut loop_fut).await.expect("the loop breaks");
        assert!(outcome.is_none(), "{outcome:?}");
    }
    // The pinned loop future is dropped above, so `parts` is owned again: the
    // live-session snapshot and the drain below borrow it exclusively.
    let _ = stop_tx.send(true);
    // Only now may the dialing side go away, so the sole permit stays held
    // through every capacity assertion above.
    drop(native_client_session.take());
    assert_eq!(parts.sessions.len(), 1, "only the native session is live");
    while let Some(joined) = timeout(WAIT, parts.sessions.join_next())
        .await
        .expect("the native session drains in time")
    {
        let (kind, _) = joined.expect("no session task panicked");
        assert_eq!(kind, PathKind::Native);
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the adapter reached no handler"
    );
    // Control: with the slot free again, the SAME probe run against the ROLE
    // pool admits a real session through the SAME dispatcher ingress —
    // proving the refusal above came from the exhaustion of that exact pool,
    // not from the probe itself.
    let control = probing_handshake(server.clone(), client_identity.clone(), server_key, limits);
    let probe = control(tokio::time::Instant::now(), slots.clone()).await;
    let control_session = probe.expect("the probe admits once the slot is free");
    let admitted = admit_or_reject(&dispatcher, control_session);
    assert!(
        admitted.is_some(),
        "the role pool admits through the shared ingress"
    );
}

/// Turns red if the joined close stopped running each registered adapter's
/// close: the adapters must be closed exactly once by the continuation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_joined_close_runs_each_registered_adapter_close_once() {
    timeout(Duration::from_secs(90), joined_adapter_close())
        .await
        .expect("the joined-close case finishes in time");
}

async fn joined_adapter_close() {
    // The pending carrier future owns a drop gate; on this direct-close path
    // the bearer is never armed into a future (the acceptors never spawned),
    // so the gate itself stays unobserved here — the live interleaving case
    // in `role_cases` proves the pending future's cleanup through it.
    let (first, closes_first) = ScriptedAdapter::quic(3, gated_pending_handshake(GateFlag::new()));
    let (second, closes_second) = ScriptedAdapter::bytes(4, b"unused");
    let mut builder = AdapterRegistryBuilder::new();
    builder
        .register(Box::new(first))
        .expect("adapter 3 registers");
    builder
        .register(Box::new(second))
        .expect("adapter 4 registers");
    let parts = fixture_parts(
        RoleEventLog::new(),
        None,
        builder.build(),
        watch::channel(false),
    );
    let outcome = timeout(WAIT, crate::startup::role::server_close::close_parts(parts))
        .await
        .expect("the joined close finishes in time");
    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(
        closes_first.load(Ordering::SeqCst),
        1,
        "the first adapter closed once"
    );
    assert_eq!(
        closes_second.load(Ordering::SeqCst),
        1,
        "the second adapter closed once"
    );
}

/// Turns red if an admitted overlay session is not forwarded to the
/// configured fixed TCP target: the echo target must accept exactly one
/// connection and echo the client's request back through the overlay session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admitted_overlay_session_reaches_the_configured_target() {
    timeout(CASE, target_plan_reaches_the_target())
        .await
        .expect("the target-plan case finishes in time");
}

async fn target_plan_reaches_the_target() {
    let server = marked(0x4D);
    let client_identity = marked(0x4E);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client_identity);
    let limits = Limits::new(4).expect("the limits build");

    let (tx3, rx3) = mpsc::channel(1);
    let (target, accepts, accept_loop) = echo_target().await;
    let (transit, transit_port) = transit_listener(0xF7).await;
    let events = RoleEventLog::new();
    // NO `with_handler`: the role serves the configured `ServicePlan::Target`.
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        limits,
        RoleOptions::default(),
        events.clone(),
    )
    .expect("the standby role builds");
    role.with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(3, yielding_handshake(rx3)).0,
    ))
    .expect("adapter 3 registers");
    role.start().await.expect("the real role starts");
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
        let feeder = async {
            let (client_session, server_session) = tokio::join!(
                client.connect(server_key, carrier_address),
                carrier.accept(),
            );
            let client_session = client_session.expect("the client dials the carrier endpoint");
            tx3.try_send(server_session.expect("the carrier accepts 3"))
                .expect("handshake 3 receives its session");
            client_session
        };
        tokio::pin!(feeder);
        let mut client_session = timeout(WAIT, async {
            tokio::select! {
                session = &mut feeder => session,
                outcome = &mut run => {
                    panic!("the loop ended before the adapter: {outcome:?}")
                }
            }
        })
        .await
        .expect("the carrier feeder finishes in time");
        timeout(WAIT, async {
            tokio::select! {
                event = events.wait(|event| matches!(
                    event,
                    RoleEvent::SessionAdmitted(crate::path::PathKind::Backup(id)) if id.raw() == 3
                )) => event,
                outcome = &mut run => {
                    panic!("the loop ended before adapter 3: {outcome:?}")
                }
            }
        })
        .await
        .expect("adapter 3 is admitted in time");
        // The admitted overlay session is forwarded to the fixed echo target.
        assert_eq!(
            exchange(&mut client_session, b"echo-me").await,
            b"echo-me",
            "the target answered through the overlay session"
        );
        let _ = stop_tx.send(());
        let outcome = timeout(WAIT, &mut run).await.expect("the loop breaks");
        assert!(outcome.is_ok(), "the loop ended with an error: {outcome:?}");
    }
    stop_echo_target(accept_loop).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "the admitted session reached the configured target exactly once"
    );
    role.shutdown().await.expect("the role closes");
    transit.close().await.expect("the transit listener closes");
}

/// Turns red if the REAL composed accept loop (`role/server/serve.rs`), or the
/// acceptor task feeding it, prints refusals outside the loop's bound of 8 lines
/// per 10 s, or prints a route line for a refused native session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_composed_loop_bounds_the_lines_of_refused_sessions() {
    timeout(CASE, bounded_refusal_lines())
        .await
        .expect("the bounded-lines case finishes in time");
}

async fn bounded_refusal_lines() {
    const REFUSALS: usize = 64;
    let server = marked(0x71);
    let client_identity = marked(0x72);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client_identity);
    let limits = Limits::new(4).expect("the limits build");
    let (target, accepts, accept_loop) = echo_target().await;
    let (transit, transit_port) = transit_listener(0xE8).await;
    let events = RoleEventLog::new();
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&lines);
    let context = SinkContext::from_sink(SinkHandle::new(move |line: &str| {
        sink.lock()
            .expect("the line log locks")
            .push(line.to_owned());
    }));
    // The closed gate refuses the allowlisted native session at the ingress.
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        limits,
        RoleOptions::default(),
        events.clone(),
    )
    .expect("the standby role builds")
    .with_gates(AdmissionGate::closed(), false);
    role.with_overlay_adapter(Box::new(AlwaysReadyAdapter::new(3).0))
        .expect("adapter 3 registers");
    let started = tokio::time::Instant::now();
    // The acceptor task inherits the sink of the start.
    context
        .clone()
        .wrap_scope(role.start())
        .await
        .expect("the real role starts");
    let address = std::net::SocketAddr::from((
        [127, 0, 0, 1],
        role.native_addr().expect("a native endpoint").port(),
    ));
    let client = client_endpoint(&client_identity, &[server_key], limits).await;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let mut run = std::pin::pin!(context.clone().wrap_scope(role.run(&mut shutdown)));
        let traffic = async {
            // The key is allowlisted, so a typed denial is the closed gate's: the attempt
            // reached the loop. It may end the dial itself or the session after it.
            let denial = match client.connect(server_key, address).await {
                Ok(session) => session.closed().await,
                Err(error) => error,
            };
            assert_eq!(denial, NetworkError::AccessDenied);
            let refused = |event: &RoleEvent| matches!(event, RoleEvent::OverlayRefused(_));
            loop {
                let seen = events.snapshot();
                if seen.iter().filter(|event| refused(event)).count() >= REFUSALS {
                    break;
                }
                events.wait_after(seen.len(), refused).await;
            }
        };
        timeout(WAIT, async {
            tokio::select! {
                () = traffic => {}
                outcome = &mut run => panic!("the loop ended under refusals: {outcome:?}"),
            }
        })
        .await
        .expect("the refusals are handled in time");
        let _ = stop_tx.send(());
        let outcome = timeout(WAIT, &mut run).await.expect("the loop breaks");
        assert!(outcome.is_ok(), "the loop ended with an error: {outcome:?}");
    }
    context
        .wrap_scope(role.shutdown())
        .await
        .expect("the role closes");
    let windows = 1 + started.elapsed().as_secs() / 10;
    let lines = lines.lock().expect("the line log locks").clone();
    let refused = lines
        .iter()
        .filter(|line| {
            *line == Rejection::NoProvenance.line() || line.starts_with("shaar: ingress ")
        })
        .count();
    assert!(refused >= 1, "the first refusal is printed: {lines:?}");
    assert!(refused as u64 <= 8 * windows, "unbounded: {lines:?}");
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("shaar: refused-session lines suppressed=")),
        "the rest is counted: {lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("route path=")),
        "a refused session has no route line: {lines:?}"
    );
    stop_echo_target(accept_loop).await;
    assert_eq!(accepts.load(Ordering::SeqCst), 0);
    transit.close().await.expect("the transit listener closes");
}
