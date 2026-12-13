// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The ADAPTER-B4 live-role regression cases: the registered adapters reach
//! the REAL `ServerRole` accept loop through `with_events` +
//! `with_overlay_adapter` + `start` + `run` (never a detached `ServerParts`),
//! the start transfer is observable through `overlay_ids_for_tests` and a
//! late registration is refused, both admitted adapters carry their exact
//! worker labels, every unauthenticated bearer (foreign provenance,
//! non-allowlisted peer, raw `Bytes`) is refused before ANY service in BOTH
//! service shapes (fixed TCP target and handler), and an admitted overlay
//! session really reaches the configured TCP target.
//!
//! Identity cohort 0xB4/0x20/0x4x; Yggdrasil transit listener seeds 0xF4
//! through 0xF8 (unused as transit seeds anywhere else in the crate; seed
//! 0xF9 stays claimed by `startup/tests/resources`, which already uses it).
//! No fixed sleeps: every wait is a bounded event, close or EOF
//! observation under `tokio::time::timeout`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::network::{AdmissionSlots, Allowlist, Limits, NetworkError};
use crate::path::AdapterError;
use crate::startup::role::RoleEvent;
use crate::startup::role::RoleEventLog;
use crate::startup::role::RoleOptions;
use crate::startup::role::server::ServerRole;

use super::tests::{
    ExchangeAttempt, GateFlag, ScriptedAdapter, WAIT, client_endpoint, echo_target, exchange,
    marked, pong_handler, refusal_receipt, shared_endpoint, signaling_pending_handshake,
    standby_role_config, transit_listener, yielding_handshake,
};

/// Hard bound for one whole live-role case.
const CASE: Duration = Duration::from_secs(120);

/// Turns red if the live start transfer (`overlay.take().build()` in
/// `ServerRole::start`) is deleted, or if a registration could sneak into the
/// unconsumable builder after start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_started_role_holds_the_registry_and_refuses_late_registration() {
    timeout(CASE, the_started_role_holds_the_registry())
        .await
        .expect("the registry-transfer case finishes in time");
}

async fn the_started_role_holds_the_registry() {
    let server = marked(0x41);
    let client = marked(0x42);
    let client_key = PeerKey::of(&client);
    let (transit, transit_port) = transit_listener(0xF4).await;
    let (target, _accepts) = echo_target().await;
    let events = RoleEventLog::new();
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        Limits::new(4).expect("the limits build"),
        RoleOptions::default(),
        events,
    )
    .expect("the standby role builds")
    .with_overlay_adapter(Box::new(ScriptedAdapter::bytes(3, b"x").0))
    .expect("the standby role registers adapter 3");
    role.start().await.expect("the real role starts");
    let ids = role.overlay_ids_for_tests();
    assert!(
        ids.iter().any(|id| id.raw() == 3),
        "the start transfer installed the adapter: {ids:?}"
    );
    role.shutdown()
        .await
        .expect("the started role closes cleanly");
    match role.with_overlay_adapter(Box::new(ScriptedAdapter::bytes(4, b"x").0)) {
        Err(AdapterError::InvalidConfig(_)) => {}
        Err(error) => panic!("unexpected late-registration error: {error:?}"),
        Ok(rebuilt) => {
            rebuilt
                .shutdown()
                .await
                .expect("the rebuilt role closes");
            panic!("a registration after start was accepted");
        }
    }
    transit.close().await.expect("the transit listener closes");
}

/// Turns red if the two adapters collapsed onto one label, if either admitted
/// session missed the shared handler, or if the labels are not exactly 3 and 4.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_adapters_reach_the_shared_dispatch_with_distinct_backup_labels() {
    timeout(CASE, two_adapter_dispatch())
        .await
        .expect("the two-adapter case finishes in time");
}

async fn two_adapter_dispatch() {
    let server = marked(0x43);
    let client_identity = marked(0x44);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client_identity);
    let limits = Limits::new(4).expect("the limits build");

    let (tx3, rx3) = mpsc::channel(1);
    let (tx4, rx4) = mpsc::channel(1);
    let (target, accepts) = echo_target().await;
    let (transit, transit_port) = transit_listener(0xF5).await;
    let events = RoleEventLog::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        limits,
        RoleOptions::default(),
        events.clone(),
    )
    .expect("the standby role builds")
    .with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(3, yielding_handshake(rx3)).0,
    ))
    .expect("adapter 3 registers")
    .with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(4, yielding_handshake(rx4)).0,
    ))
    .expect("adapter 4 registers")
    .with_handler(pong_handler(Arc::clone(&calls)));
    role.start().await.expect("the real role starts");
    // The carrier endpoint is bound over the ROLE's own admission pool, so the
    // server-side sessions of the fixture dials carry the role's exact
    // provenance and are admitted through the one shared ingress.
    let slots = role
        .admission_slots_for_tests()
        .expect("the live role exposes its admission pool");
    let mut carrier = shared_endpoint(&server, &[client_key], limits, slots).await;
    let carrier_address = carrier.local_addr();
    let client3 = client_endpoint(&client_identity, &[server_key], limits).await;
    let client4 = client_endpoint(&client_identity, &[server_key], limits).await;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let mut run = std::pin::pin!(role.run(&mut shutdown));
        // The feeder dials the carrier endpoint and accepts server-side in
        // parallel per pair; the SERVER-side sessions are what the adapters'
        // handshakes yield, so both labels are admitted through the one
        // shared pool and the one dispatcher.
        let feeder = async {
            let (client_session3, server_session3) = tokio::join!(
                client3.connect(server_key, carrier_address),
                carrier.accept(),
            );
            let client_session3 = client_session3.expect("client 3 dials the carrier endpoint");
            tx3.try_send(server_session3.expect("the carrier accepts 3"))
                .expect("handshake 3 receives its session");
            let (client_session4, server_session4) = tokio::join!(
                client4.connect(server_key, carrier_address),
                carrier.accept(),
            );
            let client_session4 = client_session4.expect("client 4 dials the carrier endpoint");
            tx4.try_send(server_session4.expect("the carrier accepts 4"))
                .expect("handshake 4 receives its session");
            (client_session3, client_session4)
        };
        tokio::pin!(feeder);
        let (mut client_session3, mut client_session4) = timeout(WAIT, async {
            tokio::select! {
                clients = &mut feeder => clients,
                outcome = &mut run => {
                    panic!("the loop ended before the adapters: {outcome:?}")
                }
            }
        })
        .await
        .expect("the carrier feeder finishes in time");
        for (raw, events) in [(3_u8, &events), (4_u8, &events)] {
            let event = timeout(WAIT, async {
                tokio::select! {
                    event = events.wait(|event| matches!(
                        event,
                        RoleEvent::SessionAdmitted(crate::path::PathKind::Backup(id))
                            if id.raw() == raw
                    )) => event,
                    outcome = &mut run => {
                        panic!("the loop ended before adapter {raw}: {outcome:?}")
                    }
                }
            })
            .await
            .expect("the adapter label is admitted in time");
            let RoleEvent::SessionAdmitted(crate::path::PathKind::Backup(id)) = event else {
                unreachable!("waited for the exact adapter label")
            };
            assert_eq!(id.raw(), raw, "the exact worker label was admitted");
        }
        // Both admitted sessions are served by the SAME dispatcher plan.
        assert_eq!(
            exchange(&mut client_session3, b"three").await,
            b"pong:three"
        );
        assert_eq!(exchange(&mut client_session4, b"four").await, b"pong:four");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the shared handler served both"
        );
        let _ = stop_tx.send(());
        let outcome = timeout(WAIT, &mut run).await.expect("the loop breaks");
        assert!(outcome.is_ok(), "the loop ended with an error: {outcome:?}");
    }
    // The exact worker labels, collected from the ACTUAL completed session
    // tasks through the bounded test-only log after the joined shutdown
    // drained the session set: exactly ids 3 and 4, never a bare `Backup(_)`.
    role.shutdown().await.expect("the role closes");
    transit.close().await.expect("the transit listener closes");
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
        vec![3, 4],
        "the exact worker-completion labels: {labels:?}"
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "the handler shape never forwards to the configured target"
    );
}

/// Turns red if a bearer without this Server's provenance, with a peer
/// outside the allowlist, or a raw `Bytes` bearer reaches the configured
/// service in the HANDLER shape or the TARGET shape: the dialed connections
/// must close terminally, no admitted event may be recorded, and both the
/// handler counter and the target acceptance counter must stay at zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_bearers_are_refused_in_both_service_shapes() {
    timeout(CASE, both_service_shapes())
        .await
        .expect("the refusal case finishes in time");
}

/// One refusal scenario of one service shape: `handler` selects the handler
/// plan; otherwise the role serves the configured echo target. Both shapes of
/// one case share the case's single transit listener.
async fn refusal_scenario(handler: bool, server_seed: u8, transit_port: u16) {
    let server = marked(server_seed);
    let stranger = marked(server_seed + 1);
    let client_identity = marked(server_seed + 2);
    let extra = marked(server_seed + 3);
    let server_key = PeerKey::of(&server);
    let stranger_key = PeerKey::of(&stranger);
    let client_key = PeerKey::of(&client_identity);
    let extra_key = PeerKey::of(&extra);
    let limits = Limits::new(4).expect("the limits build");

    let (tx5, rx5) = mpsc::channel(1);
    let (tx7, rx7) = mpsc::channel(1);
    let (target, accepts) = echo_target().await;
    let events = RoleEventLog::new();
    let calls = Arc::new(AtomicUsize::new(0));
    // The raw `Bytes` bearer: its duplex peer's EOF is the drop oracle.
    let (bytes_client, mut bytes_peer) = tokio::io::duplex(16);
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        limits,
        RoleOptions::default(),
        events.clone(),
    )
    .expect("the standby role builds")
    .with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(5, yielding_handshake(rx5)).0,
    ))
    .expect("adapter 5 registers")
    .with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(7, yielding_handshake(rx7)).0,
    ))
    .expect("adapter 7 registers")
    .with_overlay_adapter(Box::new(ScriptedAdapter::stream(9, bytes_client).0))
    .expect("adapter 9 registers");
    if handler {
        role = role.with_handler(pong_handler(Arc::clone(&calls)));
    }
    role.start().await.expect("the real role starts");
    let slots = role
        .admission_slots_for_tests()
        .expect("the live role exposes its admission pool");
    // A foreign Server's own session: recorded provenance of another local
    // Server (the stranger's endpoint and its own pool).
    let mut foreign = shared_endpoint(
        &stranger,
        &[client_key],
        limits,
        // A genuinely distinct foreign pool: a fresh encapsulated handle,
        // so its provenance token differs from the role's.
        AdmissionSlots::of(4),
    )
    .await;
    // This Server's own pool with a peer OUTSIDE the dispatcher allowlist.
    let mut own_shared = shared_endpoint(&server, &[extra_key], limits, slots).await;
    let foreign_address = foreign.local_addr();
    let own_shared_address = own_shared.local_addr();
    let foreign_client =
        client_endpoint(&client_identity, &[server_key, stranger_key], limits).await;
    let extra_client = client_endpoint(&extra, &[server_key], limits).await;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let mut run = std::pin::pin!(role.run(&mut shutdown));
        let feeder = async {
            let (dialed_foreign, foreign_session) = tokio::join!(
                foreign_client.connect(stranger_key, foreign_address),
                foreign.accept(),
            );
            let dialed_foreign = dialed_foreign.expect("the client dials the foreign server");
            tx5.try_send(foreign_session.expect("the foreign server accepts"))
                .expect("handshake 5 receives its session");
            let (dialed_own, own_session) = tokio::join!(
                extra_client.connect(server_key, own_shared_address),
                own_shared.accept(),
            );
            let dialed_own = dialed_own.expect("the extra peer dials the shared endpoint");
            tx7.try_send(own_session.expect("the shared endpoint accepts"))
                .expect("handshake 7 receives its session");
            (dialed_foreign, dialed_own)
        };
        tokio::pin!(feeder);
        let (mut dialed_foreign, mut dialed_own) = timeout(WAIT, async {
            tokio::select! {
                clients = &mut feeder => clients,
                outcome = &mut run => {
                    panic!("the loop ended during the refusals: {outcome:?}")
                }
            }
        })
        .await
        .expect("the refusal feeder finishes in time");
        // While the live loop is still polled, each refused dialed session
        // must refuse a REAL service OPEN plus a bounded exchange: neither
        // the handler nor the target may ever see the OPEN of a refused
        // provenance or a nonallowlisted peer. The pinned futures race the
        // `run` future so a real OPEN is actually attempted; the terminal
        // `closed()` observation below is only separate confirmation.
        timeout(WAIT, async {
            for (label, refused) in [("foreign", &mut dialed_foreign), ("own", &mut dialed_own)] {
                let mut attempt = std::pin::pin!(refusal_receipt(refused, b"refused"));
                let receipt = tokio::select! {
                    receipt = &mut attempt => receipt,
                    outcome = &mut run => {
                        panic!("the loop ended during the {label} refusal: {outcome:?}")
                    }
                };
                // POSITIVE refusal receipt: either the OPEN itself was
                // rejected with a real error, or the request bytes were
                // fully accepted locally by `write_all` (local acceptance
                // only — it does not prove the server received them) and
                // the terminal session read ended cleanly with zero reply.
                match receipt {
                    ExchangeAttempt::OpenRejected(_) => {}
                    ExchangeAttempt::ReadFailed { written, .. } => panic!(
                        "the {label} refusal is unconcluded: {written} bytes written locally, but the terminal read errored"
                    ),
                    ExchangeAttempt::WrittenNoReply { written } => assert_eq!(
                        written,
                        b"refused".len(),
                        "the {label} OPEN write receipt is complete"
                    ),
                }
            }
        })
        .await
        .expect("both refused OPEN attempts fail with a positive receipt in time");
        // Both refused dialed connections must close terminally while the
        // loop is polled, and the raw bearer's duplex peer must observe the
        // bearer's drop as EOF: anything that reached a handler or the target
        // would keep one dial or one read open instead.
        timeout(WAIT, async {
            let mut foreign_closed = None;
            let mut own_closed = None;
            let mut raw_eof = false;
            while foreign_closed.is_none() || own_closed.is_none() || !raw_eof {
                tokio::select! {
                    closed = dialed_foreign.closed(), if foreign_closed.is_none() => {
                        foreign_closed = Some(closed);
                    }
                    closed = dialed_own.closed(), if own_closed.is_none() => {
                        own_closed = Some(closed);
                    }
                    read = async {
                        let mut served = Vec::new();
                        let _ = bytes_peer.read_to_end(&mut served).await;
                        served
                    }, if !raw_eof => {
                        raw_eof = true;
                        assert!(
                            read.is_empty(),
                            "the raw bearer was served instead of dropped: {read:?}"
                        );
                    }
                    outcome = &mut run => {
                        panic!("the loop ended during the closes: {outcome:?}")
                    }
                }
            }
            for closed in [foreign_closed.expect("closed"), own_closed.expect("closed")] {
                assert!(
                    matches!(closed, NetworkError::Closed | NetworkError::AccessDenied),
                    "a refused peer session ends terminally: {closed:?}"
                );
            }
        })
        .await
        .expect("both refused connections close terminally in time");
        let _ = stop_tx.send(());
        let outcome = timeout(WAIT, &mut run).await.expect("the loop breaks");
        assert!(outcome.is_ok(), "the loop ended with an error: {outcome:?}");
    }
    let admitted = events
        .snapshot()
        .iter()
        .any(|event| matches!(event, RoleEvent::SessionAdmitted(_)));
    assert!(!admitted, "no bearer reached the ingress admission");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no handler entry ran");
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "the configured target never accepted a forwarded connection"
    );
    role.shutdown().await.expect("the role closes");
}

async fn both_service_shapes() {
    // One transit listener for both sequential roles: the listener's key
    // claim is process-wide, so the shapes never rebind the same seed.
    let (transit, transit_port) = transit_listener(0xF6).await;
    refusal_scenario(true, 0x45, transit_port).await;
    refusal_scenario(false, 0x49, transit_port).await;
    transit.close().await.expect("the transit listener closes");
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
    let (target, accepts) = echo_target().await;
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
    .expect("the standby role builds")
    .with_overlay_adapter(Box::new(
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
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "the admitted session reached the configured target exactly once"
    );
    role.shutdown().await.expect("the role closes");
    transit.close().await.expect("the transit listener closes");
}

/// Turns red if a pending overlay carrier handshake pauses any other arm of
/// the accept loop: the case FIRST positively observes that the QUIC child
/// handshake has started (a oneshot signal sent from inside the spawned
/// carrier future) and stays pending while `role.run` is polled
/// concurrently, and only then does the native dial run. While the handshake
/// stays pending, a dialed NATIVE session must still be admitted and served
/// through the configured target, and the shutdown signal must still break
/// the loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_overlay_handshake_does_not_pause_the_native_arm() {
    timeout(CASE, pending_handshake_interleaving())
        .await
        .expect("the interleaving case finishes in time");
}

async fn pending_handshake_interleaving() {
    let server = marked(0x50);
    let client_identity = marked(0x51);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client_identity);
    let limits = Limits::new(4).expect("the limits build");

    let (target, accepts) = echo_target().await;
    let (transit, transit_port) = transit_listener(0xF8).await;
    let events = RoleEventLog::new();
    let (handshake_started_tx, handshake_started_rx) = oneshot::channel::<()>();
    // The pending handshake owns an explicit drop gate: its release proves
    // positively that shutdown/cancel destroyed the pending carrier future.
    let pending_gate = GateFlag::new();
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        limits,
        RoleOptions::default(),
        events.clone(),
    )
    .expect("the standby role builds")
    .with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(3, signaling_pending_handshake(handshake_started_tx, pending_gate.clone()))
            .0,
    ))
    .expect("adapter 3 registers");
    role.start().await.expect("the real role starts");
    let native_address = SocketAddr::from((
        [127, 0, 0, 1],
        role.native_addr()
            .expect("the live role holds the native endpoint")
            .port(),
    ));
    let client = client_endpoint(&client_identity, &[server_key], limits).await;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let mut run = std::pin::pin!(role.run(&mut shutdown));
        // Positively observe that the QUIC child handshake has started and
        // stays pending BEFORE the native dial: the signal is sent from
        // INSIDE the spawned carrier future, and `role.run` is polled
        // concurrently while the signal is awaited (bounded timeout), so the
        // interleaving below cannot be vacuously served by a native session
        // that arrived before the child even spawned.
        timeout(WAIT, async {
            tokio::select! {
                started = handshake_started_rx => {
                    started.expect("the handshake start signal sender was not dropped");
                }
                outcome = &mut run => {
                    panic!("the loop ended before the handshake started: {outcome:?}")
                }
            }
        })
        .await
        .expect("the QUIC child handshake starts in time");
        // The native dial completes while the overlay handshake stays pending.
        let mut client_session = timeout(WAIT, async {
            tokio::select! {
                session = client.connect(server_key, native_address) => {
                    session.expect("the native dial connects")
                }
                outcome = &mut run => {
                    panic!("the loop ended while handshake 3 pends: {outcome:?}")
                }
            }
        })
        .await
        .expect("the native dial completes in time");
        // The native session is admitted and served while handshake 3 pends.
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
        .expect("the native session is admitted in time");
        assert_eq!(
            exchange(&mut client_session, b"native").await,
            b"native",
            "the target answered the native session while the handshake pended"
        );
        // The shutdown signal still returns while the handshake stays pending.
        let _ = stop_tx.send(());
        let outcome = timeout(WAIT, &mut run).await.expect("the loop breaks");
        assert!(outcome.is_ok(), "the loop ended with an error: {outcome:?}");
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "the native session reached the configured target exactly once"
    );
    role.shutdown().await.expect("the role closes");
    // POSITIVE pending-future cleanup: the joined close cancelled the
    // acceptor's pending handshake select arm, so the future's own drop gate
    // must release — observed under a bounded event wait, never a fixed
    // sleep, so the case cannot hang.
    timeout(WAIT, async {
        while !pending_gate.released() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the pending carrier future was dropped by the shutdown");
    transit.close().await.expect("the transit listener closes");
}
