// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The ADAPTER-B4 live-role regression cases: the registered adapters reach
//! the REAL `ServerRole` accept loop through `with_events` +
//! `with_overlay_adapter` + `start` + `run` (never a detached `ServerParts`),
//! the start transfer is observable through `overlay_ids_for_tests` and a
//! late registration is refused, both admitted adapters carry their exact
//! worker labels, every unauthenticated bearer (foreign provenance,
//! non-allowlisted peer, raw `Bytes`) is refused before ANY service in BOTH
//! service shapes (fixed TCP target and handler). (The live fixed-TARGET
//! plan forwarding case now lives in `dispatch_cases`.)
//!
//! Identity cohort 0xB4/0x20/0x4x; Yggdrasil transit listener seeds 0xF4
//! through 0xF6 and 0xF8 (seed 0xF7 moved with the target-plan case to
//! `dispatch_cases`; no seed is reused anywhere else in the crate; seed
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
    marked, pong_handler, refusal_receipt, shared_endpoint, signaling_pending_handshake_until,
    standby_role_config, stop_echo_target, transit_listener, yielding_handshake,
};

/// Hard bound for one whole live-role case.
const CASE: Duration = Duration::from_secs(120);
/// The controlled pending-handshake deadline of the interleaving case: one
/// hour, far past every case bound, so the stop-arm removal (not a five
/// second expiration) must release the pending future's drop gate.
const HOUR_HANDSHAKE: Duration = Duration::from_secs(3600);
/// Strict bound for observing the pending handshake's drop-gate release: far
/// under the five seconds `close_parts` needs to reach its fallback abort of
/// a still-pending acceptor, so only the acceptor's own stop arm can release
/// the gate inside this window.
const GATE_DEADLINE: Duration = Duration::from_secs(2);

/// Turns red if the live start transfer (`overlay.take().build()` in
/// `ServerRole::start`) is deleted, if the role's registry is not empty
/// after start, if a LIVE late registration is not refused with the typed
/// `AdapterError::ClosedRegistry` (without consuming the role), if a
/// registration AFTER `shutdown` is not refused the same way (the shutdown
/// marker must close the registry even before any builder-consumption), or
/// if the original adapter 3 does not come back to the role's returned
/// registry after `shutdown`.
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
    let (target, _accepts, _accept_loop) = echo_target().await;
    let events = RoleEventLog::new();
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        Limits::new(4).expect("the limits build"),
        RoleOptions::default(),
        events,
    )
    .expect("the standby role builds");
    role.with_overlay_adapter(Box::new(ScriptedAdapter::bytes(3, b"x").0))
        .expect("the standby role registers adapter 3");
    role.start().await.expect("the real role starts");
    // After start the builder was consumed by the live transfer: the role's
    // own registry is EMPTY, and the adapter lives in the spawned acceptor.
    let ids = role.overlay_ids_for_tests();
    assert!(
        ids.is_empty(),
        "the role registry is empty after start: {ids:?}"
    );
    // A LIVE late registration is refused with the typed closed-registry
    // error; the role is retained (`&mut self`), so it still serves.
    let error = role
        .with_overlay_adapter(Box::new(ScriptedAdapter::bytes(4, b"x").0))
        .expect_err("a live late registration is refused");
    assert!(
        matches!(error, AdapterError::ClosedRegistry),
        "unexpected late-registration error: {error:?}"
    );
    assert!(
        role.native_addr().is_some(),
        "the refused registration did not consume the role"
    );
    role.shutdown()
        .await
        .expect("the started role closes cleanly");
    // The acceptor owned adapter 3, closed it on stop, and returned the
    // exact object to the role's returned registry: id 3 is back.
    let returned = role.overlay_returned_ids_for_tests();
    assert!(
        returned.iter().any(|id| id.raw() == 3),
        "the returned registry holds id 3 again: {returned:?}"
    );
    // A registration AFTER shutdown is refused with the same typed error:
    // shutdown closed the registry, whatever the builder slot now holds.
    let error = role
        .with_overlay_adapter(Box::new(ScriptedAdapter::bytes(4, b"x").0))
        .expect_err("a post-shutdown registration is refused");
    assert!(
        matches!(error, AdapterError::ClosedRegistry),
        "unexpected post-shutdown registration error: {error:?}"
    );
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
    let (target, accepts, accept_loop) = echo_target().await;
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
    .with_handler(pong_handler(Arc::clone(&calls)));
    role.with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(3, yielding_handshake(rx3)).0,
    ))
    .expect("adapter 3 registers");
    role.with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(4, yielding_handshake(rx4)).0,
    ))
    .expect("adapter 4 registers");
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
    // After the joined `run`, shutdown drains the session tasks and the
    // echo target joins its accept loop and handlers, so every counter is
    // final before the observations below.
    role.shutdown().await.expect("the role closes");
    stop_echo_target(accept_loop).await;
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
    let (target, accepts, accept_loop) = echo_target().await;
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
    .expect("the standby role builds");
    role.with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(5, yielding_handshake(rx5)).0,
    ))
    .expect("adapter 5 registers");
    role.with_overlay_adapter(Box::new(
        ScriptedAdapter::quic(7, yielding_handshake(rx7)).0,
    ))
    .expect("adapter 7 registers");
    role.with_overlay_adapter(Box::new(ScriptedAdapter::stream(9, bytes_client).0))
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
        // must refuse a REAL service OPEN: the typed `LimitReached`, or an
        // ambiguous `open_stream` failure proven as refusal server-side
        // below (zero handler entries, zero target accepts, terminal
        // close). The pinned futures race the `run` future so a real OPEN
        // is actually attempted; the `closed()` observation below is only
        // separate confirmation.
        timeout(WAIT, async {
            for (label, refused) in [("foreign", &mut dialed_foreign), ("own", &mut dialed_own)] {
                let mut attempt = std::pin::pin!(refusal_receipt(refused));
                let receipt = tokio::select! {
                    receipt = &mut attempt => receipt,
                    outcome = &mut run => {
                        panic!("the loop ended during the {label} refusal: {outcome:?}")
                    }
                };
                // POSITIVE refusal receipt: either the typed
                // `LimitReached` (wire status 3), or an untyped
                // `AmbiguousOpenFailure` (ForwardError does not
                // distinguish the open_bi / OPEN write / status read
                // stages), whose refusal is proven SERVER-SIDE below:
                // zero handler entries, zero target accepts, plus the
                // terminal close of the dialed session. A successful
                // `open_stream` means the server answered READY, so the
                // request reached the service and the oracle fails.
                match receipt {
                    ExchangeAttempt::TypedLimitRefusal(_) => {}
                    ExchangeAttempt::AmbiguousOpenFailure(_) => {}
                    ExchangeAttempt::OpenedReady => panic!(
                        "the {label} open_stream succeeded (server sent READY): the request reached the service"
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
    // Close the role (draining its session tasks), then join the echo
    // target's accept loop and handlers, so the counters below are final.
    role.shutdown().await.expect("the role closes");
    stop_echo_target(accept_loop).await;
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
}

async fn both_service_shapes() {
    // One transit listener for both sequential roles: the listener's key
    // claim is process-wide, so the shapes never rebind the same seed.
    let (transit, transit_port) = transit_listener(0xF6).await;
    refusal_scenario(true, 0x45, transit_port).await;
    refusal_scenario(false, 0x49, transit_port).await;
    transit.close().await.expect("the transit listener closes");
}

/// Turns red if a pending overlay carrier handshake pauses any other arm of
/// the accept loop: the case FIRST positively observes that the QUIC child
/// handshake has started (a oneshot signal sent from inside the spawned
/// carrier future) and stays pending while `role.run` is polled
/// concurrently, and only then does the native dial run. While the handshake
/// stays pending, a dialed NATIVE session must still be admitted and served
/// through the configured target, and the shutdown signal must still break
/// the loop. The pending-future drop-gate oracle observes the gate's release
/// under a STRICT deadline far shorter than `close_parts`' five-second
/// fallback abort of a still-pending acceptor, while the actual
/// `role.shutdown()` future is polled concurrently through `tokio::select!`:
/// if shutdown finishes first the gate must already be released (asserted),
/// otherwise the gate must release before the short deadline and the
/// shutdown then finishes under the normal bounded wait. Removing the
/// acceptor's stop arm therefore fails the short gate wait BEFORE the
/// bounded task abort can release the gate and mask the regression.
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

    let (target, accepts, accept_loop) = echo_target().await;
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
    .expect("the standby role builds");
    let (pending_adapter, _pending_closes) = ScriptedAdapter::quic(
        3,
        signaling_pending_handshake_until(
            handshake_started_tx,
            pending_gate.clone(),
            tokio::time::Instant::now() + HOUR_HANDSHAKE,
        ),
    );
    role.with_overlay_adapter(Box::new(pending_adapter))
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
        // The gate is still HELD while the handshake stays pending: it must
        // not have been released by any deadline expiry before the exchange.
        assert!(
            !pending_gate.released(),
            "the pending handshake released its gate before the native exchange"
        );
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
        // The gate is STILL HELD after the full native exchange, immediately
        // before shutdown: the pending handshake was not released by any
        // deadline expiry up to this point (its own deadline is one hour).
        assert!(
            !pending_gate.released(),
            "the pending handshake released its gate before shutdown"
        );
        // The shutdown signal still returns while the handshake stays pending.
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
    // POSITIVE pending-future cleanup: the joined close cancelled the
    // acceptor's pending handshake select arm, so the future's own drop gate
    // must release. The observation runs under a deadline STRICTLY SHORTER
    // than `close_parts`' five-second fallback abort of a still-pending
    // acceptor, with the real `shutdown` future polled concurrently: if the
    // stop arm is removed, the gate stays held past this deadline and the
    // case fails BEFORE the bounded abort could release it and mask the
    // regression. Bounded event wait only — never a fixed sleep. The
    // shutdown future is stored and tracked: once it completes here it is
    // NEVER polled again (a completed future panics on a further poll); only
    // then the final await below is skipped.
    let mut shutdown = std::pin::pin!(role.shutdown());
    let mut shutdown_done = false;
    timeout(GATE_DEADLINE, async {
        loop {
            if pending_gate.released() {
                return;
            }
            tokio::select! {
                () = tokio::task::yield_now() => {}
                // The completion flag gates the arm, so a shutdown future
                // that already answered is never selected for polling again.
                outcome = &mut shutdown, if !shutdown_done => {
                    shutdown_done = true;
                    assert!(
                        pending_gate.released(),
                        "shutdown completed without releasing the pending drop gate: {outcome:?}"
                    );
                }
            }
        }
    })
    .await
    .expect(
        "the stop arm released the pending carrier's drop gate before close's five-second fallback abort",
    );
    // Consume the shutdown future exactly once: only if it never completed
    // inside the bounded observation is it polled here.
    if !shutdown_done {
        shutdown
            .await
            .expect("the role closes after the gate release");
    }
    transit.close().await.expect("the transit listener closes");
}
