// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The ADAPTER-B4 live-role shared-final-slot regression: over the REAL
//! `ServerRole` accept loop (`with_events` + `with_overlay_adapter` +
//! `start` + `run` + `shutdown`, never detached parts or manual registry
//! assignment), a native session holds the role's one shared final admission
//! slot and a gated `Quic` adapter's carrier handshake — bound by
//! `probing_handshake` over the pool the role handed it through the
//! production start transfer — is refused with the exact
//! `AdmissionCapacity(Backup(8))` event, reaching no handler and no target.
//!
//! Identity cohort 0xB4/0x20/0x5x; Yggdrasil transit listener seeds 0xE3 and
//! 0xE6 (unused as transit seeds anywhere in the crate).
//! No fixed sleeps: every wait is a bounded event, close or dial observation
//! under `tokio::time::timeout`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::network::{AdmissionSlots, Allowlist, Limits, NetworkError};
use crate::startup::role::RoleEvent;
use crate::startup::role::RoleEventLog;
use crate::startup::role::RoleOptions;
use crate::startup::role::server::ServerRole;

use super::tests::{
    ExchangeAttempt, ScriptedAdapter, WAIT, client_endpoint, echo_target, marked, pong_handler,
    probing_handshake, refusal_receipt, shared_endpoint, standby_role_config, stop_echo_target,
    transit_listener, yielding_handshake,
};

/// Hard bound for one whole live-role case.
const CASE: Duration = Duration::from_secs(120);

/// Turns red if the shared final admission slot is not enforced on the REAL
/// role path: with the native session holding the role's one slot, the gated
/// adapter's carrier handshake — its probe endpoint bound over the pool the
/// role handed it through the production start transfer — must be refused
/// with the exact `AdmissionCapacity(Backup(id=8))` event, no second session
/// may be admitted, and neither the handler nor the configured target may
/// ever be reached by the adapter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_live_role_answers_capacity_to_the_gated_adapter_over_the_shared_slot() {
    timeout(CASE, live_role_shared_slot_capacity())
        .await
        .expect("the live-role shared-slot case finishes in time");
}

async fn live_role_shared_slot_capacity() {
    let server = marked(0x55);
    let client_identity = marked(0x56);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client_identity);
    // The native pool holds exactly ONE final admission slot.
    let limits = Limits::new(1).expect("the limits build");

    let (gate_tx, gate_rx) = watch::channel(false);
    let (adapter8, _closes8) = ScriptedAdapter::gated_quic(
        8,
        probing_handshake(server.clone(), client_identity.clone(), server_key, limits),
        gate_rx,
    );

    let (target, accepts, accept_loop) = echo_target().await;
    let (transit, transit_port) = transit_listener(0xE3).await;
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
    role.with_overlay_adapter(Box::new(adapter8))
        .expect("the standby role registers adapter 8");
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
        let run = role.run(&mut shutdown);
        tokio::pin!(run);
        // The dialing side Session is RETAINED in this block through every
        // capacity assertion: dropping it would let the role observe closure
        // and release the sole slot before the carrier attempt.
        let native_client_session = timeout(WAIT, async {
            tokio::select! {
                session = client.connect(server_key, native_address) => {
                    session.expect("the client dials the live native endpoint")
                }
                outcome = &mut run => {
                    panic!("the loop ended before the native dial: {outcome:?}")
                }
            }
        })
        .await
        .expect("the native dial completes in time");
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

        // The adapter's carrier handshake receives the ROLE's own pool from
        // the production start transfer, and `probing_handshake` binds its
        // probe endpoint over that exact pool: with the native session
        // holding the only slot, the real incoming QUIC accept must answer
        // `NetworkError::Capacity` and surface as the exact
        // `AdmissionCapacity(Backup(8))` role event.
        gate_tx.send_replace(true);
        let capacity = timeout(WAIT, async {
            tokio::select! {
                event = events.wait(|event| matches!(
                    event,
                    RoleEvent::AdmissionCapacity(crate::path::PathKind::Backup(id))
                        if id.raw() == 8
                )) => event,
                outcome = &mut run => {
                    panic!("the loop ended before the capacity refusal: {outcome:?}")
                }
            }
        })
        .await
        .expect("the adapter is refused at the shared pool in time");
        let RoleEvent::AdmissionCapacity(crate::path::PathKind::Backup(id)) = capacity else {
            unreachable!("waited for the exact capacity label")
        };
        assert_eq!(id.raw(), 8, "the exact adapter label was refused");
        let admitted_events = events
            .snapshot()
            .into_iter()
            .filter(|event| matches!(event, RoleEvent::SessionAdmitted(_)))
            .count();
        assert_eq!(
            admitted_events, 1,
            "only the native session was ever admitted"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the adapter reached no handler"
        );
        let _ = stop_tx.send(());
        let outcome = timeout(WAIT, &mut run).await.expect("the loop breaks");
        assert!(outcome.is_ok(), "the loop ended with an error: {outcome:?}");
        // The retained client session is dropped only AFTER `role.run`
        // returned, so the sole slot stayed occupied the whole time.
        drop(native_client_session);
    }
    // Close the role (draining its session tasks) only after the retained
    // session was released, then join the echo target's accept loop and
    // handlers, so the acceptance counter below is final.
    role.shutdown().await.expect("the role closes");
    stop_echo_target(accept_loop).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "the adapter forwarded no target connection"
    );
    transit.close().await.expect("the transit closes");
}

/// Turns red if a session whose ONLY difference from an admitted one is its
/// `AdmissionSlots` pool reaches any service: the server key and the
/// authenticated allowlisted peer are exactly the role's, the bearer is
/// yielded by an adapter registered on a REAL started `ServerRole`, and the
/// session must end terminally (or fail a REAL OPEN), with zero handler
/// calls, zero target accepts and zero admission events.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_pool_session_is_refused_in_full() {
    timeout(CASE, foreign_pool_only_refusal())
        .await
        .expect("the foreign-pool case finishes in time");
}

async fn foreign_pool_only_refusal() {
    let server = marked(0x5A);
    let client_identity = marked(0x5B);
    let server_key = PeerKey::of(&server);
    let client_key = PeerKey::of(&client_identity);
    let limits = Limits::new(4).expect("the limits build");

    let (tx3, rx3) = mpsc::channel(1);
    let (target, accepts, accept_loop) = echo_target().await;
    let (transit, transit_port) = transit_listener(0xE6).await;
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
    role.start().await.expect("the real role starts");
    // Same server key, same allowlisted peer — only the pool differs: the
    // endpoint carries a FRESH encapsulated pool instead of the role's.
    let mut foreign_pool =
        shared_endpoint(&server, &[client_key], limits, AdmissionSlots::of(4)).await;
    let foreign_pool_address = foreign_pool.local_addr();
    let client = client_endpoint(&client_identity, &[server_key], limits).await;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let run = role.run(&mut shutdown);
        tokio::pin!(run);
        let dialed = timeout(WAIT, async {
            tokio::select! {
                session = async {
                    let (dialed, accepted) = tokio::join!(
                        client.connect(server_key, foreign_pool_address),
                        foreign_pool.accept(),
                    );
                    let dialed =
                        dialed.expect("the client dials the foreign-pool endpoint");
                    tx3.try_send(accepted.expect("the foreign-pool endpoint accepts"))
                        .expect("handshake 3 receives its session");
                    dialed
                } => session,
                outcome = &mut run => {
                    panic!("the loop ended before the foreign-pool dial: {outcome:?}")
                }
            }
        })
        .await
        .expect("the foreign-pool dial completes in time");
        // First drive a REAL service OPEN while the live loop is polled:
        // the pinned future races `run`, so the OPEN is actually attempted
        // against the foreign-pool session and must fail.
        let mut attempt = std::pin::pin!(refusal_receipt(&dialed));
        let receipt = timeout(WAIT, async {
            tokio::select! {
                receipt = &mut attempt => receipt,
                outcome = &mut run => {
                    panic!("the loop ended during the foreign-pool refusal: {outcome:?}")
                }
            }
        })
        .await
        .expect("the foreign-pool OPEN attempt finishes in time");
        // POSITIVE refusal receipt: either the typed `LimitReached` (wire
        // status 3), or an untyped `AmbiguousOpenFailure` (ForwardError
        // does not distinguish the open_bi / OPEN write / status read
        // stages), whose refusal is proven SERVER-SIDE below: zero handler
        // entries, zero target accepts, plus the terminal close of the
        // dialed session. A successful `open_stream` means the server
        // answered READY, so the request reached the service and the
        // oracle fails — no application write is issued for it.
        match receipt {
            ExchangeAttempt::TypedLimitRefusal(_) => {}
            ExchangeAttempt::AmbiguousOpenFailure(_) => {}
            ExchangeAttempt::OpenedReady => panic!(
                "the foreign-pool open_stream succeeded (server sent READY): the request reached the service"
            ),
        }
        // Separately confirm the terminal close of the refused session.
        timeout(WAIT, async {
            tokio::select! {
                closed = dialed.closed() => assert!(
                    matches!(closed, NetworkError::Closed | NetworkError::AccessDenied),
                    "the foreign-pool session ends terminally: {closed:?}"
                ),
                outcome = &mut run => {
                    panic!("the loop ended during the refusal: {outcome:?}")
                }
            }
        })
        .await
        .expect("the foreign-pool refusal is observed in time");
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
    assert!(!admitted, "no foreign-pool session was admitted");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no handler entry ran");
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "the configured target never accepted a forwarded connection"
    );
    transit.close().await.expect("the transit closes");
}
