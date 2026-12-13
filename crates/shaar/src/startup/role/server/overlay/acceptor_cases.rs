// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The ADAPTER-B4 acceptor-supervision live-role cases: the tracked acceptor
//! tasks are entered at role START (before the first `run` poll) and are
//! closed through the joined close, and a continuously producing acceptor
//! never starves the native intake arm of the DEFAULT (unbiased)
//! `ServerRole` accept loop. Both run the REAL loop through `with_events` +
//! `with_overlay_adapter` + `start` + `run` (never detached parts).
//!
//! Identity cohort 0xB4/0x20/0x6x; Yggdrasil transit listener seeds 0xD3 and
//! 0x19 (used as fixture seeds nowhere else in the crate — both occur only
//! inside fixed hex test vectors, never as a fixture seed). No fixed sleeps:
//! every wait is a bounded event, close
//! or EOF observation under `tokio::time::timeout`.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Semaphore, oneshot, watch};
use tokio::time::Instant;
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::network::{Allowlist, Limits};
use crate::path::{AdapterError, BackupId, Bearer, OverlayAdapter};
use crate::startup::role::RoleEvent;
use crate::startup::role::RoleEventLog;
use crate::startup::role::RoleOptions;
use crate::startup::role::server::ServerRole;

use super::tests::{
    WAIT, AlwaysReadyAdapter, client_endpoint, echo_target, exchange, marked, standby_role_config,
    transit_listener,
};

/// Hard bound for one whole live-role case.
const CASE: Duration = Duration::from_secs(120);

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
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + '_>> {
        Box::pin(async { Err(AdapterError::Closed) })
    }

    fn accept(
        &mut self,
        _deadline: Instant,
        _slots: Arc<Semaphore>,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + '_>> {
        Box::pin(async move {
            if let Some(accepted) = self.accepted.take() {
                let _ = accepted.send(());
            }
            let mut release = self.release.clone();
            while !*release.borrow_and_update() {
                release.changed().await.map_err(|_| AdapterError::Closed)?;
            }
            let (_peer, served) = tokio::io::duplex(8);
            Ok(Bearer::Bytes(Box::new(served)))
        })
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = Result<(), AdapterError>> + '_>> {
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
    let (target, _accepts) = echo_target().await;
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
    .expect("the standby role builds")
    .with_overlay_adapter(Box::new(StartProbeAdapter {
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
    let (target, accepts) = echo_target().await;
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
    .expect("the standby role builds")
    .with_overlay_adapter(Box::new(adapter3))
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
        // The native dial completes despite the continuous acceptor flood.
        let mut client_session = timeout(WAIT, async {
            tokio::select! {
                session = client.connect(server_key, native_address) => {
                    session.expect("the native dial connects")
                }
                outcome = &mut run => {
                    panic!("the loop ended under the flood: {outcome:?}")
                }
            }
        })
        .await
        .expect("the native dial completes in time despite the flood");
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
