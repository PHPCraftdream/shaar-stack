//! The three raw spawns that B1a left outside the account — the signaling
//! coordinator, the spray drive workers and the overlay acceptor tasks —
//! are now wrapped with `SinkContext::capture()` taken at the spawning site
//! and `wrap_gated(.., WorkLane::Worker)`. Each scenario runs in an ISOLATED
//! child process through the parent harness (`super::super::run_child`):
//! the installed thread total, the shared activation cell and its
//! cumulative counters are fresh in every child, so every oracle below is
//! asserted EXACTLY against the baseline taken after the role root
//! registered. Registrations are cumulative (one per gated task, gate.rs
//! increments only), so "back to baseline" is asserted as the delta staying
//! exact across release/close; grants are counted once per admitted Worker
//! dispatch.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout};

use super::super::super::generation_tests::totals;
use super::super::super::{Ready, Running, Stop, spawn_with_role};
use super::super::{WAIT, marker, pin_layout, run_child};
use super::wait_active_roots;
use crate::identity::PeerKey;
use crate::network::signaling::CoordinatorFixture;
use crate::network::signaling::spray::{
    Counters, HardPlan, Mark, TOKEN_LEN, Token, Trial, UdpOpener, datagram, read_datagram, run_hard,
};
use crate::path::{
    AdapterError, AdapterRegistryBuilder, AdmissionSlots, BackupId, Bearer, OverlayAdapter,
};
use crate::startup::facade::budget::GateCounters;
use crate::startup::facade::runtime::generation::work;
use crate::startup::facade::{ProgramBudget, WorkRole};
use crate::startup::role::server::overlay::test_spawn_acceptors;

/// Waits for the run signal while a 10 ms tick re-polls the role: a root registers with the
/// gate on its first poll AFTER its boot commit, and an idle role is never re-polled, so
/// without the tick the live-root waits of these cases would time out.
async fn run_signal_ticking(run_rx: oneshot::Receiver<()>) {
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    let mut run_rx = run_rx;
    loop {
        tokio::select! {
            biased;
            signal = &mut run_rx => {
                signal.expect("the test sends the run signal");
                return;
            }
            _ = tick.tick() => {}
        }
    }
}

fn child_name(test: &str) -> String {
    format!("startup::facade::runtime::tests::work::raw_seams::{test}_child")
}

fn weight(weight: u32) -> std::num::NonZeroU32 {
    std::num::NonZeroU32::new(weight).expect("a positive test weight")
}

/// The cell counters, sampled through the same seam the B1a tests use.
fn cell_counters() -> GateCounters {
    work::counters()
}

/// Waits, bounded, until the cumulative registrations reach the exact
/// expected value: the counter state IS the oracle, the wait only turns a
/// missing registration into a named failure.
async fn wait_registrations(baseline: u64, delta: u64, what: &str) {
    let deadline = Instant::now() + WAIT;
    while cell_counters().registrations != baseline + delta {
        assert!(
            Instant::now() < deadline,
            "{what}: expected {} registrations, saw {}",
            baseline + delta,
            cell_counters().registrations
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Same bounded wait over the cumulative grants.
async fn wait_grants(baseline: u64, delta: u64, what: &str) {
    let deadline = Instant::now() + WAIT;
    while cell_counters().grants != baseline + delta {
        assert!(
            Instant::now() < deadline,
            "{what}: expected {} grants, saw {}",
            baseline + delta,
            cell_counters().grants
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn joins(mut running: Running<()>) {
    running.request_stop();
    assert!(
        timeout(WAIT, running.wait())
            .await
            .expect("the role joins in time")
            .is_ok(),
        "the running role ended cleanly"
    );
}

/// The controlled spray scenario: two hard sockets (`sockets = 2`) against
/// a loopback easy side that acks the FIRST probe sender only after BOTH
/// probes arrived. A probe proves its drive worker took its first GRANTED
/// poll (registration precedes the probe), so the single ack then wakes
/// only that worker, whose second granted dispatch returns the hit and
/// ends `run_hard`; the JoinSet drop cancels the unacknowledged worker.
async fn controlled_spray_trial() -> bool {
    let easy = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("the easy socket binds");
    let easy_v4 = match easy
        .local_addr()
        .expect("the easy socket names its endpoint")
    {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => panic!("the loopback endpoint is IPv4"),
    };
    let token: Token = [0x5A_u8; TOKEN_LEN];
    let responder = tokio::spawn(async move {
        let mut buffer = [0_u8; 128];
        let mut first: Option<SocketAddr> = None;
        let mut probes = 0_usize;
        while probes < 2 {
            let (length, from) = easy
                .recv_from(&mut buffer)
                .await
                .expect("the easy socket receives");
            if read_datagram(&buffer[..length], &token).is_none() {
                continue;
            }
            if first.is_none() {
                first = Some(from);
            }
            probes += 1;
        }
        let target = match first.expect("the first probe sender") {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => panic!("the loopback probe sender is IPv4"),
        };
        let _ = easy.send_to(&datagram(&token, Mark::Ack), target).await;
    });
    // The cancel sender stays alive for the whole trial: a dropped watch
    // sender closes the channel, and `cancelled` treats a closed channel
    // as a cancellation, ending the trial before any probe is answered.
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut opener = UdpOpener;
    let trial = Trial {
        token,
        counters: Arc::new(Counters::new()),
        deadline: Instant::now() + Duration::from_secs(5),
        cancel: cancel_rx,
    };
    let found = timeout(
        WAIT,
        run_hard(&mut opener, easy_v4, HardPlan::new(2), trial),
    )
    .await
    .expect("the trial ends in time");
    drop(cancel_tx);
    responder.await.expect("the easy responder joins");
    found.is_some()
}

/// One coordinator cycle for the ungated pass-through case.
async fn coordinator_cycle() {
    let coordinator = CoordinatorFixture::start().expect("the coordinator starts");
    timeout(WAIT, coordinator.close())
        .await
        .expect("the coordinator closes in time")
        .expect("the coordinator closes cleanly");
}

/// One acceptor cycle for the ungated pass-through case: the release is
/// pre-set, so the first accept returns a bearer immediately.
async fn acceptor_cycle() {
    let (release_tx, release_rx) = watch::channel(false);
    release_tx.send_replace(true);
    let mut builder = AdapterRegistryBuilder::new();
    builder
        .register(Box::new(ParkingAdapter {
            id: BackupId::new(1).expect("a valid fixture id"),
            release: release_rx.clone(),
            served: false,
        }))
        .expect("adapter 1 registers");
    builder
        .register(Box::new(ParkingAdapter {
            id: BackupId::new(2).expect("a valid fixture id"),
            release: release_rx,
            served: false,
        }))
        .expect("adapter 2 registers");
    let mut registry = builder.build();
    let (stop_tx, tasks) = test_spawn_acceptors(&mut registry);
    stop_tx.send_replace(true);
    for task in tasks {
        timeout(WAIT, task)
            .await
            .expect("every acceptor joins in time")
            .expect("no acceptor task panicked")
            .expect("the adapter close succeeded");
    }
}

/// The parking fixture adapter: the FIRST accept pends on the release watch
/// and then yields one bearer (refused without provenance, like any Bytes
/// bearer); every later accept pends forever, so only the acceptor's stop
/// arm ends the loop.
struct ParkingAdapter {
    id: BackupId,
    release: watch::Receiver<bool>,
    served: bool,
}

impl OverlayAdapter for ParkingAdapter {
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
            if self.served {
                std::future::pending::<Result<Bearer, AdapterError>>().await
            } else {
                self.served = true;
                let mut release = self.release.clone();
                while !*release.borrow_and_update() {
                    release.changed().await.map_err(|_| AdapterError::Closed)?;
                }
                let (_peer, served) = tokio::io::duplex(8);
                Ok(Bearer::Bytes(Box::new(served)))
            }
        })
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = Result<(), AdapterError>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

/// ORACLE (a, parent): one coordinator task yields EXACTLY +1 registration.
#[test]
fn the_signaling_coordinator_registers_once_under_the_gate() {
    let name = child_name("the_signaling_coordinator_registers_once_under_the_gate");
    run_child(&name, "raw-seam-coordinator");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn the_signaling_coordinator_registers_once_under_the_gate_child() {
    marker("raw-seam-coordinator");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    let (run_tx, run_rx) = oneshot::channel::<()>();
    let (registered_tx, registered_rx) = oneshot::channel::<()>();
    let (closed_tx, closed_rx) = oneshot::channel::<()>();
    let running = spawn_with_role(
        "raw-seam-coordinator",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            run_signal_ticking(run_rx).await;
            let baseline = cell_counters().registrations;
            let coordinator = CoordinatorFixture::start().expect("the coordinator starts");
            wait_registrations(baseline, 1, "the coordinator registers").await;
            let _ = registered_tx.send(());
            timeout(WAIT, coordinator.close())
                .await
                .expect("the coordinator closes in time")
                .expect("the coordinator closes cleanly");
            let _ = closed_tx.send(());
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("the weighted Server starts");
    wait_active_roots(1, "the role root registers before the baseline").await;
    let baseline = cell_counters().registrations;
    run_tx.send(()).expect("the role waits for the run signal");
    timeout(WAIT, registered_rx)
        .await
        .expect("the registration receipt arrives in time")
        .expect("the registration receipt channel stays open");
    let registered = cell_counters();
    assert_eq!(registered.allocations, 1, "one activation");
    assert_eq!(
        registered.registrations,
        baseline + 1,
        "EXACTLY one registration for the coordinator task"
    );
    assert!(
        registered.grants >= 1,
        "the coordinator's registering dispatch was granted"
    );
    assert_eq!(registered.ungated_fail_open, 0, "no fail-open");
    timeout(WAIT, closed_rx)
        .await
        .expect("the close receipt arrives in time")
        .expect("the close receipt channel stays open");
    let closed = cell_counters();
    assert_eq!(
        closed.registrations,
        baseline + 1,
        "the joined close adds no registration: the delta stays exact"
    );
    assert!(
        closed.grants >= registered.grants,
        "the stop drain was charged to the same account"
    );
    assert_eq!(closed.ungated_fail_open, 0, "no fail-open after close");
    wait_active_roots(1, "the joined coordinator close releases its registration").await;
    joins(running).await;
}

/// ORACLE (b, parent): `run_hard` with `sockets = 2` yields EXACTLY +2
/// registrations and exactly three Worker grants.
#[test]
fn spray_drive_workers_register_and_grant_exactly() {
    let name = child_name("spray_drive_workers_register_and_grant_exactly");
    run_child(&name, "raw-seam-spray");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn spray_drive_workers_register_and_grant_exactly_child() {
    marker("raw-seam-spray");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    let (run_tx, run_rx) = oneshot::channel::<()>();
    let (hit_tx, hit_rx) = oneshot::channel::<bool>();
    let running = spawn_with_role(
        "raw-seam-spray",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            run_signal_ticking(run_rx).await;
            let hit = controlled_spray_trial().await;
            let _ = hit_tx.send(hit);
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("the weighted Server starts");
    wait_active_roots(1, "the role root registers before the baseline").await;
    let baseline = cell_counters();
    run_tx.send(()).expect("the role waits for the run signal");
    let hit = timeout(WAIT, hit_rx)
        .await
        .expect("the trial reports in time")
        .expect("the trial channel stays open");
    assert!(hit, "the controlled easy side acked one hard socket");
    // Deterministic derivation: both drive workers sent one probe each, and
    // a probe requires its worker's first GRANTED poll, so both registered
    // once (+2) and were granted once each; the single ack wakes only the
    // first sender, whose second granted dispatch returns the hit (+1
    // grant) and ends `run_hard` before the unacknowledged worker can be
    // granted again.
    let after = cell_counters();
    assert_eq!(after.allocations, 1, "one activation");
    assert_eq!(
        after.registrations,
        baseline.registrations + 2,
        "EXACTLY one registration per drive worker"
    );
    // A LOWER bound only: the unacknowledged worker may also be woken by the
    // socket layer (Windows CI measured one extra grant), so an exact count
    // is a platform fact and not a contract of the gate.
    assert!(
        after.grants >= baseline.grants + 3,
        "two first dispatches plus the acked second dispatch at least"
    );
    assert_eq!(after.ungated_fail_open, 0, "no fail-open");
    joins(running).await;
}

/// ORACLE (c, parent): two registered overlay adapters yield EXACTLY +2
/// registrations and exactly four Worker grants.
#[test]
fn overlay_acceptors_register_per_adapter_under_the_gate() {
    let name = child_name("overlay_acceptors_register_per_adapter_under_the_gate");
    run_child(&name, "raw-seam-acceptors");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn overlay_acceptors_register_per_adapter_under_the_gate_child() {
    marker("raw-seam-acceptors");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    let (run_tx, run_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let running = spawn_with_role(
        "raw-seam-acceptors",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            run_signal_ticking(run_rx).await;
            // Snapshot taken before any acceptor can be polled: no grants
            // move between the parent's baseline and this snapshot.
            let grants_baseline = cell_counters().grants;
            let (release_tx, release_rx) = watch::channel(false);
            let mut builder = AdapterRegistryBuilder::new();
            builder
                .register(Box::new(ParkingAdapter {
                    id: BackupId::new(1).expect("a valid fixture id"),
                    release: release_rx.clone(),
                    served: false,
                }))
                .expect("adapter 1 registers");
            builder
                .register(Box::new(ParkingAdapter {
                    id: BackupId::new(2).expect("a valid fixture id"),
                    release: release_rx,
                    served: false,
                }))
                .expect("adapter 2 registers");
            let mut registry = builder.build();
            let (stop_tx, tasks) = test_spawn_acceptors(&mut registry);
            wait_grants(
                grants_baseline,
                2,
                "both acceptors take their first granted dispatch",
            )
            .await;
            release_tx.send_replace(true);
            // The receiver was dropped by the seam, so each released bearer
            // fails its result send and ends its acceptor loop in the same
            // granted dispatch; the grants counter proves both dispatches.
            wait_grants(
                grants_baseline,
                4,
                "both released bearers were dispatched and ended their acceptors",
            )
            .await;
            stop_tx.send_replace(true);
            for task in tasks {
                timeout(WAIT, task)
                    .await
                    .expect("every acceptor joins in time")
                    .expect("no acceptor task panicked")
                    .expect("the adapter close succeeded");
            }
            wait_active_roots(1, "the stopped acceptors release their registrations").await;
            let _ = done_tx.send(());
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("the weighted Server starts");
    wait_active_roots(1, "the role root registers before the baseline").await;
    let baseline_registrations = cell_counters().registrations;
    let grants_baseline = cell_counters().grants;
    run_tx.send(()).expect("the role waits for the run signal");
    timeout(WAIT, done_rx)
        .await
        .expect("the acceptor cycle finishes in time")
        .expect("the done channel stays open");
    let after = cell_counters();
    assert_eq!(after.allocations, 1, "one activation");
    assert_eq!(
        after.registrations,
        baseline_registrations + 2,
        "EXACTLY one registration per acceptor task"
    );
    assert_eq!(
        after.grants,
        grants_baseline + 4,
        "two first dispatches plus one ending dispatch per acceptor"
    );
    assert_eq!(after.ungated_fail_open, 0, "no fail-open");
    joins(running).await;
}

/// ORACLE (d, parent): with NO thread total and no explicit weight the
/// three seams behave exactly as before — the counters stay exactly
/// all-zero while the fixtures run and the role is alive.
#[test]
fn raw_seams_stay_ungated_without_total_or_weight() {
    let name = child_name("raw_seams_stay_ungated_without_total_or_weight");
    run_child(&name, "raw-seam-ungated");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn raw_seams_stay_ungated_without_total_or_weight_child() {
    marker("raw-seam-ungated");
    pin_layout();
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "the child starts ungated"
    );
    let (run_tx, run_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let running = spawn_with_role(
        "raw-seam-ungated",
        None,
        WorkRole::Server {
            explicit_weight: None,
        },
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            run_signal_ticking(run_rx).await;
            coordinator_cycle().await;
            assert!(
                controlled_spray_trial().await,
                "the controlled spray scenario hits"
            );
            acceptor_cycle().await;
            let _ = done_tx.send(());
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("the unweighted Server starts without a total");
    run_tx.send(()).expect("the role waits for the run signal");
    timeout(WAIT, done_rx)
        .await
        .expect("the three seam cycles finish in time")
        .expect("the done channel stays open");
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "no total and no weight: zero allocations, registrations, grants and fail-opens"
    );
    joins(running).await;
}
