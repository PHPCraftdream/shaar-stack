//! Unit tests of the chain orchestrator (oracles O1 to O5 of the C3c design report,
//! adapted by leaf TRACE-2: the trace needs no DHT vote; the destination of one
//! granted episode is the generation's root-name-server target)
//! and of the joined-close stop order (leaf C3c-4). Every case runs on the loopback
//! against fake gateways; the trace is injected as a canned result through the same
//! seam the production walk uses, and the outer step reaches its fake through the
//! test-only `AttemptBudget::contact` field.

#[path = "recovery.rs"]
mod recovery;

use crate::network::signaling::ports::recv_past_reset;
use std::{
    future::ready,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{net::UdpSocket, sync::watch, task::JoinHandle, time::Instant};

use super::{ChainOrchestrator, next_walk, run};
use crate::network::ports::chain::{AttemptBudget, ChainState};
use crate::network::ports::mapping::{
    self, DEFAULT_TIMING, Gateway, Keeper, Mapping, MappingDetails, Protocol,
    tests::{LOCAL, is_pcp, pcp_answer},
};
use crate::network::ports::trace::{
    ChainTrace, GateRefusal, Hop, HopClass, TraceEnd, TraceGate, trace_destination,
};
use crate::startup::resources::SharedResources;
use crate::startup::role::server_close::{ServerParts, close_parts};

const PORT: u16 = 48_896;
/// The external port the inner grant carries (the outer request's internal port).
const P1: u16 = 40_001;
/// The shared-class address the inner grant names: the chain trigger class.
const INNER_GRANTED: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 7, 9));
/// A public-class address for the grant that must never trigger a walk.
const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
/// The observed next gateway the canned trace keeps.
const HOP: Ipv4Addr = Ipv4Addr::new(192, 168, 7, 1);
/// The outer endpoint the granting fake names (the last grant's tuple).
const OUTER_ENDPOINT: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 50_002);
const LIFETIME: Duration = Duration::from_secs(7200);
const WAIT: Duration = Duration::from_secs(10);

fn inner_grant(external_ip: IpAddr) -> Mapping {
    Mapping {
        protocol: Protocol::Pcp,
        internal_port: PORT,
        transport: mapping::Transport::Udp,
        external_port: P1,
        external_ip: Some(external_ip),
        lifetime: LIFETIME,
        details: MappingDetails {
            lease_deadline: Some(Instant::now() + LIFETIME),
            nonce: [7; 12],
            igd: None,
        },
    }
}

/// The first gateway of the harness cases: its address is a discard loopback port, so
/// no release of the started chain ever leaves the machine.
fn first_gateway() -> Gateway {
    Gateway {
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
        upnp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
        local: LOCAL,
    }
}

/// The canned walk: one private hop the chain can keep.
fn ok_trace() -> Result<ChainTrace, GateRefusal> {
    Ok(ChainTrace {
        hops: vec![Hop {
            ttl: 2,
            addr: HOP,
            class: HopClass::Private,
        }],
        end: TraceEnd::DestinationReached(Ipv4Addr::new(8, 8, 8, 8)),
    })
}

/// The canned walk that keeps no hop at all.
fn empty_trace() -> Result<ChainTrace, GateRefusal> {
    Ok(ChainTrace {
        hops: Vec::new(),
        end: TraceEnd::Exhausted,
    })
}

fn budget_at(fake: SocketAddr) -> AttemptBudget {
    AttemptBudget {
        contact: Some((fake, fake)),
        ..AttemptBudget::bounded()
    }
}

type Log = Arc<Mutex<Vec<(&'static str, bool)>>>;

fn is_release(request: &[u8]) -> bool {
    is_pcp(request) && request[4..8] == [0, 0, 0, 0]
}

/// A recording gateway on the loopback: every request is logged as
/// `(tag, is_release)` in the shared log and answered with a PCP grant.
struct Recorder {
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn recorder(tag: &'static str, log: Log) -> Recorder {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a loopback port");
    let address = socket.local_addr().expect("the loopback address");
    let task = tokio::spawn(async move {
        let mut buffer = [0_u8; 128];
        loop {
            let Ok((length, from)) = recv_past_reset(&socket, &mut buffer).await else {
                return;
            };
            let request = &buffer[..length];
            log.lock()
                .expect("the release log locks")
                .push((tag, is_release(request)));
            if is_pcp(request) {
                let _ = socket.send_to(&pcp_answer(request, 0, 50_000), from).await;
            }
        }
    });
    Recorder { address, task }
}

struct Harness {
    state: watch::Sender<mapping::State>,
    gateways: watch::Sender<Option<Gateway>>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
    handed: watch::Receiver<Option<watch::Receiver<ChainState>>>,
    hand_count: Arc<AtomicUsize>,
    trace_calls: Arc<AtomicUsize>,
    trace_log: Arc<Mutex<Vec<(SocketAddrV4, u64)>>>,
}

/// Spawns the orchestrator loop with a canned trace and a recording handoff.
fn spawn_run(
    trace: Result<ChainTrace, GateRefusal>,
    gateway: Option<Gateway>,
    budget: Option<AttemptBudget>,
) -> Harness {
    let (state, state_rx) = watch::channel(mapping::State::Pending);
    let (gateways, gateway_rx) = watch::channel(gateway);
    let (stop, stop_rx) = watch::channel(false);
    let (handed_tx, handed) = watch::channel(None);
    let hand_count = Arc::new(AtomicUsize::new(0));
    let trace_calls = Arc::new(AtomicUsize::new(0));
    let trace_log = Arc::new(Mutex::new(Vec::new()));
    let (hand_counted, trace_counted, trace_recorded) = (
        Arc::clone(&hand_count),
        Arc::clone(&trace_calls),
        Arc::clone(&trace_log),
    );
    let canned = trace.clone();
    let trace_fn = move |destination: SocketAddrV4, generation: u64| {
        trace_counted.fetch_add(1, Ordering::Relaxed);
        trace_recorded
            .lock()
            .expect("the trace log locks")
            .push((destination, generation));
        ready(canned.clone())
    };
    let handoff = move |watched: Option<watch::Receiver<ChainState>>| {
        handed_tx.send_replace(watched);
        hand_counted.fetch_add(1, Ordering::Relaxed);
        true
    };
    let task = tokio::spawn(run(
        state_rx, gateway_rx, handoff, stop_rx, trace_fn, budget,
    ));
    Harness {
        state,
        gateways,
        stop,
        task,
        handed,
        hand_count,
        trace_calls,
        trace_log,
    }
}

impl Harness {
    /// Signals the stop and joins the task: every case ends with a clean, panic-free
    /// orchestrator exit.
    async fn end(self) {
        let _ = self.stop.send(true);
        let joined = tokio::time::timeout(WAIT, self.task)
            .await
            .expect("the orchestrator ends in time");
        joined.expect("the orchestrator does not panic");
    }
}

/// Lets the orchestrator task run its pending wake to its next await point: the cases
/// run on one thread, so the spawned task progresses on these yields.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

/// Waits for the handoff and returns the handed chain-state receiver.
async fn wait_handoff(harness: &Harness) -> watch::Receiver<ChainState> {
    let mut handed = harness.handed.clone();
    tokio::time::timeout(WAIT, handed.wait_for(|watched| watched.is_some()))
        .await
        .expect("the chain watch was handed in time")
        .expect("the harness watch is alive");
    handed
        .borrow()
        .clone()
        .expect("the handoff carried a receiver")
}

/// Bounded negative check: the handoff must not arrive.
async fn handoff_never(harness: &Harness) -> bool {
    let outcome = tokio::time::timeout(Duration::from_millis(300), async {
        let mut handed = harness.handed.clone();
        handed.wait_for(|watched| watched.is_some()).await.is_ok()
    })
    .await;
    outcome.is_err()
}

/// The chain keeper published the outer endpoint.
async fn assert_mapped(chain_watch: &mut watch::Receiver<ChainState>) {
    tokio::time::timeout(
        WAIT,
        chain_watch.wait_for(
            |state| matches!(state, ChainState::Mapped { outer } if *outer == OUTER_ENDPOINT),
        ),
    )
    .await
    .expect("the chain is mapped in time")
    .expect("the chain keeper is alive");
}

// O1: a private or shared grant with a known gateway traces once, toward the first
// episode generation's root-server destination, and starts the chain keeper, whose
// watch carries the outer grant's endpoint.
#[tokio::test]
async fn o1_a_private_grant_maps_the_outer_step() {
    let r2 = mapping::tests::fake(|_, request| vec![pcp_answer(request, 0, 50_002)]).await;
    let harness = spawn_run(
        ok_trace(),
        Some(first_gateway()),
        Some(budget_at(r2.address)),
    );
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    let mut chain_watch = wait_handoff(&harness).await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 1);
    let walks = harness
        .trace_log
        .lock()
        .expect("the trace log locks")
        .clone();
    assert_eq!(
        walks,
        vec![(trace_destination(1), 1)],
        "one walk toward the K root on port 53"
    );
    assert_mapped(&mut chain_watch).await;
    assert!(
        r2.requests().iter().any(|request| is_pcp(request)),
        "the outer step asked the observed hop"
    );
    harness.end().await;
}

// O2: a public grant never traces and never starts a keeper.
#[tokio::test]
async fn o2_a_public_grant_never_traces() {
    let harness = spawn_run(ok_trace(), Some(first_gateway()), None);
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(PUBLIC)));
    settle().await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 0);
    assert_eq!(harness.hand_count.load(Ordering::Relaxed), 0);
    assert!(harness.handed.borrow().is_none());
    harness.end().await;
}

// O3: an explicitly refused outer step starts no keeper and consumes the episode: a
// second Mapped event of the same grant does not retry.
#[tokio::test]
async fn o3_a_refused_outer_step_consumes_the_episode() {
    let r2 = mapping::tests::fake(|_, request| vec![pcp_answer(request, 2, 0)]).await;
    let harness = spawn_run(
        ok_trace(),
        Some(first_gateway()),
        Some(budget_at(r2.address)),
    );
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    settle().await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 1);
    assert!(
        handoff_never(&harness).await,
        "no keeper starts on a refusal"
    );
    assert!(
        r2.requests().iter().any(|request| is_pcp(request)),
        "the refused step reached the fake"
    );
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    settle().await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 1);
    assert_eq!(harness.hand_count.load(Ordering::Relaxed), 0);
    harness.end().await;
}

// O4: a new granted episode does not retrace while the chain keeper lives.
#[tokio::test]
async fn o4_a_new_episode_does_not_retrace_with_a_live_chain() {
    let r2 = mapping::tests::fake(|_, request| vec![pcp_answer(request, 0, 50_002)]).await;
    let harness = spawn_run(
        ok_trace(),
        Some(first_gateway()),
        Some(budget_at(r2.address)),
    );
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    let mut chain_watch = wait_handoff(&harness).await;
    assert_mapped(&mut chain_watch).await;
    harness.state.send_replace(mapping::State::Pending);
    settle().await;
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    settle().await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 1);
    assert_eq!(harness.hand_count.load(Ordering::Relaxed), 1);
    harness.end().await;
}

// O5: the trace needs no DHT vote; a grant with a known first gateway walks at once,
// toward the granted episode's root-name-server destination.
#[tokio::test]
async fn a_grant_walks_without_any_vote() {
    let r2 = mapping::tests::fake(|_, request| vec![pcp_answer(request, 0, 50_002)]).await;
    let harness = spawn_run(
        ok_trace(),
        Some(first_gateway()),
        Some(budget_at(r2.address)),
    );
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    let mut chain_watch = wait_handoff(&harness).await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 1);
    let walks = harness
        .trace_log
        .lock()
        .expect("the trace log locks")
        .clone();
    assert_eq!(
        walks,
        vec![(trace_destination(1), 1)],
        "one walk toward the K root on port 53"
    );
    assert_mapped(&mut chain_watch).await;
    harness.end().await;
}

// The episode generation picks the target (1 K, 2 I): a second granted episode walks
// toward the next root-server destination.
#[tokio::test]
async fn a_second_granted_episode_walks_toward_the_next_target() {
    let harness = spawn_run(empty_trace(), Some(first_gateway()), None);
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    settle().await;
    let walks = harness
        .trace_log
        .lock()
        .expect("the trace log locks")
        .clone();
    assert_eq!(
        walks,
        vec![(trace_destination(1), 1)],
        "the first episode walks toward the K root"
    );
    harness.state.send_replace(mapping::State::Pending);
    settle().await;
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    settle().await;
    let walks = harness
        .trace_log
        .lock()
        .expect("the trace log locks")
        .clone();
    assert_eq!(
        walks,
        vec![(trace_destination(1), 1), (trace_destination(2), 2),],
        "the second episode walks toward the I root on port 53"
    );
    assert!(handoff_never(&harness).await);
    assert_eq!(harness.hand_count.load(Ordering::Relaxed), 0);
    harness.end().await;
}

// A refused trace walk emits and keeps the episode consumed without a keeper.
#[tokio::test]
async fn a_refused_trace_starts_no_keeper() {
    let harness = spawn_run(Err(GateRefusal::InFlight), Some(first_gateway()), None);
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    settle().await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 1);
    assert!(handoff_never(&harness).await);
    assert_eq!(harness.hand_count.load(Ordering::Relaxed), 0);
    harness.end().await;
}

// A walk that kept no private or shared hop starts no keeper.
#[tokio::test]
async fn a_trace_without_a_kept_hop_starts_no_keeper() {
    let harness = spawn_run(empty_trace(), Some(first_gateway()), None);
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    settle().await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 1);
    assert!(handoff_never(&harness).await);
    assert_eq!(harness.hand_count.load(Ordering::Relaxed), 0);
    harness.end().await;
}

// C3c-4 close order: the joined close stops the chain orchestrator BEFORE the
// single-gateway keeper, so the chain's inner hop is released at R1 before the
// keeper's own mapping is released at R0.
#[tokio::test]
async fn c3c4_the_close_stops_the_chain_before_the_single_gateway_keeper() {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let r1 = recorder("r1", Arc::clone(&log)).await;
    let r0 = recorder("r0", Arc::clone(&log)).await;
    let r2 = mapping::tests::fake(|_, request| vec![pcp_answer(request, 0, 50_002)]).await;
    let mut parts = ServerParts::new(
        SharedResources::detached_start_for_tests(),
        SharedResources::detached_for_tests(),
        None,
        crate::network::signaling::spray::remember_nodes(&[]),
        crate::path::PolicyConfig::default(),
        None,
    );
    parts.mapping = Some(Keeper::start(
        Gateway {
            address: r0.address,
            upnp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
            local: LOCAL,
        },
        PORT,
        DEFAULT_TIMING,
    ));
    let (state, state_rx) = watch::channel(mapping::State::Pending);
    let (_gateways, gateway_rx) = watch::channel(Some(Gateway {
        address: r1.address,
        upnp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
        local: LOCAL,
    }));
    let (stop, stop_rx) = watch::channel(false);
    let (handed_tx, mut handed) = watch::channel(None);
    let handoff = move |watched: Option<watch::Receiver<ChainState>>| {
        handed_tx.send_replace(watched);
        true
    };
    let canned = ok_trace();
    let trace_fn = move |_destination: SocketAddrV4, _generation: u64| ready(canned.clone());
    let task = tokio::spawn(run(
        state_rx,
        gateway_rx,
        handoff,
        stop_rx,
        trace_fn,
        Some(budget_at(r2.address)),
    ));
    parts.chain = Some(ChainOrchestrator {
        stop,
        task: Some(task),
    });
    state.send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    tokio::time::timeout(WAIT, handed.wait_for(|watched| watched.is_some()))
        .await
        .expect("the chain watch was handed in time")
        .expect("the harness watch is alive");
    let result = tokio::time::timeout(WAIT, close_parts(parts))
        .await
        .expect("the joined close finishes in time");
    assert!(
        result.is_ok(),
        "the joined close reports no failure: {result:?}"
    );
    let entries = log.lock().expect("the release log locks").clone();
    let r1_release = entries
        .iter()
        .position(|(tag, release)| *tag == "r1" && *release)
        .expect("the chain's inner hop is released at r1");
    let r0_release = entries
        .iter()
        .position(|(tag, release)| *tag == "r0" && *release)
        .expect("the keeper's mapping is released at r0");
    assert!(
        r1_release < r0_release,
        "the chain is released before the single-gateway mapping: {entries:?}"
    );
}

#[test]
fn a_second_orchestrator_gets_its_walk_from_the_same_gate() {
    let gate = TraceGate::default();
    // Both orchestrators call their first episode 1; the numbers the gate sees differ.
    drop(gate.try_begin(next_walk()).expect("the first walk"));
    gate.try_begin(next_walk()).expect("the second walk");
}
