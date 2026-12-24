//! The chain orchestrator of the Server role (leaf PORT-CHAIN C3c-3): it watches the
//! single-gateway mapping keeper and, when the granted address sits behind another NAT
//! (a private or shared IPv4 grant), walks the bounded trace toward the
//! root-name-server destination of the granted episode's generation (no DHT vote
//! involved) and asks the observed next gateway to map the inner grant onward. On a granted
//! outer step the chain keeper is started and its state watch is handed to the
//! publication maintenance through the shared-resources path next to the router-mapping
//! handoff. One attempt is made per granted episode of the single-gateway keeper; every
//! outcome is emitted as one address-free line. A chain that its keeper gave up, or that was
//! built behind a home router or local address that has changed since, is withdrawn and
//! stopped, and the next granted episode may build a new one. The task ends when the stop watch
//! is set or its sender is dropped, releasing the chain outer-first, so the joined close stops
//! the chain keeper BEFORE the single-gateway keeper and no outer grant outlives its inner one.

#[cfg(test)]
#[path = "chain/tests.rs"]
mod chain_tests;

use std::net::{IpAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::{sync::watch, task::JoinHandle};

use crate::network::observe::{SinkContext, emit};
use crate::network::ports::chain::{
    AttemptBudget, ChainKeeper, ChainOutcome, ChainState, next_gateway,
};
use crate::network::ports::mapping::{self, DEFAULT_TIMING, Gateway, Mapping, fresh_nonce};
use crate::network::ports::trace::{
    ChainTrace, GateRefusal, HopClass, TraceEnd, classify, process_gate, trace_destination,
    trace_on_blocking_pool,
};
use crate::startup::resources::SharedResources;

/// Why the orchestrator woke.
enum Wake {
    Stop,
    Lost,
    Gateway,
    Mapping,
}

/// Resolves when the held chain is given up or its keeper is gone; never without one.
/// cancel-safe: yes.
async fn lost(watched: Option<&mut watch::Receiver<ChainState>>) {
    match watched {
        Some(state) => {
            let _ = state.wait_for(|now| *now == ChainState::Lost).await;
        }
        None => std::future::pending().await,
    }
}

/// The gate's number of the next walk. The gate refuses a number it has seen and every
/// orchestrator counts its episodes from 1, so the gate gets a process-wide number.
fn next_walk() -> u64 {
    static WALKS: AtomicU64 = AtomicU64::new(0);
    WALKS.fetch_add(1, Ordering::Relaxed)
}

/// The production trace of one generation toward `destination`: the process-wide gate
/// admits the walk, which runs on the blocking pool.
fn production_trace(
    destination: SocketAddrV4,
    _generation: u64,
) -> impl std::future::Future<Output = Result<ChainTrace, GateRefusal>> + Send {
    let gate = process_gate();
    async move { trace_on_blocking_pool(destination, gate, next_walk()).await }
}

/// The orchestrator handle of the live role: the joined close stops the task, which
/// releases the chain outer-first, before the single-gateway keeper is stopped.
pub(in crate::startup::role) struct ChainOrchestrator {
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl ChainOrchestrator {
    /// Spawns the orchestrator task for one live role. A dropped handle signals the
    /// stop watch; the task then releases the chain and ends.
    #[must_use]
    pub(in crate::startup::role) fn spawn(
        state: watch::Receiver<mapping::State>,
        gateways: watch::Receiver<Option<Gateway>>,
        resources: &SharedResources,
    ) -> Self {
        let (stop, stopped) = watch::channel(false);
        let handoff_resources = resources.clone();
        let context = SinkContext::capture();
        let task = tokio::spawn(context.wrap(run(
            state,
            gateways,
            move |watched| handoff_resources.hand_chain_watch(watched),
            stopped,
            production_trace,
            #[cfg(not(test))]
            (),
            #[cfg(test)]
            None,
        )));
        Self {
            stop,
            task: Some(task),
        }
    }

    /// Stops the task, which releases the chain outer-first, each hop once.
    pub(in crate::startup::role) async fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for ChainOrchestrator {
    /// Dropping the handle signals the stop; the task releases the chain and ends.
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// The orchestrator loop. `trace` produces one walk per generation; the tests inject a
/// canned result through the same seam. `budget_override` carries the test-only contact
/// seam of the outer step ([`AttemptBudget::contact`]); production is `bounded()`.
async fn run<F, Fut>(
    mut state: watch::Receiver<mapping::State>,
    mut gateways: watch::Receiver<Option<Gateway>>,
    handoff: impl Fn(Option<watch::Receiver<ChainState>>) -> bool + Send,
    mut stopped: watch::Receiver<bool>,
    trace: F,
    #[cfg(not(test))] _budget_override: (),
    #[cfg(test)] budget_override: Option<AttemptBudget>,
) where
    F: Fn(SocketAddrV4, u64) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<ChainTrace, GateRefusal>> + Send,
{
    let mut chain: Option<ChainKeeper> = None;
    // The state watch of the held chain.
    let mut held: Option<watch::Receiver<ChainState>> = None;
    let mut episode: Option<Mapping> = None;
    let mut armed = false;
    let mut generation: u64 = 0;
    // A grant mapped before the orchestrator started is evaluated like any wake.
    if let mapping::State::Mapped(mapped) = state.borrow().clone() {
        generation += 1;
        armed = true;
        episode = Some(mapped);
    }
    // The home router and local address behind the current episode, read after its state.
    let mut through = *gateways.borrow();
    let mut watching = true;
    loop {
        // One attempt per granted episode, never while a chain keeper is held: the
        // conditions are a private or shared IPv4 grant and a known first gateway;
        // the walk starts as soon as the grant exists, one walk per granted episode,
        // toward the generation's root-server destination.
        if chain.is_none()
            && armed
            && let Some(grant) = episode.clone()
            && let Some(IpAddr::V4(granted)) = grant.external_ip
            && matches!(classify(granted), HopClass::Private | HopClass::Shared)
            && let Some(first) = through
        {
            armed = false;
            let walked = tokio::select! {
                biased;
                _ = stopped.changed() => break,
                walked = trace(trace_destination(generation), generation) => walked,
            };
            let walked = match walked {
                Ok(walked) => walked,
                Err(refusal) => {
                    emit(refusal_line(&refusal));
                    continue;
                }
            };
            let Some(hop) = walked
                .hops
                .iter()
                .copied()
                .find(|hop| matches!(hop.class, HopClass::Private | HopClass::Shared))
            else {
                emit(trace_end_line(&walked.end));
                continue;
            };
            #[cfg(test)]
            let budget = budget_override.unwrap_or_else(AttemptBudget::bounded);
            #[cfg(not(test))]
            let budget = AttemptBudget::bounded();
            let outcome = tokio::select! {
                biased;
                _ = stopped.changed() => break,
                outcome = next_gateway(
                    first,
                    &grant,
                    grant.external_port,
                    Some(hop),
                    grant.lifetime,
                    budget,
                    fresh_nonce(),
                ) => outcome,
            };
            // A watch guard must never live across an await.
            let current = *gateways.borrow();
            match outcome {
                ChainOutcome::Mapped { grants, .. } => {
                    let keeper = ChainKeeper::start(first, grants, DEFAULT_TIMING);
                    if let Some(moved) = current.filter(|current| *current != first) {
                        emit("shaar: chain outcome=unavailable reason=network-changed".to_owned());
                        keeper.abandon(moved.address).await;
                    } else if handoff(Some(keeper.watch())) {
                        emit("shaar: chain outcome=mapped".to_owned());
                        held = Some(keeper.watch());
                        chain = Some(keeper);
                    } else {
                        emit(
                            "shaar: chain outcome=unavailable reason=publication-closed".to_owned(),
                        );
                    }
                }
                other => emit(outcome_line(&other)),
            }
        }
        let wake = tokio::select! {
            biased;
            _ = stopped.changed() => Wake::Stop,
            () = lost(held.as_mut()) => Wake::Lost,
            changed = gateways.changed(), if watching => {
                watching = changed.is_ok();
                Wake::Gateway
            }
            changed = state.changed() => if changed.is_err() { Wake::Stop } else { Wake::Mapping },
        };
        match wake {
            Wake::Stop => break,
            // The attempt waits for the next episode. The join comes first: the lost state is
            // already unpublished.
            Wake::Lost => {
                armed = false;
                held = None;
                if let Some(keeper) = chain.take() {
                    keeper.stop().await;
                    handoff(None);
                }
            }
            Wake::Gateway | Wake::Mapping => {
                let next = matches!(wake, Wake::Mapping).then(|| state.borrow_and_update().clone());
                // Read after the state: the keeper names a new router before it publishes.
                let current = *gateways.borrow();
                if let Some(current) = current
                    && through.replace(current).is_some_and(|old| old != current)
                {
                    episode = None;
                    armed = false;
                    held = None;
                    if let Some(keeper) = chain.take() {
                        handoff(None);
                        keeper.abandon(current.address).await;
                    }
                }
                // One granted episode spans the consecutive Mapped events of one grant; a
                // Pending or Unavailable state ends the episode and rearms the attempt.
                match next {
                    Some(mapping::State::Mapped(mapped)) => {
                        if episode.is_none() {
                            generation += 1;
                            armed = true;
                        }
                        episode = Some(mapped);
                    }
                    Some(mapping::State::Pending | mapping::State::Unavailable(_)) => {
                        episode = None;
                    }
                    None => {}
                }
            }
        }
    }
    if let Some(chain) = chain.take() {
        chain.stop().await;
    }
}

/// The address-free line of one outer-step outcome.
fn outcome_line(outcome: &ChainOutcome) -> String {
    match outcome {
        ChainOutcome::Refused { protocol, code } => {
            format!(
                "shaar: chain outcome=refused protocol={} code={code}",
                protocol.token()
            )
        }
        other => format!("shaar: chain outcome={}", outcome_token(other)),
    }
}

/// The outcome token of every outer-step end but an explicit refusal.
fn outcome_token(outcome: &ChainOutcome) -> &'static str {
    match outcome {
        ChainOutcome::NoHop => "no-hop",
        ChainOutcome::PublicBoundary(_) => "public-boundary",
        ChainOutcome::SilentHop => "silent-hop",
        ChainOutcome::Unsupported => "unsupported",
        ChainOutcome::Ambiguous => "ambiguous",
        ChainOutcome::NoMappingService => "no-mapping-service",
        ChainOutcome::Refused { .. } => "refused",
        ChainOutcome::Mapped { .. } => "mapped",
    }
}

/// The address-free line of one refused trace walk.
fn refusal_line(refusal: &GateRefusal) -> String {
    let token = match refusal {
        GateRefusal::AlreadyTraced => "already-traced",
        GateRefusal::InFlight => "in-flight",
        GateRefusal::CapReached => "cap-reached",
    };
    format!("shaar: chain trace outcome=refused reason={token}")
}

/// The address-free line of one finished walk that kept no chain hop.
fn trace_end_line(end: &TraceEnd) -> String {
    let token = match end {
        TraceEnd::PublicHop(_) => "public-hop",
        TraceEnd::DestinationReached(_) => "destination-reached",
        TraceEnd::SilentAt(_) => "silent",
        TraceEnd::UnreachableAt(..) => "unreachable",
        TraceEnd::Exhausted => "exhausted",
        TraceEnd::Unsupported => "unsupported",
        TraceEnd::Failed(_) => "failed",
    };
    format!("shaar: chain trace outcome={token}")
}
