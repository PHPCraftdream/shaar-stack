//! The live role's owners, the joined-close continuation and bounded session serving of the
//! server role, split from server.rs for the 700-line rule.

use shaar_p2p::RelayAddr;
use shaar_ygg::YggPump;
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::{AttachGate, attach_bound, reap_session, stopped};
use crate::network::observe;
use crate::network::observe::SinkContext;
use crate::network::signaling::RelayOperations;
use crate::network::{
    Activation, ForwardError, HitDirection, RESUME_WINDOW, ServeReport, Session, SignaledEndpoint,
    YggEndpoint, may_resume,
};
use crate::path::{AdapterRegistry, AdapterRegistryBuilder, PathKind};
use crate::startup::StartupError;
use crate::startup::facade::ServerBudget;
use crate::startup::resources::{SharedResources, SharedResourcesStart};
#[cfg(test)]
use crate::startup::role::RoleEventLog;
use crate::startup::role::server::dispatch::{Dispatcher, serve::serve_streams_of};

/// Watch sender/receiver pair that stops the accept loop's session arms.
type StopWatch = (
    tokio::sync::watch::Sender<bool>,
    tokio::sync::watch::Receiver<bool>,
);

/// Bounded test-only log of the EXACT worker-completion labels: attached to
/// the live parts (and shared with the owning `ServerRole`), populated from
/// each joined session task's `(kind, result)` outcome, capped at
/// [`WORKER_LABEL_LOG_CAP`] entries so it can never grow unbounded. The type
/// itself lives on the server module (`crate::startup::role::server::
/// WorkerLabelLog`), which this private module references through that path.
#[cfg(test)]
use crate::startup::role::server::WorkerLabelLog;
/// Hard cap of the test-only worker label log.
#[cfg(test)]
pub(in crate::startup::role) const WORKER_LABEL_LOG_CAP: usize = 64;

/// Everything the live role owns, kept together so cancellation strands nothing.
pub(in crate::startup::role) struct ServerParts {
    pub(in crate::startup::role) start: SharedResourcesStart,
    pub(in crate::startup::role) resources: SharedResources,
    /// This Server identity's bootstrap hosts, carried to its spray responder independently of the
    /// process-global Mainline/NAT vote observation.
    pub(in crate::startup::role) nodes: crate::network::signaling::spray::KnownNodes,
    /// Owned native endpoint; `accept` needs `&mut`, so exclusive.
    pub(in crate::startup::role) endpoint: Option<SignaledEndpoint>,
    /// Owned Yggdrasil payload pair (endpoint, pump).
    pub(in crate::startup::role) payload: Option<(YggEndpoint, YggPump)>,
    /// Relay operations handle cloned at the live transfer.
    pub(in crate::startup::role) relay_ops: Option<RelayOperations>,
    /// The configured pinned relay address, if derivation succeeded.
    pub(in crate::startup::role) relay_addr: Option<RelayAddr>,
    /// The destination reservation was established at startup.
    pub(in crate::startup::role) reserved: bool,
    pub(in crate::startup::role) stop: Option<StopWatch>,
    pub(in crate::startup::role) sessions: JoinSet<(PathKind, Result<ServeReport, ForwardError>)>,
    /// Set once `YggPump::run` returned its cached outcome; disables the pump.
    pub(in crate::startup::role) pump_finished: bool,
    /// Set after a Yggdrasil accept `Closed` or pump error; disables that arm.
    pub(in crate::startup::role) ygg_down: bool,
    /// Cached fatal outcome; the loop breaks and `run` returns it.
    pub(in crate::startup::role) outcome: Option<StartupError>,
    /// Set by the joined close so `Drop` skips the best-effort restore.
    pub(in crate::startup::role) joined: bool,
    /// Role-side reserve attempts, retained across cancellation (the carrier
    /// caps one record at three attempts and forgets failed records).
    pub(in crate::startup::role) reserve_attempts: usize,
    /// Earliest next reserve retry, on the controller's backoff scale
    /// (`500ms * 2^attempts + jitter`); retained across cancellation.
    pub(in crate::startup::role) reserve_not_before: Option<tokio::time::Instant>,
    /// The stored in-flight reserve operation, if started and not yet resolved.
    pub(in crate::startup::role) reserve_op: Option<ReserveOperation>,
    /// Leaf L4 punch responder task handle; joined with a bounded await on
    /// close (abort + join) and abort-only on degraded drop. Present only for
    /// relay-less compositions that retained a Yggdrasil bridge.
    pub(in crate::startup::role) punch_task: Option<tokio::task::JoinHandle<()>>,
    /// Birthday-trial hit sessions (leaf BDAY-2c-2); the responder holds the sender side.
    pub(in crate::startup::role) hits: Option<tokio::sync::mpsc::Receiver<Session>>,
    /// Hit session tasks parked on a resume wait after their session dropped (leaf RESUME-1).
    /// Such a task holds no admission slot and no live session, so the accept loop subtracts it
    /// from `JoinSet::len` when it counts live sessions; the parked count is bounded at the
    /// resume reservation point below, never at the accept loop.
    pub(in crate::startup::role) hit_parked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Wake source for the accept loop (finding 1 lost-wakeup fix): every
    /// bounded park reservation and release publishes the current parked
    /// count here, so `drive_loop` returns from its `select!` and recomputes
    /// the live-session guards instead of sleeping through a concurrent
    /// decrement that no pending arm would observe.
    pub(in crate::startup::role) parked_notify: watch::Sender<usize>,
    /// Set once every sender is gone, which disables the hit arm of the accept loop.
    pub(in crate::startup::role) hits_down: bool,
    /// The keeper of the router mapping of the endpoint's port (leaf PORT-1, step 3c); stopped,
    /// which deletes the mapping, by the joined close, and ended by `Drop` otherwise.
    pub(in crate::startup::role) mapping: Option<crate::network::ports::mapping::Keeper>,
    /// The chain orchestrator of the role (leaf PORT-CHAIN C3c-3): it watches the
    /// single-gateway keeper, starts the chain keeper on a granted outer step and hands
    /// its watch to the publication maintenance. The joined close stops it BEFORE the
    /// single-gateway keeper, so the outer hops are released while the inner mapping
    /// still lives; a degraded drop signals the same stop.
    pub(in crate::startup::role) chain:
        Option<crate::startup::role::server::chain::ChainOrchestrator>,
    /// The frozen registry of the registered overlay adapters (ADAPTER-B4);
    /// empty by default, so a Server without adapters behaves as before.
    /// Once the role START spawned the acceptor tasks (ADAPTER-B4
    /// FOLLOW-UP-3), the adapters have
    /// MOVED into those tasks (each acceptor owns and closes its adapter),
    /// so this registry is empty then; a close that starts before the
    /// acceptors were spawned (e.g. a native-transfer startup failure)
    /// closes the adapters still here directly.
    pub(in crate::startup::role) overlay: AdapterRegistry,
    /// The ServerRole-owned shared slot the closed adapters return to
    /// (ADAPTER-B4 FOLLOW-UP): each acceptor returns its closed adapter here
    /// after its own close, and this direct-close branch returns the adapters
    /// it closes too. So after `shutdown` the role's returned registry holds
    /// the registered adapter objects for acceptors whose close completed and
    /// returned; an acceptor aborted after the bounded join deadline cannot
    /// return its object. The slot is an `Arc` clone of
    /// the role's field; the lock is never held across an await.
    pub(in crate::startup::role) overlay_returned:
        crate::startup::role::server::overlay::ReturnedAdapters,
    /// The ONE bounded channel from the tracked acceptor tasks to the accept
    /// loop (ADAPTER-B4); `None` until role START spawned the acceptors, kept
    /// across a cancelled `start` or `run` waiter so the next resume loses no
    /// channel.
    pub(in crate::startup::role) acceptor_rx:
        Option<crate::startup::role::server::overlay::AcceptorReceiver>,
    /// The stop watch of the tracked acceptor tasks; signalled by the joined
    /// close, after which every acceptor closes its own adapter and ends.
    pub(in crate::startup::role) acceptor_stop: Option<tokio::sync::watch::Sender<bool>>,
    /// The tracked acceptor tasks, at most `MAX_BACKUPS` (8) of them (one per
    /// registered adapter); joined under a shared total deadline by the
    /// joined close, with aborted handles sharing one abort-grace deadline.
    pub(in crate::startup::role) acceptors: crate::startup::role::server::overlay::AcceptorTasks,
    /// Set once every acceptor ended, which disables the acceptor arm of the
    /// accept loop, exactly like `hits_down` for the hit arm.
    pub(in crate::startup::role) acceptors_down: bool,
    /// The tracked carrier handshakes of the accept loop (ADAPTER-B4):
    /// bounded at spawn by the session cap; the joined close aborts and
    /// joins them with a bounded per-child wait, and a degraded drop aborts
    /// them when the set itself drops. The live loop no longer spawns into
    /// this set (the acceptor tasks own the handshakes now), but the bounded
    /// close drain over it is kept, so the close totals stay as bounded.
    pub(in crate::startup::role) overlay_children:
        crate::startup::role::server::overlay::HandshakeSet,
    /// The attach-count gate every attached role holds (MES-1a).
    pub(in crate::startup::role) attach: AttachGate,
    /// The stream-budget registration of this Server key, when a program budget is on. The two
    /// budget fields come last, so that a drop releases them after the session set.
    pub(in crate::startup::role) budget: Option<ServerBudget>,
    /// Held while the account counts toward the shares; released once the sessions joined.
    pub(in crate::startup::role) activation: Option<Activation>,
    /// Test seam: the next hit session starts with a synthetic path loss.
    #[cfg(test)]
    pub(in crate::startup::role) force_next_hit_path_loss: bool,
    #[cfg(test)]
    pub(in crate::startup::role) events: Option<RoleEventLog>,
    /// Test-only bounded log of the exact worker-completion labels, recorded
    /// from each joined session task's `(kind, result)` outcome; the owning
    /// `ServerRole` holds a clone so its test accessor reads it after close.
    #[cfg(test)]
    pub(in crate::startup::role) worker_labels: WorkerLabelLog,
}

impl ServerParts {
    pub(in crate::startup::role) fn new(
        start: SharedResourcesStart,
        resources: SharedResources,
        relay_addr: Option<RelayAddr>,
        nodes: crate::network::signaling::spray::KnownNodes,
        #[cfg(test)] events: Option<RoleEventLog>,
    ) -> Self {
        Self {
            budget: None,
            activation: None,
            start,
            resources,
            nodes,
            endpoint: None,
            payload: None,
            relay_ops: None,
            relay_addr,
            reserved: false,
            stop: None,
            sessions: JoinSet::new(),
            pump_finished: false,
            ygg_down: false,
            outcome: None,
            joined: false,
            reserve_attempts: 0,
            reserve_not_before: None,
            reserve_op: None,
            punch_task: None,
            hits: None,
            hits_down: false,
            hit_parked: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            parked_notify: watch::channel(0).0,
            mapping: None,
            chain: None,
            overlay: AdapterRegistryBuilder::new().build(),
            overlay_returned: crate::startup::role::server::overlay::returned_adapters(),
            acceptor_rx: None,
            acceptor_stop: None,
            acceptors: crate::startup::role::server::overlay::AcceptorTasks::new(),
            acceptors_down: false,
            overlay_children: crate::startup::role::server::overlay::HandshakeSet::new(),
            attach: AttachGate::new(),
            #[cfg(test)]
            force_next_hit_path_loss: false,
            #[cfg(test)]
            events,
            #[cfg(test)]
            worker_labels: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// Records one joined session task's exact worker-completion label into
    /// the bounded test-only log; beyond the cap the entry is dropped, so the
    /// log can never grow unbounded.
    #[cfg(test)]
    pub(in crate::startup::role) fn record_worker_label_for_tests(
        &self,
        outcome: &(PathKind, Result<ServeReport, ForwardError>),
    ) {
        let (kind, _result) = outcome;
        let mut labels = self
            .worker_labels
            .lock()
            .expect("the worker label log locks");
        if labels.len() < WORKER_LABEL_LOG_CAP {
            labels.push(*kind);
        }
    }
}

/// Boxed joined-close continuation; cancellation drops only the poll.
pub(in crate::startup::role) type ServerCloseContinuation =
    dyn std::future::Future<Output = Result<(), StartupError>>;

/// Bounded reservation attempts: the carrier caps one record at three
/// attempts (`attempts >= 3` answers `capacity()`); slack covers cancellations.
pub(in crate::startup::role) const RELAY_RESERVE_ATTEMPTS: usize = 6;
/// Bounded retry pause; backend teardown and jitter may outlast it, so a
/// retry can still report capacity without starting a reservation. The role
/// cannot inspect backend deadlines; cancelled waiters resume the stored op.
pub(in crate::startup::role) fn reserve_pause(attempts: usize) -> std::time::Duration {
    std::time::Duration::from_secs(1u64 << (attempts.saturating_sub(1).min(3)))
}

/// One stored in-flight reservation operation. The carrier receives the
/// reserve command at this future's first poll; cancelling the start waiter
/// parks it (receiver alive) in `ServerParts` instead of dropping it, so a
/// resumed waiter polls the SAME operation.
pub(in crate::startup::role) type ReserveOperation =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), crate::network::NetworkError>>>>;

impl Drop for ServerParts {
    fn drop(&mut self) {
        // Sync abort-only: no await is possible in `Drop`; the responder
        // task (workers and in-flight bursts together) is cancelled without
        // joining. Aborting drops every probe handle clone, and iroh's
        // endpoint close does not depend on remaining handle clones anyway,
        // so no probe handle can outlive the close.
        if let Some(task) = self.punch_task.take() {
            task.abort();
        }
        // Degraded drop, same abort-only rule for the tracked acceptor
        // tasks (ADAPTER-B4 FOLLOW-UP-3): signal the acceptor stop first,
        // so every acceptor that still observes it closes its own adapter
        // and ends, then abort every REMAINING handle, so a degraded drop
        // can never detach an acceptor indefinitely.
        if let Some(stop) = self.acceptor_stop.take() {
            let _ = stop.send(true);
        }
        for task in self.acceptors.drain(..) {
            task.abort();
        }
        // Sync best-effort only: dropping `start` hands close to the owner task.
        if self.joined {
            return;
        }
        self.resources
            .restore_live_owners(self.endpoint.take(), self.payload.take());
    }
}

/// Bounded per-child wait when the joined close drains the tracked carrier
/// handshakes: a stuck handshake degrades to abort-only.
const OVERLAY_CHILD_JOIN_BOUND: std::time::Duration = std::time::Duration::from_secs(2);
/// Bounded TOTAL wait for the whole tracked-handshake drain, so close stays
/// bounded no matter how many children are tracked; the unjoined remainder is
/// already aborted above and aborts with the set on drop.
const OVERLAY_CHILD_DRAIN_BOUND: std::time::Duration = std::time::Duration::from_secs(5);
/// Bounded shared abort grace for the acceptor join: after the TOTAL join
/// deadline expires, every acceptor still running is aborted once, and the
/// aborted handles are joined under ONE shared deadline (total bound plus
/// this grace), so the abort-join wait is bounded globally — never multiplied
/// per task.
const OVERLAY_ACCEPTOR_ABORT_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
/// Bounded TOTAL wait for the whole acceptor join, so close stays bounded no
/// matter how many (at most `MAX_BACKUPS` = 8) acceptors are tracked.
const OVERLAY_ACCEPTOR_TOTAL_BOUND: std::time::Duration = std::time::Duration::from_secs(5);
/// Bounded wait for the attached roles to release their guards (MES-1a): the
/// joined close awaits it via `attach_bound`; expiry proceeds typed.
pub(in crate::startup::role) const ATTACHED_ATTACH_BOUND: std::time::Duration =
    std::time::Duration::from_secs(2);

/// Joined owned close: watch stop, session drain, reservation release while
/// signaling is alive, owner restore, then the ordered composition shutdown.
/// The first truthful error wins.
pub(in crate::startup::role) async fn close_parts(
    mut parts: ServerParts,
) -> Result<(), StartupError> {
    let mut first_error = parts.outcome.take();
    // Abort the punch responder (workers and in-flight bursts together) and
    // join it with a bounded await (Finding 1c); a stuck task degrades to
    // abort-only. Aborting drops every probe handle clone; iroh's endpoint
    // close does not depend on remaining clones, so no probe handle outlives
    // the composition close below (which restores and closes the endpoint).
    if let Some(task) = parts.punch_task.take() {
        task.abort();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
    }
    // Watch-driven stop, best-effort: the session arms and, separately, the
    // tracked overlay acceptor tasks (each then closes its own adapter).
    if let Some((stop_tx, _)) = parts.stop.take() {
        let _ = stop_tx.send(true);
    }
    if let Some(stop) = parts.acceptor_stop.take() {
        let _ = stop.send(true);
    }
    // Attached roles (MES-1a): wait bounded for their guards; expiry proceeds typed.
    if !parts.attach.wait_zero_bounded(attach_bound()).await {
        first_error.get_or_insert(StartupError::Close { stage: "attached" });
    }

    // Drop the acceptor channel receiver first: any acceptor still trying to
    // report sees the closed channel and ends instead of blocking on it, and
    // stop-cancellation during a pending accept/handshake is normal, never a
    // close failure.
    parts.acceptor_rx.take();
    // Join the tracked acceptor tasks under a SHARED total deadline: the
    // whole join phase — every task together — must finish within the total
    // bound. Every acceptor closes its own adapter on the stop signal; a
    // task that panicked, reported a close failure, or whose own close hung
    // past the shared deadline (degraded to abort, adapter unclosed) is
    // recorded truthfully. Aborted handles are then joined under ONE shared
    // abort-grace deadline, so the grace is bounded globally rather than
    // multiplied per task.
    let acceptor_deadline = tokio::time::Instant::now() + OVERLAY_ACCEPTOR_TOTAL_BOUND;
    let abort_grace_deadline = acceptor_deadline + OVERLAY_ACCEPTOR_ABORT_GRACE;
    for mut task in parts.acceptors.drain(..) {
        let close_failed = match tokio::time::timeout_at(acceptor_deadline, &mut task).await {
            // Total deadline exceeded: the acceptor's own close hung.
            // Degrade to abort — the adapter stays unclosed — and record it
            // truthfully. The aborted handle is not discarded while its
            // task still runs: the join waits out the abort's completion
            // under the SHARED abort-grace deadline, so no acceptor is
            // detached silently and no per-task grace stacks up. That
            // attempted join is bounded, not guaranteed: if a task
            // ignores the abort until the shared grace deadline expires,
            // the join gives up and this handle is dropped (detaching the
            // task after abort was requested — it is not retained for
            // `ServerParts::Drop` to observe), and a task that
            // suppresses cancellation in ways `abort` cannot reach is not
            // claimed to end with the runtime.
            Err(_) => {
                task.abort();
                let _ = tokio::time::timeout_at(abort_grace_deadline, &mut task).await;
                true
            }
            // The bounded join already completed with a `JoinError` (the
            // acceptor panicked or was cancelled): the handle is finished,
            // so polling it a second time after `abort` would be unsound.
            // Record the failure directly, with no abort and no re-poll.
            Ok(Err(_)) => true,
            // The acceptor's own `adapter.close` reported a failure.
            Ok(Ok(Err(_))) => true,
            // The acceptor closed its adapter and ended cleanly.
            Ok(Ok(Ok(()))) => false,
        };
        if close_failed {
            first_error.get_or_insert(StartupError::Close {
                stage: "overlay-acceptor",
            });
        }
    }
    // Joined drain: first fatal error wins; every session emits its line.
    while let Some(joined) = parts.sessions.join_next().await {
        match joined {
            Ok(outcome) => {
                #[cfg(test)]
                parts.record_worker_label_for_tests(&outcome);
                if reap_session(&outcome) {
                    first_error.get_or_insert(StartupError::Close {
                        stage: "session-drain",
                    });
                }
            }
            Err(_) => {
                first_error.get_or_insert(StartupError::Close {
                    stage: "session-drain",
                });
            }
        }
    }
    // Every session has joined: the account stops counting toward the shares.
    drop(parts.activation.take());
    // Tracked overlay carrier handshakes: abort, then join with a bounded
    // per-child wait AND a bounded total wait, so the close is demonstrably
    // bounded no matter how many children were tracked; a stuck carrier
    // handshake degrades to abort-only. An unjoined remainder (Drop, or the
    // total bound exceeded) aborts with the set itself.
    parts.overlay_children.abort_all();
    let drain_deadline = tokio::time::Instant::now() + OVERLAY_CHILD_DRAIN_BOUND;
    loop {
        let joined = match tokio::time::timeout(
            OVERLAY_CHILD_JOIN_BOUND.min(OVERLAY_CHILD_DRAIN_BOUND),
            tokio::time::timeout_at(drain_deadline, parts.overlay_children.join_next()),
        )
        .await
        {
            // Total bound exceeded: stop joining, the abort above holds.
            Err(_) | Ok(Err(_)) => break,
            // Set drained: every child was joined.
            Ok(Ok(None)) => break,
            Ok(Ok(Some(joined))) => joined,
        };
        if joined.is_err() {
            first_error.get_or_insert(StartupError::Close {
                stage: "overlay-handshake",
            });
        }
    }
    // Joined adapter close in rank order; each adapter's close is idempotent
    // and resumable, so a cancelled continuation keeps the recorded progress.
    // Each closed adapter object returns to the ServerRole-owned slot, so the
    // returned registry holds it again after the shutdown (synchronous
    // lock-and-release per entry, never held across an await).
    for (id, mut adapter) in parts.overlay.take_adapters() {
        let close_failed = adapter.close().await.is_err();
        crate::startup::role::server::overlay::return_adapter(&parts.overlay_returned, id, adapter);
        if close_failed {
            first_error.get_or_insert(StartupError::Close {
                stage: "overlay-close",
            });
        }
    }
    // Stop the chain orchestrator FIRST (leaf C3c-4 close order): it releases the
    // chain outer-first, so no outer grant outlives the inner mapping that the
    // single-gateway keeper deletes below.
    if let Some(chain) = parts.chain.take() {
        chain.stop().await;
    }
    // Delete the router mapping of the endpoint's port, within the keeper's short bound.
    if let Some(keeper) = parts.mapping.take() {
        keeper.stop().await;
    }
    // Release the reservation while signaling is still alive.
    if parts.reserved
        && let Some(ops) = parts.relay_ops.take()
    {
        let relay_addr = parts
            .relay_addr
            .expect("reserved implies a pinned relay address");
        if ops.release(relay_addr).await.is_err() {
            first_error.get_or_insert(StartupError::Close {
                stage: "relay-release",
            });
        }
    }
    // Restore the OWNED owners into the retained slot for ordered close.
    // The punch responder was aborted and joined above, so its probe handle
    // clones are gone; iroh's close does not depend on remaining clones.
    parts
        .resources
        .restore_live_owners(parts.endpoint.take(), parts.payload.take());
    // Composition ordered close. An INCOMPLETE attempt keeps the command/join
    // routes owned by `parts.start`; this SAME continuation retries on the
    // accepted 1-second cadence (matching `service_cleanup`) until terminal,
    // so a cancelled shutdown waiter resumes the same owned operation.
    loop {
        let result = parts.start.shutdown().await;
        match result {
            Ok(()) => {
                parts.joined = true;
                return match first_error {
                    Some(error) => Err(error),
                    None => Ok(()),
                };
            }
            Err(error) => {
                if parts.start.shutdown_pending() {
                    // Incomplete: retain the first error truthfully and retry.
                    first_error.get_or_insert(error);
                    #[cfg(test)]
                    if let Some(events) = parts.events.as_ref()
                        && let Some(StartupError::Close { stage }) = first_error.as_ref()
                    {
                        events.record(crate::startup::role::RoleEvent::ClosePending { stage });
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
                // Terminal: cleanup finished, possibly with a close error.
                parts.joined = true;
                first_error.get_or_insert(error);
                return match first_error {
                    Some(error) => Err(error),
                    None => Ok(()),
                };
            }
        }
    }
}

/// Spawns one admitted session against the configured service plan; the gated
/// `join_next` arm keeps the set within the session bound. A `gate` charges every admitted
/// stream against the Server key's account of the program budget; the gate is kept across
/// the resumed sessions of one hit.
#[expect(
    clippy::too_many_arguments,
    reason = "the spawner carries the shared resume bookkeeping beside the session"
)]
pub(in crate::startup::role) fn spawn_session(
    sessions: &mut JoinSet<(PathKind, Result<ServeReport, ForwardError>)>,
    kind: PathKind,
    session: Session,
    dispatcher: Dispatcher,
    stop_rx: &watch::Receiver<bool>,
    resume_cap: usize,
    parked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    notify: watch::Sender<usize>,
) {
    spawn_session_inner(
        sessions, kind, session, dispatcher, stop_rx, false, resume_cap, parked, notify,
    );
}

/// [`spawn_session`] whose first serve ends as a lost path, so the real resume handshake runs.
#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "the spawner carries the shared resume bookkeeping beside the session"
)]
pub(in crate::startup::role) fn spawn_session_forced_path_loss_for_tests(
    sessions: &mut JoinSet<(PathKind, Result<ServeReport, ForwardError>)>,
    kind: PathKind,
    session: Session,
    dispatcher: Dispatcher,
    stop_rx: &watch::Receiver<bool>,
    resume_cap: usize,
    parked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    notify: watch::Sender<usize>,
) {
    spawn_session_inner(
        sessions, kind, session, dispatcher, stop_rx, true, resume_cap, parked, notify,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "the two public spawners differ only in the test-only forced first path loss"
)]
fn spawn_session_inner(
    sessions: &mut JoinSet<(PathKind, Result<ServeReport, ForwardError>)>,
    kind: PathKind,
    mut session: Session,
    dispatcher: Dispatcher,
    stop_rx: &watch::Receiver<bool>,
    mut forced_path_loss: bool,
    resume_cap: usize,
    parked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    notify: watch::Sender<usize>,
) {
    let stop_rx = stop_rx.clone();
    let context = SinkContext::capture();
    sessions.spawn(context.wrap_worker(async move {
        let mut resume = session.hit_resume();
        let gate = dispatcher.gate();
        let mut resumes = 0_u8;
        loop {
            // The authenticated peer of the live session, bound before the session can drop:
            // every resume of this socket may only be accepted from the SAME identity (B1),
            // never another allowlisted one. The shared constructor is the one the resume test
            // also exercises.
            let expected = HitDirection::resume_of(session.peer_id());
            let result = if std::mem::take(&mut forced_path_loss) {
                Err(ForwardError::PathUnavailable)
            } else {
                let stop = stopped(stop_rx.clone());
                // `serve` enforces the fixed loopback target and pre-admitted peer; a handler
                // replaces the target and sees only admitted peers. Both service shapes share
                // the one dispatch serving implementation, plan and gate of the dispatcher.
                serve_streams_of(&mut session, dispatcher.plan(), gate.clone(), stop).await
            };
            // A hit session that the path lost (leaf RESUME-1) is accepted again over its own
            // socket for a while: the mapping may be alive. Anything else ends the task.
            let lost = matches!(result, Err(ForwardError::PathUnavailable));
            let kept = if may_resume(lost, resumes) {
                resume.take()
            } else {
                None
            };
            drop(session);
            let Some(kept) = kept else {
                return (kind, result);
            };
            resumes += 1;
            // Bounded parked resumes (leaf RESUME-1): an atomic bounded reservation.
            // Park only while the parked count is below the resume cap (the session
            // cap); with no resume capacity the resume is DROPPED instead of parked,
            // so parked resumes can never pile up unbounded nor gate live admissions.
            let reserved = reserve_parked_resume(&parked, resume_cap);
            if !reserved {
                return (kind, result);
            }
            // The increment happened after the loop's last snapshot; publish
            // the new count so it wakes and recomputes the guards.
            notify.send_replace(parked.load(std::sync::atomic::Ordering::Relaxed));
            let began = std::time::Instant::now();
            let opened = kept
                .open_until(expected, RESUME_WINDOW, stopped(stop_rx.clone()))
                .await;
            parked.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            // Publish the current count on release too: the loop's guards
            // depend on the parked count, never on a stale snapshot.
            notify.send_replace(parked.load(std::sync::atomic::Ordering::Relaxed));
            observe::emit(observe::native_resume_line(
                opened.as_ref().map(|_| ()).map_err(|token| *token),
                observe::elapsed_ms(began),
            ));
            match opened {
                Ok(next) => {
                    // The SAME ingress as every accepted session: the resumed
                    // session must carry this Server's provenance (its own
                    // recorded local key and the exact shared pool the
                    // constructor recorded), and its peer must stay
                    // allowlisted. A refusal ends the arm exactly like a
                    // failed resume open. The new session's pool permit was
                    // taken at the resume open: parked, this task held no
                    // session and no live count; unparked, it counts once.
                    let Some(admitted) =
                        crate::startup::role::server::dispatch::admit_or_reject(&dispatcher, next)
                    else {
                        return (kind, result);
                    };
                    let next = admitted.into_inner();
                    resume = next.hit_resume();
                    session = next;
                }
                Err(_) => return (kind, result),
            }
        }
    }));
}

/// Atomically reserve one bounded parked-resume slot: increments `parked` only
/// while it stays below `cap`, retrying on concurrent updates (leaf RESUME-1).
fn reserve_parked_resume(parked: &std::sync::atomic::AtomicUsize, cap: usize) -> bool {
    let mut observed = parked.load(std::sync::atomic::Ordering::Relaxed);
    loop {
        if observed >= cap {
            return false;
        }
        match parked.compare_exchange(
            observed,
            observed + 1,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(seen) => observed = seen,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::reserve_parked_resume;

    #[test]
    fn cap_one_allows_single_parked_resume_then_blocks_until_release() {
        let parked = AtomicUsize::new(0);
        assert!(reserve_parked_resume(&parked, 1));
        assert_eq!(parked.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(!reserve_parked_resume(&parked, 1));
        assert_eq!(parked.load(std::sync::atomic::Ordering::Relaxed), 1);
        parked.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        assert!(reserve_parked_resume(&parked, 1));
        assert_eq!(parked.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
