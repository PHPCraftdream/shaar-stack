//! The live role's owners, the joined-close continuation and bounded session serving of the
//! server role, split from server.rs for the 700-line rule.

use shaar_p2p::RelayAddr;
use shaar_ygg::YggPump;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::config::ServerConfig;
use crate::network::observe;
use crate::network::signaling::RelayOperations;
use crate::network::{
    Activation, ForwardError, HitDirection, RESUME_WINDOW, ServeReport, Session, SignaledEndpoint,
    StreamGate, YggEndpoint, may_resume,
};
use crate::path::PathKind;
use crate::startup::StartupError;
use crate::startup::StreamHandler;
use crate::startup::facade::ServerBudget;
use crate::startup::resources::{SharedResources, SharedResourcesStart};
#[cfg(test)]
use crate::startup::role::RoleEventLog;

/// Watch sender/receiver pair that stops the accept loop's session arms.
type StopWatch = (
    tokio::sync::watch::Sender<bool>,
    tokio::sync::watch::Receiver<bool>,
);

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
    /// Set once every sender is gone, which disables the hit arm of the accept loop.
    pub(in crate::startup::role) hits_down: bool,
    /// The keeper of the router mapping of the endpoint's port (leaf PORT-1, step 3c); stopped,
    /// which deletes the mapping, by the joined close, and ended by `Drop` otherwise.
    pub(in crate::startup::role) mapping: Option<crate::network::ports::mapping::Keeper>,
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
            mapping: None,
            #[cfg(test)]
            force_next_hit_path_loss: false,
            #[cfg(test)]
            events,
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
        // Sync best-effort only: dropping `start` hands close to the owner task.
        if self.joined {
            return;
        }
        self.resources
            .restore_live_owners(self.endpoint.take(), self.payload.take());
    }
}

/// Completes when the stop signal is set or its sender is gone.
async fn stopped(mut stop: watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    let _ = stop.changed().await;
}

/// Emits the stable OBS-1 session line for one reaped session and answers
/// whether the outcome is fatal for the serving role (a task failure is).
pub(in crate::startup::role) fn reap_session(
    outcome: &(PathKind, Result<ServeReport, ForwardError>),
) -> bool {
    let (kind, result) = outcome;
    observe::emit(observe::session_line(
        observe::Product::Server,
        observe::RoutePath::from_kind(*kind),
        observe::SessionOutcome::of_session(result),
    ));
    matches!(result, Err(ForwardError::TaskFailure))
}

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
    // Watch-driven stop, best-effort.
    if let Some((stop_tx, _)) = parts.stop.take() {
        let _ = stop_tx.send(true);
    }
    // Joined drain: first fatal error wins; every session emits its line.
    while let Some(joined) = parts.sessions.join_next().await {
        match joined {
            Ok(outcome) => {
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

/// Spawns one accepted session against the fixed loopback target; the gated
/// `join_next` arm keeps the set within `limits.sessions`. A `gate` charges every admitted
/// stream against the Server key's account of the program budget; the gate is kept across
/// the resumed sessions of one hit.
pub(in crate::startup::role) fn spawn_session(
    sessions: &mut JoinSet<(PathKind, Result<ServeReport, ForwardError>)>,
    kind: PathKind,
    session: Session,
    config: &ServerConfig,
    stop_rx: &watch::Receiver<bool>,
    handler: Option<&StreamHandler>,
    gate: Option<StreamGate>,
) {
    spawn_session_inner(
        sessions, kind, session, config, stop_rx, handler, gate, false,
    );
}

/// [`spawn_session`] whose first serve ends as a lost path, so the real resume handshake runs.
#[cfg(test)]
pub(in crate::startup::role) fn spawn_session_forced_path_loss_for_tests(
    sessions: &mut JoinSet<(PathKind, Result<ServeReport, ForwardError>)>,
    kind: PathKind,
    session: Session,
    config: &ServerConfig,
    stop_rx: &watch::Receiver<bool>,
    handler: Option<&StreamHandler>,
    gate: Option<StreamGate>,
) {
    spawn_session_inner(
        sessions, kind, session, config, stop_rx, handler, gate, true,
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
    config: &ServerConfig,
    stop_rx: &watch::Receiver<bool>,
    handler: Option<&StreamHandler>,
    gate: Option<StreamGate>,
    mut forced_path_loss: bool,
) {
    let target = config.target();
    let handler = handler.cloned();
    let stop_rx = stop_rx.clone();
    sessions.spawn(async move {
        // The authenticated peer of the hit, bound before the session can drop: every resume of
        // this socket may only be accepted from the SAME identity (B1), never another allowlisted
        // one.
        let expected = session.peer_id().to_iroh();
        let mut resume = session.hit_resume();
        let mut resumes = 0_u8;
        loop {
            let result = if std::mem::take(&mut forced_path_loss) {
                Err(ForwardError::PathUnavailable)
            } else {
                let stop = stopped(stop_rx.clone());
                // `serve` enforces the fixed loopback target and pre-admitted peer; a handler
                // replaces the target and sees only admitted peers.
                match (handler.clone(), gate.clone()) {
                    (Some(handler), Some(gate)) => {
                        session
                            .serve_streams_gated(
                                gate,
                                move |peer, stream| handler(peer, stream),
                                stop,
                            )
                            .await
                    }
                    (Some(handler), None) => {
                        session
                            .serve_streams(move |peer, stream| handler(peer, stream), stop)
                            .await
                    }
                    (None, Some(gate)) => session.serve_gated(gate, target, stop).await,
                    (None, None) => session.serve(target, stop).await,
                }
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
            let began = std::time::Instant::now();
            let opened = kept
                .open_until(
                    HitDirection::AcceptExpected(expected),
                    RESUME_WINDOW,
                    stopped(stop_rx.clone()),
                )
                .await;
            observe::emit(observe::native_resume_line(
                opened.as_ref().map(|_| ()).map_err(|token| *token),
                observe::elapsed_ms(began),
            ));
            match opened {
                Ok(next) => {
                    resume = next.hit_resume();
                    session = next;
                }
                Err(_) => return (kind, result),
            }
        }
    });
}
