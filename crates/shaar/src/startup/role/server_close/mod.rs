//! Server-role support split from server.rs for the 700-line rule: the
//! joined close, bounded session serving, and since leaf L4 the punch
//! responders: Yggdrasil for relay-less compositions, the carrier side
//! channel with a pinned relay (L4b).

mod carrier_punch;
mod close;
mod punch;
mod spray;
#[cfg(test)]
mod spray_tests;

use close::reserve_parked_resume;

pub(super) use crate::startup::role::server::dispatch::attached::{AttachGate, attach_bound};
pub(super) use close::{
    ATTACHED_ATTACH_BOUND, RELAY_RESERVE_ATTEMPTS, ServerCloseContinuation, ServerParts,
    close_parts, reserve_pause,
};
#[cfg(test)]
pub(crate) use punch::request_production_hit_sink_capture_for_tests;
pub(super) use punch::spawn_responders;
#[cfg(test)]
pub(crate) use punch::take_production_hit_sink_for_tests;
#[cfg(test)]
pub(crate) use punch::{
    forget_punch_candidates_for_tests, punch_candidates_for_tests, set_punch_candidates_for_tests,
};
// The dialer side of the punch desk, for the lanes.
pub(in crate::startup) use punch::{DeskClaim, DeskHandle, DeskLink, Offer, TrialBook};

use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::network::observe::{self, Product, RoutePath, SessionOutcome, SinkContext};
use crate::network::{ForwardError, HitDirection, RESUME_WINDOW, ServeReport, Session, may_resume};
use crate::path::PathKind;
use crate::startup::role::server::dispatch::{Dispatcher, serve::serve_streams_of};

/// Starts the task that keeps the payload bindings of a live payload endpoint in step with
/// the live table and the lanes' claims; `None` without such an endpoint.
pub(super) fn follow_payload_table(parts: &ServerParts) -> Option<tokio::task::JoinHandle<()>> {
    let (endpoint, _) = parts.payload.as_ref()?;
    let bridge = parts.resources.ygg_bridge()?;
    let follow = endpoint.follow_table(bridge);
    Some(tokio::spawn(SinkContext::capture().wrap_worker(follow)))
}

/// Completes when the stop signal is set or its sender is gone.
pub(super) async fn stopped(mut stop: watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    let _ = stop.changed().await;
}

/// Emits the stable OBS-1 session line for one reaped session and answers
/// whether the outcome is fatal for the serving role (a task failure is).
pub(in crate::startup) fn reap_session(
    outcome: &(PathKind, Result<ServeReport, ForwardError>),
) -> bool {
    let (kind, result) = outcome;
    observe::emit(observe::session_line(
        Product::Server,
        RoutePath::from_kind(*kind),
        SessionOutcome::of_session(result),
    ));
    matches!(result, Err(ForwardError::TaskFailure))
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
            // socket for a while: the mapping may be alive. Anything else ends the task, a
            // session that this Server closed or whose key was removed included.
            let lost = matches!(result, Err(ForwardError::PathUnavailable))
                && !session.is_revoked()
                && !session.closed_here();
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
