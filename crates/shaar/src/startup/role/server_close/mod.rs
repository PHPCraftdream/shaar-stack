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

#[cfg(test)]
pub(super) use close::spawn_session_forced_path_loss_for_tests;
pub(super) use close::{
    ATTACHED_ATTACH_BOUND, RELAY_RESERVE_ATTEMPTS, ServerCloseContinuation, ServerParts,
    close_parts, reserve_pause, spawn_session,
};
pub(super) use crate::startup::role::server::dispatch::attached::{
    AttachGate, attach_bound,
};
#[cfg(test)]
pub(crate) use punch::request_production_hit_sink_capture_for_tests;
#[cfg(test)]
pub(crate) use punch::set_punch_candidates_for_tests;
pub(super) use punch::spawn_responders;
#[cfg(test)]
pub(crate) use punch::take_production_hit_sink_for_tests;

use tokio::sync::watch;

use crate::network::observe::{self, Product, RoutePath, SessionOutcome};
use crate::network::{ForwardError, ServeReport};
use crate::path::PathKind;

/// Completes when the stop signal is set or its sender is gone.
pub(super) async fn stopped(mut stop: watch::Receiver<bool>) {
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
        Product::Server,
        RoutePath::from_kind(*kind),
        SessionOutcome::of_session(result),
    ));
    matches!(result, Err(ForwardError::TaskFailure))
}
