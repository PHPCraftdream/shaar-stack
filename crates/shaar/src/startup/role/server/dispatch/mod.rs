//! The single private Server ingress and the shared service dispatch of both
//! Server shapes.
//!
//! [`Dispatcher`] carries the ingress provenance of one Server — its local
//! key, the exact admission pool it serves through (the pool's Arc allocation
//! is the token every Session records at its constructor), the immutable
//! allowed-key storage cloned (shared backing) from the same allowlist the
//! endpoints authenticate against, and the live-session pool bound — plus the
//! configured service selection (exactly one fixed TCP target or one
//! application handler) and this Server's stream-budget registration. Every
//! accepted Session of the composed role and of the direct SDK Server passes
//! through [`Dispatcher::admit`] (a resumed hit session through
//! [`Dispatcher::admit_resumed`]): only a session whose recorded provenance
//! names this Server and this pool, whose authenticated peer is an allowed
//! key other than this Server's own key, and whose admission keeps the pool
//! within its bound becomes an [`ingress::AdmittedSession`]; the admitted
//! event is only emitted after that check, and a refused session is rejected
//! terminally by dropping it, so no service is reached.

pub(in crate::startup) mod ingress;
pub(in crate::startup) mod serve;

#[cfg(test)]
#[path = "dispatch_tests.rs"]
mod dispatch_tests;

use crate::identity::Identity;
use crate::network::{Allowlist, Session, StreamGate};
use crate::startup::facade::ServerBudget;
use ingress::Ingress;
pub(in crate::startup) use ingress::{AdmittedSession, Rejection};
pub(in crate::startup) use serve::ServicePlan;

/// Validates every accepted Session of one Server and dispatches the admitted
/// ones to exactly the configured Target or Handler under the shared budget
/// gate and stream-serving implementation. Clones share the ingress's
/// immutable allowed-key backing, so a session task can re-run the SAME
/// ingress on a resumed hit session.
#[derive(Clone)]
pub(in crate::startup) struct Dispatcher {
    ingress: Ingress,
    plan: ServicePlan,
    budget: Option<ServerBudget>,
}

impl Dispatcher {
    /// Collects one Server's ingress provenance and service selection. The
    /// ingress holds a clone of the allowlist's immutable backing allocation;
    /// the pool is the exact bound pool the sessions are served through (its
    /// Arc allocation is the ingress token).
    pub(in crate::startup) fn new(
        identity: &Identity,
        slots: &std::sync::Arc<tokio::sync::Semaphore>,
        allowlist: &Allowlist,
        capacity: usize,
        plan: ServicePlan,
        budget: Option<ServerBudget>,
    ) -> Self {
        Self {
            ingress: Ingress::new(identity, slots, allowlist, capacity),
            plan,
            budget,
        }
    }

    /// Validates one accepted Session against its recorded local provenance
    /// (this Server's key and this Server's one admission pool), the
    /// immutable allowed-key storage and the live-session pool. Only a
    /// validated session is wrapped as an [`AdmittedSession`]; a refused
    /// session is returned owned for the terminal reject (drop closes the
    /// connection; no service and no admitted event is reached).
    #[expect(
        clippy::result_large_err,
        reason = "a refused session comes back owned for its terminal reject"
    )]
    pub(in crate::startup) fn admit(
        &self,
        session: Session,
        live_sessions: usize,
    ) -> Result<AdmittedSession, (Session, Rejection)> {
        self.ingress.admit(session, live_sessions)
    }

    /// The configured service selection, shared by both Server shapes.
    pub(in crate::startup) fn plan(&self) -> &ServicePlan {
        &self.plan
    }

    /// Validates one RESUMED session of a parked hit arm against the same
    /// provenance, local-key and allowed-key checks (see
    /// [`ingress::Ingress::decision_resumed`]); a refused session is returned
    /// owned for the terminal reject.
    #[expect(
        clippy::result_large_err,
        reason = "a refused session comes back owned for its terminal reject"
    )]
    pub(in crate::startup) fn admit_resumed(
        &self,
        session: Session,
    ) -> Result<AdmittedSession, (Session, Rejection)> {
        self.ingress.admit_resumed(session)
    }

    /// The stream gate of one served session: charges every admitted stream
    /// against this Server's budget account for exactly as long as the
    /// stream's handle lives. The gate comes only from this Server's
    /// registered [`ServerBudget`]; there is no injected test gate.
    pub(in crate::startup) fn gate(&self) -> Option<StreamGate> {
        self.budget.as_ref().map(ServerBudget::gate)
    }
}

/// The single accept-side ingress of BOTH Server shapes — the composed role's
/// accept arms and the direct SDK accept loop all call this. It validates the
/// session through the dispatcher and, on refusal, performs the terminal
/// reject: the session is dropped (closing the connection, reaching no
/// service and no admitted event) and the rejection's operator line is
/// emitted. `Some` only for a session that may be served.
pub(in crate::startup) fn admit_or_reject(
    dispatcher: &Dispatcher,
    session: Session,
    live_sessions: usize,
) -> Option<AdmittedSession> {
    match dispatcher.admit(session, live_sessions) {
        Ok(admitted) => Some(admitted),
        Err((session, rejection)) => {
            drop(session);
            crate::network::observe::emit_str(rejection.line());
            None
        }
    }
}

/// [`admit_or_reject`] for a RESUMED session of a parked hit arm: the same
/// terminal reject on refusal, which ends that arm exactly like a failed
/// resume open.
pub(in crate::startup) fn admit_or_reject_resumed(
    dispatcher: &Dispatcher,
    session: Session,
) -> Option<AdmittedSession> {
    match dispatcher.admit_resumed(session) {
        Ok(admitted) => Some(admitted),
        Err((session, rejection)) => {
            drop(session);
            crate::network::observe::emit_str(rejection.line());
            None
        }
    }
}
