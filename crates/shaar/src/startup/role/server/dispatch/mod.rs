//! The single private Server ingress and the shared service dispatch of both
//! Server shapes.
//!
//! [`Dispatcher`] carries the ingress provenance of one Server — its local
//! key, the exact admission pool it serves through (the pool's Arc allocation
//! is the token every Session records at its constructor), the ONE live
//! allowed-key table shared (same handle) with the endpoints the
//! Server authenticates against, — plus the
//! configured service selection (exactly one fixed TCP target or one
//! application handler) and this Server's stream-budget registration. Every
//! accepted Session of the composed role and of the direct SDK Server passes
//! through [`Dispatcher::admit`] (a resumed hit session again): only a session whose
//! recorded provenance
//! names this Server and this pool, whose authenticated peer is an allowed
//! key other than this Server's own key becomes an [`ingress::AdmittedSession`]; the admitted
//! event is only emitted after that check, and a refused session is rejected
//! terminally: a `NotAllowlisted` or `Paused` refusal closes with the
//! access-denied application code, every other refusal is dropped, so no
//! service is reached.

pub(in crate::startup) mod attached;
pub(in crate::startup) mod attached_role;
pub(in crate::startup) mod ingress;
pub(in crate::startup) mod serve;

#[cfg(test)]
#[path = "dispatch_tests.rs"]
mod dispatch_tests;

use crate::identity::Identity;
use crate::network::{Allowlist, RefusalLines, Session, StreamGate};
use crate::startup::facade::ServerBudget;
use ingress::Ingress;
pub(in crate::startup) use ingress::{AdmissionGate, AdmittedSession, Rejection};
pub(in crate::startup) use serve::ServicePlan;

/// Validates every accepted Session of one Server and dispatches the admitted
/// ones to exactly the configured Target or Handler under the shared budget
/// gate and stream-serving implementation. Clones share the ingress's live
/// allowed-key table (one shared handle), so a session task can re-run the SAME
/// ingress on a resumed hit session.
#[derive(Clone)]
pub(in crate::startup) struct Dispatcher {
    ingress: Ingress,
    plan: ServicePlan,
    budget: Option<ServerBudget>,
}

impl Dispatcher {
    /// Collects one Server's ingress provenance and service selection. The
    /// ingress holds a clone of the allowlist's ONE live table (a shared
    /// handle, not a copy); the pool is the exact bound pool the sessions are
    /// served through (its Arc allocation is the ingress token).
    pub(in crate::startup) fn new(
        identity: &Identity,
        slots: &crate::network::AdmissionSlots,
        allowlist: &Allowlist,
        plan: ServicePlan,
        budget: Option<ServerBudget>,
    ) -> Self {
        Self {
            ingress: Ingress::new(identity, slots, allowlist),
            plan,
            budget,
        }
    }

    /// Replaces this dispatcher's admission gate (open by default); every
    /// clone of the dispatcher shares the gate.
    pub(in crate::startup) fn with_gate(mut self, gate: AdmissionGate) -> Self {
        self.ingress = self.ingress.with_gate(gate);
        self
    }

    /// Validates one accepted Session against its recorded local provenance
    /// (this Server's key and this Server's one admission pool) and the
    /// live allowed-key table. Only a
    /// validated session is wrapped as an [`AdmittedSession`]; a refused
    /// session is returned owned for the terminal reject: a `NotAllowlisted`
    /// or `Paused` refusal closes with the access-denied application code an
    /// unknown key gets (no service and no admitted event is reached), and
    /// every other refusal is dropped, closing the connection.
    #[expect(
        clippy::result_large_err,
        reason = "a refused session comes back owned for its terminal reject"
    )]
    pub(in crate::startup) fn admit(
        &self,
        session: Session,
    ) -> Result<AdmittedSession, (Session, Rejection)> {
        self.ingress.admit(session)
    }

    /// The configured service selection, shared by both Server shapes.
    pub(in crate::startup) fn plan(&self) -> &ServicePlan {
        &self.plan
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
/// reject: a `NotAllowlisted` or `Paused` session is denied with the
/// access-denied application code; any other one is refused without it (closing
/// the connection, reaching no
/// service and no admitted event) and the rejection's operator line is
/// emitted. `Some` only for a session that may be served.
pub(in crate::startup) fn admit_or_reject(
    dispatcher: &Dispatcher,
    session: Session,
) -> Option<AdmittedSession> {
    admit_or_line(dispatcher, session)
        .map_err(crate::network::observe::emit_str)
        .ok()
}

/// [`admit_or_reject`] for an accept loop: the rejection's line goes through the loop's bound.
pub(in crate::startup) fn admit_bounded(
    dispatcher: &Dispatcher,
    session: Session,
    refusals: &mut RefusalLines,
) -> Option<AdmittedSession> {
    admit_or_line(dispatcher, session)
        .map_err(|line| refusals.refused(line))
        .ok()
}

/// The terminal reject without the print: a refusal yields its operator line.
fn admit_or_line(
    dispatcher: &Dispatcher,
    session: Session,
) -> Result<AdmittedSession, &'static str> {
    match dispatcher.admit(session) {
        Ok(admitted) => Ok(admitted),
        Err((session, rejection)) => {
            if matches!(rejection, Rejection::Paused | Rejection::NotAllowlisted) {
                session.deny();
            } else {
                session.refuse();
            }
            Err(rejection.line())
        }
    }
}
