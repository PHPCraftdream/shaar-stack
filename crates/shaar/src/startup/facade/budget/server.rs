//! The registered per-Server budget binding: registration, the slowdown
//! policy, the stream gate, and activation.

use std::future::Future;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};

use super::{BudgetError, BudgetState, ProgramBudget};
use crate::identity::PeerKey;
use crate::network::{
    Activation, ForwardError, Registration, RegistryBudget, ServeReport, Session, StreamGate,
};

/// Registered process budget binding for one Server identity. Opaque: the
/// fields are private and the value only moves into a role or a start call.
#[derive(Clone)]
pub struct ServerBudget {
    budget: RegistryBudget,
    key: PeerKey,
    registration: Registration,
    /// Optional slowdown policy applied by every gate this budget builds.
    slow: Option<(NonZeroU32, NonZeroU64)>,
}

impl std::fmt::Debug for ServerBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerBudget").finish_non_exhaustive()
    }
}

impl ServerBudget {
    /// The test entry for the lower-level role fixtures: registers under the
    /// singleton lock, exactly like every other budget mutation. Marks NO
    /// singleton state; returns `None` for an actually uncapped handle (no
    /// stream account in its totals cell).
    #[cfg(test)]
    pub(crate) fn register(
        budget: &ProgramBudget,
        key: &PeerKey,
        weight: u32,
    ) -> Result<Option<Self>, BudgetError> {
        let _state = BudgetState::lock();
        let streams_known = budget.has_stream_account();
        Self::register_on(budget, key, weight, streams_known)
    }

    /// The lock-free critical section of the registration: the caller
    /// serializes it (the test-only [`Self::register`] locks the singleton;
    /// the attachment core already holds it) and resolves `streams_known`
    /// from the PLANNED cap of the transaction, so a totals-declared merge
    /// into a currently threads-only budget registers against the resolved
    /// cap instead of the stale totals cell. Invariants: the caller holds
    /// the singleton (or is the test wrapper that takes it) and holds NO
    /// registry lock; within the transaction it runs BEFORE the registry
    /// `set_total`, so a refusal here leaves the registry untouched.
    pub(super) fn register_on(
        budget: &ProgramBudget,
        key: &PeerKey,
        weight: u32,
        streams_known: bool,
    ) -> Result<Option<Self>, BudgetError> {
        if weight == 0 {
            return Err(BudgetError::ZeroWeight);
        }
        if !streams_known {
            return Ok(None);
        }
        let registration = budget
            .budget
            .register(*key.as_bytes(), weight)
            .map_err(BudgetError::from)?;
        Ok(Some(Self {
            budget: budget.budget.clone(),
            key: *key,
            registration,
            slow: None,
        }))
    }

    /// Attaches the optional slowdown policy (soft unpaced share, paced-band byte rate) to
    /// this registration; [`ServerBudget::gate`] applies it to every gate it builds, so the
    /// SDK builder and the ktav configuration produce equal gate policies.
    pub(crate) fn with_slow_policy(
        mut self,
        soft_streams: NonZeroU32,
        slow_bytes_per_second: NonZeroU64,
    ) -> Self {
        self.slow = Some((soft_streams, slow_bytes_per_second));
        self
    }

    pub(crate) fn gate(&self) -> StreamGate {
        let gate = StreamGate::new(self.budget.clone(), &self.key);
        match self.slow {
            Some((soft, rate)) => gate.with_slow_policy(soft.get(), rate),
            None => gate,
        }
    }

    /// The identity this registration was made for; the role compares it
    /// against its own identity before installing the budget.
    pub(crate) fn identity_key(&self) -> PeerKey {
        self.key
    }

    /// Activates the registered identity for serving and returns the opaque RAII guard
    /// holding the activation. Dropping the guard deactivates the account (giving back its
    /// activation refcount), exactly like the composed role's lifecycle. Activate once for
    /// a whole serving lifetime; per-session serving goes through [`ServerBudget::serve_target`].
    pub fn activate(&self) -> Result<ServerActivation, BudgetError> {
        self.activate_for_role().map(|activation| ServerActivation {
            _activation: activation,
        })
    }

    /// Role-internal activation returning the raw network guard, so the
    /// composed role can hold [`Activation`] directly.
    ///
    /// Lock order: this takes the [`BudgetState`] singleton lock BEFORE
    /// `registration.activate()` seals the registry, so the process
    /// transaction (`commit_install_and_attach`) and every activation share
    /// ONE order — `BudgetState` -> totals cell -> registry. An activation
    /// therefore can never seal the registry between a transaction's
    /// `set_total` and its defensive rollback: while this lock is held, the
    /// transaction is either not started or fully published. The method is
    /// synchronous and the guard is released before the caller's next await;
    /// no inversion is possible because registry operations never take
    /// `BudgetState`. Every activation path funnels here (the public
    /// [`Self::activate`] wraps it; the composed role and the direct shape
    /// call one of the two), so lower-level registry-only activations (the
    /// registry's own tests) are unaffected.
    pub(crate) fn activate_for_role(&self) -> Result<Activation, BudgetError> {
        let _state = BudgetState::lock();
        self.registration.activate().map_err(BudgetError::from)
    }

    /// Serves one already-accepted session to the fixed loopback `target` under this
    /// budget's stream gate: the same admission seam the composed role uses. The caller
    /// keeps the guard from [`ServerBudget::activate`] alive for the whole serving lifetime.
    pub async fn serve_target(
        &self,
        session: &mut Session,
        target: SocketAddr,
        stop: impl Future<Output = ()>,
    ) -> Result<ServeReport, ForwardError> {
        session.serve_gated(self.gate(), target, stop).await
    }
}

/// Opaque RAII activation of one registered identity's budget account,
/// created by [`ServerBudget::activate`]. Dropping the guard deactivates the
/// account; the underlying activation details stay private.
pub struct ServerActivation {
    _activation: Activation,
}

impl std::fmt::Debug for ServerActivation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerActivation").finish_non_exhaustive()
    }
}
