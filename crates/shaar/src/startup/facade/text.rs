//! The program-wide budget: process totals, the singleton installer state,
//! and the budget registrations a Server attaches to.
//!
//! [`ProgramBudget::install`] reconciles the declared [`ProgramTotals`]
//! fields independently and atomically under one singleton mutex; the same
//! mutex serializes the uncapped-build mark with a stream install, so a
//! built uncapped Server and a late stream total can never interleave. Any
//! failed build (a slowdown with no account, a zero weight) returns before
//! the mark: a refused build never poisons the singleton state.

use std::future::Future;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{Arc, Mutex, OnceLock};

use super::SdkError;
use crate::config::ServerConfig;
use crate::identity::{Identity, PeerKey};
use crate::network::{
    Activation, ForwardError, Registration, RegistryBudget, RegistryBudgetError, ServeReport,
    Session, StreamGate,
};

/// Program-wide concurrent totals; an absent field inherits the installed
/// value (or no cap when nothing is installed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramTotals {
    /// Maximum concurrent service streams, or no cap when absent.
    pub streams: Option<NonZeroU32>,
    /// Shared-runtime thread total `T` (supervisor + host are reserved;
    /// accepted range `4..=u32::MAX`), or no cap when absent.
    pub threads: Option<NonZeroU32>,
}

impl ProgramTotals {
    /// Creates the program-wide stream total without a thread total.
    pub const fn new(streams: Option<NonZeroU32>) -> Self {
        Self { streams, threads: None }
    }
}

/// Fixed, redacted budget setup or activation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BudgetError {
    /// A Server was built before the budget was installed, so it would stay outside it.
    ServerBuiltBeforeInstall,
    /// A server supplied zero weight.
    ZeroWeight,
    /// A server supplied a `weight` that conflicts with its live registration.
    ConflictingWeight,
    /// Registered weights exceed the representable sum.
    WeightSumOverflow,
    /// An explicit `program_streams` value conflicts with the installed totals.
    ConflictingProgramStreams,
    /// `program_threads` was configured; the field is not enforced in this version.
    ProgramThreadsRefused,
    /// A declared `program_threads` conflicts with the installed thread total.
    ConflictingProgramThreads,
    /// A declared `program_threads` is below the minimum four threads.
    ProgramThreadsTooSmall,
    /// A new `program_threads` was declared after the first role started.
    ProgramThreadsAfterStart,
    /// A new `program_streams` was declared after a Server was built without one.
    ProgramStreamsAfterServerBuilt,
    /// A sink-free `Server::run` was attempted while a `program_threads`
    /// total is installed; only `start` or a configured log sink serves then.
    SinkFreeRunThreadsInstalled,
    /// The registry rejected registration or activation.
    Registry,
    /// A slowdown (`soft_streams`/`slow_bytes_per_second`) was configured
    /// but no budget account exists, so no gate could apply it.
    SlowPolicyNeedsBudget,
    /// The budget registration was made for a different identity than the
    /// Server it was attached to.
    IdentityMismatch,
}

impl std::fmt::Display for BudgetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ConflictingProgramStreams => {
                "program_streams conflicts with the installed program budget totals"
            }
            Self::ServerBuiltBeforeInstall => {
                "a Server was built before the program budget was installed"
            }
            Self::ZeroWeight => "budget weight must be nonzero",
            Self::ConflictingWeight => {
                "budget weight conflicts with the identity's live registration"
            }
            Self::WeightSumOverflow => "budget weight sum overflows",
            Self::ProgramThreadsRefused => "program_threads is not enforced in this version",
            Self::ConflictingProgramThreads => {
                "program_threads conflicts with the installed program budget totals"
            }
            Self::ProgramThreadsTooSmall => "program_threads must be at least four",
            Self::ProgramThreadsAfterStart => {
                "program_threads cannot be installed after the first role started"
            }
            Self::ProgramStreamsAfterServerBuilt => {
                "program_streams cannot follow an uncapped build"
            }
            Self::SinkFreeRunThreadsInstalled => {
                "program_threads is installed: a sink-free Server::run needs start or a log sink"
            }
            Self::Registry => "program budget operation failed",
            Self::SlowPolicyNeedsBudget => {
                "slow_bytes_per_second needs an installed nonzero program_streams budget"
            }
            Self::IdentityMismatch => {
                "the stream budget identity does not match the Server identity"
            }
        })
    }
}

impl std::error::Error for BudgetError {}

impl From<RegistryBudgetError> for BudgetError {
    fn from(error: RegistryBudgetError) -> Self {
        match error {
            RegistryBudgetError::ZeroWeight => Self::ZeroWeight,
            RegistryBudgetError::ConflictingWeight => Self::ConflictingWeight,
            RegistryBudgetError::WeightSumOverflow => Self::WeightSumOverflow,
            _ => Self::Registry,
        }
    }
}

/// Process-budget handle; clones share one registry and totals cell (identity-checked at mark).
#[derive(Clone, Debug)]
pub struct ProgramBudget {
    budget: RegistryBudget,
    total: Arc<Mutex<ProgramTotals>>,
}

/// The singleton state: the installed budget (before it, `None`) and whether a
/// Server was built while nothing was installed. Both live behind one mutex, so
/// the install-or-refuse of [`ProgramBudget::install`] and the uncapped-build
/// mark of [`attach_budget`] cannot interleave.
struct BudgetState {
    budget: Option<ProgramBudget>,
    unbudgeted_server: bool,
    /// The pinned installed stream total; `None` until a stream total installs.
    streams: Option<NonZeroU32>,
    /// The installed shared-runtime thread total; `None` until installed.
    threads: Option<NonZeroU32>,
    /// Whether a generation (a Client or Server start, or a sink-free run)
    /// already began.
    generation_started: bool,
}

impl BudgetState {
    const UNINSTALLED: Self = Self {
        budget: None,
        unbudgeted_server: false,
        streams: None,
        threads: None,
        generation_started: false,
    };

    fn lock() -> std::sync::MutexGuard<'static, Self> {
        PROGRAM_BUDGET
            .get_or_init(|| Mutex::new(Self::UNINSTALLED))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

static PROGRAM_BUDGET: OnceLock<Mutex<BudgetState>> = OnceLock::new();

/// Test-only seam for deterministic serialization of the singleton critical sections: runs `f`
/// while the singleton budget mutex is held, so a concurrent [`ProgramBudget::install`]
/// provably cannot complete until `f` returns. The test then observes a mark before
/// releasing the lock, pinning the "mark wins" interleaving that the barrier-based race
/// test cannot. No global hook state is added: the guard never leaves this module.
#[cfg(test)]
pub(crate) mod budget_test_hooks {
    /// The locked singleton state; only the mark operation is exposed.
    pub(crate) struct LockedBudgetState {
        guard: std::sync::MutexGuard<'static, super::BudgetState>,
    }

    impl LockedBudgetState {
        /// Reproduces the uncapped-build mark on an already-held singleton state.
        pub(crate) fn mark_unbudgeted_server(&mut self) {
            assert!(
                super::ProgramBudget::for_new_server_locked(&mut self.guard).is_none(),
                "no budget is installed before the mark"
            );
        }
    }

    pub(crate) fn lock<R>(f: impl FnOnce(&mut LockedBudgetState) -> R) -> R {
        let guard = super::BudgetState::lock();
        f(&mut LockedBudgetState { guard })
    }

    /// `true` exactly when the singleton budget mutex can be locked right now: the test's
    /// installer thread reports `false` while the main thread holds the lock through
    /// [`lock`], proving the blockage without any timed wait. Poisoning is not occupancy:
    /// `BudgetState::lock` recovers from poison, so only a live holder reports `false`.
    pub(crate) fn try_lock_available() -> bool {
        let probe = super::PROGRAM_BUDGET
            .get_or_init(|| super::Mutex::new(super::BudgetState::UNINSTALLED))
            .try_lock();
        !matches!(probe, Err(std::sync::TryLockError::WouldBlock))
    }

    /// `true` once any generation start (a role start or a sink-free run)
    /// claimed the startup slot.
    pub(crate) fn generation_started() -> bool {
        super::BudgetState::lock().generation_started
    }
}

impl ProgramBudget {
    /// The critical section of the uncapped-build mark on an already-held
    /// singleton state: a Server built with an installed threads-only budget
    /// (or with nothing installed) is remembered as unbudgeted.
    fn for_new_server_locked(state: &mut BudgetState) -> Option<Self> {
        if let Some(budget) = state.budget.as_ref() {
            if state.streams.is_some() {
                return Some(budget.clone());
            }
            // A threads-only budget has no stream account: the Server is uncapped and remembered.
            state.unbudgeted_server = true;
            return None;
        }
        state.unbudgeted_server = true;
        None
    }
    #[cfg(test)]
    pub(crate) fn isolated(total: Option<NonZeroU32>) -> Result<Self, BudgetError> {
        let budget = RegistryBudget::new(total.map(NonZeroU32::get)).map_err(BudgetError::from)?;
        let totals = Arc::new(Mutex::new(ProgramTotals::new(total)));
        Ok(Self { budget, total: totals })
    }
    /// Installs the totals per-field (NEITHER field on conflict; omitted inherits); atomic.
    pub fn install(totals: ProgramTotals) -> Result<Self, BudgetError> {
        let mut state = BudgetState::lock();
        if let Some(declared) = totals.threads {
            if state.threads.is_some_and(|installed| installed != declared) {
                return Err(BudgetError::ConflictingProgramThreads);
            }
            if state.threads.is_none() && state.generation_started {
                return Err(BudgetError::ProgramThreadsAfterStart);
            }
            if state.threads.is_none() && declared.get() < 4 {
                return Err(BudgetError::ProgramThreadsTooSmall);
            }
        }
        let pinned = state.streams;
        if pinned.is_some_and(|installed| totals.streams.is_some_and(|set| set != installed)) {
            return Err(BudgetError::ConflictingProgramStreams);
        }
        if pinned.is_none() && totals.streams.is_some() && state.unbudgeted_server {
            return Err(BudgetError::ProgramStreamsAfterServerBuilt);
        }
        let streams = totals.streams.or(pinned);
        let threads = totals.threads.or(state.threads);
        let threads_changed = state.threads != threads;
        if threads_changed {
            if let Some(threads) = threads {
                // Checked widening; a total that cannot address every thread
                // slot is a thread-field error, never a narrowing cast.
                let total = usize::try_from(threads.get())
                    .map_err(|_| BudgetError::ConflictingProgramThreads)?;
                if !super::runtime::configure_total_threads(total) {
                    return Err(BudgetError::ConflictingProgramThreads);
                }
            }
        }
        let registry = match state.budget.as_ref() {
            Some(existing) => existing.budget.clone(),
            None => RegistryBudget::new(streams.map(NonZeroU32::get)).map_err(BudgetError::from)?,
        };
        let total = match state.budget.as_ref() {
            Some(existing) => {
                let mut cell = existing.total.lock().unwrap_or_else(|p| p.into_inner());
                if state.streams != streams {
                    registry.set_total(streams.map(NonZeroU32::get)).map_err(BudgetError::from)?;
                }
                *cell = ProgramTotals { streams, threads };
                Arc::clone(&existing.total)
            }
            None => Arc::new(Mutex::new(ProgramTotals { streams, threads })),
        };
        let handle = Self { budget: registry, total };
        state.budget = Some(handle.clone());
        state.streams = streams;
        state.threads = threads;
        Ok(handle)
    }

    /// Atomically claims a generation start: `false` when a thread total is
    /// already installed. A sink-free `Server::run` refuses then, typed; a
    /// managed `start` may still serve through the sized generation.
    pub(crate) fn claim_generation_start() -> bool {
        let mut state = BudgetState::lock();
        if state.threads.is_some() {
            return false;
        }
        state.generation_started = true;
        true
    }
    /// Whether this handle's totals carry a stream account.
    pub(crate) fn has_stream_account(&self) -> bool {
        self.total.lock().unwrap_or_else(|p| p.into_inner()).streams.is_some()
    }
    /// Test-only oracle: the current charge count of one registered key's account, exactly
    /// as the budget registry reports it. Used by the dispatch fixtures to observe real
    /// charges through the SAME [`ProgramBudget`] handle a real Server fixture registers with.
    #[cfg(test)]
    pub(crate) fn charges(&self, key: [u8; 32]) -> Option<u32> {
        self.budget.charges(key)
    }
}

/// Whether the process singleton carries an installed stream total.
pub(crate) fn installed_streams_present() -> bool {
    BudgetState::lock().streams.is_some()
}

/// The builder's pre-install preflight: rejects a zero weight and a slowdown
/// with no stream account BEFORE [`ProgramBudget::install`] can mutate the
/// singleton totals, so a refused build never installs or marks anything.
/// The stream-account question considers the explicit handle's own totals,
/// the builder's proposed totals, and the currently installed totals.
pub(crate) fn preflight_builder_budget(
    explicit: Option<&(ProgramBudget, u32)>,
    slow: Option<(NonZeroU32, NonZeroU64)>,
    totals: Option<&ProgramTotals>,
) -> Result<(), BudgetError> {
    if explicit.as_ref().is_some_and(|(_, weight)| *weight == 0) {
        return Err(BudgetError::ZeroWeight);
    }
    if slow.is_some() {
        let streams_known = match explicit {
            Some((handle, _)) => handle.has_stream_account(),
            None => {
                totals.is_some_and(|t| t.streams.is_some()) || installed_streams_present()
            }
        };
        if !streams_known {
            return Err(BudgetError::SlowPolicyNeedsBudget);
        }
    }
    Ok(())
}

/// The one attachment point for a Server's process budget: resolves the
/// explicit builder handle (or the installed budget), registers the identity
/// at `weight`, applies the optional slowdown, and marks an uncapped build.
///
/// Every earlier validation must already have passed when this runs: the
/// uncapped mark and the streams observation share one critical section, so
/// a concurrent stream install either lands BEFORE the observation (the
/// Server registers gated) or is refused AFTER the mark — the stale
/// "uncapped Server plus merged streams" outcome cannot happen. A zero
/// weight or a slowdown with no stream account fails BEFORE any mark, so a
/// refused build never poisons a later install. A build whose handle is not
/// the process-installed budget marks nothing.
pub(crate) fn attach_budget(
    explicit: Option<(ProgramBudget, u32)>,
    slow: Option<(NonZeroU32, NonZeroU64)>,
    key: &PeerKey,
) -> Result<Option<ServerBudget>, BudgetError> {
    if explicit.as_ref().is_some_and(|(_, weight)| *weight == 0) {
        return Err(BudgetError::ZeroWeight);
    }
    let mut state = BudgetState::lock();
    let (handle, weight) = match explicit {
        Some((handle, weight)) => (Some(handle), weight),
        None => (state.budget.clone(), 1),
    };
    let process_installed = handle.as_ref().is_some_and(|h| {
        state.budget.as_ref().is_some_and(|b| Arc::ptr_eq(&b.total, &h.total))
    });
    let streams = handle
        .as_ref()
        .and_then(|h| h.total.lock().unwrap_or_else(|p| p.into_inner()).streams);
    if streams.is_none() {
        // Uncapped build: a slowdown would serve unpaced; refuse WITHOUT
        // marking, so the refused build leaves no trace.
        if slow.is_some() {
            return Err(BudgetError::SlowPolicyNeedsBudget);
        }
        if handle.is_none() || process_installed {
            state.unbudgeted_server = true;
        }
        return Ok(None);
    }
    let handle = handle.expect("a stream account exists");
    let registered = ServerBudget::register_locked(&handle, key, weight, &mut state)?
        .expect("the stream total is present");
    let registered = match slow {
        Some((soft, rate)) => registered.with_slow_policy(soft, rate),
        None => registered,
    };
    Ok(Some(registered))
}

/// The single attachment point for the process budget of a configuration-loaded Server. Reconciles
/// the file's explicit `program_streams` with the installed program budget, refuses
/// `program_threads`, and registers the identity under the configured `weight`. Used by
/// [`super::Server::from_config`] (and therefore every `from_config_file*`) and exposed publicly by
/// [`crate::startup::attach_server_budget`].
///
/// - An explicit `program_streams` installs its total via
///   [`ProgramBudget::install`]: an equal total shares the installed handle,
///   a conflicting one fails with [`BudgetError::ConflictingProgramStreams`].
/// - An omitted `program_streams` inherits the currently installed budget;
///   with neither an install nor a declaration the Server stays uncapped.
/// - A configured `program_threads` is refused with
///   [`BudgetError::ProgramThreadsRefused`] before anything is installed.
/// - A configured `soft_streams`/`slow_bytes_per_second` pair rides on the registration
///   (`ServerBudget::with_slow_policy`); without an account it fails with
///   [`BudgetError::SlowPolicyNeedsBudget`] before anything is marked.
pub(crate) fn attach_config_budget(
    config: &ServerConfig,
    identity: &Identity,
) -> Result<Option<ServerBudget>, SdkError> {
    if config.program_threads().is_some() {
        return Err(SdkError::Budget(BudgetError::ProgramThreadsRefused));
    }
    let slow = match (config.soft_streams(), config.slow_bytes_per_second()) {
        (Some(soft), Some(rate)) => Some((soft, rate)),
        (None, None) => None,
        // Unreachable through the parser, which refuses a lone field.
        _ => return Err(SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)),
    };
    let explicit = match config.program_streams() {
        Some(streams) => Some(
            ProgramBudget::install(ProgramTotals::new(Some(streams))).map_err(SdkError::Budget)?,
        ),
        // No declaration: `attach_budget` inherits the installed budget, if any.
        None => None,
    };
    let weight = config.weight().get();
    attach_budget(explicit.map(|budget| (budget, weight)), slow, &PeerKey::of(identity))
        .map_err(SdkError::Budget)
}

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
    /// Registers the identity under `weight` on `budget`'s registry. Marks
    /// NO singleton state: the uncapped-build mark belongs to
    /// [`attach_budget`], where it is atomic with the streams observation.
    pub(crate) fn register(
        budget: &ProgramBudget,
        key: &PeerKey,
        weight: u32,
    ) -> Result<Option<Self>, BudgetError> {
        let mut state = BudgetState::lock();
        Self::register_locked(budget, key, weight, &mut state)
    }

    /// The critical section of [`ServerBudget::register`] on an already-held
    /// singleton state, so [`attach_budget`] can keep registration, the
    /// streams observation and the uncapped mark serialized with installs.
    pub(crate) fn register_locked(
        budget: &ProgramBudget,
        key: &PeerKey,
        weight: u32,
        _state: &mut BudgetState,
    ) -> Result<Option<Self>, BudgetError> {
        if weight == 0 {
            return Err(BudgetError::ZeroWeight);
        }
        let total = budget.total.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if total.streams.is_none() {
            return Ok(None);
        }
        let registration =
            budget.budget.register(*key.as_bytes(), weight).map_err(BudgetError::from)?;
        Ok(Some(Self { budget: budget.budget.clone(), key: *key, registration, slow: None }))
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
        self.activate_for_role().map(|activation| ServerActivation { _activation: activation })
    }

    /// Role-internal activation returning the raw network guard, so the
    /// composed role can hold [`Activation`] directly.
    pub(crate) fn activate_for_role(&self) -> Result<Activation, BudgetError> {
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
