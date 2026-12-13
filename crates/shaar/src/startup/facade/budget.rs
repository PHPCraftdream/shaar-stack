//! The program-wide budget: process totals, the singleton installer state,
//! and the budget registrations a Server attaches to.
//!
//! [`ProgramBudget::install`] reconciles the declared [`ProgramTotals`]
//! fields independently and atomically under one singleton mutex; the same
//! mutex serializes the uncapped-build mark with a stream install, so a
//! built uncapped Server and a late stream total can never interleave. The
//! builder and configuration attachments run ONE two-phase transaction on
//! that mutex: everything fallible is validated without persistent mutation
//! (including read-only registry weight/seal compatibility probes), then the
//! totals and the registration commit together — a refused build (a slowdown
//! with no account, a zero weight, a conflicting weight) leaves no trace.
//! An INSTALL-ONLY transaction commits totals alone: no identity, no
//! registration, no uncapped mark.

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
        Self {
            streams,
            threads: None,
        }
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
/// mark of [`attach_builder_budget`] cannot interleave.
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
    /// (or with nothing installed) is remembered as unbudgeted. Test-only:
    /// the production attachment marks through `commit_install_and_attach`,
    /// and the race hook below is the only other caller.
    #[cfg(test)]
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
        Ok(Self {
            budget,
            total: totals,
        })
    }
    /// Installs the totals per-field (NEITHER field on conflict; omitted
    /// inherits) through the shared transactional commit; atomic.
    pub fn install(totals: ProgramTotals) -> Result<Self, BudgetError> {
        let mut state = BudgetState::lock();
        let (handle, _) = commit_install_and_attach(&mut state, None, None, Some(totals), 1, None)?;
        Ok(handle.expect("an install always resolves the process budget"))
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
        self.total
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .streams
            .is_some()
    }
    /// Test-only oracle: the current charge count of one registered key's account, exactly
    /// as the budget registry reports it. Used by the dispatch fixtures to observe real
    /// charges through the SAME [`ProgramBudget`] handle a real Server fixture registers with.
    #[cfg(test)]
    pub(crate) fn charges(&self, key: [u8; 32]) -> Option<u32> {
        self.budget.charges(key)
    }
}

/// The one transactional attachment point for the process budget of a
/// builder-built Server: validates EVERYTHING fallible without persistent
/// mutation — the declared fields against the installed totals, the checked
/// thread conversion, the runtime total compatibility, the registry seal and
/// weight compatibility, a zero weight, and a slowdown with no stream
/// account — then commits the totals and the registration together under
/// the budget singleton mutex. Any failure returns before the commit, and
/// every commit step that can still fail either mutates nothing (the
/// registry refuses conflicting work before writing) or is rolled back
/// before the locks are released, so a refused build installs nothing.
pub(crate) fn attach_builder_budget(
    explicit: Option<(ProgramBudget, u32)>,
    slow: Option<(NonZeroU32, NonZeroU64)>,
    totals: Option<ProgramTotals>,
    weight: u32,
    key: &PeerKey,
) -> Result<Option<ServerBudget>, BudgetError> {
    let mut state = BudgetState::lock();
    let (_, registered) =
        commit_install_and_attach(&mut state, explicit, slow, totals, weight, Some(key))?;
    Ok(registered)
}

/// The shared critical section of [`ProgramBudget::install`] and
/// [`attach_builder_budget`]: validate, then commit, on one already-held
/// singleton state. Private (it takes the private [`BudgetState`]), so no
/// `pub(crate)` signature exposes the internal state.
///
/// Two-phase shape: the whole validation phase is read-only (it even probes
/// the registry's weight compatibility and seal state without reserving),
/// and the commit phase is ordered so every still-fallible step either
/// writes nothing on refusal (the registry's `set_total`/`register`) or is
/// rolled back before the locks release (the runtime total's defensive
/// refusal reverts the registry total; a discarded [`ServerBudget`] returns
/// its reservation on drop).
///
/// Lock order: `BudgetState` -> totals cell -> registry, shared with
/// [`ServerBudget::activate_for_role`], which seals the registry only under
/// the singleton lock — so no activation can interleave a seal between this
/// transaction's `set_total` and its rollback, and no registry operation
/// ever takes `BudgetState` back (no inversion).
///
/// `weight` is the registration weight of a NON-explicit attachment (the
/// builder default or the configured `weight`; ignored when `explicit`
/// carries its own). `key: None` marks an install-only transaction: no
/// registration, no uncapped-build mark (an install is not a Server build).
fn commit_install_and_attach(
    state: &mut BudgetState,
    explicit: Option<(ProgramBudget, u32)>,
    slow: Option<(NonZeroU32, NonZeroU64)>,
    totals: Option<ProgramTotals>,
    weight: u32,
    key: Option<&PeerKey>,
) -> Result<(Option<ProgramBudget>, Option<ServerBudget>), BudgetError> {
    // ---- validation phase: no persistent mutation ----
    if explicit.as_ref().is_some_and(|(_, weight)| *weight == 0) || weight == 0 {
        return Err(BudgetError::ZeroWeight);
    }
    if let Some(declared) = totals.and_then(|totals| totals.threads) {
        if state.threads.is_some_and(|installed| installed != declared) {
            return Err(BudgetError::ConflictingProgramThreads);
        }
        if state.threads.is_none() && state.generation_started {
            return Err(BudgetError::ProgramThreadsAfterStart);
        }
        if state.threads.is_none() && declared.get() < 4 {
            return Err(BudgetError::ProgramThreadsTooSmall);
        }
        // Checked widening; a total that cannot address every thread slot is
        // a thread-field error, never a narrowing cast.
        if usize::try_from(declared.get()).is_err() {
            return Err(BudgetError::ConflictingProgramThreads);
        }
    }
    let pinned = state.streams;
    if pinned.is_some_and(|installed| {
        totals.is_some_and(|totals| totals.streams.is_some_and(|set| set != installed))
    }) {
        return Err(BudgetError::ConflictingProgramStreams);
    }
    if pinned.is_none()
        && totals.is_some_and(|totals| totals.streams.is_some())
        && state.unbudgeted_server
    {
        return Err(BudgetError::ProgramStreamsAfterServerBuilt);
    }
    // A planned stream-total change must respect a sealed registry: probe
    // the seal BEFORE any mutation (a sealed `set_total` would refuse anyway,
    // but the refusal belongs to validation).
    if pinned.is_none() && totals.is_some_and(|totals| totals.streams.is_some()) {
        if let Some(existing) = state.budget.as_ref() {
            if state.streams != totals.and_then(|totals| totals.streams)
                && existing.budget.is_sealed()
            {
                return Err(BudgetError::from(RegistryBudgetError::InvalidTotal));
            }
        }
    }
    let streams = totals.and_then(|totals| totals.streams).or(pinned);
    let threads = totals.and_then(|totals| totals.threads).or(state.threads);
    let (handle, weight, explicit_given) = match explicit {
        Some((handle, weight)) => (Some(handle), weight, true),
        None => (state.budget.clone(), weight, false),
    };
    let process_installed = handle.as_ref().is_some_and(|process| {
        state
            .budget
            .as_ref()
            .is_some_and(|b| Arc::ptr_eq(&b.total, &process.total))
    });
    if slow.is_some() {
        let known = if explicit_given {
            handle
                .as_ref()
                .is_some_and(ProgramBudget::has_stream_account)
        } else {
            streams.is_some()
        };
        if !known {
            return Err(BudgetError::SlowPolicyNeedsBudget);
        }
    }
    // The uncapped-build observation, from the PLANNED cap of the
    // registration target under this transaction: a handle that shares the
    // process budget (an inherited handle, or an explicit CLONE of it) sees
    // the transaction's final stream total — including a totals-declared
    // merge into a currently threads-only budget — never the stale totals
    // cell. Only a genuinely isolated explicit handle keeps its own
    // cell's account.
    let capped = match handle.as_ref() {
        Some(handle) if explicit_given && !process_installed => handle.has_stream_account(),
        _ => streams.is_some(),
    };
    let process = match state.budget.as_ref() {
        Some(existing) => ProgramBudget {
            budget: existing.budget.clone(),
            total: Arc::clone(&existing.total),
        },
        // A fresh registry for a fresh install; `Some(0)` totals are
        // unreachable (the fields are `NonZeroU32`).
        None => ProgramBudget {
            budget: RegistryBudget::new(streams.map(NonZeroU32::get)).map_err(BudgetError::from)?,
            total: Arc::new(Mutex::new(ProgramTotals::new(streams))),
        },
    };
    // An INSTALL-ONLY transaction (`key.is_none()`): no identity to register,
    // not a Server build, so the uncapped-build mark must not fire. A
    // streams-total install (including a merge into a threads-only budget) is
    // capped, so it MUST take this branch, not the identity requirement below.
    // The fresh registry already holds the new total; only a PRE-EXISTING
    // registry needs the raise.
    if capped && key.is_none() {
        if state.budget.is_some() && state.streams != streams {
            process
                .budget
                .set_total(streams.map(NonZeroU32::get))
                .map_err(BudgetError::from)?;
        }
        finalize_totals(state, &process, streams, threads, totals.is_some())?;
        return Ok((Some(process), None));
    }
    if !capped {
        // Only a real attachment (an identity key present) marks: an install is not a Server build.
        if key.is_some() && (handle.is_none() || process_installed) {
            state.unbudgeted_server = true;
        }
        if streams.is_some() || totals.is_some() || state.budget.is_some() {
            finalize_totals(state, &process, streams, threads, totals.is_some())?;
            return Ok((Some(process), None));
        }
        // A pure uncapped attach with nothing installed: no registry, mark only.
        return Ok((handle, None));
    }
    let key = key.expect("a capped build always carries its identity key");
    let target = if explicit_given {
        handle.expect("an explicit capped build resolves its handle")
    } else {
        process.clone()
    };
    // Weight-compatibility probe BEFORE any mutation: read-only mirror of
    // the registry's refusal rules, so `ConflictingWeight` cannot leave the
    // proposed totals committed.
    target
        .budget
        .check_registration(*key.as_bytes(), weight)
        .map_err(BudgetError::from)?;
    let registered = ServerBudget::register_on(&target, key, weight, capped)?
        .expect("the planned cap exists, so the registration is live");
    let registered = match slow {
        Some((soft, rate)) => registered.with_slow_policy(soft, rate),
        None => registered,
    };
    // Raise the registry total AFTER the (probed) registration: both steps
    // refuse before writing, so a failure here leaves nothing behind — a
    // discarded registration handle returns its reservation on drop.
    if state.streams != streams {
        process
            .budget
            .set_total(streams.map(NonZeroU32::get))
            .map_err(BudgetError::from)?;
    }
    finalize_totals(state, &process, streams, threads, totals.is_some())?;
    Ok((Some(process), Some(registered)))
}

/// The totals commit, after every fallible step has either succeeded or left
/// nothing behind: the registry total already holds the final value, the
/// registration handle (if any) is held by the caller, so the only remaining
/// mutation is the runtime total — which can only refuse, and whose
/// defensive refusal rolls the registry total back — and the singleton
/// publication. Called only from [`commit_install_and_attach`] under the
/// singleton lock.
fn finalize_totals(
    state: &mut BudgetState,
    process: &ProgramBudget,
    streams: Option<NonZeroU32>,
    threads: Option<NonZeroU32>,
    installing: bool,
) -> Result<(), BudgetError> {
    if state.threads != threads {
        let configured = match threads.map(|threads| usize::try_from(threads.get())) {
            Some(Ok(total)) => super::runtime::configure_total_threads(total),
            Some(Err(_)) => false,
            None => true,
        };
        if !configured {
            // Defensive: the runtime refused a competing value validation
            // could not see. Roll the registry total back (it cannot be
            // sealed here: no activation happened) and refuse.
            process
                .budget
                .set_total(state.streams.map(NonZeroU32::get))
                .map_err(BudgetError::from)?;
            return Err(BudgetError::ConflictingProgramThreads);
        }
    }
    let mut cell = process.total.lock().unwrap_or_else(|p| p.into_inner());
    *cell = ProgramTotals { streams, threads };
    drop(cell);
    if installing {
        state.budget = Some(process.clone());
    }
    state.streams = streams;
    state.threads = threads;
    Ok(())
}

/// The single attachment point for the process budget of a configuration-loaded Server.
/// Reconciles the file's explicit `program_streams` with the installed program budget, refuses
/// `program_threads`, and registers the identity under the configured `weight` — all through
/// the ONE transactional commit, so a refused attachment installs neither totals field nor
/// registration. Used by [`super::Server::from_config`] (and therefore every `from_config_file*`)
/// and exposed publicly by [`crate::startup::attach_server_budget`].
///
/// - An explicit `program_streams` installs its total in the same commit as the registration:
///   an equal total shares the installed handle, a conflicting one fails with
///   [`BudgetError::ConflictingProgramStreams`] before anything is written.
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
    let totals = config
        .program_streams()
        .map(|streams| ProgramTotals::new(Some(streams)));
    // The configured `weight` rides on the shared transaction: a duplicate
    // identity re-registering under a different weight is refused typed.
    attach_builder_budget(
        None,
        slow,
        totals,
        config.weight().get(),
        &PeerKey::of(identity),
    )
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
    /// Private, so no `pub(crate)`
    /// signature exposes the private singleton state.
    fn register_on(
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
