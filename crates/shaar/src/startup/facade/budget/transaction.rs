//! The process-budget attachment transaction: the builder and configuration
//! attachment points and their shared two-phase commit on the singleton state.

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{Arc, Mutex};

use super::{BudgetError, BudgetState, ProgramBudget, ProgramTotals, ServerBudget};
use crate::config::ServerConfig;
use crate::identity::{Identity, PeerKey};
use crate::network::{RegistryBudget, RegistryBudgetError};
use crate::startup::facade::SdkError;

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
    let (_, registered) = commit_install_and_attach(
        &mut state,
        explicit,
        slow,
        totals,
        weight,
        Some(key),
        false,
        None,
    )?;
    Ok(registered)
}

/// The shared critical section of [`ProgramBudget::install`] and
/// [`attach_builder_budget`]: validate, then commit, on one already-held
/// singleton state.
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
/// `client_weight` is the EXPLICITLY installed Client-class weight of an
/// install carrying one; it is applied (and its static published) only
/// inside the validated runtime install, never staged before it.
#[allow(clippy::too_many_arguments)]
pub(super) fn commit_install_and_attach(
    state: &mut BudgetState,
    explicit: Option<(ProgramBudget, u32)>,
    slow: Option<(NonZeroU32, NonZeroU64)>,
    totals: Option<ProgramTotals>,
    weight: u32,
    key: Option<&PeerKey>,
    client_weight_changed: bool,
    client_weight: Option<NonZeroU32>,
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
    if pinned.is_none()
        && totals.is_some_and(|totals| totals.streams.is_some())
        && let Some(existing) = state.budget.as_ref()
        && state.streams != totals.and_then(|totals| totals.streams)
        && existing.budget.is_sealed()
    {
        return Err(BudgetError::from(RegistryBudgetError::InvalidTotal));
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
    // The slowdown needs a stream account under the PLANNED cap, not a
    // stale one: an explicit handle that shares the process registry sees
    // the transaction's resolved stream total (`streams`, which already
    // merges the declared totals with the pinned state), because the totals
    // added in THIS transaction create the account the policy will ride on.
    // Only a genuinely isolated explicit handle validates its own totals
    // cell's account.
    if slow.is_some() {
        let known = if explicit_given && process_installed {
            streams.is_some()
        } else if explicit_given {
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
        finalize_totals(
            state,
            &process,
            streams,
            threads,
            totals.is_some(),
            client_weight_changed,
            client_weight,
        )?;
        return Ok((Some(process), None));
    }
    if !capped {
        // Only a real attachment (an identity key present) marks: an install is not a Server build.
        if key.is_some() && (handle.is_none() || process_installed) {
            state.unbudgeted_server = true;
        }
        if streams.is_some() || totals.is_some() || state.budget.is_some() {
            finalize_totals(
                state,
                &process,
                streams,
                threads,
                totals.is_some(),
                client_weight_changed,
                client_weight,
            )?;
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
    finalize_totals(
        state,
        &process,
        streams,
        threads,
        totals.is_some(),
        client_weight_changed,
        client_weight,
    )?;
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
    client_weight_changed: bool,
    client_weight: Option<NonZeroU32>,
) -> Result<(), BudgetError> {
    if state.threads != threads || client_weight_changed {
        let configured = match threads.map(|threads| usize::try_from(threads.get())) {
            Some(Ok(total)) => super::super::runtime::configure_total_threads(total, client_weight),
            Some(Err(_)) => Err(BudgetError::ConflictingProgramThreads),
            None => match client_weight {
                Some(weight) => super::super::runtime::install_client_weight(weight),
                None => Ok(()),
            },
        };
        if let Err(error) = configured {
            // Defensive: the runtime refused a competing value validation
            // could not see (typed: a conflicting thread total OR a
            // conflicting already-created Client weight — never translated).
            // Roll the registry total back (it cannot be sealed here: no
            // activation happened) and propagate the refusal; the weight was
            // never staged, so neither totals nor weight moved.
            process
                .budget
                .set_total(state.streams.map(NonZeroU32::get))
                .map_err(BudgetError::from)?;
            return Err(error);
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

/// The refusing attachment point for the process budget of a
/// configuration-loaded Server. Reconciles the file's explicit `program_streams`
/// with the installed program budget, refuses `program_threads`, and registers
/// the identity under the configured `weight` — all through the ONE transactional
/// commit, so a refused attachment installs neither totals field nor
/// registration. Used by [`crate::startup::attach_server_budget`] (and therefore
/// `ServerRole::new`) — the SDK facade uses [`attach_sdk_config_budget`], which
/// shares this implementation but accepts `program_threads`.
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
    attach_config_totals(config, identity)
}

/// The SDK attachment point behind [`super::super::Server::from_config`] (and
/// therefore every `from_config_file*`): the same ONE transactional commit and
/// the same reconciliation, registration and slowdown rules as
/// [`attach_config_budget`], but a configured `program_threads` is ACCEPTED and
/// rides in the same totals as `program_streams` — the runtime total, equal
/// sharing, conflict, too-small and after-start refusals all come from the
/// shared [`attach_builder_budget`] transaction, never from a second policy.
pub(crate) fn attach_sdk_config_budget(
    config: &ServerConfig,
    identity: &Identity,
) -> Result<Option<ServerBudget>, SdkError> {
    attach_config_totals(config, identity)
}

/// The shared configuration attachment body: forms the `ProgramTotals` from
/// BOTH configured budget fields whenever either is present (the transaction
/// reconciles each field independently), resolves the slowdown pair, and runs
/// the one builder transaction with the configured weight.
fn attach_config_totals(
    config: &ServerConfig,
    identity: &Identity,
) -> Result<Option<ServerBudget>, SdkError> {
    let slow = match (config.soft_streams(), config.slow_bytes_per_second()) {
        (Some(soft), Some(rate)) => Some((soft, rate)),
        (None, None) => None,
        // Unreachable through the parser, which refuses a lone field.
        _ => return Err(SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)),
    };
    let streams = config.program_streams();
    let threads = config.program_threads();
    let totals = if streams.is_some() || threads.is_some() {
        Some(ProgramTotals { streams, threads })
    } else {
        None
    };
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
