//! Test-only seam (leaf DNS-A3): the ONLY production-path delta permitted
//! for the cold-start evidence campaign. Under `cfg(test)` it can substitute
//! an owned witness resolver for the process-wide catalog resolver and remap
//! exactly the one accepted public-shaped answer to the campaign's loopback
//! DHT socket. None of this exists in non-test builds; production loopback
//! and special-use answer rejection is untouched and is proven unchanged by
//! the seam-absent regression in the secure transport tests.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use super::BootstrapDnsFailure;
use crate::startup::preflight::secure::VerifiedResolver;

/// One shared seam state; only the A3 campaign and its assertions touch
/// it, and an empty state behaves exactly like the production path.
struct State {
    resolver: Mutex<Option<Arc<VerifiedResolver>>>,
    remaps: Mutex<Vec<(Ipv4Addr, Ipv4Addr)>>,
    applications: AtomicU32,
    system_lookups: AtomicU32,
    /// The bootstrap names the installed witness resolver may answer;
    /// every other name fails closed while a resolver is installed.
    names: Mutex<Vec<String>>,
    /// Held for the whole lifetime of a [`ScopeGuard`]: serializes A3
    /// seam consumers so the reset on drop cannot race an install.
    serial: Mutex<()>,
}

fn state() -> &'static State {
    static STATE: OnceLock<State> = OnceLock::new();
    STATE.get_or_init(|| State {
        resolver: Mutex::new(None),
        remaps: Mutex::new(Vec::new()),
        applications: AtomicU32::new(0),
        system_lookups: AtomicU32::new(0),
        names: Mutex::new(Vec::new()),
        serial: Mutex::new(()),
    })
}

/// RAII scope over the A3 seam (cfg(test) only): acquiring it takes the
/// process-wide serial lock, so two A3 seam consumers can never overlap,
/// and dropping it resets the installed resolver, the remap table, the
/// remap counter, the system-lookup spy, and every registered bootstrap
/// name — no seam state outlives its owning scope and no later test can
/// inherit witness roots or remaps. The guard owns only a `'static` lock
/// handle, so it survives an awaited async body without any `Send`
/// requirement on that body (the campaign futures are `block_on`-driven).
pub(crate) struct ScopeGuard {
    _serial: MutexGuard<'static, ()>,
}

impl ScopeGuard {
    /// Acquire the exclusive A3 seam scope; blocks while another scope
    /// is alive. Panic poison is tolerated (the lock is a plain flag).
    pub(crate) fn acquire() -> ScopeGuard {
        ScopeGuard {
            _serial: state()
                .serial
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        }
    }
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        let seam = state();
        *seam.resolver.lock().expect("seam resolver lock") = None;
        seam.remaps.lock().expect("seam remap lock").clear();
        seam.names.lock().expect("seam name lock").clear();
        seam.applications.store(0, Ordering::SeqCst);
        seam.system_lookups.store(0, Ordering::SeqCst);
    }
}

/// Installs the campaign witness resolver, replacing any previous one.
pub(crate) fn install_resolver(resolver: VerifiedResolver) {
    *state().resolver.lock().expect("seam resolver lock") = Some(Arc::new(resolver));
}

/// Registers one bootstrap name the installed witness resolver is
/// allowed to answer; registered per cold sample and cleared when the
/// owning [`ScopeGuard`] scope ends.
pub(crate) fn register_bootstrap_name(name: String) {
    state().names.lock().expect("seam name lock").push(name);
}

/// The seam-aware verified answer: while a witness resolver is installed
/// the seam is exact-name scoped — a registered bootstrap name resolves
/// through the witnesses, ANY other name fails closed (`NoQuorum`) and
/// never reaches the embedded production resolver or performs a live
/// attempt. With no resolver installed the seam is identity and the
/// production resolver behavior is unchanged.
pub(crate) fn answer<'a>(
    fallback: &'a VerifiedResolver,
    name: &'a str,
) -> Pin<Box<dyn Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>> + 'a>> {
    let witness = state().resolver.lock().expect("seam resolver lock").clone();
    let registered = witness.is_some()
        && state()
            .names
            .lock()
            .expect("seam name lock")
            .iter()
            .any(|known| known == name);
    Box::pin(async move {
        let answer = match &witness {
            Some(resolver) if registered => resolver.resolve(name).await,
            // Fail closed: an unregistered name is never resolved
            // through the production catalog under the seam.
            Some(_) => Err(BootstrapDnsFailure::NoQuorum),
            None => fallback.resolve(name).await,
        };
        answer.map(apply)
    })
}

/// Remaps an accepted address only when the campaign installed an entry
/// for exactly that address; identity otherwise. Counts every applied
/// remap so the campaign can assert exactly one per cold sample.
pub(crate) fn apply(address: Ipv4Addr) -> Ipv4Addr {
    let remaps = state().remaps.lock().expect("seam remap lock");
    match remaps.iter().find(|(from, _)| *from == address) {
        Some((_, to)) => {
            state().applications.fetch_add(1, Ordering::SeqCst);
            *to
        }
        None => address,
    }
}

/// Installs (or replaces) one remap entry for the accepted answer
/// address; `to` is the loopback DHT socket address of the sample.
pub(crate) fn install_remap(from: Ipv4Addr, to: SocketAddrV4) {
    let mut remaps = state().remaps.lock().expect("seam remap lock");
    let target = *to.ip();
    if let Some(entry) = remaps.iter_mut().find(|(key, _)| *key == from) {
        entry.1 = target;
    } else {
        remaps.push((from, target));
    }
}

/// Forgets one remap entry (used by the identity regression).
pub(crate) fn forget_remap(from: Ipv4Addr) {
    state()
        .remaps
        .lock()
        .expect("seam remap lock")
        .retain(|(key, _)| *key != from);
}

/// How many remaps were applied so far.
pub(crate) fn applications() -> u32 {
    state().applications.load(Ordering::SeqCst)
}

/// Seam cache oracle (test-only): the installed witness resolver's own
/// `cached_entry` view for `name` — `None` with no resolver installed.
/// The traffic checks alone cannot distinguish an agreed answer that was
/// cached from a fallback answer that leaked into the cache.
pub(crate) fn cached_entry(name: &str) -> Option<(Ipv4Addr, i128)> {
    let witness = state().resolver.lock().expect("seam resolver lock").clone();
    witness.and_then(|resolver| resolver.cached_entry(name))
}

/// Seam spy: notes one system lookup attempted by the production path.
pub(crate) fn note_system_lookup() {
    state().system_lookups.fetch_add(1, Ordering::SeqCst);
}

/// How many system lookups the production path attempted so far.
pub(crate) fn system_lookups() -> u32 {
    state().system_lookups.load(Ordering::SeqCst)
}
