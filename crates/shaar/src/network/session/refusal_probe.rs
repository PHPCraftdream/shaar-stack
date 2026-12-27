//! Opt-in denial diagnostics: records refusal events between watched peers so a
//! failing assertion can carry them. No output is ever printed; the events are
//! only shown when the caller formats a [`ProbeGuard`] into a failing message.

use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};

use crate::PeerKey;

/// At most this many events are kept per watched pair; the oldest drops first.
const MAX_EVENTS: usize = 32;
/// At most this many watchers are registered at once; the oldest drops first.
const MAX_WATCHERS: usize = 64;

struct Registration {
    caller: PeerKey,
    target: PeerKey,
    events: Arc<Mutex<Vec<String>>>,
}

fn registry() -> &'static Mutex<Vec<Registration>> {
    static REGISTRY: OnceLock<Mutex<Vec<Registration>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Vec::new()))
}

/// Watches one caller-target pair until dropped; [`fmt::Debug`] shows its bounded events.
pub struct ProbeGuard {
    events: Arc<Mutex<Vec<String>>>,
}

impl fmt::Debug for ProbeGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("refusal_probe")
            .field("events", &*events)
            .finish()
    }
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        let mut guards = registry().lock().unwrap_or_else(|e| e.into_inner());
        guards.retain(|r| !Arc::ptr_eq(&r.events, &self.events));
    }
}

/// Registers a watcher for refusals from `caller` to `target` until the guard drops.
pub fn watch(caller: PeerKey, target: PeerKey) -> ProbeGuard {
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut guards = registry().lock().unwrap_or_else(|e| e.into_inner());
    if guards.len() >= MAX_WATCHERS {
        guards.remove(0);
    }
    guards.push(Registration {
        caller,
        target,
        events: events.clone(),
    });
    drop(guards);
    ProbeGuard { events }
}

/// Appends one event to every watcher of this pair; bounded and silent.
pub(crate) fn record(caller: PeerKey, target: PeerKey, event: fmt::Arguments<'_>) {
    let guards = registry().lock().unwrap_or_else(|e| e.into_inner());
    for r in guards
        .iter()
        .filter(|r| r.caller == caller && r.target == target)
    {
        let mut events = r.events.lock().unwrap_or_else(|e| e.into_inner());
        if events.len() >= MAX_EVENTS {
            events.remove(0);
        }
        events.push(event.to_string());
    }
}
