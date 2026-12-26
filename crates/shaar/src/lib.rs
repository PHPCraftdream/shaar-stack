#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stderr))]
//! Identity, startup configuration and bounded native endpoints for Sha'ar Stack.

// The guide example is compiled as part of the crate and names it `shaar`, as a user would.
extern crate self as shaar;

pub mod config;
pub mod identity;
mod native_discovery;
pub mod network;
mod path;
pub mod startup;

pub use identity::Identity;
pub use network::{
    DEFAULT_MAX_FRAME, FrameError, FrameReader, FrameWriter, Framed, SendStart, ServiceStream,
};
pub use startup::facade::{
    AccessError, AddressError, AddressId, AddressInfo, AddressRegistry, AllowList, AllowListError,
    BudgetError, Client, ClientBuilder, Contact, ContactProgress, ContactState, ControlError,
    DEFAULT_LIVE_LIMIT, Domain, GroupFailure, GroupStatus, Grouping, HARD_LIVE_LIMIT,
    HARD_PEER_LIMIT, Handler, JournalSeal, KeyAccess, KeyError, KeyRotationProof, LogSink,
    MAX_PEERS, Network, NetworkSpec, OpenedStream, Peer, PeerError, PeerKey, PeerTarget, PlanError,
    ProgramBudget, ProgramTotals, PublicationFailure, RotationBounds, RotationConfirm,
    RotationError, RotationFailure, RotationGroup, RotationHost, RotationNotice, RotationOffer,
    RotationOfferError, RotationPhase, RotationPlan, RotationRequest, RotationStage,
    RotationStatus, RotationTarget, RotationView, Rotator, RotatorError, RunningClient,
    RunningServer, SdkError, Server, ServerBudget, ServerBuilder, ServerControl, ServerEvent,
    Service, ServingState, SessionClose, ShareCodeError, Signature, StreamPath, TargetFailure,
    TargetRequest, TargetServer, VerifiedRotation, plan_rotation,
};
#[doc(hidden)]
pub use startup::facade::{AllowAction, allowlist_command};

/// Opt-in denial diagnostics: records refusal events between watched peers so a
/// failing assertion can carry them. No output is ever printed; the events are
/// only shown when the caller formats a [`ProbeGuard`] into a failing message.
#[cfg(any(feature = "peer-probe", test))]
pub mod refusal_probe {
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
}
