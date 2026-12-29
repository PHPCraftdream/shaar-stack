//! Crate-private shared production resources for composed startup.
//!
//! The composition owns one native endpoint, one Mainline runtime, bounded
//! address publication maintenance, and the retained same-identity Ygg start.
//! A transferred native endpoint or payload pair belongs to the receiving role;
//! callers must explicitly close transferred owners before closing remaining
//! composition resources. No distributed DHT deletion is claimed.

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use iroh_base::EndpointId;
use shaar_ygg::{YggBridge, YggPump};
use tokio::sync::{mpsc, oneshot, watch};

#[cfg(test)]
use crate::native_discovery::runtime::owner::LOOKUP_BOUND;
use crate::native_discovery::runtime::owner::{ResolvedAddresses, RuntimeError, RuntimeOwner};
use crate::native_discovery::runtime::publisher::PublicationStatus;
use crate::network::signaling::ports::mapping::State;
use crate::network::signaling::spray::{self, Role};
use crate::network::{FailureKind, NetworkError, SignaledEndpoint, YggEndpoint};

use super::StartupError;
use super::ygg_start::RetainedYggStart;

mod close;
#[cfg(test)]
pub(crate) mod maintain;
#[cfg(not(test))]
mod maintain;
pub(crate) mod native;
mod outer_address;
mod start;
#[cfg(test)]
mod test_access;
#[cfg(test)]
pub(crate) use test_access::TrialWorld;

pub(crate) use maintain::held_lookup::HeldLookup;
#[cfg(test)]
pub(crate) use maintain::held_lookup::lookup_outcome;
pub(crate) use maintain::{Maintenance, PublicationControl, PublicationControlError};
// The startup facade re-export consumes this path in non-test builds, so
// the former unused-imports expectation is retired, not replaced.
pub(crate) use outer_address::OuterAddress;
#[cfg(test)]
pub(crate) use outer_address::hidden_home;
pub(crate) use start::SharedResourcesStart;
#[cfg(test)]
pub(crate) use test_access::StageControls;

pub(crate) const MAX_SNAPSHOT_ADDRESSES: usize = 4;

/// Bounded number of retained Arc-shared orphan owners per composition.
/// Beyond the bound, excess owners are released abort-only (their Drop)
/// with a recorded error, never accumulated without bound.
pub(crate) const ORPHAN_BOUND: usize = 8;

#[derive(Clone, Debug)]
pub(crate) enum Status {
    Pending,
    Admitted,
    Failed(StartupError),
    Closed,
}

pub(crate) enum OwnerRequest {
    Shutdown(oneshot::Sender<bool>),
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "Retained quiesced handoff contract")
    )]
    QuiesceNative(oneshot::Sender<bool>),
}

/// One lock over the retained resources and their in-progress closing
/// claims: extraction, claim updates and restore are single critical
/// sections, so readiness never observes an absent-both window.
pub(crate) struct CompositionSlot {
    pub(crate) resources: Option<StartupResources>,
    pub(crate) closing: Option<ClosingClaims>,
    /// Arc-shared native owners whose joined close is still pending (a
    /// retained orphan is pending ownership, not a completed close); the
    /// ordered close closes them, at most ORPHAN_BOUND are retained.
    pub(crate) orphan_native: Vec<std::sync::Arc<SignaledEndpoint>>,
    /// Arc-shared payload pairs recorded the same way as `orphan_native`,
    /// bounded at ORPHAN_BOUND.
    pub(crate) orphan_ygg: Vec<(std::sync::Arc<YggEndpoint>, YggPump)>,
}

pub(crate) struct StartupResources {
    pub(crate) endpoint: Option<SignaledEndpoint>,
    pub(crate) native_transferred: bool,
    pub(crate) native_quiesced: bool,
    pub(crate) maintenance: Option<Maintenance>,
    pub(crate) owner: Option<RuntimeOwner>,
    pub(crate) withdrawal_done: bool,
    pub(crate) ygg: Option<YggResources>,
}

/// Closing claims held inside the slot lock: extraction, claim updates and
/// restore are single critical sections, so readiness never observes an
/// absent-both window.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "Retained close-time readiness observations")
)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClosingClaims {
    pub(crate) native_bound: bool,
    pub(crate) native_transferred: bool,
    pub(crate) signal_bound: Option<SocketAddr>,
    pub(crate) relay_reserved: bool,
    pub(crate) ygg: YggPhase,
}

/// Single readiness computation shared by queries and close-time claim updates.
pub(crate) fn readiness_view(
    shared: &SharedState,
    resources: Option<&StartupResources>,
) -> (bool, bool, Option<SocketAddr>, bool, YggPhase) {
    let relay_reserved = shared.configured_relay.is_some_and(|relay| {
        resources
            .and_then(|resources| resources.endpoint.as_ref())
            .and_then(SignaledEndpoint::relay_operations)
            .is_some_and(|operations| operations.has_reservation(relay))
    });
    (
        resources.is_some_and(|resources| resources.endpoint.is_some()),
        resources.is_some_and(|resources| resources.native_transferred),
        resources
            .and_then(|resources| resources.endpoint.as_ref())
            .and_then(SignaledEndpoint::carrier_address),
        relay_reserved,
        resources.map_or(YggPhase::None, |resources| {
            resources
                .ygg
                .as_ref()
                .map_or(YggPhase::None, YggResources::phase)
        }),
    )
}

pub(crate) struct YggResources {
    pub(crate) start: Option<RetainedYggStart>,
    pub(crate) bridge: Option<Arc<YggBridge>>,
    pub(crate) payload: Option<(YggEndpoint, YggPump)>,
    pub(crate) payload_transferred: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum YggPhase {
    Admitted,
    PayloadTransferred,
    BridgeOnly,
    None,
}

impl YggResources {
    pub(crate) fn phase(&self) -> YggPhase {
        if self.payload.is_some() {
            YggPhase::Admitted
        } else if self.payload_transferred {
            YggPhase::PayloadTransferred
        } else if self.bridge.is_some() {
            YggPhase::BridgeOnly
        } else {
            YggPhase::None
        }
    }
}

pub(crate) struct SharedState {
    /// The key of this composition's identity, for the right of its hard side.
    pub(crate) own_key: [u8; 32],
    /// The configured relay pair, when the signaling settings pin one;
    /// `None` is the relay-optional composition (L0) with no reservation
    /// phase.
    pub(crate) configured_relay: Option<shaar_p2p::RelayAddr>,
    pub(crate) slot: Mutex<CompositionSlot>,
    status_tx: watch::Sender<Status>,
    pub(crate) status_rx: watch::Receiver<Status>,
    pub(crate) first_close_error: Mutex<Option<StartupError>>,
    pub(crate) completion_tx: watch::Sender<Option<Result<(), StartupError>>>,
    #[cfg(test)]
    pub(crate) publication_watch_for_tests: Mutex<Option<test_access::OwnerWatches>>,
    #[cfg(test)]
    pub(crate) close_fault_for_tests: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) native_close_fault_for_tests: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) mainline_close_skip_for_tests: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) payload_fault_for_tests: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) cleanup_hold_armed_for_tests: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) cleanup_hold_observer_for_tests: std::sync::Mutex<Option<n0_mainline::Observer>>,
    #[cfg(test)]
    pub(crate) mainline_actor_id_for_tests: std::sync::Mutex<Option<n0_mainline::Id>>,
    #[cfg(test)]
    trial_world_for_tests: std::sync::OnceLock<Arc<TrialWorld>>,
}

impl SharedState {
    pub(crate) fn set_status(&self, status: Status) {
        self.status_tx.send_replace(status);
    }

    pub(crate) fn record_error(&self, error: StartupError) {
        let mut first = self
            .first_close_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if first.is_none() {
            *first = Some(error);
        }
    }

    pub(crate) fn first_error(&self) -> Option<StartupError> {
        self.first_close_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

pub(crate) fn slot_lock(
    slot: &Mutex<CompositionSlot>,
) -> std::sync::MutexGuard<'_, CompositionSlot> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Retained readiness contract exercised by in-crate tests"
    )
)]
#[derive(Clone, Debug)]
pub(crate) struct SharedReadiness {
    pub(crate) publication: Option<PublicationStatus>,
    pub(crate) native_bound: bool,
    pub(crate) native_transferred: bool,
    pub(crate) signal_bound: Option<SocketAddr>,
    pub(crate) relay_reserved: bool,
    pub(crate) ygg: YggPhase,
}

#[derive(Clone)]
pub(crate) struct SharedResources {
    shared: Arc<SharedState>,
    /// Weak: a handle that the application keeps must not hold the owner's cleanup back.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "Retained quiesced handoff command route")
    )]
    owner_commands: mpsc::WeakSender<OwnerRequest>,
}

impl fmt::Debug for SharedResources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedResources(..)")
    }
}

impl SharedResources {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Retained resource contract exercised by in-crate tests"
        )
    )]
    pub(crate) fn with_endpoint<R>(&self, f: impl FnOnce(&SignaledEndpoint) -> R) -> Option<R> {
        let slot = slot_lock(&self.shared.slot);
        slot.resources.as_ref()?.endpoint.as_ref().map(f)
    }

    /// Transfers native endpoint ownership only after owner-driven quiescence.
    /// cancel-safe: YES — the owner task retains quiescence; the endpoint never crosses an async reply.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Retained resource contract exercised by in-crate tests"
        )
    )]
    pub(crate) async fn transfer_native(&self) -> Result<Option<SignaledEndpoint>, StartupError> {
        let (reply, response) = tokio::sync::oneshot::channel();
        self.owner_commands
            .upgrade()
            .ok_or(StartupError::Close {
                stage: "native-quiesce",
            })?
            .send(OwnerRequest::QuiesceNative(reply))
            .await
            .map_err(|_| StartupError::Close {
                stage: "native-quiesce",
            })?;
        if !response.await.unwrap_or(false) {
            return Err(StartupError::Close {
                stage: "native-quiesce",
            });
        }
        let mut slot = slot_lock(&self.shared.slot);
        let Some(resources) = slot.resources.as_mut() else {
            return Ok(None);
        };
        if resources.endpoint.is_some() && !resources.native_quiesced {
            return Err(StartupError::Close {
                stage: "native-quiesce",
            });
        }
        let endpoint = resources.endpoint.take();
        if endpoint.is_some() {
            resources.native_transferred = true;
        }
        Ok(endpoint)
    }

    /// Clone of the retained Yggdrasil bridge; `None` when the slot is
    /// closing or the bridge has not been retained (or was already closed).
    /// Synchronous (slot lock only, no await), therefore trivially cancel-safe.
    pub(crate) fn ygg_bridge(&self) -> Option<std::sync::Arc<shaar_ygg::YggBridge>> {
        let slot = slot_lock(&self.shared.slot);
        slot.resources
            .as_ref()?
            .ygg
            .as_ref()?
            .bridge
            .as_ref()
            .cloned()
    }

    /// Synchronous snapshot of the advisory reflexive public IP (leaf L2);
    /// `None` until a majority vote exists or once closed. Published only on
    /// the Server's `publish_address: plain` opt-in. After startup the owner
    /// lives in the maintenance task, so its vote watch is read. Cancel-safe.
    pub(crate) fn public_address(&self) -> Option<std::net::IpAddr> {
        let slot = slot_lock(&self.shared.slot);
        let resources = slot.resources.as_ref()?;
        resources
            .owner
            .as_ref()
            .and_then(RuntimeOwner::public_address)
            .or_else(|| {
                resources
                    .maintenance
                    .as_ref()
                    .and_then(Maintenance::public_address)
            })
    }

    /// Only the Client run loop drives this maintenance signal.
    pub(in crate::startup) fn client_idle_sender(&self) -> Option<watch::Sender<bool>> {
        let slot = slot_lock(&self.shared.slot);
        let maintenance = slot.resources.as_ref()?.maintenance.as_ref()?;
        Some(maintenance.client_idle.clone())
    }

    /// Hands the Server keeper's state watch to the retained publication
    /// maintenance (PORT-1-3D): only the Server role installs a receiver.
    /// Synchronous and cancel-safe; `false` when no maintenance is alive.
    pub(crate) fn hand_router_mapping_watch(
        &self,
        receiver: Option<watch::Receiver<State>>,
    ) -> bool {
        slot_lock(&self.shared.slot)
            .resources
            .as_ref()
            .and_then(|resources| resources.maintenance.as_ref())
            .is_some_and(|maintenance| maintenance.hand_mapping_watch(receiver))
    }

    /// Crate-private control handle for pause and resume of this composition's
    /// own publication maintenance; `None` without a live maintenance task.
    pub(crate) fn publication_control(&self) -> Option<PublicationControl> {
        let slot = slot_lock(&self.shared.slot);
        slot.resources
            .as_ref()?
            .maintenance
            .as_ref()
            .map(|maintenance| PublicationControl::from_commands(maintenance.commands.clone()))
    }

    /// The gate of the program. In a test build a composition with a [`TrialWorld`] has the
    /// world's own, so that cases side by side do not block each other.
    fn hard_gate(&self) -> spray::HardGate {
        #[cfg(test)]
        if let Some(world) = self.trial_world() {
            return world.hard.clone();
        }
        crate::startup::facade::program_hard_gate()
    }

    /// The right to run a hard side for an own Offer to `peer`.
    pub(crate) fn offer_right(&self, peer: [u8; 32]) -> Option<spray::HardRight> {
        self.hard_gate().offer(self.shared.own_key, peer)
    }

    /// The right to run a hard side for an Offer of `peer`.
    pub(crate) fn answer_right(&self, peer: [u8; 32]) -> Option<spray::HardRight> {
        self.hard_gate().answer(self.shared.own_key, peer)
    }

    /// The NAT role that a birthday trial of this composition plays. A test build never reads
    /// the process-wide observation: it has the role of the case's [`TrialWorld`], else none.
    pub(crate) fn nat_role(&self) -> Option<Role> {
        #[cfg(test)]
        {
            let _ = spray::local_role;
            self.trial_world().map(|world| world.role)
        }
        #[cfg(not(test))]
        spray::local_role()
    }

    /// The address punch candidates are built from (leaf HINT-1): the confirmed vote, else the
    /// single-source hint of the first window. Never published; publication reads
    /// `public_address` only. Cancel-safe.
    pub(crate) fn punch_address(&self) -> Option<std::net::IpAddr> {
        self.public_address().or_else(|| {
            let slot = slot_lock(&self.shared.slot);
            let resources = slot.resources.as_ref()?;
            resources
                .owner
                .as_ref()
                .and_then(RuntimeOwner::punch_hint)
                .or_else(|| {
                    resources
                        .maintenance
                        .as_ref()
                        .and_then(Maintenance::punch_hint)
                })
        })
    }

    /// Transfers paired payload endpoint/pump. Caller closes them before the remaining bridge.
    pub(crate) fn take_ygg_payload(&self) -> Option<(YggEndpoint, YggPump)> {
        let mut slot = slot_lock(&self.shared.slot);
        let ygg = slot.resources.as_mut()?.ygg.as_mut()?;
        let payload = ygg.payload.take();
        if payload.is_some() {
            ygg.payload_transferred = true;
        }
        payload
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Retained resource contract exercised by in-crate tests"
        )
    )]
    pub(crate) async fn reserve_configured_relay(
        &self,
    ) -> Result<shaar_p2p::RelayLease, NetworkError> {
        let relay = self
            .shared
            .configured_relay
            .ok_or(NetworkError::SignalingOperation {
                kind: FailureKind::Protocol,
            })?;
        let operation = {
            let slot = slot_lock(&self.shared.slot);
            slot.resources
                .as_ref()
                .and_then(|resources| resources.endpoint.as_ref())
                .and_then(SignaledEndpoint::relay_operations)
                .ok_or(NetworkError::Closed)?
        };
        operation.reserve(relay).await
    }

    #[expect(
        dead_code,
        reason = "Explicit relay seam retained; roles use configured relay operations"
    )]
    pub(crate) async fn reserve_relay(
        &self,
        relay: shaar_p2p::RelayAddr,
    ) -> Result<shaar_p2p::RelayLease, NetworkError> {
        let operation = {
            let slot = slot_lock(&self.shared.slot);
            slot.resources
                .as_ref()
                .and_then(|resources| resources.endpoint.as_ref())
                .and_then(SignaledEndpoint::relay_operations)
                .ok_or(NetworkError::Closed)?
        };
        operation.reserve(relay).await
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Retained resource contract exercised by in-crate tests"
        )
    )]
    pub(crate) async fn release_configured_relay(&self) -> Result<(), NetworkError> {
        let relay = self
            .shared
            .configured_relay
            .ok_or(NetworkError::SignalingOperation {
                kind: FailureKind::Protocol,
            })?;
        let operation = {
            let slot = slot_lock(&self.shared.slot);
            slot.resources
                .as_ref()
                .and_then(|resources| resources.endpoint.as_ref())
                .and_then(SignaledEndpoint::relay_operations)
                .ok_or(NetworkError::Closed)?
        };
        operation.release(relay).await
    }

    #[expect(
        dead_code,
        reason = "Explicit relay seam retained; roles use configured relay operations"
    )]
    pub(crate) async fn release_relay(
        &self,
        relay: shaar_p2p::RelayAddr,
    ) -> Result<(), NetworkError> {
        let operation = {
            let slot = slot_lock(&self.shared.slot);
            slot.resources
                .as_ref()
                .and_then(|resources| resources.endpoint.as_ref())
                .and_then(SignaledEndpoint::relay_operations)
                .ok_or(NetworkError::Closed)?
        };
        operation.release(relay).await
    }

    /// Clones the composition status watch, so a held lookup can stop on `Status::Closed`.
    /// Synchronous and cancel-safe: it never takes the slot lock.
    pub(crate) fn status_receiver(&self) -> watch::Receiver<Status> {
        self.shared.status_rx.clone()
    }

    /// Retained bound-based convenience resolve: its callers are in-crate tests only.
    #[cfg(test)]
    pub(crate) async fn resolve(&self, key: EndpointId) -> Result<ResolvedAddresses, RuntimeError> {
        self.resolve_until(key, false, tokio::time::Instant::now() + LOOKUP_BOUND)
            .await
    }

    /// Resolves with an explicit absolute deadline (leaf LOOKUP-RETRY-1): the maintenance
    /// handler passes it to the owner, so the actual backend walk stops at the cutoff the
    /// caller chose, never at a fresh per-walk deadline. Cancel-safe: no.
    pub(crate) async fn resolve_until(
        &self,
        key: EndpointId,
        fresh: bool,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, RuntimeError> {
        let commands = slot_lock(&self.shared.slot)
            .resources
            .as_ref()
            .and_then(|resources| resources.maintenance.as_ref())
            .map(|maintenance| maintenance.commands.clone())
            .ok_or(RuntimeError::Closed)?;
        Maintenance::resolve_until(&commands, key, fresh, deadline).await
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Retained resource contract exercised by in-crate tests"
        )
    )]
    pub(crate) async fn readiness(&self) -> SharedReadiness {
        let commands = {
            let slot = slot_lock(&self.shared.slot);
            let resources = slot.resources.as_ref();
            resources
                .and_then(|resources| resources.maintenance.as_ref())
                .map(|maintenance| maintenance.commands.clone())
        };
        let publication = match commands {
            Some(commands) => Maintenance::query_status(&commands).await,
            None => None,
        };
        let (native_bound, native_transferred, signal_bound, relay_reserved, ygg) = {
            let slot = slot_lock(&self.shared.slot);
            match slot.resources.as_ref() {
                Some(resources) => readiness_view(&self.shared, Some(resources)),
                None => slot.closing.as_ref().map_or_else(
                    || readiness_view(&self.shared, None),
                    |claims| {
                        (
                            claims.native_bound,
                            claims.native_transferred,
                            claims.signal_bound,
                            claims.relay_reserved,
                            claims.ygg,
                        )
                    },
                ),
            }
        };
        SharedReadiness {
            publication,
            native_bound,
            native_transferred,
            signal_bound,
            relay_reserved,
            ygg,
        }
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Retained resource contract exercised by in-crate tests"
        )
    )]
    pub(crate) fn ygg_phase(&self) -> YggPhase {
        let slot = slot_lock(&self.shared.slot);
        match slot.resources.as_ref() {
            Some(resources) => resources
                .ygg
                .as_ref()
                .map_or(YggPhase::None, YggResources::phase),
            None => slot
                .closing
                .as_ref()
                .map_or(YggPhase::None, |claims| claims.ygg),
        }
    }
}

#[cfg(test)]
pub(in crate::startup) type RoleResolution =
    Result<Option<crate::config::NetworkSettings>, crate::startup::StartupError>;

#[cfg(test)]
tokio::task_local! {
    pub(in crate::startup) static ROLE_START: std::cell::RefCell<Option<std::sync::Weak<SharedState>>>;
    /// The answer one role start resolves with, when the test hands it over.
    pub(in crate::startup) static ROLE_RESOLVED:
        std::cell::RefCell<Option<tokio::sync::oneshot::Receiver<RoleResolution>>>;
    /// The resolved config a role installed, once it does.
    pub(in crate::startup) static ROLE_INSTALLED:
        std::cell::RefCell<Option<crate::config::NetworkSettings>>;
}

/// Records the resolved configuration one role installed, when a test observes it.
#[cfg(test)]
pub(in crate::startup) fn record_installed_role_network(network: &crate::config::NetworkSettings) {
    let _ = ROLE_INSTALLED.try_with(|slot| *slot.borrow_mut() = Some(network.clone()));
}

#[cfg(test)]
pub(in crate::startup) async fn held_role_resolution()
-> Result<Option<crate::config::NetworkSettings>, crate::startup::StartupError> {
    let weak = ROLE_START.with(|slot| {
        slot.borrow_mut()
            .take()
            .expect("resources start before resolution")
    });
    let shared = weak.upgrade().expect("resolution follows resource startup");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let ready = {
            let slot = slot_lock(&shared.slot);
            slot.resources.as_ref().is_some_and(|r| {
                r.endpoint.is_some()
                    && r.ygg.as_ref().is_some_and(|y| y.bridge.is_some())
                    && r.maintenance.is_none()
            })
        };
        if ready {
            return Err(StartupError::BootstrapUnresolved);
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("role resolution deadline exceeded");
        }
        tokio::task::yield_now().await;
    }
}
