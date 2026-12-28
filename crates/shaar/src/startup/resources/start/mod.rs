//! Retained composition startup and its owner-task shutdown route.
//!
//! The owner task binds the native endpoint and starts Yggdrasil at once. With bootstrap host
//! names, Mainline waits for the addresses the role hands over (`names`); admission follows it.

use std::fmt;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;

use shaar_p2p::RelayAddr;
use shaar_ygg::YggError;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::{Fallback, PublishAddress};
use crate::identity::{Identity, PeerKey};
use crate::native_discovery::runtime::owner::PublicationTargets;
use crate::network::observe::SinkContext;
use crate::network::ports::chain::ChainState;
use crate::network::{Allowlist, Limits};
use crate::startup::StartupError;
use crate::startup::facade::WorkLane;
use crate::startup::preflight::ComposedStartupPlan;

#[cfg(test)]
use super::test_access::StageGates;
use super::{OwnerRequest, SharedResources, SharedState, Status, slot_lock};
#[cfg(test)]
use super::{ROLE_INSTALLED, ROLE_RESOLVED, ROLE_START};

mod names;
mod run;
#[cfg(test)]
mod tests;

use names::Names;
use run::run_startup;

type OwnerCommands = mpsc::Sender<OwnerRequest>;

/// Mainline transport and publication settings shared by startup and replacement.
struct MainlineStart {
    bind: std::net::SocketAddrV4,
    bootstrap: Vec<SocketAddrV4>,
    targets: PublicationTargets,
}

/// Plan-derived startup inputs, owned so the spawned owner task can take
/// them by value after `start_seamed` resolves the borrowed plan.
struct StartupSettings {
    signaling_bind: Option<SocketAddr>,
    mainline: Option<MainlineStart>,
    ygg_peers: Option<Vec<String>>,
    ygg_listen: Vec<String>,
    ygg_listen_keys: Option<Vec<[u8; 32]>>,
    app_peers: Vec<PeerKey>,
    /// The caller's own live allowlist table, when it supplies one.
    allowlist: Option<Allowlist>,
    mode: Fallback,
    publish: PublishAddress,
    /// Whether there is a record of its own at all (not a pause: a plain Client has none).
    publishes: bool,
    address_key: super::native::AddressKeySource,
    /// When true, native/signaling and Ygg payload endpoints share ONE
    /// bounded admission pool instead of fresh per-endpoint pools.
    shared_admission: bool,
    /// Whether publication starts withheld (paused at birth).
    withheld: bool,
    connection: crate::ConnectionSettings,
    /// The bootstrap nodes still to come, when the settings name hosts.
    names: Option<oneshot::Receiver<Names>>,
}

/// What one composed start takes besides its plan and limits.
#[derive(Default)]
pub(super) struct StartOptions {
    /// Native/signaling and Ygg payload endpoints share one admission pool.
    pub(super) shared_admission: bool,
    /// The caller's own live allowlist table.
    pub(super) allowlist: Option<Allowlist>,
    /// Publication starts paused.
    pub(super) withheld: bool,
    /// Connection timing and policy for the composed endpoints.
    pub(super) connection: crate::ConnectionSettings,
    #[cfg(test)]
    pub(super) payload_fault: bool,
    #[cfg(test)]
    pub(super) cleanup_hold: bool,
    #[cfg(test)]
    pub(super) gates: Option<StageGates>,
}

/// Retained construction owner. Waiter cancellation never owns partial resources.
pub(crate) struct SharedResourcesStart {
    pub(super) shared: Arc<SharedState>,
    pub(super) owner_commands: Option<OwnerCommands>,
    pub(super) task: Option<JoinHandle<Result<(), StartupError>>>,
    pub(super) outcome: Option<Result<(), StartupError>>,
    /// Present while the owner task still waits for the bootstrap nodes.
    pub(super) names: Option<oneshot::Sender<Names>>,
    pub(super) names_failure: Option<StartupError>,
}

impl fmt::Debug for SharedResourcesStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedResourcesStart(..)")
    }
}

impl Drop for SharedResourcesStart {
    fn drop(&mut self) {
        // Best-effort signal only; explicit shutdown is the joined path.
        self.owner_commands = None;
    }
}

impl SharedResourcesStart {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "Retained non-shared admission startup contract")
    )]
    pub(crate) fn start(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
    ) -> Self {
        Self::start_shared(identity, plan, limits, false)
    }

    /// When `shared_admission` is true, the native/signaling endpoint and the
    /// Yggdrasil payload endpoint are built over ONE shared admission pool.
    pub(crate) fn start_shared(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
        shared_admission: bool,
    ) -> Self {
        Self::start_shared_with_connection(
            identity,
            plan,
            limits,
            shared_admission,
            crate::ConnectionSettings::default(),
        )
    }

    pub(crate) fn start_shared_with_connection(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
        shared_admission: bool,
        connection: crate::ConnectionSettings,
    ) -> Self {
        Self::start_seamed(
            identity,
            plan,
            limits,
            StartOptions {
                shared_admission,
                connection,
                ..StartOptions::default()
            },
        )
    }

    /// Carries the caller's own live allowlist table through startup.
    // Test builds have more fields, so the update is needless only without them.
    #[cfg_attr(not(test), allow(clippy::needless_update))]
    pub(crate) fn start_shared_with_allowlist(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
        shared_admission: bool,
        allowlist: Allowlist,
        withheld: bool,
        connection: crate::ConnectionSettings,
    ) -> Self {
        Self::start_seamed(
            identity,
            plan,
            limits,
            StartOptions {
                shared_admission,
                allowlist: Some(allowlist),
                withheld,
                connection,
                ..StartOptions::default()
            },
        )
    }

    pub(super) fn start_seamed(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
        options: StartOptions,
    ) -> Self {
        let network = plan.network();
        let signaling = network.signaling();
        let signaling_bind = signaling.map(|settings| settings.bind());
        let configured_relay = signaling.and_then(|settings| {
            settings
                .relay()
                .and_then(|(peer_id, address)| RelayAddr::new(peer_id.as_peer_id(), *address).ok())
        });
        let publish = plan.publish_address();
        let mainline = network.mainline().map(|settings| MainlineStart {
            bind: settings.bind(),
            bootstrap: settings.bootstrap().to_vec(),
            targets: PublicationTargets {
                relays: settings.pkarr_relays().to_vec(),
                // Off keeps the direct snapshot but excludes listeners from every owner.
                ygg_advertise: network
                    .ygg()
                    .filter(|_| publish != PublishAddress::Off)
                    .map_or_else(Vec::new, |ygg| ygg.advertise().to_vec()),
            },
        });
        let ygg_peers = network.ygg().map(|settings| settings.peers().to_vec());
        let ygg_listen = network
            .ygg()
            .map_or_else(Vec::new, |settings| settings.listen().to_vec());
        let ygg_listen_keys = network
            .ygg()
            .and_then(|settings| settings.listen_keys().map(<[_]>::to_vec));
        let app_peers = plan.app_peers().to_vec();
        let mode = plan.fallback();
        let unnamed = network
            .mainline()
            .is_some_and(|settings| !settings.hosts().is_empty());
        let (names, pending_names) = unnamed.then(oneshot::channel).unzip();
        let settings = StartupSettings {
            signaling_bind,
            mainline,
            ygg_peers,
            ygg_listen,
            ygg_listen_keys,
            app_peers,
            allowlist: options.allowlist,
            mode,
            publish,
            publishes: plan.publishes(),
            address_key: super::native::AddressKeySource::from_parts(
                plan.address_key_file(),
                plan.in_memory_address_key(),
            ),
            shared_admission: options.shared_admission,
            withheld: options.withheld,
            connection: options.connection,
            names: pending_names,
        };
        let (status_tx, status_rx) = watch::channel(Status::Pending);
        let (completion_tx, _) = watch::channel(None);
        let (owner_commands, mut owner_requests) = mpsc::channel(1);
        let shared = Arc::new(SharedState {
            own_key: *crate::identity::PeerKey::of(identity).as_bytes(),
            #[cfg(test)]
            trial_world_for_tests: std::sync::OnceLock::new(),
            configured_relay,
            slot: std::sync::Mutex::new(super::CompositionSlot {
                resources: None,
                closing: None,
                orphan_native: Vec::new(),
                orphan_ygg: Vec::new(),
            }),
            status_tx,
            status_rx,
            first_close_error: std::sync::Mutex::new(None),
            completion_tx,
            #[cfg(test)]
            publication_watch_for_tests: std::sync::Mutex::new(None),
            #[cfg(test)]
            close_fault_for_tests: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            native_close_fault_for_tests: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            mainline_close_skip_for_tests: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            payload_fault_for_tests: std::sync::atomic::AtomicBool::new(options.payload_fault),
            #[cfg(test)]
            cleanup_hold_armed_for_tests: std::sync::atomic::AtomicBool::new(options.cleanup_hold),
            #[cfg(test)]
            cleanup_hold_observer_for_tests: std::sync::Mutex::new(None),
            #[cfg(test)]
            mainline_actor_id_for_tests: std::sync::Mutex::new(None),
        });
        let owner_shared = Arc::clone(&shared);
        #[cfg(test)]
        if unnamed {
            let _ = ROLE_START.try_with(|slot| slot.replace(Some(Arc::downgrade(&shared))));
        }
        let identity = identity.clone();
        #[cfg(test)]
        let controls = options.gates;
        let context = SinkContext::capture();
        let task = tokio::spawn(context.wrap_gated(
            async move {
                run_startup(
                    &owner_shared,
                    &identity,
                    settings,
                    limits,
                    &mut owner_requests,
                    #[cfg(test)]
                    controls,
                )
                .await
            },
            WorkLane::Worker,
        ));
        Self {
            shared,
            owner_commands: Some(owner_commands),
            task: Some(task),
            outcome: None,
            names,
            names_failure: None,
        }
    }

    /// cancel-safe: YES — the owner task retains construction and publishes status.
    pub(crate) async fn wait(&mut self) -> Result<SharedResources, StartupError> {
        let mut status = self.shared.status_rx.clone();
        loop {
            match &*status.borrow() {
                Status::Admitted => {
                    return Ok(SharedResources {
                        shared: Arc::clone(&self.shared),
                        owner_commands: self
                            .owner_commands
                            .as_ref()
                            .expect("owner command route")
                            .downgrade(),
                    });
                }
                Status::Failed(error) => return Err(error.clone()),
                Status::Closed => return Err(StartupError::from_ygg(YggError::Closed)),
                Status::Pending => {}
            }
            status
                .changed()
                .await
                .map_err(|_| StartupError::from_ygg(YggError::Closed))?;
        }
    }

    #[cfg(test)]
    pub(crate) fn completion_observer_for_tests(
        &self,
    ) -> watch::Receiver<Option<Result<(), StartupError>>> {
        self.shared.completion_tx.subscribe()
    }

    /// Executes one bounded cleanup attempt. If Mainline retains cleanup,
    /// returns its first error and keeps the command/join route for repetition.
    /// A canceled caller keeps both routes and can call shutdown again.
    pub(crate) async fn shutdown(&mut self) -> Result<(), StartupError> {
        if let Some(outcome) = &self.outcome {
            return outcome.clone();
        }
        let (reply, response) = oneshot::channel();
        let sent = match self.owner_commands.as_ref() {
            Some(commands) => commands.send(OwnerRequest::Shutdown(reply)).await.is_ok(),
            None => false,
        };
        let complete = if sent {
            response.await.unwrap_or(true)
        } else {
            // The request receiver closed. Join below by borrowing the
            // retained task so a canceled previous waiter cannot race its
            // owner task's terminal result.
            true
        };
        if !complete {
            return Err(self
                .shared
                .first_error()
                .unwrap_or(StartupError::Close { stage: "mainline" }));
        }
        let result = match self.task.as_mut() {
            Some(task) => match task.await {
                Ok(result) => result,
                Err(_) => Err(StartupError::Close {
                    stage: "startup-owner",
                }),
            },
            None => self.outcome.clone().unwrap_or(Ok(())),
        };
        self.task = None;
        self.owner_commands = None;
        self.outcome = Some(result.clone());
        result
    }

    /// True while a previous shutdown returned an incomplete-close error and
    /// the command/join routes are retained for repetition. Callers must keep
    /// their operation resumable instead of caching a terminal result.
    pub(crate) fn shutdown_pending(&self) -> bool {
        self.outcome.is_none()
    }
}

// The chain-orchestrator wiring of the shared resources (leaf PORT-CHAIN C3c-3): the
// Server's chain orchestrator hands the chain keeper's watch to the publication
// maintenance through this path, next to the router-mapping handoff.
impl SharedResources {
    /// Hands the chain keeper's state watch to the retained publication maintenance:
    /// only the Server's chain orchestrator installs a receiver. Synchronous and
    /// cancel-safe; `false` when no maintenance is alive.
    pub(crate) fn hand_chain_watch(&self, receiver: Option<watch::Receiver<ChainState>>) -> bool {
        slot_lock(&self.shared.slot)
            .resources
            .as_ref()
            .and_then(|resources| resources.maintenance.as_ref())
            .is_some_and(|maintenance| maintenance.hand_chain_watch(receiver))
    }
}
