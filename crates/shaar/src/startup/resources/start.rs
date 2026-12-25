//! Retained composition startup and its owner-task shutdown route.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use shaar_p2p::RelayAddr;
use shaar_ygg::{YggBridge, YggError};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::{Fallback, PublishAddress};
use crate::identity::{Identity, PeerKey};
use crate::native_discovery::runtime::owner::RuntimeOwner;
use crate::native_discovery::runtime::publisher::relay::RelayUrl;
use crate::network::observe::SinkContext;
use crate::network::ports::chain::ChainState;
use crate::network::{Allowlist, Limits, SignaledEndpoint, YggEndpoint};
use crate::startup::StartupError;
use crate::startup::facade::WorkLane;
use crate::startup::preflight::ComposedStartupPlan;
use crate::startup::ygg_start::start_ygg_same_identity;

use super::close::{quiesce_native, run_ordered_close};
use super::maintain::Maintenance;
#[cfg(test)]
use super::test_access::StageGates;
use super::{
    OwnerRequest, SharedResources, SharedState, StartupResources, Status, YggResources, slot_lock,
};

type OwnerCommands = mpsc::Sender<OwnerRequest>;

/// The Mainline part of the settings: the socket, the bootstrap nodes and the pkarr relays the
/// Server's signed record is mirrored to (empty: none).
struct MainlineStart {
    bind: std::net::SocketAddrV4,
    bootstrap: Vec<std::net::SocketAddrV4>,
    relays: Vec<RelayUrl>,
}

/// Plan-derived startup inputs, owned so the spawned owner task can take
/// them by value after `start_seamed` resolves the borrowed plan.
struct StartupSettings {
    signaling_bind: Option<SocketAddr>,
    mainline: Option<MainlineStart>,
    ygg_peers: Option<Vec<String>>,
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
}

/// Retained construction owner. Waiter cancellation never owns partial resources.
pub(crate) struct SharedResourcesStart {
    pub(super) shared: Arc<SharedState>,
    pub(super) owner_commands: Option<OwnerCommands>,
    pub(super) task: Option<JoinHandle<Result<(), StartupError>>>,
    pub(super) outcome: Option<Result<(), StartupError>>,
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
        Self::start_seamed(
            identity,
            plan,
            limits,
            false,
            false,
            shared_admission,
            None,
            false,
            #[cfg(test)]
            None,
        )
    }

    /// Carries the caller's own live allowlist table through startup.
    pub(crate) fn start_shared_with_allowlist(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
        shared_admission: bool,
        allowlist: Allowlist,
        withheld: bool,
    ) -> Self {
        Self::start_seamed(
            identity,
            plan,
            limits,
            false,
            false,
            shared_admission,
            Some(allowlist),
            withheld,
            #[cfg(test)]
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the shared startup keeps the retained seams' argument shape"
    )]
    pub(super) fn start_seamed(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
        #[cfg_attr(not(test), allow(unused_variables))] payload_fault: bool,
        #[cfg_attr(not(test), allow(unused_variables))] cleanup_hold: bool,
        shared_admission: bool,
        allowlist: Option<Allowlist>,
        withheld: bool,
        #[cfg(test)] controls: Option<StageGates>,
    ) -> Self {
        let network = plan.network();
        let signaling = network.signaling();
        let signaling_bind = signaling.map(|settings| settings.bind());
        let configured_relay = signaling.and_then(|settings| {
            settings
                .relay()
                .and_then(|(peer_id, address)| RelayAddr::new(peer_id.as_peer_id(), *address).ok())
        });
        let mainline = network.mainline().map(|settings| MainlineStart {
            bind: settings.bind(),
            bootstrap: settings.bootstrap().to_vec(),
            relays: settings.pkarr_relays().to_vec(),
        });
        let ygg_peers = network.ygg().map(|settings| settings.peers().to_vec());
        let app_peers = plan.app_peers().to_vec();
        let mode = plan.fallback();
        let settings = StartupSettings {
            signaling_bind,
            mainline,
            ygg_peers,
            app_peers,
            allowlist,
            mode,
            publish: plan.publish_address(),
            publishes: plan.publishes(),
            address_key: super::native::AddressKeySource::from_parts(
                plan.address_key_file(),
                plan.in_memory_address_key(),
            ),
            shared_admission,
            withheld,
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
            payload_fault_for_tests: std::sync::atomic::AtomicBool::new(payload_fault),
            #[cfg(test)]
            cleanup_hold_armed_for_tests: std::sync::atomic::AtomicBool::new(cleanup_hold),
            #[cfg(test)]
            cleanup_hold_observer_for_tests: std::sync::Mutex::new(None),
            #[cfg(test)]
            mainline_actor_id_for_tests: std::sync::Mutex::new(None),
        });
        let owner_shared = Arc::clone(&shared);
        let identity = identity.clone();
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

async fn run_startup(
    shared: &Arc<SharedState>,
    identity: &Identity,
    settings: StartupSettings,
    limits: Limits,
    owner_requests: &mut mpsc::Receiver<OwnerRequest>,
    #[cfg(test)] controls: Option<StageGates>,
) -> Result<(), StartupError> {
    let StartupSettings {
        signaling_bind,
        mainline,
        ygg_peers,
        app_peers,
        allowlist,
        mode,
        publish,
        publishes,
        address_key,
        shared_admission,
        withheld,
    } = settings;
    #[cfg(test)]
    let (after_bridge, after_native_close, native_bind) =
        controls.map_or((None, None, None), |gates| {
            (
                gates.after_bridge,
                gates.after_native_close,
                gates.native_bind,
            )
        });
    #[cfg(test)]
    let (mut after_bridge_entered, mut after_bridge_release) = after_bridge
        .map_or((None, None), |(entered, release)| {
            (Some(entered), Some(release))
        });
    #[cfg(test)]
    let (after_native_close_entered, after_native_close_release) = after_native_close
        .map_or((None, None), |(entered, release)| {
            (Some(entered), Some(release))
        });
    let (signaling_bind, mainline, ygg_peers) = match (signaling_bind, mainline, ygg_peers) {
        (Some(signaling), Some(mainline), Some(ygg)) => (signaling, mainline, ygg),
        _ => return finish_fatal(shared, StartupError::NetworkRequired, owner_requests).await,
    };
    let MainlineStart {
        bind: mainline_bind,
        bootstrap: mainline_bootstrap,
        relays: mainline_relays,
    } = mainline;

    // The address key is read before anything binds, so a bad key fails the start cleanly.
    let address_key = match super::native::load_address_key(address_key).await {
        Ok(key) => key,
        Err(()) => return finish_fatal(shared, StartupError::AddressKey, owner_requests).await,
    };
    if publish == PublishAddress::Encrypted && address_key.is_none() {
        return finish_fatal(shared, StartupError::AddressKey, owner_requests).await;
    }

    // One shared admission pool when requested, created BEFORE the signaling
    // endpoint bind; otherwise each endpoint keeps a fresh per-endpoint pool.
    let shared_slots = if shared_admission {
        Some(crate::network::AdmissionSlots::of(limits.sessions))
    } else {
        None
    };
    // One live allowlist table for the native endpoint and the Ygg payload endpoint:
    // the caller's own, or one built from the plan's peers.
    let allowlist = match allowlist {
        Some(allowlist) => allowlist,
        None => match Allowlist::new(&app_peers) {
            Ok(allowlist) => allowlist,
            Err(_) => return finish_fatal(shared, StartupError::NativeBind, owner_requests).await,
        },
    };
    // Every use of the carrier needs a relay: without one none starts and nothing listens.
    let carrier_bind = shared.configured_relay.map(|_| signaling_bind);
    let endpoint_result = super::native::bind(
        identity,
        carrier_bind,
        allowlist.clone(),
        limits,
        shared_slots.clone(),
        #[cfg(test)]
        native_bind,
    )
    .await;
    let endpoint = match endpoint_result {
        Ok(endpoint) => endpoint,
        Err(_) => return finish_fatal(shared, StartupError::NativeBind, owner_requests).await,
    };
    slot_lock(&shared.slot).resources = Some(StartupResources {
        endpoint: Some(endpoint),
        native_transferred: false,
        native_quiesced: false,
        maintenance: None,
        owner: None,
        withdrawal_done: false,
        ygg: None,
    });

    let restart = super::maintain::replacement::restart(
        identity,
        mainline_bind,
        &mainline_bootstrap,
        address_key.as_ref(),
        &mainline_relays,
    );
    let owner = match RuntimeOwner::start_mirrored(
        identity.clone(),
        mainline_bind,
        &mainline_bootstrap,
        address_key,
        &mainline_relays,
        // The warm-cache directory resolves internally (leaf DHT-WARM-1 B2).
        None,
    )
    .await
    {
        Ok(owner) => owner,
        Err(_) => return finish_fatal(shared, StartupError::MainlineStart, owner_requests).await,
    };
    #[cfg(test)]
    super::test_access::register_owner_for_tests(shared, &owner).await;
    let watcher = {
        #[cfg(test)]
        {
            if shared
                .cleanup_hold_armed_for_tests
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                let observer = owner
                    .dht_handle()
                    .expect("owned mainline DHT handle")
                    .publication_observer();
                *shared
                    .cleanup_hold_observer_for_tests
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(observer);
            }
        }
        let slot = slot_lock(&shared.slot);
        slot.resources
            .as_ref()
            .and_then(|resources| resources.endpoint.as_ref())
            .map(SignaledEndpoint::native_addr_watcher)
            .expect("native endpoint stage installed")
    };
    let maintenance = if publishes {
        Maintenance::spawn_replacing(owner, watcher, publish, withheld, Some(restart))
    } else {
        Maintenance::spawn_dial_only(owner, watcher, Some(restart))
    };
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .expect("native endpoint stage installed")
        .maintenance = Some(maintenance);

    let retained = start_ygg_same_identity(identity, &ygg_peers);
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .expect("resource slot installed")
        .ygg = Some(YggResources {
        start: Some(retained),
        bridge: None,
        payload: None,
        payload_transferred: false,
    });
    let admitted_result = {
        let mut retained = slot_lock(&shared.slot)
            .resources
            .as_mut()
            .and_then(|resources| resources.ygg.as_mut())
            .and_then(|resources| resources.start.take())
            .expect("retained start installed");
        let result = retained.wait().await;
        slot_lock(&shared.slot)
            .resources
            .as_mut()
            .and_then(|resources| resources.ygg.as_mut())
            .expect("Ygg stage retained")
            .start = Some(retained);
        result
    };
    let admitted = match admitted_result {
        Ok(admitted) => admitted,
        Err(error) => return finish_fatal(shared, error, owner_requests).await,
    };
    let transport = match admitted.take_transport() {
        Some(transport) => transport,
        None => {
            return finish_fatal(
                shared,
                StartupError::from_ygg(YggError::Closed),
                owner_requests,
            )
            .await;
        }
    };
    // Probe replies follow the live table: none for a removed or refused key.
    let served = allowlist.clone();
    let bridge = Arc::new(YggBridge::with_filter(transport, move |peer| {
        served.contains_bytes(peer)
    }));
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .and_then(|resources| resources.ygg.as_mut())
        .expect("Ygg stage retained")
        .bridge = Some(Arc::clone(&bridge));

    #[cfg(test)]
    if let Some(release) = after_bridge_release.take() {
        if let Some(entered) = after_bridge_entered.take() {
            let _ = entered.send(());
        }
        let _ = release.await;
    }

    // Also without a key in a place: the bindings follow the table and the lanes' claims.
    let payload = if mode == Fallback::Signal {
        None
    } else {
        #[cfg(test)]
        if shared
            .payload_fault_for_tests
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return finish_fatal(shared, StartupError::YggPayload, owner_requests).await;
        }
        let bind_result = match shared_slots.as_ref() {
            // Shared admission pool with the native/signaling endpoint.
            Some(slots) => {
                YggEndpoint::bind_shared_slots(identity, &bridge, allowlist, limits, slots.clone())
                    .await
            }
            None => YggEndpoint::bind(identity, &bridge, allowlist, limits).await,
        };
        match bind_result {
            Ok(pair) => Some(pair),
            Err(_) => return finish_fatal(shared, StartupError::YggPayload, owner_requests).await,
        }
    };
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .and_then(|resources| resources.ygg.as_mut())
        .expect("Ygg stage retained")
        .payload = payload;
    shared.set_status(Status::Admitted);
    service_cleanup(
        shared,
        owner_requests,
        None,
        #[cfg(test)]
        after_native_close_entered,
        #[cfg(test)]
        after_native_close_release,
    )
    .await
}

async fn finish_fatal(
    shared: &Arc<SharedState>,
    fatal: StartupError,
    owner_requests: &mut mpsc::Receiver<OwnerRequest>,
) -> Result<(), StartupError> {
    let _ = run_ordered_close(
        shared,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
    .await;
    // Publish failure only after the acquired prefix has received its first
    // ordered rollback attempt. If cleanup remains pending, later shutdown
    // commands repeat it while waiters can observe the original fatal error.
    shared.set_status(Status::Failed(fatal.clone()));
    service_cleanup(
        shared,
        owner_requests,
        Some(fatal),
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
    .await
}

async fn service_cleanup(
    shared: &Arc<SharedState>,
    owner_requests: &mut mpsc::Receiver<OwnerRequest>,
    fatal: Option<StartupError>,
    #[cfg(test)] mut after_native_close_entered: Option<oneshot::Sender<()>>,
    #[cfg(test)] mut after_native_close_release: Option<oneshot::Receiver<()>>,
) -> Result<(), StartupError> {
    loop {
        let Some(request) = owner_requests.recv().await else {
            let complete = run_ordered_close(
                shared,
                #[cfg(test)]
                None,
                #[cfg(test)]
                None,
            )
            .await;
            if complete {
                return terminal_result(shared, fatal);
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        };
        match request {
            OwnerRequest::QuiesceNative(reply) => {
                let complete = quiesce_native(shared).await;
                let _ = reply.send(complete);
            }
            OwnerRequest::Shutdown(reply) => {
                let complete = run_ordered_close(
                    shared,
                    #[cfg(test)]
                    after_native_close_entered.take(),
                    #[cfg(test)]
                    after_native_close_release.take(),
                )
                .await;
                let _ = reply.send(complete);
                if complete {
                    return terminal_result(shared, fatal);
                }
            }
        }
    }
}

fn terminal_result(
    shared: &Arc<SharedState>,
    fatal: Option<StartupError>,
) -> Result<(), StartupError> {
    let result = fatal.map_or_else(|| shared.first_error().map_or(Ok(()), Err), Err);
    shared.set_status(Status::Closed);
    let _ = shared.completion_tx.send_replace(Some(result.clone()));
    result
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
