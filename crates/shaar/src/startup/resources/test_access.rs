//! Test-only access to retained production resources and genuine lifecycle barriers.
use super::start::StartOptions;
use super::{
    Maintenance, OuterAddress, PublicationStatus, RuntimeError, RuntimeOwner, SharedResources,
    SharedResourcesStart, SignaledEndpoint, slot_lock,
};
use crate::config::PublishAddress;
use crate::identity::Identity;
use crate::network::Limits;
use crate::network::observe::SinkContext;
use crate::network::signaling::spray::{HardGate, Role};
use crate::startup::preflight::ComposedStartupPlan;
use iroh::EndpointAddr;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, PoisonError};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot, watch};

#[cfg(test)]
pub(crate) type IdleWatch = watch::Receiver<(u64, bool, u64, Option<tokio::time::Instant>)>;

#[cfg(test)]
pub(crate) struct OwnerWatches {
    pub(crate) publication: watch::Receiver<PublicationStatus>,
    pub(crate) idle: IdleWatch,
}

/// The detached shared state behind [`SharedResources::detached_for_tests`] and
/// `SharedResourcesStart::detached_start_for_tests`: an empty slot and live watch channels.
#[cfg(test)]
pub(super) fn detached_shared_state() -> std::sync::Arc<super::SharedState> {
    let (status_tx, status_rx) = watch::channel(super::Status::Pending);
    let (completion_tx, _) = watch::channel(None);
    std::sync::Arc::new(super::SharedState {
        own_key: [0; 32],
        configured_relay: None,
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
        publication_watch_for_tests: std::sync::Mutex::new(None),
        close_fault_for_tests: std::sync::atomic::AtomicBool::new(false),
        native_close_fault_for_tests: std::sync::atomic::AtomicBool::new(false),
        mainline_close_skip_for_tests: std::sync::atomic::AtomicBool::new(false),
        payload_fault_for_tests: std::sync::atomic::AtomicBool::new(false),
        cleanup_hold_armed_for_tests: std::sync::atomic::AtomicBool::new(false),
        cleanup_hold_observer_for_tests: std::sync::Mutex::new(None),
        mainline_actor_id_for_tests: std::sync::Mutex::new(None),
        trial_world_for_tests: std::sync::OnceLock::new(),
    })
}

/// What a case gives one composition in place of the NAT observation and of the network ground
/// of its birthday trial (leaf PDN-4): a Hard lane or an Easy responder. Its hit is a real
/// socket that goes into the production handover.
pub(crate) struct TrialWorld {
    pub(super) role: Role,
    /// The other end of the hit; `None` for a trial that never ends.
    peer: Option<SocketAddrV4>,
    /// The socket of the hit until a trial takes it.
    socket: std::sync::Mutex<Option<UdpSocket>>,
    /// Signalled as a trial reaches its wait for the hit.
    pub(crate) started: Notify,
    /// The composition's own gate of hard sides, in place of the program's.
    pub(crate) hard: HardGate,
}

impl TrialWorld {
    /// The public address of a Hard side; documentation range, never contacted.
    pub(crate) const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    pub(crate) fn new(role: Role, socket: UdpSocket, peer: Option<SocketAddrV4>) -> Arc<Self> {
        Arc::new(Self {
            role,
            peer,
            socket: std::sync::Mutex::new(Some(socket)),
            started: Notify::new(),
            hard: HardGate::default(),
        })
    }

    fn take(&self) -> Option<UdpSocket> {
        self.socket
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Whether a trial took the socket.
    pub(crate) fn spent(&self) -> bool {
        self.socket
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    /// The Easy side's spray socket and the endpoint it has.
    pub(crate) fn open(&self) -> Option<(UdpSocket, SocketAddrV4)> {
        let socket = self.take()?;
        match socket.local_addr().ok()? {
            SocketAddr::V4(address) => Some((socket, address)),
            SocketAddr::V6(_) => None,
        }
    }

    /// The endpoint of the hit. cancel-safe: YES.
    pub(crate) async fn heard(&self) -> SocketAddrV4 {
        self.started.notify_one();
        match self.peer {
            Some(peer) => peer,
            None => std::future::pending().await,
        }
    }

    /// The Hard side's hit; the socket is held for as long as the wait is.
    /// cancel-safe: NO — a dropped wait drops the socket.
    pub(crate) async fn hit(&self) -> Option<(UdpSocket, SocketAddrV4)> {
        let socket = self.take()?;
        Some((socket, self.heard().await))
    }
}

/// The detached owner-command channel: no test of these seams sends a request, so the bounded
/// channel is gone at once (nothing can block on a send).
#[cfg(test)]
fn detached_owner_commands() -> mpsc::WeakSender<super::OwnerRequest> {
    mpsc::channel(1).0.downgrade()
}

impl SharedResources {
    /// Gives this composition its trial world, once, before its first trial.
    pub(crate) fn set_trial_world(&self, world: Arc<TrialWorld>) {
        assert!(
            self.shared.trial_world_for_tests.set(world).is_ok(),
            "one world per composition"
        );
    }

    pub(crate) fn trial_world(&self) -> Option<&Arc<TrialWorld>> {
        self.shared.trial_world_for_tests.get()
    }

    /// The smallest construction seam for the dialer resume cases (leaf RESUME-2): a handle over
    /// an empty slot. Every retained operation answers its typed `Closed` at once — `resolve`
    /// and `resolve_fresh` find no retained maintenance and answer `RuntimeError::Closed` before
    /// any owner command is sent, `punch_address` reads the empty slot and answers `None`, and
    /// `release_relay` answers `NetworkError::Closed` — so a dial that falls through a failed
    /// resume ends fast and contacts nothing.
    #[cfg(test)]
    pub(crate) fn detached_for_tests() -> Self {
        Self {
            shared: detached_shared_state(),
            owner_commands: detached_owner_commands(),
        }
    }

    /// Pairs with [`Self::detached_for_tests`] for the hit accept-arm case: a start handle over
    /// the same empty slot, with no owner task and no outcome.
    #[cfg(test)]
    pub(crate) fn detached_start_for_tests() -> super::SharedResourcesStart {
        super::SharedResourcesStart {
            shared: detached_shared_state(),
            owner_commands: None,
            task: None,
            outcome: None,
            names: None,
            names_failure: None,
        }
    }

    #[cfg(test)]
    pub(crate) async fn submit_watcher_snapshot_for_tests(
        &self,
        address: EndpointAddr,
    ) -> Result<(), RuntimeError> {
        let commands = slot_lock(&self.shared.slot)
            .resources
            .as_ref()
            .and_then(|resources| resources.maintenance.as_ref())
            .map(|maintenance| maintenance.commands.clone())
            .ok_or(RuntimeError::Closed)?;
        Maintenance::submit_for_tests(&commands, address).await
    }

    /// Test-only completion barrier: the reply resolves from the active
    /// resolver's own completion event, so `true` proves the cancel request
    /// was processed and the resolver future drained. Without an active
    /// resolver it answers immediately.
    #[cfg(test)]
    pub(crate) async fn resolve_idle_for_tests(&self) -> bool {
        let commands = slot_lock(&self.shared.slot)
            .resources
            .as_ref()
            .and_then(|resources| resources.maintenance.as_ref())
            .map(|maintenance| maintenance.commands.clone());
        match commands {
            Some(commands) => Maintenance::resolve_idle_for_tests(&commands).await,
            None => false,
        }
    }

    /// Direct publisher-watch state of the retained Mainline owner, independent
    /// of maintenance removal.
    #[cfg(test)]
    pub(crate) fn mainline_publication_status_for_tests(
        &self,
    ) -> Option<crate::native_discovery::runtime::publisher::PublicationStatus> {
        slot_lock(&self.shared.slot)
            .resources
            .as_ref()
            .and_then(|resources| resources.owner.as_ref())
            .map(RuntimeOwner::publication_status)
    }

    /// Clones the retained Mainline owner's publication observer so tests can
    /// observe held cleanup cancellation directly.
    #[cfg(test)]
    pub(crate) fn mainline_cleanup_observer_for_tests(&self) -> Option<n0_mainline::Observer> {
        self.shared
            .cleanup_hold_observer_for_tests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Test-only Mainline actor routing id, captured at the owner stage so
    /// regressions can assert a resolve target is an isolated owned query.
    #[cfg(test)]
    pub(crate) fn mainline_actor_id_for_tests(&self) -> Option<n0_mainline::Id> {
        *self
            .shared
            .mainline_actor_id_for_tests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Arms the unique Mainline cleanup hold over the retained owner's
    /// publication observer; `Err(())` when the owner stage never stored one.
    #[cfg(test)]
    pub(crate) fn mainline_cleanup_hold_for_tests(&self) -> Result<n0_mainline::CleanupHold, ()> {
        let observer = self.mainline_cleanup_observer_for_tests().ok_or(())?;
        observer.hold_cleanup().map_err(|_| ())
    }

    #[cfg(test)]
    pub(crate) fn arm_native_close_fault_for_tests(&self) {
        self.shared
            .native_close_fault_for_tests
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn arm_mainline_close_skip_for_tests(&self) {
        self.shared
            .mainline_close_skip_for_tests
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn arm_ygg_close_fault_for_tests(&self) {
        self.shared
            .close_fault_for_tests
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) async fn ygg_bridge_probe_for_tests(
        &self,
        peer: [u8; 32],
        budget: std::time::Duration,
    ) -> Result<std::time::Duration, shaar_ygg::ProbeError> {
        let bridge = slot_lock(&self.shared.slot)
            .resources
            .as_ref()
            .and_then(|resources| resources.ygg.as_ref())
            .and_then(|ygg| ygg.bridge.as_ref())
            .cloned()
            .ok_or(shaar_ygg::ProbeError::Closed)?;
        bridge.probe(peer, budget).await
    }

    /// Test-only handle to the retained Yggdrasil bridge (a real `Arc`
    /// clone): probes and the dropped-datagram counter run on it without
    /// borrowing the composition. `Err(())` when no bridge is retained.
    #[cfg(test)]
    pub(crate) fn ygg_bridge_for_tests(&self) -> Result<std::sync::Arc<shaar_ygg::YggBridge>, ()> {
        slot_lock(&self.shared.slot)
            .resources
            .as_ref()
            .and_then(|resources| resources.ygg.as_ref())
            .and_then(|ygg| ygg.bridge.as_ref())
            .cloned()
            .ok_or(())
    }

    #[cfg(test)]
    pub(crate) fn endpoint_for_tests<R>(
        &self,
        f: impl FnOnce(&SignaledEndpoint) -> R,
    ) -> Option<R> {
        self.with_endpoint(f)
    }

    /// Test-only: the maintenance command route of the live composition.
    pub(crate) fn maintenance_commands_for_tests(
        &self,
    ) -> Option<mpsc::Sender<super::maintain::MaintenanceCommand>> {
        let slot = slot_lock(&self.shared.slot);
        slot.resources
            .as_ref()?
            .maintenance
            .as_ref()
            .map(|maintenance| maintenance.commands.clone())
    }

    /// Clones the retained owner's publication watch so tests await real
    /// publisher changes instead of polling readiness queries.
    #[cfg(test)]
    pub(crate) fn publication_watch_for_tests(&self) -> Option<watch::Receiver<PublicationStatus>> {
        self.shared
            .publication_watch_for_tests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|w| w.publication.clone())
    }

    #[cfg(test)]
    pub(crate) fn resolver_idle_for_tests(&self) -> Option<IdleWatch> {
        self.shared
            .publication_watch_for_tests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|w| w.idle.clone())
    }
}

impl Maintenance {
    /// Spawns a task that acknowledges the watcher stop and then panics,
    /// producing a deterministic terminal join failure.
    #[cfg(test)]
    pub(crate) fn spawn_failing_for_tests() -> Self {
        let (commands, _receiver) = mpsc::channel(super::maintain::COMMANDS);
        let (stop, _stopped) = oneshot::channel();
        let (watcher_stopped_tx, watcher_stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = watcher_stopped_tx.send(());
            panic!("injected maintenance task failure");
        });
        Self {
            commands,
            votes: watch::channel(None).1,
            hint: watch::channel(None).1,
            outer: OuterAddress::default(),
            renewed: watch::channel(None).1,
            mapping_watch: watch::channel(None).0,
            ygg_mapping: watch::channel(None).0,
            chain_watch: watch::channel(None).0,
            client_idle: watch::channel(false).0,
            stop: Some(stop),
            task: Some(task),
            watcher_stopped: Some(watcher_stopped),
            terminal_failure: None,
        }
    }

    /// Test-only spawn of the REAL `maintain` loop (PORT-1-3D, the only test
    /// constructor, per the round-two scope). Production wiring stays in
    /// `Maintenance::spawn`; here the vote watch is INJECTED — the owner's
    /// reflexive `public_address_watch` is never read — so tests drive votes
    /// directly without awaiting real 60-second windows, and the keeper watch
    /// installs through the returned handle's `hand_mapping_watch` exactly as
    /// on the Server. `maintain` itself is `pub(crate)` only for this caller.
    #[cfg(test)]
    pub(crate) fn spawn_controlled_for_tests(
        owner: RuntimeOwner,
        watcher: impl super::maintain::handle::EndpointWatch + 'static,
        publish: PublishAddress,
        votes: watch::Receiver<Option<std::net::IpAddr>>,
        withheld: bool,
    ) -> Self {
        let (commands, rx) = mpsc::channel(super::maintain::COMMANDS);
        let (stop, stopped) = oneshot::channel();
        let (watcher_stopped_tx, watcher_stopped) = oneshot::channel();
        let (mapping_watch, install) = watch::channel(None);
        let (ygg_mapping, ygg_mapping_install) = watch::channel(None);
        let (chain_watch, chain_install) = watch::channel(None);
        let (client_idle, idle) = watch::channel(false);
        // The loop gets a CLONE of the injected receiver; the original stays
        // in the returned handle, never moved and never duplicated elsewhere.
        let loop_votes = votes.clone();
        let outer = OuterAddress::default();
        let loop_outer = outer.clone();
        // The sink installed with `install_sink` on the spawning thread is
        // captured here, so the loop's `emit` lines reach the test channel.
        let task = tokio::spawn(SinkContext::capture().wrap(async move {
            let mut owner = owner;
            super::maintain::maintain(
                &mut owner,
                watcher,
                publish,
                rx,
                stopped,
                (install, chain_install, idle),
                ygg_mapping_install,
                Some(loop_votes),
                (withheld, true),
                (None, watch::channel(None).0),
                loop_outer,
            )
            .await;
            let _ = watcher_stopped_tx.send(());
            super::maintain::MaintenanceExit {
                owner,
                faulted: false,
            }
        }));
        Self {
            commands,
            votes,
            hint: watch::channel(None).1,
            outer,
            renewed: watch::channel(None).1,
            mapping_watch,
            ygg_mapping,
            chain_watch,
            client_idle,
            stop: Some(stop),
            task: Some(task),
            watcher_stopped: Some(watcher_stopped),
            terminal_failure: None,
        }
    }
}

pub(crate) struct StageControls {
    pub(crate) after_bridge: Option<(oneshot::Receiver<()>, oneshot::Sender<()>)>,
    pub(crate) after_native_close: Option<(oneshot::Receiver<()>, oneshot::Sender<()>)>,
}

pub(super) struct StageGates {
    pub(super) after_bridge: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    pub(super) after_native_close: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    pub(super) native_bind: Option<SocketAddr>,
}

#[expect(
    clippy::type_complexity,
    reason = "Returns both endpoints of two one-shot stage gates"
)]
pub(super) fn stage_pair() -> (
    (oneshot::Sender<()>, oneshot::Receiver<()>),
    (oneshot::Receiver<()>, oneshot::Sender<()>),
) {
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    ((entered_tx, release_rx), (entered_rx, release_tx))
}

/// Hands the freshly started owner's publication watch and Mainline actor id to the test
/// accessors of `SharedResources`.
#[cfg(test)]
pub(super) async fn register_owner_for_tests(shared: &super::SharedState, owner: &RuntimeOwner) {
    *shared
        .publication_watch_for_tests
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(OwnerWatches {
        publication: owner.publication_watch(),
        idle: owner.reflexive_control().idle_watch_for_tests(),
    });
    let actor_id: n0_mainline::Id = *owner
        .dht_handle()
        .expect("owned mainline DHT handle")
        .info()
        .await
        .expect("mainline actor info")
        .id();
    *shared
        .mainline_actor_id_for_tests
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(actor_id);
}

/// Test seams of the retained startup: a payload fault, a held cleanup and paused stages.
impl SharedResourcesStart {
    pub(crate) fn start_with_payload_fault_for_tests(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
    ) -> Self {
        Self::start_seamed(
            identity,
            plan,
            limits,
            StartOptions {
                payload_fault: true,
                ..StartOptions::default()
            },
        )
    }

    pub(crate) fn start_withheld_for_tests(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
    ) -> Self {
        Self::start_seamed(
            identity,
            plan,
            limits,
            StartOptions {
                withheld: true,
                ..StartOptions::default()
            },
        )
    }

    pub(crate) fn start_with_cleanup_hold_for_tests(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
    ) -> Self {
        Self::start_seamed(
            identity,
            plan,
            limits,
            StartOptions {
                cleanup_hold: true,
                ..StartOptions::default()
            },
        )
    }

    pub(crate) fn start_paused_for_tests(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
        pause_after_bridge: bool,
        pause_after_native_close: bool,
    ) -> (Self, StageControls) {
        Self::start_gated_for_tests(
            identity,
            plan,
            limits,
            false,
            pause_after_bridge,
            pause_after_native_close,
            None,
        )
    }

    /// `native_bind` replaces the wildcard port 0, which takes a port of the fixed set that
    /// parallel cases take too: a case that rebinds the port after the close needs its own.
    pub(crate) fn start_gated_for_tests(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
        cleanup_hold: bool,
        pause_after_bridge: bool,
        pause_after_native_close: bool,
        native_bind: Option<SocketAddr>,
    ) -> (Self, StageControls) {
        let (after_bridge_gate, after_bridge) = if pause_after_bridge {
            let (gate, control) = stage_pair();
            (Some(gate), Some(control))
        } else {
            (None, None)
        };
        let (after_native_close_gate, after_native_close) = if pause_after_native_close {
            let (gate, control) = stage_pair();
            (Some(gate), Some(control))
        } else {
            (None, None)
        };
        let gates = StageGates {
            after_bridge: after_bridge_gate,
            after_native_close: after_native_close_gate,
            native_bind,
        };
        let controls = StageControls {
            after_bridge,
            after_native_close,
        };
        (
            Self::start_seamed(
                identity,
                plan,
                limits,
                StartOptions {
                    cleanup_hold,
                    gates: Some(gates),
                    ..StartOptions::default()
                },
            ),
            controls,
        )
    }

    pub(crate) fn start_shared_seamed_for_tests(
        identity: &Identity,
        plan: &ComposedStartupPlan<'_>,
        limits: Limits,
        shared_admission: bool,
        cleanup_hold: bool,
        pause_after_bridge: bool,
    ) -> (Self, StageControls) {
        let (after_bridge_gate, after_bridge) = if pause_after_bridge {
            let (gate, control) = stage_pair();
            (Some(gate), Some(control))
        } else {
            (None, None)
        };
        let controls = StageControls {
            after_bridge,
            after_native_close: None,
        };
        (
            Self::start_seamed(
                identity,
                plan,
                limits,
                StartOptions {
                    shared_admission,
                    cleanup_hold,
                    gates: Some(StageGates {
                        after_bridge: after_bridge_gate,
                        after_native_close: None,
                        native_bind: None,
                    }),
                    ..StartOptions::default()
                },
            ),
            controls,
        )
    }
}
