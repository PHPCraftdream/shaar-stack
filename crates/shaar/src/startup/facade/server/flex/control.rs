//! The observable lifecycle control handle of a running Server.
//!
//! One shared cell carries the lifecycle state watch, the bounded event
//! stream, the admission gate and the stop trigger of one Server. The role
//! publishes `Serving` when it announces ready and `Stopped` when it ends;
//! `pause` and `resume` move between `Serving` and `Paused`, flip the
//! admission gate in the same watch update and drive the composition's
//! publication control; a stop request publishes `Stopping` and wakes the
//! role's stop future.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use tokio::sync::{broadcast, watch};

use crate::network::{Allowlist, RefusalReceiver};
use crate::startup::resources::{PublicationControl, PublicationControlError};
use crate::startup::role::server::dispatch::AdmissionGate;
use crate::startup::{NodeBoard, NodeStatus};

/// The most events one receiver may lag behind before it reports
/// `Lagged`; the state watch is always current regardless.
pub(in crate::startup::facade) const EVENT_CAPACITY: usize = 16;

/// The lifecycle state of a running Server.
///
/// [`ServingState::Starting`] is the initial state, unless the Server starts
/// paused, when the first observable state is [`ServingState::Paused`].
/// `Serving` and `Paused` move back and forth with `resume` and `pause`;
/// `Stopping` follows a stop request and `Stopped` is final, so a later
/// request changes nothing.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServingState {
    /// The Server was asked to start and has not announced ready yet.
    Starting,
    /// The Server is up and serving.
    Serving,
    /// Admission is closed and the record is withdrawn; live sessions continue.
    Paused,
    /// A stop was requested and the Server is closing.
    Stopping,
    /// The Server role has ended.
    Stopped,
}

impl fmt::Display for ServingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Starting => "starting",
            Self::Serving => "serving",
            Self::Paused => "paused",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
        })
    }
}

/// The outcome of a publication attempt or a change of publication owner.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicationOutcome {
    /// A nonempty address list was published, including each successful periodic
    /// refresh. Empty lists emit no success event.
    Published,
    /// A publication attempt or periodic refresh failed without a clock fault.
    Failing {
        /// Zero on the first maintenance attempt; increases on consecutive retries.
        /// Independent periodic refreshes always report zero and do not advance backoff.
        retry_step: usize,
    },
    /// The current owner detected a terminal clock fault.
    ClockFault,
    /// Maintenance adopted a new owner, not necessarily published yet.
    Replaced,
}

/// One lifecycle or publication change of a Server.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerEvent {
    /// The Server entered the given state.
    State(ServingState),
    /// A publication outcome; this does not change the serving state.
    Publication(PublicationOutcome),
}

/// Why a pause or resume request was refused or failed.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// The Server is stopping or has stopped; pause and resume are refused.
    Closed,
    /// A later pause overtook this resume before its publication finished.
    Superseded,
    /// The Server is not in a state where pause or resume can act.
    /// `State(Paused)` comes only from the publish gate of a
    /// [`Rotator`](crate::Rotator): a call of `pause` holds the Server.
    State(ServingState),
    /// The state changed, but the publication request failed; the typed
    /// failure carries no internals.
    Publication(PublicationFailure),
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("the Server is stopping or has stopped"),
            Self::Superseded => f.write_str("a later pause overtook this resume"),
            Self::State(ServingState::Paused) => f.write_str("a pause holds the Server"),
            Self::State(state) => write!(f, "the Server cannot pause or resume while {state}"),
            Self::Publication(failure) => write!(f, "publication control failed: {failure}"),
        }
    }
}

impl std::error::Error for ControlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Publication(failure) => Some(failure),
            Self::Closed | Self::Superseded | Self::State(_) => None,
        }
    }
}

/// Why the publication side of a pause or resume did not complete.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicationFailure {
    /// The publication owner or the maintenance loop is closed or terminal.
    Closed,
    /// The request did not complete within its bound.
    Timeout,
    /// The publisher returned an error for the request.
    Failed,
    /// The Server has no address to publish, so there is no record.
    NoAddress,
}

impl fmt::Display for PublicationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "the publication owner is closed",
            Self::Timeout => "the publication request timed out",
            Self::Failed => "the publication request failed",
            Self::NoAddress => "there is no address to publish",
        })
    }
}

impl std::error::Error for PublicationFailure {}

impl From<PublicationControlError> for ControlError {
    fn from(error: PublicationControlError) -> Self {
        match error {
            PublicationControlError::Closed => Self::Publication(PublicationFailure::Closed),
            PublicationControlError::Superseded => Self::Superseded,
            PublicationControlError::Timeout => Self::Publication(PublicationFailure::Timeout),
            PublicationControlError::Failed => Self::Publication(PublicationFailure::Failed),
            PublicationControlError::NoAddress => Self::Publication(PublicationFailure::NoAddress),
        }
    }
}

/// The shared lifecycle cell of one Server.
pub(in crate::startup::facade) struct ControlCell {
    state: watch::Sender<ServingState>,
    events: broadcast::Sender<ServerEvent>,
    stop: watch::Sender<bool>,
    gate: AdmissionGate,
    /// Paused by a call of `pause` and not resumed since; written under the
    /// state watch's write lock.
    held: AtomicBool,
    /// Whether the state asks for no record: true while `Paused`, written under
    /// the same lock and read by the publication owner on each command.
    withheld: Arc<AtomicBool>,
    /// The live allowed-key table the endpoints, the ingress and the public access
    /// calls share.
    allowlist: Allowlist,
    /// Whether the Server has a rotation confirmation hook.
    confirms: bool,
    publication: OnceLock<PublicationControl>,
    node: NodeBoard,
}

impl ControlCell {
    /// Creates a cell in [`ServingState::Starting`] with `gate` and `allowlist`.
    pub(in crate::startup::facade) fn new(gate: AdmissionGate, allowlist: Allowlist) -> Self {
        Self::with_state(ServingState::Starting, gate, allowlist)
    }

    /// Creates a cell already in [`ServingState::Paused`] with the closed
    /// `gate` and `allowlist`; no event is published at birth.
    pub(in crate::startup::facade) fn paused(gate: AdmissionGate, allowlist: Allowlist) -> Self {
        Self::with_state(ServingState::Paused, gate, allowlist)
    }

    fn with_state(initial: ServingState, gate: AdmissionGate, allowlist: Allowlist) -> Self {
        let (state, _) = watch::channel(initial);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let (stop, _) = watch::channel(false);
        Self {
            state,
            events,
            stop,
            gate,
            held: AtomicBool::new(false),
            withheld: Arc::new(AtomicBool::new(initial == ServingState::Paused)),
            allowlist,
            confirms: false,
            publication: OnceLock::new(),
            node: NodeBoard::default(),
        }
    }

    /// Where the parts of this Server write the states of its listeners.
    pub(in crate::startup::facade) fn node(&self) -> NodeBoard {
        self.node.clone()
    }

    /// Records whether rotations of this Server can be confirmed.
    pub(in crate::startup::facade) fn with_confirmation(mut self, confirms: bool) -> Self {
        self.confirms = confirms;
        self
    }

    /// Whether rotations of this Server can be confirmed.
    pub(in crate::startup::facade) fn confirms(&self) -> bool {
        self.confirms
    }

    /// The current lifecycle state.
    pub(in crate::startup::facade) fn state(&self) -> ServingState {
        *self.state.borrow()
    }

    /// A watch receiver of the authoritative lifecycle state.
    pub(in crate::startup::facade) fn status(&self) -> watch::Receiver<ServingState> {
        self.state.subscribe()
    }

    /// A bounded receiver of lifecycle events.
    pub(in crate::startup::facade) fn events(&self) -> broadcast::Receiver<ServerEvent> {
        self.events.subscribe()
    }

    pub(in crate::startup::facade) async fn observe_publication(
        &self,
        control: &PublicationControl,
    ) -> Result<(), PublicationControlError> {
        control.observe(self.events.downgrade()).await
    }

    /// Installs the composition's publication control once; later calls are
    /// ignored. A Direct Server never installs one.
    pub(in crate::startup::facade) fn install_publication(&self, control: PublicationControl) {
        let control = control.following(Arc::clone(&self.withheld));
        let _ = self.publication.set(control);
    }

    /// The composition's publication control once the composed role started;
    /// `None` before ready and for a Direct Server.
    pub(in crate::startup::facade) fn publication(&self) -> Option<&PublicationControl> {
        self.publication.get()
    }

    /// The live allowed-key table shared by the endpoints, the ingress and the
    /// public access calls.
    pub(in crate::startup::facade) fn allowlist(&self) -> &Allowlist {
        &self.allowlist
    }

    /// Announces ready: `Starting -> Serving` with `State(Serving)`; any other
    /// state, including a start-paused `Paused` cell, publishes nothing. The
    /// event is sent under the watch's write lock, so events reach receivers
    /// in state order.
    pub(in crate::startup::facade) fn serving(&self) {
        self.state.send_if_modified(|current| {
            if *current == ServingState::Starting {
                *current = ServingState::Serving;
                let _ = self.events.send(ServerEvent::State(ServingState::Serving));
                true
            } else {
                false
            }
        });
    }

    /// Closes admission and moves to `Paused`: `Serving -> Paused` closes the
    /// gate and publishes `State(Paused)`; a repeated pause in `Paused`
    /// changes no state and publishes nothing; `Starting` is refused with
    /// `State(Starting)`; `Stopping` and `Stopped` are refused with `Closed`.
    /// Both accepted cases hold the Server. The hold, the gate flip and the
    /// event happen under the watch's write lock.
    pub(in crate::startup::facade) fn pause(&self) -> Result<(), ControlError> {
        let mut result = Err(ControlError::Closed);
        self.state.send_if_modified(|current| match *current {
            ServingState::Starting => {
                result = Err(ControlError::State(ServingState::Starting));
                false
            }
            ServingState::Serving => {
                self.held.store(true, Ordering::SeqCst);
                self.gate.close();
                self.withheld.store(true, Ordering::SeqCst);
                *current = ServingState::Paused;
                let _ = self.events.send(ServerEvent::State(ServingState::Paused));
                result = Ok(());
                true
            }
            ServingState::Paused => {
                self.held.store(true, Ordering::SeqCst);
                result = Ok(());
                false
            }
            ServingState::Stopping | ServingState::Stopped => {
                result = Err(ControlError::Closed);
                false
            }
        });
        result
    }

    /// Reopens admission and moves to `Serving`: `Paused -> Serving` lifts a
    /// hold, opens the gate and publishes `State(Serving)`; a repeated resume
    /// in `Serving` changes nothing and publishes nothing; `Starting` is refused
    /// with `State(Starting)`; `Stopping` and `Stopped` are refused with
    /// `Closed`. The gate flip and the event happen under the watch's write lock.
    pub(in crate::startup::facade) fn resume(&self) -> Result<(), ControlError> {
        self.reopen(true)
    }

    /// [`ControlCell::resume`] that lifts no hold: a held Server is refused
    /// with `State(Paused)` and stays as it is.
    pub(in crate::startup::facade) fn resume_unheld(&self) -> Result<(), ControlError> {
        self.reopen(false)
    }

    /// Whether a call of `pause` holds the Server.
    pub(in crate::startup::facade) fn held(&self) -> bool {
        self.held.load(Ordering::SeqCst)
    }

    fn reopen(&self, lift: bool) -> Result<(), ControlError> {
        let mut result = Err(ControlError::Closed);
        self.state.send_if_modified(|current| match *current {
            ServingState::Starting => {
                result = Err(ControlError::State(ServingState::Starting));
                false
            }
            ServingState::Serving => {
                result = Ok(());
                false
            }
            ServingState::Paused if !lift && self.held() => {
                result = Err(ControlError::State(ServingState::Paused));
                false
            }
            ServingState::Paused => {
                self.held.store(false, Ordering::SeqCst);
                *current = ServingState::Serving;
                self.gate.open();
                self.withheld.store(false, Ordering::SeqCst);
                let _ = self.events.send(ServerEvent::State(ServingState::Serving));
                result = Ok(());
                true
            }
            ServingState::Stopping | ServingState::Stopped => {
                result = Err(ControlError::Closed);
                false
            }
        });
        result
    }

    /// Publishes `Stopping` from any non-final state and wakes the role's stop
    /// future; `Stopping` and `Stopped` publish nothing.
    pub(in crate::startup::facade) fn request_stop(&self) {
        self.state.send_if_modified(|current| match *current {
            ServingState::Starting | ServingState::Serving | ServingState::Paused => {
                *current = ServingState::Stopping;
                let _ = self.events.send(ServerEvent::State(ServingState::Stopping));
                true
            }
            ServingState::Stopping | ServingState::Stopped => false,
        });
        self.stop.send_replace(true);
    }

    /// A receiver that resolves once a stop was requested on this cell.
    pub(in crate::startup::facade) fn stop_receiver(&self) -> watch::Receiver<bool> {
        self.stop.subscribe()
    }

    /// Publishes `Stopped` from any non-final state; `Stopped` publishes
    /// nothing. A role that ends without a stop request reaches `Stopped`
    /// from `Starting`, `Serving` or `Paused` with only `State(Stopped)`.
    pub(in crate::startup::facade) fn stopped(&self) {
        self.node.ended();
        self.state.send_if_modified(|current| match *current {
            ServingState::Stopped => false,
            ServingState::Starting
            | ServingState::Serving
            | ServingState::Paused
            | ServingState::Stopping => {
                *current = ServingState::Stopped;
                let _ = self.events.send(ServerEvent::State(ServingState::Stopped));
                true
            }
        });
    }

    /// Test-only: whether new sessions are currently admitted by the gate.
    #[cfg(test)]
    pub(in crate::startup::facade) fn admission_open(&self) -> bool {
        self.gate.is_open()
    }

    /// Test-only: sends one event without moving the state.
    #[cfg(test)]
    pub(in crate::startup::facade) fn publish_for_test(&self, event: ServerEvent) {
        let _ = self.events.send(event);
    }
}

/// Resolves once a stop was requested on `stopped`.
pub(in crate::startup::facade) async fn stop_requested(stopped: &mut watch::Receiver<bool>) {
    if !*stopped.borrow_and_update() {
        let _ = stopped.changed().await;
    }
}

/// Publishes `Stopped` when the Server role future ends, including on a panic.
pub(in crate::startup::facade) struct StopGuard(Arc<ControlCell>);

impl StopGuard {
    pub(in crate::startup::facade) fn new(cell: Arc<ControlCell>) -> Self {
        Self(cell)
    }
}

impl Drop for StopGuard {
    fn drop(&mut self) {
        self.0.stopped();
    }
}

/// A cloneable handle to the lifecycle of one running Server.
///
/// [`ServerControl::state`] is authoritative and never blocks; `status`
/// watches it, and `events` is a bounded stream of transitions that may lag
/// behind `state`. `pause` and `resume` close and reopen admission and drive
/// publication; `request_stop` stops the Server synchronously and
/// idempotently from any clone; stopping is terminal.
#[derive(Clone)]
pub struct ServerControl {
    pub(super) cell: Arc<ControlCell>,
}

impl ServerControl {
    /// Wraps the shared cell of one Server.
    pub(in crate::startup::facade) fn from_cell(cell: Arc<ControlCell>) -> Self {
        Self { cell }
    }

    /// The current lifecycle state; synchronous and never blocking.
    pub fn state(&self) -> ServingState {
        self.cell.state()
    }

    /// The states of the Yggdrasil listener and the relay of this Server, told as they change;
    /// a new receiver sees the present ones. A Server without a node keeps both `Off`.
    pub fn node(&self) -> watch::Receiver<NodeStatus> {
        self.cell.node.subscribe()
    }

    /// A watch of the authoritative lifecycle state; a new receiver sees the
    /// current value immediately.
    pub fn status(&self) -> watch::Receiver<ServingState> {
        self.cell.status()
    }

    /// The bounded refusal observer of the Server's live allowlist
    /// (#963.2): an authenticated data peer key the admission lookup finds
    /// absent is recorded with a local timestamp; an unbound hit, an
    /// explicit refusal, a control-only attempt or a source mismatch is
    /// never recorded. Every call takes the live table's write lock and
    /// returns a receiver over the same log, which queues the first 32
    /// distinct keys: any attempt while the log is busy counts in the
    /// shared overflow count, even a duplicate of a queued key; otherwise a
    /// duplicate keeps the queued record's first timestamp, and a new key
    /// while the log is full counts instead. A record names the
    /// authenticated handshake key, not a guaranteed caller identity. The
    /// call never touches admission.
    pub fn refusal_observer(&self) -> RefusalReceiver {
        self.cell.allowlist().install_refusal_observer()
    }

    /// A bounded stream of lifecycle and publication events (capacity 16). A slow receiver
    /// observes `RecvError::Lagged` and then reads `state()` for the current
    /// value, which is always current.
    pub fn events(&self) -> broadcast::Receiver<ServerEvent> {
        self.cell.events()
    }

    /// Pauses the Server: admission of NEW sessions closes, the published
    /// record is withdrawn, and every live session keeps running. A paused
    /// Server looks to a client like an unknown or removed key: the same
    /// access-denied close code and no wire change. The withdraw cancels
    /// in-flight PUTs, stops the refresh and hides the local generation, but
    /// it does not delete records already replicated in the DHT (they expire
    /// by their TTL). A Direct Server has no publication, so only its state
    /// and admission gate change. Resolves after the withdraw result; a
    /// failed withdraw leaves the Server `Paused` and a later `pause` retries.
    /// The pause holds the Server, also one that was `Paused` already (a
    /// start-paused one): the publish gate of a
    /// [`Rotator`](crate::Rotator) does not open it until `resume` is called.
    /// A `resume` that overtakes this pause wins: the record follows the later
    /// call, and a pause whose withdraw had not started yet answers `Ok(())`
    /// without one.
    /// cancel-safe: YES — the state change and the admission gate flip commit
    /// before the first `.await`; once its command is queued the maintenance
    /// task owns the withdraw, so a dropped future leaves the Server `Paused`
    /// and a repeated `pause` repeats the withdraw request.
    pub async fn pause(&self) -> Result<(), ControlError> {
        self.cell.pause()?;
        if let Some(publication) = self.cell.publication() {
            publication.pause().await.map_err(ControlError::from)?;
        }
        Ok(())
    }

    /// Resumes the Server: admission reopens at once and the published
    /// record is republished as a fresh newer record. Resolves with the
    /// publish result; a failed publish returns the typed error while the
    /// state is already `Serving`, and so does an empty address list
    /// (`NoAddress`). A later refresh of a published record that fails is not
    /// reported by `resume`. A Direct Server has no publication, so
    /// only its state and admission gate change. A stop requested after a
    /// pause is terminal: `resume` then fails with `Closed`. It lifts the hold
    /// of an earlier `pause`. A `pause` that overtakes this resume wins: the
    /// record stays withdrawn and `resume` fails with `Superseded` unless its
    /// publication had already finished.
    /// cancel-safe: YES — the state change and the admission gate flip commit
    /// before the first `.await`; once its command is queued the maintenance
    /// task owns the republish, so a dropped future leaves the Server
    /// `Serving` and a repeated `resume` repeats the publish request.
    pub async fn resume(&self) -> Result<(), ControlError> {
        self.cell.resume()?;
        if let Some(publication) = self.cell.publication() {
            publication.resume().await.map_err(ControlError::from)?;
        }
        Ok(())
    }

    /// The resume of a `Rotator`'s publish gate: a `resume` that does not undo a
    /// pause. A held Server is refused with `State(Paused)`, also when the pause
    /// came while the record was being published.
    pub(in crate::startup::facade) async fn resume_unheld(&self) -> Result<(), ControlError> {
        self.cell.resume_unheld()?;
        let Some(publication) = self.cell.publication() else {
            return Ok(());
        };
        let published = publication.resume().await;
        if self.cell.held() {
            // The withdraw of that pause may have been queued before the publish.
            publication.pause().await.map_err(ControlError::from)?;
            return Err(ControlError::State(ServingState::Paused));
        }
        published.map_err(ControlError::from)
    }

    /// Asks the Server to stop, synchronously and idempotently. It has the
    /// same effect as [`RunningServer::request_stop`] but needs no `&mut` and
    /// may be called from any clone. cancel-safe: N/A.
    ///
    /// [`RunningServer::request_stop`]:
    ///     crate::startup::facade::RunningServer::request_stop
    pub fn request_stop(&self) {
        self.cell.request_stop();
    }

    /// Whether a stop was requested or the Server already ended.
    pub(in crate::startup::facade) fn is_stopping(&self) -> bool {
        matches!(self.state(), ServingState::Stopping | ServingState::Stopped)
    }
}

impl fmt::Debug for ServerControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerControl")
            .field("state", &self.state())
            .finish()
    }
}
