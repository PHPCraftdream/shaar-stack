//! The observable lifecycle control handle of a running Server.
//!
//! One shared cell carries the monotonic state watch, the bounded event
//! stream and the stop trigger of one Server. The role publishes `Serving`
//! when it announces ready and `Stopped` when it ends; a stop request
//! publishes `Stopping` and wakes the role's stop future.

use std::fmt;
use std::sync::Arc;

use tokio::sync::{broadcast, watch};

/// The most lifecycle events one receiver may lag behind before it reports
/// `Lagged`; the state watch is always current regardless.
pub(in crate::startup::facade) const EVENT_CAPACITY: usize = 16;

/// The lifecycle state of a running Server.
///
/// The states only move forward: [`ServingState::Starting`] is the initial
/// state, then `Serving`, `Stopping` and `Stopped`; `Stopped` is final and a
/// later request changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServingState {
    /// The Server was asked to start and has not announced ready yet.
    Starting,
    /// The Server is up and serving.
    Serving,
    /// A stop was requested and the Server is closing.
    Stopping,
    /// The Server role has ended.
    Stopped,
}

impl ServingState {
    /// The monotonic rank; a transition only moves to a higher rank.
    const fn rank(self) -> u8 {
        match self {
            Self::Starting => 0,
            Self::Serving => 1,
            Self::Stopping => 2,
            Self::Stopped => 3,
        }
    }
}

/// One lifecycle change of a Server.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerEvent {
    /// The Server entered the given state.
    State(ServingState),
}

/// The shared lifecycle cell of one Server.
pub(in crate::startup::facade) struct ControlCell {
    state: watch::Sender<ServingState>,
    events: broadcast::Sender<ServerEvent>,
    stop: watch::Sender<bool>,
}

impl ControlCell {
    /// Creates a cell in [`ServingState::Starting`].
    pub(in crate::startup::facade) fn new() -> Self {
        let (state, _) = watch::channel(ServingState::Starting);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let (stop, _) = watch::channel(false);
        Self {
            state,
            events,
            stop,
        }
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

    /// Moves the state forward to `next`, publishing it exactly once; a state
    /// at or behind the current one is ignored. The event is sent under the
    /// watch's write lock, so events reach receivers in state order.
    pub(in crate::startup::facade) fn advance(&self, next: ServingState) {
        self.state.send_if_modified(|current| {
            if next.rank() > current.rank() {
                *current = next;
                let _ = self.events.send(ServerEvent::State(next));
                true
            } else {
                false
            }
        });
    }

    /// Publishes `Stopping` and wakes the role's stop future.
    pub(in crate::startup::facade) fn request_stop(&self) {
        self.advance(ServingState::Stopping);
        self.stop.send_replace(true);
    }

    /// A receiver that resolves once a stop was requested on this cell.
    pub(in crate::startup::facade) fn stop_receiver(&self) -> watch::Receiver<bool> {
        self.stop.subscribe()
    }

    /// Publishes `Stopped`, the final state.
    pub(in crate::startup::facade) fn stopped(&self) {
        self.advance(ServingState::Stopped);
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
/// behind `state`. `request_stop` stops the Server synchronously and
/// idempotently from any clone; stopping is terminal.
#[derive(Clone)]
pub struct ServerControl {
    cell: Arc<ControlCell>,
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

    /// A watch of the authoritative lifecycle state; a new receiver sees the
    /// current value immediately.
    pub fn status(&self) -> watch::Receiver<ServingState> {
        self.cell.status()
    }

    /// A bounded stream of lifecycle events (capacity 16). A slow receiver
    /// observes `RecvError::Lagged` and then reads `state()` for the current
    /// value, which is always current.
    pub fn events(&self) -> broadcast::Receiver<ServerEvent> {
        self.cell.events()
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
