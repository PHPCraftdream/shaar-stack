//! The end of a destination lane: its task, and the client that a stopped task gives back.

use std::sync::{Mutex, PoisonError};

use tokio::task::{JoinError, JoinHandle};

use super::{Lane, LaneClient};

/// What is left to join of a lane.
pub(in crate::startup::facade::server) enum LaneEnd {
    Task(JoinHandle<Option<Box<LaneClient>>>),
    /// The task has ended; its client was asked to stop.
    Client(Box<LaneClient>),
}

impl LaneEnd {
    /// Joins the task and then the client it gave back. The outcome of the client is dropped; an
    /// error is a task that panicked. cancel-safe: YES, for the same value.
    pub(in crate::startup::facade::server) async fn joined(&mut self) -> Result<(), JoinError> {
        if let Self::Task(task) = self {
            match task.await {
                Ok(Some(client)) => *self = Self::Client(client),
                Ok(None) => return Ok(()),
                // The shared runtime ended with its last role, and this task with it.
                Err(error) if error.is_cancelled() => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        if let Self::Client(client) = self {
            let _ = client.wait().await;
        }
        Ok(())
    }

    /// Whether nothing is left to join but a result.
    pub(super) fn is_finished(&self) -> bool {
        matches!(self, Self::Task(task) if task.is_finished())
    }
}

/// The end of a lane while a caller joins it; it goes back when that caller is dropped.
struct Joining<'a> {
    slot: &'a Mutex<Option<LaneEnd>>,
    end: Option<LaneEnd>,
}

impl Drop for Joining<'_> {
    fn drop(&mut self) {
        if let Some(end) = self.end.take() {
            *self.slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(end);
        }
    }
}

impl Lane {
    /// Joins the lane, if it has a task: a cancelled caller leaves the rest for the next one.
    /// Call this only while holding `starting` and a claim on the lane. cancel-safe: YES.
    pub(in crate::startup::facade::server) async fn joined(&self) -> Result<(), JoinError> {
        let end = self.join.lock().expect("the peer lane join lock").take();
        let mut joining = Joining {
            slot: &self.join,
            end,
        };
        let Some(end) = joining.end.as_mut() else {
            return Ok(());
        };
        let joined = end.joined().await;
        joining.end = None;
        joined
    }
}
