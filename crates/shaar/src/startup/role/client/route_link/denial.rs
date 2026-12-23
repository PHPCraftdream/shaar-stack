//! The access denial that a native dialer received, in whichever phase of its attempts.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::LaneDial;
use crate::network::NetworkError;
use crate::startup::role::client::spray::{Real, SprayDial};

/// Set once by the first denial and never cleared; clones share it, so the candidate
/// connects of one dial can note theirs.
#[derive(Clone, Default)]
pub(in crate::startup) struct Denial(Arc<AtomicBool>);

impl Denial {
    /// Keeps a denial; every other failure changes nothing.
    pub(in crate::startup) fn note(&self, error: NetworkError) {
        if error == NetworkError::AccessDenied {
            self.0.store(true, Ordering::Release);
        }
    }

    pub(in crate::startup) fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Whether the dialer is denied: by what it noted, by a lane's lost link, or by the
    /// handover of a birthday trial, whose report is taken here and told to a lane.
    pub(in crate::startup::role) fn settled(
        &self,
        trial: Option<&SprayDial<Real>>,
        lane: Option<&LaneDial>,
    ) -> bool {
        if trial.is_some_and(|trial| trial.denial().take()) {
            self.note(NetworkError::AccessDenied);
            if let Some(lane) = lane {
                lane.tell(NetworkError::AccessDenied);
            }
        }
        self.is_set() || lane.is_some_and(|lane| lane.denied)
    }
}
