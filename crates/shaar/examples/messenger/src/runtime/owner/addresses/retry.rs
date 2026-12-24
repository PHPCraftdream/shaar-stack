//! Another try, by itself, for an address that is down for a passing reason.
//!
//! While it waits it keeps its place among the live addresses, the model shows it on its
//! way up and the page shows it waiting.

use shaar::{SdkError, ServingState};
use tokio::time::Instant;

use super::super::{Env, Owner};
use super::{Lifecycle, Live, Stage};
use crate::bridge::ErrorCode;
use crate::core::proto::{RETRY_MAX, retry_delay};
use crate::core::state::{AddressId, RunState};
use crate::runtime::errors::lasting;
use crate::runtime::net::Net;

/// Why a host did not start.
pub(super) struct Failure {
    pub(super) code: ErrorCode,
    /// No retry can heal it.
    pub(super) lasting: bool,
}

impl Failure {
    pub(super) fn lasting(code: ErrorCode) -> Self {
        Self {
            code,
            lasting: true,
        }
    }

    pub(super) fn passing(code: ErrorCode) -> Self {
        Self {
            code,
            lasting: false,
        }
    }
}

impl From<&SdkError> for Failure {
    fn from(error: &SdkError) -> Self {
        Self {
            code: ErrorCode::from(error),
            lasting: lasting(error),
        }
    }
}

/// The run of failures of one address that is wanted up.
#[derive(Default)]
pub(super) struct Retry {
    failures: u32,
    /// Since when the latest host has been up.
    up_since: Option<Instant>,
}

impl<N: Net> Lifecycle<N> {
    /// When the next waiting address is to be tried.
    pub(in crate::runtime::owner) fn next_start_due(&self) -> Option<Instant> {
        self.live
            .values()
            .filter_map(|live| match live.stage {
                Stage::Waiting { due } => Some(due),
                _ => None,
            })
            .min()
    }
}

impl<E: Env> Owner<E> {
    /// The time of `Lifecycle::next_start_due` has come.
    pub(in crate::runtime::owner) fn on_start_due(&mut self) {
        let now = Instant::now();
        let due: Vec<AddressId> = self
            .lifecycle
            .live
            .iter()
            .filter(|(_, live)| matches!(live.stage, Stage::Waiting { due } if due <= now))
            .map(|(&address, _)| address)
            .collect();
        for address in due {
            self.launch_host(address);
        }
    }

    /// Takes a down address to be tried again. The first failure of a run is told.
    pub(super) fn wait_to_retry(&mut self, address: AddressId, code: ErrorCode) {
        let retry = self.lifecycle.retries.entry(address).or_default();
        let told = retry.failures > 0;
        let delay = retry_delay(retry.failures);
        retry.failures = retry.failures.saturating_add(1);
        retry.up_since = None;
        self.lifecycle.starts += 1;
        let epoch = self.lifecycle.starts;
        let stage = Stage::Waiting {
            due: Instant::now() + delay,
        };
        self.lifecycle.live.insert(address, Live { epoch, stage });
        self.observe_serving(address, ServingState::Starting);
        self.output.waiting.insert(address);
        self.output.addresses = true;
        if !told {
            self.output.error(code);
        }
    }

    /// Forgets the failures of an address and ends its wait, when it waits.
    pub(super) fn cancel_retry(&mut self, address: AddressId) {
        self.lifecycle.retries.remove(&address);
        if matches!(
            self.lifecycle.stage_mut(address),
            Some(Stage::Waiting { .. })
        ) {
            self.lifecycle.live.remove(&address);
            self.output.waiting.remove(&address);
            self.show_serving(address, ServingState::Stopped);
        }
    }

    /// A removal stops a waiting address first.
    pub(super) fn drop_waiting(&mut self, address: AddressId) {
        if matches!(
            self.lifecycle.stage_mut(address),
            Some(Stage::Waiting { .. })
        ) {
            self.set_wanted(address, RunState::Stopped);
            self.cancel_retry(address);
        }
    }

    pub(super) fn note_up(&mut self, address: AddressId) {
        if let Some(retry) = self.lifecycle.retries.get_mut(&address) {
            retry.up_since = Some(Instant::now());
        }
    }

    /// A host that was up for the longest pause ends the run of failures before it.
    pub(super) fn note_ended(&mut self, address: AddressId) {
        if let Some(retry) = self.lifecycle.retries.get_mut(&address)
            && retry
                .up_since
                .take()
                .is_some_and(|since| since.elapsed() >= RETRY_MAX)
        {
            retry.failures = 0;
        }
    }
}
