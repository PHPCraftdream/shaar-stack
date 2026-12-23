//! The record lookup of a dial attempt: its time budget and the candidate list and resolve
//! observation that [`NativeDialer`] takes from the answer.

use std::net::SocketAddr;
use std::time::Duration;

use iroh_base::EndpointId;
use tokio::time::Instant;

use crate::network::observe::ResolveObservation;
use crate::path::DialError;
use crate::startup::resources::HeldLookup;
use crate::startup::role::client::candidates::{candidate_is_local, without_failed};

use super::{NativeDialer, NativePort};

/// Maximum direct addresses carried from one resolve (matches the
/// composition's snapshot bound).
const MAX_CANDIDATES: usize = crate::startup::resources::MAX_SNAPSHOT_ADDRESSES;

/// Hard ceiling for one Mainline resolve inside a dial attempt.
const RESOLVE_BUDGET: Duration = Duration::from_secs(5);

/// Longest an attempt waits for the record lookup while a punch channel exists. A live lookup
/// takes 6 to 10 s against a 3 s attempt, so waiting it out ended every attempt before its
/// punch phase began (live smoke 43784413811: nine attempts, `reason=deadline` after 0 ms).
const RESOLVE_BUDGET_WITH_PUNCH: Duration = Duration::from_secs(1);

/// The instant by which the record lookup of this attempt must have answered.
pub(super) fn resolve_budget(now: Instant, deadline: Instant, punch_present: bool) -> Instant {
    let ceiling = if punch_present {
        RESOLVE_BUDGET_WITH_PUNCH
    } else {
        RESOLVE_BUDGET
    };
    deadline.min(now + ceiling)
}

impl<P: NativePort> NativeDialer<P> {
    /// One Mainline resolve (or none) for the route decision. Classifies the
    /// EXISTING resolver result into the stable route-line observation (no new
    /// network call) and fills the candidate list.
    pub(super) async fn resolve_candidates(
        &mut self,
        deadline: Instant,
    ) -> Result<ResolveObservation, DialError> {
        // Test-only marker: this is the entry of the search step, not a started DHT lookup.
        #[cfg(test)]
        if let Some(events) = &self.events {
            events.record_trace("resolve-entry", None);
        }
        let listed = self.candidates.len();
        let observation = if let Some(lane) = &mut self.lane {
            // The list is the lane's: nothing here shrinks it for good or looks the record up,
            // the role does. With a punch link the attempt after a failed public address leaves
            // it out, so the punch has the whole of it; the one after dials it again.
            self.candidates.clear();
            let by = resolve_budget(Instant::now(), deadline, self.punch.is_some());
            lane.informed = lane.addresses.list(&mut self.candidates, by).await;
            if self.punch.is_some() {
                self.candidates
                    .retain(|a| candidate_is_local(*a) || !self.failed.contains(a));
            }
            self.failed.clear();
            ResolveObservation::cached(self.candidates.len(), 0)
        } else if listed > 0 {
            // Candidates already carried: the configured hint, or the retained
            // list of an earlier resolve. No lookup happens this dial.
            let (record, hint) = if self.hint_count > 0 {
                (0, listed)
            } else {
                (listed, 0)
            };
            ResolveObservation::cached(record, hint)
        } else {
            let key = EndpointId::from_bytes(self.peer.as_bytes()).map_err(|_| DialError)?;
            let punching = self.punch.is_some() || self.carrier_punch.is_some();
            let budget = resolve_budget(Instant::now(), deadline, punching);
            // A lookup an earlier attempt stopped waiting for finishes "late" (FIX-2 trace): its
            // own task reports the existing-format line when it finishes, even without another
            // dial, and this attempt only collects the answer (leaf LOOKUP-LATE-1).
            let held = self.pending_resolve.get_or_insert_with(|| {
                HeldLookup::start(self.resources.clone(), key, self.refresh_after_loss)
            });
            let answer = held.wait(budget).await;
            // A collected or spent lookup leaves the slot, so the next attempt starts afresh.
            if answer.is_some() || held.is_spent() {
                self.pending_resolve = None;
            }
            match answer {
                Some((_, Ok(resolved))) => {
                    let mut addresses: Vec<SocketAddr> = resolved
                        .addresses()
                        .iter()
                        .take(MAX_CANDIDATES)
                        .copied()
                        .collect();
                    std::mem::swap(&mut self.candidates, &mut addresses);
                    self.refresh_after_loss = false;
                    let record = self.candidates.len();
                    without_failed(&mut self.candidates, &self.failed);
                    ResolveObservation::from_answer(Some(record))
                }
                // A failed or unfinished lookup answers nothing (stable value: timeout).
                Some((_, Err(_))) | None => ResolveObservation::from_answer(None),
            }
        };
        let _ = self.note.send(Some(observation));
        Ok(observation)
    }
}
