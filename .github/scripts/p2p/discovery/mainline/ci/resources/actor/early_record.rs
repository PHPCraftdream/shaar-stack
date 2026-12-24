// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Leaf LOOKUP-EARLY-RECORD: a record GET whose hint opted in is handed over a short time
//! after the first item that the hint calls usable. Only the greatest sequence held counts.

use std::time::Duration;

use tracing::debug;

use super::IterativeQuery;
use crate::common::MutableItem;
use crate::core::Response;
use crate::resource::FreshnessHint;

/// Replies of one round leave together and differ by their round-trip times, so this lets a
/// newer replica of the same round arrive. It stays well under the 500 ms request floor.
const EARLY_SETTLE: Duration = Duration::from_millis(150);

#[derive(Debug, Default)]
pub(super) struct EarlyRecord {
    /// The greatest sequence held.
    top: Option<i64>,
    /// An item of that sequence is usable.
    usable: bool,
    /// Two values share that sequence.
    split: bool,
    /// When the first usable item arrived; a later one does not restart the time.
    since: Option<tokio::time::Instant>,
}

impl EarlyRecord {
    /// Takes one stored item; `held` includes it.
    pub(super) fn note(&mut self, hint: &FreshnessHint, item: &MutableItem, held: &[Response]) {
        let sequence = item.seq();
        if self.top.is_some_and(|top| sequence < top) {
            return;
        }
        if self.top != Some(sequence) {
            self.top = Some(sequence);
            self.usable = false;
            self.split = false;
        }
        self.split |= held.iter().any(|response| {
            matches!(response, Response::Mutable(other)
                if other.seq() == sequence && other.value() != item.value())
        });
        if !self.usable && hint.delivers_early(item) {
            self.usable = true;
            self.since.get_or_insert_with(tokio::time::Instant::now);
        }
    }

    fn due(&self) -> Option<tokio::time::Instant> {
        let since = self.since.filter(|_| self.usable && !self.split)?;
        Some(since + EARLY_SETTLE)
    }
}

impl IterativeQuery {
    /// When this walk may be handed over early; `None` once a joiner cleared the hint.
    pub(crate) fn owned_early_due(&self) -> Option<tokio::time::Instant> {
        self.owned_fresh_hint.as_ref()?;
        self.early.due()
    }

    /// The `Done query` counts of a walk that is handed over early.
    pub(crate) fn note_early_done(&self) {
        let ports: std::collections::HashSet<u16> = self
            .public_address_votes
            .keys()
            .map(|address| address.port())
            .collect();
        debug!(
            closest = ?self.closest.len(),
            visited = ?(self.visited.len() + self.owned_visited.as_ref().map_or(0, |store| store.len())),
            responders = ?self.responders.len(),
            voted = ?self.public_address_votes.values().sum::<u32>(),
            voted_addresses = ?self.public_address_votes.len(),
            voted_ports = ?ports.len(),
            "Done query"
        );
    }
}
