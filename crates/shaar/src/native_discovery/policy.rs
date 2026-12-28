// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::codec::{DecodedRecord, PolicyRecordParts};
use iroh_base::EndpointId;
use std::{collections::BTreeMap, net::SocketAddr};

const MAX_KEYS: usize = 64;
const MAX_RECORD_BYTES: usize = 1104;
const MAX_BATCH_RECORDS: usize = 32;
const MAX_BATCH_BYTES: usize = 1104 * 32;
const MAX_ADDRESSES: usize = 4;
const MAX_METADATA_ENTRIES: usize = 1;
const MAX_USER_DATA_BYTES: usize = 245;
const MAX_AGE_US: i64 = 300_000_000;
const MAX_FUTURE_US: i64 = 30_000_000;
const MAX_CACHE_US: u64 = 30_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ClockSample {
    pub(super) wall_us: i64,
    pub(super) monotonic_us: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecordObservation {
    pub(super) sequence: i64,
    pub(super) signed_at_us: i64,
    pub(super) signed_bytes: Vec<u8>,
    pub(super) addresses: Vec<SocketAddr>,
    pub(super) ygg_peers: Vec<String>,
    pub(super) metadata: Vec<(String, String)>,
    verified_key: Option<EndpointId>,
}
impl RecordObservation {
    #[cfg(test)]
    pub(super) fn fixture(
        sequence: i64,
        signed_at_us: i64,
        signed_bytes: Vec<u8>,
        addresses: Vec<SocketAddr>,
    ) -> Self {
        Self {
            sequence,
            signed_at_us,
            signed_bytes,
            addresses,
            ygg_peers: Vec::new(),
            metadata: Vec::new(),
            verified_key: None,
        }
    }
}
impl From<DecodedRecord> for RecordObservation {
    fn from(record: DecodedRecord) -> Self {
        let PolicyRecordParts {
            key,
            signed_sequence: sequence,
            signed_at_us,
            signed_bytes,
            canonical_addresses: addresses,
            ygg_peers,
            metadata,
        } = record.into_policy_parts();
        Self {
            sequence,
            signed_at_us,
            signed_bytes,
            addresses,
            ygg_peers,
            metadata,
            verified_key: Some(key),
        }
    }
}
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "only tests build the non-network sources")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum QuerySource {
    Network,
    CacheOnly,
    LocalActivePut,
}
#[derive(Clone, Debug)]
pub(super) struct CompletedQuery {
    source: QuerySource,
    completed_at: ClockSample,
    records: Vec<RecordObservation>,
}
impl CompletedQuery {
    pub(super) fn new(
        source: QuerySource,
        completed_at: ClockSample,
        records: Vec<RecordObservation>,
    ) -> Self {
        Self {
            source,
            completed_at,
            records,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordError {
    Unauthorized,
    Capacity,
    InvalidSequence,
    Replay,
    TooOld,
    TooFarFuture,
    CacheMiss,
    CacheExpired,
    EqualSequenceConflict,
    ClockFault,
    DeadlineOverflow,
    InvalidObservation,
    BatchTooLarge,
}
#[derive(Clone, Debug)]
struct PeerState {
    winner: Option<RecordObservation>,
    conflict: bool,
    cache_deadline: Option<u64>,
}
impl PeerState {
    fn new() -> Self {
        Self {
            winner: None,
            conflict: false,
            cache_deadline: None,
        }
    }
}
#[derive(Debug)]
pub(super) enum PreparedQuery {
    ExpiredCacheOnly,
    Conflict(ConflictCommit),
    Deliver(DeliverCommit),
}
#[derive(Debug)]
pub(super) struct ConflictCommit {
    key: EndpointId,
    winner: Option<RecordObservation>,
}
#[derive(Debug)]
pub(super) struct DeliverCommit {
    key: EndpointId,
    winner: Option<RecordObservation>,
}
#[derive(Debug)]
pub(super) struct PolicyOwner {
    peers: BTreeMap<EndpointId, PeerState>,
    previous_clock: Option<ClockSample>,
    clock_fault: bool,
}
impl PolicyOwner {
    pub(super) fn new() -> Self {
        Self {
            peers: BTreeMap::new(),
            previous_clock: None,
            clock_fault: false,
        }
    }
    pub(super) fn admit_expected_key(&mut self, key: EndpointId) -> Result<(), RecordError> {
        if self.clock_fault {
            return Err(RecordError::ClockFault);
        }
        if self.peers.contains_key(&key) {
            return Ok(());
        }
        if self.peers.len() == MAX_KEYS {
            return Err(RecordError::Capacity);
        }
        self.peers.insert(key, PeerState::new());
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn complete_query(
        &mut self,
        key: EndpointId,
        query: CompletedQuery,
    ) -> Result<(), RecordError> {
        // Direct policy callers sample receipt and use together, so the
        // completion sample doubles as the current-use sample.
        let completed_at = query.completed_at;
        match self.prepare_query(key, query)? {
            PreparedQuery::ExpiredCacheOnly => Ok(()),
            PreparedQuery::Conflict(outcome) => {
                self.commit_query_conflict(outcome);
                Err(RecordError::EqualSequenceConflict)
            }
            PreparedQuery::Deliver(outcome) => {
                self.commit_query_deliver(
                    outcome,
                    completed_at.monotonic_us,
                    completed_at.wall_us,
                )?;
                Ok(())
            }
        }
    }
    /// Prepares a query completion. Winner and cache-deadline state are not
    /// mutated here; the returned plan is applied only by the commit methods,
    /// so a caller can run its final checks between preparation and commit.
    /// Clock bookkeeping (`observe_clock`) intentionally runs first: a
    /// backward sample faults the owner at once and clears usable cache
    /// deadlines while replay watermarks are retained.
    /// `query.completed_at` is the backend receipt sample and anchors the
    /// cache receipt deadline; signed-age freshness is re-checked at the
    /// commit point against the caller's current-use wall time.
    pub(super) fn prepare_query(
        &mut self,
        key: EndpointId,
        mut query: CompletedQuery,
    ) -> Result<PreparedQuery, RecordError> {
        self.observe_clock(query.completed_at)?;
        if !self.peers.contains_key(&key) {
            return Err(RecordError::Unauthorized);
        }
        if query.source != QuerySource::Network {
            self.lookup_cache(key, query.completed_at)?;
            return Ok(PreparedQuery::ExpiredCacheOnly);
        }
        if query.records.is_empty() {
            return Err(RecordError::CacheMiss);
        }
        if query.records.len() > MAX_BATCH_RECORDS {
            return Err(RecordError::BatchTooLarge);
        }
        let mut batch_bytes = 0_usize;
        for record in &query.records {
            if record.verified_key.is_some_and(|verified| verified != key) {
                return Err(RecordError::Unauthorized);
            }
            if record.signed_bytes.len() > MAX_RECORD_BYTES {
                return Err(RecordError::BatchTooLarge);
            }
            batch_bytes = batch_bytes
                .checked_add(record.signed_bytes.len())
                .ok_or(RecordError::BatchTooLarge)?;
            if batch_bytes > MAX_BATCH_BYTES {
                return Err(RecordError::BatchTooLarge);
            }
        }
        let now_wall_us = query.completed_at.wall_us;
        let mut rejected = RecordError::TooOld;
        query
            .records
            .retain_mut(|record| match validate_batch_record(now_wall_us, record) {
                Ok(()) => true,
                Err(error) => {
                    rejected = match (rejected, error) {
                        (RecordError::TooFarFuture, _) | (_, RecordError::TooFarFuture) => {
                            RecordError::TooFarFuture
                        }
                        (RecordError::InvalidSequence, _) | (_, RecordError::InvalidSequence) => {
                            RecordError::InvalidSequence
                        }
                        (RecordError::InvalidObservation, _) => RecordError::InvalidObservation,
                        (_, other) => other,
                    };
                    false
                }
            });
        if query.records.is_empty() {
            return Err(rejected);
        }
        let peer = self.peers.get_mut(&key).ok_or(RecordError::Unauthorized)?;
        let mut conflict = false;
        let mut chosen: Option<&RecordObservation> = None;
        let mut maximum: Option<i64> = None;
        for record in &query.records {
            if maximum.is_none_or(|seen| record.sequence > seen) {
                maximum = Some(record.sequence);
                chosen = Some(record);
                conflict = false;
            } else if maximum == Some(record.sequence)
                && chosen.is_some_and(|old| old.signed_bytes != record.signed_bytes)
            {
                conflict = true;
            }
        }
        let maximum = maximum.ok_or(RecordError::CacheMiss)?;
        let mut supersedes = false;
        if let Some(winner) = &peer.winner {
            if maximum < winner.sequence {
                return Err(RecordError::Replay);
            }
            supersedes = maximum > winner.sequence;
            if maximum == winner.sequence
                && query
                    .records
                    .iter()
                    .filter(|record| record.sequence == maximum)
                    .any(|record| record.signed_bytes != winner.signed_bytes)
            {
                conflict = true;
            }
        }
        let chosen = chosen.ok_or(RecordError::CacheMiss)?;
        if conflict {
            let winner = (supersedes || peer.winner.is_none()).then(|| chosen.clone());
            return Ok(PreparedQuery::Conflict(ConflictCommit { key, winner }));
        }
        if peer.conflict
            && peer
                .winner
                .as_ref()
                .is_some_and(|winner| maximum <= winner.sequence)
        {
            return Err(RecordError::EqualSequenceConflict);
        }
        let changed = peer
            .winner
            .as_ref()
            .is_none_or(|winner| chosen.sequence > winner.sequence);
        Ok(PreparedQuery::Deliver(DeliverCommit {
            key,
            winner: changed.then(|| chosen.clone()),
        }))
    }

    /// Applies a prepared delivery commit and returns the winner addresses.
    /// Must stay synchronous so a caller's pre-commit deadline check remains
    /// the last observation before the mutation. `receipt_monotonic_us` is
    /// the backend receipt monotonic `R` and `use_wall_us` is the
    /// current-use wall time `W` sampled at the commit point: the signed age
    /// is re-checked against the 300-second limit here, and the cache
    /// deadline is `R + min(30s, max(0, 300s - max(0, W - signed)))`, so a
    /// verification or scheduling delay can neither admit an age-expired
    /// immediate result nor extend signed freshness.
    pub(super) fn commit_query_deliver(
        &mut self,
        outcome: DeliverCommit,
        receipt_monotonic_us: u64,
        use_wall_us: i64,
    ) -> Result<&[SocketAddr], RecordError> {
        let signed_at_us = match outcome.winner.as_ref() {
            Some(winner) => winner.signed_at_us,
            None => {
                let peer = self
                    .peers
                    .get(&outcome.key)
                    .ok_or(RecordError::Unauthorized)?;
                peer.winner
                    .as_ref()
                    .ok_or(RecordError::CacheMiss)?
                    .signed_at_us
            }
        };
        let remaining = check_freshness(use_wall_us, signed_at_us)?;
        let cache_deadline = receipt_monotonic_us
            .checked_add(remaining.min(MAX_CACHE_US))
            .ok_or(RecordError::DeadlineOverflow)?;
        let peer = self
            .peers
            .get_mut(&outcome.key)
            .ok_or(RecordError::Unauthorized)?;
        if let Some(winner) = outcome.winner {
            peer.winner = Some(winner);
            peer.conflict = false;
        }
        peer.cache_deadline = Some(cache_deadline);
        Ok(peer
            .winner
            .as_ref()
            .ok_or(RecordError::CacheMiss)?
            .addresses
            .as_slice())
    }

    /// `commit_query_deliver` for a partial walk, which proves nothing about newer records:
    /// the lease of an unchanged winner stays as it was and a new winner gets none.
    pub(super) fn commit_query_partial(
        &mut self,
        outcome: DeliverCommit,
        receipt_monotonic_us: u64,
        use_wall_us: i64,
    ) -> Result<&[SocketAddr], RecordError> {
        let key = outcome.key;
        let changed = outcome.winner.is_some();
        let previous = self.peers.get(&key).and_then(|peer| peer.cache_deadline);
        self.commit_query_deliver(outcome, receipt_monotonic_us, use_wall_us)?;
        let peer = self.peers.get_mut(&key).ok_or(RecordError::Unauthorized)?;
        peer.cache_deadline = if changed { None } else { previous };
        let winner = peer.winner.as_ref().ok_or(RecordError::CacheMiss)?;
        Ok(winner.addresses.as_slice())
    }

    /// Applies a prepared equal-sequence conflict commit; the caller reports
    /// `EqualSequenceConflict` afterwards.
    pub(super) fn commit_query_conflict(&mut self, outcome: ConflictCommit) {
        let Some(peer) = self.peers.get_mut(&outcome.key) else {
            return;
        };
        if let Some(winner) = outcome.winner {
            peer.winner = Some(winner);
        }
        peer.conflict = true;
        peer.cache_deadline = None;
    }

    /// Terminal clock fault reported by the shared publisher sampling path:
    /// usable cache deadlines are dropped immediately, while the replay state
    /// (sequence watermarks and conflict flags) is retained for the owner
    /// lifetime.
    pub(super) fn note_terminal_clock_fault(&mut self) {
        self.clock_fault = true;
        for peer in self.peers.values_mut() {
            peer.cache_deadline = None;
        }
    }
    #[cfg(test)]
    pub(super) fn complete_query_addresses(
        &mut self,
        key: EndpointId,
        query: CompletedQuery,
    ) -> Result<&[SocketAddr], RecordError> {
        // Direct policy callers sample receipt and use together, so the
        // completion sample doubles as the current-use sample.
        let completed_at = query.completed_at;
        match self.prepare_query(key, query)? {
            PreparedQuery::ExpiredCacheOnly => Err(RecordError::CacheExpired),
            PreparedQuery::Conflict(outcome) => {
                self.commit_query_conflict(outcome);
                Err(RecordError::EqualSequenceConflict)
            }
            PreparedQuery::Deliver(outcome) => {
                self.commit_query_deliver(outcome, completed_at.monotonic_us, completed_at.wall_us)
            }
        }
    }
    pub(super) fn lookup_cache(
        &mut self,
        key: EndpointId,
        now: ClockSample,
    ) -> Result<(), RecordError> {
        self.observe_clock(now)?;
        let peer = self.peers.get(&key).ok_or(RecordError::Unauthorized)?;
        if peer.conflict {
            return Err(RecordError::EqualSequenceConflict);
        }
        let winner = peer.winner.as_ref().ok_or(RecordError::CacheMiss)?;
        let deadline = peer.cache_deadline.ok_or(RecordError::CacheExpired)?;
        if now.monotonic_us >= deadline {
            return Err(RecordError::CacheExpired);
        }
        check_freshness(now.wall_us, winner.signed_at_us)?;
        Ok(())
    }
    pub(super) fn query_required(
        &mut self,
        key: EndpointId,
        now: ClockSample,
    ) -> Result<bool, RecordError> {
        self.observe_clock(now)?;
        let peer = self.peers.get(&key).ok_or(RecordError::Unauthorized)?;
        if peer.conflict {
            return Ok(true);
        }
        let Some(winner) = &peer.winner else {
            return Ok(true);
        };
        let Some(deadline) = peer.cache_deadline else {
            return Ok(true);
        };
        if now.monotonic_us >= deadline {
            return Ok(true);
        }
        Ok(check_freshness(now.wall_us, winner.signed_at_us).is_err())
    }
    pub(super) fn addresses(
        &mut self,
        key: EndpointId,
        now: ClockSample,
    ) -> Result<&[SocketAddr], RecordError> {
        self.lookup_cache(key, now)?;
        Ok(&self
            .peers
            .get(&key)
            .ok_or(RecordError::Unauthorized)?
            .winner
            .as_ref()
            .ok_or(RecordError::CacheMiss)?
            .addresses)
    }
    #[cfg(test)]
    pub(super) fn metadata(
        &mut self,
        key: EndpointId,
        now: ClockSample,
    ) -> Result<&[(String, String)], RecordError> {
        self.lookup_cache(key, now)?;
        Ok(&self
            .peers
            .get(&key)
            .ok_or(RecordError::Unauthorized)?
            .winner
            .as_ref()
            .ok_or(RecordError::CacheMiss)?
            .metadata)
    }
    #[cfg(test)]
    pub(super) fn cache_deadline(&self, key: EndpointId) -> Option<u64> {
        self.peers.get(&key)?.cache_deadline
    }
    #[cfg(test)]
    pub(super) fn signed_timestamp(&self, key: EndpointId) -> Option<i64> {
        Some(self.peers.get(&key)?.winner.as_ref()?.signed_at_us)
    }
    /// Read only after a successful cache lookup or delivery commit, including a partial walk.
    pub(super) fn winner_details(&self, key: EndpointId) -> Option<(i64, &[String])> {
        let winner = self.peers.get(&key)?.winner.as_ref()?;
        Some((winner.sequence, &winner.ygg_peers))
    }

    /// The greatest sequence this owner has accepted or seen in conflict for `key`.
    pub(super) fn winner_sequence(&self, key: EndpointId) -> Option<i64> {
        Some(self.peers.get(&key)?.winner.as_ref()?.sequence)
    }
    #[cfg(test)]
    pub(super) fn winner_bytes(&self, key: EndpointId) -> Option<&[u8]> {
        Some(&self.peers.get(&key)?.winner.as_ref()?.signed_bytes)
    }
    #[cfg(test)]
    pub(super) fn has_conflict(&self, key: EndpointId, sequence: i64) -> bool {
        self.peers.get(&key).is_some_and(|peer| {
            peer.conflict
                && peer
                    .winner
                    .as_ref()
                    .is_some_and(|winner| winner.sequence == sequence)
        })
    }
    #[cfg(test)]
    pub(super) fn authorized_peer_count(&self) -> usize {
        self.peers.len()
    }
    #[cfg(test)]
    pub(super) fn expire_cache(&mut self, key: EndpointId) {
        if let Some(peer) = self.peers.get_mut(&key) {
            peer.cache_deadline = None;
        }
    }
    pub(super) fn observe_clock(&mut self, now: ClockSample) -> Result<(), RecordError> {
        if self.clock_fault {
            return Err(RecordError::ClockFault);
        }
        if self.previous_clock.is_some_and(|prior| {
            now.wall_us < prior.wall_us || now.monotonic_us < prior.monotonic_us
        }) {
            self.clock_fault = true;
            for peer in self.peers.values_mut() {
                peer.cache_deadline = None;
            }
            return Err(RecordError::ClockFault);
        }
        self.previous_clock = Some(now);
        Ok(())
    }
}
fn validate_batch_record(
    now_wall_us: i64,
    record: &mut RecordObservation,
) -> Result<(), RecordError> {
    check_freshness(now_wall_us, record.signed_at_us)?;
    let raw_count = record.addresses.len();
    if record.signed_bytes.is_empty()
        || raw_count > MAX_ADDRESSES
        || record.metadata.len() > MAX_METADATA_ENTRIES
        || record
            .metadata
            .iter()
            .any(|(name, value)| name != "user-data" || value.len() > MAX_USER_DATA_BYTES)
    {
        return Err(RecordError::InvalidObservation);
    }
    if sequence_from_signed(record.sequence).is_err() || record.sequence != record.signed_at_us {
        return Err(RecordError::InvalidSequence);
    }
    record.addresses = crate::native_discovery::validate_addresses(&record.addresses)
        .map_err(|_| RecordError::InvalidObservation)?;
    Ok(())
}
pub(super) fn check_freshness(now_wall_us: i64, signed_at_us: i64) -> Result<u64, RecordError> {
    if signed_at_us < 0 {
        return Err(RecordError::TooOld);
    }
    let delta = now_wall_us
        .checked_sub(signed_at_us)
        .ok_or(RecordError::TooFarFuture)?;
    if delta > MAX_AGE_US {
        return Err(RecordError::TooOld);
    }
    if delta < -MAX_FUTURE_US {
        return Err(RecordError::TooFarFuture);
    }
    Ok(MAX_AGE_US.saturating_sub(delta.max(0)) as u64)
}
/// The resolver's GET freshness hint (leaf GET-EARLY-1, G1): the same policy window
/// applied to a record item's `seq` with the resolver's clock sample.
pub(super) fn freshness_hint_for_seq(now_wall_us: i64) -> n0_mainline::FreshnessHint {
    n0_mainline::FreshnessHint::new(move |item: &n0_mainline::MutableItem| {
        check_freshness(now_wall_us, item.seq()).is_ok()
    })
}
#[cfg(test)]
pub(super) fn sequence_from_unsigned(value: u64) -> Result<i64, RecordError> {
    i64::try_from(value).map_err(|_| RecordError::InvalidSequence)
}
pub(super) fn sequence_from_signed(value: i64) -> Result<i64, RecordError> {
    if value < 0 {
        Err(RecordError::InvalidSequence)
    } else {
        Ok(value)
    }
}
