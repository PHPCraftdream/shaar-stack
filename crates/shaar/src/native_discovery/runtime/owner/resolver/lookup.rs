// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! The network lookup of a record (leaf PKARR-4): the DHT and, beside it, the public pkarr relays.

use std::future::Future;
use std::sync::atomic::Ordering;
use std::time::Duration;

use iroh_base::EndpointId;
use n0_mainline::{MutableItem, OwnedDhtHandle, OwnedQueryCompletion, ResourceError};

use super::super::super::clock::ClockSample;
use super::super::{RuntimeError, RuntimeOwner};
use super::{ResolveError, ResolvedAddresses};
use crate::native_discovery::policy::RecordError;
use crate::native_discovery::runtime::publisher::relay::{Answer, Fetched, RelayRead, read_line};
use crate::network::observe::emit;

/// The next answer of the lookup's relay reads, or `None` when there are none (or none are left).
async fn relay_answer(reads: &mut Option<RelayRead>) -> Option<Answer> {
    match reads {
        Some(reads) => reads.next().await,
        None => None,
    }
}

/// The hard bound of one ordinary routing-table size reading: short enough to stay
/// beside the walk, capped by the walk deadline itself (`sample_cutoff`).
const GROWTH_SAMPLE_BOUND: Duration = Duration::from_millis(250);

/// The cutoff of one size reading: `GROWTH_SAMPLE_BOUND` from `now`, never past the
/// walk deadline, so a reading can never outlive the walk it annotates.
pub(super) fn sample_cutoff(
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> tokio::time::Instant {
    deadline.min(now + GROWTH_SAMPLE_BOUND)
}

/// One ordinary routing-table size reading of the DHT actor (`routing_table_size`,
/// the plain bucket node count, never the signed-peers referral table): `None` when
/// the read failed or was bounded out by `cutoff`.
pub(super) async fn routing_size(
    handle: &OwnedDhtHandle,
    cutoff: tokio::time::Instant,
) -> Option<usize> {
    bounded_count(
        async move {
            handle
                .info()
                .await
                .ok()
                .map(|info| info.routing_table_size())
        },
        cutoff,
    )
    .await
}

/// The production-used sampling wrapper: one reading, polled against its cutoff,
/// `None` when the reading is absent, late or failed. Production feeds it the DHT
/// actor's `info()` future (through `routing_size`); the scripted sampler cases
/// feed it any future of the same shape, so the cutoff semantics are the exact
/// production ones.
pub(super) async fn bounded_count<F>(read: F, cutoff: tokio::time::Instant) -> Option<usize>
where
    F: Future<Output = Option<usize>>,
{
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(cutoff) => None,
        count = read => count,
    }
}

/// The strict growth decision over the two ordinary routing-table readings: both
/// must be present and the post-receipt count strictly larger. An absent, failed or
/// late reading on either side is negative, and so are an equal and a shrinking
/// count — including a referral-only change (the signed-peers table growing alone,
/// which `routing_table_size` never counts) and the actual responder merely
/// re-reporting an unchanged ordinary table.
pub(super) fn grew(baseline: Option<usize>, end: Option<usize>) -> bool {
    matches!((baseline, end), (Some(before), Some(after)) if after > before)
}

impl RuntimeOwner {
    /// One network lookup of `key` (leaf PKARR-4): the DHT lookup and, beside it, one `GET` per
    /// configured pkarr relay. The first record that passes the policy is delivered and the rest
    /// is dropped; a relay answer that is not such a record is a miss and changes nothing. When
    /// the DHT ends with a miss while requests are still in flight, those are awaited (each ends
    /// by its own bound), never past `deadline`. With no relay this is the DHT lookup alone.
    /// cancel-safe: NO — a completion may be consumed; the retained owner still owns cleanup.
    pub(in crate::native_discovery::runtime::owner) async fn network_lookup(
        &mut self,
        key: EndpointId,
        deadline: tokio::time::Instant,
        sample: ClockSample,
    ) -> Result<ResolvedAddresses, RuntimeError> {
        let handle = self.dht.as_ref().ok_or(RuntimeError::Closed)?.handle();
        let target = MutableItem::target_from_key(key.as_bytes(), None);
        // The baseline ordinary routing-table size reading is a locally pinned
        // future, created before the GET and polled alongside it in the loop below
        // (no barrier, no detached task): it is awaited only in the exact cache-miss
        // path; a relay success or any non-miss outcome drops it without waiting.
        let baseline = routing_size(
            &handle,
            sample_cutoff(tokio::time::Instant::now(), deadline),
        );
        tokio::pin!(baseline);
        // `Some` once the concurrent baseline reading completed inside the loop.
        let mut baseline_done: Option<Option<usize>> = None;
        let mut reads = self
            .reader
            .as_mut()
            .map(|reader| reader.begin(key, tokio::time::Instant::now()));
        // The mode is explicit, not inferred: the product remote-record resolve opts
        // in, at admission, through `resolve_mutable_until_reseeded` — the design's
        // public sibling of `resolve_mutable_until_with_hint` on the recipe-generated
        // `n0-mainline` `OwnedDhtHandle` (`.github/scripts/p2p/discovery/mainline/owner.rs`).
        // The freshness hint only reports the policy freshness window applied to each
        // item's `seq` with the exact clock sample this lookup already acquired; it
        // never gates the conditional re-seed of a normally finished empty walk.
        let hint = Some(crate::native_discovery::policy::freshness_hint_for_seq(
            sample.wall_us,
        ));
        let dht = handle.resolve_mutable_until_reseeded(target, deadline, hint);
        tokio::pin!(dht);
        let result = loop {
            tokio::select! {
                biased;
                // The baseline's size request is issued without waiting for its
                // response; while it is still pending the DHT arm is polled in
                // that same select. Once the sample finishes, the guard below
                // disables the arm.
                size = &mut baseline, if baseline_done.is_none() => {
                    baseline_done = Some(size);
                }
                result = &mut dht => break result,
                Some(answer) = relay_answer(&mut reads) => {
                    if let Some(resolved) = self.take_relay_answer(key, answer, deadline).await {
                        return Ok(resolved);
                    }
                }
            }
        };
        let partial = matches!(&result, Ok(completion) if completion.is_partial());
        let mut dht_outcome = self.complete_dht(key, result, deadline).await;
        // The one end reading, at most once, taken only for the exact policy cache
        // miss and only here — after the receipt and its policy processing, before
        // any potentially long relay wait. Both readings carry the same 250 ms /
        // deadline cutoff; strict growth reclassifies the miss in place, and the
        // reclassified miss still flows into the relay wait below — a configured
        // relay holding a valid record can still win before the retry, and the
        // eventual miss stays growth-typed for the retry task.
        if matches!(
            &dht_outcome,
            Err(RuntimeError::Resolve(ResolveError::Policy(
                RecordError::CacheMiss
            )))
        ) {
            // The end read is bounded to 250 ms and the walk deadline. Relay
            // reads are not polled during it; they resume right after. Since
            // this pause occurs only after a DHT miss, a ready relay answer is
            // delayed by at most this bound.
            let end = routing_size(
                &handle,
                sample_cutoff(tokio::time::Instant::now(), deadline),
            )
            .await;
            let before = match baseline_done {
                Some(before) => before,
                None => baseline.await,
            };
            if grew(before, end) {
                dht_outcome = Err(RuntimeError::Resolve(ResolveError::CacheMissAfterGrowth));
            }
        }
        match (dht_outcome, reads) {
            (Err(miss), Some(reads))
                if !reads.is_empty()
                    && (matches!(miss, RuntimeError::Resolve(_) | RuntimeError::Resource(_))
                        // A refused partial walk ended early: the relays keep their time.
                        || (partial && matches!(miss, RuntimeError::DeadlineExceeded))) =>
            {
                self.await_relays(key, reads, miss, deadline).await
            }
            (outcome, _) => outcome,
        }
    }

    async fn complete_dht(
        &mut self,
        key: EndpointId,
        result: Result<OwnedQueryCompletion, ResourceError>,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, RuntimeError> {
        let completion = result.map_err(|error| match error {
            ResourceError::DeadlineExceeded => RuntimeError::DeadlineExceeded,
            other => RuntimeError::Resource(other),
        })?;
        let sample = match self.clock.sample() {
            Ok(sample) => sample,
            Err(error) => {
                self.resolver.note_terminal_clock_fault();
                self.clock_fault.store(true, Ordering::Release);
                let _ = tokio::time::timeout_at(deadline, self.withdraw())
                    .await
                    .map_err(|_| RuntimeError::DeadlineExceeded)?;
                return Err(error);
            }
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(RuntimeError::DeadlineExceeded);
        }
        let partial = completion.is_partial();
        self.resolver
            .complete(key, completion, sample, deadline)
            .await
            .map_err(|error| match error {
                // A clock fault and a signed equivocation are findings, however the walk ended.
                ResolveError::Policy(
                    RecordError::ClockFault | RecordError::EqualSequenceConflict,
                ) => RuntimeError::Resolve(error),
                // A walk cut by its deadline that fails validation ends as the deadline does.
                ResolveError::Policy(_) | ResolveError::Decode(_) if partial => {
                    RuntimeError::DeadlineExceeded
                }
                ResolveError::DeadlineExceeded => RuntimeError::DeadlineExceeded,
                other => RuntimeError::Resolve(other),
            })
    }

    /// The DHT lookup ended with `miss`; a relay may still hold the record.
    async fn await_relays(
        &mut self,
        key: EndpointId,
        mut reads: RelayRead,
        miss: RuntimeError,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, RuntimeError> {
        loop {
            let answer = tokio::select! {
                answer = reads.next() => answer,
                () = tokio::time::sleep_until(deadline) => None,
            };
            let Some(answer) = answer else {
                return Err(miss);
            };
            if let Some(resolved) = self.take_relay_answer(key, answer, deadline).await {
                return Ok(resolved);
            }
        }
    }

    /// One relay answer: its trace line, the silence after a `429` and, for a packet, the same
    /// decode and policy as a DHT item. `Some` delivers the record; anything else is a miss.
    async fn take_relay_answer(
        &mut self,
        key: EndpointId,
        answer: Answer,
        deadline: tokio::time::Instant,
    ) -> Option<ResolvedAddresses> {
        let Answer {
            index,
            fetched,
            elapsed,
        } = answer;
        let mut delivered = None;
        let token = match &fetched {
            Fetched::Found(body) => {
                if let Ok(sample) = self.clock.sample() {
                    delivered = self
                        .resolver
                        .complete_relay(key, body, sample, deadline)
                        .await
                        .ok();
                }
                let class = if delivered.is_some() {
                    "found"
                } else {
                    "rejected"
                };
                class.to_owned()
            }
            other => other.token(),
        };
        if fetched == Fetched::RateLimited
            && let Some(reader) = self.reader.as_mut()
        {
            reader.silence(index, tokio::time::Instant::now());
        }
        emit(read_line(index, &token, elapsed));
        delivered
    }
}
