// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

#[cfg(test)]
#[path = "growth_tests.rs"]
mod growth_tests;
mod lookup;

use iroh_base::EndpointId;
use n0_mainline::{FreshnessHint, OwnedDhtHandle, OwnedQueryCompletion};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};

use super::super::clock::{Clock, ClockSample};
use crate::identity::address_key::AddressKey;
use crate::native_discovery::codec::{
    DecodeError, decode_mutable_record, decode_relay_record, decode_replicas,
};
use crate::native_discovery::policy::{
    ClockSample as PolicyClock, CompletedQuery, PolicyOwner, PreparedQuery, QuerySource,
    RecordError, RecordObservation, check_freshness, freshness_hint_for_seq,
};
use crate::network::observe::{self, PortMapping};

/// Owner-wide delivery budget: at most this many results (network or
/// cached) can be held by callers at once.
const DELIVERY_RESULTS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ResolveError {
    Policy(RecordError),
    /// The exact empty-record cache miss, observed while the ordinary DHT routing
    /// table strictly grew between the walk's concurrent baseline reading and the
    /// post-receipt reading: the same empty walk (it renders as the identical
    /// `policy:CacheMiss` trace token), annotated so the held lookup may walk again
    /// at once — the table was still filling while the record was still absent.
    CacheMissAfterGrowth,
    Decode(DecodeError),
    NoNetworkCompletion,
    DeadlineExceeded,
    DeliveryLimit,
}

#[derive(Debug)]
pub(crate) struct ResolvedAddresses {
    addresses: Vec<SocketAddr>,
    ygg_peers: Vec<String>,
    /// The signed sequence of the winning record this result came from.
    sequence: i64,
    // Retain the actual backend result charge through delivery and caller use.
    _completion: Option<OwnedQueryCompletion>,
    // Owner-wide delivery budget charge; released when the caller drops the result.
    _delivery: OwnedSemaphorePermit,
}

impl ResolvedAddresses {
    pub(crate) fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    pub(crate) fn ygg_peers(&self) -> &[String] {
        &self.ygg_peers
    }

    /// The signed sequence of the winning record this result came from.
    pub(crate) fn sequence(&self) -> i64 {
        self.sequence
    }

    /// A result with its own delivery charge, for the cases of its holders.
    #[cfg(test)]
    pub(crate) fn for_tests(addresses: Vec<SocketAddr>) -> Self {
        Self::for_tests_with_sequence(addresses, 0)
    }

    /// A result with an explicit sequence, for the cases of its holders.
    #[cfg(test)]
    pub(crate) fn for_tests_with_sequence(addresses: Vec<SocketAddr>, sequence: i64) -> Self {
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned();
        Self {
            addresses,
            ygg_peers: Vec::new(),
            sequence,
            _completion: None,
            _delivery: permit.expect("a fresh semaphore has a permit"),
        }
    }
}

pub(super) struct ResolverState {
    policy: PolicyOwner,
    delivery: Arc<Semaphore>,
    clock: Clock,
    address_key: Option<AddressKey>,
}

impl ResolverState {
    pub(super) fn new(clock: Clock, address_key: Option<AddressKey>) -> Self {
        Self {
            policy: PolicyOwner::new(),
            delivery: Arc::new(Semaphore::new(DELIVERY_RESULTS)),
            clock,
            address_key,
        }
    }

    pub(super) fn note_terminal_clock_fault(&mut self) {
        self.policy.note_terminal_clock_fault();
    }

    #[cfg(test)]
    pub(super) fn cache_deadline(&self, key: EndpointId) -> Option<u64> {
        self.policy.cache_deadline(key)
    }

    #[cfg(test)]
    pub(super) fn winner_sequence(&self, key: EndpointId) -> Option<i64> {
        self.policy.winner_sequence(key)
    }

    /// The hint of a network lookup. Its walk may be handed over early for a record that
    /// would be accepted now and is newer than any this owner has had for `key`: when the
    /// addresses of a known record failed, the next lookup is a whole walk.
    pub(super) fn lookup_hint(&self, key: EndpointId, wall_us: i64) -> FreshnessHint {
        let known = self.policy.winner_sequence(key);
        let address_key = self.address_key.as_ref().map(AddressKey::duplicate);
        freshness_hint_for_seq(wall_us).with_early_handover(move |item| {
            known.is_none_or(|known| item.seq() > known)
                && check_freshness(wall_us, item.seq()).is_ok()
                && decode_mutable_record(item, key, address_key.as_ref()).is_ok()
        })
    }

    pub(super) fn begin(
        &mut self,
        key: EndpointId,
        sample: ClockSample,
    ) -> Result<Option<ResolvedAddresses>, ResolveError> {
        self.begin_with_freshness(key, sample, false)
    }

    pub(super) fn begin_fresh(
        &mut self,
        key: EndpointId,
        sample: ClockSample,
    ) -> Result<Option<ResolvedAddresses>, ResolveError> {
        self.begin_with_freshness(key, sample, true)
    }

    fn begin_with_freshness(
        &mut self,
        key: EndpointId,
        sample: ClockSample,
        fresh: bool,
    ) -> Result<Option<ResolvedAddresses>, ResolveError> {
        let now = policy_clock(sample);
        self.policy
            .observe_clock(now)
            .map_err(ResolveError::Policy)?;
        self.policy
            .admit_expected_key(key)
            .map_err(ResolveError::Policy)?;
        if fresh
            || self
                .policy
                .query_required(key, now)
                .map_err(ResolveError::Policy)?
        {
            return Ok(None);
        }
        // Cache hits are charged to the same owner-wide delivery budget as
        // network results, before any allocation.
        let permit = self
            .delivery
            .clone()
            .try_acquire_owned()
            .map_err(|_| ResolveError::DeliveryLimit)?;
        let addresses = self
            .policy
            .addresses(key, now)
            .map_err(ResolveError::Policy)?
            .to_vec();
        let (sequence, ygg_peers) = self
            .policy
            .winner_details(key)
            .ok_or(ResolveError::Policy(RecordError::CacheMiss))?;
        Ok(Some(ResolvedAddresses {
            addresses,
            ygg_peers: ygg_peers.to_vec(),
            sequence,
            _completion: None,
            _delivery: permit,
        }))
    }

    pub(super) async fn complete(
        &mut self,
        key: EndpointId,
        completion: OwnedQueryCompletion,
        sample: ClockSample,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, ResolveError> {
        if !completion.network_completed() {
            return Err(ResolveError::NoNetworkCompletion);
        }
        if completion.items().len() > 32 {
            return Err(ResolveError::Policy(RecordError::BatchTooLarge));
        }
        let records = decode_replicas(
            completion.items(),
            key,
            self.address_key.as_ref(),
            sample.wall_us,
        )
        .map_err(ResolveError::Decode)?;
        self.deliver(key, records, Some(completion), sample, deadline)
            .await
    }

    /// A record that a public pkarr relay served (leaf PKARR-4): decoded with the key re-attached
    /// and then through the same policy as a DHT item. `sample` is taken when the answer arrived.
    pub(super) async fn complete_relay(
        &mut self,
        key: EndpointId,
        body: &[u8],
        sample: ClockSample,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, ResolveError> {
        let record = decode_relay_record(body, key, self.address_key.as_ref())
            .map_err(ResolveError::Decode)?;
        self.deliver(key, vec![record.into()], None, sample, deadline)
            .await
    }

    /// The policy and the delivery of decoded records of one network answer; `completion` is the
    /// backend charge a DHT answer keeps through delivery (a relay answer has none).
    async fn deliver(
        &mut self,
        key: EndpointId,
        records: Vec<RecordObservation>,
        completion: Option<OwnedQueryCompletion>,
        sample: ClockSample,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, ResolveError> {
        // `sample` is the backend receipt sample, taken locally from the
        // shared clock authority immediately after the backend future
        // returned; it anchors the cache receipt deadline.
        // `tokio::time::Instant::now()` below is the current-use time and
        // guards the original caller deadline; freshness is re-checked at
        // the commit point against a current-use wall sample, so a
        // verification or scheduling delay can never admit an age-expired
        // immediate result or shift the cache deadline.
        let query = CompletedQuery::new(QuerySource::Network, policy_clock(sample), records);
        let partial = completion
            .as_ref()
            .is_some_and(OwnedQueryCompletion::is_partial);
        // Preparation is transactional: neither the decode above nor the
        // policy preparation mutates winner or cache-deadline state.
        let prepared = self
            .policy
            .prepare_query(key, query)
            .map_err(ResolveError::Policy)?;
        #[cfg(test)]
        {
            // Test-only cooperative point: the paused-clock deadline
            // regression advances time here. Synchronous policy work cannot
            // be interrupted in production builds.
            tokio::task::yield_now().await;
        }
        let permit = self
            .delivery
            .clone()
            .try_acquire_owned()
            .map_err(|_| ResolveError::DeliveryLimit)?;
        // Current-use sample: taken locally at the commit point, after decode
        // and policy preparation. Its wall time re-checks signed age so a
        // verification or scheduling delay can never admit an age-expired
        // immediate result or extend freshness. A failed read is a terminal
        // clock fault for this owner.
        let use_wall_us = match self.clock.sample() {
            Ok(current) => current.wall_us,
            Err(_) => {
                self.policy.note_terminal_clock_fault();
                return Err(ResolveError::Policy(RecordError::ClockFault));
            }
        };
        // Last deadline observation: only synchronous commit work follows it.
        if tokio::time::Instant::now() >= deadline {
            return Err(ResolveError::DeadlineExceeded);
        }
        let addresses = match prepared {
            PreparedQuery::Deliver(outcome) => {
                let receipt = policy_clock(sample).monotonic_us;
                if partial {
                    self.policy
                        .commit_query_partial(outcome, receipt, use_wall_us)
                } else {
                    self.policy
                        .commit_query_deliver(outcome, receipt, use_wall_us)
                }
                .map_err(ResolveError::Policy)?
                .to_vec()
            }
            PreparedQuery::Conflict(outcome) => {
                self.policy.commit_query_conflict(outcome);
                return Err(ResolveError::Policy(RecordError::EqualSequenceConflict));
            }
            PreparedQuery::ExpiredCacheOnly => {
                return Err(ResolveError::Policy(RecordError::CacheExpired));
            }
        };
        let (sequence, ygg_peers) = self
            .policy
            .winner_details(key)
            .ok_or(ResolveError::Policy(RecordError::CacheMiss))?;
        Ok(ResolvedAddresses {
            addresses,
            ygg_peers: ygg_peers.to_vec(),
            sequence,
            _completion: completion,
            _delivery: permit,
        })
    }
}

fn policy_clock(sample: ClockSample) -> PolicyClock {
    PolicyClock {
        wall_us: sample.wall_us,
        monotonic_us: sample.monotonic_before_us,
    }
}

/// Hard bound on one reflexive self-lookup, matching the adapter's internal
/// 10 s cap on `resolve_mutable` (`resolve_mutable` uses the same default).
pub(super) const REFLEXIVE_LOOKUP_BOUND: Duration = Duration::from_secs(10);
/// Fast start runs at most seven lookups per active burst, at startup when enabled
/// and after a network change. Stop on exposure or at `FAST_START_WINDOW`.
pub(super) const FAST_START_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const FAST_START_WINDOW: Duration = Duration::from_secs(30);
/// Pause after a window without any observation (lookup failed, bounded out or no vote
/// learned): the cold DHT is usually ready within seconds, so retry sooner.
pub(super) const FAST_START_RETRY: Duration = Duration::from_secs(2);
/// Floor between two lookups when the last window held an address: confirm it at once.
pub(super) const FAST_START_CONFIRM: Duration = Duration::from_millis(250);

/// Pause before the next fast-start lookup, by what the last window observed: an address
/// is confirmed right away, a window without observation is retried after a short pause,
/// and a completed lookup that found no vote waits the full interval.
pub(super) const fn fast_start_pause(observation: Option<Option<IpAddr>>) -> Duration {
    match observation {
        Some(Some(_)) => FAST_START_CONFIRM,
        Some(None) => FAST_START_INTERVAL,
        None => FAST_START_RETRY,
    }
}

/// Bound on the `info()` read that follows the window's own lookup.
const INFO_READ_BOUND: Duration = Duration::from_secs(2);

/// Extra wait after another walk before the self-lookup is due again: a publication walk
/// every `REFRESH` keeps it from running despite the jitter of the walk's duration.
pub(super) const WALK_GRACE: Duration = Duration::from_secs(15);

/// How a window's own self-lookup ended (a trace token, never an address).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lookup {
    Completed,
    Incomplete,
    Bounded,
    Failed(n0_mainline::ResourceError),
    /// No own lookup: another walk of this owner finished with votes.
    Shared,
}

impl std::fmt::Display for Lookup {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Completed => out.write_str("ok"),
            Self::Incomplete => out.write_str("incomplete"),
            Self::Bounded => out.write_str("bounded"),
            Self::Failed(error) => write!(out, "failed:{error:?}"),
            Self::Shared => out.write_str("shared"),
        }
    }
}

/// One window: lookup outcome and address evidence (actor info before a reset,
/// the actual walk's vote afterwards). `None` skips the window.
pub(super) struct Window {
    pub(super) lookup: Lookup,
    pub(super) info: Option<Option<IpAddr>>,
    /// Whether the NAT kept the Mainline socket's port in the observed address (trace only).
    pub(super) mapping: PortMapping,
}

impl Window {
    /// The observation this window feeds the tally, if any. A completed lookup counts
    /// whatever it read, including "no vote". A lookup that did not complete counts only
    /// an address already learned from other finished queries of the same DHT actor
    /// (the pinned crate sets `public_address` on every finished query that collected a
    /// vote), never an absent vote: no network answer is not evidence of "no address".
    pub(super) fn observation(&self) -> Option<Option<IpAddr>> {
        match (self.lookup, self.info) {
            (_, None) => None,
            (Lookup::Completed, Some(address)) => Some(address),
            (_, Some(Some(address))) => Some(Some(address)),
            (_, Some(None)) => None,
        }
    }

    fn note(&self, start: tokio::time::Instant) {
        let (outcome, info) = match (self.observation(), self.info) {
            (Some(None), _) => ("empty", "none"),
            (Some(Some(_)), _) => ("observed", "some"),
            (None, Some(_)) => ("skipped", "none"),
            (None, None) => ("skipped", "failed"),
        };
        observe::emit(probe_line(
            outcome,
            &self.lookup,
            info,
            start.elapsed().as_millis(),
        ));
        if let Some(line) = self.mapping.line() {
            observe::emit_str(line);
        }
    }
}

/// After a reset, only a vote from the actual walk can establish freshness.
/// Before it, retain the bounded actor read. `None` means stopped.
async fn reflexive_probe(
    handle: &OwnedDhtHandle,
    target: n0_mainline::Id,
    since: Option<tokio::time::Instant>,
    stop: &mut oneshot::Receiver<()>,
) -> Option<Window> {
    let mut vote = None;
    let bound = tokio::time::Instant::now() + REFLEXIVE_LOOKUP_BOUND;
    let lookup = tokio::select! {
        biased;
        _ = &mut *stop => return None,
        _ = tokio::time::sleep_until(bound) => Lookup::Bounded,
        done = handle.resolve_mutable(target) => match done {
            Ok(completion) => {
                vote = completion.walk_vote();
                if completion.network_completed() && !completion.is_partial() {
                    Lookup::Completed
                } else {
                    Lookup::Incomplete
                }
            }
            Err(error) => Lookup::Failed(error),
        },
    };
    if let Some(since) = since {
        let info = walk_observation(since, vote);
        return Some(Window {
            lookup,
            info,
            mapping: PortMapping::Unknown,
        });
    }
    read_window(handle, lookup, stop).await
}

// A coalesced walk on the reset tick cannot be distinguished from an older one.
fn walk_observation(
    since: tokio::time::Instant,
    vote: Option<(tokio::time::Instant, std::net::SocketAddrV4)>,
) -> Option<Option<IpAddr>> {
    match vote {
        Some((started, address)) if started > since => Some(Some(IpAddr::V4(*address.ip()))),
        Some(_) => None,
        None => Some(None),
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn reset_requires_a_strictly_later_walk() {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tokio::time::Instant;

    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
    let since = Instant::now();
    let observe = |started| walk_observation(since, Some((started, address)));
    assert_eq!(observe(since - Duration::from_nanos(1)), None);
    assert_eq!(observe(Instant::now()), None);
    tokio::time::sleep_until(since + Duration::from_nanos(1)).await;
    assert_eq!(
        observe(Instant::now()),
        Some(Some(IpAddr::V4(*address.ip())))
    );
}

/// The `info()` read of one window, raced like the lookup. `None` means stopped.
async fn read_window(
    handle: &OwnedDhtHandle,
    lookup: Lookup,
    stop: &mut oneshot::Receiver<()>,
) -> Option<Window> {
    let info_bound = tokio::time::Instant::now() + INFO_READ_BOUND;
    let read = tokio::select! {
        biased;
        _ = &mut *stop => return None,
        _ = tokio::time::sleep_until(info_bound) => None,
        read = handle.info() => read.ok().map(|info| {
            let seen = info.public_address();
            let mapping = PortMapping::of(seen, info.local_addr());
            (seen.map(|address| IpAddr::V4(*address.ip())), mapping)
        }),
    };
    let (info, mapping) = match read {
        Some((address, mapping)) => (Some(address), mapping),
        None => (None, PortMapping::Unknown),
    };
    Some(Window {
        lookup,
        info,
        mapping,
    })
}

/// The trace line of the first exposed majority: an outcome token and the time since the
/// watcher started, never an address.
pub(crate) fn window_line(outcome: &str, elapsed_ms: u128) -> String {
    format!("shaar: reflexive window outcome={outcome} elapsed_ms={elapsed_ms}")
}

/// The trace line of one window: outcome, how the lookup ended and what `info()` held
/// (`some`, `none` or `failed`); tokens only, never an address.
pub(crate) fn probe_line(
    outcome: &str,
    lookup: &impl std::fmt::Display,
    info: &str,
    elapsed_ms: u128,
) -> String {
    format!(
        "shaar: reflexive window outcome={outcome} lookup={lookup} info={info} elapsed_ms={elapsed_ms}"
    )
}

/// Pure majority filter over a fixed 3-window observation ring.
///
/// Resource bound: exactly 3 fixed slots, no heap allocation. Determinism:
/// `observe` is a pure function of the observation sequence. Per-query vote
/// ties inside the pinned crate (`best_address`, iterative_query.rs:129-141)
/// are unobservable here, so a single ambiguous window is never exposed: the
/// winner must be a unique candidate filling >= 2 of the 3 ring slots, i.e.
/// two agreeing windows; otherwise the incumbent exposed value stays.
pub(crate) struct ReflexiveTally {
    ring: [Option<IpAddr>; 3],
    cursor: usize,
    exposed: Option<IpAddr>,
}

impl ReflexiveTally {
    pub(crate) const fn new() -> Self {
        Self {
            ring: [None; 3],
            cursor: 0,
            exposed: None,
        }
    }

    /// Records one window observation (`None` = a completed lookup that
    /// collected no votes) and returns the exposed value. Initial value is
    /// `None`; with no unique majority the incumbent stays.
    pub(crate) fn observe(&mut self, observed: Option<IpAddr>) -> Option<IpAddr> {
        self.ring[self.cursor] = observed;
        self.cursor = (self.cursor + 1) % 3;
        // Two distinct candidates each filling >= 2 slots is impossible over
        // 3 slots, so the first majority found is the unique winner.
        for slot in self.ring {
            if let Some(candidate) = slot
                && self
                    .ring
                    .iter()
                    .filter(|occupied| **occupied == Some(candidate))
                    .count()
                    >= 2
            {
                self.exposed = Some(candidate);
                break;
            }
        }
        self.exposed
    }
}

/// Punch-only hint (leaf HINT-1): the address a window just observed, available before two
/// windows agree. Once a majority is exposed the hint follows it; an empty window never clears
/// it. It is never published and never counts toward the majority.
pub(super) fn note_hint(
    hint: &watch::Sender<Option<IpAddr>>,
    observed: Option<IpAddr>,
    exposed: Option<IpAddr>,
) {
    if let Some(address) = exposed.or(observed) {
        hint.send_if_modified(|current| {
            let changed = *current != Some(address);
            *current = Some(address);
            changed
        });
    }
}

/// What the reflexive loop publishes: the confirmed address and the punch-only hint.
pub(super) struct ReflexiveSinks {
    pub(super) sender: watch::Sender<Option<IpAddr>>,
    pub(super) hint: watch::Sender<Option<IpAddr>>,
}

/// Reflexive address monitoring and owner controls. Network changes invalidate
/// both outputs and restart discovery. Idle owners space self-lookups ten minutes
/// apart; leaving idle requests an immediate probe. Shared walks supply windows
/// only before the first reset. Stop and control changes interrupt outstanding work.
mod reflexive;

pub(crate) use reflexive::ReflexiveControl;
pub(super) use reflexive::reflexive_loop;
