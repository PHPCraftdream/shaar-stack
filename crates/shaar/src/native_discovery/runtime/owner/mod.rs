// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(test)]
use n0_mainline::OwnedDhtHandle;
use n0_mainline::{MutableItem, OwnedDht, OwnedPutAdmissionError, OwnedPutError};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// Widen for the held lookup's typed cache-miss classification; no behavior change.
pub(crate) use self::resolver::ResolveError;
use self::resolver::ResolverState;
pub(crate) use self::resolver::{ReflexiveTally, ResolvedAddresses};
use super::super::address::SnapshotError;
#[cfg(test)]
use super::clock::TestClock;
use super::clock::{Clock, ClockSample};
use super::publisher::relay::{MirrorSpec, MirrorTiming, RelayMirror, RelayReader, RelayUrl};
use super::publisher::warm_cache;
use super::publisher::{PublicationStatus, PublishError, PublisherState, SignedSnapshot};
use crate::identity::Identity;
use crate::identity::address_key::AddressKey;
use crate::network::observe::SinkContext;
use crate::startup::facade::WorkLane;
use iroh_base::{EndpointId, TransportAddr};
use iroh_dns::pkarr::SignedPacket;
use tracing::instrument::WithSubscriber;

const CLOSE_BOUND: Duration = Duration::from_secs(5);
const COMMANDS: usize = 8;
#[derive(Clone, Debug)]
pub(crate) enum RuntimeError {
    Publish(PublishError),
    Resolve(ResolveError),
    Put(OwnedPutError),
    PutAdmission(OwnedPutAdmissionError),
    Resource(n0_mainline::ResourceError),
    ResolveBusy,
    DeadlineExceeded,
    Closed,
    CloseTimeout,
    Clock,
    PutFailed,
}

impl RuntimeError {
    /// A payload-free token for a failed record lookup or publication, for the operator trace.
    pub(crate) fn trace_token(&self) -> String {
        flight::trace_token(self)
    }
}

pub(super) enum Command {
    Replace(
        Result<Vec<TransportAddr>, SnapshotError>,
        tokio::time::Instant,
        oneshot::Sender<Result<(), RuntimeError>>,
        Option<oneshot::Sender<()>>,
    ),
    PublicationStatus(oneshot::Sender<PublicationStatus>),
    Withdraw(oneshot::Sender<Result<(), RuntimeError>>),
    Sample(
        tokio::time::Instant,
        oneshot::Sender<Result<ClockSample, RuntimeError>>,
    ),
    #[cfg(test)]
    Barrier(oneshot::Sender<super::publisher::CleanupReceipt>),
}

mod endpoint;
#[path = "../publisher/flight.rs"]
mod flight;
#[path = "../publisher/handle.rs"]
mod handle;
pub(crate) use self::handle::PublicationHandle;
#[path = "../publisher/owner_loop.rs"]
mod loop_state;
mod options;
pub(crate) use self::options::{LOOKUP_BOUND, PUBLISH_BOUND};
mod resolver;

pub(crate) struct RuntimeOwner {
    commands: mpsc::Sender<Command>,
    stop: Option<oneshot::Sender<()>>,
    publisher: Option<JoinHandle<()>>,
    reflexive: Option<JoinHandle<()>>,
    reflexive_stop: Option<oneshot::Sender<()>>,
    dht: Option<OwnedDht>,
    warm: warm_cache::WarmRole,
    close_error: Option<RuntimeError>,
    clock: Clock,
    clock_fault: Arc<AtomicBool>,
    resolver: ResolverState,
    /// The public pkarr relays that a lookup also reads from (leaf PKARR-4); `None` without any.
    reader: Option<RelayReader>,
    publication: watch::Receiver<PublicationStatus>,
    public_address: watch::Receiver<Option<IpAddr>>,
    punch_hint: watch::Receiver<Option<IpAddr>>,
}

impl RuntimeOwner {
    pub(crate) async fn start(
        identity: Identity,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
    ) -> std::io::Result<Self> {
        // Test builds keep the windowed reflexive schedule their fixtures pin;
        // the fast start has its own fixtures (`start_controlled_fast`).
        Self::start_with_clock(
            identity,
            bind,
            bootstrap,
            Clock::system(),
            !cfg!(test),
            None,
            MirrorSpec::NONE,
            None,
        )
    }

    /// `start` with the address key of the encrypted publication (the Server seals its address
    /// list under it and the Client opens a sealed record with it) and the public pkarr relays
    /// that every signed packet is also mirrored to (leaf PKARR-1); an empty list mirrors nothing.
    pub(crate) async fn start_mirrored(
        identity: Identity,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        address_key: Option<AddressKey>,
        relays: &[RelayUrl],
        warm_dir: Option<std::path::PathBuf>,
    ) -> std::io::Result<Self> {
        Self::start_with_clock(
            identity,
            bind,
            bootstrap,
            Clock::system(),
            !cfg!(test),
            address_key,
            MirrorSpec {
                relays,
                timing: MirrorTiming::PRODUCT,
            },
            warm_dir,
        )
    }

    #[cfg(test)]
    pub(super) async fn start_controlled(
        identity: Identity,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        clock: TestClock,
    ) -> std::io::Result<Self> {
        Self::start_with_clock(
            identity,
            bind,
            bootstrap,
            clock.clock(),
            false,
            None,
            MirrorSpec::NONE,
            None,
        )
    }

    /// Starts a controlled owner for the scoped-trace process fixtures of the network module.
    #[cfg(test)]
    pub(crate) async fn start_scoped_test(
        identity: Identity,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
    ) -> std::io::Result<Self> {
        Self::start_controlled(
            identity,
            bind,
            bootstrap,
            TestClock::new(1_700_000_000_000_000),
        )
    }

    /// `start_controlled` with the address key and the pkarr relays of a Client (leaf PKARR-4).
    #[cfg(test)]
    pub(super) async fn start_controlled_relays(
        identity: Identity,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        clock: TestClock,
        address_key: Option<AddressKey>,
        mirror: MirrorSpec<'_>,
    ) -> std::io::Result<Self> {
        Self::start_with_clock(
            identity,
            bind,
            bootstrap,
            clock.clock(),
            false,
            address_key,
            mirror,
            None,
        )
    }

    #[cfg(test)]
    pub(super) async fn start_controlled_fast(
        identity: Identity,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        clock: TestClock,
    ) -> std::io::Result<Self> {
        Self::start_with_clock(
            identity,
            bind,
            bootstrap,
            clock.clock(),
            true,
            None,
            MirrorSpec::NONE,
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the warm directory rides along the start shape"
    )]
    async fn start_with_clock(
        identity: Identity,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        clock: Clock,
        fast_reflexive: bool,
        address_key: Option<AddressKey>,
        mirror: MirrorSpec<'_>,
        warm_dir: Option<std::path::PathBuf>,
    ) -> std::io::Result<Self> {
        // The library's query counters reach the operator trace through a scoped dispatcher
        // passed to the library; no global subscriber is installed (leaf SDK-TRACING-HOST-1).
        let dht_trace = crate::network::observe::dht_trace_dispatch();
        // The bounded warm-cache read runs BEFORE the actor is created
        // (leaf DHT-WARM-1 B2); a read slower than the bound starts cold.
        let (mut warm, warm_nodes) =
            warm_cache::WarmRole::prepare(warm_dir.or_else(warm_cache::data_dir)).await;
        let dht = OwnedDht::new_traced_warm(&dht_trace, bind, bootstrap, &warm_nodes)?;
        let handle = dht.handle();
        warm.spawn_ticker(dht.handle());
        let key = endpoint_key(&identity)?;
        // Self-lookup target computed before `key` moves into the publisher spawn.
        let reflexive_target = MutableItem::target_from_key(key.as_bytes(), None);
        let reflexive_handle = dht.handle();
        let (commands, receiver) = mpsc::channel(COMMANDS);
        let (stop, stop_receiver) = oneshot::channel();
        let (reflexive_stop, reflexive_stop_receiver) = oneshot::channel();
        let owner_clock = clock.clone();
        let (publication_tx, publication) =
            watch::channel(PublicationStatus::Pending { generation: 0 });
        let (reflexive_tx, public_address) = watch::channel(None);
        let (hint_tx, punch_hint) = watch::channel(None);
        // Both role-owned loops emit through the thread-local sink in their
        // descendants (resolver probe/window/lookup lines); carry the role
        // sink across each task boundary explicitly.
        let context = SinkContext::capture();
        let reflexive = tokio::spawn(
            context.clone().wrap_gated(
                resolver::reflexive_loop(
                    reflexive_handle,
                    reflexive_target,
                    ReflexiveTally::new(),
                    resolver::ReflexiveSinks {
                        sender: reflexive_tx,
                        hint: hint_tx,
                    },
                    reflexive_stop_receiver,
                    fast_reflexive,
                )
                .with_subscriber(dht_trace.clone()),
                WorkLane::Worker,
            ),
        );
        let publisher = tokio::spawn(
            context.wrap_gated(
                loop_state::publisher_loop(
                    identity,
                    PublisherState::new(key)
                        .with_seal(address_key.as_ref().map(AddressKey::duplicate))
                        .with_mirror(RelayMirror::start(key, mirror)),
                    handle,
                    receiver,
                    stop_receiver,
                    clock,
                    publication_tx,
                )
                .with_subscriber(dht_trace.clone()),
                WorkLane::Worker,
            ),
        );
        Ok(Self {
            commands,
            stop: Some(stop),
            publisher: Some(publisher),
            reflexive: Some(reflexive),
            reflexive_stop: Some(reflexive_stop),
            dht: Some(dht),
            warm,
            close_error: None,
            clock: owner_clock.clone(),
            clock_fault: Arc::new(AtomicBool::new(false)),
            resolver: ResolverState::new(owner_clock, address_key),
            reader: RelayReader::start(mirror),
            publication,
            public_address,
            punch_hint,
        })
    }

    pub(crate) async fn replace_until(
        &self,
        snapshot: Vec<TransportAddr>,
        deadline: tokio::time::Instant,
    ) -> Result<(), RuntimeError> {
        if let Some(error) = self.clock_fault_error() {
            return Err(error);
        }
        let result = self.replace_inner(snapshot, deadline).await;
        self.note_clock_fault(&result);
        result
    }

    async fn replace_inner(
        &self,
        snapshot: Vec<TransportAddr>,
        deadline: tokio::time::Instant,
    ) -> Result<(), RuntimeError> {
        let result = self.send_replacement(snapshot, deadline, None).await;
        if matches!(
            result,
            Err(RuntimeError::Clock | RuntimeError::Publish(PublishError::ClockFault))
        ) {
            self.clock_fault.store(true, Ordering::Release);
        }
        result
    }

    async fn send_replacement(
        &self,
        snapshot: Vec<TransportAddr>,
        deadline: tokio::time::Instant,
        admitted: Option<oneshot::Sender<()>>,
    ) -> Result<(), RuntimeError> {
        if tokio::time::Instant::now() >= deadline {
            return Err(RuntimeError::DeadlineExceeded);
        }
        let (reply, response) = oneshot::channel();
        tokio::time::timeout_at(
            deadline,
            self.commands.send(Command::Replace(
                bounded_replace(snapshot),
                deadline,
                reply,
                admitted,
            )),
        )
        .await
        .map_err(|_| RuntimeError::DeadlineExceeded)?
        .map_err(|_| RuntimeError::Closed)?;
        tokio::time::timeout_at(deadline, response)
            .await
            .map_err(|_| RuntimeError::DeadlineExceeded)?
            .map_err(|_| RuntimeError::Closed)?
    }

    pub(crate) async fn replace(&self, snapshot: Vec<TransportAddr>) -> Result<(), RuntimeError> {
        self.replace_until(snapshot, tokio::time::Instant::now() + PUBLISH_BOUND)
            .await
    }

    pub(crate) async fn resolve_until(
        &mut self,
        key: EndpointId,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, RuntimeError> {
        self.resolve_with_freshness(key, deadline, false).await
    }

    /// Bypasses address delivery from cache without discarding anti-replay state.
    /// cancel-safe: NO — a completion may be consumed; the retained owner still owns cleanup.
    pub(crate) async fn resolve_fresh_until(
        &mut self,
        key: EndpointId,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, RuntimeError> {
        self.resolve_with_freshness(key, deadline, true).await
    }

    async fn resolve_with_freshness(
        &mut self,
        key: EndpointId,
        deadline: tokio::time::Instant,
        fresh: bool,
    ) -> Result<ResolvedAddresses, RuntimeError> {
        if let Some(error) = self.clock_fault_error() {
            return Err(error);
        }
        let deadline = deadline.min(tokio::time::Instant::now() + LOOKUP_BOUND);
        let sample = self.sample_until(deadline).await?;
        let begun = if fresh {
            self.resolver.begin_fresh(key, sample)
        } else {
            self.resolver.begin(key, sample)
        };
        if let Some(cached) = begun.map_err(RuntimeError::Resolve)? {
            if tokio::time::Instant::now() >= deadline {
                return Err(RuntimeError::DeadlineExceeded);
            }
            return Ok(cached);
        }
        self.network_lookup(key, deadline, sample).await
    }

    async fn sample_until(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<ClockSample, RuntimeError> {
        if tokio::time::Instant::now() >= deadline {
            return Err(RuntimeError::DeadlineExceeded);
        }
        let (reply, response) = oneshot::channel();
        tokio::time::timeout_at(
            deadline,
            self.commands.send(Command::Sample(deadline, reply)),
        )
        .await
        .map_err(|_| RuntimeError::DeadlineExceeded)?
        .map_err(|_| RuntimeError::Closed)?;
        let result = tokio::time::timeout_at(deadline, response)
            .await
            .map_err(|_| RuntimeError::DeadlineExceeded)?
            .map_err(|_| RuntimeError::Closed)?;
        if matches!(
            result,
            Err(RuntimeError::Clock | RuntimeError::Publish(PublishError::ClockFault))
        ) {
            self.resolver.note_terminal_clock_fault();
            self.clock_fault.store(true, Ordering::Release);
            let _ = tokio::time::timeout_at(deadline, self.withdraw())
                .await
                .map_err(|_| RuntimeError::DeadlineExceeded)?;
        }
        result
    }

    fn clock_fault_error(&self) -> Option<RuntimeError> {
        self.clock_fault
            .load(Ordering::Acquire)
            .then_some(RuntimeError::Publish(PublishError::ClockFault))
    }

    fn note_clock_fault<T>(&self, result: &Result<T, RuntimeError>) {
        if matches!(
            result,
            Err(RuntimeError::Clock | RuntimeError::Publish(PublishError::ClockFault))
        ) {
            self.clock_fault.store(true, Ordering::Release);
        }
    }

    #[cfg(test)]
    pub(crate) fn dht_handle(&self) -> Option<OwnedDhtHandle> {
        self.dht.as_ref().map(OwnedDht::handle)
    }

    pub(crate) fn publication_handle(&self) -> PublicationHandle {
        PublicationHandle {
            commands: self.commands.clone(),
            clock_fault: Arc::clone(&self.clock_fault),
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.publisher.is_none() && self.reflexive.is_none() && self.dht.is_none()
    }
    pub(crate) fn has_pending_cleanup(&self) -> bool {
        !self.is_closed()
    }

    pub(crate) fn publication_status(&self) -> PublicationStatus {
        self.publication
            .borrow()
            .current(tokio::time::Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn abort_publisher_for_tests(&mut self) {
        if let Some(publisher) = self.publisher.as_ref() {
            publisher.abort();
        }
    }

    #[cfg(test)]
    pub(crate) fn publication_watch(&self) -> watch::Receiver<PublicationStatus> {
        self.publication.clone()
    }

    /// Synchronous snapshot of the advisory reflexive public IP (initially
    /// `None`). Advisory only; published only when the Server opts in
    /// (`publish_address: plain`).
    // Consumed by the L4 NAT hole-punch wiring (dialer phase and server responder).
    pub(crate) fn public_address(&self) -> Option<IpAddr> {
        *self.public_address.borrow()
    }

    /// Watch clone of the reflexive public IP. `changed()` on tokio watch is
    /// cancel-safe.
    pub(crate) fn public_address_watch(&self) -> watch::Receiver<Option<IpAddr>> {
        self.public_address.clone()
    }

    /// The single-source reflexive hint (leaf HINT-1): known after the first window that observed an
    /// address, before the majority. For punch candidates only; never published.
    pub(crate) fn punch_hint(&self) -> Option<IpAddr> {
        *self.punch_hint.borrow()
    }

    /// Watch clone of the punch hint; `changed()` on tokio watch is cancel-safe.
    pub(crate) fn punch_hint_watch(&self) -> watch::Receiver<Option<IpAddr>> {
        self.punch_hint.clone()
    }

    pub(crate) async fn withdraw(&self) -> Result<(), RuntimeError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Withdraw(reply))
            .await
            .map_err(|_| RuntimeError::Closed)?;
        response.await.map_err(|_| RuntimeError::Closed)?
    }

    #[cfg(test)]
    pub(super) async fn barrier(&self) -> Result<super::publisher::CleanupReceipt, RuntimeError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Barrier(reply))
            .await
            .map_err(|_| RuntimeError::Closed)?;
        response.await.map_err(|_| RuntimeError::Closed)
    }

    pub(crate) async fn close(&mut self) -> Result<(), RuntimeError> {
        if self.is_closed() {
            return self.close_error.clone().map_or(Ok(()), Err);
        }
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(stop) = self.reflexive_stop.take() {
            let _ = stop.send(());
        }
        match tokio::time::timeout(CLOSE_BOUND, self.close_inner()).await {
            Ok(result) => result,
            Err(_) => Err(RuntimeError::CloseTimeout),
        }
    }

    async fn close_inner(&mut self) -> Result<(), RuntimeError> {
        // The final warm-cache write of the verified export (leaf DHT-WARM-1
        // B2): the actor is still live here, so the export joins before the
        // resource joins.
        self.warm.flush(self.dht.as_ref()).await;
        if let Some(publisher) = self.publisher.as_mut() {
            match publisher.await {
                Ok(()) => self.publisher = None,
                Err(_) => {
                    self.publisher = None;
                    self.close_error = Some(RuntimeError::Closed);
                }
            }
        }
        if let Some(reflexive) = self.reflexive.as_mut() {
            // A reflexive join Err (panic) is IGNORED on purpose: an advisory
            // watcher must not alter the publication close contract.
            let _ = reflexive.await;
            self.reflexive = None;
        }
        if let Some(dht) = self.dht.as_mut() {
            match dht.close().await {
                Ok(()) => self.dht = None,
                Err(_) => return Err(RuntimeError::CloseTimeout),
            }
        }
        self.close_error.clone().map_or(Ok(()), Err)
    }
}

impl Drop for RuntimeOwner {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(publisher) = self.publisher.take() {
            publisher.abort();
        }
        if let Some(stop) = self.reflexive_stop.take() {
            let _ = stop.send(());
        }
        if let Some(reflexive) = self.reflexive.take() {
            reflexive.abort();
        }
        if let Some(mut dht) = self.dht.take() {
            dht.request_stop();
        }
    }
}

fn bounded_replace(snapshot: Vec<TransportAddr>) -> Result<Vec<TransportAddr>, SnapshotError> {
    if snapshot.len() > 4 {
        Err(SnapshotError::TooManyAddresses)
    } else if snapshot
        .iter()
        .any(|address| !matches!(address, TransportAddr::Ip(_)))
    {
        Err(SnapshotError::UnsupportedTransport)
    } else {
        Ok(snapshot.into_boxed_slice().into_vec())
    }
}

#[cfg(test)]
#[path = "resolver_regressions.rs"]
mod resolver_regressions;
#[cfg(test)]
#[path = "seam_tests/mod.rs"]
mod seam_tests;
#[cfg(test)]
#[path = "../tests.rs"]
mod tests;
#[cfg(test)]
#[path = "wiring_tests/mod.rs"]
mod wiring_tests;
#[cfg(test)]
pub(crate) use tests::fixture::LoopbackPeer;

/// Whether a resolution ended as the typed empty-record miss (the plain one or its
/// growth-classified sibling, which renders identically): lets the scoped-trace process
/// fixtures of the network module check the typed outcome without naming private modules.
#[cfg(test)]
pub(crate) fn is_cache_miss<T>(result: &Result<T, RuntimeError>) -> bool {
    matches!(
        result,
        Err(RuntimeError::Resolve(
            ResolveError::Policy(crate::native_discovery::policy::RecordError::CacheMiss)
                | ResolveError::CacheMissAfterGrowth
        ))
    )
}

pub(super) fn to_mutable(packet: &SignedSnapshot) -> Result<MutableItem, RuntimeError> {
    let bytes = &packet.bytes;
    let dns_bytes = bytes
        .len()
        .checked_sub(104)
        .ok_or(RuntimeError::PutFailed)?;
    if dns_bytes > 1000 || bytes.len() > 1104 {
        return Err(RuntimeError::PutFailed);
    }
    let signed = SignedPacket::from_bytes(bytes).map_err(|_| RuntimeError::PutFailed)?;
    let sequence =
        i64::try_from(signed.timestamp().as_micros()).map_err(|_| RuntimeError::PutFailed)?;
    if sequence != packet.timestamp_us {
        return Err(RuntimeError::PutFailed);
    }
    Ok(MutableItem::new_signed_unchecked(
        *signed.public_key().as_bytes(),
        signed.signature().to_bytes(),
        signed.encoded_packet(),
        sequence,
        None,
    ))
}

pub(super) fn endpoint_key(identity: &Identity) -> std::io::Result<EndpointId> {
    EndpointId::from_bytes(&identity.public_key_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid identity key"))
}

/// The latest voted public IP; `None` without the opt-in watch or a vote.
pub(crate) fn current_vote(votes: &Option<watch::Receiver<Option<IpAddr>>>) -> Option<IpAddr> {
    votes.as_ref().and_then(|receiver| *receiver.borrow())
}

/// Resolves when the vote changes (`true`) or its sender is gone (`false`).
/// cancel-safe: yes — `watch::Receiver::changed` is.
pub(crate) async fn vote_changed(votes: &mut Option<watch::Receiver<Option<IpAddr>>>) -> bool {
    match votes.as_mut() {
        Some(receiver) => receiver.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}
