// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddrV4};
use std::time::Duration;

#[cfg(test)]
use n0_mainline::OwnedDhtHandle;
use n0_mainline::{MutableItem, OwnedDht, OwnedPutAdmissionError, OwnedPutError};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// Widen for the held lookup's typed cache-miss classification; no behavior change.
pub(crate) use self::resolver::ResolveError;
pub(crate) use self::resolver::ResolvedAddresses;
use self::resolver::ResolverState;
use super::super::address::SnapshotError;
#[cfg(test)]
pub(crate) use super::clock::TestClock;
use super::clock::{Clock, ClockSample};
use super::publisher::Desired;
use super::publisher::fault::{ClockLatch, is_clock_error};
use super::publisher::relay::{MirrorSpec, RelayMirror, RelayReader, RelayUrl};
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
    Superseded,
}

impl RuntimeError {
    /// A payload-free token for a failed record lookup or publication, for the operator trace.
    pub(crate) fn trace_token(&self) -> String {
        flight::trace_token(self)
    }
}

#[derive(Clone, Default)]
pub(crate) struct PublicationTargets {
    pub(crate) relays: Vec<RelayUrl>,
    pub(crate) ygg_advertise: Vec<String>,
}

/// The trailing start parameters shared by every constructor shape.
struct StartExtras<'a> {
    address_key: Option<AddressKey>,
    mirror: MirrorSpec<'a>,
    warm_dir: Option<std::path::PathBuf>,
    ygg_peers: Vec<String>,
}

#[cfg(test)]
impl StartExtras<'_> {
    const NONE: Self = Self {
        address_key: None,
        mirror: MirrorSpec::NONE,
        warm_dir: None,
        ygg_peers: Vec::new(),
    };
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
use self::handle::YggMapping;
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
    reflexive_control: resolver::ReflexiveControl,
    reflexive_stop: Option<oneshot::Sender<()>>,
    dht: Option<OwnedDht>,
    warm: warm_cache::WarmRole,
    close_error: Option<RuntimeError>,
    clock: Clock,
    desired: watch::Sender<Desired>,
    ygg_mapping: watch::Sender<Option<YggMapping>>,
    clock_fault: ClockLatch,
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
        Self::start_mirrored(identity, bind, bootstrap, None, Default::default(), None).await
    }

    /// `start` with the address key of the encrypted publication and public pkarr relays.
    /// Ygg advertisements are plain for unsealed records and sealed for encrypted records.
    /// An empty advertisement list preserves the existing publication format.
    pub(crate) async fn start_mirrored(
        identity: Identity,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        address_key: Option<AddressKey>,
        targets: PublicationTargets,
        warm_dir: Option<std::path::PathBuf>,
    ) -> std::io::Result<Self> {
        // Test builds keep the windowed reflexive schedule their fixtures pin;
        // the fast start has its own fixtures (`start_controlled_fast`).
        Self::start_with_clock(
            identity,
            bind,
            bootstrap,
            Clock::system(),
            !cfg!(test),
            StartExtras {
                address_key,
                mirror: MirrorSpec {
                    relays: &targets.relays,
                    ..MirrorSpec::NONE
                },
                warm_dir,
                ygg_peers: targets.ygg_advertise,
            },
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn start_controlled(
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
            StartExtras::NONE,
        )
        .await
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
        .await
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
            StartExtras {
                address_key,
                mirror,
                ..StartExtras::NONE
            },
        )
        .await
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
            StartExtras::NONE,
        )
        .await
    }

    async fn start_with_clock(
        identity: Identity,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        clock: Clock,
        fast_reflexive: bool,
        extras: StartExtras<'_>,
    ) -> std::io::Result<Self> {
        // The library's query counters reach the operator trace through a scoped dispatcher
        // passed to the library; no global subscriber is installed (leaf SDK-TRACING-HOST-1).
        // It also signals every finished walk with votes to the reflexive loop.
        let (walk_tx, walks) = watch::channel(());
        let dht_trace = crate::network::observe::dht_trace_dispatch(walk_tx);
        // The bounded warm-cache read runs BEFORE the actor is created
        // (leaf DHT-WARM-1 B2); a read slower than the bound starts cold.
        let (mut warm, warm_nodes) =
            warm_cache::WarmRole::prepare(extras.warm_dir.or_else(warm_cache::data_dir)).await;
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
        let clock_fault = ClockLatch::new();
        let (publication_tx, publication) =
            watch::channel(PublicationStatus::Pending { generation: 0 });
        let (ygg_mapping_tx, ygg_mapping_rx) = watch::channel(None);
        let (reflexive_tx, public_address) = watch::channel(None);
        let (hint_tx, punch_hint) = watch::channel(None);
        // Both role-owned loops emit through the thread-local sink in their
        // descendants (resolver probe/window/lookup lines); carry the role
        // sink across each task boundary explicitly.
        let context = SinkContext::capture();
        let sinks = resolver::ReflexiveSinks {
            sender: reflexive_tx,
            hint: hint_tx,
        };
        let (reflexive_control, control) = resolver::ReflexiveControl::new(&sinks);
        let reflexive = tokio::spawn(
            context.clone().wrap_gated(
                resolver::reflexive_loop(
                    reflexive_handle,
                    reflexive_target,
                    control,
                    sinks,
                    reflexive_stop_receiver,
                    walks,
                    (fast_reflexive, clock.clone()),
                )
                .with_subscriber(dht_trace.clone()),
                WorkLane::Worker,
            ),
        );
        let (desired, desired_rx) = watch::channel(Desired::Unrestricted);
        let publisher = tokio::spawn(
            context.wrap_gated(
                loop_state::publisher_loop(
                    identity,
                    PublisherState::new(key)
                        .with_desired(desired_rx)
                        .with_ygg_peers(extras.ygg_peers)
                        .with_seal(extras.address_key.as_ref().map(AddressKey::duplicate))
                        .with_mirror(RelayMirror::start(key, extras.mirror)),
                    handle,
                    receiver,
                    stop_receiver,
                    (clock, clock_fault.clone()),
                    (publication_tx, ygg_mapping_rx),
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
            reflexive_control,
            reflexive_stop: Some(reflexive_stop),
            dht: Some(dht),
            warm,
            close_error: None,
            clock: owner_clock.clone(),
            desired,
            ygg_mapping: ygg_mapping_tx,
            clock_fault,
            resolver: ResolverState::new(owner_clock, extras.address_key),
            reader: RelayReader::start(extras.mirror),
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
        if let Some(error) = self.clock_fault.error() {
            return Err(error);
        }
        let result = self.send_replacement(snapshot, deadline, None).await;
        self.clock_fault.note(&result);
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
        if let Some(error) = self.clock_fault.error() {
            return Err(error);
        }
        let deadline = deadline.min(tokio::time::Instant::now() + LOOKUP_BOUND);
        let result = self.resolve_sampled(key, deadline, fresh).await;
        // The resolver's own clock finding ends the whole owner, as a sampled one does.
        if let Err(error @ RuntimeError::Resolve(_)) = &result
            && is_clock_error(error)
        {
            self.clock_fault.raise();
            let _ = tokio::time::timeout_at(deadline, self.withdraw()).await;
        }
        result
    }

    async fn resolve_sampled(
        &mut self,
        key: EndpointId,
        deadline: tokio::time::Instant,
        fresh: bool,
    ) -> Result<ResolvedAddresses, RuntimeError> {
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
            self.clock_fault.raise();
            let _ = tokio::time::timeout_at(deadline, self.withdraw())
                .await
                .map_err(|_| RuntimeError::DeadlineExceeded)?;
        }
        result
    }

    /// Turns `true` once, when this owner becomes terminal by a clock fault.
    pub(crate) fn clock_fault_watch(&self) -> watch::Receiver<bool> {
        self.clock_fault.watch()
    }

    #[cfg(test)]
    pub(crate) fn dht_handle(&self) -> Option<OwnedDhtHandle> {
        self.dht.as_ref().map(OwnedDht::handle)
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

    pub(crate) fn reflexive_control(&self) -> resolver::ReflexiveControl {
        self.reflexive_control.clone()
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
pub(crate) use self::tests::is_cache_miss;
#[cfg(test)]
pub(crate) use tests::fixture::LoopbackPeer;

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
