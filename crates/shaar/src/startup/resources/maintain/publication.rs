use std::net::SocketAddr;
use std::time::Duration;

use iroh::EndpointAddr;
use iroh_base::TransportAddr;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use super::{PublicationControlError, PublishFuture, StatusFuture, WithdrawFuture};
use crate::config::PublishAddress;
use crate::native_discovery::compose_published;
use crate::native_discovery::runtime::owner::{PublicationHandle, RuntimeError};
use crate::native_discovery::runtime::publisher::PublicationStatus;
use crate::network::signaling::ports::chain::ChainState;
use crate::network::signaling::ports::mapping::State;
use crate::startup::resources::MAX_SNAPSHOT_ADDRESSES;

pub(super) enum Event {
    Stop,
    Command(Option<super::MaintenanceCommand>),
    Snapshot(Vec<TransportAddr>),
    VoteIgnored,
    Abandoned,
    Overtaken,
    Retry,
    Published(Result<(), RuntimeError>),
    Withdrawn(Result<(), PublicationControlError>),
    StatusQueried(Option<PublicationStatus>),
    ResolveCanceled,
    Resolved,
    Replacement(super::Step),
    Replaced,
}

pub(super) const RETRIES: [Duration; 4] = [
    Duration::from_secs(2),
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

/// Publication decision state. The maintenance loop owns all asynchronous work;
/// this type only records which list is active, waiting, or eligible to retry.
pub(super) struct Publication {
    current: Option<Vec<TransportAddr>>,
    latest: Option<Vec<TransportAddr>>,
    /// The last composition the loop processed, kept even while idle: after a
    /// successful flight both `current` and `latest` are empty, and a keeper
    /// update with an unchanged effective list must not re-submit (PORT-1-3D).
    last_composed: Option<Vec<TransportAddr>>,
    active: bool,
    retry_at: Option<Instant>,
    retry_step: usize,
    /// A composition without a record of its own: no list ever waits, so no flight starts.
    disabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SnapshotAction {
    Ignored,
    Queued { changed: bool },
    Replace,
}

impl Publication {
    pub(super) fn new(latest: Vec<TransportAddr>) -> Self {
        Self {
            current: None,
            latest: Some(latest.clone()),
            last_composed: Some(latest),
            active: false,
            retry_at: None,
            retry_step: 0,
            disabled: false,
        }
    }

    /// Unless `publishes`, drops the initial list and refuses every later one, for good.
    pub(super) fn disable_unless(&mut self, publishes: bool) {
        self.disabled = !publishes;
        if self.disabled {
            self.latest = None;
        }
    }

    pub(super) fn current(&self) -> Option<&Vec<TransportAddr>> {
        self.current.as_ref()
    }

    pub(super) fn latest(&self) -> Option<&Vec<TransportAddr>> {
        self.latest.as_ref()
    }

    pub(super) fn active(&self) -> bool {
        self.active
    }

    pub(super) fn retry_at(&self) -> Option<Instant> {
        self.retry_at
    }

    pub(super) fn retry_step(&self) -> usize {
        self.retry_step
    }

    /// Begins the waiting list only when no flight or retry pause owns the slot.
    pub(super) fn begin(&mut self) -> Option<Vec<TransportAddr>> {
        if self.active || self.retry_at.is_some() || self.latest.is_none() {
            return None;
        }
        let next = self.latest.take()?;
        self.current = Some(next.clone());
        self.active = true;
        Some(next)
    }

    /// An active flight keeps running; only its newest distinct successor waits.
    /// With no active flight, preserve the loop's replacement/reset behavior.
    pub(super) fn snapshot(&mut self, next: Vec<TransportAddr>) -> SnapshotAction {
        if self.disabled {
            return SnapshotAction::Ignored;
        }
        if self.active {
            if self.current.as_ref() == Some(&next) {
                // The newest list is the one in flight: a list that waited is out of date.
                self.latest = None;
                return SnapshotAction::Ignored;
            }
            if self.latest.as_ref() == Some(&next) {
                return SnapshotAction::Ignored;
            }
            self.latest = Some(next);
            return SnapshotAction::Queued { changed: true };
        }

        self.current = None;
        self.latest = Some(next);
        self.retry_at = None;
        self.retry_step = 0;
        SnapshotAction::Replace
    }

    /// Test Submit deliberately retains its old force-replacement seam semantics.
    #[cfg(test)]
    pub(super) fn submit(&mut self, next: Vec<TransportAddr>) {
        self.current = None;
        self.latest = Some(next.clone());
        self.last_composed = Some(next);
        self.active = false;
        self.retry_at = None;
        self.retry_step = 0;
    }

    pub(super) fn retry_elapsed(&mut self) {
        self.retry_at = None;
    }

    /// Whether `next` equals the last composition the loop processed, in any
    /// state (flight, waiting, or idle): such an update must not schedule
    /// another replacement. Endpoint and vote changes record through the
    /// `Event::Snapshot` handler, so this never goes stale.
    pub(super) fn same_composition(&self, next: &[TransportAddr]) -> bool {
        self.last_composed.as_ref().is_some_and(|last| last == next)
    }

    /// Whether the last processed composition holds no address: the publisher
    /// signs no record for such a list and still answers success.
    pub(super) fn composed_nothing(&self) -> bool {
        self.last_composed.as_ref().is_some_and(Vec::is_empty)
    }

    /// Records `next` as the processed composition; called by the loop's
    /// `Event::Snapshot` handler and by the force-replacement `submit` seam.
    pub(super) fn record_composition(&mut self, next: &[TransportAddr]) {
        self.last_composed = Some(next.to_vec());
    }

    /// While withheld no new publication starts and no queued snapshot is kept:
    /// the waiting list and the retry schedule are discarded. The in-flight
    /// flight, if any, is cancelled by the publisher withdraw.
    pub(super) fn withhold(&mut self) {
        self.latest = None;
        self.retry_at = None;
        self.retry_step = 0;
    }

    // A wake cancelled the old PUT, not a failed attempt at the desired list.
    // A return to the original list during cleanup may have cleared `latest`.
    pub(super) fn superseded(&mut self) {
        self.cancelled();
        self.latest.clone_from(&self.last_composed);
    }

    /// Finishes a cancelled or discarded flight without scheduling a retry.
    pub(super) fn cancelled(&mut self) {
        self.current = None;
        self.active = false;
    }

    /// Stages `next` as the immediate list after a resume: it is published even
    /// if it equals the last composition, and no retry pause delays it.
    pub(super) fn force(&mut self, next: Vec<TransportAddr>) {
        self.current = None;
        self.latest = (!self.disabled).then_some(next);
        self.active = false;
        self.retry_at = None;
        self.retry_step = 0;
    }

    /// Finishes a successful flight and returns the retry count printed for it.
    pub(super) fn succeeded(&mut self) -> usize {
        let retries = self.retry_step;
        self.current = None;
        self.active = false;
        self.retry_step = 0;
        retries
    }

    /// Finishes a failed flight. A newer waiting list wins; otherwise the failed list is
    /// retried after the same bounded, growing pause as before.
    pub(super) fn failed(&mut self, now: Instant) -> (usize, Duration) {
        let retries = self.retry_step;
        let delay = RETRIES[self.retry_step.min(RETRIES.len() - 1)];
        let failed = self.current.take();
        self.active = false;
        if self.latest.is_none() {
            self.latest = failed;
        }
        self.retry_at = Some(now + delay);
        self.retry_step = self.retry_step.saturating_add(1);
        (retries, delay)
    }
}

impl super::Maintenance {
    /// Synchronous handoff of the Server keeper's state watch (PORT-1-3D);
    /// `false` when the maintenance handle is closing and its sender is gone.
    pub(crate) fn hand_mapping_watch(&self, receiver: Option<watch::Receiver<State>>) -> bool {
        self.mapping_watch.send(receiver).is_ok()
    }
}

/// The effective granted external port (PORT-1-3D): only a `State::Mapped`
/// whose internal port matches the first local IP endpoint's port and whose
/// granted external port DIFFERS counts; `Pending`, `Unavailable`, a CLOSED
/// watch or no receiver mean no override. Closure is checked with the
/// non-mutating `has_changed` probe (its documented contract answers
/// `Err(Closed)` whenever the sender is gone, seen or unseen), so the loop's
/// other arms keep their shared borrow of the receiver.
pub(super) fn granted_port(
    mapping: Option<&watch::Receiver<State>>,
    base: &[TransportAddr],
) -> Option<u16> {
    let port = base.iter().find_map(|address| match address {
        TransportAddr::Ip(socket) => Some(socket.port()),
        _ => None,
    })?;
    let receiver = mapping?;
    // A closed tokio watch keeps its last value: closure is checked BEFORE
    // the borrowed state is trusted.
    if receiver.has_changed().is_err() {
        return None;
    }
    match receiver.borrow().clone() {
        State::Mapped(granted)
            if granted.internal_port == port
                && granted.external_port != port
                && granted.external_port != 0 =>
        {
            Some(granted.external_port)
        }
        _ => None,
    }
}

/// Wakes when the nested keeper state changes; never wakes without a receiver.
/// A `RecvError` is a withdrawn grant (the keeper, like `Pending`, is gone).
pub(super) async fn mapping_update(
    mapping: &mut Option<watch::Receiver<State>>,
) -> Result<(), watch::error::RecvError> {
    match mapping.as_mut() {
        Some(state) => state.changed().await,
        None => std::future::pending().await,
    }
}

/// The composed list for the current snapshot, vote, effective grant and the
/// live chain candidate (`current_chain`).
pub(super) fn recompose(
    base: &[TransportAddr],
    votes: &Option<watch::Receiver<Option<std::net::IpAddr>>>,
    mapping: Option<&watch::Receiver<State>>,
    chain: Option<&watch::Receiver<ChainState>>,
    publish_mode: PublishAddress,
) -> Vec<TransportAddr> {
    recompose_with_chain(base, votes, mapping, current_chain(chain), publish_mode)
}

/// `recompose` with the chain candidate passed through to the composition.
pub(super) fn recompose_with_chain(
    base: &[TransportAddr],
    votes: &Option<watch::Receiver<Option<std::net::IpAddr>>>,
    mapping: Option<&watch::Receiver<State>>,
    chain: Option<SocketAddr>,
    publish_mode: PublishAddress,
) -> Vec<TransportAddr> {
    let grant = granted_port(mapping, base);
    compose_published(base, chain, current_vote(votes), grant, publish_mode)
}

/// The chain candidate for the published record (leaf C3a): only a live chain
/// publishes the outer router's granted address; `Pending` and `Lost` map to
/// `None`, so a later recomposition withdraws the candidate and the
/// vote-derived entry returns.
fn chain_candidate(state: &ChainState) -> Option<SocketAddr> {
    match state {
        ChainState::Mapped { outer } => Some(*outer),
        ChainState::Pending | ChainState::Lost => None,
    }
}

/// A keeper update that leaves the composed list unchanged must not schedule
/// a replacement, even while idle with no flight or waiting list; a changed
/// composition flows through the ordinary snapshot path unchanged.
pub(super) fn keeper_snapshot(publication: &Publication, next: Vec<TransportAddr>) -> super::Event {
    if publication.same_composition(&next) {
        super::Event::VoteIgnored
    } else {
        super::Event::Snapshot(next)
    }
}

/// The latest voted public IP; `None` without the opt-in watch or a vote.
pub(super) fn current_vote(
    votes: &Option<watch::Receiver<Option<std::net::IpAddr>>>,
) -> Option<std::net::IpAddr> {
    votes.as_ref().and_then(|receiver| *receiver.borrow())
}

/// Resolves when the vote changes (`true`) or its sender is gone (`false`).
/// cancel-safe: yes — `watch::Receiver::changed` is.
pub(super) async fn vote_changed(
    votes: &mut Option<watch::Receiver<Option<std::net::IpAddr>>>,
) -> bool {
    match votes.as_mut() {
        Some(receiver) => receiver.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

pub(super) async fn retry(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

pub(super) async fn publish_result(
    publish: &mut Option<PublishFuture>,
) -> Result<(), RuntimeError> {
    match publish.as_mut() {
        Some(future) => future.as_mut().await,
        None => std::future::pending().await,
    }
}

pub(super) async fn status_query_result(
    query: &mut Option<StatusFuture>,
) -> Option<PublicationStatus> {
    match query.as_mut() {
        Some(future) => future.as_mut().await,
        None => std::future::pending().await,
    }
}

pub(super) fn status_future(
    publisher: PublicationHandle,
    admission: Option<oneshot::Receiver<()>>,
) -> Option<StatusFuture> {
    Some(Box::pin(async move {
        if let Some(admission) = admission {
            admission.await.ok()?;
        }
        publisher.query_publication_status().await
    }))
}

impl super::Maintenance {
    /// Synchronous handoff of the chain keeper's state watch (PORT-CHAIN C3b): the
    /// Server's chain orchestrator hands the started chain keeper's watch here;
    /// `false` when the maintenance handle is closing and its sender is gone.
    pub(crate) fn hand_chain_watch(&self, receiver: Option<watch::Receiver<ChainState>>) -> bool {
        self.chain_watch.send(receiver).is_ok()
    }
}

/// The published chain candidate: `None` without a keeper, for a CLOSED watch
/// (checked before the last value is trusted, as in `granted_port`), and for
/// every state but `Mapped`.
pub(super) fn current_chain(chain: Option<&watch::Receiver<ChainState>>) -> Option<SocketAddr> {
    let receiver = chain?;
    if receiver.has_changed().is_err() {
        return None;
    }
    chain_candidate(&receiver.borrow())
}

/// Wakes when the chain state changes; never wakes without a receiver. A
/// `RecvError` is a stopped keeper: its candidate is withdrawn.
pub(super) async fn chain_update(
    chain: &mut Option<watch::Receiver<ChainState>>,
) -> Result<(), watch::error::RecvError> {
    match chain.as_mut() {
        Some(state) => state.changed().await,
        None => std::future::pending().await,
    }
}

/// Compare the ordered IP sockets before the publication cap can hide a change.
pub(super) fn endpoint_update(
    previous: &mut EndpointAddr,
    address: EndpointAddr,
    network_changed: impl FnOnce(),
) -> Vec<TransportAddr> {
    if previous.ip_addrs().ne(address.ip_addrs()) {
        network_changed();
    }
    *previous = address;
    snapshot(previous)
}

/// Consumes at most five IP candidates; over-cap and empty inputs produce an empty replacement.
pub(super) fn snapshot(address: &EndpointAddr) -> Vec<TransportAddr> {
    let mut candidates: Vec<_> = address
        .ip_addrs()
        .take(MAX_SNAPSHOT_ADDRESSES + 1)
        .map(|address| TransportAddr::Ip(*address))
        .collect();
    if candidates.len() > MAX_SNAPSHOT_ADDRESSES {
        candidates.clear();
    }
    candidates
}

pub(super) async fn withdraw_result(
    withdraw: &mut Option<WithdrawFuture>,
) -> Result<(), PublicationControlError> {
    match withdraw.as_mut() {
        Some(future) => future.as_mut().await,
        None => std::future::pending().await,
    }
}

pub(super) fn publication_control_error(error: &RuntimeError) -> PublicationControlError {
    match error {
        RuntimeError::Closed => PublicationControlError::Closed,
        RuntimeError::DeadlineExceeded => PublicationControlError::Timeout,
        _ => PublicationControlError::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{list, started};
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn an_unchanged_composition_is_ignored_even_when_idle() {
        let mut publication = Publication::new(list(1));
        assert!(publication.same_composition(&list(1)));
        // A completed flight clears both the flight and the waiting list; the
        // last composition must survive, so an unchanged keeper update, which
        // never reaches `snapshot`, schedules no replacement.
        assert_eq!(publication.begin(), Some(list(1)));
        assert_eq!(publication.succeeded(), 0);
        assert!(publication.same_composition(&list(1)));
        assert!(matches!(
            keeper_snapshot(&publication, list(1)),
            super::super::Event::VoteIgnored
        ));
        // A changed composition flows through the ordinary snapshot path.
        assert!(!publication.same_composition(&list(2)));
        assert!(matches!(
            keeper_snapshot(&publication, list(2)),
            super::super::Event::Snapshot(_)
        ));
    }

    /// The nested keeper watch feeds `granted_port`: `Some(q)` ONLY for a
    /// `State::Mapped` whose internal port matches the endpoint port and
    /// whose granted port differs; a mismatched internal port, a same-port
    /// grant, `Pending`, `Unavailable`, no keeper and a closed receiver (even
    /// one still holding a matching shifted `Mapped`) all return `None`. The
    /// mapped cases use REAL keepers against the crate's fake PCP gateway
    /// (`Mapping` itself cannot be built here: it holds private details).
    #[tokio::test]
    async fn granted_port_accepts_only_a_matching_shifted_mapped_state() {
        use crate::network::signaling::ports::mapping::{
            Gateway, MapError, RouterMapping, Timing,
            tests::{Fake, fake, pcp_answer},
        };
        use std::net::IpAddr;
        let gateway_for = |gateway: &Fake| Gateway {
            address: gateway.address,
            upnp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
            local: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let timing = Timing {
            lifetime: Duration::from_secs(7200),
            request_budget: Duration::from_secs(2),
            min_renew: Duration::from_secs(30),
            retry: Duration::from_millis(100),
            silent_retry: Duration::from_millis(100),
            recheck: Duration::from_secs(60),
        };
        // The mapped endpoint port: a held socket keeps the port taken while
        // the test runs; both keepers map exactly this port.
        let bound_socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let bound = bound_socket.local_addr().unwrap();
        let p = bound.port();
        let base = vec![TransportAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            p,
        ))];
        let shifted = if p == 51_234 { 51_235 } else { 51_234 };
        let shifted_gateway = fake(move |_, request| vec![pcp_answer(request, 0, shifted)]).await;
        let shifted_keeper = RouterMapping::Gateway(gateway_for(&shifted_gateway), timing)
            .start(bound)
            .expect("a nonzero bound port starts a keeper");
        let mut shifted_watch = shifted_keeper.watch();
        // Owned-clone helper: `wait_for` needs `&mut`, so the helper clones
        // the shared receiver and awaits on its OWN clone inside the fn body,
        // never returning a future that borrows a caller-local temporary.
        async fn wait_mapped(
            watch: &watch::Receiver<State>,
            p: u16,
            q: u16,
        ) -> Result<(), watch::error::RecvError> {
            let mut owned = watch.clone();
            owned
                .wait_for(move |state| {
                    matches!(
                        state,
                        State::Mapped(m) if m.internal_port == p && m.external_port == q
                    )
                })
                .await
                .map(|_| ())
        }
        tokio::time::timeout(
            Duration::from_secs(2),
            wait_mapped(&shifted_watch, p, shifted),
        )
        .await
        .expect("the shifted grant arrived in time")
        .expect("the keeper is alive");
        assert_eq!(granted_port(Some(&shifted_watch), &base), Some(shifted));
        // The same live keeper against a base whose endpoint port differs
        // from the keeper's mapped internal port: no override.
        let mismatched = vec![TransportAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            p - 1,
        ))];
        assert_eq!(granted_port(Some(&shifted_watch), &mismatched), None);
        // A second live keeper on the same port, granted the SAME port.
        let same_gateway = fake(move |_, request| vec![pcp_answer(request, 0, p)]).await;
        let same_keeper = RouterMapping::Gateway(gateway_for(&same_gateway), timing)
            .start(bound)
            .expect("a nonzero bound port starts a keeper");
        let same_watch = same_keeper.watch();
        tokio::time::timeout(Duration::from_secs(2), wait_mapped(&same_watch, p, p))
            .await
            .expect("the same-port grant arrived in time")
            .expect("the keeper is alive");
        assert_eq!(granted_port(Some(&same_watch), &base), None);
        same_keeper.stop().await;
        // Pending, Unavailable, and no keeper mean no override.
        let (pending_tx, pending_watch) = watch::channel(State::Pending);
        assert_eq!(granted_port(Some(&pending_watch), &base), None);
        drop(pending_tx);
        let (failed_tx, failed_watch) = watch::channel(State::Unavailable(MapError::Unsupported));
        assert_eq!(granted_port(Some(&failed_watch), &base), None);
        drop(failed_tx);
        assert_eq!(granted_port(None, &base), None);
        // Closure beats a retained value: dropping the keeper WITHOUT `stop`
        // aborts its task without publishing, so the receiver still holds the
        // matching shifted `Mapped`. Cancellation is asynchronous, though: the
        // sender may briefly stay open, so the test DRAINS the watch under the
        // existing bound until it actually closes (a renewal cannot fire, the
        // timing renews only after 30 s), then asserts the `None` oracle.
        drop(shifted_keeper);
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            while shifted_watch.changed().await.is_ok() {}
        })
        .await;
        assert!(closed.is_ok(), "the watch closed within the bound");
        assert_eq!(granted_port(Some(&shifted_watch), &base), None);
    }

    #[test]
    fn a_success_clears_the_flight_and_begins_the_waiting_list_at_once() {
        let mut publication = started();
        assert_eq!(
            publication.snapshot(list(2)),
            SnapshotAction::Queued { changed: true }
        );
        assert_eq!(publication.succeeded(), 0);
        assert!(!publication.active());
        assert_eq!(publication.current(), None);
        assert_eq!(publication.retry_step(), 0);
        assert_eq!(publication.begin(), Some(list(2)));
        assert_eq!(publication.current(), Some(&list(2)));
    }

    #[test]
    fn a_snapshot_with_no_flight_replaces_the_list_and_resets_the_retry() {
        let mut publication = Publication::new(list(1));
        let now = Instant::now();
        assert_eq!(publication.begin(), Some(list(1)));
        publication.failed(now);
        assert_eq!(publication.snapshot(list(2)), SnapshotAction::Replace);
        assert!(!publication.active());
        assert_eq!(publication.current(), None);
        assert_eq!(publication.latest(), Some(&list(2)));
        assert_eq!(publication.retry_at(), None);
        assert_eq!(publication.retry_step(), 0);
        assert_eq!(publication.begin(), Some(list(2)));
    }

    #[test]
    fn the_queued_line_names_a_waiting_list_and_not_a_cut() {
        let mut publication = started();
        let action = publication.snapshot(list(2));
        assert_eq!(action, SnapshotAction::Queued { changed: true });
        assert!(publication.active());
        assert_eq!(publication.current(), Some(&list(1)));
        assert_eq!(publication.latest(), Some(&list(2)));
        let line = crate::network::observe::server_publication_queued(true);
        assert_eq!(line, "shaar-server: record publication queued changed=yes");
        assert!(!line.contains("cut"));
    }

    #[test]
    fn a_failed_flight_with_nothing_waiting_is_retried_with_growing_pauses() {
        let mut publication = started();
        let first = Instant::now();
        assert_eq!(publication.failed(first), (0, Duration::from_secs(2)));
        assert_eq!(publication.latest(), Some(&list(1)));
        assert_eq!(publication.retry_at(), Some(first + Duration::from_secs(2)));
        publication.retry_elapsed();
        assert_eq!(publication.begin(), Some(list(1)));
        let second = first + Duration::from_secs(5);
        assert_eq!(publication.failed(second), (1, Duration::from_secs(10)));
        assert_eq!(
            publication.retry_at(),
            Some(second + Duration::from_secs(10))
        );
        publication.retry_elapsed();
        assert_eq!(publication.begin(), Some(list(1)));
        assert_eq!(publication.succeeded(), 2);
        assert_eq!(publication.retry_step(), 0);
        assert_eq!(publication.retry_at(), None);
        assert!(RETRIES.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(RETRIES[RETRIES.len() - 1], Duration::from_secs(60));
    }

    /// `Mapped` yields the outer address; `Pending` and `Lost` yield `None`.
    /// `recompose_with_chain` passes the candidate through and a withdrawn
    /// candidate restores the vote-derived entry.
    #[test]
    fn the_chain_state_maps_to_a_candidate_and_recompose_passes_it_through() {
        let outer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 51_234);
        assert_eq!(chain_candidate(&ChainState::Mapped { outer }), Some(outer));
        assert_eq!(chain_candidate(&ChainState::Pending), None);
        assert_eq!(chain_candidate(&ChainState::Lost), None);
        let (_vote_tx, vote_rx) = watch::channel(Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        let votes = Some(vote_rx);
        let base = list(1);
        let mapped = recompose_with_chain(&base, &votes, None, Some(outer), PublishAddress::Plain);
        assert_eq!(mapped.len(), 2);
        assert_eq!(mapped.last(), Some(&TransportAddr::Ip(outer)));
        let withdrawn = recompose_with_chain(
            &base,
            &votes,
            None,
            chain_candidate(&ChainState::Lost),
            PublishAddress::Plain,
        );
        assert_eq!(
            withdrawn.last(),
            Some(&TransportAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                443
            )))
        );
    }
}
