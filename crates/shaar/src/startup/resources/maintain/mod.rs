//! Bounded native address publication maintenance and resolver command handling.

use std::future::Future;
use std::pin::Pin;

use iroh::{EndpointAddr, TransportAddr, Watcher};
use iroh_base::EndpointId;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::PublishAddress;
use crate::native_discovery::runtime::owner::{
    PublicationHandle, ResolvedAddresses, RuntimeError, RuntimeOwner, vote_changed,
};
use crate::native_discovery::runtime::publisher::PublicationStatus;
use crate::network::observe::{SinkContext, emit, server_publication, server_publication_queued};
use crate::network::signaling::ports::mapping::State;

use super::MAX_SNAPSHOT_ADDRESSES;

pub(super) mod held_lookup;
mod publication;
#[cfg(test)]
use publication::RETRIES;
use publication::{Publication, SnapshotAction, keeper_snapshot, mapping_update, recompose};

pub(super) const COMMANDS: usize = 8;

type ResolveReply = oneshot::Sender<Result<ResolvedAddresses, RuntimeError>>;
type ResolveFuture<'a> = Pin<
    Box<
        dyn Future<
                Output = (
                    &'a mut RuntimeOwner,
                    Result<ResolvedAddresses, RuntimeError>,
                ),
            > + Send
            + 'a,
    >,
>;
type PublishFuture = Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'static>>;
type StatusFuture = Pin<Box<dyn Future<Output = Option<PublicationStatus>> + Send + 'static>>;
#[cfg(test)]
type TestReply = oneshot::Sender<Result<(), RuntimeError>>;

pub(crate) enum MaintenanceCommand {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "Retained readiness query contract")
    )]
    Status(oneshot::Sender<Option<PublicationStatus>>),
    /// The deadline is the absolute cutoff the caller chose; the owner caps it by its own
    /// lookup bound.
    Resolve(EndpointId, bool, tokio::time::Instant, ResolveReply),
    #[cfg(test)]
    Submit(EndpointAddr, oneshot::Sender<Result<(), RuntimeError>>),
    #[cfg(test)]
    Fault(oneshot::Sender<()>),
    #[cfg(test)]
    ResolveIdle(oneshot::Sender<bool>),
}

pub(crate) struct MaintenanceExit {
    pub(crate) owner: RuntimeOwner,
    pub(crate) faulted: bool,
}

pub(crate) struct Maintenance {
    pub(crate) commands: mpsc::Sender<MaintenanceCommand>,
    /// DHT-voted public IP; the owner itself lives in the task below.
    pub(crate) votes: watch::Receiver<Option<std::net::IpAddr>>,
    /// Single-source reflexive hint for punch candidates only; never published.
    pub(crate) hint: watch::Receiver<Option<std::net::IpAddr>>,
    /// Nested keeper-state watch; only the Server installs a receiver (PORT-1-3D).
    pub(super) mapping_watch: watch::Sender<Option<watch::Receiver<State>>>,
    pub(super) stop: Option<oneshot::Sender<()>>,
    pub(super) task: Option<JoinHandle<MaintenanceExit>>,
    pub(super) watcher_stopped: Option<oneshot::Receiver<()>>,
    pub(super) terminal_failure: Option<MaintenanceJoinFailure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaintenanceJoinFailure {
    Cancelled,
    Panicked,
}

pub(crate) enum MaintenanceJoin {
    /// Boxed: the exit payload carries the whole retained RuntimeOwner, and
    /// a join is a one-shot lifecycle event — one bounded allocation instead
    /// of moving a ~300-byte enum through every close-path observation.
    Exit(Box<MaintenanceExit>),
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Detailed join failure is retained for lifecycle contract tests"
        )
    )]
    Failed(MaintenanceJoinFailure),
}

impl Maintenance {
    pub(crate) fn spawn(
        owner: RuntimeOwner,
        watcher: impl Watcher<Value = EndpointAddr> + Send + 'static,
        publish: PublishAddress,
    ) -> Self {
        let (commands, rx) = mpsc::channel(COMMANDS);
        let (stop, stopped) = oneshot::channel();
        let (watcher_stopped_tx, watcher_stopped) = oneshot::channel();
        let (mapping_watch, install) = watch::channel(None);
        let votes = owner.public_address_watch();
        let hint = owner.punch_hint_watch();
        // SDK child: capture the role's sink now (this constructor runs inside the
        // wrapped startup task) and carry it into the maintenance task's polls, so
        // its `emit` lines reach the same sink; JoinHandle ownership is unchanged.
        let task = tokio::spawn(SinkContext::capture().wrap_worker(async move {
            // A fault unwinds only to the poll-boundary containment below, so
            // the owner is always handed back for the joined close.
            let mut owner = owner;
            let votes = (publish != PublishAddress::Off).then(|| owner.public_address_watch());
            let outcome = {
                let mut loop_future = std::pin::pin!(maintain(
                    &mut owner, watcher, publish, rx, stopped, install, votes
                ));
                std::future::poll_fn(|cx| {
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        loop_future.as_mut().poll(cx)
                    })) {
                        Ok(poll) => poll.map(Ok),
                        Err(payload) => std::task::Poll::Ready(Err(payload)),
                    }
                })
                .await
            };
            // Truthful stop progress on BOTH exits: the loop future is
            // finished here and the watcher handle is already dropped (by
            // maintain on the normal exit, by unwinding on a fault), so the
            // acknowledgement describes a real stop, not a fault-seam preack.
            let _ = watcher_stopped_tx.send(());
            MaintenanceExit {
                owner,
                faulted: outcome.is_err(),
            }
        }));
        Self {
            commands,
            votes,
            hint,
            stop: Some(stop),
            task: Some(task),
            watcher_stopped: Some(watcher_stopped),
            mapping_watch,
            terminal_failure: None,
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "Retained readiness query contract")
    )]
    pub(crate) async fn query_status(
        commands: &mpsc::Sender<MaintenanceCommand>,
    ) -> Option<PublicationStatus> {
        let (reply, response) = oneshot::channel();
        commands
            .send(MaintenanceCommand::Status(reply))
            .await
            .ok()?;
        response.await.ok().flatten()
    }

    /// Resolves with an explicit absolute deadline (leaf LOOKUP-RETRY-1): the walk stops at
    /// the caller's cutoff, capped by the owner's own per-walk lookup bound.
    pub(crate) async fn resolve_until(
        commands: &mpsc::Sender<MaintenanceCommand>,
        key: EndpointId,
        fresh: bool,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, RuntimeError> {
        let (reply, response) = oneshot::channel();
        commands
            .send(MaintenanceCommand::Resolve(key, fresh, deadline, reply))
            .await
            .map_err(|_| RuntimeError::Closed)?;
        response.await.map_err(|_| RuntimeError::Closed)?
    }

    #[cfg(test)]
    pub(crate) async fn submit_for_tests(
        commands: &mpsc::Sender<MaintenanceCommand>,
        address: EndpointAddr,
    ) -> Result<(), RuntimeError> {
        let (reply, response) = oneshot::channel();
        commands
            .send(MaintenanceCommand::Submit(address, reply))
            .await
            .map_err(|_| RuntimeError::Closed)?;
        response.await.map_err(|_| RuntimeError::Closed)?
    }

    #[cfg(test)]
    pub(crate) async fn fault_for_tests(commands: &mpsc::Sender<MaintenanceCommand>) {
        let (reply, response) = oneshot::channel();
        commands
            .send(MaintenanceCommand::Fault(reply))
            .await
            .expect("maintenance route");
        response
            .await
            .expect("fault acknowledged before the loop unwinds");
    }

    #[cfg(test)]
    pub(crate) async fn resolve_idle_for_tests(
        commands: &mpsc::Sender<MaintenanceCommand>,
    ) -> bool {
        let (reply, response) = oneshot::channel();
        if commands
            .send(MaintenanceCommand::ResolveIdle(reply))
            .await
            .is_err()
        {
            return false;
        }
        response.await.unwrap_or(false)
    }

    pub(crate) fn signal_stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    pub(crate) async fn wait_watcher_stopped(&mut self) -> bool {
        match self.watcher_stopped.as_mut() {
            Some(stopped) => {
                let acknowledged = stopped.await.is_ok();
                self.watcher_stopped = None;
                acknowledged
            }
            None => true,
        }
    }

    /// Only a genuinely pending join is retained; a consumed handle is never
    /// re-polled (a completed JoinHandle would panic on re-await). A terminal
    /// failure is cached and replayed on every later observation. An Exit
    /// always carries the owner back (faulted=true after a caught loop
    /// fault); a JoinError remains possible only if the whole task is aborted.
    pub(crate) async fn join_task(&mut self) -> Option<MaintenanceJoin> {
        if let Some(failure) = self.terminal_failure {
            return Some(MaintenanceJoin::Failed(failure));
        }
        let task = self.task.as_mut()?;
        let result = task.await;
        self.task = None;
        match result {
            Ok(exit) => Some(MaintenanceJoin::Exit(Box::new(exit))),
            Err(error) => {
                let failure = if error.is_cancelled() {
                    MaintenanceJoinFailure::Cancelled
                } else {
                    MaintenanceJoinFailure::Panicked
                };
                self.terminal_failure = Some(failure);
                Some(MaintenanceJoin::Failed(failure))
            }
        }
    }
}

/// Automatically publishes the initial snapshot; retains one current publish,
/// one coalesced latest snapshot, and one bounded retry timer. `pub(crate)`
/// only so the test-only constructor in `test_access.rs` can spawn it.
pub(crate) async fn maintain(
    owner: &mut RuntimeOwner,
    mut watcher: impl Watcher<Value = EndpointAddr> + Send + 'static,
    publish_mode: PublishAddress,
    mut commands: mpsc::Receiver<MaintenanceCommand>,
    mut stop: oneshot::Receiver<()>,
    mut install: watch::Receiver<Option<watch::Receiver<State>>>,
    mut votes: Option<watch::Receiver<Option<std::net::IpAddr>>>,
) {
    let publisher: PublicationHandle = owner.publication_handle();
    // Opt-in `plain` and `encrypted` modes: the DHT-voted public IP joins the endpoint
    // snapshot in the published list (`compose_published`); `off` never reads the vote.
    // The exclusive owner access is a MOVED `&mut` lease: while a resolver
    // future is active the lease lives inside that future, the slot below is
    // empty, and a second reborrow cannot even be constructed. Completion,
    // cancellation and the stop drain each move the lease back before reuse;
    // on fault unwind only the reference drops — the owner object itself
    // stays in the spawning frame for the joined close.
    let mut owner_lease: Option<&mut RuntimeOwner> = Some(owner);
    let mut base = snapshot(watcher.get());
    let mut mapping: Option<watch::Receiver<State>> = None;
    let mut publication =
        Publication::new(recompose(&base, &votes, mapping.as_ref(), publish_mode));
    let mut publish: Option<PublishFuture> = None;
    let mut publish_admission: Option<oneshot::Receiver<()>> = None;
    let mut status_query: Option<StatusFuture> = None;
    let mut status_reply: Option<oneshot::Sender<Option<PublicationStatus>>> = None;
    // Resolver future slot: occupied only while the lease above is moved out.
    let mut resolve: Option<ResolveFuture<'_>> = None;
    let mut resolve_cancel: Option<oneshot::Sender<()>> = None;
    let mut resolve_reply: Option<ResolveReply> = None;
    #[cfg(test)]
    let mut waiting_reply: Option<TestReply> = None;
    #[cfg(test)]
    let mut active_reply: Option<TestReply> = None;
    #[cfg(test)]
    let mut idle_reply: Option<oneshot::Sender<bool>> = None;
    let mut resolve_output: Option<(&mut RuntimeOwner, Result<ResolvedAddresses, RuntimeError>)> =
        None;

    loop {
        if publish.is_none()
            && !publication.active()
            && publication.retry_at().is_none()
            && let Some(next) = publication.begin()
        {
            #[cfg(test)]
            {
                active_reply = waiting_reply.take();
            }
            let replace_publisher = publisher.clone();
            let query_publisher = publisher.clone();
            let (admitted, admission) = oneshot::channel();
            publish_admission = Some(admission);
            publish = Some(Box::pin(async move {
                replace_publisher
                    .replace_with_admission(next, admitted)
                    .await
            }));
            if status_reply.is_some() && status_query.is_none() {
                status_query = status_future(query_publisher, publish_admission.take());
            }
        }

        let event = tokio::select! {
            biased;
            _ = &mut stop => Event::Stop,
            update = watcher.updated() => match update {
                Ok(address) => {
                    base = snapshot(address);
                    Event::Snapshot(recompose(&base, &votes, mapping.as_ref(), publish_mode))
                }
                Err(_) => Event::Stop,
            },
            alive = vote_changed(&mut votes), if votes.is_some() => {
                if !alive {
                    votes = None;
                    Event::VoteIgnored
                } else {
                    let next = recompose(&base, &votes, mapping.as_ref(), publish_mode);
                    // A list equal to the one in flight still counts when another waits: it
                    // returns the desired state to the flight and drops the waiting list.
                    let already = publication.latest() == Some(&next)
                        || (publication.latest().is_none() && publication.current() == Some(&next));
                    if already {
                        Event::VoteIgnored
                    } else {
                        Event::Snapshot(next)
                    }
                }
            },
            _ = install.changed() => {
                mapping = install.borrow_and_update().clone();
                let next = recompose(&base, &votes, mapping.as_ref(), publish_mode);
                keeper_snapshot(&publication, next)
            },
            update = mapping_update(&mut mapping), if mapping.is_some() => {
                if update.is_err() {
                    mapping = None;
                }
                let next = recompose(&base, &votes, mapping.as_ref(), publish_mode);
                keeper_snapshot(&publication, next)
            },
            result = publish_result(&mut publish), if publish.is_some() => Event::Published(result),
            _ = async { resolve_reply.as_mut().expect("guarded resolve reply").closed().await }, if resolve_reply.is_some() => Event::ResolveCanceled,
            result = status_query_result(&mut status_query), if status_query.is_some() => Event::StatusQueried(result),
            command = commands.recv() => Event::Command(command),
            _ = retry(publication.retry_at()) => Event::Retry,
            _ = resolve_result(&mut resolve, &mut resolve_output), if resolve.is_some() => {
                Event::Resolved
            }
        };

        match event {
            Event::Stop => break,
            Event::Command(Some(MaintenanceCommand::Status(reply))) => {
                if status_reply.is_some() {
                    let _ = reply.send(None);
                } else if publish.is_some() {
                    status_reply = Some(reply);
                    status_query = status_future(publisher.clone(), publish_admission.take());
                } else {
                    status_reply = Some(reply);
                    status_query = status_future(publisher.clone(), None);
                }
            }
            Event::Command(Some(MaintenanceCommand::Resolve(key, fresh, deadline, reply))) => {
                // The lease move is the only way to obtain the exclusive
                // reference: while a resolver future is active the slot is
                // empty, so a concurrent resolve answers ResolveBusy.
                if resolve.is_some() || owner_lease.is_none() {
                    let _ = reply.send(Err(RuntimeError::ResolveBusy));
                } else {
                    // The caller's cutoff (already capped by the owner below), so a walk
                    // started near the caller's deadline stops at that deadline, not at a
                    // fresh per-walk one.
                    let (cancel, canceled) = oneshot::channel();
                    let leased = owner_lease
                        .take()
                        .expect("lease held while the slot is empty");
                    resolve = Some(Box::pin(resolve_owned(
                        leased, key, deadline, canceled, fresh,
                    )));
                    resolve_cancel = Some(cancel);
                    resolve_reply = Some(reply);
                }
            }
            #[cfg(test)]
            Event::Command(Some(MaintenanceCommand::Submit(address, reply))) => {
                base = snapshot(address);
                publication.submit(recompose(&base, &votes, mapping.as_ref(), publish_mode));
                publish = None;
                publish_admission = None;
                status_query = None;
                if let Some(old) = waiting_reply.replace(reply) {
                    let _ = old.send(Err(RuntimeError::Closed));
                }
                if let Some(old) = active_reply.take() {
                    let _ = old.send(Err(RuntimeError::Closed));
                }
            }
            #[cfg(test)]
            Event::Command(Some(MaintenanceCommand::Fault(reply))) => {
                // No watcher-stop preack here: the wrapper publishes the real
                // stop after catching this panic, exactly as for any ordinary
                // loop fault.
                let _ = reply.send(());
                panic!("injected maintenance loop fault");
            }
            #[cfg(test)]
            Event::Command(Some(MaintenanceCommand::ResolveIdle(reply))) => {
                // Completion barrier, not a snapshot: with an active resolver
                // the reply is deferred to that resolver's completion event;
                // without one it is answered immediately.
                if resolve.is_none() {
                    let _ = reply.send(true);
                } else if let Some(previous) = idle_reply.replace(reply) {
                    let _ = previous.send(false);
                }
            }
            Event::Command(None) => break,
            Event::Snapshot(next) => {
                // Remember the processed composition even while idle (PORT-1-3D).
                publication.record_composition(&next);
                // A publication in flight keeps running and the newest list waits behind it (leaf
                // PUT-CUT-2); with no flight the new list replaces the old one as before.
                match publication.snapshot(next) {
                    SnapshotAction::Ignored => {}
                    SnapshotAction::Queued { changed } => emit(server_publication_queued(changed)),
                    SnapshotAction::Replace => {
                        publish = None;
                        publish_admission = None;
                        status_query = None;
                        #[cfg(test)]
                        if let Some(reply) = waiting_reply.take() {
                            let _ = reply.send(Err(RuntimeError::Closed));
                        }
                        #[cfg(test)]
                        if let Some(reply) = active_reply.take() {
                            let _ = reply.send(Err(RuntimeError::Closed));
                        }
                    }
                }
            }
            Event::VoteIgnored => {}
            Event::Retry => publication.retry_elapsed(),
            Event::Published(result) => {
                publish = None;
                publish_admission = None;
                let outcome = match &result {
                    Ok(()) => "ok".to_owned(),
                    Err(error) => format!("failed:{}", error.trace_token()),
                };
                emit(server_publication(&outcome, publication.retry_step()));
                match result {
                    Ok(()) => {
                        publication.succeeded();
                        #[cfg(test)]
                        if let Some(reply) = active_reply.take() {
                            let _ = reply.send(Ok(()));
                        }
                    }
                    Err(_error) => {
                        #[cfg(test)]
                        if let Some(reply) = active_reply.take() {
                            let _ = reply.send(Err(_error.clone()));
                        }
                        let now = tokio::time::Instant::now();
                        publication.failed(now);
                    }
                }
            }
            Event::StatusQueried(status) => {
                status_query = None;
                if let Some(reply) = status_reply.take() {
                    let _ = reply.send(status);
                }
            }
            Event::ResolveCanceled => {
                if let Some(cancel) = resolve_cancel.take() {
                    let _ = cancel.send(());
                }
                resolve_reply = None;
                // Bounded completion recovery: if the select already recorded
                // the output, the lease comes back without re-polling the
                // completed future; otherwise drain the active future (the
                // cancel signal above is already in its biased select) and
                // recover the lease from its output. Dropping the drained
                // backend query requests actor cleanup (pinned contract).
                if let Some((leased, _result)) = resolve_output.take() {
                    resolve = None;
                    owner_lease = Some(leased);
                } else if let Some(mut cancelled) = resolve.take() {
                    let (leased, _result) = cancelled.as_mut().await;
                    owner_lease = Some(leased);
                }
                #[cfg(test)]
                if let Some(reply) = idle_reply.take() {
                    let _ = reply.send(true);
                }
            }
            Event::Resolved => {
                let (leased, result) = resolve_output.take().expect("resolver output recorded");
                resolve = None;
                resolve_cancel = None;
                owner_lease = Some(leased);
                if let Some(reply) = resolve_reply.take() {
                    let _ = reply.send(result);
                }
                #[cfg(test)]
                if let Some(reply) = idle_reply.take() {
                    let _ = reply.send(true);
                }
            }
        }

        #[cfg(test)]
        if publish.is_none()
            && publication.latest().is_none()
            && publication.retry_at().is_none()
            && let Some(reply) = waiting_reply.take()
        {
            let _ = reply.send(Ok(()));
        }
    }

    commands.close();
    drop(watcher);
    drop(publish.take());
    drop(publish_admission.take());
    drop(status_query.take());
    if let Some(reply) = status_reply.take() {
        let _ = reply.send(None);
    }
    // Stop drain: cancel any active resolver and fail its caller. The lease
    // reference and the resolver future (active or already completed) drop
    // here — only references ever drop; the owner object stays in the
    // spawning frame for the handback below.
    if let Some(cancel) = resolve_cancel.take() {
        let _ = cancel.send(());
    }
    if let Some((_, result)) = resolve_output.take() {
        drop(resolve);
        if let Some(reply) = resolve_reply.take() {
            let _ = reply.send(result);
        }
    } else {
        drop(resolve);
        if let Some(reply) = resolve_reply.take() {
            let _ = reply.send(Err(RuntimeError::Closed));
        }
    }
    #[cfg(test)]
    {
        if let Some(reply) = waiting_reply.take() {
            let _ = reply.send(Err(RuntimeError::Closed));
        }
        if let Some(reply) = active_reply.take() {
            let _ = reply.send(Err(RuntimeError::Closed));
        }
    }
}

enum Event {
    Stop,
    Command(Option<MaintenanceCommand>),
    Snapshot(Vec<TransportAddr>),
    /// A vote change that leaves the composed list as it is.
    VoteIgnored,
    Retry,
    Published(Result<(), RuntimeError>),
    StatusQueried(Option<PublicationStatus>),
    ResolveCanceled,
    Resolved,
}

async fn retry(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn publish_result(publish: &mut Option<PublishFuture>) -> Result<(), RuntimeError> {
    match publish.as_mut() {
        Some(future) => future.as_mut().await,
        None => std::future::pending().await,
    }
}

async fn status_query_result(query: &mut Option<StatusFuture>) -> Option<PublicationStatus> {
    match query.as_mut() {
        Some(future) => future.as_mut().await,
        None => std::future::pending().await,
    }
}

fn status_future(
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
async fn resolve_owned(
    owner: &mut RuntimeOwner,
    key: EndpointId,
    deadline: tokio::time::Instant,
    mut canceled: oneshot::Receiver<()>,
    fresh: bool,
) -> (&mut RuntimeOwner, Result<ResolvedAddresses, RuntimeError>) {
    let mut operation = Box::pin(async {
        if fresh {
            owner.resolve_fresh_until(key, deadline).await
        } else {
            owner.resolve_until(key, deadline).await
        }
    });
    let result = tokio::select! {
        biased;
        _ = &mut canceled => Err(RuntimeError::Closed),
        result = &mut operation => result,
    };
    // End the backend borrow before the exclusive lease is moved out.
    drop(operation);
    (owner, result)
}

async fn resolve_result<'a>(
    resolve: &mut Option<ResolveFuture<'a>>,
    output: &mut Option<(
        &'a mut RuntimeOwner,
        Result<ResolvedAddresses, RuntimeError>,
    )>,
) {
    match resolve.as_mut() {
        Some(future) => *output = Some(future.as_mut().await),
        None => std::future::pending::<()>().await,
    }
}

/// Consumes at most five IP candidates; over-cap and empty inputs produce an empty replacement.
fn snapshot(address: EndpointAddr) -> Vec<TransportAddr> {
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

#[cfg(test)]
mod held_lookup_retry_deadline_tests;
#[cfg(test)]
mod held_lookup_retry_tests;
#[cfg(test)]
mod tests;
