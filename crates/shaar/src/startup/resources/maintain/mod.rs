//! Bounded native address publication maintenance and resolver command handling.

use std::future::Future;
use std::pin::Pin;

use iroh::{EndpointAddr, TransportAddr, Watcher};
use iroh_base::EndpointId;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::PublishAddress;
use crate::native_discovery::runtime::owner::{
    PublicationHandle, ResolvedAddresses, RuntimeError, RuntimeOwner,
};
use crate::native_discovery::runtime::publisher::PublicationStatus;
use crate::network::observe::{emit, server_publication, server_publication_queued};
use crate::network::signaling::ports::chain::ChainState;
use crate::network::signaling::ports::mapping::State;

use super::MAX_SNAPSHOT_ADDRESSES;

mod handle;
pub(super) mod held_lookup;
mod publication;
use held_lookup::{resolve_owned, resolve_result};
#[cfg(test)]
use publication::RETRIES;
use publication::{
    Publication, SnapshotAction, chain_update, keeper_snapshot, mapping_update, publish_result,
    recompose, retry, status_future, status_query_result,
};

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
/// The keeper-state handoff channels: single-gateway mapping and chain.
type Installs = (
    watch::Receiver<Option<watch::Receiver<State>>>,
    watch::Receiver<Option<watch::Receiver<ChainState>>>,
);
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
    /// Nested chain-keeper state watch (PORT-CHAIN C3b); installed by the chain starter.
    pub(super) chain_watch: watch::Sender<Option<watch::Receiver<ChainState>>>,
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

/// Automatically publishes the initial snapshot; retains one current publish,
/// one coalesced latest snapshot, and one bounded retry timer. `pub(crate)`
/// only so the test-only constructor in `test_access.rs` can spawn it.
pub(crate) async fn maintain(
    owner: &mut RuntimeOwner,
    mut watcher: impl Watcher<Value = EndpointAddr> + Send + 'static,
    publish_mode: PublishAddress,
    mut commands: mpsc::Receiver<MaintenanceCommand>,
    mut stop: oneshot::Receiver<()>,
    (mut install, mut chain_install): Installs,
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
    let mut chain: Option<watch::Receiver<ChainState>> = None;
    let mut publication = Publication::new(recompose(
        &base,
        &votes,
        mapping.as_ref(),
        chain.as_ref(),
        publish_mode,
    ));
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
                    Event::Snapshot(recompose(&base, &votes, mapping.as_ref(), chain.as_ref(), publish_mode))
                }
                Err(_) => Event::Stop,
            },
            alive = publication::vote_changed(&mut votes), if votes.is_some() => {
                if !alive {
                    votes = None;
                    Event::VoteIgnored
                } else {
                    let next = recompose(&base, &votes, mapping.as_ref(), chain.as_ref(), publish_mode);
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
                let next = recompose(&base, &votes, mapping.as_ref(), chain.as_ref(), publish_mode);
                keeper_snapshot(&publication, next)
            },
            update = mapping_update(&mut mapping), if mapping.is_some() => {
                if update.is_err() {
                    mapping = None;
                }
                let next = recompose(&base, &votes, mapping.as_ref(), chain.as_ref(), publish_mode);
                keeper_snapshot(&publication, next)
            },
            _ = chain_install.changed() => {
                chain = chain_install.borrow_and_update().clone();
                let next = recompose(&base, &votes, mapping.as_ref(), chain.as_ref(), publish_mode);
                keeper_snapshot(&publication, next)
            },
            update = chain_update(&mut chain), if chain.is_some() => {
                if update.is_err() {
                    chain = None;
                }
                let next = recompose(&base, &votes, mapping.as_ref(), chain.as_ref(), publish_mode);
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
                publication.submit(recompose(
                    &base,
                    &votes,
                    mapping.as_ref(),
                    chain.as_ref(),
                    publish_mode,
                ));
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
mod tests;
