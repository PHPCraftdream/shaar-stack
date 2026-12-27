//! Bounded native address publication maintenance and resolver command handling.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

#[cfg(test)]
use iroh::TransportAddr;
use iroh::{EndpointAddr, Watcher};
use iroh_base::EndpointId;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::PublishAddress;
use crate::native_discovery::runtime::owner::{
    PublicationHandle, ResolvedAddresses, RuntimeError, RuntimeOwner,
};
use crate::native_discovery::runtime::publisher::fault::is_clock_error;
use crate::native_discovery::runtime::publisher::{PublicationStatus, PublishError};
use crate::network::observe::{emit, server_publication, server_publication_queued};
use crate::network::signaling::ports::chain::ChainState;
use crate::network::signaling::ports::mapping::State;

mod handle;
pub(crate) use handle::{
    MaintenanceExit, MaintenanceJoin, MaintenanceJoinFailure, PublicationControl,
    PublicationControlError,
};
use handle::{Withheld, abandoned, received};
pub(super) mod held_lookup;
mod publication;
pub(super) mod replacement;
use held_lookup::{resolve_owned, resolve_result};
#[cfg(test)]
use publication::RETRIES;
use publication::{
    Event, Publication, SnapshotAction, chain_update, keeper_snapshot, mapping_update,
    publication_control_error, publish_result, recompose, retry, snapshot, status_future,
    status_query_result, withdraw_result,
};
use replacement::{Reflexive, ReplaceFuture, Replacement, Restart, Step};

pub(super) const COMMANDS: usize = 8;
const WITHDRAW_BOUND: Duration = Duration::from_secs(5);
const CONTROL_WAITERS: usize = COMMANDS;

type ControlReply = oneshot::Sender<Result<(), PublicationControlError>>;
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
type WithdrawFuture =
    Pin<Box<dyn Future<Output = Result<(), PublicationControlError>> + Send + 'static>>;
type StatusFuture = Pin<Box<dyn Future<Output = Option<PublicationStatus>> + Send + 'static>>;
/// Keeper watches and the client's route-idle signal.
type Installs = (
    watch::Receiver<Option<watch::Receiver<State>>>,
    watch::Receiver<Option<watch::Receiver<ChainState>>>,
    watch::Receiver<bool>,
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
    /// Pause publication: mark the loop withheld and withdraw the record.
    Pause(ControlReply, Option<Withheld>),
    /// Resume publication: force a fresh publish from the current inputs.
    Resume(ControlReply, Option<Withheld>),
    Endpoint(EndpointAddr),
    #[cfg(test)]
    Submit(EndpointAddr, oneshot::Sender<Result<(), RuntimeError>>),
    #[cfg(test)]
    Fault(oneshot::Sender<()>),
    #[cfg(test)]
    ResolveIdle(oneshot::Sender<bool>),
}

pub(crate) struct Maintenance {
    pub(crate) commands: mpsc::Sender<MaintenanceCommand>,
    /// DHT-voted public IP; the owner itself lives in the task below.
    pub(crate) votes: watch::Receiver<Option<std::net::IpAddr>>,
    /// Single-source reflexive hint for punch candidates only; never published.
    pub(crate) hint: watch::Receiver<Option<std::net::IpAddr>>,
    /// Replaces `votes` and `hint` once the first owner has been replaced.
    pub(super) renewed: watch::Receiver<Option<Reflexive>>,
    /// Nested keeper-state watch; only the Server installs a receiver (PORT-1-3D).
    pub(super) mapping_watch: watch::Sender<Option<watch::Receiver<State>>>,
    /// Nested chain-keeper state watch (PORT-CHAIN C3b); installed by the chain starter.
    pub(super) chain_watch: watch::Sender<Option<watch::Receiver<ChainState>>>,
    pub(super) client_idle: watch::Sender<bool>,
    pub(super) stop: Option<oneshot::Sender<()>>,
    pub(super) task: Option<JoinHandle<MaintenanceExit>>,
    pub(super) watcher_stopped: Option<oneshot::Receiver<()>>,
    pub(super) terminal_failure: Option<MaintenanceJoinFailure>,
}

/// Automatically publishes the initial snapshot; retains one current publish,
/// one coalesced latest snapshot, and one bounded retry timer. `pub(crate)`
/// only so the test-only constructor in `test_access.rs` can spawn it.
#[expect(
    clippy::too_many_arguments,
    reason = "the retained maintenance loop takes its startup inputs as they are"
)]
pub(crate) async fn maintain(
    owner: &mut RuntimeOwner,
    mut watcher: impl Watcher<Value = EndpointAddr> + Send + 'static,
    publish_mode: PublishAddress,
    mut commands: mpsc::Receiver<MaintenanceCommand>,
    mut stop: oneshot::Receiver<()>,
    (mut install, mut chain_install, mut client_idle): Installs,
    mut votes: Option<watch::Receiver<Option<std::net::IpAddr>>>,
    (mut withheld, publishes): (bool, bool),
    (restart, renewed): (Option<Restart>, watch::Sender<Option<Reflexive>>),
) {
    let mut publisher: PublicationHandle = owner.publication_handle();
    let mut replacement = Replacement::new(restart, renewed, owner);
    // The control stays available while a resolver or replacement holds the owner lease.
    let mut reflexive = owner.reflexive_control();
    // Moving only the reference leaves the owner in the spawning frame for joined close.
    let mut owner_lease: Option<&mut RuntimeOwner> = Some(owner);
    let mut endpoint = watcher.get();
    let mut base = snapshot(&endpoint);
    let mut mapping: Option<watch::Receiver<State>> = None;
    let mut chain: Option<watch::Receiver<ChainState>> = None;
    let mut publication = Publication::new(recompose(
        &base,
        &votes,
        mapping.as_ref(),
        chain.as_ref(),
        publish_mode,
    ));
    publication.disable_unless(publishes);
    if withheld {
        publication.withhold();
    }
    let mut publish: Option<PublishFuture> = None;
    let mut publish_admission: Option<oneshot::Receiver<()>> = None;
    let mut withdraw: Option<WithdrawFuture> = None;
    let mut withdrawn = false;
    let mut pause_waiters: Vec<oneshot::Sender<Result<(), PublicationControlError>>> = Vec::new();
    let mut resume_waiters: Vec<oneshot::Sender<Result<(), PublicationControlError>>> = Vec::new();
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

    // Replacement slot: like the resolver slot, it holds the lease while occupied.
    let mut replacing: Option<ReplaceFuture<'_>> = None;
    let mut replaced_output = None;

    loop {
        if publish.is_none()
            && !withheld
            && withdraw.is_none()
            && !publication.active()
            && publication.retry_at().is_none()
            && let Some(next) = publication.begin()
        {
            #[cfg(test)]
            {
                active_reply = waiting_reply.take();
            }
            publisher.desire(&next);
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

        // Callers that gave up hold no place among the bounded control waiters.
        pause_waiters.retain(|waiter| !waiter.is_closed());
        resume_waiters.retain(|waiter| !waiter.is_closed());

        let event = tokio::select! {
            biased;
            _ = &mut stop => Event::Stop,
            update = watcher.updated() => match update {
                Ok(address) => Event::Command(Some(MaintenanceCommand::Endpoint(address))),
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
            Ok(()) = client_idle.changed() => {
                reflexive.set_idle(*client_idle.borrow_and_update());
                continue;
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
            result = withdraw_result(&mut withdraw), if withdraw.is_some() => Event::Withdrawn(result),
            _ = async { resolve_reply.as_mut().expect("guarded resolve reply").closed().await }, if resolve_reply.is_some() => Event::ResolveCanceled,
            result = status_query_result(&mut status_query), if status_query.is_some() => Event::StatusQueried(result),
            // At the bound no command is read, so a caller that gives up must wake the loop.
            _ = abandoned(&mut resume_waiters), if resume_waiters.len() >= CONTROL_WAITERS => {
                Event::Abandoned
            }
            step = replacement.step(),
                if replacing.is_none() && (!replacement.waiting() || owner_lease.is_some()) => {
                    Event::Replacement(step)
                }
            done = replacement::finished(&mut replacing), if replacing.is_some() => {
                replaced_output = Some(done);
                Event::Replaced
            }
            command = commands.recv(),
                if pause_waiters.len() < CONTROL_WAITERS
                    && resume_waiters.len() < CONTROL_WAITERS => received(command),
            _ = retry(publication.retry_at()) => Event::Retry,
            _ = resolve_result(&mut resolve, &mut resolve_output), if resolve.is_some() => {
                Event::Resolved
            }
        };

        let event = match event {
            Event::Command(Some(MaintenanceCommand::Endpoint(address))) => {
                base = publication::endpoint_update(&mut endpoint, address, || {
                    publisher.network_changed(&reflexive);
                });
                Event::Snapshot(recompose(
                    &base,
                    &votes,
                    mapping.as_ref(),
                    chain.as_ref(),
                    publish_mode,
                ))
            }
            other => other,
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
                if replacing.is_some() {
                    let _ = reply.send(Err(RuntimeError::Publish(PublishError::ClockFault)));
                } else if resolve.is_some() || owner_lease.is_none() {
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
            Event::Command(Some(MaintenanceCommand::Pause(reply, _))) => {
                withheld = true;
                publication.withhold();
                if withdraw.is_some() {
                    pause_waiters.push(reply);
                } else if withdrawn || replacement.faulted() {
                    // A faulted owner has revoked its publication already.
                    withdrawn = true;
                    let _ = reply.send(Ok(()));
                } else {
                    withdrawn = false;
                    pause_waiters.push(reply);
                    let publisher = publisher.clone();
                    withdraw = Some(Box::pin(async move {
                        match tokio::time::timeout(WITHDRAW_BOUND, publisher.withdraw()).await {
                            Ok(Ok(())) => Ok(()),
                            Ok(Err(error)) => Err(publication_control_error(&error)),
                            Err(_) => Err(PublicationControlError::Timeout),
                        }
                    }));
                }
            }
            Event::Command(Some(MaintenanceCommand::Resume(reply, _))) => {
                resume_waiters.retain(|waiter| !waiter.is_closed());
                if withheld && publishes {
                    withheld = false;
                    withdrawn = false;
                    publish = None;
                    publish_admission = None;
                    publication.cancelled();
                    let next = recompose(
                        &base,
                        &votes,
                        mapping.as_ref(),
                        chain.as_ref(),
                        publish_mode,
                    );
                    publication.record_composition(&next);
                    publication.force(next);
                    resume_waiters.push(reply);
                } else if resume_waiters.is_empty()
                    && !publication.active()
                    && publication.latest().is_none()
                {
                    let _ = reply.send(if publication.composed_nothing() {
                        Err(PublicationControlError::NoAddress)
                    } else {
                        Ok(())
                    });
                } else {
                    // Nothing proves a record yet: a flight runs or waits, or the last
                    // one failed and is tried again now.
                    publication.retry_elapsed();
                    resume_waiters.push(reply);
                }
            }
            #[cfg(test)]
            Event::Command(Some(MaintenanceCommand::Submit(address, reply))) => {
                base = snapshot(&address);
                let next = recompose(
                    &base,
                    &votes,
                    mapping.as_ref(),
                    chain.as_ref(),
                    publish_mode,
                );
                if withheld {
                    publication.record_composition(&next);
                    let _ = reply.send(Err(RuntimeError::Closed));
                } else {
                    publication.submit(next);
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
            Event::Command(Some(MaintenanceCommand::Endpoint(_))) => unreachable!(),
            Event::Snapshot(next) => {
                publisher.desire(&next);
                publication.record_composition(&next);
                if !withheld {
                    // A publication in flight keeps running and the newest list waits behind it (leaf
                    // PUT-CUT-2); with no flight the new list replaces the old one as before.
                    match publication.snapshot(next) {
                        SnapshotAction::Ignored => {}
                        SnapshotAction::Queued { changed } => {
                            emit(server_publication_queued(changed))
                        }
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
            }
            // Dropped at the top of the loop.
            Event::VoteIgnored | Event::Abandoned | Event::Overtaken => {}
            Event::Retry => publication.retry_elapsed(),
            Event::Published(result) => {
                publish = None;
                publish_admission = None;
                if withheld {
                    publication.cancelled();
                    #[cfg(test)]
                    if let Some(reply) = active_reply.take() {
                        let _ = reply.send(Err(RuntimeError::Closed));
                    }
                    #[cfg(test)]
                    if let Some(reply) = waiting_reply.take() {
                        let _ = reply.send(Err(RuntimeError::Closed));
                    }
                    for reply in resume_waiters.drain(..) {
                        let _ = reply.send(Err(PublicationControlError::Superseded));
                    }
                } else if matches!(result, Err(RuntimeError::Superseded)) {
                    publication.superseded();
                    #[cfg(test)]
                    if let Some(reply) = active_reply.take() {
                        let _ = reply.send(result);
                    }
                } else {
                    let outcome = match &result {
                        Ok(()) => "ok".to_owned(),
                        Err(error) => format!("failed:{}", error.trace_token()),
                    };
                    // The owner printed the line of a clock fault, once.
                    if !matches!(&result, Err(error) if is_clock_error(error)) {
                        emit(server_publication(&outcome, publication.retry_step()));
                    }
                    // An empty list publishes no record: a resume is not done by it, and
                    // waits when a newer list is already waiting.
                    let empty = publication.current().is_some_and(Vec::is_empty);
                    let control = match &result {
                        Ok(()) if empty => Err(PublicationControlError::NoAddress),
                        Ok(()) => Ok(()),
                        Err(error) => Err(publication_control_error(error)),
                    };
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
                    let newer_waits = matches!(control, Err(PublicationControlError::NoAddress))
                        && publication.latest().is_some();
                    if !newer_waits {
                        for reply in resume_waiters.drain(..) {
                            let _ = reply.send(control.clone());
                        }
                    }
                }
            }
            Event::Replacement(Step::Faulted) => replacement.pause_after_fault(),
            Event::Replacement(Step::Due) => {
                if let Some(leased) = owner_lease.take() {
                    replacing = Some(replacement.begin(leased));
                }
            }
            Event::Replaced => {
                replacing = None;
                let (leased, replaced) = replaced_output.take().expect("replacement recorded");
                if replaced {
                    reflexive = leased.reflexive_control();
                    if *client_idle.borrow_and_update() {
                        reflexive.set_idle(true);
                    }
                    replacement.adopt(leased);
                    publisher = leased.publication_handle();
                    if publish_mode != PublishAddress::Off {
                        votes = Some(leased.public_address_watch());
                    }
                    publish = None;
                    publish_admission = None;
                    status_query = None;
                    status_reply = None;
                    publication.cancelled();
                    if !withheld {
                        let next = recompose(
                            &base,
                            &votes,
                            mapping.as_ref(),
                            chain.as_ref(),
                            publish_mode,
                        );
                        publication.record_composition(&next);
                        publication.force(next);
                    }
                } else {
                    replacement.pause_after_failure();
                }
                owner_lease = Some(leased);
            }
            Event::StatusQueried(status) => {
                status_query = None;
                if let Some(reply) = status_reply.take() {
                    let _ = reply.send(status);
                }
            }
            Event::Withdrawn(result) => {
                let had_publish = publish.is_some();
                withdraw = None;
                publish = None;
                publish_admission = None;
                publication.cancelled();
                #[cfg(test)]
                if let Some(reply) = active_reply.take() {
                    let _ = reply.send(Err(RuntimeError::Closed));
                }
                #[cfg(test)]
                if let Some(reply) = waiting_reply.take() {
                    let _ = reply.send(Err(RuntimeError::Closed));
                }
                if withheld && result.is_ok() {
                    withdrawn = true;
                }
                for reply in pause_waiters.drain(..) {
                    let _ = reply.send(result.clone());
                }
                if withheld || had_publish {
                    for reply in resume_waiters.drain(..) {
                        let _ = reply.send(Err(PublicationControlError::Superseded));
                    }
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
    drop(withdraw.take());
    for reply in pause_waiters.drain(..) {
        let _ = reply.send(Err(PublicationControlError::Closed));
    }
    for reply in resume_waiters.drain(..) {
        let _ = reply.send(Err(PublicationControlError::Closed));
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

#[cfg(test)]
mod tests;
