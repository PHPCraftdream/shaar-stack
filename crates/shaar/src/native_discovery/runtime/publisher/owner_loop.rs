// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::time::Duration;

use n0_mainline::{OwnedDhtHandle, OwnedPutAdmissionError, OwnedPutCleanup, OwnedPutError};
use tokio::sync::{mpsc, oneshot, watch};

use super::super::clock::{Clock, ClockSample};
use super::super::owner::{Command, RuntimeError};
#[cfg(test)]
use super::super::publisher::CleanupReceipt;
use super::super::publisher::fault::ClockLatch;
#[cfg(test)]
use super::super::publisher::fault::RefreshFailure;
use super::super::publisher::{PublicationStatus, PublisherState};
use super::flight::{
    Flight, PublicationServices, Queued, Work, addresses_are_ready, expired, fail_queued,
    finish_completed, make_refresh, make_replacement, replace_queued, revoke, send_deadline,
};
use crate::identity::Identity;

/// Single source of truth for the publication refresh window; the reflexive
/// self-lookup in the owner aligns to it.
pub(super) const REFRESH: Duration = Duration::from_secs(60);
const WAKE_CHECK: Duration = Duration::from_secs(5);
const WAKE_GAP_US: i128 = 30_000_000;

enum Event {
    Command(Option<Command>),
    Stop,
    Admitted(Result<(), OwnedPutAdmissionError>),
    Work(Result<(), RuntimeError>),
    ReplyCancelled,
    Wake,
    Restart,
    Deadline,
}

pub(super) async fn publisher_loop(
    identity: Identity,
    mut state: PublisherState,
    handle: OwnedDhtHandle,
    mut commands: mpsc::Receiver<Command>,
    mut stop: oneshot::Receiver<()>,
    (clock, fault): (Clock, ClockLatch),
    publication: watch::Sender<PublicationStatus>,
) {
    let publication_view = publication.subscribe();
    let mut timer = tokio::time::interval(REFRESH);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    timer.tick().await;
    let mut wake = tokio::time::interval(WAKE_CHECK);
    wake.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut previous: Option<ClockSample> = None;

    let mut flight: Option<Flight> = None;
    let mut queued: Option<Queued> = None;
    let mut withdrawal: Option<oneshot::Sender<Result<(), RuntimeError>>> = None;
    let mut stopping = false;
    let mut commands_closed = false;
    let mut terminal = false;
    let mut cleanup_count = 0_u64;
    let mut refresh_count = 0_u64;

    loop {
        if !state.has_active() {
            previous = None;
        }
        if let Some(mut current) = flight.take() {
            if current.revoked {
                let cleanup = clean_work(&mut current.work).await;
                if cleanup.is_err() {
                    terminal = true;
                } else if !matches!(current.work, Work::Restart) {
                    cleanup_count = cleanup_count.saturating_add(1);
                }
                if !current.initial {
                    timer.reset();
                }
                if let Some(reply) = current.reply.take() {
                    let _ = reply.send(Err(fault.terminal_error()));
                }
                if let Some(reply) = withdrawal.take() {
                    let result = if cleanup.is_ok() && !terminal {
                        Ok(())
                    } else {
                        Err(fault.terminal_error())
                    };
                    let _ = reply.send(result);
                }
                if stopping || commands_closed {
                    return;
                }
                if terminal {
                    fail_queued(&mut queued, &fault);
                }
                continue;
            }

            let has_reply = current.reply.is_some();
            let event = tokio::select! {
                biased;
                _ = &mut stop => Event::Stop,
                _ = reply_closed(&mut current.reply), if has_reply => Event::ReplyCancelled,
                command = commands.recv(), if !commands_closed => Event::Command(command),
                _ = tokio::time::sleep_until(current.deadline) => Event::Deadline,
                _ = wake.tick(), if !matches!(current.work, Work::Restart) => Event::Wake,
                event = work_event(&mut current.work) => event,
            };
            #[cfg(test)]
            let failure = fault
                .refresh_failure
                .get()
                .copied()
                .filter(|_| !current.initial);
            #[cfg(test)]
            let event = match (failure, event, &mut current.work) {
                (
                    Some(RefreshFailure::Admission),
                    Event::Admitted(Ok(())),
                    Work::Admission(put),
                ) => Event::Admitted(Err(OwnedPutAdmissionError {
                    error: n0_mainline::ResourceError::OperationLimit,
                    cleanup: put.cancel_and_wait().await,
                })),
                (_, event, _) => event,
            };
            match event {
                Event::Command(Some(Command::Replace(snapshot, deadline, reply, admitted))) => {
                    revoke(&mut state, &mut terminal);
                    let generation = state.generation();
                    let replacement_status = if addresses_are_ready(&snapshot) {
                        PublicationStatus::pending(generation)
                    } else {
                        PublicationStatus::unavailable(generation)
                    };
                    publication.send_replace(replacement_status);
                    current.revoked = true;
                    replace_queued(&mut queued, snapshot, deadline, reply);
                    if let Some(admitted) = admitted {
                        let _ = admitted.send(());
                    }
                }
                Event::Command(Some(Command::PublicationStatus(reply))) => {
                    let status = publication_view
                        .borrow()
                        .current(tokio::time::Instant::now());
                    let _ = reply.send(status);
                }
                Event::Command(Some(Command::Sample(deadline, reply))) => {
                    let result = sample_clock(
                        &mut state,
                        &clock,
                        &fault,
                        &mut terminal,
                        deadline,
                        &publication,
                    );
                    if terminal {
                        current.revoked = true;
                        publication
                            .send_replace(PublicationStatus::unavailable(state.generation()));
                    }
                    let _ = reply.send(result);
                }
                Event::Command(Some(Command::Withdraw(reply))) => {
                    revoke(&mut state, &mut terminal);
                    publication.send_replace(PublicationStatus::unavailable(state.generation()));
                    current.revoked = true;
                    if let Some(old) = withdrawal.replace(reply) {
                        let _ = old.send(Err(RuntimeError::Closed));
                    }
                    fail_queued(&mut queued, &fault);
                }
                #[cfg(test)]
                Event::Command(Some(Command::Barrier(reply))) => {
                    let receipt = CleanupReceipt {
                        cleanup_count,
                        refresh_count,
                        active: state.has_active(),
                    };
                    let _ = reply.send(receipt);
                }
                Event::Command(None) => {
                    revoke(&mut state, &mut terminal);
                    publication.send_replace(PublicationStatus::unavailable(state.generation()));
                    current.revoked = true;
                    commands_closed = true;
                }
                Event::Stop => {
                    revoke(&mut state, &mut terminal);
                    publication.send_replace(PublicationStatus::unavailable(state.generation()));
                    current.revoked = true;
                    stopping = true;
                    fail_queued(&mut queued, &fault);
                }
                Event::Wake => {
                    let sample =
                        checked_sample(&mut state, &clock, &fault, &mut terminal, &publication);
                    match sample {
                        Err(_) => current.revoked = true,
                        Ok(now) if woke(&mut previous, now) => {
                            let failed = clean_work(&mut current.work).await.is_err();
                            #[cfg(test)]
                            let failed = failed || failure == Some(RefreshFailure::WakeCleanup);
                            if failed {
                                fault.report_refresh(
                                    &mut state,
                                    current.initial,
                                    current.generation,
                                    false,
                                );
                                terminal = true;
                                revoke(&mut state, &mut terminal);
                                if let Some(reply) = current.reply.take() {
                                    let _ = reply.send(Err(fault.terminal_error()));
                                }
                                continue;
                            }
                            cleanup_count = cleanup_count.saturating_add(1);
                            current.work = Work::Restart;
                        }
                        Ok(_) => {}
                    }
                }
                Event::Restart => {
                    flight = make_refresh(
                        &mut state,
                        &identity,
                        &handle,
                        Some(current),
                        PublicationServices {
                            timer: &mut timer,
                            terminal: &mut terminal,
                            clock: &clock,
                            fault: &fault,
                            publication: &publication,
                        },
                    );
                    continue;
                }
                Event::Deadline => {
                    fault.report_refresh(&mut state, current.initial, current.generation, false);
                    if current.initial {
                        revoke(&mut state, &mut terminal);
                    }
                    let generation = state.generation();
                    publication.send_replace(PublicationStatus::unavailable(generation));
                    current.revoked = true;
                    if let Some(reply) = current.reply.take() {
                        let _ = reply.send(Err(RuntimeError::DeadlineExceeded));
                    }
                    fail_queued(&mut queued, &fault);
                }
                Event::ReplyCancelled => {
                    revoke(&mut state, &mut terminal);
                    let generation = state.generation();
                    publication.send_replace(PublicationStatus::unavailable(generation));
                    current.revoked = true;
                    fail_queued(&mut queued, &fault);
                }
                Event::Admitted(Ok(())) => match current.work {
                    Work::Admission(mut admission) => {
                        let operation = match &mut admission {
                            #[cfg(test)]
                            _ if failure == Some(RefreshFailure::MissingOperation) => None,
                            put => put.take_operation(),
                        };
                        if let Some(operation) = operation {
                            current.work = Work::Operation(operation);
                        } else {
                            let cleanup = admission.cancel_and_wait().await;
                            fault.report_refresh(
                                &mut state,
                                current.initial,
                                current.generation,
                                false,
                            );
                            if cleanup == OwnedPutCleanup::Clean {
                                cleanup_count = cleanup_count.saturating_add(1);
                            }
                            revoke(&mut state, &mut terminal);
                            terminal = true;
                            if let Some(reply) = current.reply.take() {
                                let _ = reply.send(Err(RuntimeError::Closed));
                            }
                            if let Some(reply) = withdrawal.take() {
                                let _ = reply.send(Err(RuntimeError::Closed));
                            }
                            fail_queued(&mut queued, &fault);
                            continue;
                        }
                    }
                    other => current.work = other,
                },
                Event::Admitted(Err(error)) => {
                    fault.report_refresh(&mut state, current.initial, current.generation, false);
                    let clean = error.cleanup == OwnedPutCleanup::Clean;
                    if clean {
                        cleanup_count = cleanup_count.saturating_add(1);
                    } else {
                        terminal = true;
                    }
                    if current.initial || !clean {
                        revoke(&mut state, &mut terminal);
                    }
                    let current_generation = current.generation;
                    if !clean || current.initial || state.generation_is_active(current_generation) {
                        let generation = state.generation();
                        publication.send_replace(PublicationStatus::unavailable(generation));
                    }
                    if let Some(reply) = current.reply.take() {
                        let result = if error.error == n0_mainline::ResourceError::DeadlineExceeded
                        {
                            Err(RuntimeError::DeadlineExceeded)
                        } else {
                            Err(RuntimeError::PutAdmission(error))
                        };
                        let _ = reply.send(result);
                    }
                    if let Some(reply) = withdrawal.take() {
                        let result = if clean && !terminal {
                            Ok(())
                        } else {
                            Err(RuntimeError::Closed)
                        };
                        let _ = reply.send(result);
                    }
                    if terminal {
                        fail_queued(&mut queued, &fault);
                    }
                    timer.reset();
                    continue;
                }
                Event::Work(result) => {
                    let cleanup = clean_work(&mut current.work).await;
                    let clean = cleanup.is_ok();
                    if clean {
                        cleanup_count = cleanup_count.saturating_add(1);
                    } else {
                        terminal = true;
                    }
                    let before_deadline = tokio::time::Instant::now() < current.deadline;
                    if !before_deadline && current.initial {
                        revoke(&mut state, &mut terminal);
                    }
                    let outcome = cleanup.and(result);
                    finish_completed(
                        &mut state,
                        &mut current,
                        outcome,
                        before_deadline,
                        PublicationServices {
                            timer: &mut timer,
                            terminal: &mut terminal,
                            clock: &clock,
                            fault: &fault,
                            publication: &publication,
                        },
                    );
                    if let Some(reply) = withdrawal.take() {
                        let result = if clean && !terminal {
                            Ok(())
                        } else {
                            Err(RuntimeError::Closed)
                        };
                        let _ = reply.send(result);
                    }
                    if stopping || commands_closed {
                        return;
                    }
                    if terminal {
                        fail_queued(&mut queued, &fault);
                    }
                    continue;
                }
            }
            flight = Some(current);
            continue;
        }

        if stopping || commands_closed {
            revoke(&mut state, &mut terminal);
            fail_queued(&mut queued, &fault);
            if let Some(reply) = withdrawal.take() {
                let _ = reply.send(if terminal {
                    Err(fault.terminal_error())
                } else {
                    Ok(())
                });
            }
            return;
        }
        if terminal {
            let generation = state.generation();
            publication.send_replace(PublicationStatus::unavailable(generation));
            fail_queued(&mut queued, &fault);
        } else if let Some((snapshot, deadline, reply)) = queued.take() {
            if expired(deadline) {
                send_deadline(reply);
                continue;
            }
            flight = make_replacement(
                &mut state,
                &identity,
                &handle,
                (snapshot, deadline, reply),
                &mut previous,
                PublicationServices {
                    timer: &mut timer,
                    terminal: &mut terminal,
                    clock: &clock,
                    fault: &fault,
                    publication: &publication,
                },
            );
            if flight.is_some() {
                wake.reset();
            }
            continue;
        }
        tokio::select! {
            biased;
            _ = &mut stop => {
                revoke(&mut state, &mut terminal);
                publication.send_replace(PublicationStatus::unavailable(state.generation()));
                stopping = true;
            }
            command = commands.recv(), if !commands_closed => match command {
                Some(Command::Replace(snapshot, deadline, reply, admitted)) => {
                    revoke(&mut state, &mut terminal);
                    let generation = state.generation();
                    let replacement_status = if addresses_are_ready(&snapshot) {
                        PublicationStatus::pending(generation)
                    } else {
                        PublicationStatus::unavailable(generation)
                    };
                    publication.send_replace(replacement_status);
                    replace_queued(&mut queued, snapshot, deadline, reply);
                    if let Some(admitted) = admitted {
                        let _ = admitted.send(());
                    }
                }
                Some(Command::PublicationStatus(reply)) => {
                    let status = publication_view
                        .borrow()
                        .current(tokio::time::Instant::now());
                    let _ = reply.send(status);
                }
                Some(Command::Sample(deadline, reply)) => {
                    let result = sample_clock(
                        &mut state,
                        &clock,
                        &fault,
                        &mut terminal,
                        deadline,
                        &publication,
                    );
                    if terminal {
                        let generation = state.generation();
                        publication.send_replace(PublicationStatus::unavailable(generation));
                    }
                    let _ = reply.send(result);
                }
                Some(Command::Withdraw(reply)) => {
                    revoke(&mut state, &mut terminal);
                    let generation = state.generation();
                    publication.send_replace(PublicationStatus::unavailable(generation));
                    let _ = reply.send(if terminal {
                        Err(fault.terminal_error())
                    } else {
                        Ok(())
                    });
                }
                #[cfg(test)]
                Some(Command::Barrier(reply)) => {
                    let _ = reply.send(CleanupReceipt {
                        cleanup_count,
                        refresh_count,
                        active: state.has_active(),
                    });
                }
                None => {
                    revoke(&mut state, &mut terminal);
                    let generation = state.generation();
                    publication.send_replace(PublicationStatus::unavailable(generation));
                    commands_closed = true;
                }
            },
            _ = wake.tick(), if state.has_active() && !terminal => {
                let Ok(now) = checked_sample(&mut state, &clock, &fault, &mut terminal, &publication)
                else {
                    continue;
                };
                if woke(&mut previous, now) {
                    timer.reset_immediately();
                }
            }
            _ = timer.tick(), if state.has_active() && !terminal => {
                refresh_count = refresh_count.saturating_add(1);
                flight = make_refresh(
                    &mut state,
                    &identity,
                    &handle,
                    None,
                    PublicationServices {
                        timer: &mut timer,
                        terminal: &mut terminal,
                        clock: &clock,
                        fault: &fault,
                        publication: &publication,
                    },
                );
                if flight.is_none() {
                    let generation = state.generation();
                    publication.send_replace(PublicationStatus::unavailable(generation));
                }
            }
        }
    }
}

fn woke(previous: &mut Option<ClockSample>, now: ClockSample) -> bool {
    previous.replace(now).is_some_and(|last| {
        let wall = i128::from(now.wall_us) - i128::from(last.wall_us);
        let monotonic = i128::from(now.monotonic_before_us) - i128::from(last.monotonic_before_us);
        wall - monotonic > WAKE_GAP_US
    })
}

fn sample_clock(
    state: &mut PublisherState,
    clock: &Clock,
    fault: &ClockLatch,
    terminal: &mut bool,
    deadline: tokio::time::Instant,
    publication: &watch::Sender<PublicationStatus>,
) -> Result<ClockSample, RuntimeError> {
    if expired(deadline) {
        return Err(RuntimeError::DeadlineExceeded);
    }
    checked_sample(state, clock, fault, terminal, publication)
}

fn checked_sample(
    state: &mut PublisherState,
    clock: &Clock,
    fault: &ClockLatch,
    terminal: &mut bool,
    publication: &watch::Sender<PublicationStatus>,
) -> Result<ClockSample, RuntimeError> {
    if *terminal {
        return Err(fault.terminal_error());
    }
    let result = clock.sample().and_then(|sample| {
        state.check_clock(sample).map_err(RuntimeError::Publish)?;
        Ok(sample)
    });
    if result.is_err() {
        fault.raise();
        revoke(state, terminal);
        *terminal = true;
        let generation = state.generation();
        publication.send_replace(PublicationStatus::unavailable(generation));
    }
    result
}

async fn work_event(work: &mut Work) -> Event {
    match work {
        Work::Restart => Event::Restart,
        Work::Admission(admission) => Event::Admitted(admission.wait().await),
        Work::Operation(operation) => {
            Event::Work(operation.wait().await.map(|_| ()).map_err(map_put_error))
        }
    }
}

fn map_put_error(error: OwnedPutError) -> RuntimeError {
    match error {
        OwnedPutError::Resource(resource) => RuntimeError::Resource(resource),
        other => RuntimeError::Put(other),
    }
}

#[cfg(test)]
#[test]
fn resource_put_failures_preserve_their_typed_cause() {
    for cause in [
        n0_mainline::ResourceError::DeadlineExceeded,
        n0_mainline::ResourceError::OperationLimit,
    ] {
        match map_put_error(OwnedPutError::Resource(cause)) {
            RuntimeError::Resource(actual) => assert_eq!(actual, cause),
            other => panic!("resource cause was replaced: {other:?}"),
        }
    }
}

async fn clean_work(work: &mut Work) -> Result<(), RuntimeError> {
    match work {
        Work::Restart => Ok(()),
        Work::Admission(admission) => match admission.cancel_and_wait().await {
            OwnedPutCleanup::Clean => Ok(()),
            OwnedPutCleanup::Unknown => Err(RuntimeError::Closed),
        },
        Work::Operation(operation) => operation
            .cancel_and_wait()
            .await
            .map_err(RuntimeError::Resource),
    }
}

async fn reply_closed(reply: &mut Option<oneshot::Sender<Result<(), RuntimeError>>>) {
    if let Some(sender) = reply.as_mut() {
        sender.closed().await;
    } else {
        std::future::pending::<()>().await;
    }
}
