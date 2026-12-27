// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::time::Duration;

use n0_mainline::errors::{ConcurrencyError, PutError, PutQueryError};
use n0_mainline::{
    OwnedDhtHandle, OwnedPutAdmission, OwnedPutCleanup, OwnedPutError, OwnedPutOperation,
};
use tokio::sync::{oneshot, watch};

use super::super::super::address::SnapshotError;
use super::super::clock::{Clock, ClockSample};
use super::super::owner::{RuntimeError, to_mutable};
#[cfg(test)]
use super::super::publisher::fault::RefreshFailure;
use super::super::publisher::fault::{ClockLatch, is_clock_error};
use super::super::publisher::relay::RelayMirror;
use super::super::publisher::{PublicationStatus, PublishError, PublisherState, SignedSnapshot};
use super::ResolveError;
use crate::identity::Identity;
use iroh_base::TransportAddr;

pub(super) type Queued = (
    Result<Vec<TransportAddr>, SnapshotError>,
    tokio::time::Instant,
    oneshot::Sender<Result<(), RuntimeError>>,
);

pub(super) enum Work {
    // Cleanup finished; give cancellation and queued commands priority over re-signing.
    Restart,
    Admission(OwnedPutAdmission),
    Operation(OwnedPutOperation),
}

/// Ambient publication services the flight constructors share with the
/// owner loop; one stack bundle instead of parallel argument lists.
pub(super) struct PublicationServices<'a> {
    pub(super) timer: &'a mut tokio::time::Interval,
    pub(super) terminal: &'a mut bool,
    pub(super) clock: &'a Clock,
    pub(super) fault: &'a ClockLatch,
    pub(super) publication: &'a watch::Sender<PublicationStatus>,
}

pub(super) struct Flight {
    pub(super) generation: u64,
    pub(super) work: Work,
    pub(super) reply: Option<oneshot::Sender<Result<(), RuntimeError>>>,
    pub(super) initial: bool,
    pub(super) revoked: bool,
    pub(super) deadline: tokio::time::Instant,
    pub(super) signed_at: tokio::time::Instant,
}

/// Pre-admission flight record: exactly the fields a constructed Flight
/// carries before the Mainline admission is attached.
pub(super) struct FlightDraft {
    pub(super) generation: u64,
    pub(super) reply: Option<oneshot::Sender<Result<(), RuntimeError>>>,
    pub(super) initial: bool,
    pub(super) deadline: tokio::time::Instant,
    pub(super) signed_at: tokio::time::Instant,
}

/// A payload-free token for a failed record lookup or publication, for the operator trace: the
/// variant of the cause (for example `resource:CandidateLimit`, `put:timeout`,
/// `put:error-response:201`, `policy:TooOld`), never an address, a key or remote text.
pub(super) fn trace_token(error: &RuntimeError) -> String {
    match error {
        error if is_clock_error(error) => "clock".to_owned(),
        RuntimeError::Resource(error) => format!("resource:{error:?}"),
        RuntimeError::PutAdmission(error) => format!("admission:{:?}", error.error),
        RuntimeError::Put(OwnedPutError::Put(error)) => put_token(error),
        RuntimeError::Put(_) | RuntimeError::PutFailed => "put".to_owned(),
        RuntimeError::Resolve(ResolveError::Policy(error)) => format!("policy:{error:?}"),
        // The growth-classified miss renders exactly like its plain sibling: the
        // trace keeps the one `policy:CacheMiss` token for every empty-record miss.
        RuntimeError::Resolve(ResolveError::CacheMissAfterGrowth) => "policy:CacheMiss".to_owned(),
        RuntimeError::Resolve(ResolveError::Decode(_)) => "undecodable".to_owned(),
        RuntimeError::Resolve(ResolveError::NoNetworkCompletion) => "incomplete".to_owned(),
        RuntimeError::Resolve(ResolveError::DeadlineExceeded) | RuntimeError::DeadlineExceeded => {
            "deadline".to_owned()
        }
        RuntimeError::Resolve(ResolveError::DeliveryLimit) | RuntimeError::ResolveBusy => {
            "busy".to_owned()
        }
        RuntimeError::Closed | RuntimeError::CloseTimeout => "closed".to_owned(),
        _ => "other".to_owned(),
    }
}

fn put_token(error: &PutError) -> String {
    if let PutError::Query(PutQueryError::ErrorResponse(response)) = error {
        return format!("put:error-response:{}", response.code);
    }
    if let PutError::Query(PutQueryError::Resource(resource)) = error {
        return format!("put:resource:{resource:?}");
    }
    let name = if matches!(error, PutError::Query(PutQueryError::NoClosestNodes)) {
        "no-closest-nodes"
    } else if matches!(error, PutError::Query(PutQueryError::Timeout)) {
        "timeout"
    } else if matches!(error, PutError::Query(PutQueryError::Shutdown)) {
        "shutdown"
    } else if matches!(
        error,
        PutError::Concurrency(ConcurrencyError::NotMostRecent)
    ) {
        "not-most-recent"
    } else if matches!(error, PutError::Concurrency(ConcurrencyError::CasFailed)) {
        "cas-failed"
    } else {
        "other"
    };
    format!("put:{name}")
}

#[cfg(test)]
impl super::RuntimeOwner {
    pub(in crate::native_discovery::runtime) fn publication_updates(
        &self,
    ) -> watch::Receiver<PublicationStatus> {
        self.publication.clone()
    }
}

pub(super) fn addresses_are_ready(snapshot: &Result<Vec<TransportAddr>, SnapshotError>) -> bool {
    matches!(snapshot, Ok(addresses) if !addresses.is_empty())
}

/// The first refresh after an initial publication succeeded (leaf PUT-REACH-1, item 89): the first
/// put of a Server often reaches few nodes, so a second one follows soon, not after `REFRESH`.
pub(super) const EARLY_REFRESH: Duration = Duration::from_secs(10);

/// Arms the refresh timer after an initial publication: one early tick, then the regular period.
pub(super) fn arm_after_initial(timer: &mut tokio::time::Interval) {
    timer.reset_after(EARLY_REFRESH);
}

pub(super) fn finish_completed(
    state: &mut PublisherState,
    flight: &mut Flight,
    outcome: Result<(), RuntimeError>,
    before_deadline: bool,
    services: PublicationServices<'_>,
) {
    let PublicationServices {
        terminal,
        timer,
        publication,
        fault,
        ..
    } = services;
    let active = !flight.revoked && state.generation_is_active(flight.generation);
    if !active {
        if state.generation_is_active(flight.generation) {
            let generation = flight.generation;
            publication.send_replace(PublicationStatus::unavailable(generation));
        }
        if let Some(reply) = flight.reply.take() {
            let _ = reply.send(Err(RuntimeError::Closed));
        }
        return;
    }
    fault.report_refresh(
        state,
        flight.initial,
        flight.generation,
        before_deadline && outcome.is_ok(),
    );
    if !before_deadline {
        if let Some(reply) = flight.reply.take() {
            let _ = reply.send(Err(RuntimeError::DeadlineExceeded));
        }
        if flight.initial {
            revoke(state, terminal);
        }
        let generation = if flight.initial {
            state.generation()
        } else {
            flight.generation
        };
        publication.send_replace(PublicationStatus::unavailable(generation));
        timer.reset();
        return;
    }

    let successful = outcome.is_ok();
    if flight.initial {
        if let Some(reply) = flight.reply.take() {
            if reply.send(outcome).is_err() || !successful {
                revoke(state, terminal);
                let generation = state.generation();
                publication.send_replace(PublicationStatus::unavailable(generation));
            } else {
                arm_after_initial(timer);
                publication.send_replace(PublicationStatus::published(
                    flight.generation,
                    flight.signed_at,
                ));
            }
        }
    } else {
        if !successful {
            publication.send_replace(PublicationStatus::unavailable(flight.generation));
            timer.reset();
        } else {
            publication.send_replace(PublicationStatus::published(
                flight.generation,
                flight.signed_at,
            ));
        }
    }
}

pub(super) fn replace_queued(
    queued: &mut Option<Queued>,
    snapshot: Result<Vec<TransportAddr>, SnapshotError>,
    deadline: tokio::time::Instant,
    reply: oneshot::Sender<Result<(), RuntimeError>>,
) {
    if let Some((_, _, old)) = queued.replace((snapshot, deadline, reply)) {
        let _ = old.send(Err(RuntimeError::Closed));
    }
}

pub(super) fn fail_queued(queued: &mut Option<Queued>, fault: &ClockLatch) {
    if let Some((_, _, reply)) = queued.take() {
        let _ = reply.send(Err(fault.terminal_error()));
    }
}

pub(super) fn expired(deadline: tokio::time::Instant) -> bool {
    tokio::time::Instant::now() >= deadline
}

pub(super) fn send_deadline(reply: oneshot::Sender<Result<(), RuntimeError>>) {
    let _ = reply.send(Err(RuntimeError::DeadlineExceeded));
}

pub(super) fn revoke(state: &mut PublisherState, terminal: &mut bool) {
    if state.revoke().is_err() {
        *terminal = true;
    }
}

pub(super) fn make_replacement(
    state: &mut PublisherState,
    identity: &Identity,
    handle: &OwnedDhtHandle,
    request: Queued,
    previous: &mut Option<ClockSample>,
    services: PublicationServices<'_>,
) -> Option<Flight> {
    let PublicationServices {
        timer,
        terminal,
        clock,
        fault,
        publication,
    } = services;
    let (snapshot, deadline, reply) = request;
    if reply.is_closed() {
        revoke(state, terminal);
        let generation = state.generation();
        publication.send_replace(PublicationStatus::unavailable(generation));
        return None;
    }
    if *terminal {
        let generation = state.generation();
        publication.send_replace(PublicationStatus::unavailable(generation));
        let _ = reply.send(Err(fault.terminal_error()));
        return None;
    }
    if expired(deadline) {
        let generation = state.generation();
        publication.send_replace(PublicationStatus::unavailable(generation));
        send_deadline(reply);
        return None;
    }
    let snapshot = match snapshot {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let generation = state.generation();
            publication.send_replace(PublicationStatus::unavailable(generation));
            let _ = reply.send(Err(RuntimeError::Publish(PublishError::Snapshot(error))));
            return None;
        }
    };
    let sample = match clock.sample() {
        Ok(sample) => sample,
        Err(error) => {
            fault.raise();
            *terminal = true;
            revoke(state, terminal);
            let generation = state.generation();
            publication.send_replace(PublicationStatus::unavailable(generation));
            let _ = reply.send(Err(error));
            return None;
        }
    };
    *previous = Some(sample);
    let signed = state.sign_current(Some(&snapshot), |state| {
        state.replace(identity, &snapshot, sample)
    });
    let Some(signed) = signed else {
        publication.send_replace(PublicationStatus::unavailable(state.generation()));
        let _ = reply.send(Err(RuntimeError::Superseded));
        return None;
    };
    let (generation, packet) = match signed {
        Ok(value) => value,
        Err(error) => {
            if error == PublishError::ClockFault {
                fault.raise();
            }
            let generation = state.generation();
            if matches!(
                error,
                PublishError::ClockFault | PublishError::GenerationOverflow
            ) {
                *terminal = true;
                revoke(state, terminal);
            }
            publication.send_replace(PublicationStatus::unavailable(generation));
            let _ = reply.send(Err(RuntimeError::Publish(error)));
            return None;
        }
    };
    publication.send_replace(PublicationStatus::pending(generation));
    let Some(packet) = packet else {
        publication.send_replace(PublicationStatus::unavailable(generation));
        let _ = reply.send(Ok(()));
        timer.reset();
        return None;
    };
    let flight = make_flight(
        handle,
        packet,
        FlightDraft {
            generation,
            reply: Some(reply),
            initial: true,
            deadline,
            signed_at: state.signed_at(),
        },
        terminal,
        state.mirror(),
    );
    if flight.is_none() {
        revoke(state, terminal);
        publication.send_replace(PublicationStatus::unavailable(generation));
    }
    flight
}

pub(super) fn make_refresh(
    state: &mut PublisherState,
    identity: &Identity,
    handle: &OwnedDhtHandle,
    restart: Option<Flight>,
    services: PublicationServices<'_>,
) -> Option<Flight> {
    let PublicationServices {
        timer,
        terminal,
        clock,
        fault,
        publication,
    } = services;
    let initial = restart.as_ref().is_some_and(|flight| flight.initial);
    let deadline = restart.as_ref().map_or_else(
        || tokio::time::Instant::now() + super::super::owner::PUBLISH_BOUND,
        |flight| flight.deadline,
    );
    let reply = restart.and_then(|flight| flight.reply);
    let sample = match clock.sample() {
        Ok(sample) => sample,
        Err(error) => {
            if let Some(reply) = reply {
                let _ = reply.send(Err(error));
            }
            fault.raise();
            *terminal = true;
            revoke(state, terminal);
            publication.send_replace(PublicationStatus::unavailable(state.generation()));
            return None;
        }
    };
    // Both a cleaned wake restart and an idle refresh must still be wanted.
    let Some(signed) = state.sign_current(None, |state| {
        #[cfg(test)]
        if fault.refresh_failure.get() == Some(&RefreshFailure::Signing) {
            return Err(PublishError::Oversize);
        }
        state.refresh(identity, sample)
    }) else {
        revoke(state, terminal);
        publication.send_replace(PublicationStatus::unavailable(state.generation()));
        if let Some(reply) = reply {
            let _ = reply.send(Err(RuntimeError::Superseded));
        }
        return None;
    };
    let (generation, packet) = match signed {
        Ok(value) => value,
        Err(error) => {
            if error == PublishError::ClockFault {
                fault.raise();
            }
            if matches!(
                error,
                PublishError::ClockFault | PublishError::GenerationOverflow
            ) {
                *terminal = true;
            }
            let generation = state.generation();
            fault.report_refresh(state, initial, generation, false);
            if initial || *terminal {
                revoke(state, terminal);
            }
            if let Some(reply) = reply {
                let _ = reply.send(Err(RuntimeError::Publish(error)));
            }
            let generation = state.generation();
            publication.send_replace(PublicationStatus::unavailable(generation));
            timer.reset();
            return None;
        }
    };
    let Some(packet) = packet else {
        if initial {
            revoke(state, terminal);
        }
        if let Some(reply) = reply {
            let _ = reply.send(Err(RuntimeError::Closed));
        }
        publication.send_replace(PublicationStatus::unavailable(state.generation()));
        timer.reset();
        return None;
    };
    timer.reset();
    let flight = make_flight(
        handle,
        packet,
        FlightDraft {
            generation,
            reply,
            initial,
            deadline,
            signed_at: state.signed_at(),
        },
        terminal,
        state.mirror(),
    );
    if flight.is_none() {
        fault.report_refresh(state, initial, generation, false);
        if initial || *terminal {
            revoke(state, terminal);
        }
        publication.send_replace(PublicationStatus::unavailable(generation));
    }
    flight
}

fn make_flight(
    handle: &OwnedDhtHandle,
    packet: SignedSnapshot,
    draft: FlightDraft,
    terminal: &mut bool,
    mirror: Option<&RelayMirror>,
) -> Option<Flight> {
    let FlightDraft {
        generation,
        reply,
        initial,
        deadline,
        signed_at,
    } = draft;
    // The relays get the packet whatever becomes of the DHT put; the hand-over never blocks.
    if let Some(mirror) = mirror {
        mirror.offer(&packet.bytes, initial);
    }
    let item = match to_mutable(&packet) {
        Ok(item) => item,
        Err(error) => {
            if let Some(reply) = reply {
                let _ = reply.send(Err(error));
            }
            return None;
        }
    };
    if expired(deadline) {
        if let Some(reply) = reply {
            let _ = reply.send(Err(RuntimeError::DeadlineExceeded));
        }
        return None;
    }
    let admission = match handle.put_mutable_until(item, deadline) {
        Ok(admission) => admission,
        Err(error) => {
            if error.cleanup == OwnedPutCleanup::Unknown {
                *terminal = true;
            }
            if let Some(reply) = reply {
                if error.error == n0_mainline::ResourceError::DeadlineExceeded {
                    let _ = reply.send(Err(RuntimeError::DeadlineExceeded));
                } else {
                    let _ = reply.send(Err(RuntimeError::PutAdmission(error)));
                }
            }
            return None;
        }
    };
    Some(Flight {
        generation,
        work: Work::Admission(admission),
        reply,
        initial,
        revoked: false,
        deadline,
        signed_at,
    })
}

#[cfg(test)]
mod token_tests {
    use super::super::RuntimeError;
    use super::trace_token;
    use crate::native_discovery::policy::RecordError;
    use n0_mainline::OwnedPutError;
    use n0_mainline::errors::{ConcurrencyError, PutError, PutQueryError};

    fn put(error: PutError) -> String {
        trace_token(&RuntimeError::Put(OwnedPutError::Put(error)))
    }

    #[test]
    fn a_failed_put_names_its_cause_without_remote_text() {
        assert_eq!(put(PutError::Query(PutQueryError::Timeout)), "put:timeout");
        assert_eq!(
            put(PutError::Query(PutQueryError::NoClosestNodes)),
            "put:no-closest-nodes"
        );
        assert_eq!(
            put(PutError::Query(PutQueryError::Resource(
                n0_mainline::ResourceError::RpcLimit
            ))),
            "put:resource:RpcLimit"
        );
        assert_eq!(
            put(PutError::Concurrency(ConcurrencyError::CasFailed)),
            "put:cas-failed"
        );
        assert_eq!(
            put(PutError::Concurrency(ConcurrencyError::NotMostRecent)),
            "put:not-most-recent"
        );
    }

    #[test]
    fn a_policy_failure_names_the_record_error() {
        let policy = RuntimeError::Resolve(super::ResolveError::Policy(RecordError::TooOld));
        assert_eq!(trace_token(&policy), "policy:TooOld");
        assert_eq!(trace_token(&RuntimeError::PutFailed), "put");
    }
}

#[cfg(test)]
mod early_refresh_tests {
    use super::super::loop_state::REFRESH;
    use super::{EARLY_REFRESH, arm_after_initial};
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn the_first_refresh_after_an_initial_publication_comes_early_then_every_period() {
        let mut timer = tokio::time::interval(REFRESH);
        timer.tick().await;
        arm_after_initial(&mut timer);
        let armed = tokio::time::Instant::now();
        timer.tick().await;
        let first = armed.elapsed();
        assert!(first >= EARLY_REFRESH && first < EARLY_REFRESH + Duration::from_secs(1));
        timer.tick().await;
        let second = armed.elapsed();
        assert!(second >= EARLY_REFRESH + REFRESH);
        assert!(second < EARLY_REFRESH + REFRESH + Duration::from_secs(1));
        assert!(EARLY_REFRESH < REFRESH);
    }
}
