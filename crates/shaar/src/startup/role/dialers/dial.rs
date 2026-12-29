//! The [`Dialer`] implementation of [`NativeDialer`]: the order of one native attempt, what
//! wakes the owner, the handling of a lost link and the close.

use tokio::time::Instant;

use crate::identity::PeerKey;
use crate::network::observe::{
    ResolveObservation, RoutePath, SinkContext, client_direct, client_native_lost, client_route,
    duration_ms, elapsed_ms, emit, native_resume_line,
};
use crate::network::signaling::punch;
use crate::network::{NetworkError, Session};
use crate::path::{DialError, Dialer};
use crate::startup::role::client::candidates::{
    LOCAL_CANDIDATE_SLICE, candidate_is_local, dial_candidate_list,
};
use crate::startup::role::client::route_link::{
    PhaseRefusals, negotiated, negotiation_target, punch_round, reserve_once, woken,
};

use super::resolve::{await_record, record_found};
use super::{LaneDial, NativeDialer, NativePort};

impl<P: NativePort> NativeDialer<P> {
    /// The direct candidates of one attempt. `reserve_punch` cuts a silent public candidate so
    /// that a punch still to come has its time.
    /// cancel-safe: NO — handshakes may complete after cancellation.
    pub(super) async fn direct_phase(
        &mut self,
        slot: &P::Slot,
        deadline: Instant,
        reserve_punch: bool,
        use_hints_if_empty: bool,
        refusals: Option<&PhaseRefusals>,
    ) -> Result<Option<Session>, DialError> {
        // The configured hints come back here when nothing else names an address. They keep no
        // state: a list left behind would suppress the next lookup, a failure would be held
        // against a record that names the same address, and each time the punch keeps its share.
        let (mut hints, mut tried, mut cut) = (Vec::new(), Vec::new(), false);
        let returns = use_hints_if_empty && self.lane.is_none() && self.candidates.is_empty();
        let (candidates, failed, punch_cut) = if returns {
            hints.clone_from(&self.hints);
            (&mut hints, &mut tried, &mut cut)
        } else {
            (&mut self.candidates, &mut self.failed, &mut self.punch_cut)
        };
        // One handle clone per candidate attempt (bounded by MAX_CANDIDATES) so
        // the connect future is owned and the seam stays injectable in tests.
        let endpoint = self.endpoint.clone();
        let (told, shared) = (refusals.cloned(), slot.clone());
        let denial = self.denial.clone();
        let peer = self.peer;
        let listed = candidates.len();
        let local = candidates
            .iter()
            .filter(|a| candidate_is_local(**a))
            .count();
        let direct_started = std::time::Instant::now();
        #[cfg(test)]
        if let Some(events) = &self.events {
            events.record(super::super::RoleEvent::BirthdayDirect);
        }
        // Test-only: the closure records each candidate connect start in the event log.
        #[cfg(test)]
        let events = self.events.clone();
        let connected = dial_candidate_list(
            candidates,
            failed,
            deadline,
            reserve_punch.then_some(punch_cut),
            move |address| {
                #[cfg(test)]
                if let Some(events) = &events {
                    events.record_trace("candidate", None);
                }
                let endpoint = endpoint.clone();
                let refusals = told.clone();
                let slot = shared.clone();
                let denial = denial.clone();
                async move {
                    let connected = endpoint.dial_native(&slot, peer, address).await;
                    if let Err(error) = &connected {
                        denial.note(*error);
                        if let Some(refusals) = &refusals {
                            refusals.candidate(*error);
                        }
                    }
                    connected
                }
            },
        )
        .await;
        if let Some(refusals) = refusals {
            refusals.ended(matches!(connected, Ok(Some(_))));
        }
        if listed > 0 {
            let connected = matches!(connected, Ok(Some(_)));
            emit(client_direct(
                listed,
                local,
                connected,
                elapsed_ms(direct_started),
            ));
        }
        connected
    }

    /// Dials a record that arrived during the phases: the attempt budget may hold no other
    /// attempt. With less than a candidate slice left, a failure does not count against the
    /// record, which stays for the next attempt.
    /// cancel-safe: NO — as [`Self::direct_phase`].
    async fn late_record(
        &mut self,
        slot: &P::Slot,
        deadline: Instant,
    ) -> Result<Option<(ResolveObservation, Session)>, DialError> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || !self.has_record() {
            return Ok(None);
        }
        let observation = self.resolve_candidates(deadline).await?;
        let failed = self.failed.len();
        let kept = (left < LOCAL_CANDIDATE_SLICE).then(|| self.candidates.clone());
        // Only the composed Client holds a pending lookup: there is no lane to tell.
        let connected = self.direct_phase(slot, deadline, false, false, None).await;
        if let Some(kept) = kept {
            self.candidates = kept;
            self.failed.truncate(failed);
        }
        Ok(connected?.map(|session| (observation, session)))
    }

    /// The attempt of [`Dialer::dial`].
    /// cancel-safe: NO — as that.
    async fn search(&mut self, deadline: Instant) -> Result<Session, DialError> {
        if Instant::now() >= deadline || self.denied() {
            return Err(DialError);
        }
        // A session that a birthday-trial hit made (leaf BDAY-2c-3) is the answer of this attempt:
        // a direct path that exists is taken before any new search for one.
        let hit = self.spray.as_mut().and_then(|spray| spray.take_session());
        // A hit that the peer had denied leaves nothing else to search for.
        if hit.is_none() && self.denied() {
            return Err(DialError);
        }
        if let Some(session) = hit {
            #[cfg(test)]
            if let Some(events) = &self.events {
                events.capture_native(&session);
            }
            // How long the session waited for this attempt (leaf BDAY-4a): a number, nothing else.
            if let Some(age) = session.established_age() {
                crate::network::observe::emit(format!(
                    "shaar: spray handover adopted waited_ms={}",
                    age.as_millis()
                ));
            }
            self.adopted_route();
            // A lane's peer is reached: the lookup its failed attempts asked for is not due.
            if let Some(lane) = &self.lane {
                lane.phase().ended(true);
            }
            return Ok(session);
        }
        // A deferred Offer of an answered Probe goes out here, before the resolve and the
        // candidates of this attempt (leaf #960): the same epoch, no new punch round. A sent
        // Offer ends this attempt once a record that has arrived is dialed — its hit is
        // taken by the next dial; a failed admission lets the ordinary search go on.
        let mut deferred_failed = false;
        if let Some(link) = self.punch.as_mut()
            && let Some(spray) = self.spray.as_mut()
            && let Some(epoch) = spray.defer.take()
        {
            let started = spray
                .attempt(
                    link,
                    *self.peer.as_bytes(),
                    epoch,
                    deadline,
                    punch::EndReason::Probe,
                )
                .await;
            // This consumption must not arm another attempt (no loop).
            spray.defer = None;
            // A started trial ends this attempt; its hit is taken by the next dial. A failed
            // admission falls through to the ordinary search, without a second punch round.
            if started {
                // As after an ordinary Offer: a record that is already here is not left
                // undialed, this may be the last attempt.
                let began = std::time::Instant::now();
                if self.has_record()
                    && let Ok(slot) = self.endpoint.reserve()
                    && let Some((observation, session)) = self.late_record(&slot, deadline).await?
                {
                    #[cfg(test)]
                    if let Some(events) = &self.events {
                        events.capture_native(&session);
                    }
                    emit(client_route(
                        RoutePath::Native,
                        observation,
                        elapsed_ms(began),
                    ));
                    return Ok(session);
                }
                return Err(DialError);
            }
            deferred_failed = true;
        }
        // A hit session that was just lost may come back over its own socket (leaf RESUME-1): one
        // bounded dial, before any new search; a failure drops what was kept. The dial ends short
        // of the attempt's deadline and always leaves one line, even if it is cancelled (RESUME-2).
        if let Some((kept, lost_at)) = self.resume.take()
            && lost_at.elapsed() <= crate::network::RESUME_WINDOW
        {
            let left = deadline.saturating_duration_since(Instant::now());
            match crate::network::resume_window(left) {
                Some(window) => {
                    #[cfg(test)]
                    let events = self.events.clone();
                    let report = crate::network::ResumeReport::begin(|outcome, ms| {
                        emit(native_resume_line(outcome, ms));
                        #[cfg(test)]
                        if let Some(events) = &events {
                            events.record_trace("resume", Some(native_resume_line(outcome, ms)));
                        }
                    });
                    // Test-only marker: the resume dial over the kept socket was started.
                    #[cfg(test)]
                    if let Some(events) = &self.events {
                        events.record_trace("resume-open", None);
                    }
                    let opened = kept
                        .open(crate::network::HitDirection::Dial(self.peer), window)
                        .await;
                    report.finish(opened.as_ref().map(|_| ()).map_err(|token| *token));
                    // The token of a handover that the peer denied.
                    if opened.as_ref().err() == Some(&"access-denied") {
                        self.denial.note(NetworkError::AccessDenied);
                        return Err(DialError);
                    }
                    if let Ok(session) = opened {
                        self.adopted_route();
                        return Ok(session);
                    }
                }
                None => emit(native_resume_line(Err("no-time"), 0)),
            }
        }
        let started = std::time::Instant::now();
        // A failed cold lookup only means "no direct candidates": fall through
        // to key-directed relay negotiation instead of aborting the attempt.
        #[cfg(test)]
        if let Some(events) = &self.events {
            events.record(super::super::RoleEvent::BirthdayResolve);
        }
        let pending = self.pending_resolve.is_some();
        let observation = match self.resolve_candidates(deadline).await {
            Ok(observation) => observation,
            Err(_) => {
                self.candidates.clear();
                ResolveObservation::from_answer(None)
            }
        };
        // The candidates share what the port reserves: the attached role holds one slot per
        // dial, so a full pool is met here, before any of them.
        let slot = match self.endpoint.reserve() {
            Ok(slot) => slot,
            Err(error) => {
                if let Some(lane) = &self.lane {
                    lane.tell(error);
                }
                return Err(DialError);
            }
        };
        let refusals = self.lane.as_ref().map(LaneDial::phase);
        let punching = (!deferred_failed && self.punch.is_some()) || self.carrier_punch.is_some();
        let connected = self
            .direct_phase(&slot, deadline, punching, true, refusals.as_ref())
            .await;
        if let Some(session) = connected? {
            #[cfg(test)]
            if let Some(events) = &self.events {
                events.capture_native(&session);
            }
            emit(client_route(
                RoutePath::Native,
                observation,
                elapsed_ms(started),
            ));
            return Ok(session);
        }
        // Punch coordination (leaf L4, design R5): only the relay-less
        // composition carries a punch link. The phase is bounded by the
        // remaining attempt deadline; every failure falls through to the
        // unchanged typed end of the attempt, so the fallback budget is intact.
        // A lane without time left takes no epoch: each one walks its own slice of the ports.
        let mut offered = false;
        let peer = self.peer;
        if let Some(link) = self.punch.as_mut()
            && !deferred_failed
            && (self.lane.is_none() || Instant::now() < deadline)
        {
            #[cfg(test)]
            if let Some(events) = &self.events {
                events.record(super::super::RoleEvent::BirthdayPunch);
                events.record_trace("punch-entry", None);
            }
            let turn = link.next_round(&mut self.punch_epoch, &self.scan_epoch);
            let epoch = turn.0;
            #[cfg(test)]
            let scripted = matches!(link, super::DialLink::Scripted(_));
            if self.spray.is_none() {
                self.spray = link.lane_spray(peer);
            }
            let exchange = punch_round(
                link,
                self.endpoint.clone(),
                slot.clone(),
                peer,
                turn,
                &self.resources,
                deadline,
                refusals.as_ref(),
                &self.denial,
                #[cfg(test)]
                scripted,
            );
            // The trial socket is discovered while the round runs.
            let (punched, reason) = match self.spray.as_mut() {
                Some(spray) => {
                    spray
                        .beside(*peer.as_bytes(), epoch, deadline, exchange)
                        .await
                }
                None => exchange.await,
            };
            if let Some(session) = punched {
                #[cfg(test)]
                if let Some(events) = &self.events {
                    events.capture_native(&session);
                }
                // A punched session is a Native route like any direct one.
                emit(client_route(
                    RoutePath::Native,
                    observation,
                    elapsed_ms(started),
                ));
                return Ok(session);
            }
            // A denied key is offered no trial and no relay.
            if self.denial.settled(self.spray.as_ref(), self.lane.as_ref()) {
                return Err(DialError);
            }
            // The honest rounds opened no path: offer the birthday trial (leaf BDAY-1b) when the
            // round got an Answer back (leaf BDAY-1c). Only the exchange runs here, bounded by the
            // deadline of the dial; the trial is its own task.
            if let Some(spray) = self.spray.as_mut() {
                offered = spray
                    .attempt(link, *peer.as_bytes(), epoch, deadline, reason)
                    .await;
            }
        }
        if self.punch.is_some() {
            // A started trial is not waited beside: its hit is taken by the next dial at once.
            if let Some(lookup) = &self.pending_resolve
                && pending
                && !offered
            {
                await_record(lookup, &self.failed, self.failed_sequence, deadline).await;
            }
            if let Some((observation, session)) = self.late_record(&slot, deadline).await? {
                #[cfg(test)]
                if let Some(events) = &self.events {
                    events.capture_native(&session);
                }
                emit(client_route(
                    RoutePath::Native,
                    observation,
                    elapsed_ms(started),
                ));
                return Ok(session);
            }
        }
        // Relay negotiation only when a relay is configured and time remains:
        // exhausting the list exactly at the deadline still ends the attempt
        // inside the unchanged budget. With no configured relay the phase
        // does not exist (L0): the attempt ends typed here — no relay dial
        // is attempted and nothing hangs.
        if Instant::now() >= deadline {
            return Err(DialError);
        }
        let Some(relay) = negotiation_target(&self.relay) else {
            return Err(DialError);
        };
        reserve_once(&self.relay, &mut self.lease, relay).await?;
        // A relay is set only beside an endpoint with a signaling carrier.
        let Some(endpoint) = self.endpoint.carrier() else {
            return Err(DialError);
        };
        self.punch_epoch = self.punch_epoch.wrapping_add(1);
        let candidates = self.resources.punch_candidates(endpoint.local_addr());
        let dial = punch::connect_via_punched(
            endpoint,
            self.carrier_punch.as_mut(),
            self.peer,
            relay,
            self.punch_epoch,
            candidates,
            deadline,
            self.scan_epoch.clone(),
        );
        let session = negotiated(dial, deadline, &self.denial).await?;
        #[cfg(test)]
        if let Some(events) = &self.events {
            events.capture_native(&session);
        }
        emit(client_route(
            RoutePath::Native,
            observation,
            elapsed_ms(started),
        ));
        Ok(session)
    }
}

impl<P: NativePort> NativeDialer<P> {
    /// Asks the peer of a new link for our outer address, in a task that ends with the dialer.
    fn ask_outer(&mut self, link: &Session) {
        while self.outer.try_join_next().is_some() {}
        let Some(outer) = self.resources.outer_address() else {
            return;
        };
        if let Some(answer) = self.endpoint.ask_outer(link)
            && let Some(question) = outer.ask(PeerKey::from_iroh(self.peer))
        {
            let asked = async move { question.finish(answer.await) };
            self.outer.spawn(SinkContext::capture().wrap(asked));
        }
    }
}

impl<P: NativePort> Dialer for NativeDialer<P> {
    type Link = Session;

    /// One attempt: direct candidates first — public/reflexive-scope
    /// candidates ahead of private/local-scope ones, every private/local
    /// connect bounded by a fixed slice and a timed-out candidate dropped
    /// from the list (R1) — then relay negotiation only when a relay is
    /// configured, all direct candidates failed and time remains. A relay-less
    /// composition with a punch channel punches between the candidate phase
    /// and the end of the attempt; a pinned relay punches over the carrier link
    /// (L4b) between the link and the negotiation. A failed cold Mainline lookup does
    /// NOT end the attempt: the pinned relay is addressed by key alone, so
    /// the dial still reaches relay negotiation. Native priority is
    /// unchanged (direct candidates first, relay negotiation second).
    /// `AccessDenied`/`PeerMismatch` end the attempt immediately — a denied
    /// key is not retried through other infrastructure. The total attempt
    /// budget, the retry schedule and the typed `Exhausted` exit are
    /// unchanged by the slice and drop rules.
    /// cancel-safe: NO — handshakes may complete after cancellation; the
    /// abandoned link closes on drop and the candidate list stays consistent.
    async fn dial(&mut self, deadline: Instant) -> Result<Self::Link, DialError> {
        if let Some(spray) = &mut self.spray {
            spray.new_dial();
        }
        let session = match self.search(deadline).await {
            Ok(session) => session,
            Err(error) => {
                // A denial ends the dial: a deferred Offer is stale with it.
                if self.denied()
                    && let Some(spray) = &mut self.spray
                {
                    spray.defer = None;
                }
                return Err(error);
            }
        };
        // With a link in hand the trial socket is not needed.
        if let Some(spray) = &mut self.spray {
            spray.discard_early();
            // A deferred epoch is stale once a session is in hand.
            spray.defer = None;
        }
        self.ask_outer(&session);
        Ok(session)
    }

    /// Starts over as a new dialer would: the hints are back and a fresh record is asked for.
    fn new_round(&mut self) {
        self.candidates.clone_from(&self.hints);
        self.failed.clear();
        self.punch_cut = false;
        self.refresh_after_loss = true;
    }

    fn denied(&self) -> bool {
        self.denial.settled(self.spray.as_ref(), self.lane.as_ref())
    }

    fn informed(&self) -> bool {
        self.lane.as_ref().is_none_or(|lane| lane.informed)
    }

    /// A session of a birthday-trial hit waits in the mailbox (leaf BDAY-6b), a lane's record
    /// arrived after an attempt without it (PDN-3), or a pending lookup found a record: the owner
    /// dials at once, not after its backoff. cancel-safe: yes — the session and the lane's mark
    /// change only as this resolves, and the record stays for the dial.
    async fn ready(&mut self) {
        // A denied dial returns before it collects a record: waking for one would repeat.
        let denied = self.denied();
        let lookup = self.pending_resolve.as_ref().filter(|_| !denied);
        tokio::select! {
            () = woken(self.spray.as_mut(), self.lane.as_mut()) => {}
            () = record_found(lookup, &self.failed, self.failed_sequence) => {}
        }
        // A denial is read as it wakes the owner: no link of this dialer is held now.
        self.denied();
    }

    /// Observes payload-path loss even while signaling keeps the connection alive.
    /// cancel-safe: yes — each subscription replays the current path snapshot.
    async fn lost(&mut self, link: &Self::Link) {
        // The socket of a hit session is read while the session still holds its endpoint, before
        // the wait (the Server reads it at the start of its task): after a loss the transport may
        // no longer name it (leaf RESUME-2).
        let kept = link.hit_resume();
        link.native_lost().await;
        if let Some(spray) = &mut self.spray {
            spray.forget_denials();
            spray.discard_early();
        }
        if link.is_denied() {
            self.denial.note(NetworkError::AccessDenied);
        }
        if let Some(lane) = &mut self.lane {
            lane.lost(link.is_denied());
        }
        emit(client_native_lost(
            link.established_age().map(duration_ms),
            link.loss_token(),
            link.hit_silence(),
        ));
        let (kept, skipped) =
            crate::network::keep_resume(kept, link.loss_token(), link.hit_silence().is_some());
        if let Some(token) = skipped {
            emit(native_resume_line(Err(token), 0));
            #[cfg(test)]
            if let Some(events) = &self.events {
                events.record_trace("resume", Some(native_resume_line(Err(token), 0)));
            }
        }
        if kept.is_some() {
            link.leave_socket();
        }
        self.resume = kept.map(|kept| (kept, std::time::Instant::now()));
        // A still-valid record can name the socket of the lost process.
        self.candidates.clear();
        self.failed.clear();
        self.failed_sequence = None;
        self.punch_cut = false;
        self.refresh_after_loss = true;
        // A lookup asked before the loss can answer with the record of the lost process, and
        // would answer in place of the fresh one. Dropping it aborts its task.
        self.pending_resolve = None;
    }

    /// Releases the owned relay lease over the retained ops handle. Tolerates
    /// repeated calls. Release failure is swallowed honestly: the endpoint
    /// close performed by the role reconciles carrier-side lease state, so no
    /// error is invented here.
    /// cancel-safe: yes — an interrupted close is resumable by another call.
    async fn close(&mut self) -> Result<(), DialError> {
        // Aborting and joining drops the waiter, which makes the owner cancel the lookup
        // cleanly; the abort request is issued before the join await. The lookup stays
        // borrowed in the slot while joining, so a close cancelled mid-join is resumable.
        if let Some(lookup) = self.pending_resolve.as_mut() {
            lookup.abort_and_wait().await;
        }
        self.pending_resolve = None;
        self.outer.shutdown().await;
        // The kept socket goes with the dialer, not at some later dial (leaf RESUME-2).
        self.resume = None;
        if let Some(spray) = &mut self.spray {
            spray.discard_early();
            spray.end_trial().await;
        }
        if self.lease.take().is_some()
            && let Some((relay_addr, ops)) = self.relay.as_ref()
        {
            let _ = ops.release(*relay_addr).await;
        }
        Ok(())
    }
}
