//! Production [`Dialer`] implementations for the composed client role.
//!
//! Native priority is fixed: direct candidates first — public/reflexive-scope
//! candidates ahead of private/local-scope ones, every private/local connect
//! bounded by a fixed slice (R1) — then punch coordination (leaf L4, only
//! when the relay-less composition carries a punch channel), then
//! key-directed relay negotiation, which
//! exists only when the signaling settings pin a relay (L0), and
//! Yggdrasil only ever on the standby owner's fallback side. All dials are
//! bounded by the caller-supplied attempt deadline; a link completed after
//! the deadline is abandoned, never returned.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh_base::{EndpointId, PublicKey};
use shaar_p2p::{RelayAddr, RelayLease};
use tokio::time::{Instant, timeout_at};

use crate::native_discovery::runtime::owner::ResolvedAddresses;
use crate::network::observe::{
    ResolveObservation, RoutePath, client_direct, client_native_lost, client_route, duration_ms,
    elapsed_ms, emit, native_resume_line,
};
use crate::network::signaling::punch::ScanEpoch;
use crate::network::signaling::{RelayOperations, punch, spray};
use crate::network::{Session, SignaledEndpoint};
use crate::path::{DialError, Dialer};
use crate::startup::resources::{HeldLookup, SharedResources};
use crate::startup::role::server_close::DeskLink;

use super::client::candidates::{candidate_is_local, dial_candidate_list, without_failed};
use super::client::route_link::{DialLink, negotiation_target, punch_round, woken};
pub(crate) use super::client::route_link::{
    ErasedClientOwner, LaneAddresses, LaneDial, LaneYgg, MissingYggDialer, NativePort, RouteLink,
    YggDialer,
};

#[cfg(test)]
#[path = "../tests/dial_order_tests.rs"]
mod dial_order_tests;

#[cfg(test)]
#[path = "client/spray_tests/birthday_handover_tests.rs"]
mod birthday_handover_tests;
#[cfg(test)]
#[path = "../tests/lease_tests.rs"]
mod lease_tests;
#[cfg(test)]
#[path = "client/spray_tests/resume_dial_cases.rs"]
mod resume_dial_cases;

/// Maximum direct addresses carried from one resolve (matches the
/// composition's snapshot bound).
const MAX_CANDIDATES: usize = crate::startup::resources::MAX_SNAPSHOT_ADDRESSES;

/// Hard ceiling for one Mainline resolve inside a dial attempt.
const RESOLVE_BUDGET: Duration = Duration::from_secs(5);

/// Longest an attempt waits for the record lookup while a punch channel exists. A live lookup
/// takes 6 to 10 s against a 3 s attempt, so waiting it out ended every attempt before its
/// punch phase began (live smoke 43784413811: nine attempts, `reason=deadline` after 0 ms).
const RESOLVE_BUDGET_WITH_PUNCH: Duration = Duration::from_secs(1);

/// The instant by which the record lookup of this attempt must have answered.
fn resolve_budget(now: Instant, deadline: Instant, punch_present: bool) -> Instant {
    let ceiling = if punch_present {
        RESOLVE_BUDGET_WITH_PUNCH
    } else {
        RESOLVE_BUDGET
    };
    deadline.min(now + ceiling)
}

/// Direct-then-relay native dialer over a [`NativePort`]. The relay phase exists only when a relay
/// is configured (L0); the Client owns its punch scan epochs here, a lane its desk. The Client role
/// keeps its endpoint behind an [`Arc`] because dialing uses `&self` methods, and never accepts
/// native sessions; the attached role dials over the handle its Server lends. The punch phase
/// exists only when a punch link is present, which only the relay-less composition has.
pub(crate) struct NativeDialer<P: NativePort = Arc<SignaledEndpoint>> {
    endpoint: P,
    peer: PublicKey,
    resources: SharedResources,
    candidates: Vec<SocketAddr>,
    /// Direct candidates that timed out or were refused for the current record (leaf BDAY-6):
    /// a fresh record does not list them again until the native link is lost.
    failed: Vec<SocketAddr>,
    refresh_after_loss: bool,
    /// What the lost hit session left for a resume, with the time of the loss (leaf RESUME-1).
    resume: Option<(crate::network::HitResume, std::time::Instant)>,
    /// The record lookup an attempt stopped waiting for; the lookup task itself reports the
    /// existing-format line once it finishes (leaf LOOKUP-LATE-1) and the next attempt collects
    /// the answer from it.
    pending_resolve: Option<HeldLookup<ResolvedAddresses>>,
    /// Configured relay pair (pinned address, retained ops handle); present
    /// only when the signaling settings carry `relay`/`relay_address` (L0).
    /// The reserved lease is owned here and released in [`Dialer::close`].
    relay: Option<(RelayAddr, RelayOperations)>,
    /// NAT hole-punch link (leaf L4); present only for the relay-less
    /// composition over a retained Yggdrasil bridge.
    punch: Option<DialLink>,
    /// Punch over the carrier link's side channel (leaf L4b); present only when a relay is pinned.
    carrier_punch: Option<punch::CarrierPunch>,
    /// Wrapping epoch distinguishing successive punch attempts.
    punch_epoch: u32,
    scan_epoch: ScanEpoch,
    /// The birthday trial offered after the honest punch rounds failed (leaf BDAY-1b);
    /// a lane has one over a punch link (PDN-4).
    spray: Option<super::client::spray::SprayDial<super::client::spray::Real>>,
    lease: Option<RelayLease>,
    /// Shared OBS-1 resolve observation written after every route decision.
    note: tokio::sync::watch::Sender<Option<ResolveObservation>>,
    /// Configured hint candidate count; splits the cached observation by source.
    hint_count: usize,
    /// Set only for the attached role.
    lane: Option<LaneDial>,
    #[cfg(test)]
    events: Option<super::RoleEventLog>,
}

impl NativeDialer {
    // The test build adds the event log; the production signature stays at eight.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        endpoint: Arc<SignaledEndpoint>,
        peer: PublicKey,
        resources: SharedResources,
        candidates: Vec<SocketAddr>,
        relay: Option<(RelayAddr, RelayOperations)>,
        note: tokio::sync::watch::Sender<Option<ResolveObservation>>,
        punch: Option<punch::PunchChannel>,
        nodes: spray::KnownNodes,
        #[cfg(test)] events: Option<super::RoleEventLog>,
    ) -> Self {
        let mut dialer = Self::over(
            endpoint,
            peer,
            resources,
            note,
            Some(nodes),
            #[cfg(test)]
            events,
        );
        dialer.hint_count = candidates.len();
        dialer.candidates = candidates;
        dialer.relay = relay;
        dialer.punch = punch.map(DialLink::Own);
        dialer
    }
}

impl<P: NativePort> NativeDialer<P> {
    /// The attached role's dialer over the port its Server lends: the lane's addresses, its
    /// punch link and the birthday trial that rides it, with no relay.
    pub(in crate::startup::role) fn attached(
        dial: P,
        peer: PublicKey,
        resources: SharedResources,
        lane: LaneDial,
        punch: Option<DeskLink>,
    ) -> Self {
        let mut dialer = Self::over(
            dial,
            peer,
            resources,
            tokio::sync::watch::channel(None).0,
            None,
            #[cfg(test)]
            None,
        );
        dialer.lane = Some(lane);
        dialer.punch = punch.map(DialLink::Desk);
        dialer.spray = dialer.punch.as_ref().and_then(|l| l.lane_spray(peer));
        dialer
    }

    #[cfg(test)]
    pub(in crate::startup::role) fn trial(
        &self,
    ) -> Option<&super::client::spray::SprayDial<super::client::spray::Real>> {
        self.spray.as_ref()
    }

    /// A dialer with no candidate and no phase beyond the direct one.
    fn over(
        endpoint: P,
        peer: PublicKey,
        resources: SharedResources,
        note: tokio::sync::watch::Sender<Option<ResolveObservation>>,
        nodes: Option<spray::KnownNodes>,
        #[cfg(test)] events: Option<super::RoleEventLog>,
    ) -> Self {
        let spray = nodes.map(|nodes| {
            super::client::spray::SprayDial::new(super::client::spray::Real {
                nodes,
                resources: resources.clone(),
                sink: None,
            })
        });
        Self {
            endpoint,
            peer,
            resources,
            candidates: Vec::new(),
            failed: Vec::new(),
            refresh_after_loss: false,
            resume: None,
            pending_resolve: None,
            relay: None,
            punch: None,
            carrier_punch: None,
            punch_epoch: 0,
            scan_epoch: punch::ScanEpoch::new(),
            spray,
            lease: None,
            note,
            hint_count: 0,
            lane: None,
            #[cfg(test)]
            events,
        }
    }

    /// Enables the handover of a birthday-trial hit into a session that the next dial returns
    /// (leaf BDAY-2c-3): the dial keeps the Server's key to dial over the hit socket.
    pub(crate) fn with_hit_handover(mut self, handover: crate::network::Handover) -> Self {
        let peer = self.peer;
        if let Some(spray) = &mut self.spray {
            spray.set_handover(handover, peer);
        }
        self
    }

    /// Enables the punch exchange over the carrier link (leaf L4b).
    pub(crate) fn with_carrier_punch(mut self, link: Option<punch::CarrierPunch>) -> Self {
        self.carrier_punch = link;
        self
    }

    /// One Mainline resolve (or none) for the route decision. Classifies the
    /// EXISTING resolver result into the stable route-line observation (no new
    /// network call) and fills the candidate list.
    async fn resolve_candidates(
        &mut self,
        deadline: Instant,
    ) -> Result<ResolveObservation, DialError> {
        // Test-only marker: this is the entry of the search step, not a started DHT lookup.
        #[cfg(test)]
        if let Some(events) = &self.events {
            events.record_trace("resolve-entry", None);
        }
        let listed = self.candidates.len();
        let observation = if let Some(lane) = &mut self.lane {
            // The list is the lane's: nothing here shrinks it for good or looks the record up,
            // the role does. A silent public address takes a whole attempt, so with a punch
            // link the next attempt leaves it out and punches; the one after dials it again.
            self.candidates.clear();
            let by = resolve_budget(Instant::now(), deadline, self.punch.is_some());
            lane.informed = lane.addresses.list(&mut self.candidates, by).await;
            if self.punch.is_some() {
                self.candidates
                    .retain(|a| candidate_is_local(*a) || !self.failed.contains(a));
            }
            self.failed.clear();
            ResolveObservation::cached(self.candidates.len(), 0)
        } else if listed > 0 {
            // Candidates already carried: the configured hint, or the retained
            // list of an earlier resolve. No lookup happens this dial.
            let (record, hint) = if self.hint_count > 0 {
                (0, listed)
            } else {
                (listed, 0)
            };
            ResolveObservation::cached(record, hint)
        } else {
            let key = EndpointId::from_bytes(self.peer.as_bytes()).map_err(|_| DialError)?;
            let punching = self.punch.is_some() || self.carrier_punch.is_some();
            let budget = resolve_budget(Instant::now(), deadline, punching);
            // A lookup an earlier attempt stopped waiting for finishes "late" (FIX-2 trace): its
            // own task reports the existing-format line when it finishes, even without another
            // dial, and this attempt only collects the answer (leaf LOOKUP-LATE-1).
            let held = self.pending_resolve.get_or_insert_with(|| {
                HeldLookup::start(self.resources.clone(), key, self.refresh_after_loss)
            });
            let answer = held.wait(budget).await;
            // A collected or spent lookup leaves the slot, so the next attempt starts afresh.
            if answer.is_some() || held.is_spent() {
                self.pending_resolve = None;
            }
            match answer {
                Some((_, Ok(resolved))) => {
                    let mut addresses: Vec<SocketAddr> = resolved
                        .addresses()
                        .iter()
                        .take(MAX_CANDIDATES)
                        .copied()
                        .collect();
                    std::mem::swap(&mut self.candidates, &mut addresses);
                    self.refresh_after_loss = false;
                    let record = self.candidates.len();
                    without_failed(&mut self.candidates, &self.failed);
                    ResolveObservation::from_answer(Some(record))
                }
                // A failed or unfinished lookup answers nothing (stable value: timeout).
                Some((_, Err(_))) | None => ResolveObservation::from_answer(None),
            }
        };
        let _ = self.note.send(Some(observation));
        Ok(observation)
    }

    /// Resolves the negotiation target and reserves the configured relay
    /// exactly once per dialer lifetime over the retained ops handle. With
    /// no configured relay there is no negotiation target (L0). The lease is
    /// owned here and released in [`Dialer::close`]; the address itself comes
    /// from the validated signaling settings, never from the lease
    /// (`RelayLease::relay` consumes the lease).
    async fn ensure_relay(&mut self, relay_addr: RelayAddr) -> Result<(), DialError> {
        if self.lease.is_some() {
            return Ok(());
        }
        let Some((_, ops)) = self.relay.as_ref() else {
            return Err(DialError);
        };
        let ops = ops.clone();
        let lease = ops.reserve(relay_addr).await.map_err(|_| DialError)?;
        self.lease = Some(lease);
        Ok(())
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
        if Instant::now() >= deadline || self.lane.as_ref().is_some_and(|lane| lane.denied) {
            return Err(DialError);
        }
        // A session that a birthday-trial hit made (leaf BDAY-2c-3) is the answer of this attempt:
        // a direct path that exists is taken before any new search for one.
        if let Some(session) = self.spray.as_mut().and_then(|spray| spray.take_session()) {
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
            emit(client_route(
                RoutePath::Native,
                ResolveObservation::from_answer(None),
                0,
            ));
            #[cfg(test)]
            if let Some(events) = &self.events {
                events.record_trace(
                    "route",
                    Some(client_route(
                        RoutePath::Native,
                        ResolveObservation::from_answer(None),
                        0,
                    )),
                );
            }
            // A lane's peer is reached: the lookup its failed attempts asked for is not due.
            if let Some(lane) = &self.lane {
                lane.phase().ended(true);
            }
            return Ok(session);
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
                    if let Ok(session) = opened {
                        emit(client_route(
                            RoutePath::Native,
                            ResolveObservation::from_answer(None),
                            0,
                        ));
                        #[cfg(test)]
                        if let Some(events) = &self.events {
                            events.record_trace(
                                "route",
                                Some(client_route(
                                    RoutePath::Native,
                                    ResolveObservation::from_answer(None),
                                    0,
                                )),
                            );
                        }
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
            events.record(super::RoleEvent::BirthdayResolve);
        }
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
        // One handle clone per candidate attempt (bounded by MAX_CANDIDATES) so
        // the connect future is owned and the seam stays injectable in tests.
        let endpoint = self.endpoint.clone();
        let refusals = self.lane.as_ref().map(LaneDial::phase);
        let (told, shared) = (refusals.clone(), slot.clone());
        let peer = self.peer;
        let listed = self.candidates.len();
        let local = self
            .candidates
            .iter()
            .filter(|a| candidate_is_local(**a))
            .count();
        let direct_started = std::time::Instant::now();
        #[cfg(test)]
        if let Some(events) = &self.events {
            events.record(super::RoleEvent::BirthdayDirect);
        }
        // Test-only: the closure records each candidate connect start in the event log.
        #[cfg(test)]
        let events = self.events.clone();
        let connected = dial_candidate_list(
            &mut self.candidates,
            &mut self.failed,
            deadline,
            move |address| {
                #[cfg(test)]
                if let Some(events) = &events {
                    events.record_trace("candidate", None);
                }
                let endpoint = endpoint.clone();
                let refusals = told.clone();
                let slot = shared.clone();
                async move {
                    let connected = endpoint.dial_native(&slot, peer, address).await;
                    if let (Some(refusals), Err(error)) = (&refusals, &connected) {
                        refusals.candidate(*error);
                    }
                    connected
                }
            },
        )
        .await;
        if let Some(refusals) = &refusals {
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
        if let Some(link) = self.punch.as_mut()
            && (self.lane.is_none() || Instant::now() < deadline)
        {
            #[cfg(test)]
            if let Some(events) = &self.events {
                events.record(super::RoleEvent::BirthdayPunch);
            }
            let round = link.next_round(&mut self.punch_epoch, &self.scan_epoch);
            let epoch = round.0;
            let (punched, reason) = punch_round(
                link,
                self.endpoint.clone(),
                slot.clone(),
                peer,
                round,
                self.resources.punch_address(),
                deadline,
                refusals.as_ref(),
            )
            .await;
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
            // The honest rounds opened no path: offer the birthday trial (leaf BDAY-1b) when the
            // round got an Answer back (leaf BDAY-1c). Only the exchange runs here, bounded by the
            // deadline of the dial; the trial is its own task.
            if self.spray.is_none() {
                self.spray = link.lane_spray(peer);
            }
            if let Some(spray) = self.spray.as_mut() {
                spray
                    .attempt(link, *peer.as_bytes(), epoch, deadline, reason)
                    .await;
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
        self.ensure_relay(relay).await?;
        // A relay is set only beside an endpoint with a signaling carrier.
        let Some(endpoint) = self.endpoint.carrier() else {
            return Err(DialError);
        };
        self.punch_epoch = self.punch_epoch.wrapping_add(1);
        let dial = punch::connect_via_punched(
            endpoint,
            self.carrier_punch.as_mut(),
            self.peer,
            relay,
            self.punch_epoch,
            self.resources.punch_address(),
            deadline,
            self.scan_epoch.clone(),
        );
        match timeout_at(deadline, dial).await {
            Ok(Ok(session)) => {
                // A Custom negotiation connection is not yet a Native payload route.
                match timeout_at(deadline, session.native_ready()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) | Err(_) => return Err(DialError),
                }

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
            Ok(Err(_)) => Err(DialError),
            Err(_) => Err(DialError),
        }
    }

    fn informed(&self) -> bool {
        self.lane.as_ref().is_none_or(|lane| lane.informed)
    }

    /// A session of a birthday-trial hit waits in the mailbox (leaf BDAY-6b), or a lane's record
    /// arrived after an attempt without it (PDN-3): the owner dials at once, not after its
    /// backoff. cancel-safe: yes — the session and the lane's mark change only as this resolves.
    async fn ready(&mut self) {
        woken(self.spray.as_mut(), self.lane.as_mut()).await;
    }

    /// Observes payload-path loss even while signaling keeps the connection alive.
    /// cancel-safe: yes — each subscription replays the current path snapshot.
    async fn lost(&mut self, link: &Self::Link) {
        // The socket of a hit session is read while the session still holds its endpoint, before
        // the wait (the Server reads it at the start of its task): after a loss the transport may
        // no longer name it (leaf RESUME-2).
        let kept = link.hit_resume();
        link.native_lost().await;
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
        self.resume = kept.map(|kept| (kept, std::time::Instant::now()));
        // A still-valid record can name the socket of the lost process.
        self.candidates.clear();
        self.failed.clear();
        self.refresh_after_loss = true;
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
        // The kept socket goes with the dialer, not at some later dial (leaf RESUME-2).
        self.resume = None;
        if self.lease.take().is_some()
            && let Some((relay_addr, ops)) = self.relay.as_ref()
        {
            let _ = ops.release(*relay_addr).await;
        }
        Ok(())
    }
}
