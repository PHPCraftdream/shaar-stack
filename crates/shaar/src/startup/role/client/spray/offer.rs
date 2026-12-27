//! The Offer round of a spray dial (leaf BDAY-1c): what [`SprayDial::attempt`] sends over the
//! punch link, what it books for it, and the epoch of an answered Probe that only time held
//! back (leaf #960).

use std::net::SocketAddrV4;

use tokio::time::{Duration, Instant};

use super::{Bounds, Ground, MAX_SILENT, RETRY_GAP, SprayDial, offer_line};
use crate::network::observe::{self, SinkContext};
use crate::network::signaling::punch::{EndReason, PunchLink};
use crate::network::signaling::spray::{
    self, Admit, DEFAULT_PROBES, DEFAULT_SOCKETS, MIN_EXCHANGE, OverPunch, Rng, Role, Side,
};
use crate::startup::facade::WorkLane;

/// The line of an answered Offer whose trial does not start: the pair already had one, the
/// lane has ended, or the Server paused or stopped admitting the key during the exchange.
const NOT_STARTED: &str = "shaar: spray offer outcome=not-started";

impl<G: Ground> SprayDial<G> {
    /// Offers the trial over `link` and starts this side when it is answered. An easy side takes
    /// the socket that [`Self::beside`] prepared, or prepares one here if this dial has had no
    /// discovery yet; it waits for it only while an Offer can still follow.
    /// `reason` is why the honest punch round that just failed ended: the Offer goes out only
    /// after `Probe`, the round in which an Answer came back (leaf BDAY-1c); after any other
    /// reason nothing is sent, waited for or booked. It also goes out only when at least
    /// [`MIN_EXCHANGE`] is left: less would leave the Server spraying alone with the cooldown
    /// booked (leaf BDAY-5a); then the next round tries again, and an answered Probe that lacked
    /// only time defers its epoch for the next dial (leaf #960) — unless the bounds block an
    /// Offer anyway, which must not expedite the dial. `false` when no trial started: that
    /// reason, the role is not hard or unknown, no public address is known, too little time
    /// is left, an unanswered Offer less than [`RETRY_GAP`] old, the peer had an Offer lately, or
    /// the peer did not answer inside the window or `deadline`. The cooldown is booked with the
    /// Offer; when nobody answers it is forgotten, so the next Offer may follow after
    /// [`RETRY_GAP`], and only the [`MAX_SILENT`]th silent Offer in a row keeps it for ten
    /// minutes (leaf BDAY-5c). One operator line says how a round that could have offered ended.
    pub(in crate::startup::role) async fn attempt<L: PunchLink + Send>(
        &mut self,
        link: &mut L,
        peer: [u8; 32],
        epoch: u32,
        deadline: Instant,
        reason: EndReason,
    ) -> bool {
        if reason != EndReason::Probe {
            return false;
        }
        self.early.settle();
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(role) = self.role() else {
            self.skip("role", left);
            return false;
        };
        let ip = match (role, self.ground.public_ip()) {
            (Role::Hard, None) => {
                self.skip("address", left);
                return false;
            }
            (_, ip) => ip,
        };
        if left < MIN_EXCHANGE {
            self.skip("time", left);
            // A dial that the bounds block anyway does not expedite the next dial: only time
            // alone defers the epoch (leaf #960).
            let blocked = match &self.bounds {
                Bounds::Own {
                    cooldown, retry_at, ..
                } => {
                    retry_at.is_some_and(|at| Instant::now() < at)
                        || cooldown.check(peer, epoch, Instant::now()) != Admit::Fresh
                }
                Bounds::Lane(lane) => !lane.could_offer(peer),
            };
            if blocked {
                return false;
            }
            self.defer = Some(epoch);
            return false;
        }
        // Taken before the Offer, so that the peer never runs against a side that cannot start.
        // An easy side has one socket and needs no right.
        let right = match role {
            Role::Hard => match self.ground.offer_right(peer) {
                Some(right) => Some(right),
                None => {
                    self.skip("busy", left);
                    return false;
                }
            },
            Role::Easy => None,
        };
        // A lane takes its composition's one slot here, before an easy side costs anything.
        let offer = match &self.bounds {
            Bounds::Own { retry_at, .. } => {
                if retry_at.is_some_and(|at| Instant::now() < at) {
                    self.skip("retry", left);
                    return false;
                }
                None
            }
            Bounds::Lane(lane) => match lane.begin(peer) {
                Ok(offer) => Some(offer),
                Err(reason) => {
                    self.skip(reason, left);
                    return false;
                }
            },
        };
        // An easy side opens a socket and pings for its endpoint first, so a peer that would refuse
        // the Offer anyway is checked before that costs anything.
        let mut port = None;
        if role == Role::Easy {
            if let Bounds::Own { cooldown, .. } = &self.bounds
                && cooldown.check(peer, epoch, Instant::now()) != Admit::Fresh
            {
                return false;
            }
            if !self.early.holds() && !self.early.spent() {
                let opening = self.ground.open();
                self.early.start(opening, None);
                self.early.spend();
            }
            if let Some(until) = deadline.checked_sub(MIN_EXCHANGE)
                && until > Instant::now()
            {
                self.early.wait(until).await;
            }
            if deadline.saturating_duration_since(Instant::now()) < MIN_EXCHANGE {
                self.skip("time", left);
                // The lane's slot is dropped with the deferral: a self-held Offer must not keep
                // the book from admitting the epoch the next dial offers (leaf #960).
                drop(offer);
                self.defer = Some(epoch);
                return false;
            }
            let Some(opened) = self.early.take() else {
                // A discovery still running goes on for a later round: at exactly
                // [`MIN_EXCHANGE`] left, that round has no room either, so the epoch is
                // deferred as well (leaf #960).
                let running = self.early.running();
                let reason = if running { "time" } else { "endpoint" };
                self.skip(reason, left);
                if running {
                    drop(offer);
                    self.defer = Some(epoch);
                }
                return false;
            };
            port = Some(opened);
        }
        if let Bounds::Own { cooldown, .. } = &mut self.bounds
            && cooldown.admit(peer, epoch, Instant::now()) != Admit::Fresh
        {
            return false;
        }
        let (side, port) = match (port, ip) {
            (Some((socket, endpoint)), _) => (
                Side {
                    role: Role::Easy,
                    address: endpoint,
                    planned: DEFAULT_PROBES,
                },
                Some(socket),
            ),
            (None, Some(ip)) => (
                Side {
                    role: Role::Hard,
                    address: SocketAddrV4::new(ip, 0),
                    planned: DEFAULT_SOCKETS,
                },
                None,
            ),
            (None, None) => return false,
        };
        let token = Rng::from_os().token();
        let began = Instant::now();
        let agreement = spray::initiate(&mut OverPunch(link), side, epoch, token, deadline).await;
        self.noted = None;
        let outcome = if agreement.is_some() {
            "answered"
        } else {
            "no-answer"
        };
        observe::emit(offer_line(outcome, left, began.elapsed(), Some(role)));
        let Some(agreement) = agreement else {
            if let Some(offer) = offer {
                offer.unanswered();
            } else if let Bounds::Own {
                cooldown,
                silent,
                retry_at,
            } = &mut self.bounds
            {
                *silent += 1;
                if *silent < MAX_SILENT {
                    // Nobody answered, so no trial started and none is held against the peer:
                    // the next Offer may go out after the gap.
                    cooldown.forget(peer);
                    *retry_at = Some(Instant::now() + RETRY_GAP);
                } else {
                    *silent = 0;
                    *retry_at = None;
                }
            }
            return false;
        };
        if let Bounds::Own {
            silent, retry_at, ..
        } = &mut self.bounds
        {
            *silent = 0;
            *retry_at = None;
        }
        // A lane's slot first: the trial is built only if it starts.
        let held = match &self.bounds {
            Bounds::Own { .. } => None,
            Bounds::Lane(lane) => {
                let slot = offer.and_then(|offer| offer.answered());
                let Some(slot) = slot.filter(|_| lane.serves(peer)) else {
                    observe::emit(NOT_STARTED.to_owned());
                    return false;
                };
                Some((lane, slot))
            }
        };
        if right.as_ref().is_some_and(|right| !right.start()) {
            observe::emit(NOT_STARTED.to_owned());
            return false;
        }
        // The captured sink context routes the hit-delivery line to this role.
        let context = SinkContext::capture();
        let run = match port {
            Some(port) => self.ground.run_easy(agreement, port),
            None => self.ground.run(agreement),
        };
        let run = async move {
            let _right = right;
            run.await;
        };
        match held {
            // The dialer's task: the dial never joins it, the dialer's close ends it.
            None => {
                while self.own.try_join_next().is_some() {}
                self.own.spawn(context.wrap_gated(run, WorkLane::Worker));
            }
            // The lane's task: it holds the slot and ends with the lane, the pause or
            // the removal of the key.
            Some((lane, slot)) => {
                let revoked = lane.revoked(peer);
                let trial = async move {
                    let _slot = slot;
                    tokio::select! {
                        biased;
                        () = revoked => {}
                        () = run => {}
                    }
                };
                let trial = context.wrap_gated(trial, WorkLane::Worker);
                if !lane.trials.spawn(trial) {
                    observe::emit(NOT_STARTED.to_owned());
                    return false;
                }
            }
        }
        true
    }

    /// Prints the line of a skipped Offer unless its reason was already printed.
    fn skip(&mut self, reason: &'static str, left: Duration) {
        if let Some(line) = self.note_skip(reason, left) {
            observe::emit(line);
        }
    }
}
