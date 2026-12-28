// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `follow`: wait for a payload route that is new, advancing all retained work.
//!
//! Everything `follow` needs lives in the owner, and the only await is one biased
//! select, so dropping the future at any point loses nothing. Observations are
//! handled synchronously right after the select returns, never across an await.

use std::time::Duration;

use tokio::time::{Instant, sleep_until};

use super::super::model::{BackupId, Decision, Event, PathKind};
use super::super::owner::Dialer;
#[cfg(test)]
use super::NativeObservation;
use super::side::{Done, Evidence, Outcome, State, evidence, finished};
use super::{Cmd, HOLD_BOUND, StandbyError, StandbyOwner};

/// Route identity: kind and generation of the held link of that kind.
type RouteId = Option<(PathKind, u64)>;

/// What ended one wait.
enum Wake<D: Dialer, F: Dialer> {
    Native(Done<D>),
    /// The idle native dialer is ready for a dial ahead of the schedule ([`Dialer::ready`]).
    Ready,
    Fallback(Done<F>),
    Time,
}

async fn wait_until(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

impl<D, F> StandbyOwner<D, F>
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    fn route_id(&self) -> RouteId {
        match self.active()? {
            PathKind::Native => self
                .native
                .link
                .as_ref()
                .map(|_| (PathKind::Native, self.native.generation)),
            PathKind::Yggdrasil => self
                .fallback
                .link
                .as_ref()
                .map(|_| (PathKind::Yggdrasil, self.fallback.generation)),
            // No other backup has a carrier side in this owner yet.
            PathKind::Backup(_) => None,
        }
    }

    /// Whether a denial is all that is left: no link is held and either idle dialer was denied;
    /// a busy one answers when its task ends. A held link outlives a denial of another dial.
    fn denied(&mut self) -> bool {
        self.native.link.is_none()
            && self.fallback.link.is_none()
            && (self.native.idle_dialer().is_some_and(|d| d.denied())
                || self.fallback.idle_dialer().is_some_and(|d| d.denied()))
    }

    /// Feed one event to the policy and keep what its decision asks for.
    fn step(&mut self, event: Event) -> Result<(), StandbyError> {
        let now = self.millis(Instant::now());
        let decision = self.policy.step(now, event);
        if !self.policy.budget_spent() {
            self.native_exhausted = false;
        }
        match decision {
            Decision::AttemptNative { attempt, deadline } => {
                self.native_cmd = Some(Cmd {
                    attempt,
                    deadline: self.instant(deadline),
                });
            }
            Decision::NativeExhausted => {
                self.native_exhausted = true;
                #[cfg(test)]
                self.observe(NativeObservation::Exhausted { at: now });
            }
            Decision::Closed => return Err(StandbyError::Closed),
            // Routing is derived from the policy's active path.
            Decision::Wait | Decision::NoPath | Decision::Use(_) => {}
        }
        Ok(())
    }

    /// Tells the policy of a fallback link that was held back, once the hold is over, after
    /// what ended it was told.
    fn tell_held(&mut self) -> Result<(), StandbyError> {
        self.hold &= Instant::now() < self.started + HOLD_BOUND;
        if !self.hold && std::mem::take(&mut self.untold) && self.fallback.link.is_some() {
            self.step(Event::BackupReady {
                backup: BackupId::YGGDRASIL,
                generation: self.fallback.generation,
            })?;
        }
        Ok(())
    }

    /// Lets an on-demand fallback go once the native path carries payload and has stayed up
    /// for `stable_hold`, so that a link that dies early finds it held: its dial or loss
    /// watch is cancelled, then its link is dropped and the policy is told.
    fn release_fallback(&mut self) -> Result<(), StandbyError> {
        if !self.on_demand
            || self.actions.preferred == Some(PathKind::Yggdrasil)
            || self.native.link.is_none()
            || self.policy.active() != Some(PathKind::Native)
            || !self.policy.native_stable()
        {
            return Ok(());
        }
        self.fallback.pause_until = None;
        if !self.fallback.is_idle() {
            // The task hands the dialer back in a later wait.
            self.fallback.cancel();
        } else if self.fallback.link.take().is_some() {
            self.step(Event::BackupDown {
                backup: BackupId::YGGDRASIL,
                generation: self.fallback.generation,
            })?;
        }
        Ok(())
    }

    /// Start work for each idle side. A native request that has expired is reported failed.
    fn start_work(&mut self, now: Instant) -> Option<u64> {
        if self.native.is_idle() {
            if self.native.link.is_some() {
                self.native.start_watch();
            } else if let Some(cmd) = self.native_cmd.take() {
                if now >= cmd.deadline
                    || !self.policy.accepts_attempt(cmd.attempt, self.millis(now))
                {
                    self.native_missing = true;
                    return Some(cmd.attempt);
                }
                #[cfg(test)]
                self.observe(NativeObservation::AttemptStarted {
                    attempt: cmd.attempt,
                    at: self.millis(now),
                    deadline: self.millis(cmd.deadline),
                });
                self.native.start_dial(cmd.attempt, cmd.deadline);
            }
        }
        if self.standby && self.fallback.is_idle() {
            if self.fallback.link.is_some() {
                self.fallback.start_watch();
            } else if self.fallback_wanted() && self.fallback.pause_until.is_none_or(|at| now >= at)
            {
                self.fallback.pause_until = None;
                // While held, the fallback leaves the native path its room.
                if !self.hold || self.fallback.idle_dialer().is_some_and(|d| d.spare()) {
                    let limit = now + Duration::from_millis(self.config.attempt_timeout);
                    self.fallback.start_dial(0, limit);
                }
            }
        }
        None
    }

    /// The next time something can change without new evidence: the policy's
    /// wakeup, the end of the fallback retry pause or that of the hold.
    fn wake_at(&self) -> Option<Instant> {
        let policy = self.policy.next_wakeup().map(|at| self.instant(at));
        let pause =
            if self.fallback_wanted() && self.fallback.is_idle() && self.fallback.link.is_none() {
                self.fallback.pause_until
            } else {
                None
            };
        let held = self.hold.then(|| self.started + HOLD_BOUND);
        [policy, pause, held].into_iter().flatten().min()
    }

    /// Waits until the native side is ready again, consuming any finished
    /// dial along the way. Returns the kind of a newly installed route, or
    /// `None` when the native side was merely ready.
    pub(crate) async fn wait_for_ready(&mut self) -> Result<Option<PathKind>, StandbyError> {
        if std::mem::take(&mut self.resume_requested) || self.ready_seen {
            return Ok(None);
        }
        loop {
            match evidence(&mut self.native, true).await {
                Evidence::Ready => return Ok(None),
                Evidence::Done(done) => {
                    let event = self.on_native(done);
                    self.step(event)?;
                    if let Some((kind, _)) = self.route_id() {
                        return Ok(Some(kind));
                    }
                    if self.denied() {
                        return Err(StandbyError::Denied);
                    }
                }
            }
        }
    }

    fn on_native(&mut self, done: Done<D>) -> Event {
        let Done {
            mut dialer,
            outcome,
            attempt,
        } = done;
        let informed = dialer.informed();
        if std::mem::take(&mut self.round_pending) {
            dialer.new_round();
        }
        self.native.state = State::Idle(dialer);
        self.ready_seen = false;
        let accepted = self
            .policy
            .accepts_attempt(attempt, self.millis(Instant::now()));
        // An install clears it; a cancelled task tells nothing.
        if !matches!(outcome, Outcome::Cancelled) {
            let up = matches!(outcome, Outcome::Dialed(Ok(_)) if accepted);
            self.native_missing = !up;
            self.hold &= !up && !informed;
        }
        match outcome {
            Outcome::Dialed(Ok(link)) if accepted => {
                let generation = self.native.install(link);
                #[cfg(test)]
                self.observe(NativeObservation::Accepted {
                    attempt,
                    generation,
                    at: self.millis(Instant::now()),
                });
                // Any unstarted request is stale now that a link is held.
                self.native_cmd = None;
                Event::NativeUp { generation }
            }
            Outcome::Dialed(Ok(_)) => {
                #[cfg(test)]
                self.observe(NativeObservation::AttemptFailed {
                    attempt,
                    at: self.millis(Instant::now()),
                });
                Event::AttemptFailed { attempt }
            }
            Outcome::Dialed(Err(_)) => {
                #[cfg(test)]
                self.observe(NativeObservation::AttemptFailed {
                    attempt,
                    at: self.millis(Instant::now()),
                });
                Event::AttemptFailed { attempt }
            }
            Outcome::Lost => {
                self.native.link = None;
                Event::NativeDown {
                    generation: self.native.generation,
                }
            }
            Outcome::Cancelled => Event::Tick,
        }
    }

    fn on_fallback(&mut self, done: Done<F>, failed_seen: &mut bool) -> Event {
        let Done {
            dialer, outcome, ..
        } = done;
        self.fallback.state = State::Idle(dialer);
        let pause = Duration::from_millis(self.config.backoff_cap);
        match outcome {
            Outcome::Dialed(Ok(link)) => {
                let generation = self.fallback.install(link);
                *failed_seen = false;
                self.fallback.pause_until = None;
                self.untold = self.hold;
                if self.hold {
                    return Event::Tick;
                }
                Event::BackupReady {
                    backup: BackupId::YGGDRASIL,
                    generation,
                }
            }
            Outcome::Dialed(Err(_)) => {
                *failed_seen = true;
                self.fallback.pause_until = Some(Instant::now() + pause);
                Event::Tick
            }
            Outcome::Lost => {
                self.fallback.link = None;
                self.fallback.pause_until = Some(Instant::now() + pause);
                Event::BackupDown {
                    backup: BackupId::YGGDRASIL,
                    generation: self.fallback.generation,
                }
            }
            Outcome::Cancelled => Event::Tick,
        }
    }

    /// Wait for a payload route that is new compared with the route held at call
    /// start (kind plus link generation) and return its kind.
    ///
    /// A restore of the same kind inside the loss grace is new (new generation); a
    /// failover is reported when the policy emits `Use(Yggdrasil)`, a return to
    /// native only when it emits `Use(Native)`; a hot standby fallback becoming
    /// ready under a healthy native route returns nothing. Errors: `Closed`;
    /// `Denied` once a dialer was denied by the peer and no link is held;
    /// `Exhausted` for owners without a usable fallback once the native budget is
    /// spent and no native link is held; `Unavailable` for standby owners when in
    /// addition no fallback link is held and a fallback dial fails while this call
    /// is polled. That dial may have started in an earlier call; its deadline and
    /// the retained retry pause are not reset by repeated observations.
    ///
    /// Work advances only while this future is polled. A native dial pending when
    /// a route is returned stays pending in the owner and ends at its original
    /// deadline during a later call; no duplicate attempt is created.
    /// cancel-safe: yes — all state is retained in the owner and observations are
    /// applied without an await in between.
    #[cfg(test)]
    pub(crate) async fn follow(&mut self) -> Result<PathKind, StandbyError> {
        self.follow_observing_route(|_| {}).await
    }

    /// Tells `observe` the kind of the held route, or none, whenever it may have changed:
    /// a withdrawal before replacement work is polled, a new route before it is returned.
    /// cancel-safe: yes — progress stays retained and observation commits synchronously.
    pub(crate) async fn follow_observing_route(
        &mut self,
        mut observe: impl FnMut(Option<PathKind>),
    ) -> Result<PathKind, StandbyError> {
        self.follow_observing_dials(|route, _| observe(route)).await
    }

    /// Observe queued and running dials before either side can poll them.
    /// cancel-safe: yes — the owner retains both tasks across waits.
    pub(crate) async fn follow_observing_dials(
        &mut self,
        mut observe: impl FnMut(Option<PathKind>, bool),
    ) -> Result<PathKind, StandbyError> {
        if self.closed {
            return Err(StandbyError::Closed);
        }
        self.resume_requested = false;
        let baseline = if std::mem::take(&mut self.route_changed) {
            None
        } else {
            self.route_id()
        };
        let mut failed_seen = false;
        let mut event = Event::Tick;
        loop {
            if self.denied() {
                return Err(StandbyError::Denied);
            }
            self.step(event)?;
            self.tell_held()?;
            self.release_fallback()?;
            let expired = self.start_work(Instant::now());
            // A busy side with a link watches loss; without one it is dialing.
            let dialing = self.native_cmd.is_some()
                || (self.native.link.is_none() && !self.native.is_idle())
                || (self.fallback.link.is_none() && !self.fallback.is_idle());
            self.publish_connections();
            observe(self.route_id().map(|(kind, _)| kind), dialing);
            if let Some(attempt) = expired {
                event = Event::AttemptFailed { attempt };
                continue;
            }

            if let Some((kind, _)) = self.route_id().filter(|id| Some(*id) != baseline) {
                return Ok(kind);
            }
            if self.native_exhausted && self.native.link.is_none() {
                if !self.standby {
                    return Err(StandbyError::Exhausted);
                }
                if self.fallback.link.is_none() && failed_seen {
                    return Err(StandbyError::Unavailable);
                }
            }

            let at = self.wake_at();
            // Evidence is preferred over time when both are ready.
            let ready_enabled = !self.ready_seen;
            let wake = tokio::select! {
                biased;
                wake = evidence(&mut self.native, ready_enabled) => match wake {
                    Evidence::Done(done) => Wake::Native(done),
                    Evidence::Ready => Wake::Ready,
                },
                done = finished(&mut self.fallback) => Wake::Fallback(done),
                () = wait_until(at) => Wake::Time,
            };
            event = match wake {
                Wake::Native(done) => self.on_native(done),
                Wake::Ready => {
                    self.ready_seen = true;
                    Event::Expedite
                }
                Wake::Fallback(done) => self.on_fallback(done, &mut failed_seen),
                Wake::Time => Event::Tick,
            };
        }
    }
}
