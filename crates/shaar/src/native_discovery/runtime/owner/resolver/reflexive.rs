// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

#[cfg(test)]
#[path = "idle_tests.rs"]
mod idle_tests;

use super::super::super::clock::{Clock, ClockSample, woke};
use super::super::loop_state::{REFRESH, WAKE_CHECK};
use super::*;
use tokio::time::{Instant, MissedTickBehavior, sleep_until};

const IDLE_REFRESH: Duration = Duration::from_secs(600);
const FAST_START_LIMIT: u8 = 7;

// Epoch, idle mode, reports of a session that does not stand, and the latest network change.
type ControlState = (u64, bool, u64, Option<Instant>);

#[derive(Clone)]
pub(crate) struct ReflexiveControl {
    state: watch::Sender<ControlState>,
    sender: watch::Sender<Option<IpAddr>>,
    hint: watch::Sender<Option<IpAddr>>,
}

impl ReflexiveControl {
    pub(in super::super) fn new(sinks: &ReflexiveSinks) -> (Self, watch::Receiver<ControlState>) {
        let (state, receiver) = watch::channel((0, false, 0, None));
        let control = Self {
            state,
            sender: sinks.sender.clone(),
            hint: sinks.hint.clone(),
        };
        (control, receiver)
    }

    pub(crate) fn network_changed(&self) {
        // Serialize invalidation with the loop's epoch check and both writes.
        self.state.send_modify(|(epoch, _, _, since)| {
            *since = Some(Instant::now());
            *epoch = epoch.wrapping_add(1);
            self.sender.send_replace(None);
            self.hint.send_replace(None);
        });
    }

    /// `true`: a native session stands with no dial pending. `false`: it does not, and every
    /// such report asks for a probe at once, whether or not a rest had begun.
    pub(crate) fn set_idle(&self, idle: bool) {
        self.state.send_if_modified(|(_, current, losses, _)| {
            let changed = *current != idle || !idle;
            *current = idle;
            if !idle {
                *losses = losses.wrapping_add(1);
            }
            changed
        });
    }

    /// Test-only seam: a receiver of the control state whose second tuple
    /// field is the idle flag the maintenance loop forwards from the client.
    #[cfg(test)]
    pub(crate) fn idle_watch_for_tests(&self) -> watch::Receiver<ControlState> {
        self.state.subscribe()
    }
}

pub(in super::super) async fn reflexive_loop(
    handle: OwnedDhtHandle,
    target: n0_mainline::Id,
    mut control: watch::Receiver<ControlState>,
    sinks: ReflexiveSinks,
    mut stop: oneshot::Receiver<()>,
    mut walks: watch::Receiver<()>,
    wake: (bool, Clock),
) {
    let (fast_start, clock) = wake;
    let ReflexiveSinks { sender, hint } = sinks;
    let mut tally = ReflexiveTally::new();
    let mut sent = None;
    let mut epoch = 0;
    let mut idle = false;
    let mut seen_losses = 0;
    let mut loss_probe = false;
    // Keep the fast-start budget across epochs, including interrupted attempts.
    let mut starts = [None; FAST_START_LIMIT as usize];
    let mut start = Instant::now();
    let mut fast = if fast_start { FAST_START_LIMIT } else { 0 };
    let mut next = if fast_start { start } else { start + REFRESH };
    walks.borrow_and_update();
    // Wake detection at the publisher's cadence over the owner clock: one
    // detected sleep/wake pulls `next` in once — even while idle — without
    // clearing the address, bumping the epoch or touching fast start; wakes
    // inside one probe window coalesce into that single probe.
    let mut wake_timer = tokio::time::interval(WAKE_CHECK);
    wake_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut wake_previous: Option<ClockSample> = None;
    // Freshness floor from one detected sleep/wake: pre-sleep actor data must
    // never win a vote after the jump. It is set on detection, bounds every
    // probe until a fresh actual walk vote lands (or an epoch reset re-bounds
    // freshness), and is not dropped when a wake probe fails or retries.
    let mut wake_floor: Option<Instant> = None;

    loop {
        // Both selects consume changes. Apply the latest snapshot here, including
        // any further changes that arrived while dropping a cancelled probe.
        let (current, resting, losses, since) = *control.borrow_and_update();
        let now = Instant::now();
        if resting != idle || losses != seen_losses {
            seen_losses = losses;
            idle = resting;
            loss_probe = !idle;
            // Idle suppresses startup, but not an outstanding reset burst.
            if loss_probe || since.is_none() || fast == 0 {
                fast = 0;
                next = if idle { now + IDLE_REFRESH } else { now };
            } else if next >= start + FAST_START_WINDOW {
                // Idle entry interrupted a reset lookup before it scheduled a retry.
                next = now;
            }
        }
        if current != epoch {
            epoch = current;
            tally = ReflexiveTally::new();
            sent = None;
            // A reset re-bounds freshness itself; the wake query folds into it.
            wake_floor = None;
            walks.borrow_and_update();
            start = now;
            if !loss_probe {
                fast = FAST_START_LIMIT;
                next = now;
            }
        }
        let refresh = if idle { IDLE_REFRESH } else { REFRESH };

        if let Some(boundary) = since {
            next = next.max(boundary + Duration::from_nanos(1));
        }
        if let Some(boundary) = wake_floor {
            next = next.max(boundary + Duration::from_nanos(1));
        }
        if fast > 0
            && let Some(oldest) = starts[0]
        {
            next = next.max(oldest + FAST_START_WINDOW);
        }
        let shared = tokio::select! {
            biased;
            _ = &mut stop => return,
            Ok(()) = control.changed() => continue,
            _ = wake_timer.tick() => {
                if let Some(sample) = clock.wake_sample()
                    && woke(&mut wake_previous, sample)
                {
                    // A floor left by a failed probe does not hold a later
                    // wake back: every detected wake asks once.
                    wake_floor = Some(Instant::now());
                    // Pull the next lookup in now, even while idle; the
                    // top-of-loop rebinding re-applies the control boundary
                    // and rolling capacity on top of this.
                    next = Instant::now();
                }
                continue;
            }
            _ = sleep_until(next) => false,
            // Shared walks stay disabled while a wake floor is pending: the
            // wake probe must be its own bounded lookup.
            Ok(()) = walks.changed(), if since.is_none() && wake_floor.is_none() && fast == 0 && now < next => true,
        };

        let now = Instant::now();
        let pending_reset = since.is_some() && fast == FAST_START_LIMIT;
        if !shared {
            if since.is_some_and(|boundary| now <= boundary) {
                continue;
            }
            // Waiting for rolling capacity must not consume the reset window.
            if !loss_probe && fast > 0 && !pending_reset && now >= start + FAST_START_WINDOW {
                fast = 0;
                if idle || next < start + FAST_START_WINDOW {
                    next = now + refresh;
                    continue;
                }
            }
            next = now + refresh;
        }

        // The inner helpers race stop against both the lookup and the info read.
        let probe = tokio::select! {
            biased;
            Ok(()) = control.changed() => continue,
            result = async {
                if shared {
                    read_window(&handle, Lookup::Shared, &mut stop).await
                } else {
                    // Charge only when the lookup branch is polled, after control.
                    let began = Instant::now();
                    if loss_probe {
                        // Loss is immediate; only its retries compete for capacity.
                        loss_probe = false;
                        if since.is_some() && sent.is_none() {
                            start = began;
                            fast = FAST_START_LIMIT - 1;
                        }
                    } else if fast > 0 {
                        if pending_reset {
                            start = began;
                        }
                        fast -= 1;
                        starts.rotate_left(1);
                        starts[FAST_START_LIMIT as usize - 1] = Some(began);
                    }
                    reflexive_probe(&handle, target, since.max(wake_floor), &mut stop).await
                }
            } => result,
        };
        let Some(probe) = probe else {
            return;
        };
        let observation = probe.observation();
        if !shared {
            // The own window already covers this walk, not a second tally vote.
            walks.borrow_and_update();
        } else if !idle {
            next = now + REFRESH + WALK_GRACE;
        }
        let state = control.borrow();
        if state.0 != epoch {
            continue;
        }
        // A pending wake floor turns this completed lookup into the wake
        // probe. One fresh actual walk vote wins the wake window immediately
        // for both outputs; the tally is re-seeded with that single vote and
        // the exposed value directly — no invented votes, so a fresh B beats
        // a stale AAA majority at once. A stale or missing vote is no
        // evidence: nothing is cleared, the cached actor address of an
        // unfinished walk never counts, and the floor survives so retries
        // stay bounded. The clock is resampled either way, absorbing a jump
        // that overlapped the probe window.
        let mut fresh_wake = false;
        if wake_floor.is_some() {
            if let Some(Some(address)) = observation {
                tally = ReflexiveTally {
                    ring: [Some(address), None, None],
                    cursor: 1,
                    exposed: Some(address),
                };
                fresh_wake = true;
                wake_floor = None;
            }
            if let Some(sample) = clock.wake_sample() {
                wake_previous = Some(sample);
            }
        }
        if let Some(observed) = observation {
            let value = if fresh_wake {
                tally.exposed
            } else {
                tally.observe(observed)
            };
            note_hint(&hint, observed, value);
            if value != sent {
                sender.send_replace(value);
                sent = value;
                observe::emit(window_line("exposed", start.elapsed().as_millis()));
            }
        }
        drop(state);
        probe.note(start);
        if fast > 0 {
            let now = Instant::now();
            let retry = now + fast_start_pause(observation);
            if sent.is_some() || retry >= start + FAST_START_WINDOW {
                fast = 0;
                next = now + refresh;
            } else {
                next = retry;
            }
        }
    }
}
