// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The rounds of an owner whose caller does not give up: the pauses between them, and the
//! start of the next one.

use std::time::Duration;

use tokio::time::Instant;

use super::super::model::{Millis, PolicyConfig};
use super::super::owner::Dialer;
use super::StandbyOwner;

/// The pauses between rounds: `backoff_cap`, doubling up to `maintenance_cap`, and from the
/// start again once a route has stood for `stable_hold`.
#[derive(Debug)]
pub(crate) struct Rounds {
    config: PolicyConfig,
    pause: Millis,
    resume: Option<Instant>,
    settle: Option<Instant>,
}

impl Rounds {
    pub(crate) fn new(config: PolicyConfig) -> Self {
        Self {
            config,
            pause: 0,
            resume: None,
            settle: None,
        }
    }

    /// Ends a round: starts the pause and returns the line that says so.
    pub(crate) fn pause(&mut self) -> String {
        self.pause = self.config.next_pause(self.pause);
        // Bounded so that no setting can overflow the clock.
        let wait = Duration::from_millis(self.pause.min(u64::from(u32::MAX)));
        self.resume = Some(Instant::now() + wait);
        self.settle = None;
        format!("shaar: no usable path, next_attempt_ms={}", self.pause)
    }

    /// When the next round is due; `None` outside a pause.
    pub(crate) fn resume_at(&self) -> Option<Instant> {
        self.resume
    }

    pub(crate) fn demand_due(&self) -> bool {
        let wait = Duration::from_millis(self.pause.min(u64::from(u32::MAX)));
        self.resume.is_some_and(|end| {
            Instant::now().duration_since(end - wait)
                >= Duration::from_millis(self.config.backoff_cap)
        })
    }

    pub(crate) fn resumed(&mut self) {
        self.resume = None;
    }

    /// A route was announced: it has to stand before the pause starts over.
    pub(crate) fn routed(&mut self) {
        let hold = Duration::from_millis(self.config.stable_hold.min(u64::from(u32::MAX)));
        self.settle = Some(Instant::now() + hold);
    }

    /// When to see whether the announced route has stood.
    pub(crate) fn settle_at(&self) -> Option<Instant> {
        self.settle
    }

    pub(crate) fn settled(&mut self, held: bool) {
        self.settle = None;
        if held {
            self.pause = 0;
        }
    }
}

impl<D, F> StandbyOwner<D, F>
where
    D: Dialer + 'static,
    D::Link: 'static,
    F: Dialer + 'static,
    F::Link: 'static,
{
    /// Starts a new round after `follow` reported a spent budget: a full budget, an attempt
    /// due at once and a dialer that forgets what failed. A later `follow` does the work.
    pub(crate) fn new_round(&mut self) {
        let now = self.millis(Instant::now());
        self.policy.new_round(now);
        self.native_cmd = None;
        self.native_exhausted = false;
        self.fallback.pause_until = None;
        // A fallback dial left over from the last round is not waited for.
        if self.fallback.link.is_none() {
            self.fallback.cancel();
        }
        if let Some(dialer) = self.native.idle_dialer() {
            dialer.new_round();
        } else {
            self.round_pending = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Instant, PolicyConfig, Rounds};

    fn next(rounds: &mut Rounds) -> u128 {
        let line = rounds.pause();
        let due = rounds.resume_at().expect("a pause has an end");
        let wait = due.duration_since(Instant::now()).as_millis();
        assert_eq!(
            line,
            format!("shaar: no usable path, next_attempt_ms={wait}")
        );
        rounds.resumed();
        assert_eq!(rounds.resume_at(), None);
        wait
    }

    #[tokio::test(start_paused = true)]
    async fn the_pause_grows_to_a_minute_and_starts_over_after_a_route_stood() {
        let mut rounds = Rounds::new(PolicyConfig::default());
        let pauses: Vec<u128> = (0..6).map(|_| next(&mut rounds)).collect();
        assert_eq!(pauses, [4_000, 8_000, 16_000, 32_000, 60_000, 60_000]);

        rounds.routed();
        let due = rounds.settle_at().expect("a route is watched");
        assert_eq!(due.duration_since(Instant::now()).as_millis(), 5_000);
        rounds.settled(false);
        assert_eq!(rounds.settle_at(), None);
        assert_eq!(next(&mut rounds), 60_000, "a route that did not stand");

        rounds.routed();
        rounds.settled(true);
        assert_eq!(next(&mut rounds), 4_000);
    }
}
