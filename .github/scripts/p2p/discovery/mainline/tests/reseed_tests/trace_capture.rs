// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Captures the keyed re-seed decisions that a walk traces.

use crate::actor::Actor;

use super::actor;

#[cfg(test)]
#[derive(Default, Debug)]
pub(in crate::actor) struct Decision {
    decision: Option<String>,
    reason: Option<String>,
    round: Option<u64>,
    outcome: Option<String>,
}

#[cfg(test)]
impl tracing::field::Visit for Decision {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "decision" => self.decision = Some(value.to_owned()),
            "reason" => self.reason = Some(value.to_owned()),
            "outcome" => self.outcome = Some(value.to_owned()),
            _ => {}
        }
    }
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "round" {
            self.round = Some(value);
        }
    }
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "decision" {
            self.decision = Some(format!("{value:?}"));
        }
    }
}

#[cfg(test)]
struct Collect(std::sync::Arc<std::sync::Mutex<Vec<Decision>>>);
#[cfg(test)]
impl tracing::Subscriber for Collect {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool { true }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target() != "n0_mainline::resource::overlap" { return; }
        let mut seen = Decision::default();
        event.record(&mut seen);
        self.0.lock().unwrap().push(seen);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[cfg(test)]
pub(in crate::actor) fn decisions_of(run: impl FnOnce()) -> Vec<Decision> {
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Collect(std::sync::Arc::clone(&events)), run);
    std::mem::take(&mut *events.lock().unwrap())
}
#[cfg(test)]
fn decision_rows(events: &[Decision]) -> Vec<(&str, &str, u64)> {
    events.iter().filter_map(|event| {
        let decision = event.decision.as_deref()?;
        let reason = event.reason.as_deref().expect("reason record");
        let round = event.round.expect("round record");
        Some((decision, reason, round))
    }).collect()
}
#[cfg(test)]
pub(in crate::actor) fn assert_reseed_trace(events: &[Decision], expected: &[(&str, &str, u64)]) {
    assert_eq!(decision_rows(events), expected, "{events:?}");
}
#[cfg(test)]
pub(in crate::actor) fn reply_outcomes(events: &[Decision]) -> Vec<&str> {
    events.iter().filter_map(|event| event.outcome.as_deref()).collect()
}
#[cfg(test)]
pub(in crate::actor) fn traced_actor(bootstrap: std::net::SocketAddrV4) -> Actor {
    let mut actor = actor(bootstrap);
    actor.owned_enable_reseed_trace_for_test();
    actor.socket.owned_install_walk_tracker_for_test(crate::resource::WalkTracker::for_test());
    actor
}
