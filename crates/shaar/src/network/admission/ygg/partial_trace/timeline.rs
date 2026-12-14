//! The failure-only timeline of the partial-proxy test.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use super::PartialTrace;

/// Failure-only timeline of a functional positive: the marks (time since the start) and the
/// worst lateness of a 50 ms runtime timer are printed only when the test panics, so that a
/// connection lost to idle time under load names its stall. Holds no waits of its own.
pub(in crate::network::admission::ygg) struct FailureTimeline {
    pub(in crate::network::admission::ygg) start: Instant,
    marks: Vec<(&'static str, Duration)>,
    worst_lag_ms: Arc<AtomicU64>,
    meter: tokio::task::JoinHandle<()>,
    pub(in crate::network::admission::ygg) partial: PartialTrace,
}

impl FailureTimeline {
    pub(in crate::network::admission::ygg) fn start() -> Self {
        let start = Instant::now();
        let worst_lag_ms = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&worst_lag_ms);
        let meter = tokio::spawn(async move {
            loop {
                let due = Instant::now() + Duration::from_millis(50);
                tokio::time::sleep_until(due).await;
                let late = Instant::now().saturating_duration_since(due).as_millis();
                seen.fetch_max(u64::try_from(late).unwrap_or(u64::MAX), Ordering::Relaxed);
            }
        });
        Self {
            start,
            marks: Vec::new(),
            worst_lag_ms,
            meter,
            partial: PartialTrace::new(start),
        }
    }

    pub(in crate::network::admission::ygg) fn mark(&mut self, label: &'static str) {
        self.marks.push((label, self.start.elapsed()));
    }
}

impl Drop for FailureTimeline {
    fn drop(&mut self) {
        self.meter.abort();
        if std::thread::panicking() {
            let partial = self.partial.finish();
            eprintln!(
                "PARTIAL-PROXY-TRACE total={:?} worst_runtime_lag_ms={} marks={:?} {partial}",
                self.start.elapsed(),
                self.worst_lag_ms.load(Ordering::Relaxed),
                self.marks
            );
        }
    }
}
