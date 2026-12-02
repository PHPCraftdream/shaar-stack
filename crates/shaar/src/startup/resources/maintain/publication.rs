use std::time::Duration;

use iroh_base::TransportAddr;
use tokio::time::Instant;

pub(super) const RETRIES: [Duration; 4] = [
    Duration::from_secs(2),
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

/// Publication decision state. The maintenance loop owns all asynchronous work;
/// this type only records which list is active, waiting, or eligible to retry.
pub(super) struct Publication {
    current: Option<Vec<TransportAddr>>,
    latest: Option<Vec<TransportAddr>>,
    active: bool,
    retry_at: Option<Instant>,
    retry_step: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SnapshotAction {
    Ignored,
    Queued { changed: bool },
    Replace,
}

impl Publication {
    pub(super) fn new(latest: Vec<TransportAddr>) -> Self {
        Self {
            current: None,
            latest: Some(latest),
            active: false,
            retry_at: None,
            retry_step: 0,
        }
    }

    pub(super) fn current(&self) -> Option<&Vec<TransportAddr>> {
        self.current.as_ref()
    }

    pub(super) fn latest(&self) -> Option<&Vec<TransportAddr>> {
        self.latest.as_ref()
    }

    pub(super) fn active(&self) -> bool {
        self.active
    }

    pub(super) fn retry_at(&self) -> Option<Instant> {
        self.retry_at
    }

    pub(super) fn retry_step(&self) -> usize {
        self.retry_step
    }

    /// Begins the waiting list only when no flight or retry pause owns the slot.
    pub(super) fn begin(&mut self) -> Option<Vec<TransportAddr>> {
        if self.active || self.retry_at.is_some() || self.latest.is_none() {
            return None;
        }
        let next = self.latest.take()?;
        self.current = Some(next.clone());
        self.active = true;
        Some(next)
    }

    /// An active flight keeps running; only its newest distinct successor waits.
    /// With no active flight, preserve the loop's replacement/reset behavior.
    pub(super) fn snapshot(&mut self, next: Vec<TransportAddr>) -> SnapshotAction {
        if self.active {
            if self.current.as_ref() == Some(&next) {
                // The newest list is the one in flight: a list that waited is out of date.
                self.latest = None;
                return SnapshotAction::Ignored;
            }
            if self.latest.as_ref() == Some(&next) {
                return SnapshotAction::Ignored;
            }
            self.latest = Some(next);
            return SnapshotAction::Queued { changed: true };
        }

        self.current = None;
        self.latest = Some(next);
        self.retry_at = None;
        self.retry_step = 0;
        SnapshotAction::Replace
    }

    /// Test Submit deliberately retains its old force-replacement seam semantics.
    #[cfg(test)]
    pub(super) fn submit(&mut self, next: Vec<TransportAddr>) {
        self.current = None;
        self.latest = Some(next);
        self.active = false;
        self.retry_at = None;
        self.retry_step = 0;
    }

    pub(super) fn retry_elapsed(&mut self) {
        self.retry_at = None;
    }

    /// Finishes a successful flight and returns the retry count printed for it.
    pub(super) fn succeeded(&mut self) -> usize {
        let retries = self.retry_step;
        self.current = None;
        self.active = false;
        self.retry_step = 0;
        retries
    }

    /// Finishes a failed flight. A newer waiting list wins; otherwise the failed list is
    /// retried after the same bounded, growing pause as before.
    pub(super) fn failed(&mut self, now: Instant) -> (usize, Duration) {
        let retries = self.retry_step;
        let delay = RETRIES[self.retry_step.min(RETRIES.len() - 1)];
        let failed = self.current.take();
        self.active = false;
        if self.latest.is_none() {
            self.latest = failed;
        }
        self.retry_at = Some(now + delay);
        self.retry_step = self.retry_step.saturating_add(1);
        (retries, delay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn list(last_octet: u8) -> Vec<TransportAddr> {
        vec![TransportAddr::Ip(SocketAddr::from((
            Ipv4Addr::new(192, 0, 2, last_octet),
            443,
        )))]
    }

    fn started() -> Publication {
        let mut publication = Publication::new(list(1));
        assert_eq!(publication.begin(), Some(list(1)));
        publication
    }

    #[test]
    fn a_snapshot_during_a_flight_queues_the_new_list_and_keeps_the_flight() {
        let mut publication = started();
        assert_eq!(
            publication.snapshot(list(2)),
            SnapshotAction::Queued { changed: true }
        );
        assert!(publication.active());
        assert_eq!(publication.current(), Some(&list(1)));
        assert_eq!(publication.latest(), Some(&list(2)));
        assert_eq!(publication.retry_at(), None);
    }

    #[test]
    fn a_snapshot_equal_to_the_flight_or_to_the_waiting_list_is_ignored() {
        let mut publication = started();
        assert_eq!(publication.snapshot(list(1)), SnapshotAction::Ignored);
        assert!(publication.active());
        assert_eq!(publication.current(), Some(&list(1)));
        assert_eq!(publication.latest(), None);
        assert_eq!(
            publication.snapshot(list(2)),
            SnapshotAction::Queued { changed: true }
        );
        assert_eq!(publication.snapshot(list(2)), SnapshotAction::Ignored);
        assert_eq!(publication.latest(), Some(&list(2)));
    }

    #[test]
    fn a_snapshot_that_returns_to_the_flight_drops_the_waiting_list() {
        let mut publication = started();
        assert_eq!(
            publication.snapshot(list(2)),
            SnapshotAction::Queued { changed: true }
        );
        assert_eq!(publication.snapshot(list(1)), SnapshotAction::Ignored);
        assert_eq!(publication.latest(), None);
        assert_eq!(publication.current(), Some(&list(1)));
        // The flight ends and nothing stale starts after it.
        assert_eq!(publication.succeeded(), 0);
        assert_eq!(publication.begin(), None);
    }

    #[test]
    fn the_newest_snapshot_replaces_the_waiting_one() {
        let mut publication = started();
        assert_eq!(
            publication.snapshot(list(2)),
            SnapshotAction::Queued { changed: true }
        );
        assert_eq!(
            publication.snapshot(list(3)),
            SnapshotAction::Queued { changed: true }
        );
        assert_eq!(publication.snapshot(list(3)), SnapshotAction::Ignored);
        assert_eq!(publication.latest(), Some(&list(3)));
        assert_eq!(publication.current(), Some(&list(1)));
        assert!(publication.active());
    }

    #[test]
    fn a_failed_flight_keeps_a_newer_waiting_list_and_waits_to_retry() {
        let mut publication = started();
        assert_eq!(
            publication.snapshot(list(2)),
            SnapshotAction::Queued { changed: true }
        );
        let now = Instant::now();
        assert_eq!(publication.failed(now), (0, Duration::from_secs(2)));
        assert!(!publication.active());
        assert_eq!(publication.current(), None);
        assert_eq!(publication.latest(), Some(&list(2)));
        assert_eq!(publication.retry_at(), Some(now + Duration::from_secs(2)));
        assert_eq!(publication.retry_step(), 1);
        assert_eq!(publication.begin(), None);
        publication.retry_elapsed();
        assert_eq!(publication.begin(), Some(list(2)));
    }

    #[test]
    fn a_success_clears_the_flight_and_begins_the_waiting_list_at_once() {
        let mut publication = started();
        assert_eq!(
            publication.snapshot(list(2)),
            SnapshotAction::Queued { changed: true }
        );
        assert_eq!(publication.succeeded(), 0);
        assert!(!publication.active());
        assert_eq!(publication.current(), None);
        assert_eq!(publication.retry_step(), 0);
        assert_eq!(publication.begin(), Some(list(2)));
        assert_eq!(publication.current(), Some(&list(2)));
    }

    #[test]
    fn a_snapshot_with_no_flight_replaces_the_list_and_resets_the_retry() {
        let mut publication = Publication::new(list(1));
        let now = Instant::now();
        assert_eq!(publication.begin(), Some(list(1)));
        publication.failed(now);
        assert_eq!(publication.snapshot(list(2)), SnapshotAction::Replace);
        assert!(!publication.active());
        assert_eq!(publication.current(), None);
        assert_eq!(publication.latest(), Some(&list(2)));
        assert_eq!(publication.retry_at(), None);
        assert_eq!(publication.retry_step(), 0);
        assert_eq!(publication.begin(), Some(list(2)));
    }

    #[test]
    fn the_queued_line_names_a_waiting_list_and_not_a_cut() {
        let mut publication = started();
        let action = publication.snapshot(list(2));
        assert_eq!(action, SnapshotAction::Queued { changed: true });
        assert!(publication.active());
        assert_eq!(publication.current(), Some(&list(1)));
        assert_eq!(publication.latest(), Some(&list(2)));
        let line = crate::network::observe::server_publication_queued(true);
        assert_eq!(line, "shaar-server: record publication queued changed=yes");
        assert!(!line.contains("cut"));
    }

    #[test]
    fn a_failed_flight_with_nothing_waiting_is_retried_with_growing_pauses() {
        let mut publication = started();
        let first = Instant::now();
        assert_eq!(publication.failed(first), (0, Duration::from_secs(2)));
        assert_eq!(publication.latest(), Some(&list(1)));
        assert_eq!(publication.retry_at(), Some(first + Duration::from_secs(2)));
        publication.retry_elapsed();
        assert_eq!(publication.begin(), Some(list(1)));
        let second = first + Duration::from_secs(5);
        assert_eq!(publication.failed(second), (1, Duration::from_secs(10)));
        assert_eq!(
            publication.retry_at(),
            Some(second + Duration::from_secs(10))
        );
        publication.retry_elapsed();
        assert_eq!(publication.begin(), Some(list(1)));
        assert_eq!(publication.succeeded(), 2);
        assert_eq!(publication.retry_step(), 0);
        assert_eq!(publication.retry_at(), None);
        assert!(RETRIES.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(RETRIES[RETRIES.len() - 1], Duration::from_secs(60));
    }
}
