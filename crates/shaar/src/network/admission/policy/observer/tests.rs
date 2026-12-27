//! Unit tests of the bounded refusal log: records, drain and coalesced
//! overflow (#963.2). The live-table wiring is exercised by
//! `network::admission::native_path_tests`.

use std::sync::Arc;

use super::*;
use crate::identity::PeerKey;

fn key(byte: u8) -> PeerKey {
    PeerKey::of(&crate::identity::Identity::from_seed([byte; 32]))
}

fn receiver_of(log: &Arc<RefusalLog>) -> RefusalReceiver {
    RefusalReceiver {
        log: Arc::clone(log),
    }
}

#[test]
fn records_absent_keys_and_drains_oldest_first() {
    let (a, b) = (key(7), key(8));
    let log = Arc::new(RefusalLog::new());
    let receiver = receiver_of(&log);
    assert!(receiver.take().is_empty());
    assert_eq!(receiver.overflow_count(), 0);
    log.record(a);
    log.record(b);
    let taken = receiver.take();
    assert_eq!(taken.len(), 2);
    assert_eq!(taken[0].key, a);
    assert_eq!(taken[1].key, b);
    assert!(
        taken[0].at_millis > 0,
        "the record carries a local timestamp"
    );
    assert!(receiver.take().is_empty(), "take drains the queue");
    assert_eq!(receiver.overflow_count(), 0);
}

#[test]
fn a_full_queue_keeps_its_first_records_and_counts_the_rest() {
    let log = Arc::new(RefusalLog::new());
    let receiver = receiver_of(&log);
    for index in 0..REFUSAL_LOG_LIMIT {
        log.record(key(index as u8));
    }
    assert_eq!(receiver.overflow_count(), 0);
    for _ in 0..3 {
        log.record(key(0xFF));
    }
    assert_eq!(receiver.overflow_count(), 3);
    let taken = receiver.take();
    assert_eq!(taken.len(), REFUSAL_LOG_LIMIT);
    assert_eq!(taken[0].key, key(0), "the first record stays");
    assert!(
        taken.iter().all(|record| record.key != key(0xFF)),
        "a full log does not replace records"
    );
    // Draining does not reset the lifetime overflow count.
    log.record(key(1));
    assert_eq!(receiver.take().len(), 1);
    assert_eq!(receiver.overflow_count(), 3);
}

#[test]
fn records_stay_bounded_after_drain_refills() {
    let log = Arc::new(RefusalLog::new());
    let receiver = receiver_of(&log);
    for index in 0..REFUSAL_LOG_LIMIT {
        log.record(key(index as u8));
    }
    assert_eq!(receiver.take().len(), REFUSAL_LOG_LIMIT);
    for index in 0..REFUSAL_LOG_LIMIT {
        log.record(key(index as u8));
    }
    assert_eq!(receiver.take().len(), REFUSAL_LOG_LIMIT);
    assert_eq!(receiver.overflow_count(), 0);
}
