//! Unit tests of the bounded refusal log: records, drain and coalesced
//! overflow (#963.2). The live-table wiring is exercised by
//! `network::admission::native_path_tests`.

use std::sync::Arc;

use super::*;
use crate::identity::PeerKey;
use crate::network::admission::policy::Allowlist;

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

/// Over the literal bound of 32, a duplicate of a kept key returns
/// immediately (no overflow), a NEW key coalesces into the overflow count,
/// the kept window stays the first 32 in FIFO order, the queue refills
/// after a drain, and the lifetime
/// overflow count survives the drain.
#[test]
fn duplicates_coalesce_and_new_keys_overflow_past_the_bound() {
    let log = Arc::new(RefusalLog::new());
    let receiver = receiver_of(&log);
    for byte in 0..32u8 {
        log.record(key(byte));
        log.record(key(byte));
    }
    assert_eq!(receiver.overflow_count(), 0);
    // A duplicate of a kept key at a full queue: still zero.
    log.record(key(0));
    assert_eq!(receiver.overflow_count(), 0);
    // A new key at a full queue: one coalesced refusal.
    log.record(key(32));
    assert_eq!(receiver.overflow_count(), 1);
    let taken = receiver.take();
    assert_eq!(taken.len(), 32);
    for (index, record) in taken.iter().enumerate() {
        assert_eq!(record.key, key(index as u8), "FIFO order at {index}");
    }
    // The same key again after the drain: the count remains 1.
    log.record(key(32));
    assert_eq!(receiver.overflow_count(), 1);
    // The drained queue refills with new keys.
    assert_eq!(receiver.take()[0].key, key(32));
    for byte in 33..65u8 {
        log.record(key(byte));
    }
    let refilled = receiver.take();
    assert_eq!(refilled.len(), 32);
    assert_eq!(
        refilled[0].key,
        key(33),
        "the refill starts after the drain"
    );
    assert_eq!(refilled[31].key, key(64));
    assert_eq!(receiver.overflow_count(), 1);
}

/// A record arriving while the records mutex is held takes the try_lock
/// path: it must not wait — it coalesces into the overflow count instead,
/// leaving the held queue untouched, and repeated installation over the
/// mutated table still shares that one log and its count.
#[test]
fn recording_behind_a_held_mutex_counts_overflow_without_waiting() {
    let allowlist = Allowlist::default();
    let receiver = allowlist.install_refusal_observer();
    let held = receiver.log.records.lock().unwrap();
    allowlist.record_unlisted(key(1));
    assert_eq!(receiver.overflow_count(), 1);
    assert!(held.queue.is_empty(), "the held queue stays empty");
    allowlist.allow(key(2)).expect("allow a second key");
    drop(held);
    let again = allowlist.install_refusal_observer();
    assert!(
        Arc::ptr_eq(&receiver.log, &again.log),
        "a repeated install returns the same log"
    );
    assert_eq!(again.overflow_count(), 1, "the shared count survives");
    assert!(receiver.take().is_empty(), "nothing was enqueued");
}
