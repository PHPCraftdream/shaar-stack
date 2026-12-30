//! Unit tests of the bounded refusal log: records, drain and coalesced
//! overflow (#963.2). The live-table wiring is exercised by
//! `network::admission::native_path_tests`.

use std::{
    sync::{Arc, mpsc},
    time::Duration,
};

use super::*;
use crate::identity::PeerKey;
use crate::network::admission::policy::Allowlist;

/// One bounded wait per cross-thread handoff: every wait below is a
/// `recv_timeout`, so a regression that hangs a worker fails the test in
/// bounded time instead of hanging the suite.
const COMPLETION_TIMEOUT: Duration = Duration::from_secs(10);

fn key(byte: u8) -> PeerKey {
    PeerKey::of(&crate::identity::Identity::from_seed([byte; 32]))
}

fn race<T: Send + 'static>(jobs: Vec<Box<dyn FnOnce() -> T + Send>>) -> Vec<T> {
    let count = jobs.len();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let mut starts = Vec::with_capacity(count);
    for job in jobs {
        let (start_tx, start_rx) = mpsc::channel();
        starts.push(start_tx);
        let ready = ready_tx.clone();
        let done = done_tx.clone();
        std::thread::spawn(move || {
            ready.send(()).unwrap();
            start_rx.recv_timeout(COMPLETION_TIMEOUT).unwrap();
            done.send(job()).unwrap();
        });
    }
    drop(ready_tx);
    drop(done_tx);
    for _ in 0..count {
        ready_rx.recv_timeout(COMPLETION_TIMEOUT).unwrap();
    }
    for start in starts {
        start.send(()).unwrap();
    }
    (0..count)
        .map(|_| done_rx.recv_timeout(COMPLETION_TIMEOUT).unwrap())
        .collect()
}

#[test]
fn records_absent_keys_and_drains_oldest_first() {
    let (a, b) = (key(7), key(8));
    let log = Arc::new(RefusalLog::new());
    let receiver = RefusalReceiver {
        log: Arc::clone(&log),
    };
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
/// immediately (no overflow, no rewrite of the kept record), a NEW key
/// coalesces into the overflow count, the kept window stays the first 32 in
/// FIFO order, the queue refills after a drain, and the lifetime
/// overflow count survives the drain.
#[test]
fn duplicates_coalesce_and_new_keys_overflow_past_the_bound() {
    let log = Arc::new(RefusalLog::new());
    let receiver = RefusalReceiver {
        log: Arc::clone(&log),
    };
    for byte in 0..32u8 {
        log.record(key(byte));
        log.record(key(byte));
    }
    assert_eq!(receiver.overflow_count(), 0);
    log.records.try_lock().unwrap().queue[0].at_millis = u64::MAX;
    log.record(key(0));
    assert_eq!(receiver.overflow_count(), 0);
    // A new key at a full queue: one coalesced refusal.
    log.record(key(32));
    assert_eq!(receiver.overflow_count(), 1);
    let taken = receiver.take();
    assert_eq!(taken.len(), 32);
    assert_eq!(
        taken[0].at_millis,
        u64::MAX,
        "the drained record kept the sentinel timestamp"
    );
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

/// A record arriving while the records mutex is held takes the `try_lock`
/// path: it must not wait — it coalesces into the overflow count instead,
/// leaving the held queue untouched. Four concurrent FIRST installations all
/// observe the same shared log; then, behind the held mutex, eight recorder
/// threads and one live-table mutation run concurrently through `race` (no
/// spins, joins, sleeps or barriers), the exact overflow is checked while
/// the guard is still held, and the concurrent `allow` is visible in the
/// table before the phase completes.
#[test]
fn recorders_behind_a_held_mutex_coalesce_exactly_while_the_table_mutates() {
    const RECORDERS: usize = 8;
    let allowlist = Allowlist::default();

    let installs: Vec<Box<dyn FnOnce() -> RefusalReceiver + Send>> = (0..4)
        .map(|_| {
            let allowlist = allowlist.clone();
            Box::new(move || allowlist.install_refusal_observer())
                as Box<dyn FnOnce() -> RefusalReceiver + Send>
        })
        .collect();
    let receivers = race(installs);
    let expected = &receivers[0].log;
    for receiver in &receivers {
        assert!(
            Arc::ptr_eq(expected, &receiver.log),
            "every concurrent install saw the same one shared log"
        );
    }
    let receiver = &receivers[0];

    let held = receiver
        .log
        .records
        .try_lock()
        .expect("the records mutex is free before the concurrent phase");

    let mut jobs: Vec<Box<dyn FnOnce() + Send>> = (0..RECORDERS as u8)
        .map(|byte| {
            let allowlist = allowlist.clone();
            Box::new(move || allowlist.record_unlisted(key(200 + byte))) as Box<dyn FnOnce() + Send>
        })
        .collect();
    jobs.push(Box::new({
        let allowlist = allowlist.clone();
        move || {
            allowlist
                .allow(key(100))
                .expect("the concurrent allow succeeded");
            assert!(
                allowlist.contains(&key(100)),
                "the allowed key is in the table before completion"
            );
        }
    }));
    assert_eq!(race(jobs).len(), RECORDERS + 1);

    assert_eq!(
        receiver.overflow_count(),
        RECORDERS as u64,
        "exactly one coalesced refusal per contended recorder"
    );
    assert!(held.queue.is_empty(), "the held queue stays empty");
    drop(held);
    // Installing again after the mutation keeps the same log and its count.
    let again = allowlist.install_refusal_observer();
    assert!(Arc::ptr_eq(&again.log, &receiver.log));
    assert_eq!(again.overflow_count(), RECORDERS as u64);
}

/// The native SDK denial keeps the same peer-visible close in every observer
/// state, including a contended log which must not block admission.
#[tokio::test(flavor = "multi_thread")]
async fn native_denial_peer_outcome_is_unchanged_by_observer_state() {
    use crate::network::ALPN;
    use crate::network::admission::{Endpoint, Limits, NetworkError};
    use iroh::endpoint::{ConnectionError, VarInt};
    use iroh::{EndpointAddr, TransportAddr};

    const DEADLINE: Duration = Duration::from_secs(120);
    let server_id = crate::identity::Identity::generate();
    let allowlist = Allowlist::default();
    let mut server = Endpoint::bind(
        &server_id,
        (std::net::Ipv4Addr::LOCALHOST, 0).into(),
        allowlist.clone(),
        Limits::new(1).unwrap(),
    )
    .await
    .unwrap();

    async fn denied_dial(server: &mut Endpoint) -> PeerKey {
        // The places of refused callers of one source are few: the last one leaves first.
        while server.parked_places() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let identity = crate::identity::Identity::generate();
        let peer_key = PeerKey::of(&identity);
        let client = Endpoint::bind(
            &identity,
            (std::net::Ipv4Addr::LOCALHOST, 0).into(),
            Allowlist::default(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let target = EndpointAddr::from_parts(
            server.id().to_iroh(),
            [TransportAddr::Ip(server.local_addr())],
        );
        let (outbound, denied) = tokio::join!(client.inner.connect(target, ALPN), server.accept());
        assert!(matches!(denied, Err(NetworkError::AccessDenied)));
        let closed = outbound.unwrap().closed().await;
        match closed {
            ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, VarInt::from_u32(1));
                assert!(close.reason.is_empty(), "the denial reason must be empty");
            }
            other => panic!("expected the application denial close, got {other:?}"),
        }
        client.close().await;
        peer_key
    }

    tokio::time::timeout(DEADLINE, async {
        // The first real denial has no installed observer.
        denied_dial(&mut server).await;

        // An installed empty observer records this real denial.
        let receiver = allowlist.install_refusal_observer();
        let first_recorded_key = denied_dial(&mut server).await;
        let recorded = receiver.take();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].key, first_recorded_key);

        let initial_capacity = {
            let records = receiver.log.records.lock().unwrap();
            assert_eq!(records.queue.len(), 0);
            records.queue.capacity()
        };
        let mut retained_keys = Vec::with_capacity(REFUSAL_LOG_LIMIT);
        for _ in 0..REFUSAL_LOG_LIMIT {
            retained_keys.push(denied_dial(&mut server).await);
        }
        assert_eq!(receiver.overflow_count(), 0);
        for _ in 0..3 {
            denied_dial(&mut server).await;
        }
        assert_eq!(receiver.overflow_count(), 3);
        {
            let records = receiver.log.records.lock().unwrap();
            assert_eq!(records.queue.len(), REFUSAL_LOG_LIMIT);
            assert_eq!(records.queue.capacity(), initial_capacity);
        }

        let log = Arc::clone(&receiver.log);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            let held = log.records.try_lock().expect("records mutex is free");
            ready_tx.send(()).unwrap();
            release_rx
                .recv_timeout(COMPLETION_TIMEOUT)
                .expect("test releases the held records mutex");
            drop(held);
        });
        ready_rx.await.expect("records mutex holder is ready");
        denied_dial(&mut server).await;
        assert_eq!(
            receiver.overflow_count(),
            4,
            "the blocked-mutex refusal also coalesces"
        );
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        let retained = receiver.take();
        assert_eq!(retained.len(), REFUSAL_LOG_LIMIT);
        assert_eq!(
            retained.iter().map(|record| record.key).collect::<Vec<_>>(),
            retained_keys
        );
        server.close().await;
    })
    .await
    .expect("bounded native denial observer fixture");
}
