use super::super::tests::{sessions, tcp_pair};
use crate::{
    identity::{Identity, PeerKey},
    network::admission::budget::{Activation, Budget, BudgetError, ChargeGuard, Registration},
};
use std::{
    sync::{Arc, Barrier, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn setup() -> (Budget, super::super::StreamGate, Registration, Activation) {
    let key = PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes()).unwrap();
    let budget = Budget::new(Some(2)).unwrap();
    let registration = budget.register(*key.as_bytes(), 1).unwrap();
    let activation = registration.activate().unwrap();
    let gate = super::super::StreamGate::new(budget.clone(), &key)
        .with_slow_policy(1, std::num::NonZeroU64::new(100_000).unwrap());
    (budget, gate, registration, activation)
}

async fn wait_charges(budget: &Budget, expected: u32) {
    while budget.total_charges() != u64::from(expected) {
        tokio::task::yield_now().await;
    }
}

/// The charge becomes visible before the admission is classified, so a test that reads the
/// slow counter right after `wait_charges` waits for the counter itself first.
async fn wait_slow(gate: &super::super::StreamGate, expected: usize) {
    while gate.slow_admissions() < expected {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn target_slow_stream_payloads_hard_refusal_and_charge_cleanup() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let (budget, gate, _registration, _activation) = setup();
        let key = *PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes())
            .unwrap()
            .as_bytes();
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let first_payload = vec![0x51; 9000];
        let second_payload = vec![0xa7; 9000];
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (second_held, second_held_rx) = tokio::sync::oneshot::channel();
        let (release_second, release_second_rx) = tokio::sync::oneshot::channel();
        let (release_first, release_first_rx) = tokio::sync::oneshot::channel();
        let target_task = async {
            let (mut first, _) = target.accept().await.unwrap();
            let mut got = vec![0; first_payload.len()];
            first.read_exact(&mut got).await.unwrap();
            assert_eq!(got, first_payload);
            let mut eof = Vec::new();
            first.read_to_end(&mut eof).await.unwrap();
            assert!(eof.is_empty(), "request EOF must precede the target reply");
            let (mut second, _) = target.accept().await.unwrap();
            let mut got = vec![0; second_payload.len()];
            second.read_exact(&mut got).await.unwrap();
            assert_eq!(got, second_payload);
            let mut eof = Vec::new();
            second.read_to_end(&mut eof).await.unwrap();
            assert!(eof.is_empty(), "request EOF must precede the target reply");
            second.write_all(&second_payload).await.unwrap();
            second_held.send(()).unwrap();
            release_second_rx.await.unwrap();
            second.shutdown().await.unwrap();
            drop(second);
            release_first_rx.await.unwrap();
            first.write_all(&first_payload).await.unwrap();
            first.shutdown().await.unwrap();
            drop(first);
        };
        let client_task = async {
            let (mut local_first, bridge_first) = tcp_pair().await;
            let first_forward = connected.forward(bridge_first);
            let first_io = async {
                local_first.write_all(&first_payload).await.unwrap();
                local_first.shutdown().await.unwrap();
                let mut reply = Vec::new();
                local_first.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply.len(), first_payload.len());
                assert_eq!(reply, first_payload);
            };
            let controller = async {
                wait_charges(&budget, 1).await;
                assert_eq!(budget.charges(key), Some(1));
                assert_eq!(
                    gate.slow_admissions(),
                    0,
                    "first admission stays below the soft threshold",
                );
                let (mut local_second, bridge_second) = tcp_pair().await;
                let second_forward = connected.forward(bridge_second);
                let second_io = async {
                    local_second.write_all(&second_payload).await.unwrap();
                    local_second.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    local_second.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply.len(), second_payload.len());
                    assert_eq!(reply, second_payload);
                };
                let second_control = async {
                    wait_charges(&budget, 2).await;
                    assert_eq!(
                        budget.charges(key),
                        Some(2),
                        "second admission overlaps first",
                    );
                    wait_slow(&gate, 1).await;
                    assert_eq!(
                        gate.slow_admissions(),
                        1,
                        "second admission is at or above the soft threshold",
                    );
                    let (mut excess, mut excess_recv) =
                        connected.connection.open_bi().await.unwrap();
                    excess.write_all(&[1]).await.unwrap();
                    let mut status = [0];
                    excess_recv.read_exact(&mut status).await.unwrap();
                    assert_eq!(status, [3]);
                    assert!(excess_recv.read_to_end(16).await.unwrap().is_empty());
                    drop(excess);
                    second_held_rx.await.unwrap();
                    release_second.send(()).unwrap();
                    wait_charges(&budget, 1).await;
                    assert_eq!(
                        budget.charges(key),
                        Some(1),
                        "first charge stays held while the second stream releases",
                    );
                    release_first.send(()).unwrap();
                    wait_charges(&budget, 0).await;
                    assert_eq!(
                        budget.charges(key),
                        Some(0),
                        "first charge drops only after the first stream is released",
                    );
                    assert_eq!(
                        budget.total_charges(),
                        0,
                        "charge cleanup is complete before the join conflates it",
                    );
                };
                let (forward_result, (), ()) =
                    tokio::join!(second_forward, second_io, second_control);
                forward_result.unwrap();
            };
            let (forward_result, (), ()) = tokio::join!(first_forward, first_io, controller);
            forward_result.unwrap();
            // Both client forward futures have returned and the target task has
            // dropped both streams, so stopping here cannot cut an exchange short.
            stop.send(()).unwrap();
        };
        let (report, (), ()) = tokio::join!(
            accepted.serve_gated(gate.clone(), address, async { stopped.await.unwrap() }),
            client_task,
            target_task,
        );
        report.unwrap();
        assert_eq!(budget.charges(key), Some(0));
        assert_eq!(budget.total_charges(), 0);
        assert_eq!(
            gate.slow_admissions(),
            1,
            "exactly the second admission was classified slow",
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn handler_slow_stream_keeps_reverse_response_after_forward_half_close() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (server, client, mut accepted, connected) = sessions().await;
        let (budget, gate, _registration, _activation) = setup();
        let key = *PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes())
            .unwrap()
            .as_bytes();
        let first_payload = vec![0x62; 9000];
        let second_payload = vec![0xb8; 9000];
        let first_handler_payload = first_payload.clone();
        let second_handler_payload = second_payload.clone();
        let (first_read_tx, first_read_rx) = tokio::sync::oneshot::channel();
        let first_read_tx = Arc::new(tokio::sync::Mutex::new(Some(first_read_tx)));
        let release_first = Arc::new(tokio::sync::Semaphore::new(0));
        let release_second = Arc::new(tokio::sync::Semaphore::new(0));
        let handler_release_first = Arc::clone(&release_first);
        let handler_release_second = Arc::clone(&release_second);
        let handler = move |_peer: PeerKey, mut stream: super::super::ServiceStream| {
            let first_payload = first_handler_payload.clone();
            let second_payload = second_handler_payload.clone();
            let first_read_tx = Arc::clone(&first_read_tx);
            let release_first = Arc::clone(&handler_release_first);
            let release_second = Arc::clone(&handler_release_second);
            async move {
                let mut got = vec![0; first_payload.len()];
                stream.read_exact(&mut got).await.unwrap();
                let is_first = got == first_payload;
                assert!(is_first || got == second_payload);
                let mut eof = Vec::new();
                stream.read_to_end(&mut eof).await.unwrap();
                assert!(eof.is_empty(), "request EOF must precede the handler reply");
                if is_first {
                    first_read_tx.lock().await.take().unwrap().send(()).unwrap();
                    release_first.acquire().await.unwrap().forget();
                }
                stream.write_all(&got).await.unwrap();
                stream.shutdown().await.unwrap();
                if !is_first {
                    release_second.acquire().await.unwrap().forget();
                }
            }
        };
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let client_task = async {
            let mut first = connected.open_stream().await.unwrap();
            wait_charges(&budget, 1).await;
            assert_eq!(budget.charges(key), Some(1));
            assert_eq!(
                gate.slow_admissions(),
                0,
                "first admission stays below the soft threshold",
            );
            first.write_all(&first_payload).await.unwrap();
            first.shutdown().await.unwrap();
            first_read_rx.await.unwrap();
            let mut second = connected.open_stream().await.unwrap();
            wait_charges(&budget, 2).await;
            assert_eq!(
                budget.charges(key),
                Some(2),
                "second handler admission overlaps held first",
            );
            wait_slow(&gate, 1).await;
            assert_eq!(
                gate.slow_admissions(),
                1,
                "second admission is at or above the soft threshold",
            );
            second.write_all(&second_payload).await.unwrap();
            second.shutdown().await.unwrap();
            let (mut excess, mut excess_recv) = connected.connection.open_bi().await.unwrap();
            excess.write_all(&[1]).await.unwrap();
            let mut status = [0];
            excess_recv.read_exact(&mut status).await.unwrap();
            assert_eq!(status, [3]);
            assert!(excess_recv.read_to_end(16).await.unwrap().is_empty());
            drop(excess);
            release_second.add_permits(1);
            wait_charges(&budget, 1).await;
            assert_eq!(
                budget.charges(key),
                Some(1),
                "first charge stays held while the second stream releases",
            );
            release_first.add_permits(1);
            let mut second_response = Vec::new();
            second.read_to_end(&mut second_response).await.unwrap();
            assert_eq!(second_response.len(), second_payload.len());
            assert_eq!(second_response, second_payload);
            let mut first_response = Vec::new();
            first.read_to_end(&mut first_response).await.unwrap();
            assert_eq!(first_response.len(), first_payload.len());
            assert_eq!(first_response, first_payload);
            drop(second);
            drop(first);
            wait_charges(&budget, 0).await;
            assert_eq!(budget.charges(key), Some(0));
            assert_eq!(budget.total_charges(), 0);
            stop.send(()).unwrap();
        };
        let (report, ()) = tokio::join!(
            accepted.serve_streams_gated(gate.clone(), handler, async { stopped.await.unwrap() }),
            client_task,
        );
        report.unwrap();
        assert_eq!(budget.charges(key), Some(0));
        assert_eq!(budget.total_charges(), 0);
        assert_eq!(
            gate.slow_admissions(),
            1,
            "exactly the second admission was classified slow",
        );
        tokio::join!(server.close(), client.close());
    })
    .await
    .unwrap();
}

/// One attempt of a concurrent thread: an admitted attempt keeps its charge
/// guard alive, so the quota stays consumed until every thread has finished
/// and the assertions below have run.
enum AttemptOutcome {
    Admitted {
        before: u32,
        quota: u32,
        slow: bool,
        _guard: ChargeGuard,
    },
    Refused(BudgetError),
}

#[test]
fn concurrent_admissions_classify_slow_at_soft_threshold_under_hard_share() {
    let key = PeerKey::from_bytes(Identity::from_seed([71; 32]).public_key_bytes()).unwrap();
    let budget = Budget::new(Some(4)).unwrap();
    let registration = budget.register(*key.as_bytes(), 1).unwrap();
    let _activation = registration.activate().unwrap();
    let gate = Arc::new(
        super::super::StreamGate::new(budget.clone(), &key)
            .with_slow_policy(2, std::num::NonZeroU64::new(1).unwrap()),
    );
    let policy = super::super::SlowPolicy {
        soft_threshold: 2,
        bytes_per_second: std::num::NonZeroU64::new(1).unwrap(),
    };
    let threads = 16usize;
    let barrier = Arc::new(Barrier::new(threads));
    let outcomes = Arc::new(Mutex::new(Vec::<AttemptOutcome>::new()));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let gate = Arc::clone(&gate);
            let barrier = Arc::clone(&barrier);
            let outcomes = Arc::clone(&outcomes);
            std::thread::spawn(move || {
                barrier.wait();
                // A successful charge holds its guard inside the recorded
                // outcome, so the quota stays consumed until all threads have
                // finished and the assertions below have run.
                let outcome = match gate.charge() {
                    Ok((guard, admission)) => AttemptOutcome::Admitted {
                        before: admission.before,
                        quota: admission.quota,
                        slow: gate.slow_of(&policy, &admission).is_some(),
                        _guard: guard,
                    },
                    Err(error) => AttemptOutcome::Refused(error),
                };
                outcomes.lock().unwrap().push(outcome);
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let outcomes = Arc::try_unwrap(outcomes).ok().unwrap();
    let outcomes = outcomes.into_inner().unwrap();
    let mut successes: Vec<(u32, u32, bool)> = outcomes
        .iter()
        .filter_map(|outcome| match outcome {
            AttemptOutcome::Admitted {
                before,
                quota,
                slow,
                _guard: _,
            } => Some((*before, *quota, *slow)),
            AttemptOutcome::Refused(_) => None,
        })
        .collect();
    assert_eq!(
        successes.len(),
        4,
        "exactly the hard share of four concurrent admissions succeeds",
    );
    // Outcomes are pushed in mutex-lock arrival order, not admission
    // linearization order; sort by `before` before deriving slow flags.
    successes.sort_unstable_by_key(|(before, _, _)| *before);
    let befores: Vec<u32> = successes.iter().map(|(before, _, _)| *before).collect();
    assert_eq!(
        befores,
        vec![0, 1, 2, 3],
        "before counts are 0..3 exactly once"
    );
    assert!(
        successes.iter().all(|&(_, quota, _)| quota == 4),
        "every successful admission sees the full hard share as quota",
    );
    let slow_flags: Vec<bool> = successes.iter().map(|(_, _, slow)| *slow).collect();
    assert_eq!(
        slow_flags,
        vec![false, false, true, true],
        "before 0 and 1 are fast, before 2 and 3 are slow at soft threshold 2",
    );
    let refusals = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, AttemptOutcome::Refused(_)))
        .count();
    assert_eq!(
        refusals,
        threads - 4,
        "every attempt beyond the hard share is refused",
    );
    assert!(
        outcomes.iter().all(|outcome| matches!(
            outcome,
            AttemptOutcome::Refused(BudgetError::LimitReached) | AttemptOutcome::Admitted { .. }
        )),
        "refusals are exactly LimitReached",
    );
    // The collected guards are still held here, so the quota was never
    // released between attempts; dropping them now must clean everything up.
    drop(outcomes);
    assert_eq!(budget.total_charges(), 0, "guards release all charges");
}
