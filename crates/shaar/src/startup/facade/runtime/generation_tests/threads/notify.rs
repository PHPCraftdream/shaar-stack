//! GEN-NOTIFY-UNLOCK-1 regression: the shared generation publishes its
//! lifecycle phases only AFTER the process-wide lock is released.
//!
//! Both scenarios run in dedicated child processes (marker +
//! `run_child`, the existing harness) because they drive the
//! process-wide generation. Unlike the parent module's scenarios, these
//! children DO pin the private test layout, exactly like the
//! `generation_tests` lifecycle children.

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::super::{bounded, marker, run_child, spawn, waiter_ready};
use crate::startup::facade::runtime::generation::Phase;
use crate::startup::facade::runtime::generation::{
    current_generation_id_for_test, generation_lock_is_free_for_test, state_rx,
};
use crate::startup::facade::runtime::probe;

const NOTIFY_WAKE_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::notify::",
    "wakes_observe_the_generation_lock_free_child",
);
const NOTIFY_LATEST_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::notify::",
    "poll_after_both_changes_sees_the_latest_phase_child",
);

/// A counting `std::task::Wake` waker: every wake records whether the
/// process-wide generation lock was FREE at that exact moment.
struct LockProbe {
    wakes: AtomicUsize,
    saw_locked: AtomicBool,
}

impl LockProbe {
    fn new() -> Self {
        Self {
            wakes: AtomicUsize::new(0),
            saw_locked: AtomicBool::new(false),
        }
    }
}

impl Wake for LockProbe {
    fn wake(self: Arc<Self>) {
        Wake::wake_by_ref(Arc::clone(&self));
    }
    fn wake_by_ref(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        if !generation_lock_is_free_for_test() {
            self.saw_locked.store(true, Ordering::SeqCst);
        }
    }
}

#[test]
fn wakes_observe_the_generation_lock_free() {
    run_child(NOTIFY_WAKE_CHILD, "notify-wake");
}

#[test]
fn poll_after_both_changes_sees_the_latest_phase() {
    run_child(NOTIFY_LATEST_CHILD, "notify-latest");
}

/// Child scenario: a receiver subscribed through the real `state_rx()`
/// and parked with the counting waker is woken by a real role start's
/// phase publications, and EVERY wake finds the generation lock free.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn wakes_observe_the_generation_lock_free_child() {
    marker("notify-wake");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    let mut rx = state_rx();
    let lock_probe = Arc::new(LockProbe::new());
    let waker = Waker::from(Arc::clone(&lock_probe));
    let mut cx = Context::from_waker(&waker);
    // Baseline: a fresh receiver parks; nothing changed since it
    // subscribed.
    let mut changed = pin!(rx.changed());
    assert!(
        matches!(Future::poll(changed.as_mut(), &mut cx), Poll::Pending),
        "a fresh receiver parks until the first publication"
    );
    // ONE real phase change source: a full role start publishes, in this
    // order and before `spawn` resolves (its boot message is sent after
    // `mark_announced`), the admission version (the host start and the
    // reservation share one critical section and coalesce into one
    // `Starting`) and then the boot-announced `Running` version.
    let mut running = spawn("gen-notify-wake", None, waiter_ready())
        .await
        .expect("the role starts");
    // Bounded, sleep-free drive until the publication is observed.
    let mut polls = 0;
    loop {
        polls += 1;
        assert!(polls <= 8, "the role-start publication never arrived");
        match Future::poll(changed.as_mut(), &mut cx) {
            Poll::Ready(result) => {
                result.expect("the state sender is alive");
                break;
            }
            Poll::Pending => {
                tokio::task::yield_now().await;
            }
        }
    }
    // ORACLE: a watch wake consumes the receiver's registration; the probe waker is not
    // re-polled between the two publications (the first poll happens after `spawn`
    // resolved), so only the first publication wakes it: exactly one wake.
    assert_eq!(
        lock_probe.wakes.load(Ordering::SeqCst),
        1,
        "one wake: the first publication consumed the registration"
    );
    assert!(
        !lock_probe.saw_locked.load(Ordering::SeqCst),
        "every waker call found the process-wide generation lock FREE"
    );
    running.request_stop();
    bounded("the role joins", running.wait())
        .await
        .expect("the role ends");
}

/// Child scenario: after the quick phase changes of one role start
/// (`Starting` then `Running`), a receiver that polls sees the NEWER
/// phase, and never an older phase after a newer one.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn poll_after_both_changes_sees_the_latest_phase_child() {
    marker("notify-latest");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    let mut rx = state_rx();
    let mut running = spawn("gen-notify-latest", None, waiter_ready())
        .await
        .expect("the role starts");
    let waker = Waker::from(Arc::new(LockProbe::new()));
    let mut cx = Context::from_waker(&waker);
    let mut seen_running = false;
    let mut rounds = 0;
    loop {
        rounds += 1;
        assert!(rounds <= 8, "the Running publication never arrived");
        let mut changed = pin!(rx.changed());
        match Future::poll(changed.as_mut(), &mut cx) {
            Poll::Pending => {
                drop(changed);
                tokio::task::yield_now().await;
            }
            Poll::Ready(result) => {
                drop(changed);
                result.expect("the state sender is alive");
                let snapshot = rx.borrow_and_update();
                assert_eq!(
                    snapshot.generation_id,
                    current_generation_id_for_test(),
                    "every observed version belongs to the CURRENT generation"
                );
                match snapshot.phase {
                    Phase::Starting if !seen_running => {}
                    Phase::Starting => {
                        panic!("an older Starting phase arrived after Running")
                    }
                    Phase::Running => {
                        seen_running = true;
                        break;
                    }
                    phase => panic!("an unexpected lifecycle phase: {phase:?}"),
                }
            }
        }
    }
    assert!(
        seen_running,
        "the receiver ended on the latest Running phase"
    );
    running.request_stop();
    bounded("the role joins", running.wait())
        .await
        .expect("the role ends");
}
