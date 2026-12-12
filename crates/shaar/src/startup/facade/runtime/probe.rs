//! Test-only bookkeeping and gates for runtime teardown regressions.
//!
//! Counters track real thread starts and role joins; join-helper starts are
//! transient and occur only after role exit.
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::oneshot;

pub(in crate::startup::facade) static SUPERVISOR_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static ROLE_THREAD_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static ROLE_JOINER_THREAD_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static ROLE_JOINS: AtomicUsize = AtomicUsize::new(0);
pub(in crate::startup::facade) static POST_OUTCOME_PANICS: AtomicUsize = AtomicUsize::new(0);
static FORCED_HELPER_FAILURES: Mutex<usize> = Mutex::new(0);
static PANIC_AFTER_OUTCOME: AtomicBool = AtomicBool::new(false);
/// The test gate that parks `spawn` between thread creation and its
/// registration, so a test can let the role thread exit first.
static REGISTER_GATE: Mutex<Option<oneshot::Receiver<()>>> = Mutex::new(None);

/// Counts a real thread start at the plain-thread factory: one supervisor,
/// one role thread per spawn, or one transient join helper per exit.
pub(in crate::startup::facade) fn note_thread_start(name: &str) {
    let counter = match name {
        "shaar-role-supervisor" => &SUPERVISOR_STARTS,
        "shaar-role-join" => &ROLE_JOINER_THREAD_STARTS,
        _ => &ROLE_THREAD_STARTS,
    };
    counter.fetch_add(1, Ordering::SeqCst);
}

/// Counts a real role-thread join, whether performed by a helper or fallback.
pub(in crate::startup::facade) fn note_join() {
    ROLE_JOINS.fetch_add(1, Ordering::SeqCst);
}

/// The next `count` attempts to start a join helper fail, as if the OS refused the thread.
pub(in crate::startup::facade) fn force_helper_spawn_failures(count: usize) {
    *FORCED_HELPER_FAILURES
        .lock()
        .expect("the hook is not poisoned") = count;
}

/// Consumes one forced helper-spawn failure, if any is left.
pub(in crate::startup::facade) fn helper_spawn_forced_to_fail() -> bool {
    let mut left = FORCED_HELPER_FAILURES
        .lock()
        .expect("the hook is not poisoned");
    let forced = *left > 0;
    *left = left.saturating_sub(1);
    forced
}

/// Arms a one-shot panic immediately after a role publishes its outcome.
pub(in crate::startup::facade) fn arm_panic_after_outcome() {
    PANIC_AFTER_OUTCOME.store(true, Ordering::SeqCst);
}

/// Triggers the armed post-outcome panic from the role thread.
pub(in crate::startup::facade) fn panic_after_outcome_if_armed() {
    if PANIC_AFTER_OUTCOME.swap(false, Ordering::SeqCst) {
        POST_OUTCOME_PANICS.fetch_add(1, Ordering::SeqCst);
        panic!("test hook: panic after role outcome");
    }
}

/// Arms the register gate; the next `spawn` parks until it is released.
pub(in crate::startup::facade) fn hold_register_gate(receiver: oneshot::Receiver<()>) {
    REGISTER_GATE
        .lock()
        .expect("the register gate is not poisoned")
        .replace(receiver);
}

/// Parks at the armed register gate, if any; resolves immediately
/// otherwise. The lock is never held across the await.
pub(in crate::startup::facade) async fn await_register_release() {
    let receiver = REGISTER_GATE
        .lock()
        .expect("the register gate is not poisoned")
        .take();
    if let Some(receiver) = receiver {
        let _ = receiver.await;
    }
}
