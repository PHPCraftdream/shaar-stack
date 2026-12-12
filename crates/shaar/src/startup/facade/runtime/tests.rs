//! Deterministic role-thread reaping and cancellation regressions.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::{JoinResult, Ready, Running, Stop, spawn};
use crate::network::observe::{self, SinkContext, SinkHandle};
use crate::startup::facade::SdkError;

const WAIT: Duration = Duration::from_secs(15);

/// Set in the destructor of a thread-local of the role thread, which runs
/// only when that OS thread itself ends.
struct ThreadEnd(Arc<AtomicBool>);

impl Drop for ThreadEnd {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

thread_local! {
    static ROLE_THREAD_END: RefCell<Option<ThreadEnd>> = const { RefCell::new(None) };
}

/// Polls one `wait` future once and drops it: a cancellation at that point.
fn poll_wait_once_and_drop<R>(running: &mut Running<R>) -> Poll<Result<(), SdkError>> {
    let mut wait = Box::pin(running.wait());
    let polled = wait.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    drop(wait);
    polled
}

/// Cancelling `wait` after the outcome was received and while the role
/// thread is still alive keeps both: the next `wait` returns the original
/// outcome, and only after the role thread has ended.
#[tokio::test]
async fn cancelled_wait_retains_outcome_until_submitted_blocking_work_exits() {
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let trait_arc: Arc<dyn crate::network::observe::LogSink> = {
        let calls = Arc::clone(&calls);
        Arc::new(move |line: &str| {
            assert_eq!(line, "blocking-after-release");
            calls.fetch_add(1, Ordering::SeqCst);
        })
    };
    let handle = SinkHandle::shared(Arc::clone(&trait_arc));
    let thread_ended = Arc::new(AtomicBool::new(false));
    let end_flag = Arc::clone(&thread_ended);
    let mut running = spawn(
        "join-resume-test",
        Some(handle),
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ROLE_THREAD_END.with(|slot| *slot.borrow_mut() = Some(ThreadEnd(end_flag)));
            let context = SinkContext::capture();
            let blocking_context = context.clone();
            let blocking = tokio::task::spawn_blocking(blocking_context.wrap_blocking(move || {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                observe::emit_str("blocking-after-release");
            }));
            drop(blocking);
            started_rx.await.expect("blocking closure starts");
            ready.announce(Ok(()));
            Err(SdkError::Setup("distinctive role outcome"))
        },
    )
    .await
    .expect("the role starts");

    assert!(
        tokio::time::timeout(WAIT, running.receive_outcome())
            .await
            .expect("role outcome arrives before runtime teardown")
    );
    assert!(poll_wait_once_and_drop(&mut running).is_pending());
    assert!(
        running.outcome.is_some(),
        "outcome survives waiter cancellation"
    );
    assert!(!thread_ended.load(Ordering::SeqCst));

    let mut resumed = Box::pin(running.wait());
    assert!(
        resumed
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );

    // While A's submitted closure still blocks on the gate, role B must start,
    // deliver through its own sink and join completely.
    let b_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let b_sink_calls = Arc::clone(&b_calls);
    let mut b_running = spawn(
        "join-resume-peer",
        Some(SinkHandle::new(move |line: &str| {
            assert_eq!(line, "B:delivered");
            b_sink_calls.fetch_add(1, Ordering::SeqCst);
        })),
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            let context = SinkContext::capture();
            let b_context = context.clone();
            let job = tokio::task::spawn_blocking(b_context.wrap_blocking(|| {
                observe::emit_str("B:delivered");
            }));
            job.await.expect("B blocking closure joins");
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("role B starts");
    // B's role future ends only after its stop request, so stop it first.
    b_running.request_stop();
    assert!(
        tokio::time::timeout(WAIT, b_running.receive_outcome())
            .await
            .expect("B outcome arrives while A's closure still blocks")
    );
    assert_eq!(
        b_calls.load(Ordering::SeqCst),
        1,
        "B sink callback observed while A blocks"
    );
    assert!(
        resumed
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "A's joined wait stays pending until A's closure exits"
    );
    assert!(
        tokio::time::timeout(WAIT, b_running.wait())
            .await
            .expect("B joins cleanly")
            .is_ok()
    );

    release_tx.send(()).expect("submitted closure gate opens");
    let outcome = tokio::time::timeout(WAIT, resumed)
        .await
        .expect("joined wait completes after blocking closure exits");
    assert!(
        matches!(&outcome, Err(SdkError::Setup(text)) if text.contains("distinctive")),
        "the original role outcome is retained: {outcome:?}"
    );
    assert!(thread_ended.load(Ordering::SeqCst), "role thread has ended");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "blocking callback completed once"
    );
    assert!(matches!(running.wait().await, Err(SdkError::Closed)));
    drop(running);
    assert_eq!(
        Arc::strong_count(&trait_arc),
        1,
        "joined role released its sink"
    );
    observe::install_sink(None);
    observe::emit_str("after-role-join");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "no callback follows joined wait"
    );
}

/// A role thread that unwinds after it is up ends without an outcome: the
/// handle must refuse connections from then on, with no stop requested and
/// no `wait` called.
#[tokio::test]
async fn a_role_that_unwinds_after_ready_counts_as_ended() {
    let mut running = spawn(
        "unwind-test",
        None,
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            if ready.announced() {
                panic!("the role unwinds");
            }
            Ok(())
        },
    )
    .await
    .expect("the role starts");
    let joined = running.joining.as_mut().expect("the join is pending");
    let joined = tokio::time::timeout(WAIT, joined)
        .await
        .expect("the helper joins the role thread")
        .expect("the helper reports the join result");
    assert_eq!(
        joined,
        JoinResult::Panicked,
        "the join captures the role panic"
    );
    assert!(running.stopping(), "an unwound role counts as ended");
}

/// Cancelling `wait` while the role still runs loses nothing either.
#[tokio::test]
async fn a_wait_cancelled_while_the_role_runs_resumes_after_request_stop() {
    let mut running = spawn(
        "join-resume-running",
        None,
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("the role starts");
    assert!(poll_wait_once_and_drop(&mut running).is_pending());
    running.request_stop();
    running.request_stop();
    let outcome = tokio::time::timeout(WAIT, running.wait())
        .await
        .expect("the resumed wait finishes");
    assert!(outcome.is_ok(), "the role ended cleanly: {outcome:?}");
    assert!(matches!(running.wait().await, Err(SdkError::Closed)));
}

/// A panic in the synchronous `build` closure — after it has already queued a
/// cleanup future on the role facility — must still drain that queue before
/// the panic resumes, exactly like an unwind after the role is up.
#[tokio::test]
async fn a_panic_in_build_still_drains_queued_cleanup() {
    let drained = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&drained);
    let result = spawn(
        "build-panic-drain",
        None,
        move |_stop: Stop, _ready: Ready<()>| {
            let flag = Arc::clone(&flag);
            crate::network::cleanup::submit(async move {
                flag.store(true, Ordering::SeqCst);
            })
            .unwrap_or_else(|_| panic!("the role facility is installed when build runs"));
            panic!("the build closure unwinds after queueing");
            #[allow(unreachable_code)]
            async {
                Err::<(), SdkError>(SdkError::Closed)
            }
        },
    )
    .await;
    assert!(
        matches!(result, Err(SdkError::Closed)),
        "a panicking build never announces a boot: {result:?}"
    );
    assert!(
        drained.load(Ordering::SeqCst),
        "the queued close ran during the drain before the panic resumed"
    );
}
