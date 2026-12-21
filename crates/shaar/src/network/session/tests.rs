use iroh::endpoint::ApplicationClose;
use tokio::sync::oneshot;

use super::cleanup::*;
use super::*;

#[test]
fn submit_without_a_role_context_is_rejected() {
    assert!(submit(async {}).is_err());
}

#[test]
fn a_full_queue_hands_the_future_back_to_the_caller() {
    let queue = new_queue();
    let _scope = enter(&queue);
    for _ in 0..MAX_QUEUED {
        assert!(submit(async {}).is_ok());
    }
    assert!(submit(async {}).is_err(), "the bound hands the future back");
    drop(_scope);
    assert!(current().is_none(), "the scope restored the thread");
}

#[tokio::test]
async fn an_entered_scope_restores_the_previous_role_queue() {
    let outer = new_queue();
    let inner = new_queue();
    let (inner_tx, mut inner_rx) = tokio::sync::oneshot::channel::<&'static str>();
    let (outer_tx, mut outer_rx) = tokio::sync::oneshot::channel::<&'static str>();
    let _outer_scope = enter(&outer);
    assert!(submit(async {}).is_ok());
    {
        let _inner_scope = enter(&inner);
        assert!(submit(async {}).is_ok());
        assert!(
            submit(async move {
                let _ = inner_tx.send("inner");
            })
            .is_ok()
        );
    }
    // The outer role's queue is active again, untouched by the inner
    // scope: two interleaved roles never share one TLS slot. Each
    // queue's own drain runs only its own closes, proven by receipts.
    assert!(submit(async {}).is_ok());
    assert!(
        submit(async move {
            let _ = outer_tx.send("outer");
        })
        .is_ok()
    );
    drain_and_quiesce(inner.clone()).await;
    drain_and_quiesce(outer).await;
    assert_eq!(inner_rx.try_recv(), Ok("inner"));
    assert_eq!(outer_rx.try_recv(), Ok("outer"));
}

#[tokio::test]
async fn a_quiescence_wait_releases_exactly_when_the_last_lease_drops() {
    use std::task::Poll;

    let queue = new_queue();
    let lease = acquire_lease(Some(&queue));

    // The spawned waiter registers its quiescence waiter on its very
    // first poll — that registration is synchronous and happens under
    // the queue lock BEFORE the await point. It signals both a
    // registration receipt (after the first poll) and a completion
    // receipt (after quiesce resolves). Waiting on the registration
    // receipt — never on time — makes the ordering deterministic:
    // once the receipt has arrived, the queue provably holds the
    // waiter, and quiesce cannot have completed because the waiter is
    // only released inside `ActivityLease::drop`, on the last lease
    // drop.
    // A oneshot receiver has no non-consuming peek, so the
    // nonblocking proof uses a `done` flag set immediately before
    // the completion send: reading it after the registration
    // rendezvous is a time-free check that quiesce has not yet
    // resolved, while the awaited receipt below still proves the
    // last lease drop wakes the waiter.
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_for_waiter = done.clone();
    let (registered_tx, registered_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let queue_for_waiter = queue.clone();
    let wait = tokio::spawn(async move {
        let mut quiesce = Box::pin(quiesce(&queue_for_waiter));
        let first_poll = {
            let waker = futures::task::noop_waker_ref();
            let mut cx = std::task::Context::from_waker(waker);
            quiesce.as_mut().poll(&mut cx)
        };
        // With the lease still held, the first poll must not resolve:
        // a mutation making quiesce return while wrapped work is live
        // fails exactly here.
        assert!(
            matches!(first_poll, Poll::Pending),
            "quiesce must stay pending while a lease is live"
        );
        let _ = registered_tx.send(());
        quiesce.await;
        done_for_waiter.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = done_tx.send(());
    });

    // Deterministic rendezvous: the waiter has registered while the
    // lease is still held.
    registered_rx
        .await
        .expect("the waiter registered its quiescence wait");
    // No timing oracle: by construction above, the queue still holds
    // the lease and the waiter, so completion here would mean quiesce
    // resolved before the last lease drop.
    assert!(
        !done.load(std::sync::atomic::Ordering::SeqCst),
        "quiesce must not complete before the last lease drop"
    );

    // The intentionally cancelled quiescence wait stays meaningful:
    // poll it once so its registration actually happens (like the
    // spawned waiter's), assert it is pending while the lease is live,
    // then drop it — a cancelled wait leaves only a stale receipt in
    // the waiter list, and the next release drains exactly the
    // registered set.
    let queue_for_cancelled = queue.clone();
    let mut cancelled = Box::pin(async move { quiesce(&queue_for_cancelled).await });
    let cancelled_poll = {
        let waker = futures::task::noop_waker_ref();
        let mut cx = std::task::Context::from_waker(waker);
        cancelled.as_mut().poll(&mut cx)
    };
    assert!(
        matches!(cancelled_poll, Poll::Pending),
        "the cancelled wait registers and stays pending while the lease is live"
    );
    drop(cancelled);

    // Drop the last lease; the registered waiter must be woken.
    drop(lease);
    // Liveness bound only: a mutation that removes the last-lease wake
    // makes this hang and the timeout fail, while the ordering
    // assertions above remain time-free.
    tokio::time::timeout(std::time::Duration::from_secs(5), done_rx)
        .await
        .expect("the last lease drop wakes the registered waiter")
        .expect("the completion receipt arrives");
    wait.await.expect("the waiter task completes");
}

#[tokio::test]
async fn quiesce_resolves_immediately_when_no_wrapped_work_is_live() {
    let queue = new_queue();
    tokio::time::timeout(std::time::Duration::from_secs(1), quiesce(&queue))
        .await
        .expect("an already-quiet queue resolves without waiting");
    // An inert lease (a context without a role queue) counts nothing;
    // dropping it must not touch this queue's own activity count.
    let inert = acquire_lease(None);
    drop(inert);
}

#[test]
fn an_open_connection_is_paths_gone_and_each_close_reason_has_its_own_token() {
    assert_eq!(loss_token(None), "paths-gone");
    let application = ConnectionError::ApplicationClosed(ApplicationClose {
        error_code: VarInt::from_u32(0),
        reason: "".into(),
    });
    assert_eq!(loss_token(Some(&application)), "peer-closed");
    assert_eq!(loss_token(Some(&ConnectionError::TimedOut)), "timed-out");
    assert_eq!(loss_token(Some(&ConnectionError::Reset)), "reset");
    assert_eq!(loss_token(Some(&ConnectionError::LocallyClosed)), "local");
    assert_eq!(loss_token(Some(&ConnectionError::VersionMismatch)), "other");
}
