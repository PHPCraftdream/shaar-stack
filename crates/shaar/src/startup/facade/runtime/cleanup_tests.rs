//! Cleanup-drain and per-context sink isolation regressions for role runtimes.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::ThreadId;
use std::time::Duration;

use tokio::sync::oneshot;

use super::{JoinResult, Ready, Stop, spawn};
use crate::identity::Identity;
use crate::native_discovery::runtime::owner::{LoopbackPeer, RuntimeOwner};
use crate::network::observe::{self, SinkContext, SinkHandle};
use crate::startup::facade::SdkError;

const WAIT: Duration = Duration::from_secs(15);

#[tokio::test]
async fn a_role_panic_still_drains_the_queued_cleanup_before_the_join_reports() {
    // The queued close future reports being picked up by the drain, then waits
    // on a gate the test holds; the drain (and therefore the role thread) cannot
    // finish until the test releases it, making the ordering below exact.
    let (queued_tx, queued_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let (completed_tx, completed_rx) = oneshot::channel::<()>();
    let mut running = spawn(
        "panic-cleanup-drain-test",
        None,
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            assert!(
                crate::network::cleanup::submit(async move {
                    let _ = queued_tx.send(());
                    let _ = release_rx.await;
                    let _ = completed_tx.send(());
                })
                .is_ok(),
                "the role thread has the cleanup queue installed"
            );
            panic!("the role unwinds after queueing a close future");
        },
    )
    .await
    .expect("the role starts");
    assert!(
        tokio::time::timeout(WAIT, queued_rx)
            .await
            .expect("the drain starts despite the role panic")
            .is_ok(),
        "the queued close future is polled by the drain"
    );
    // The drain holds the role thread: the join cannot be reported yet.
    let joined = running.joining.as_mut().expect("the join is pending");
    let mut joined = Box::pin(tokio::time::timeout(WAIT, &mut *joined));
    assert!(
        joined
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "the join stays pending while the drain runs the cleanup"
    );
    drop(joined);
    release_tx
        .send(())
        .expect("the drain gate opens after the panic was caught");
    tokio::time::timeout(WAIT, completed_rx)
        .await
        .expect("the cleanup future completes during the panic-path drain");
    let joined = running.joining.as_mut().expect("the join is still pending");
    let joined = tokio::time::timeout(WAIT, joined)
        .await
        .expect("the helper joins the role thread")
        .expect("the helper reports the join result");
    assert_eq!(joined, JoinResult::Panicked);
    assert!(running.stopping());
}

fn sink_into(lines: &Arc<Mutex<Vec<String>>>) -> SinkHandle {
    let lines = Arc::clone(lines);
    SinkHandle::new(move |line: &str| {
        lines
            .lock()
            .expect("the sink line lock")
            .push(line.to_owned());
    })
}

fn snapshot_of(lines: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    lines.lock().expect("the sink line lock").clone()
}

/// A future that never resolves and emits one line when it is destroyed.
struct EmitOnDrop(&'static str);

impl Future for EmitOnDrop {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

impl Drop for EmitOnDrop {
    fn drop(&mut self) {
        observe::emit_str(self.0);
    }
}

#[tokio::test]
async fn a_cancelled_wrapped_future_drops_within_its_own_captured_context() {
    let a = Arc::new(Mutex::new(Vec::new()));
    let b = Arc::new(Mutex::new(Vec::new()));
    let context_a = SinkContext::from_sink(sink_into(&a));
    let context_b = SinkContext::from_sink(sink_into(&b));
    let (held_tx, held_rx) = oneshot::channel();
    let task = tokio::spawn(context_b.wrap(async move {
        // The wrapped future belongs to A; it is created, held, and destroyed
        // while B's poll guard owns the thread's sink.
        let wrapped = context_a.wrap(EmitOnDrop("A:from-drop"));
        let _ = held_tx.send(());
        let _ = held_rx.await;
        drop(wrapped);
        observe::emit_str("B:after-drop");
    }));
    task.await.expect("the outer task completes");
    assert_eq!(snapshot_of(&a), ["A:from-drop"]);
    assert_eq!(snapshot_of(&b), ["B:after-drop"]);
}

#[test]
fn one_shared_multithread_runtime_reuses_worker_and_blocking_threads() {
    let a = Arc::new(Mutex::new(Vec::new()));
    let b = Arc::new(Mutex::new(Vec::new()));
    let context_a = SinkContext::from_sink(sink_into(&a));
    let context_b = SinkContext::from_sink(sink_into(&b));
    let worker_a = Arc::new(Mutex::new(None::<ThreadId>));
    let worker_b = Arc::new(Mutex::new(None::<ThreadId>));
    let blocking_a = Arc::new(Mutex::new(None::<ThreadId>));
    let blocking_b = Arc::new(Mutex::new(None::<ThreadId>));
    let (actor_done_tx, actor_done_rx) = oneshot::channel();
    // Forced-reuse receipts: A's blocking closure signals entry and holds the
    // only blocking slot on a sync gate; B queues behind the held slot before
    // A is released, so B's ThreadId proves actual reuse, not an idle race.
    let (a_entered_tx, a_entered_rx) = oneshot::channel();
    let (a_release_tx, a_release_rx) = std::sync::mpsc::channel::<()>();
    let (b_submitted_tx, b_submitted_rx) = oneshot::channel();

    // One multi-thread runtime with a single known worker; every role context
    // below is proven to run on that same worker, and both blocking closures
    // run sequentially, so a reused ThreadId proves actual thread reuse.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(1)
        .on_thread_start({
            let context = context_a.clone();
            move || context.install()
        })
        .enable_all()
        .build()
        .expect("the shared runtime starts");

    let task_worker_a = Arc::clone(&worker_a);
    let task_blocking_a = Arc::clone(&blocking_a);
    let task_context_a = context_a.clone();
    let task_a = runtime.spawn(context_a.wrap(async move {
        // The actor-origin DHT marker of role A, driven by handshake (no sleep).
        let mut peer = LoopbackPeer::bind().await;
        let SocketAddr::V4(bootstrap) = peer.address else {
            panic!("the actor fixture uses IPv4 loopback");
        };
        let mut owner = RuntimeOwner::start_scoped_test(
            Identity::from_seed([0x81; 32]),
            "127.0.0.1:0".parse().expect("loopback bind"),
            &[bootstrap],
        )
        .expect("the DHT actor starts");
        let target_identity = Identity::from_seed([0x91; 32]);
        let target = iroh_base::EndpointId::from_bytes(&target_identity.public_key_bytes())
            .expect("target key");
        let query = async {
            let (source, transaction) = peer
                .capture_get(n0_mainline::MutableItem::target_from_key(
                    target.as_bytes(),
                    None,
                ))
                .await;
            peer.reply_empty_get(source, &transaction).await;
        };
        let resolution = owner.resolve_until(target, tokio::time::Instant::now() + WAIT);
        let (resolved, ()) = tokio::join!(resolution, query);
        assert!(crate::native_discovery::runtime::owner::is_cache_miss(
            &resolved
        ));
        owner.close().await.expect("the actor owner joins");
        *task_worker_a.lock().expect("the worker id lock") = Some(std::thread::current().id());
        observe::emit_str("A:worker");
        let job = tokio::task::spawn_blocking(task_context_a.wrap_blocking(move || {
            // Hold the single blocking slot until B has queued behind it.
            *task_blocking_a.lock().expect("the blocking id lock") =
                Some(std::thread::current().id());
            a_entered_tx
                .send(())
                .expect("the entry receipt is still expected");
            let _ = a_release_rx.recv();
            observe::emit_str("A:blocking");
        }));
        // A's submission receipt: `spawn_blocking` has returned and A's entry
        // receipt (checked below before the release) proves the slot is held.
        let _ = actor_done_tx.send(());
        job.await.expect("A's blocking closure joins");
    }));

    let task_worker_b = Arc::clone(&worker_b);
    let task_blocking_b = Arc::clone(&blocking_b);
    let task_context_b = context_b.clone();
    let task_b = runtime.spawn(context_b.wrap(async move {
        // B starts only after A's blocking closure has signaled entry into the
        // single blocking slot and A's task has submitted B's queueing proof;
        // B's own `spawn_blocking` is issued below, after that receipt.
        let _ = actor_done_rx.await;
        *task_worker_b.lock().expect("the worker id lock") = Some(std::thread::current().id());
        observe::emit_str("B:worker");
        let job = tokio::task::spawn_blocking(task_context_b.wrap_blocking(move || {
            *task_blocking_b.lock().expect("the blocking id lock") =
                Some(std::thread::current().id());
            observe::emit_str("B:blocking");
        }));
        // Signaled after `spawn_blocking` returned, while A still holds the
        // slot, so the release that follows proves B queued behind it.
        let _ = b_submitted_tx.send(());
        job.await.expect("B's blocking closure joins");
    }));

    runtime.block_on(async {
        // Release A only once A holds the slot (entry receipt) and B has
        // acknowledged the submission order; B's queued closure then runs on
        // the very blocking thread A just vacated. No sleeps, only receipts.
        a_entered_rx
            .await
            .expect("A's blocking closure signals entry");
        b_submitted_rx
            .await
            .expect("B acknowledges the submission order");
        let _ = a_release_tx.send(());
        let (a_done, b_done) = tokio::join!(task_a, task_b);
        a_done.expect("role A completes");
        b_done.expect("role B completes");
    });

    let worker_a_id = worker_a
        .lock()
        .expect("the worker id lock")
        .expect("A recorded its worker");
    let worker_b_id = worker_b
        .lock()
        .expect("the worker id lock")
        .expect("B recorded its worker");
    assert_eq!(
        worker_a_id, worker_b_id,
        "both roles ran on the same single worker"
    );
    let blocking_a_id = blocking_a
        .lock()
        .expect("the blocking id lock")
        .expect("A recorded its blocking thread");
    let blocking_b_id = blocking_b
        .lock()
        .expect("the blocking id lock")
        .expect("B recorded its blocking thread");
    assert_eq!(
        blocking_a_id, blocking_b_id,
        "the blocking closure queued behind the held slot reused A's thread"
    );
    let a_lines = snapshot_of(&a);
    assert!(
        a_lines
            .iter()
            .any(|line| line.starts_with("shaar: dht query-done t=")),
        "the actor-origin DHT marker landed in A's sink: {a_lines:?}"
    );
    assert_eq!(
        a_lines.last().map(String::as_str),
        Some("A:blocking"),
        "A's markers end its own sink: {a_lines:?}"
    );
    assert_eq!(
        snapshot_of(&b),
        ["B:worker", "B:blocking"],
        "B's markers land only in B's sink"
    );
}
