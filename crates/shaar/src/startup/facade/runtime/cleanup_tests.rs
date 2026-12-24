//! Cleanup-drain and per-context sink isolation regressions for role runtimes.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::ThreadId;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::timeout;

use super::probe;
use super::{JoinResult, Ready, Stop, spawn};
use crate::identity::Identity;
use crate::native_discovery::runtime::owner::{LoopbackPeer, RuntimeOwner};
use crate::network::observe::{self, SinkContext, SinkHandle};
use crate::startup::facade::SdkError;

const WAIT: Duration = Duration::from_secs(15);

/// Pins the private shared-generation layout for this module.
fn pin_layout() {
    assert!(super::probe::pin_test_layout(1, 2), "the layout is pinned");
}

/// Polls one pinned `wait()` future ONCE with a noop waker and reports the
/// result. Receipt-backed, never a timing oracle (same in-scope pattern as
/// `runtime/tests.rs` and `tests/direct/reaping.rs`).
fn poll_wait_once<R>(running: &mut super::Running<R>) -> Poll<Result<(), SdkError>> {
    let mut wait = Box::pin(running.wait());
    wait.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

// The pinned layout is never reset, so the cases that pin it run as spawned children.
#[test]
fn two_interleaved_roles_drain_their_own_cleanup_queues_before_their_joined_acks() {
    use super::generation_tests::run_child;
    run_child(
        concat!(
            "startup::facade::runtime::cleanup_tests::",
            "two_interleaved_roles_drain_their_own_cleanup_queues_before_their_joined_acks_child",
        ),
        "drain",
    );
}

/// Each role owns its own cleanup queue, carried by its composite sink
/// context into every role poll and wrapped blocking closure. Two
/// interleaved roles queue their session closes concurrently; each role's
/// queue is drained to completion BEFORE that role's joined
/// acknowledgement, and one role's drain never touches the other's queue.
/// The oracle is the production contract itself: while a role's close gate
/// is HELD, that role's public `wait()` cannot complete, the other role can
/// stop and join fully without disturbing it, and only opening the gate
/// releases the join plus the drain receipt.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn two_interleaved_roles_drain_their_own_cleanup_queues_before_their_joined_acks_child() {
    super::generation_tests::marker("drain");
    pin_layout();
    // Each close future is gated on its own test-held sender and sends one
    // receipt when the drain runs it to completion. The gates stay CLOSED
    // until the oracle opens them.
    let ((gate_a_tx, gate_a_rx), (gate_b_tx, gate_b_rx)) = (
        tokio::sync::oneshot::channel::<()>(),
        tokio::sync::oneshot::channel::<()>(),
    );
    // Each queued close first signals that the role's drain has really
    // reached it (i.e. it is currently parked on its gate), then awaits the
    // gate, then sends its drained receipt.
    let (drain_started_a_tx, drain_started_a_rx) = tokio::sync::oneshot::channel::<()>();
    let (receipt_a_tx, mut receipt_a_rx) = tokio::sync::oneshot::channel::<&'static str>();
    let (receipt_b_tx, mut receipt_b_rx) = tokio::sync::oneshot::channel::<&'static str>();
    let mut running_a = spawn(
        "cleanup-drain-a",
        None,
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            let queued = async move {
                let _ = drain_started_a_tx.send(());
                let _ = gate_a_rx.await;
                let _ = receipt_a_tx.send("a-drained");
            };
            assert!(
                crate::network::cleanup::submit(queued).is_ok(),
                "the role context queues into role A's own cleanup queue"
            );
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("role A starts");
    let mut running_b = spawn(
        "cleanup-drain-b",
        None,
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            // B queues from a wrapped blocking closure: the composite role
            // context carries the role's queue onto the blocking thread.
            let context = crate::network::observe::SinkContext::capture();
            let queued = async move {
                let _ = gate_b_rx.await;
                let _ = receipt_b_tx.send("b-drained");
            };
            let job = tokio::task::spawn_blocking(context.wrap_blocking(move || {
                assert!(
                    crate::network::cleanup::submit(queued).is_ok(),
                    "the wrapped blocking closure queues into role B's own queue"
                );
            }));
            job.await.expect("B's blocking closure joins");
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("role B starts");
    // Interleaved: both roles are live and both closes are queued before
    // either role is asked to stop.
    running_a.request_stop();
    // ORACLE 1 (receipt-backed, no timing): A's queued close reports that it
    // is running and parked on its gate, so A's drain-before-ack barrier is
    // armed; then ONE poll of A's pinned `wait()` proves it Pending while
    // the gate is held.
    timeout(WAIT, drain_started_a_rx)
        .await
        .expect("A's drain starts in time")
        .expect("A's drain-start receipt arrives");
    assert!(
        poll_wait_once(&mut running_a).is_pending(),
        "A's joined ack stays pending while its close gate is held"
    );
    // ORACLE 2: B stops and joins fully while A's gate is still held; B's
    // own close is drained by B's own queue before B's joined ack.
    running_b.request_stop();
    let _ = gate_b_tx.send(());
    tokio::time::timeout(WAIT, running_b.wait())
        .await
        .expect("role B joins in time")
        .expect("role B ends cleanly");
    assert_eq!(
        receipt_b_rx.try_recv(),
        Ok("b-drained"),
        "B's close drained before B's joined ack"
    );
    // B's FULL join is a synchronous proof, with no timing window: A's drain
    // is still parked on its gate — it never sent its receipt and never ran
    // B's queued close.
    assert!(
        receipt_a_rx.try_recv().is_err(),
        "role A's close never ran while its gate was held: A's drain is its own"
    );
    // Opening A's gate releases A's drain, and only then A's joined ack.
    let _ = gate_a_tx.send(());
    tokio::time::timeout(WAIT, running_a.wait())
        .await
        .expect("role A joins once its gate opens")
        .expect("role A ends cleanly");
    assert_eq!(
        receipt_a_rx.try_recv(),
        Ok("a-drained"),
        "A's close drained before A's joined ack"
    );
}

#[test]
fn a_panicking_role_still_drains_its_cleanup_queue_before_the_joined_ack() {
    use super::generation_tests::run_child;
    run_child(
        concat!(
            "startup::facade::runtime::cleanup_tests::",
            "a_panicking_role_still_drains_its_cleanup_queue_before_the_joined_ack_child",
        ),
        "panic-drain",
    );
}

/// The panic path drains too: a role that queues a session close and then
/// panics still runs its queued close to completion BEFORE its joined
/// acknowledgement reports the panic. The close is gated, so the held gate
/// provably holds the whole drain-before-ack on the panic path as well.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn a_panicking_role_still_drains_its_cleanup_queue_before_the_joined_ack_child() {
    super::generation_tests::marker("panic-drain");
    pin_layout();
    let (receipt_tx, mut receipt_rx) = tokio::sync::oneshot::channel::<&'static str>();
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let (drain_started_tx, drain_started_rx) = tokio::sync::oneshot::channel::<()>();
    let mut running = spawn(
        "cleanup-panic-drain",
        None,
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            let queued = async move {
                let _ = drain_started_tx.send(());
                let _ = gate_rx.await;
                let _ = receipt_tx.send("drained-despite-panic");
            };
            assert!(crate::network::cleanup::submit(queued).is_ok());
            panic!("the role panics after ready, with a close queued");
        },
    )
    .await
    .expect("the role starts");
    // The panic role's done channel closes when the role exits: receive the
    // outcome first (receipt-backed, bounded only against a hang), then the
    // queued close reports that the drain is parked on its gate, and ONE
    // poll of the pinned `wait()` proves the drain stands between the
    // contained panic and the join. No timing oracle.
    assert!(
        timeout(WAIT, running.receive_outcome())
            .await
            .expect("the panic outcome arrives in time"),
        "the exited panic role delivers its outcome"
    );
    timeout(WAIT, drain_started_rx)
        .await
        .expect("the drain starts in time")
        .expect("the drain-start receipt arrives");
    assert!(
        poll_wait_once(&mut running).is_pending(),
        "the joined ack stays pending while the close gate is held"
    );
    // Tightened receipt: the RAW join receipt — taken while the gate is
    // still closed — resolves only after the gate opens, and reports the
    // contained panic.
    let mut joined = running.joining.take().expect("the join receipt is pending");
    // Opening the gate releases the drain, and only then the joined ack.
    let _ = gate_tx.send(());
    assert_eq!(
        timeout(WAIT, &mut joined)
            .await
            .expect("the join receipt resolves once the gate opens"),
        Ok(JoinResult::Panicked),
        "the join follows the drained close and reports the panic"
    );
    // The receipt was taken above, so its result is handed back to the wait.
    running.join_taken = Some(JoinResult::Panicked);
    let outcome = tokio::time::timeout(WAIT, running.wait())
        .await
        .expect("the joined wait resolves once the gate opens");
    // The point is that the joined wait resolved only after the drain ran
    // the queued close.
    assert!(
        matches!(outcome, Err(SdkError::RolePanicked)),
        "the panicked role reports an error: {outcome:?}"
    );
    assert_eq!(
        receipt_rx.try_recv(),
        Ok("drained-despite-panic"),
        "the queued close was drained before the joined acknowledgement"
    );
    assert!(running.stopping());
}

#[tokio::test]
async fn a_queued_close_completes_while_its_role_is_live() {
    let (closed_tx, closed) = oneshot::channel::<()>();
    let mut running = spawn(
        "cleanup-live",
        None,
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            let queued = async move {
                let _ = closed_tx.send(());
            };
            assert!(crate::network::cleanup::submit(queued).is_ok());
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("the role starts");
    let closed = timeout(WAIT, closed).await;
    closed.expect("no stop is needed").expect("the close ran");
    assert!(!running.stopping());
    timeout(WAIT, running.shutdown()).await.unwrap().unwrap();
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
        .await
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

// --- Moved from `runtime/tests` to keep that module within its line cap.

#[test]
fn five_live_thread_ceiling() {
    use super::generation_tests::{CEILING_CHILD, run_child};
    run_child(CEILING_CHILD, "ceiling");
}

/// Bounded wait for a runtime-thread live receipt; the caller's timeout
/// guards a hang only — never a timing oracle.
async fn await_class_live(expected: usize) {
    while probe::class_receipt("runtime-thread").0 != expected {
        tokio::task::yield_now().await;
    }
}

/// Private layout: supervisor=1, host=1, one worker, two blocking slots. A
/// role holds both blocking slots with gated raw closures; while both slots
/// are held, further raw and wrapped submissions queue unstarted. TWO
/// separate receipt classes prove the ceiling: the shared runtime's
/// OS-thread lifecycle (real tokio `on_thread_start` AND `on_thread_stop`
/// hooks, `runtime-thread` class with actual ThreadId/live/peak) and the
/// blocking CLOSURE entry receipts (RAII per closure, `blocking` class).
/// Sampling happens at the deterministic quiet point — both slot entries and
/// both excess submissions receipted — so a queued entry cannot arrive late.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn five_live_thread_ceiling_child() {
    super::generation_tests::marker("ceiling");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    let blocking_live = Arc::new(AtomicUsize::new(0));
    let blocking_peak = Arc::new(AtomicUsize::new(0));
    let entry_ids: Arc<Mutex<Vec<ThreadId>>> = Arc::new(Mutex::new(Vec::new()));
    // The slot fixture owns its own entry-ids clone; the role build closure
    // below moves its own.
    let slot_entries = Arc::clone(&entry_ids);
    let slot = move |live: &Arc<AtomicUsize>,
                     peak: &Arc<AtomicUsize>,
                     entered_tx: oneshot::Sender<()>,
                     gate: std::sync::mpsc::Receiver<()>| {
        let live = Arc::clone(live);
        let peak = Arc::clone(peak);
        let entry_ids = Arc::clone(&slot_entries);
        tokio::task::spawn_blocking(move || {
            // CLOSURE entry receipt (RAII; distinct from the OS hook class).
            let _exit = probe::note_blocking_enter();
            entry_ids
                .lock()
                .expect("the entry id lock")
                .push(std::thread::current().id());
            let now = live.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            let _ = entered_tx.send(());
            let _ = gate.recv();
            live.fetch_sub(1, Ordering::SeqCst);
        })
    };
    let ((slot_a_tx, slot_a_rx), (slot_a_open, slot_a_gate)) =
        (oneshot::channel::<()>(), std::sync::mpsc::channel::<()>());
    let ((slot_b_tx, slot_b_rx), (slot_b_open, slot_b_gate)) =
        (oneshot::channel::<()>(), std::sync::mpsc::channel::<()>());
    let (both_entered_tx, both_entered_rx) = oneshot::channel::<()>();
    let (excess_submitted_tx, excess_submitted_rx) = oneshot::channel::<()>();
    let role_live = Arc::clone(&blocking_live);
    let role_peak = Arc::clone(&blocking_peak);
    let role_entries = Arc::clone(&entry_ids);
    let mut running = spawn(
        "gen-ceiling-role",
        None,
        move |stop: Stop, mut ready: Ready<()>| {
            Box::pin(async move {
                ready.announce(Ok(()));
                // Hold both blocking slots with gated raw closures.
                let first = slot(&role_live, &role_peak, slot_a_tx, slot_a_gate);
                slot_a_rx.await.expect("the first closure entered its slot");
                let second = slot(&role_live, &role_peak, slot_b_tx, slot_b_gate);
                slot_b_rx
                    .await
                    .expect("the second closure entered its slot");
                let _ = both_entered_tx.send(());
                // Excess raw and wrapped submissions: both must queue while
                // both slots are held.
                let excess_live = Arc::clone(&role_live);
                let excess_entry = Arc::clone(&role_entries);
                let excess_raw = tokio::task::spawn_blocking(move || {
                    let _exit = probe::note_blocking_enter();
                    excess_entry
                        .lock()
                        .expect("the entry id lock")
                        .push(std::thread::current().id());
                    excess_live.fetch_add(1, Ordering::SeqCst);
                });
                let wrapped_live = Arc::clone(&role_live);
                let wrapped_entry = Arc::clone(&role_entries);
                let context = SinkContext::capture();
                let excess_wrapped =
                    tokio::task::spawn_blocking(context.wrap_blocking(move || {
                        let _exit = probe::note_blocking_enter();
                        wrapped_entry
                            .lock()
                            .expect("the entry id lock")
                            .push(std::thread::current().id());
                        wrapped_live.fetch_add(1, Ordering::SeqCst);
                    }));
                let _ = excess_submitted_tx.send(());
                // The release is the test's gate opening, not a sleep.
                stop.wait().await;
                let _ = first.await;
                let _ = second.await;
                let _ = excess_raw.await;
                let _ = excess_wrapped.await;
                Ok(())
            })
        },
    )
    .await
    .expect("the ceiling role starts");
    timeout(WAIT, both_entered_rx)
        .await
        .expect("both slots are held in time")
        .expect("the entry receipt arrives");
    timeout(WAIT, excess_submitted_rx)
        .await
        .expect("the excess submissions are issued in time")
        .expect("the submission receipt arrives");
    // Deterministic quiet point: both slots receipted, both excess
    // submissions issued (and queued, B being full). Now the OS-thread
    // lifecycle receipt cannot gain a late queued entry.
    timeout(WAIT, await_class_live(3))
        .await
        .expect("the runtime-thread live receipt settles in time");
    let (runtime_live, runtime_peak, runtime_starts) = probe::class_receipt("runtime-thread");
    assert_eq!(
        (runtime_live, runtime_peak, runtime_starts),
        (3, 3, 3),
        "one worker plus the B=2 blocking threads, never more"
    );
    let (blocking_live, blocking_class_peak, blocking_starts) = probe::class_receipt("blocking");
    assert_eq!(
        (blocking_live, blocking_class_peak, blocking_starts),
        (2, 2, 2),
        "submissions exceed B while closure entries stay at B"
    );
    timeout(WAIT, probe::await_supervisor_start())
        .await
        .expect("the supervisor start receipt settles in time");
    let (_, supervisor_peak, _) = probe::class_receipt("supervisor");
    let (_, host_peak, _) = probe::class_receipt("host");
    assert_eq!(
        (supervisor_peak, host_peak),
        (1, 1),
        "the host and supervisor stay single-threaded"
    );
    let (_, hosts, _, roles, runtimes) = (
        probe::SUPERVISOR_STARTS.load(Ordering::SeqCst),
        probe::HOST_THREAD_STARTS.load(Ordering::SeqCst),
        probe::WORKER_THREAD_STARTS.load(Ordering::SeqCst),
        probe::ROLE_THREAD_STARTS.load(Ordering::SeqCst),
        probe::RUNTIME_STARTS.load(Ordering::SeqCst),
    );
    assert_eq!((hosts, roles, runtimes), (1, 0, 1), "one shared generation");
    let _ = slot_a_open.send(());
    let _ = slot_b_open.send(());
    running.request_stop();
    let outcome = timeout(WAIT, running.wait())
        .await
        .expect("the ceiling role joins");
    assert!(
        outcome.is_ok(),
        "the ceiling role ends cleanly: {outcome:?}"
    );
    // After the gates opened, all four closures entered and exited the
    // blocking class, and every entry ThreadId was really seen by the tokio
    // on_thread_start hook.
    assert_eq!(
        probe::class_receipt("blocking"),
        (0, 2, 4),
        "all four closures entered and exited the blocking class"
    );
    let hook_seen = probe::runtime_thread_ids("runtime-thread");
    for id in entry_ids.lock().expect("the entry id lock").iter() {
        assert!(
            hook_seen.contains(id),
            "closure entry on an OS thread the start hook observed"
        );
    }
    // tokio's on_thread_stop hook retires every runtime thread, blocking
    // pool included.
    timeout(WAIT, await_class_live(0))
        .await
        .expect("the runtime threads stop in time");
}
