//! The failed-send / concurrent-admission interleaving.
//!
//! HONEST SCOPE NOTE — STALE-ACTION MODEL: the parent-requested "late
//! failure after a generation flip" interleaving cannot occur in
//! production: `IngressLease` pins one live-count unit from admission
//! until the job is handed to the host or the admission fails, and
//! `host_generation_joined` does not finalize while `live > 0`. A truly
//! in-flight, unsent old `Action::Send` therefore holds its generation's
//! live counter, so the generation cannot flip underneath it: the
//! mismatched-ID branch in the failed-send handler is unreachable in
//! production. The regression below therefore runs an INJECTED stale-action
//! model: `generation.rs` exposes the real under-lock failed-send entry
//! point `fail_send(generation_id) -> bool` — the same lock-and-fence the
//! production handler uses — and this regression feeds an OLD generation
//! ID through it directly, proving the
//! shared no-mutation branch, not a production schedule. The reachable
//! interleaving (failed send + concurrent admission serializing on the
//! old teardown, new host/factory surviving) is proven by the gated test
//! below, unchanged.

use std::sync::atomic::Ordering;

use super::{await_receipt, bounded, marker, run_child, spawn, waiter_ready};
use crate::startup::facade::SdkError;
use crate::startup::facade::runtime::generation::{
    current_generation_id_for_test, factory_alive, fail_send, host_joined_for_test,
};
use crate::startup::facade::runtime::probe;

const INTERLEAVE_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::failed_send::",
    "failed_send_gate_serializes_concurrent_admission_child",
);
const STALE_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::failed_send::",
    "stale_failed_send_after_flip_is_rejected_child",
);
const PIN_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::failed_send::",
    "failed_send_host_join_pins_reservation_child",
);
/// The low-bound poll ceiling for a draining admission parked on the state
/// watch: receipt plus a bounded tail, never a hot loop.
const MAX_WAIT_DRAIN_POLLS: usize = 3;

#[test]
fn failed_send_gate_serializes_concurrent_admission() {
    run_child(INTERLEAVE_CHILD, "interleave");
}

#[test]
fn stale_failed_send_after_flip_is_rejected() {
    run_child(STALE_CHILD, "stale");
}

#[test]
fn failed_send_host_join_pins_reservation() {
    run_child(PIN_CHILD, "pin");
}

/// INJECTED stale-action regression (NOT a production schedule): while
/// generation A is live its ID is captured via the test seam, A is stopped
/// and joined (flip), generation B starts a NEW live host/factory, and the
/// B's host/factory, and the stale failed-send for A's ID is fed through
/// the production `fail_send` fence. It must return `false` with NO mutation —
/// B's factory stays alive — and a further start/stop on B reuses B's
/// host: no third host, host start/end receipt peak one concurrent host
/// per generation. The unreachable-in-production interleaving is modeled
/// honestly; the shared exact no-mutation branch is the production one.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn stale_failed_send_after_flip_is_rejected_child() {
    marker("stale");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    // Generation A live: capture its ID through the seam, then stop/join it.
    let mut a = spawn("gen-stale-a", None, waiter_ready())
        .await
        .expect("the first role starts");
    let old_id = current_generation_id_for_test();
    a.request_stop();
    bounded("role a joins", a.wait())
        .await
        .expect("the first role ends cleanly");
    // Generation B: a NEW live host and factory after A's flip.
    let mut b = spawn("gen-stale-b", None, waiter_ready())
        .await
        .expect("the second role starts generation B");
    assert!(factory_alive(), "generation B's factory is alive");
    // The injected stale failed-send for A's ID hits the shared fence:
    // mismatched ID => `false`, and B's state is untouched.
    assert!(
        !fail_send(old_id),
        "the stale failed-send is rejected without mutation"
    );
    assert_ne!(
        current_generation_id_for_test(),
        old_id,
        "the current ID must not be mistaken for the stale one"
    );
    assert!(factory_alive(), "B's factory survives the stale action");
    // Another role on B reuses B's live host: no third host ever starts.
    let mut c = spawn("gen-stale-c", None, waiter_ready())
        .await
        .expect("the third role reuses generation B's host");
    assert_eq!(
        probe::class_receipt("host"),
        (1, 1, 2),
        "A's host ended, B's live; peak two TOTAL generations, one each"
    );
    c.request_stop();
    bounded("role c joins", c.wait())
        .await
        .expect("the third role ends cleanly");
    b.request_stop();
    bounded("role b joins", b.wait())
        .await
        .expect("the second role ends cleanly");
    // Exactly two hosts across the whole child: A's, then B's (shared with
    // C). The stale action started no host and killed none.
    assert_eq!(
        probe::host_events(),
        ["start", "end", "start", "end"],
        "two host generations only; B's host stayed alive through C"
    );
    assert_eq!(
        probe::class_receipt("host"),
        (0, 1, 2),
        "no third host; peak one concurrent host per generation"
    );
    assert_eq!(probe::phases().last().copied(), Some("idle"));
}

/// The failed-send / concurrent-admission interleaving, made deterministic: a
/// test gate parks the first admission AFTER its lock-released `Action::Send`
/// but BEFORE its `try_send`; the forced runtime failure then closes the host
/// receiver and parks the host at the exit gate; releasing the admission gate
/// proves the `try_send` itself returns `Closed` and sets `draining`; the
/// concurrent admission is PROVEN polled while draining, no host starts while
/// the exit gate holds, and releasing it lets the old teardown finish before
/// the blocked admission starts the next generation (alternating receipts).
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn failed_send_gate_serializes_concurrent_admission_child() {
    marker("interleave");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    // Generation 1 drains cleanly: one host start, then its end.
    let mut first = spawn("gen-inter-a", None, waiter_ready())
        .await
        .expect("the first role starts");
    first.request_stop();
    bounded("the first role joins", first.wait())
        .await
        .expect("the first role ends cleanly");
    assert_eq!(
        probe::class_receipt("host"),
        (0, 1, 1),
        "the first host ended; peak one"
    );
    // Park the FIRST admission before its `try_send`, THEN force the runtime
    // failure: the host closes its receiver and parks at the exit gate while
    // the admission still holds its unsent, armed-reservation job.
    let send_gate = probe::arm_admission_send_gate();
    let gate = probe::arm_host_exit_gate();
    probe::force_runtime_build_failures(1);
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let failed = tokio::task::spawn_local(spawn("gen-inter-b", None, waiter_ready()));
            bounded("the failed host parked at the gate in time", async {
                await_receipt(|| probe::HOST_EXIT_GATE_ENTRIES.load(Ordering::SeqCst) >= 1).await
            })
            .await;
            assert_eq!(
                probe::class_receipt("host"),
                (1, 1, 2),
                "failed host live, peak one"
            );
            assert_eq!(
                probe::FAILED_SEND_DRAINS.load(Ordering::SeqCst),
                0,
                "no drain yet"
            );
            // Release the admission gate: its `try_send` runs against the
            // CLOSED receiver, returns `Closed`, and sets `draining`.
            drop(send_gate);
            bounded("the failed-send drain is receipted", async {
                await_receipt(|| probe::FAILED_SEND_DRAINS.load(Ordering::SeqCst) >= 1).await
            })
            .await;
            assert_eq!(
                probe::class_receipt("host").2,
                2,
                "no host starts while gated"
            );
            let blocked = tokio::task::spawn_local(spawn("gen-inter-c", None, waiter_ready()));
            bounded("the blocked admission polled during the drain", async {
                await_receipt(|| probe::ADMISSION_DRAIN_POLLS.load(Ordering::SeqCst) >= 1).await
            })
            .await;
            drop(gate);
            let error = bounded("the failed admission resolves in time", failed)
                .await
                .expect("the failed admission task joins")
                .expect_err("the failed send is reported");
            assert!(
                matches!(&error, SdkError::Setup(text) if text.contains("factory is gone")),
                "{error:?}"
            );
            let mut next = bounded("the blocked admission resolves in time", blocked)
                .await
                .expect("the blocked admission task joins")
                .expect("the blocked admission starts the next generation");
            assert_eq!(
                probe::class_receipt("host"),
                (1, 1, 3),
                "one new host, no overlap"
            );
            next.request_stop();
            bounded("the next role joins", next.wait())
                .await
                .expect("the next role ends cleanly");
        })
        .await;
    // Alternating end/start receipts; the final generation returns to idle.
    assert_eq!(
        probe::host_events(),
        ["start", "end", "start", "end", "start", "end"]
    );
    assert_eq!(probe::phases().last().copied(), Some("idle"));
}

/// The D.2 interleaving on an explicitly single-thread executor: the first
/// admission parks BEFORE its `try_send` with its reservation armed, and the
/// forced runtime-build failure drives its host to the exit gate. ONLY the
/// host exit gate is released first: the host thread ends, the supervisor
/// JOINS it, and the flip records the completion while the reservation is
/// STILL armed — the generation stays draining, live > 0, ID not finalized.
/// A second admission then registers on the state watch; the poll counter
/// must be stable at its low bound across yields (a pending watch park, not
/// a hot loop — a spin would deadlock the single thread that owns the
/// reservation drop it waits for). Releasing the send gate last gets the
/// rejected `try_send` Closed, drops the armed reservation, and its drop
/// sees THIS generation's completion record — the only finalize route with
/// the factory already gone — so the second admission proceeds with NO
/// further host join. Exact fixture ordering: host join (reservation
/// armed) -> completion record, draining, live > 0 -> second admission
/// polls -> poll stability -> send-gate release -> reservation drop
/// finalizes -> second admission starts a fresh host.
#[tokio::test(flavor = "current_thread")]
#[ignore = "runs only as a spawned child process"]
async fn failed_send_host_join_pins_reservation_child() {
    marker("pin");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    let send_gate = probe::arm_admission_send_gate();
    let gate = probe::arm_host_exit_gate();
    probe::force_runtime_build_failures(1);
    let joins_before = probe::ROLE_JOINS.load(Ordering::SeqCst);
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let failed = tokio::task::spawn_local(spawn("gen-pin-b", None, waiter_ready()));
            bounded("the failed host parked at the gate in time", async {
                await_receipt(|| probe::HOST_EXIT_GATE_ENTRIES.load(Ordering::SeqCst) >= 1).await
            })
            .await;
            let old_id = current_generation_id_for_test();
            // Release ONLY the host exit gate: the host ends, the supervisor
            // joins it, and the flip publishes the completion record while
            // the admission still holds its armed reservation.
            drop(gate);
            // The join receipt precedes the flip that publishes the completion
            // record, so wait for the record itself before asserting on it.
            bounded("the old host join and its completion record", async {
                await_receipt(|| {
                    probe::ROLE_JOINS.load(Ordering::SeqCst) > joins_before
                        && host_joined_for_test(old_id)
                })
                .await
            })
            .await;
            assert!(
                host_joined_for_test(old_id),
                "the completion record exists while the generation is pinned"
            );
            assert_eq!(
                current_generation_id_for_test(),
                old_id,
                "the host joined BEFORE finalize: the armed reservation pins the ID"
            );
            assert_eq!(
                probe::FAILED_SEND_DRAINS.load(Ordering::SeqCst),
                0,
                "the send gate still holds: no failed send has run"
            );
            // The second admission parks on the state watch of the draining
            // generation; its poll count must stay at the low bound across
            // yields with NO state change — pending, not spinning.
            let blocked = tokio::task::spawn_local(spawn("gen-pin-c", None, waiter_ready()));
            bounded("the blocked admission polled while draining", async {
                await_receipt(|| probe::ADMISSION_DRAIN_POLLS.load(Ordering::SeqCst) >= 1).await
            })
            .await;
            let polls = probe::ADMISSION_DRAIN_POLLS.load(Ordering::SeqCst);
            assert!(
                polls <= MAX_WAIT_DRAIN_POLLS,
                "the first drain receipt stays within the poll bound: {polls}"
            );
            for _ in 0..32 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                probe::ADMISSION_DRAIN_POLLS.load(Ordering::SeqCst),
                polls,
                "the watch park is pending, not a hot loop"
            );
            // Release the send gate: the rejected `try_send` hits the CLOSED
            // receiver, the armed reservation drops, sees THIS generation's
            // completion record, and finalizes — the second admission then
            // proceeds to a fresh host with no further host join.
            drop(send_gate);
            let error = bounded("the failed admission resolves in time", failed)
                .await
                .expect("the failed admission task joins")
                .expect_err("the failed send is reported");
            assert!(
                matches!(&error, SdkError::Setup(text) if text.contains("factory is gone")),
                "{error:?}"
            );
            // The fresh host may already be running; only its JOIN would be a
            // further join, and none can happen before it ends.
            assert_eq!(
                probe::ROLE_JOINS.load(Ordering::SeqCst),
                joins_before + 1,
                "the second admission needed NO further host join to proceed"
            );
            let mut next = bounded("the blocked admission resolves in time", blocked)
                .await
                .expect("the blocked admission task joins")
                .expect("the blocked admission starts the next generation");
            assert_eq!(
                probe::class_receipt("host"),
                (1, 1, 2),
                "one new host, no overlap with the joined one"
            );
            next.request_stop();
            bounded("the next role joins", next.wait())
                .await
                .expect("the next role ends cleanly");
        })
        .await;
    assert_eq!(
        probe::host_events(),
        ["start", "end", "start", "end"],
        "exactly two hosts: the joined-but-pinned one, then the fresh one"
    );
    assert_eq!(probe::phases().last().copied(), Some("idle"));
}
