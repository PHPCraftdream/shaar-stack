//! The production keyed-Server RouteLease lifecycle: a `spawn_with_role`
//! child-process fixture proving the AUTOMATIC retirement (the final drop
//! of the route's `Arc<RouteLease>` inside the role's composite sink
//! context) strictly follows the joined drain of every wrapped descendant —
//! never the stop request alone.

use super::*;

use tokio::sync::oneshot;

use super::super::wait_active_roots;
use crate::network::observe::SinkContext;

const KEY_TARGET: [u8; 32] = [0xB8u8; 32];
const KEY_WITNESS: [u8; 32] = [0xB6u8; 32];

fn child_name(test: &str) -> String {
    format!("startup::facade::runtime::tests::work::accounts::lifecycle::{test}_child")
}

/// ORACLE (keyed Server RouteLease lifecycle, parent): the scenario runs in
/// an isolated child — the process-global budget, generation and cell are
/// install state.
#[test]
fn keyed_route_lease_retires_only_after_wrapped_child_drain() {
    run_child(
        &child_name("keyed_route_lease_retires_only_after_wrapped_child_drain"),
        "accounts-keyed-lease",
    );
}

/// Child: a keyed Server K is started through the PRODUCTION
/// `spawn_with_role(WorkRole::ServerKeyed { .. })` role-start seam (the
/// same admission path `Client::start` and `Server::start` use) and its
/// role spawns a controlled `SinkContext::capture().wrap_gated(..,
/// Worker)` descendant that parks on a oneshot. A DIFFERENT keyed Server
/// witness stays alive, so the target's join never drains or resets the
/// generation and every oracle below reads the SAME cell. The stop request
/// arrives WHILE the descendant is blocked: a keyed Server has NO
/// `Running`-side retire (keyed boots retire through the RouteLease), so
/// the account and the descendant's registration must both remain live.
/// Only after the descendant is released and the target's joined drain has
/// quiesced every wrapped child (dropping the role context and with it the
/// final RouteLease clone) are no account, record or registration left —
/// and a Client admitted with the SAME key K routes to `Owner::Client`.
/// Owner instance IDs are allocated globally and never predicted here: the
/// whole-cell oracles `service_total()` and `active_roots()` are used. The
/// descendant's settlement cost is at least one tick by contract, so the
/// live-account assertions below are `>= UNIT` (real-clock Host root
/// charges only add to it), never an exact single-tick figure.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn keyed_route_lease_retires_only_after_wrapped_child_drain_child() {
    let mut flake = crate::startup::facade::tests::Flake959Guard::new("setup", || {
        format!(
            "roots={}; accounts={}; allocations={}",
            work::active_roots(),
            work::live_accounts(),
            work::counters().allocations,
        )
    });
    marker("accounts-keyed-lease");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the totals install succeeds");
    // The witness: a different keyed Server kept alive the whole time (its
    // live role lease prevents the generation reset at the target's join).
    let mut witness = spawn_with_role(
        "lifecycle-witness",
        None,
        WorkRole::ServerKeyed {
            key: PeerKey::of(&Identity::from_seed(KEY_WITNESS)),
            explicit_weight: Some(weight(1)),
        },
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("the witness starts and activates the gate");
    assert_eq!(
        work::counters().allocations,
        1,
        "the witness activated the gate"
    );
    // Observed-state baselines. The role body is FIRST polled before its boot
    // commit (the boot announcement happens inside the role's first poll), so
    // that poll is ungated and registers nothing; an idle role that never
    // polls again never registers its root. The witness has no tick and parks
    // on `stop`, so its Host root NEVER appears in `active_roots()`; the
    // baseline is therefore stable, and every later receipt stays RELATIVE to
    // it: the target adds exactly one Host root and one wrapped descendant,
    // and retires exactly one account.
    let roots_before = work::active_roots();
    let accounts_before = work::live_accounts();
    // The target: keyed Server K through the production role-start seam.
    // Its role body spawns the controlled wrapped Worker descendant and
    // reports each deterministic step over oneshot receipts.
    let (run_tx, run_rx) = oneshot::channel::<()>();
    let (registered_tx, registered_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let mut target = spawn_with_role(
        "lifecycle-target",
        None,
        WorkRole::ServerKeyed {
            key: PeerKey::of(&Identity::from_seed(KEY_TARGET)),
            explicit_weight: Some(weight(1)),
        },
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            // A periodic tick re-polls the role AFTER its boot commit, so its
            // Host root registers with the gate. The parent observes that
            // registration BEFORE sending the run signal: the biased
            // `select!` takes a ready run branch at the very next poll, which
            // would otherwise end the loop before any later tick could
            // register the root.
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(10));
            let mut run_rx = run_rx;
            loop {
                tokio::select! {
                    biased;
                    signal = &mut run_rx => {
                        signal.expect("the test sends the run signal");
                        break;
                    }
                    _ = tick.tick() => {}
                }
            }
            // Captured INSIDE the role's Host poll: the composite context
            // carries K's route (with its RouteLease clone).
            let context = SinkContext::capture();
            let gated = context.wrap_gated(
                async move {
                    // Deterministic receipt: this runs strictly after the
                    // wrapper registered the descendant and granted it the
                    // sole Worker slot (the inner poll only runs on a won
                    // turn).
                    registered_tx
                        .send(())
                        .expect("the test waits for the descendant receipt");
                    release_rx.await.expect("the test releases the descendant");
                },
                WorkLane::Worker,
            );
            // Spawn the wrapped descendant on the generation LocalSet so it
            // runs INDEPENDENTLY of the role body: the stop request below is
            // observed while the descendant stays blocked and registered.
            let child = tokio::task::spawn_local(gated);
            // The keyed Server observes the stop request only here: the
            // descendant is still blocked, so nothing is retired yet.
            stop.wait().await;
            // Joined drain: the descendant is released, its poll completes
            // and the child is joined before the role body returns.
            child.await.expect("the wrapped descendant drains cleanly");
            let _ = done_tx.send(());
            Ok(())
        },
    )
    .await
    .expect("the target starts");
    // Deterministic ordering: wait until the target's Host root has actually
    // registered (its tick re-polls it after the boot commit) BEFORE the run
    // signal. Once the run branch wins, the role loop ends and the root can
    // never register — the race that made the bounded count below flaky.
    flake.mark("target_root_registration_wait");
    wait_active_roots(
        roots_before + 1,
        "the target's Host root registers on its first tick after the boot commit",
    )
    .await;
    run_tx
        .send(())
        .expect("the target waits for the run signal");
    flake.mark("descendant_registration_wait");
    tokio::time::timeout(WAIT, registered_rx)
        .await
        .expect("the descendant registers in time")
        .expect("the receipt channel stays open");
    flake.mark("registration_held_witness_wait");
    wait_active_roots(
        roots_before + 2,
        "the target's Host root and the wrapped descendant are the live registrations",
    )
    .await;
    flake.mark("registration_held_phase");
    assert_eq!(
        work::counters().allocations,
        1,
        "still the one gate activation while the descendant is blocked"
    );
    assert!(
        work::service_total() >= UNIT,
        "the descendant's open one-tick grant keeps K's account live and charged"
    );
    assert_eq!(
        work::live_accounts(),
        accounts_before + 1,
        "target's keyed account stays live before drain"
    );
    // Request the target's stop WHILE the descendant is blocked. A keyed
    // Server boots carry no Running-side retire: the stop signal alone
    // must retire nothing.
    target.request_stop();
    assert_eq!(
        work::counters().allocations,
        1,
        "the stop request did not retire the keyed account"
    );
    assert_eq!(
        work::live_accounts(),
        accounts_before + 1,
        "the stop request left the target's keyed account live (no premature retire)"
    );
    wait_active_roots(
        roots_before + 2,
        "the target Host root and the descendant registration remain after the stop request",
    )
    .await;
    assert!(
        work::service_total() >= UNIT,
        "the blocked descendant still holds K's account open"
    );
    // Release the descendant: its poll completes, the role body ends, and
    // the joined drain quiesces every wrapped child, drops the role's
    // composite context — whose final RouteLease clone retires K — before
    // the joined receipt. `wait` returning Ok therefore PROVES the
    // automatic retire followed the wrapped child drain.
    // M3 stillness baseline: the counters are cumulative, so "at baseline"
    // means ZERO MOVEMENT from here through the release, drain, retire and
    // join window. Nothing in this window registers or grants: the
    // descendant settles its already-outstanding grant, retirement only
    // cancels, and the witness stays parked on its stop signal.
    let counters_before_retire = work::counters();
    flake.mark("descendant_release");
    release_tx.send(()).expect("the descendant is released");
    tokio::time::timeout(WAIT, done_rx)
        .await
        .expect("the descendant finishes in time")
        .expect("the done channel stays open");
    flake.mark("target_join");
    assert!(
        tokio::time::timeout(WAIT, target.wait())
            .await
            .expect("the target joins in time")
            .is_ok(),
        "the target ended cleanly"
    );
    // No leaked registration on the SAME (witness-pinned) cell: only the
    // pre-target registrations survive the joined drain.
    flake.mark("retirement_verification");
    assert_eq!(
        work::active_roots(),
        roots_before,
        "only the pre-target registrations survive the joined drain"
    );
    // No leaked ACCOUNT record: the exact live-account count is the
    // pre-target baseline (the witness's own account). Account service is
    // not specified monotone across virtual-time rebases, so the
    // `service_total` floor is not used; the unregistration itself is
    // asserted exactly.
    assert_eq!(
        work::live_accounts(),
        accounts_before,
        "the target's account was unregistered, leaving exactly the baseline live accounts"
    );
    // The key no longer resolves a Server account: a Client admitted with
    // the SAME key K routes to the shared Client class.
    flake.mark("client_admission");
    let route = work::admit_role(Some(WorkRole::ClientKeyed {
        key: PeerKey::of(&Identity::from_seed(KEY_TARGET)),
    }))
    .expect("the keyed Client admits")
    .expect("the keyed Client routes");
    assert_eq!(
        route.owner,
        Owner::Client,
        "the retired key resolves only the shared Client class"
    );
    // M3 stillness: the retire window registers nothing, activates no
    // account and fails nothing open. The grant counter is not asserted: the
    // release of the outstanding grant may dispatch the next queued grant
    // (CI observed one such grant), which is not an account movement.
    flake.mark("retire_window_counters");
    let window_end = work::counters();
    assert_eq!(
        window_end.registrations, counters_before_retire.registrations,
        "the retire window registered no task"
    );
    assert_eq!(
        window_end.allocations, counters_before_retire.allocations,
        "the retire window activated no account"
    );
    assert_eq!(
        window_end.ungated_fail_open, counters_before_retire.ungated_fail_open,
        "the retire window failed nothing open"
    );
    // Post-retire work on ANOTHER account, driven explicitly: commit the
    // class route, register one gated Worker task on it, and settle one
    // measured tick. The retired key's account cannot be charged — the
    // live-account oracle above proved it unregistered — so the only
    // counter movement is this one driven registration and grant.
    flake.mark("class_route_commit");
    work::commit(Some(&route));
    flake.mark("class_task_registration");
    let class_task = route
        .cell
        .register(&route, WorkLane::Worker)
        .expect("the class task registers (never fail-open)");
    // The production cell charges real-clock Host roots and may rebase
    // virtual time, so the class level after a poll has no stable figure
    // here; the exact one-UNIT charge of a keyed class poll is the oracle of
    // the isolated-cell migration case. This case proves routing: the driven
    // poll lands on the live shared class account and on no other (the
    // retired key has none), with exact counters.
    flake.mark("class_task_acquire");
    let guard = match route
        .cell
        .acquire(&class_task, WorkLane::Worker, Waker::noop())
    {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the freed Worker slot granted the class task"),
    };
    flake.mark("grant_settlement");
    settle_exactly(guard, 1, false);
    assert!(
        work::service_of(Owner::Client).is_some(),
        "the driven poll landed on the live shared class account"
    );
    flake.mark("post_settlement_counters");
    let after = work::counters();
    assert_eq!(
        after.registrations,
        counters_before_retire.registrations + 1,
        "exactly the driven registration after retirement"
    );
    assert_eq!(
        after.grants,
        window_end.grants + 1,
        "exactly the driven grant after retirement"
    );
    assert_eq!(
        after.allocations, counters_before_retire.allocations,
        "no new account activation after retirement"
    );
    assert_eq!(
        after.ungated_fail_open, counters_before_retire.ungated_fail_open,
        "no fail-open registration after retirement"
    );
    drop(class_task);
    flake.mark("witness_shutdown");
    witness.request_stop();
    flake.mark("witness_join");
    assert!(
        tokio::time::timeout(WAIT, witness.wait())
            .await
            .expect("the witness joins in time")
            .is_ok(),
        "the witness ended cleanly"
    );
}
