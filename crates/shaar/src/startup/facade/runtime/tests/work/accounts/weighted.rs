//! The Client-class weight-two nine-grant rotation (oracle case 3).
use super::*;

/// ORACLE (case 3, parent + child): the installed Client-class weight 2
/// over the deterministic cell — driven through the isolated child harness
/// so the program-level install receipts and the nine-grant rotation share
/// ONE real `ProgramBudget::install_with_client_weight` install. The
/// rotation runs on the ACTUAL generation cell: a keyed explicit-weight
/// Server and two distinct unmatched keyed Clients are admitted and
/// committed through the production `work::{admit_role, commit}` API and
/// their Worker handles are driven on `server_route.cell`. The rotation:
/// three accounts — Server weight 1 and the shared Client class weight 2
/// with two continuously eligible Worker tasks, nine unit-cost grants.
/// The cell size is DETERMINISTIC at this budget: with installed total T=4,
/// `sized_to_total` reserves two threads (supervisor + host) and gives
/// workers = min(parallelism, ceil((T-2)/2)) = min(parallelism, 1) = 1 —
/// exactly one Worker slot on any host. The core grants the least-SERVICE
/// account (ties by account id) and each account's oldest ready task
/// (FIFO); starting from equal service, one full rotation of the total
/// weight 3 grants the Server account once and the shared class twice —
/// with the class tasks admitted in order A then B and FIFO selection,
/// the exact nine-grant sequence is Server, A, B repeated three times.
/// ALL THREE Worker cores — the Server task first (its account was created
/// first: the keyed Server stages and activates before the class exists,
/// so its core slot is the earliest and it wins the equal-service tie),
/// then A then B — are PRE-QUEUED through the test-only
/// `enqueue_worker_without_dispatch` helper BEFORE the FIRST grant: the
/// cores sit in their per-account FIFO queues with NO dispatch and NO
/// grant, so no task ever wakes at a virtual-time floor another task's
/// grant advanced, and every later release dispatch is synchronous on the
/// expected handle.
/// The first six settlements (unit cost) self-wake pending and re-queue
/// behind the other; the LAST settlement of each task — grants 7, 8 and 9
/// — settles TERMINAL, so every task is terminal by the ninth grant, no
/// task is left queued, and no tenth grant can ever be dispatched.
/// Server: 3 weight-1 ticks -> exactly 3*UNIT; the class: 6 ticks at
/// weight 2 -> exactly 3*UNIT. An UNPROPAGATED class weight (weight 1)
/// would charge 6*UNIT and fail; per-task round-robin quotas without the
/// class weight would also fail the exact class service.
#[test]
fn client_class_weight_two_rotates_exactly_three_units_each() {
    run_child(
        &child_name("client_class_weight_two_rotates_exactly_three_units_each"),
        "accounts-weight-two-grants",
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn client_class_weight_two_rotates_exactly_three_units_each_child() {
    marker("accounts-weight-two-grants");
    pin_layout();
    // A plain totals-only install first, then the weighted upgrade: the
    // weighted install reconfigures an ALREADY-EXISTING total/cell.
    ProgramBudget::install(totals(None, Some(4))).expect("the plain install succeeds");
    // The weighted program-level install pins totals (T=4) and Client-class
    // weight 2 atomically; the cell then uses the OBSERVED installed weight.
    ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(2))
        .expect("the program-level install succeeds");
    assert_eq!(
        installed_client_weight(),
        Some(weight(2)),
        "the installed Client-class weight is observable"
    );
    // The ACTUAL generation cell: a keyed explicit-weight Server route is
    // admitted and committed through the production work API, so the
    // rotation below runs on the cell the install built — a weight that
    // never propagated into it fails the exact class service below.
    let server = work::admit_role(Some(WorkRole::ServerKeyed {
        key: PeerKey::of(&Identity::from_seed([0xC3u8; 32])),
        explicit_weight: Some(weight(1)),
    }))
    .expect("the keyed Server admits")
    .expect("the explicit-weight Server routes");
    work::commit(Some(&server));
    let client_one = work::admit_role(Some(WorkRole::ClientKeyed {
        key: PeerKey::of(&Identity::from_seed([0xC4u8; 32])),
    }))
    .expect("the first keyed Client admits")
    .expect("the unmatched keyed Client routes");
    assert_eq!(
        client_one.owner,
        Owner::Client,
        "the unmatched keyed Client resolves the shared class"
    );
    work::commit(Some(&client_one));
    let client_two = work::admit_role(Some(WorkRole::ClientKeyed {
        key: PeerKey::of(&Identity::from_seed([0xC5u8; 32])),
    }))
    .expect("the second keyed Client admits")
    .expect("the unmatched keyed Client routes");
    assert_eq!(
        client_two.owner,
        Owner::Client,
        "the second unmatched keyed Client resolves the shared class"
    );
    work::commit(Some(&client_two));
    let cell = Arc::clone(&server.cell);
    let server_task = cell
        .register(&server, WorkLane::Worker)
        .expect("registered");
    let task_a = cell
        .register(&client_one, WorkLane::Worker)
        .expect("registered");
    let task_b = cell
        .register(&client_two, WorkLane::Worker)
        .expect("registered");
    assert_eq!(cell.counters().allocations, 1, "one activation");
    // Exact-schedule driver. T=4 sizes the cell to exactly one Worker slot
    // (`sized_to_total`: reserve supervisor+host, workers = min(parallelism,
    // ceil((T-2)/2)) = 1).
    let expected = [&server_task, &task_a, &task_b];
    // Pre-queue ALL THREE Worker cores — Server, A, B — BEFORE the first
    // grant: the test-only helper wakes each core into its account's FIFO
    // queue without dispatching (no grant, no slot, no counter). The core's
    // least-service rotation with FIFO task selection then yields the fixed
    // sequence Server, A, B — repeated three times over nine unit-cost
    // grants. Each grant is taken at the expected handle and settled at
    // exactly one tick; grants 1-6 self-wake pending (re-queued behind the
    // other class task), and grants 7, 8, 9 — the third of each task —
    // settle terminal. The opening Server grant dispatches synchronously on
    // the expected handle below.
    for task in expected {
        cell.enqueue_worker_without_dispatch(task);
    }
    let Poll::Ready(opening) = cell.acquire(expected[0], WorkLane::Worker, Waker::noop()) else {
        panic!("the opening grant dispatches on the single Worker slot");
    };
    let mut guard = Some(opening);
    for i in 0..9 {
        let handle = expected[i % 3];
        let grant = guard.take().unwrap_or_else(|| {
            match cell.acquire(handle, WorkLane::Worker, Waker::noop()) {
                Poll::Ready(guard) => guard,
                Poll::Pending => panic!("grant {i} dispatches on the expected handle"),
            }
        });
        // Grants 7, 8 and 9 are the THIRD of Server, A and B: settling
        // them terminal leaves every task terminal by the ninth grant, so
        // the final release dispatch finds no eligible task at all.
        let terminal = i >= 6;
        settle_exactly(grant, 1, !terminal);
        // Releasing the single Worker slot on settlement synchronously
        // dispatches the NEXT grant (`dispatch_worker_locked`), so the
        // counter already names the follow-up grant: after index 0..7 it
        // reads i + 2 (the next grant is Selected); after the terminal
        // ninth it stays at 9 — no tenth task remains eligible.
        let expected_grants: u64 = if i == 8 { 9 } else { i as u64 + 2 };
        assert_eq!(
            cell.counters().grants,
            expected_grants,
            "no grant beyond the nine driven ones is ever dispatched"
        );
    }
    let counters = cell.counters();
    assert_eq!(counters.registrations, 3, "one registration per task");
    assert_eq!(counters.grants, 9, "exactly the nine driven grants");
    assert_eq!(
        counters.allocations, 1,
        "exactly one class activation for the whole rotation"
    );
    assert_eq!(
        cell.service_of(server.owner),
        Some(3 * UNIT),
        "three weight-1 ticks settle exactly three UNIT"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(3 * UNIT),
        "six weight-2 ticks settle exactly three UNIT, proving the weight"
    );
    // Post-ninth: the last release dispatch found nothing eligible (every
    // task settled terminal at its third grant), and no further acquire is
    // needed to prove it — the counter staying at 9 already names it.
    drop(server_task);
    drop(task_a);
    drop(task_b);
}

/// ORACLE (M1, keyed weighted split through the production keyed path):
/// two keyed explicit-weight Servers — A at weight 3 staged FIRST, B at
/// weight 1 staged SECOND — on the installed T=4 cell, which sizes exactly
/// ONE Worker slot (`sized_to_total`: workers = min(parallelism,
/// ceil((T-2)/2)) = 1). Both Worker cores are pre-queued through
/// `enqueue_worker_without_dispatch` BEFORE the first grant, so no task
/// ever wakes at a virtual-time floor another grant advanced. A grant
/// reserves `floor(UNIT / weight)` at grant time (`q = UNIT / 3` for A,
/// `UNIT` for B) and the settle of one measured tick replaces it
/// one-for-one, so the core's least-service rotation (ties by account id;
/// A's account was created first) yields the EXACT eight-grant sequence
/// A, B, A, A, A, B, A, A: after each settled grant the services are
/// A = k*q (k = 1..6) and B = j*UNIT (j = 1..2), and each next grant is
/// fully determined by those fixed-point values — never by the wall
/// clock. B settles TERMINAL at its second grant (index 5) and A at the
/// eighth, so the final release dispatch finds nothing eligible and no
/// ninth grant exists. Final settled service: A = 6*UNIT/3 = 2*UNIT — three
/// times B's tick count, the weight-3 : weight-1 split in TIME — and
/// B = 2*UNIT.
#[test]
fn keyed_weight_three_and_one_split_eight_grants_exactly() {
    run_child(
        &child_name("keyed_weight_three_and_one_split_eight_grants_exactly"),
        "accounts-keyed-weighted-split",
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn keyed_weight_three_and_one_split_eight_grants_exactly_child() {
    marker("accounts-keyed-weighted-split");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the totals install succeeds");
    let server_a = work::admit_role(Some(WorkRole::ServerKeyed {
        key: PeerKey::of(&Identity::from_seed([0xC7u8; 32])),
        explicit_weight: Some(weight(3)),
    }))
    .expect("the weight-3 keyed Server admits")
    .expect("the explicit-weight Server routes");
    work::commit(Some(&server_a));
    let server_b = work::admit_role(Some(WorkRole::ServerKeyed {
        key: PeerKey::of(&Identity::from_seed([0xC8u8; 32])),
        explicit_weight: Some(weight(1)),
    }))
    .expect("the weight-1 keyed Server admits")
    .expect("the explicit-weight Server routes");
    work::commit(Some(&server_b));
    let cell = Arc::clone(&server_a.cell);
    let task_a = cell
        .register(&server_a, WorkLane::Worker)
        .expect("the weight-3 task registers");
    let task_b = cell
        .register(&server_b, WorkLane::Worker)
        .expect("the weight-1 task registers");
    assert_eq!(cell.counters().allocations, 1, "one activation");
    // Pre-queue BOTH Worker cores before the first grant (see the header).
    let sequence = [
        &task_a, &task_b, &task_a, &task_a, &task_a, &task_b, &task_a, &task_a,
    ];
    // B's second grant (index 5) and A's sixth (index 7) settle terminal.
    let terminal_at = [false, false, false, false, false, true, false, true];
    for task in [&task_a, &task_b] {
        cell.enqueue_worker_without_dispatch(task);
    }
    let opening = match cell.acquire(sequence[0], WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the opening grant dispatches on the single Worker slot"),
    };
    let mut guard = Some(opening);
    for i in 0..8 {
        let handle = sequence[i];
        let grant = guard.take().unwrap_or_else(|| {
            match cell.acquire(handle, WorkLane::Worker, Waker::noop()) {
                Poll::Ready(guard) => guard,
                Poll::Pending => panic!("grant {i} dispatches on the expected handle"),
            }
        });
        let terminal = terminal_at[i];
        settle_exactly(grant, 1, !terminal);
        // Releasing the single Worker slot on settlement synchronously
        // dispatches the NEXT grant, so after index i < 7 the counter
        // already names grant i + 2; after the terminal eighth it stays
        // at 8 — no ninth task remains eligible.
        let expected_grants: u64 = if i == 7 { 8 } else { i as u64 + 2 };
        assert_eq!(
            cell.counters().grants,
            expected_grants,
            "no grant beyond the eight driven ones is ever dispatched"
        );
    }
    let counters = cell.counters();
    assert_eq!(counters.grants, 8, "exactly the eight driven grants");
    assert_eq!(counters.registrations, 2, "one registration per keyed task");
    assert_eq!(counters.allocations, 1, "exactly one activation");
    assert_eq!(
        cell.service_of(server_a.owner),
        Some(2 * UNIT),
        "six weight-3 ticks settle exactly 6*UNIT/3 = 2*UNIT: three times B's tick count"
    );
    assert_eq!(
        cell.service_of(server_b.owner),
        Some(2 * UNIT),
        "two weight-1 ticks settle exactly two UNIT"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        None,
        "no Client class is ever created by two keyed Servers"
    );
    drop(task_a);
    drop(task_b);
}

/// The child test now lives at
/// `startup::facade::runtime::tests::work::accounts::weighted::{test}_child`,
/// so the child-process test name is built here with the `weighted` segment.
fn child_name(test: &str) -> String {
    format!("startup::facade::runtime::tests::work::accounts::weighted::{test}_child")
}
