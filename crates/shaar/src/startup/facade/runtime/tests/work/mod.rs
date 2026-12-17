//! The async-poll work-gate regressions (slice B1a).

mod poll_gate;

/// The deterministic keyed-account regressions (slice B1b-A): same-key
/// merge, own-key routing, the Client-class weight, route migration, and
/// the isolated `ProgramBudget` install receipts.
mod accounts;

/// The spawn-level (`spawn_with_role`) receipts over the real generation,
/// each scenario in an isolated child process.
mod poll_gate_production;

/// The register-gate stage/reset determinism fixture: a gate-parked role
/// must stage, commit and settle on the CURRENT (post-reset) cell, in an
/// isolated child process.
mod poll_gate_generation;

mod raw_seams;

/// Waits, bounded, until exactly `expected` role roots are registered with the
/// live gate. A root registers on its first poll AFTER its boot commit, which
/// the periodic tick of the test roles provides; the bound turns a missing
/// registration into a failure that names `what`.
async fn wait_active_roots(expected: usize, what: &str) {
    use crate::startup::facade::runtime::generation::work::active_roots;
    let deadline = tokio::time::Instant::now() + super::WAIT;
    while active_roots() != expected {
        // Failure-only evidence: the cumulative counters tell a registration that never
        // happened (registrations, ungated_fail_open) from one that was reclaimed.
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: expected {expected} live roots, saw {}; counters {:?}",
            active_roots(),
            crate::startup::facade::runtime::generation::work::counters()
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}
