//! The async-poll work-gate regressions (slice B1a).

mod poll_gate;

/// The spawn-level (`spawn_with_role`) receipts over the real generation,
/// each scenario in an isolated child process.
mod poll_gate_production;

/// The register-gate stage/reset determinism fixture: a gate-parked role
/// must stage, commit and settle on the CURRENT (post-reset) cell, in an
/// isolated child process.
mod poll_gate_generation;
