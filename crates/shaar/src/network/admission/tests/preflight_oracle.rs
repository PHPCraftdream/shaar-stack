//! The cfg(test) seam for the native saturation preflight (Finding 3), split
//! out of `admission/mod.rs` to keep that file within its size budget. No
//! tests live here; the exercising case stays in `tests/base.rs`.

/// Test oracle for the native saturation preflight (Finding 3), scoped to
/// one endpoint address so concurrent tests cannot cross-arm each other:
/// armed by `tests/base.rs`, it signals when the accept loop of THAT
/// endpoint reaches the read-only probe and, while armed, counts each successful `admit()` — so a
/// preflight that regressed to calling `admit()` is deterministically
/// caught (the count increments synchronously inside `admit`, before the
/// probe-style signal), while the read-only probe leaves the pool and the
/// count untouched. The count never blocks and holds no permit.
use std::net::SocketAddr;
pub(super) struct PreflightOracle {
    /// Only this endpoint's accept loop and `admit()` calls count.
    address: SocketAddr,
    /// Consumed once, when the accept loop evaluates the saturation probe.
    probe_entered: Option<tokio::sync::oneshot::Sender<()>>,
    /// Incremented for every successful `admit()` observed while armed.
    admit_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

static PREFLIGHT_ORACLE_FOR_TESTS: std::sync::Mutex<Option<PreflightOracle>> =
    std::sync::Mutex::new(None);

/// Test seam: arms the preflight oracle before the observed accept poll.
pub(super) fn arm_preflight_oracle_for_tests(
    address: SocketAddr,
    probe_entered: tokio::sync::oneshot::Sender<()>,
    admit_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    *PREFLIGHT_ORACLE_FOR_TESTS
        .lock()
        .expect("preflight oracle lock") = Some(PreflightOracle {
        address,
        probe_entered: Some(probe_entered),
        admit_calls,
    });
}

/// Test seam: disarms the oracle, so no later `admit()` is counted.
pub(super) fn disarm_preflight_oracle_for_tests() {
    *PREFLIGHT_ORACLE_FOR_TESTS
        .lock()
        .expect("preflight oracle lock") = None;
}

/// Test seam: signals that the accept loop of `address` reached the
/// saturation probe; calls from other endpoints are ignored.
pub(super) fn signal_preflight_probe_for_tests(address: SocketAddr) {
    let mut probe = PREFLIGHT_ORACLE_FOR_TESTS
        .lock()
        .expect("preflight oracle lock");
    let probe = match probe.as_mut() {
        Some(oracle) if oracle.address == address => oracle.probe_entered.take(),
        _ => None,
    };
    if let Some(probe) = probe {
        let _ = probe.send(());
    }
}

/// Test seam: counts one successful `admit()` while the oracle is armed;
/// a test reading the counter after the probe signal observes every
/// synchronous increment, and a disarmed oracle counts nothing.
pub(super) fn count_admit_for_tests(address: SocketAddr) {
    let oracle = PREFLIGHT_ORACLE_FOR_TESTS
        .lock()
        .expect("preflight oracle lock");
    if let Some(oracle) = oracle.as_ref().filter(|o| o.address == address) {
        oracle
            .admit_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}
