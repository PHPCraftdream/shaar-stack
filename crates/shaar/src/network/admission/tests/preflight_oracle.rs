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

/// Failure-only counters of ONE native endpoint's accept-loop progress
/// (Task 959): transport attempts, their verdicts (park/retry/refuse),
/// offer-less capacity refusals, and completed parked handshakes with the
/// handshake result. Guard-scoped: armed for one address at a time, counted
/// only while the guard lives; plain counters under the module mutex.
struct ProbeCounters {
    incoming: usize,
    park: usize,
    retry: usize,
    refuse: usize,
    no_offer: usize,
    completed_ok: usize,
    completed_err: usize,
}

static NATIVE_ACCEPT_PROBE_FOR_TESTS: std::sync::Mutex<Option<(SocketAddr, ProbeCounters)>> =
    std::sync::Mutex::new(None);

/// Scoped RAII guard: the probe is armed on creation and disarmed on drop.
pub(crate) struct NativeAcceptProbeGuard;

impl Drop for NativeAcceptProbeGuard {
    fn drop(&mut self) {
        *NATIVE_ACCEPT_PROBE_FOR_TESTS
            .lock()
            .expect("native accept probe lock") = None;
    }
}

fn with_probe_for_tests(address: SocketAddr, note: impl FnOnce(&mut ProbeCounters)) {
    let mut probe = NATIVE_ACCEPT_PROBE_FOR_TESTS
        .lock()
        .expect("native accept probe lock");
    if let Some((armed, counters)) = probe.as_mut()
        && *armed == address
    {
        note(counters);
    }
}

/// Test seam: arms the probe for one endpoint address until the guard drops.
pub(crate) fn arm_native_accept_probe_for_tests(address: SocketAddr) -> NativeAcceptProbeGuard {
    *NATIVE_ACCEPT_PROBE_FOR_TESTS
        .lock()
        .expect("native accept probe lock") = Some((
        address,
        ProbeCounters {
            incoming: 0,
            park: 0,
            retry: 0,
            refuse: 0,
            no_offer: 0,
            completed_ok: 0,
            completed_err: 0,
        },
    ));
    NativeAcceptProbeGuard
}

/// Test seam: counts one transport attempt delivered to `address`'s loop.
pub(super) fn note_incoming_for_tests(address: SocketAddr) {
    with_probe_for_tests(address, |counters| counters.incoming += 1);
}

/// Test seam: counts one `Verdict::Park` of the accept loop of `address`.
pub(super) fn note_park_for_tests(address: SocketAddr) {
    with_probe_for_tests(address, |counters| counters.park += 1);
}

/// Test seam: counts one `Verdict::Retry` of the accept loop of `address`.
pub(super) fn note_retry_for_tests(address: SocketAddr) {
    with_probe_for_tests(address, |counters| counters.retry += 1);
}

/// Test seam: counts one `Verdict::Refuse` of the accept loop of `address`.
pub(super) fn note_refuse_for_tests(address: SocketAddr) {
    with_probe_for_tests(address, |counters| counters.refuse += 1);
}

/// Test seam: counts one offer-less capacity refusal of `address`'s loop.
pub(super) fn note_no_offer_for_tests(address: SocketAddr) {
    with_probe_for_tests(address, |counters| counters.no_offer += 1);
}

/// Test seam: counts one completed parked handshake of `address` and its
/// handshake result (the pending set is NOT read: `len` mutates via reap).
pub(super) fn note_completed_for_tests(address: SocketAddr, handshake_ok: bool) {
    with_probe_for_tests(address, |counters| {
        if handshake_ok {
            counters.completed_ok += 1;
        } else {
            counters.completed_err += 1;
        }
    });
}

/// Test seam: the failure-only progress report of the probe armed for
/// `address`; `disarmed` when none is armed for it.
pub(crate) fn native_accept_probe_report_for_tests(address: SocketAddr) -> String {
    let probe = NATIVE_ACCEPT_PROBE_FOR_TESTS
        .lock()
        .expect("native accept probe lock");
    match probe.as_ref().filter(|(armed, _)| *armed == address) {
        Some((_, counters)) => format!(
            "incoming={} park={} retry={} refuse={} no_offer={} completed ok/err={}/{}",
            counters.incoming,
            counters.park,
            counters.retry,
            counters.refuse,
            counters.no_offer,
            counters.completed_ok,
            counters.completed_err,
        ),
        None => "disarmed".to_owned(),
    }
}
