//! The `auto` last-resort mode: encrypted stage first, then the system
//! resolver ALONE for every name without a verified agreement. Offline via
//! injected tables, the A3 seam's owned witness resolvers, and the seam's
//! system-lookup spy. No fixed sleeps; deadlines are measured against the
//! paused clock or the named budgets.

use std::cell::Cell;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

use crate::config::{
    BootstrapDns, BootstrapDnsDowngradeReason, NetworkSettings, ServerConfig, ServerOverrides,
};
use crate::network::observe::{SinkHandle, install_sink};
use crate::startup::preflight::secure::BootstrapDnsFailure;
use crate::startup::preflight::secure::a3;
use crate::startup::{BootstrapSystemFailure, StartupError};

use super::{
    RESOLVE_DEADLINE, SYSTEM_RESOLVE_DEADLINE, a3_seam, dispatch_mode, emit_downgrade_lines,
    resolve_auto_with, resolve_network,
};

#[cfg(test)]
#[path = "resolve_a3_checks.rs"]
mod a3_checks;

type ModeResult = Result<Option<NetworkSettings>, StartupError>;
type SystemFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + 'a>>;

/// The encrypted-stage deadline used by the injected tests.
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// One network file with an optional `bootstrap_dns` mode line (`None` is
/// the absent field: the production default must be `auto`).
fn network_with_mode(mode: Option<&str>, entries: &[&str]) -> NetworkSettings {
    let mut lines = String::new();
    for entry in entries {
        lines.push_str(&format!("            {entry}\n"));
    }
    let mode_line = match mode {
        Some(mode) => format!("    bootstrap_dns: {mode}\n"),
        None => String::new(),
    };
    let text = format!(
        concat!(
            "target: 127.0.0.1:9000\nnetwork: {{\n{mode_line}",
            "    mainline: {{\n        bootstrap: [\n{lines}",
            "        ]\n    }}\n    signaling: {{\n        bind: 0.0.0.0:0\n    }}\n",
            "    ygg: {{\n        peers: [\n            tcp://127.0.0.1:9001\n",
            "        ]\n    }}\n}}\n"
        ),
        mode_line = mode_line,
        lines = lines
    );
    ServerConfig::from_text(&text, &ServerOverrides::default())
        .unwrap()
        .network()
        .unwrap()
        .clone()
}

/// Settings with the `bootstrap_dns` field ABSENT: the production default
/// mode must be `auto` (the explicit spelling is never written here).
fn auto_network(entries: &[&str]) -> NetworkSettings {
    let settings = network_with_mode(None, entries);
    assert_eq!(settings.bootstrap_dns(), BootstrapDns::Auto);
    settings
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port)
}

/// Verified seam: fixed answers by host name; unlisted names report `NoQuorum`.
fn verified_table(
    answers: &'static [(&'static str, [u8; 4])],
) -> impl for<'a> Fn(&'a str) -> Pin<Box<dyn Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>> + 'a>>
{
    move |name: &str| {
        let name = name.to_owned();
        Box::pin(async move {
            for (known, address) in answers {
                if name == *known {
                    return Ok(Ipv4Addr::from(*address));
                }
            }
            Err(BootstrapDnsFailure::NoQuorum)
        })
    }
}

/// System spy: fixed answers by host name, a counted call per attempt;
/// unknown names fail like NXDOMAIN.
fn counted_table(
    answers: &'static [(&'static str, [u8; 4])],
    calls: &Cell<u32>,
) -> impl Fn(String, u16) -> SystemFuture<'_> {
    move |name: String, port: u16| {
        let name_text = name.clone();
        Box::pin(async move {
            calls.set(calls.get() + 1);
            for (known, address) in answers {
                if name_text == *known {
                    return Ok(vec![SocketAddr::from((Ipv4Addr::from(*address), port))]);
                }
            }
            Err(io::Error::other("no such host"))
        })
    }
}

/// Runs the `auto` stage with the injected verified and system tables and
/// returns (result, system-call count).
async fn run_auto(
    settings: &NetworkSettings,
    verified: &'static [(&'static str, [u8; 4])],
    system: &'static [(&'static str, [u8; 4])],
) -> (ModeResult, u32) {
    let calls = Cell::new(0);
    let lookup = counted_table(system, &calls);
    let result = resolve_auto_with(settings, deadline(), verified_table(verified), lookup).await;
    (result, calls.get())
}

/// Verified seam that always fails with one fixed class (the no-resolver
/// case: the encrypted stage has nothing usable at all).
fn failing_verified(
    class: BootstrapDnsFailure,
) -> impl for<'a> Fn(&'a str) -> Pin<Box<dyn Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>> + 'a>>
{
    move |_name: &str| Box::pin(async move { Err(class) })
}

/// Verified seam that never answers at all (the shared-deadline case).
fn pending_verified()
-> impl for<'a> Fn(&'a str) -> Pin<Box<dyn Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>> + 'a>>
{
    |_name: &str| {
        Box::pin(
            async move { std::future::pending::<Result<Ipv4Addr, BootstrapDnsFailure>>().await },
        )
    }
}

/// System seam that never answers (the separate-budget deadline case).
fn pending_system() -> impl Fn(String, u16) -> SystemFuture<'static> {
    |_name: String, _port: u16| {
        Box::pin(async move { std::future::pending::<io::Result<Vec<SocketAddr>>>().await })
    }
}

/// System seam that answers with one unusable wildcard address.
fn unusable_system() -> impl Fn(String, u16) -> SystemFuture<'static> {
    |_name: String, port: u16| {
        Box::pin(async move { Ok(vec![SocketAddr::from(([0, 0, 0, 0], port))]) })
    }
}

#[tokio::test]
async fn auto_encrypted_success_makes_zero_system_calls_and_no_marker() {
    let verified: &[(&str, [u8; 4])] = &[("one.example", [198, 51, 100, 7])];
    let system: &[(&str, [u8; 4])] = &[("one.example", [203, 0, 113, 9])];
    let settings = auto_network(&["one.example:6881"]);
    let (result, system_calls) = run_auto(&settings, verified, system).await;
    let resolved = result.expect("the encrypted stage answered").unwrap();
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [v4(198, 51, 100, 7, 6881)],
        "the agreed answer is kept verbatim"
    );
    assert_eq!(
        system_calls, 0,
        "an agreed name is never retried through the system resolver"
    );
    assert!(
        resolved.bootstrap_dns_downgrades().is_empty(),
        "a fully agreed batch carries no downgrade marker"
    );
}

#[tokio::test]
async fn auto_downgrades_only_the_unagreed_name_and_carries_the_typed_marker() {
    let verified: &[(&str, [u8; 4])] = &[("one.example", [198, 51, 100, 7])];
    let system: &[(&str, [u8; 4])] = &[("two.example", [203, 0, 113, 9])];
    let settings = auto_network(&["one.example:6881", "two.example:25401"]);
    let (result, system_calls) = run_auto(&settings, verified, system).await;
    let resolved = result
        .expect("the last resort answered for the unagreed name")
        .unwrap();
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [v4(198, 51, 100, 7, 6881), v4(203, 0, 113, 9, 25401)],
        "the agreed answer is never replaced; the fallback is appended"
    );
    assert_eq!(system_calls, 1, "exactly one system lookup, for one name");
    let downgrade = resolved
        .bootstrap_dns_downgrades()
        .first()
        .copied()
        .expect("typed marker");
    assert_eq!(downgrade.method, BootstrapDns::System);
    assert_eq!(downgrade.reason, BootstrapDnsDowngradeReason::NoAgreement);
    assert!(downgrade.answered, "the system stage answered the name");
    assert_eq!(
        resolved.bootstrap_dns_downgraded_count(),
        1,
        "exactly one name was downgraded"
    );
}

#[tokio::test]
async fn the_downgrade_line_is_emitted_once_per_answered_name_and_redacted() {
    let verified: &[(&str, [u8; 4])] = &[];
    let system: &[(&str, [u8; 4])] = &[("one.example", [198, 51, 100, 7])];
    let settings = auto_network(&["one.example:6881", "192.0.2.10:6881"]);
    let (result, _) = run_auto(&settings, verified, system).await;
    let resolved = result.expect("the fallback answered").unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured.lock().unwrap().push(line.to_owned())
    })));
    let returned = emit_downgrade_lines("client", resolved.clone());
    install_sink(None);
    assert_eq!(
        returned.bootstrap_dns_downgrades(),
        resolved.bootstrap_dns_downgrades(),
        "the typed markers stay on the returned settings"
    );
    let lines = lines.lock().unwrap().clone();
    assert_eq!(
        lines,
        vec!["shaar: bootstrap-dns-downgrade method=system reason=no-agreement role=client"],
        "exactly one redacted line for the one downgraded name"
    );
    // Two answered downgraded names emit two identical lines; the role is
    // named only. An UNANSWERED name (a failed system lookup) emits none.
    let answered = resolved.bootstrap_dns_downgrades()[0];
    let downgraded = resolved.with_downgrades(vec![answered, answered]);
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured.lock().unwrap().push(line.to_owned())
    })));
    let _ = emit_downgrade_lines("server", downgraded);
    install_sink(None);
    assert_eq!(
        *lines.lock().unwrap(),
        vec![
            "shaar: bootstrap-dns-downgrade method=system reason=no-agreement role=server",
            "shaar: bootstrap-dns-downgrade method=system reason=no-agreement role=server",
        ],
        "one line per downgraded name, role-scoped"
    );
    // Every line shape is free of names, addresses, and keys.
    for line in lines.lock().unwrap().iter() {
        for sentinel in ["one.example", "198.51.100.7", "192.0.2.10"] {
            assert!(!line.contains(sentinel), "{line} leaked {sentinel:?}");
        }
    }
}

#[tokio::test]
async fn without_any_sink_the_emitter_still_returns_the_settings() {
    let verified: &[(&str, [u8; 4])] = &[];
    let system: &[(&str, [u8; 4])] = &[("one.example", [198, 51, 100, 7])];
    let settings = auto_network(&["one.example:6881"]);
    let (result, _) = run_auto(&settings, verified, system).await;
    let resolved = result.expect("the fallback answered").unwrap();
    let returned = emit_downgrade_lines("client", resolved.clone());
    assert_eq!(returned.bootstrap_dns_downgrades().len(), 1);
    assert!(returned.bootstrap_dns_downgrades()[0].answered);
}

#[tokio::test(start_paused = true)]
async fn auto_deadline_reason_and_the_two_named_windows_never_overlap() {
    let system: &[(&str, [u8; 4])] = &[("one.example", [198, 51, 100, 7])];
    let settings = auto_network(&["one.example:6881"]);
    let started = Instant::now();
    let deadline = started + RESOLVE_DEADLINE;
    let calls = Cell::new(0);
    let lookup = counted_table(system, &calls);
    // The encrypted stage never answers: the shared deadline elapses first.
    let result = resolve_auto_with(&settings, deadline, pending_verified(), lookup).await;
    let verified_elapsed = started.elapsed();
    assert_eq!(verified_elapsed, RESOLVE_DEADLINE);
    let resolved = result
        .expect("the system stage answers after the deadline")
        .unwrap();
    assert_eq!(started.elapsed(), RESOLVE_DEADLINE, "the answer is instant");
    let downgrade = resolved
        .bootstrap_dns_downgrades()
        .first()
        .copied()
        .expect("typed marker");
    assert_eq!(downgrade.reason, BootstrapDnsDowngradeReason::Deadline);
    assert_eq!(calls.get(), 1);
    // The separate system budget: BOTH stages must be pending for the whole
    // 10 s to be consumed — the encrypted stage takes its own 5 s first,
    // then the system lookup that never answers ends at its own fresh 5 s
    // bound. The numeric entry is never resolved through either stage.
    let settings = auto_network(&["gone.example:6881", "192.0.2.10:6881"]);
    let started = Instant::now();
    let deadline = started + RESOLVE_DEADLINE;
    let resolved = resolve_auto_with(&settings, deadline, pending_verified(), pending_system())
        .await
        .expect("the numeric entry survives")
        .unwrap();
    assert_eq!(
        started.elapsed(),
        RESOLVE_DEADLINE + SYSTEM_RESOLVE_DEADLINE
    );
    assert_eq!(
        resolved.bootstrap_dns_downgraded_count(),
        1,
        "the failed name alone was downgraded"
    );
    let marker = resolved.bootstrap_dns_downgrades()[0];
    assert_eq!(marker.reason, BootstrapDnsDowngradeReason::Deadline);
    assert!(!marker.answered, "the system stage never answered");
}

#[tokio::test]
async fn auto_both_stages_failing_returns_the_typed_two_stage_error() {
    let verified: &[(&str, [u8; 4])] = &[];
    let settings = auto_network(&["gone.example:6881"]);
    let calls = Cell::new(0);
    let lookup = counted_table(&[], &calls);
    let error = resolve_auto_with(&settings, deadline(), verified_table(verified), lookup)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        StartupError::BootstrapDnsLastResort {
            verified: BootstrapDnsFailure::NoQuorum,
            system: BootstrapSystemFailure::Lookup,
        },
        "the error names both stages"
    );
    assert_eq!(calls.get(), 1, "the system stage was really attempted");
    for shown in [error.to_string(), format!("{error:?}")] {
        assert!(shown.contains("verified bootstrap DNS"), "{shown}");
        assert!(shown.contains("system bootstrap DNS"), "{shown}");
        assert!(
            !shown.contains("gone.example") && !shown.contains("203.0.113"),
            "{shown} leaked a name or address"
        );
    }
}

#[tokio::test]
async fn auto_system_stage_classes_are_typed_per_stage() {
    let verified: &[(&str, [u8; 4])] = &[];
    // HOST-ONLY settings: with no numeric entry left, a lookup that answers
    // without a usable IPv4 endpoint is a total failure of both stages.
    let host_only = auto_network(&["gone.example:6881"]);
    let error = resolve_auto_with(
        &host_only,
        deadline(),
        verified_table(verified),
        unusable_system(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        StartupError::BootstrapDnsLastResort {
            verified: BootstrapDnsFailure::NoQuorum,
            system: BootstrapSystemFailure::NoAddress,
        }
    );
    // A dead system resolver with a NUMERIC entry present: the numeric
    // endpoint survives and the failed name still carries its own marker —
    // unanswered, so no `method=system` telemetry line is emitted.
    let settings = auto_network(&["gone.example:6881", "192.0.2.10:6881"]);
    let calls = Cell::new(0);
    let lookup = counted_table(&[], &calls);
    let resolved = resolve_auto_with(&settings, deadline(), verified_table(verified), lookup)
        .await
        .expect("the numeric entry survives every stage failure")
        .unwrap();
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [v4(192, 0, 2, 10, 6881)]
    );
    assert_eq!(resolved.bootstrap_dns_downgraded_count(), 1);
    let downgrade = resolved.bootstrap_dns_downgrades()[0];
    assert_eq!(downgrade.reason, BootstrapDnsDowngradeReason::NoAgreement);
    assert!(!downgrade.answered, "the failed lookup did not answer");
    // The unanswered marker must not be represented by telemetry
    // `method=system`: no line is emitted for it.
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured.lock().unwrap().push(line.to_owned())
    })));
    let emitted = emit_downgrade_lines("client", resolved);
    install_sink(None);
    assert!(
        lines.lock().unwrap().is_empty(),
        "a system lookup that failed never produces a method=system answer line"
    );
    assert_eq!(emitted.bootstrap_dns_downgrades().len(), 1);
}

/// The downgrade REASON is computed per name, not once for the whole batch:
/// one name fails with `NoQuorum` and another only ever hits the deadline,
/// both are answered by the system stage, and the markers (and the emitted
/// telemetry lines, in configuration order) carry two different reasons.
#[tokio::test(start_paused = true)]
async fn the_downgrade_reason_is_per_name_not_batch_wide() {
    let system: &[(&str, [u8; 4])] = &[
        ("split.example", [203, 0, 113, 9]),
        ("late.example", [198, 51, 100, 7]),
    ];
    let settings = auto_network(&["split.example:25401", "late.example:6881"]);
    let started = Instant::now();
    let deadline = started + RESOLVE_DEADLINE;
    let calls = Cell::new(0);
    let lookup = counted_table(system, &calls);
    let resolved = resolve_auto_with(&settings, deadline, per_name_verified(), lookup)
        .await
        .expect("the system stage answers for both unagreed names")
        .unwrap();
    assert_eq!(
        started.elapsed(),
        RESOLVE_DEADLINE,
        "only the deadline awaits"
    );
    assert_eq!(calls.get(), 2, "one system lookup per unagreed name");
    let reasons: Vec<_> = resolved
        .bootstrap_dns_downgrades()
        .iter()
        .map(|marker| marker.reason)
        .collect();
    assert_eq!(
        reasons,
        [
            BootstrapDnsDowngradeReason::NoAgreement,
            BootstrapDnsDowngradeReason::Deadline,
        ],
        "each name carries its own reason, in configuration order"
    );
    assert!(
        resolved
            .bootstrap_dns_downgrades()
            .iter()
            .all(|m| m.answered)
    );
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured.lock().unwrap().push(line.to_owned())
    })));
    let returned = emit_downgrade_lines("client", resolved);
    install_sink(None);
    assert_eq!(
        *lines.lock().unwrap(),
        vec![
            "shaar: bootstrap-dns-downgrade method=system reason=no-agreement role=client",
            "shaar: bootstrap-dns-downgrade method=system reason=deadline role=client",
        ],
        "exactly two lines, one per answered name, with per-name reasons"
    );
    assert_eq!(
        returned.bootstrap_dns_downgrades().len(),
        2,
        "the typed markers stay on the returned settings"
    );
}

/// Verified seam with a PER-NAME failure class: `late` never answers (the
/// encrypted-stage deadline elapses for it), `split` fails with `NoQuorum`
/// (an agreement that never formed).
fn per_name_verified()
-> impl for<'a> Fn(&'a str) -> Pin<Box<dyn Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>> + 'a>>
{
    move |name: &str| {
        let name = name.to_owned();
        Box::pin(async move {
            if name == "late.example" {
                // The enclosing timeout_at cancels this, typing the failure
                // as `Deadline` for that name.
                std::future::pending::<()>().await;
            }
            Err(BootstrapDnsFailure::NoQuorum)
        })
    }
}

#[tokio::test]
async fn auto_no_resolver_maps_the_reason_and_still_falls_back() {
    let settings = auto_network(&["gone.example:6881"]);
    let system: &[(&str, [u8; 4])] = &[("gone.example", [198, 51, 100, 7])];
    for class in [
        BootstrapDnsFailure::NoEligibleOperators,
        BootstrapDnsFailure::InvalidCatalog,
    ] {
        let calls = Cell::new(0);
        let lookup = counted_table(system, &calls);
        let resolved = resolve_auto_with(&settings, deadline(), failing_verified(class), lookup)
            .await
            .expect("the system stage answers without a resolver")
            .unwrap();
        let downgrade = resolved.bootstrap_dns_downgrades()[0];
        assert_eq!(downgrade.reason, BootstrapDnsDowngradeReason::NoResolver);
        assert!(downgrade.answered);
        assert_eq!(calls.get(), 1);
    }
}

#[tokio::test]
async fn strict_verified_same_failure_never_downgrades_or_calls_the_system() {
    let settings = network_with_mode(Some("verified"), &["gone.example:6881"]);
    let auto_calls = Cell::new(0);
    let system_calls = Cell::new(0);
    let error = dispatch_mode(
        Some(&settings),
        deadline(),
        |_network: NetworkSettings, _deadline: Instant| async {
            Err(StartupError::BootstrapDns(BootstrapDnsFailure::NoQuorum))
        },
        spy_handler(&system_calls),
        spy_handler(&auto_calls),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        StartupError::BootstrapDns(BootstrapDnsFailure::NoQuorum),
        "the strict mode keeps its own typed failure"
    );
    assert_eq!(system_calls.get(), 0, "strict verified never calls system");
    assert_eq!(auto_calls.get(), 0, "strict verified never downgrades");
}

/// Mode handler that only counts its invocation (never resolves anything).
fn spy_handler<'a>(
    calls: &'a Cell<u32>,
) -> impl FnOnce(NetworkSettings, Instant) -> std::future::Ready<ModeResult> + 'a {
    move |_network: NetworkSettings, _deadline: Instant| {
        calls.set(calls.get() + 1);
        std::future::ready(Ok(None))
    }
}

// ---------------------------------------------------------------------------
// The production path through the A3 seam: owned witness resolvers, the
// seam's system-lookup spy, and the no-re-circulation evidence.
// ---------------------------------------------------------------------------

/// The fixed public answer address every well-behaved witness fixture hands
/// out; the seam remaps exactly this one accepted address (the same fixture
/// contract as the cold-start campaign in
/// `startup/tests/role_tests/lifecycle_cases/efficiency.rs`).
const WITNESS_ANSWER: [u8; 4] = [1, 2, 3, 4];

/// The production `auto` path with a witness pair resolves offline, makes
/// ZERO system lookups for the agreed name, and carries no marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_production_auto_path_agrees_without_any_system_lookup() {
    let _a3_seam_scope = a3_seam::ScopeGuard::acquire();
    let first = a3::start_witness(
        Ipv4Addr::new(127, 0, 0, 1),
        "auto-a.witness-a.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    let second = a3::start_witness(
        Ipv4Addr::new(127, 0, 1, 1),
        "auto-b.witness-b.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    a3::install_witness_resolver(&[&first, &second]);
    let settings = auto_network(&["a3-auto.probe.test:6881"]);
    a3_seam::register_bootstrap_name("a3-auto.probe.test".to_owned());
    let system_before = a3_seam::system_lookups();
    let resolved = resolve_network(Some(&settings))
        .await
        .expect("the production auto path resolves through the witnesses")
        .expect("the host name resolved");
    assert!(
        !resolved.mainline().unwrap().bootstrap().is_empty(),
        "the witness pair agreed on an address"
    );
    assert!(
        resolved.bootstrap_dns_downgrades().is_empty(),
        "a fully agreed batch carries no downgrade marker"
    );
    assert_eq!(
        a3_seam::system_lookups(),
        system_before,
        "the agreed name is never retried through the system resolver"
    );
    // The production path also emits no downgrade telemetry: run the emitter
    // over the resolved settings in this same synchronous scope and the
    // captured sink must stay empty.
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured.lock().unwrap().push(line.to_owned())
    })));
    let emitted = emit_downgrade_lines("server", resolved.clone());
    install_sink(None);
    assert!(
        lines.lock().unwrap().is_empty(),
        "an agreed batch emits no method=system downgrade line"
    );
    assert!(emitted.bootstrap_dns_downgrades().is_empty());
}

/// The fallback answer NEVER re-enters the resolver: with one witness-agreed
/// name and one name the seam fails closed, only the failed name reaches the
/// system stage, the witnesses see no extra questions (so no fallback
/// address can be cached or persisted as an agreement), and the resolved
/// settings carry the typed marker plus the system endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_system_fallback_never_reenters_the_resolver_cache() {
    let _a3_seam_scope = a3_seam::ScopeGuard::acquire();
    let first = a3::start_witness(
        Ipv4Addr::new(127, 0, 0, 1),
        "mix-a.witness-a.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    let second = a3::start_witness(
        Ipv4Addr::new(127, 0, 1, 1),
        "mix-b.witness-b.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    a3::install_witness_resolver(&[&first, &second]);
    let settings = auto_network(&["a3-mixed.probe.test:6881", "localhost:25401"]);
    a3_seam::register_bootstrap_name("a3-mixed.probe.test".to_owned());
    // Remap installed BEFORE the resolve: it proves the agreement flowed
    // through the seam, never through the fallback.
    a3_seam::install_remap(
        Ipv4Addr::from(WITNESS_ANSWER),
        SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 9), 6881),
    );
    // Cache oracle before resolution: neither name has a cached entry.
    assert!(
        a3_seam::cached_entry("a3-mixed.probe.test").is_none(),
        "nothing is cached before resolution"
    );
    assert!(
        a3_seam::cached_entry("localhost").is_none(),
        "the fallback name has no cached entry before resolution"
    );
    let system_before = a3_seam::system_lookups();
    let applications_before = a3_seam::applications();
    let resolved = resolve_network(Some(&settings))
        .await
        .expect("the mixed batch resolves")
        .expect("at least one endpoint resolved");
    let mainline = resolved.mainline().unwrap();
    assert_eq!(
        mainline.bootstrap()[0],
        v4(127, 0, 0, 9, 6881),
        "the agreed endpoint is the remap target, not the raw public answer"
    );
    assert!(
        mainline.bootstrap().len() >= 2,
        "both the agreed and the fallback endpoint are present"
    );
    assert!(
        a3_seam::cached_entry("a3-mixed.probe.test").is_some(),
        "the witness-agreed name is cached after resolution"
    );
    assert!(
        a3_seam::cached_entry("localhost").is_none(),
        "the fallback-only name never gains a cached entry"
    );
    assert!(
        mainline
            .bootstrap()
            .iter()
            .any(|endpoint| endpoint.port() == 25401 && endpoint.ip().is_loopback()),
        "the system fallback endpoint carries the configured port"
    );
    let downgrade = resolved.bootstrap_dns_downgrades()[0];
    assert_eq!(downgrade.method, BootstrapDns::System);
    assert_eq!(downgrade.reason, BootstrapDnsDowngradeReason::NoAgreement);
    assert_eq!(
        resolved.bootstrap_dns_downgraded_count(),
        1,
        "only the unagreed name was downgraded"
    );
    assert_eq!(
        a3_seam::system_lookups() - system_before,
        1,
        "exactly one system lookup, for the one unagreed name"
    );
    assert_eq!(
        a3_seam::applications() - applications_before,
        1,
        "exactly one accepted AGREEMENT was counted; the fallback is not one"
    );
    a3_checks::assert_witness_surface(&[&first, &second], "a3-mixed.probe.test", "localhost");
}
