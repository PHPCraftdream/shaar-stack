//! Bootstrap resolution: the configured-mode dispatch is exercised with
//! injected mode handlers; one case resolves `localhost` through the real
//! system resolver in the explicit `system` mode only. The verified mode is
//! covered through the injected per-name resolver inside the same dispatch.

use std::cell::Cell;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::time::Duration;
use tokio::time::Instant;

use crate::config::{BootstrapDns, NetworkSettings, ServerConfig, ServerOverrides};
use crate::startup::StartupError;
use crate::startup::preflight::secure::BootstrapDnsFailure;
use crate::startup::preflight::secure::a3;

use super::{
    RESOLVE_DEADLINE, a3_seam, dispatch_mode, resolve_network, resolve_verified_with, resolve_with,
};

type ModeResult = Result<Option<NetworkSettings>, StartupError>;

/// The batch deadline used by every test.
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// One network file with an optional `bootstrap_dns` mode line (`None` is
/// the absent field: the production default is `auto`, covered by the
/// downgrade tests; these helpers pass the strict mode explicitly).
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
            "target: 127.0.0.1:9000\nnetwork: {{\n{mode_line}    mainline: {{\n        bootstrap: [\n{lines}",
            "        ]\n    }}\n    signaling: {{\n        bind: 0.0.0.0:0\n    }}\n",
            "    ygg: {{\n        peers: [\n            tcp://127.0.0.1:9001\n        ]\n    }}\n}}\n"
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

/// Default-mode settings for the STRICT encrypted stage: the mode is the
/// explicit `verified` (the implicit default is `auto`, covered by the
/// downgrade tests).
fn network(entries: &[&str]) -> NetworkSettings {
    let settings = network_with_mode(Some("verified"), entries);
    assert_eq!(settings.bootstrap_dns(), BootstrapDns::Verified);
    settings
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port)
}

/// Fixed system-lookup answers by host name; unknown names fail like
/// NXDOMAIN.
async fn table(name: String, port: u16) -> io::Result<Vec<SocketAddr>> {
    match name.as_str() {
        "one.example" => Ok(vec![
            SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], port)),
            SocketAddr::from(([0, 0, 0, 0], port)),
            SocketAddr::from(([198, 51, 100, 7], port)),
            SocketAddr::from(([198, 51, 100, 8], port)),
        ]),
        "two.example" => Ok(vec![SocketAddr::from(([203, 0, 113, 9], port))]),
        "dup.example" => Ok(vec![SocketAddr::from(([192, 0, 2, 10], port))]),
        "v6only.example" => Ok(vec![SocketAddr::from((
            [0x2001, 0xdb8, 0, 0, 0, 0, 0, 2],
            port,
        ))]),
        _ => Err(io::Error::other("no such host")),
    }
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

/// Mode handler that only counts its invocation (never resolves anything);
/// used as the spy of the mode opposite to the one under test.
fn spy_handler<'a>(
    calls: &'a Cell<u32>,
) -> impl FnOnce(NetworkSettings, Instant) -> std::future::Ready<ModeResult> + 'a {
    move |_network: NetworkSettings, _deadline: Instant| {
        calls.set(calls.get() + 1);
        std::future::ready(Ok(None))
    }
}

/// Handler recording a wrong dispatch (the opposite mode was entered) and
/// failing the mode loudly; the counter is per test.
fn wrong_handler<'a>(
    calls: &'a Cell<u32>,
) -> impl FnOnce(NetworkSettings, Instant) -> std::future::Ready<ModeResult> + 'a {
    move |_network: NetworkSettings, _deadline: Instant| {
        calls.set(calls.get() + 1);
        std::future::ready(Err(StartupError::NetworkRequired))
    }
}

#[tokio::test]
async fn numeric_only_settings_are_left_unchanged_in_both_modes() {
    let verified_calls = Cell::new(0);
    let system_calls = Cell::new(0);
    let auto_calls = Cell::new(0);
    for mode in [None, Some("system"), Some("verified"), Some("auto")] {
        let settings = network_with_mode(mode, &["192.0.2.10:6881"]);
        let resolved = dispatch_mode(
            Some(&settings),
            deadline(),
            spy_handler(&verified_calls),
            spy_handler(&system_calls),
            spy_handler(&auto_calls),
        )
        .await;
        assert_eq!(resolved, Ok(None), "mode {mode:?}");
    }
    let verified = spy_handler(&verified_calls);
    let system = spy_handler(&system_calls);
    let auto = spy_handler(&auto_calls);
    assert_eq!(
        dispatch_mode(None, deadline(), verified, system, auto).await,
        Ok(None)
    );
    assert_eq!(
        verified_calls.get(),
        0,
        "a numeric entry must not reach the verified resolver"
    );
    assert_eq!(
        system_calls.get(),
        0,
        "a numeric entry must not be looked up"
    );
    assert_eq!(
        auto_calls.get(),
        0,
        "a numeric entry must not reach the auto last resort"
    );
}

#[tokio::test]
async fn explicit_system_mode_resolves_every_host_after_the_numeric_entries() {
    let settings = network_with_mode(
        Some("system"),
        &["one.example:6881", "192.0.2.10:6881", "two.example:25401"],
    );
    let wrong = Cell::new(0);
    let resolved = dispatch_mode(
        Some(&settings),
        deadline(),
        wrong_handler(&wrong),
        |network, deadline| async move { resolve_with(&network, deadline, table).await },
        wrong_handler(&wrong),
    )
    .await
    .unwrap()
    .expect("hosts were resolved");
    let mainline = resolved.mainline().unwrap();
    assert_eq!(
        mainline.bootstrap(),
        [
            v4(192, 0, 2, 10, 6881),
            v4(198, 51, 100, 7, 6881),
            v4(203, 0, 113, 9, 25401),
        ]
    );
    assert!(mainline.hosts().is_empty());
    assert_eq!(resolved.signaling(), settings.signaling());
    assert_eq!(resolved.ygg(), settings.ygg());
    // The resolution mode survives `with_mainline`.
    assert_eq!(resolved.bootstrap_dns(), BootstrapDns::System);
    assert_eq!(wrong.get(), 0, "system mode never dispatches verified");
}

#[tokio::test]
async fn failed_system_hosts_are_skipped_and_duplicates_dropped() {
    let settings = network_with_mode(
        Some("system"),
        &["192.0.2.10:6881", "dup.example:6881", "gone.example:6881"],
    );
    let wrong = Cell::new(0);
    let resolved = dispatch_mode(
        Some(&settings),
        deadline(),
        wrong_handler(&wrong),
        |network, deadline| async move { resolve_with(&network, deadline, table).await },
        wrong_handler(&wrong),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [v4(192, 0, 2, 10, 6881)]
    );
    assert!(
        resolved.bootstrap_dns_downgrades().is_empty(),
        "system mode never carries a downgrade marker"
    );
}

#[tokio::test]
async fn no_usable_system_entry_fails_with_a_redacted_error() {
    let settings = network_with_mode(
        Some("system"),
        &["gone.example:6881", "v6only.example:6881"],
    );
    let wrong = Cell::new(0);
    let error = dispatch_mode(
        Some(&settings),
        deadline(),
        wrong_handler(&wrong),
        |network, deadline| async move { resolve_with(&network, deadline, table).await },
        wrong_handler(&wrong),
    )
    .await
    .unwrap_err();
    assert_eq!(error, StartupError::BootstrapUnresolved);
    for shown in [error.to_string(), format!("{error:?}")] {
        assert!(shown.contains("network.mainline.bootstrap"), "{shown}");
        assert!(!shown.contains("gone.example"), "{shown}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_system_lookup_that_never_answers_ends_at_the_shared_deadline() {
    let settings = network_with_mode(Some("system"), &["slow.example:6881", "two.example:6881"]);
    let started = Instant::now();
    let deadline = started + RESOLVE_DEADLINE;
    let wrong = Cell::new(0);
    let resolved = dispatch_mode(
        Some(&settings),
        deadline,
        wrong_handler(&wrong),
        |network, deadline| async move {
            resolve_with(&network, deadline, |name, port| async move {
                if name == "slow.example" {
                    std::future::pending::<()>().await;
                }
                table(name, port).await
            })
            .await
        },
        wrong_handler(&wrong),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(started.elapsed(), RESOLVE_DEADLINE);
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [v4(203, 0, 113, 9, 6881)]
    );
}

#[tokio::test]
async fn the_explicit_system_mode_dispatches_the_real_system_lookup() {
    // The oracle (a real loopback answer) needs the only mode that invokes
    // the system resolver; the configured-mode dispatch runs it for real.
    let settings = network_with_mode(Some("system"), &["localhost:6881"]);
    let wrong = Cell::new(0);
    let resolved = dispatch_mode(
        Some(&settings),
        deadline(),
        wrong_handler(&wrong),
        |network, deadline| async move {
            resolve_with(&network, deadline, |name, port| async move {
                tokio::net::lookup_host((name.as_str(), port))
                    .await
                    .map(Iterator::collect)
            })
            .await
        },
        wrong_handler(&wrong),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [v4(127, 0, 0, 1, 6881)]
    );
    assert_eq!(wrong.get(), 0, "system mode never dispatches verified");
}

static TWO_ANSWERS: [(&str, [u8; 4]); 2] = [
    ("one.example", [198, 51, 100, 7]),
    ("two.example", [203, 0, 113, 9]),
];
static DUP_ANSWER: [(&str, [u8; 4]); 1] = [("dup.example", [192, 0, 2, 10])];
static NO_ANSWERS: [(&str, [u8; 4]); 0] = [];

/// Dispatch in the settings' own mode with an injected verified resolver and
/// a never-called system handler; the resolved settings are returned.
async fn dispatch_verified(
    settings: &NetworkSettings,
    answers: &'static [(&'static str, [u8; 4])],
) -> Result<Option<NetworkSettings>, StartupError> {
    let wrong = Cell::new(0);
    let seam = verified_table(answers);
    let resolved = dispatch_mode(
        Some(settings),
        deadline(),
        |network, deadline| async move { resolve_verified_with(&network, deadline, seam).await },
        wrong_handler(&wrong),
        wrong_handler(&wrong),
    )
    .await;
    assert_eq!(wrong.get(), 0, "verified dispatch never touches the system");
    resolved
}

#[tokio::test]
async fn verified_mode_resolves_names_and_attaches_the_configured_ports() {
    let settings = network(&["one.example:6881", "192.0.2.10:6881", "two.example:25401"]);
    let resolved = dispatch_verified(&settings, &TWO_ANSWERS)
        .await
        .unwrap()
        .expect("hosts were resolved");
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [
            v4(192, 0, 2, 10, 6881),
            v4(198, 51, 100, 7, 6881),
            v4(203, 0, 113, 9, 25401),
        ]
    );
}

#[tokio::test]
async fn verified_failures_are_skipped_while_a_usable_endpoint_remains() {
    let settings = network(&["192.0.2.10:6881", "dup.example:6881", "gone.example:6881"]);
    let resolved = dispatch_verified(&settings, &DUP_ANSWER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [v4(192, 0, 2, 10, 6881)],
        "the failed name is skipped, the duplicate dropped"
    );
}

#[tokio::test]
async fn verified_failures_keep_the_numeric_entries_when_they_remain() {
    let settings = network(&["192.0.2.10:6881", "gone.example:6881"]);
    let resolved = dispatch_verified(&settings, &NO_ANSWERS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [v4(192, 0, 2, 10, 6881)],
        "every name failed, but the numeric endpoint survives"
    );
}

#[tokio::test]
async fn verified_mode_without_quorum_returns_the_typed_error_and_no_system_call() {
    // The strict `verified` mode never falls back: the system and auto
    // handlers are counting spies — a silent fallback would call either and
    // return a different error, so all three assertions pin the contract.
    let settings = network(&["gone.example:6881"]);
    let system_calls = Cell::new(0);
    let auto_calls = Cell::new(0);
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
        StartupError::BootstrapDns(BootstrapDnsFailure::NoQuorum)
    );
    assert_eq!(
        system_calls.get(),
        0,
        "the strict verified mode never dispatches system"
    );
    assert_eq!(
        auto_calls.get(),
        0,
        "the strict verified mode never dispatches auto"
    );
    // Every sentinel class: configured host name, a would-be answer address,
    // and upstream-error text — absent from Display AND Debug.
    let sentinels = [
        "gone.example",
        "198.51.100.7",
        "203.0.113.9",
        "NXDOMAIN",
        "no such host",
        "upstream",
    ];
    for shown in [error.to_string(), format!("{error:?}")] {
        assert!(shown.contains("verified bootstrap DNS"), "{shown}");
        for sentinel in sentinels {
            assert!(!shown.contains(sentinel), "{shown} leaked {sentinel:?}");
        }
    }
}

#[tokio::test]
async fn verified_reports_the_first_failure_in_configuration_order() {
    let settings = network(&["first.example:6881", "second.example:6881"]);
    let error = resolve_verified_with(&settings, deadline(), |name| {
        let second_is_deadline = name == "second.example";
        Box::pin(async move {
            if second_is_deadline {
                return Err(BootstrapDnsFailure::Deadline);
            }
            Err(BootstrapDnsFailure::NoQuorum)
        })
    })
    .await
    .unwrap_err();
    assert_eq!(
        error,
        StartupError::BootstrapDns(BootstrapDnsFailure::NoQuorum),
        "the first configured name's class wins"
    );
}

// ---------------------------------------------------------------------------
// The A3 seam (cfg(test) only): identity by default, one installed entry
// only, and the production verified path never enters the system mode.
// ---------------------------------------------------------------------------

/// The pure remap oracle: absent entries are identity (a loopback answer can
/// never be smuggled through an uninstalled seam), exactly the installed
/// entry remaps, and forgetting the entry restores identity.
#[test]
fn the_a3_seam_remaps_only_its_installed_entry_and_defaults_to_identity() {
    // The exclusive A3 seam scope: this test mutates the global remap table,
    // so it must hold the serial lock and get the full reset on drop, just
    // like every other seam consumer in the campaign.
    let _scope = a3_seam::ScopeGuard::acquire();
    let loopback = Ipv4Addr::new(127, 0, 0, 1);
    let public = Ipv4Addr::new(198, 51, 100, 7);
    assert_eq!(a3_seam::apply(loopback), loopback, "no entry: identity");
    assert_eq!(a3_seam::apply(public), public, "no entry: identity");
    a3_seam::install_remap(public, SocketAddrV4::new(loopback, 6881));
    assert_eq!(a3_seam::apply(public), loopback, "the installed entry maps");
    assert_eq!(
        a3_seam::apply(loopback),
        loopback,
        "a loopback answer is never an installed key"
    );
    assert!(a3_seam::applications() >= 1, "the remap was counted");
    a3_seam::forget_remap(public);
    assert_eq!(a3_seam::apply(public), public, "the entry is gone");
}

/// The production verified path with the seam resolver installed resolves
/// through the owned witnesses and NEVER attempts a system lookup (spy):
/// the system-mode spy counter stays flat and both fixtures saw the GET.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_installed_witness_resolves_without_any_system_lookup() {
    // The exclusive A3 seam scope: serialized against other seam consumers
    // and fully reset on drop, so the installed resolver, the remap table,
    // the counters, and the registered bootstrap names never outlive this
    // test. The guard survives the awaited body without a `Send` bound.
    let _a3_seam_scope = a3_seam::ScopeGuard::acquire();
    let first = a3::start_witness(
        Ipv4Addr::new(127, 0, 0, 1),
        "probe-a.probe-a.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    let second = a3::start_witness(
        Ipv4Addr::new(127, 0, 1, 1),
        "probe-b.probe-b.test".to_owned(),
        a3::doh_mode_get_answer(),
    )
    .await;
    a3::install_witness_resolver(&[&first, &second]);
    let settings = network(&["a3-seam.probe.test:6881"]);
    a3_seam::register_bootstrap_name("a3-seam.probe.test".to_owned());
    assert_eq!(settings.bootstrap_dns(), BootstrapDns::Verified);
    let system_before = a3_seam::system_lookups();
    let resolved = resolve_network(Some(&settings))
        .await
        .expect("the production verified path resolves through the witnesses")
        .expect("the host name resolved");
    let mainline = resolved.mainline().unwrap();
    assert!(
        !mainline.bootstrap().is_empty(),
        "the witness pair agreed on an address"
    );
    assert_eq!(
        mainline.bootstrap()[0].port(),
        6881,
        "the configured port is attached to the agreed answer"
    );
    assert!(mainline.hosts().is_empty(), "the host name was consumed");
    assert_eq!(
        a3_seam::system_lookups(),
        system_before,
        "the verified path never attempts a system lookup"
    );
    for witness in [&first, &second] {
        let requests = witness.requests();
        assert!(
            requests.iter().all(|(method, _)| method == "GET"),
            "the witness saw only GET attempts: {requests:?}"
        );
        assert!(!requests.is_empty(), "the witness answered a real GET");
        assert!(
            witness.snis().iter().all(|name| name == witness.tls_name()),
            "the witness saw its own TLS identity as SNI"
        );
    }
}
