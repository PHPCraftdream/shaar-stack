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

use super::{RESOLVE_DEADLINE, dispatch_mode, resolve_verified_with, resolve_with};

type ModeResult = Result<Option<NetworkSettings>, StartupError>;

/// The batch deadline used by every test.
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// One network file with an optional `bootstrap_dns` mode line (`None` is the
/// default, which must be `verified`).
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

/// Default settings: the mode must be the implicit `verified`.
fn network(entries: &[&str]) -> NetworkSettings {
    let settings = network_with_mode(None, entries);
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
    for mode in [None, Some("system"), Some("verified")] {
        let settings = network_with_mode(mode, &["192.0.2.10:6881"]);
        let resolved = dispatch_mode(
            Some(&settings),
            deadline(),
            spy_handler(&verified_calls),
            spy_handler(&system_calls),
        )
        .await;
        assert_eq!(resolved, Ok(None), "mode {mode:?}");
    }
    let verified = spy_handler(&verified_calls);
    let system = spy_handler(&system_calls);
    assert_eq!(
        dispatch_mode(None, deadline(), verified, system).await,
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
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        resolved.mainline().unwrap().bootstrap(),
        [v4(192, 0, 2, 10, 6881)]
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
async fn default_mode_without_quorum_returns_the_typed_error_and_no_system_call() {
    let settings = network(&["gone.example:6881"]);
    // The configured default dispatches the verified handler; the system
    // handler is a counting spy: a silent fallback would call it and return
    // a different error, so both assertions pin the contract exactly.
    let system_calls = Cell::new(0);
    let error = dispatch_mode(
        Some(&settings),
        deadline(),
        |_network: NetworkSettings, _deadline: Instant| async {
            Err(StartupError::BootstrapDns(BootstrapDnsFailure::NoQuorum))
        },
        spy_handler(&system_calls),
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
        "the default mode never dispatches system"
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
